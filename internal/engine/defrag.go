// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package engine

import (
	"bytes"
	"encoding/binary"
	"net"
	"sort"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

type defragStatus uint8

const (
	defragPending defragStatus = iota
	defragComplete
	defragMalformed
)

const (
	defragMaxFlows        = 256
	defragMaxDatagramSize = 16384
	defragMaxFragsPerFlow = 16
	defragTimeout         = 10 * time.Second
)

// verifyTCPChecksum validates the RFC 793 / RFC 2460 TCP checksum over the IPv4 or IPv6
// pseudo-header and TCP header+payload. Rejecting corrupted segments defeats bad-checksum
// chaff/desync DPI bypasses (e.g. GoodbyeDPI/Zapret badsum) before TCP reassembly.
func verifyTCPChecksum(netLayer gopacket.NetworkLayer, tcp *layers.TCP) bool {
	if netLayer == nil || tcp == nil {
		return false
	}
	tcpLen := len(tcp.Contents) + len(tcp.Payload)
	if tcpLen < 20 || len(tcp.Contents) < 20 {
		return false
	}

	var sum uint32
	switch nl := netLayer.(type) {
	case *layers.IPv4:
		src := nl.SrcIP.To4()
		dst := nl.DstIP.To4()
		if len(src) != 4 || len(dst) != 4 {
			return false
		}
		sum += uint32(binary.BigEndian.Uint16(src[0:2]))
		sum += uint32(binary.BigEndian.Uint16(src[2:4]))
		sum += uint32(binary.BigEndian.Uint16(dst[0:2]))
		sum += uint32(binary.BigEndian.Uint16(dst[2:4]))
		sum += uint32(layers.IPProtocolTCP)
		sum += uint32(tcpLen)
	case *layers.IPv6:
		src := nl.SrcIP.To16()
		dst := nl.DstIP.To16()
		if len(src) != 16 || len(dst) != 16 {
			return false
		}
		for i := 0; i < 16; i += 2 {
			sum += uint32(binary.BigEndian.Uint16(src[i : i+2]))
			sum += uint32(binary.BigEndian.Uint16(dst[i : i+2]))
		}
		sum += uint32(tcpLen >> 16)
		sum += uint32(tcpLen & 0xFFFF)
		sum += uint32(layers.IPProtocolTCP)
	default:
		return false
	}

	// TCP header (always a multiple of 4 bytes per RFC 793 DataOffset, but handle odd defensively).
	sum = addChecksumBytes(sum, tcp.Contents)
	// If Contents happened to have odd length (malformed), shift Payload; otherwise add normally.
	if len(tcp.Contents)%2 == 0 {
		sum = addChecksumBytes(sum, tcp.Payload)
	} else if len(tcp.Payload) > 0 {
		sum += uint32(tcp.Payload[0])
		sum = addChecksumBytes(sum, tcp.Payload[1:])
	}

	for (sum >> 16) != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return uint16(sum) == 0xFFFF
}

func addChecksumBytes(sum uint32, b []byte) uint32 {
	i := 0
	for ; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if i < len(b) {
		sum += uint32(b[i]) << 8
	}
	return sum
}

func computeIPv4HeaderChecksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(hdr); i += 2 {
		if i == 10 {
			continue // skip checksum field itself
		}
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

// isIPFragmentRaw performs a zero-allocation check for IPv4 or IPv6 fragmentation on raw L3 bytes.
func isIPFragmentRaw(raw []byte) bool {
	if len(raw) < 20 {
		return false
	}
	switch raw[0] >> 4 {
	case 4:
		fragField := binary.BigEndian.Uint16(raw[6:8])
		return (fragField & 0x3FFF) != 0
	case 6:
		if len(raw) < 40 {
			return false
		}
		next := raw[6]
		off := 40
		for hops := 0; hops < 16; hops++ {
			switch next {
			case 44: // IPv6 Fragment Header (including RFC 6946 atomic fragments with offset=0, M=0)
				return true
			case 0, 43, 60, 135: // Hop-by-Hop, Routing, DestOpts, Mobility
				if len(raw) < off+2 {
					return false
				}
				hdrLen := (int(raw[off+1]) + 1) * 8
				if len(raw) < off+hdrLen {
					return false
				}
				next = raw[off]
				off += hdrLen
			case 51: // AH
				if len(raw) < off+2 {
					return false
				}
				hdrLen := (int(raw[off+1]) + 2) * 4
				if len(raw) < off+hdrLen {
					return false
				}
				next = raw[off]
				off += hdrLen
			default:
				return false
			}
		}
	}
	return false
}

type fragKey struct {
	src   [16]byte
	dst   [16]byte
	id    uint32
	proto uint8
	isV6  bool
}

type fragPiece struct {
	offset int
	data   []byte
}

type fragAssembly struct {
	firstHeader []byte
	nextHeader  uint8 // for IPv6
	hopLimit    uint8 // for IPv6
	totalLen    int   // -1 until MF=0 fragment arrives
	seenAt      time.Time
	pieces      []fragPiece
}

// ipFragReassembler is a bounded, RFC 5722 overlap-rejecting IPv4/IPv6 fragment reassembler.
// It runs only when isIPFragmentRaw(raw) is true, adding zero locking overhead to normal packets.
type ipFragReassembler struct {
	mu    sync.Mutex
	flows map[fragKey]*fragAssembly
}

func newIPFragReassembler() *ipFragReassembler {
	return &ipFragReassembler{
		flows: make(map[fragKey]*fragAssembly, 32),
	}
}

func (r *ipFragReassembler) Sweep(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, a := range r.flows {
		if now.Sub(a.seenAt) > defragTimeout {
			delete(r.flows, k)
		}
	}
}

// ReassembleRaw consumes a fragmented raw IPv4/IPv6 packet and returns (reassembledL3, true)
// once all fragments have arrived without overlaps. Returns (nil, false) if still waiting
// for remaining fragments or if the fragment is malformed/overlapping.
func (r *ipFragReassembler) ReassembleRaw(raw []byte, now time.Time) ([]byte, bool) {
	out, st := r.ReassembleRawStatus(raw, now)
	return out, st == defragComplete
}

// ReassembleRawStatus distinguishes pending legitimate fragments from RFC 5722 overlapping
// or malformed fragments so inline dataplanes can drop evasion attacks rather than failing open.
func (r *ipFragReassembler) ReassembleRawStatus(raw []byte, now time.Time) ([]byte, defragStatus) {
	if len(raw) < 20 {
		return nil, defragMalformed
	}
	switch raw[0] >> 4 {
	case 4:
		return r.reassembleIPv4(raw, now)
	case 6:
		return r.reassembleIPv6(raw, now)
	default:
		return nil, defragMalformed
	}
}

func (r *ipFragReassembler) reassembleIPv4(raw []byte, now time.Time) ([]byte, defragStatus) {
	ihl := int(raw[0]&0x0F) * 4
	if ihl < 20 || len(raw) < ihl {
		return nil, defragMalformed
	}
	totalLen := int(binary.BigEndian.Uint16(raw[2:4]))
	if totalLen < ihl || totalLen > len(raw) {
		return nil, defragMalformed
	}
	fragField := binary.BigEndian.Uint16(raw[6:8])
	moreFrags := (fragField & 0x2000) != 0
	fragOffset := int(fragField&0x1FFF) * 8
	payload := raw[ihl:totalLen]
	if len(payload) == 0 {
		return nil, defragMalformed
	}
	if moreFrags && (len(payload)%8) != 0 {
		return nil, defragMalformed
	}
	if fragOffset+len(payload) > defragMaxDatagramSize {
		return nil, defragMalformed
	}

	var key fragKey
	copy(key.src[:4], raw[12:16])
	copy(key.dst[:4], raw[16:20])
	key.id = uint32(binary.BigEndian.Uint16(raw[4:6]))
	key.proto = raw[9]
	key.isV6 = false

	var firstHdr []byte
	if fragOffset == 0 {
		firstHdr = append([]byte(nil), raw[:ihl]...)
	}
	assembled, status := r.insertPiece(key, fragOffset, payload, moreFrags, firstHdr, raw[9], 0, now)
	if status != defragComplete {
		return nil, status
	}
	if len(assembled.firstHeader) < 20 {
		return nil, defragMalformed
	}
	outLen := len(assembled.firstHeader) + len(assembled.payload)
	if outLen > 65535 {
		return nil, defragMalformed
	}
	out := make([]byte, outLen)
	copy(out, assembled.firstHeader)
	copy(out[len(assembled.firstHeader):], assembled.payload)
	binary.BigEndian.PutUint16(out[2:4], uint16(outLen))
	out[6] &= 0x40 // preserve DF only; clear MF and fragment offset
	out[7] = 0
	binary.BigEndian.PutUint16(out[10:12], computeIPv4HeaderChecksum(out[:len(assembled.firstHeader)]))
	return out, defragComplete
}

func (r *ipFragReassembler) reassembleIPv6(raw []byte, now time.Time) ([]byte, defragStatus) {
	if len(raw) < 40 {
		return nil, defragMalformed
	}
	pLen := int(binary.BigEndian.Uint16(raw[4:6]))
	if pLen == 0 || 40+pLen > len(raw) {
		return nil, defragMalformed
	}
	raw = raw[:40+pLen]

	next := raw[6]
	off := 40
	foundFrag := false
	for hops := 0; hops < 16; hops++ {
		if next == 44 {
			foundFrag = true
			break
		}
		switch next {
		case 0, 43, 60, 135:
			if len(raw) < off+2 {
				return nil, defragMalformed
			}
			hdrLen := (int(raw[off+1]) + 1) * 8
			if len(raw) < off+hdrLen {
				return nil, defragMalformed
			}
			next = raw[off]
			off += hdrLen
		case 51:
			if len(raw) < off+2 {
				return nil, defragMalformed
			}
			hdrLen := (int(raw[off+1]) + 2) * 4
			if len(raw) < off+hdrLen {
				return nil, defragMalformed
			}
			next = raw[off]
			off += hdrLen
		default:
			return nil, defragMalformed
		}
	}
	if !foundFrag || len(raw) < off+8 {
		return nil, defragMalformed
	}
	innerNext := raw[off]
	fragField := binary.BigEndian.Uint16(raw[off+2 : off+4])
	fragOffset := int(fragField>>3) * 8
	moreFrags := (fragField & 0x0001) != 0
	fragID := binary.BigEndian.Uint32(raw[off+4 : off+8])
	payload := raw[off+8:]
	if len(payload) == 0 {
		return nil, defragMalformed
	}
	if moreFrags && (len(payload)%8) != 0 {
		return nil, defragMalformed
	}
	if fragOffset+len(payload) > defragMaxDatagramSize {
		return nil, defragMalformed
	}

	// RFC 6946 atomic fragment (offset=0, M=0): strip Fragment Header directly without table state.
	if fragOffset == 0 && !moreFrags {
		if len(payload) > 65535 {
			return nil, defragMalformed
		}
		out := make([]byte, 40+len(payload))
		copy(out[:40], raw[:40])
		binary.BigEndian.PutUint16(out[4:6], uint16(len(payload)))
		out[6] = innerNext
		out[7] = raw[7]
		copy(out[40:], payload)
		return out, defragComplete
	}

	var key fragKey
	copy(key.src[:16], raw[8:24])
	copy(key.dst[:16], raw[24:40])
	key.id = fragID
	key.proto = 0 // RFC 8200: identification + src + dst uniquely identifies IPv6 fragment set
	key.isV6 = true

	var firstHdr []byte
	if fragOffset == 0 {
		firstHdr = append([]byte(nil), raw[:40]...)
	}
	assembled, status := r.insertPiece(key, fragOffset, payload, moreFrags, firstHdr, innerNext, raw[7], now)
	if status != defragComplete {
		return nil, status
	}
	if len(assembled.firstHeader) != 40 || len(assembled.payload) > 65535 {
		return nil, defragMalformed
	}
	out := make([]byte, 40+len(assembled.payload))
	copy(out[:40], assembled.firstHeader)
	binary.BigEndian.PutUint16(out[4:6], uint16(len(assembled.payload)))
	out[6] = assembled.nextHeader
	out[7] = assembled.hopLimit
	copy(out[40:], assembled.payload)
	return out, defragComplete
}

type assembledResult struct {
	firstHeader []byte
	nextHeader  uint8
	hopLimit    uint8
	payload     []byte
}

func (r *ipFragReassembler) insertPiece(
	key fragKey,
	offset int,
	payload []byte,
	moreFrags bool,
	firstHdr []byte,
	nextHdr uint8,
	hopLimit uint8,
	now time.Time,
) (assembledResult, defragStatus) {
	r.mu.Lock()
	defer r.mu.Unlock()

	asm, exists := r.flows[key]
	if exists && now.Sub(asm.seenAt) > defragTimeout {
		delete(r.flows, key)
		exists = false
	}
	if !exists {
		if len(r.flows) >= defragMaxFlows {
			// Sweep expired first; if still full, evict oldest entry.
			var oldestKey fragKey
			var oldestTime time.Time
			for k, v := range r.flows {
				if now.Sub(v.seenAt) > defragTimeout {
					delete(r.flows, k)
					continue
				}
				if oldestTime.IsZero() || v.seenAt.Before(oldestTime) {
					oldestTime = v.seenAt
					oldestKey = k
				}
			}
			if len(r.flows) >= defragMaxFlows && !oldestTime.IsZero() {
				delete(r.flows, oldestKey)
			}
		}
		asm = &fragAssembly{
			totalLen: -1,
			seenAt:   now,
		}
		r.flows[key] = asm
	}
	if len(asm.pieces) >= defragMaxFragsPerFlow {
		delete(r.flows, key)
		return assembledResult{}, defragMalformed
	}

	pieceEnd := offset + len(payload)
	// RFC 5722: reject overlapping fragments (and content-divergent duplicates) cleanly
	// to defeat fragment-overlap DPI evasion.
	for _, p := range asm.pieces {
		pEnd := p.offset + len(p.data)
		if offset == p.offset && len(payload) == len(p.data) {
			if bytes.Equal(payload, p.data) {
				// Exact byte-identical retransmission — ignore without failing.
				return assembledResult{}, defragPending
			}
			delete(r.flows, key)
			return assembledResult{}, defragMalformed
		}
		if offset < pEnd && p.offset < pieceEnd {
			delete(r.flows, key)
			return assembledResult{}, defragMalformed
		}
	}

	cp := make([]byte, len(payload))
	copy(cp, payload)
	asm.pieces = append(asm.pieces, fragPiece{offset: offset, data: cp})
	asm.seenAt = now
	if offset == 0 && len(firstHdr) > 0 {
		asm.firstHeader = firstHdr
		asm.nextHeader = nextHdr
		asm.hopLimit = hopLimit
	}
	if !moreFrags {
		if asm.totalLen >= 0 && asm.totalLen != pieceEnd {
			delete(r.flows, key)
			return assembledResult{}, defragMalformed
		}
		asm.totalLen = pieceEnd
	}
	if asm.totalLen < 0 || len(asm.firstHeader) == 0 {
		return assembledResult{}, defragPending
	}

	// Check if pieces cover [0, asm.totalLen) contiguously.
	sort.Slice(asm.pieces, func(i, j int) bool { return asm.pieces[i].offset < asm.pieces[j].offset })
	cursor := 0
	for _, p := range asm.pieces {
		if p.offset != cursor {
			return assembledResult{}, defragPending
		}
		cursor += len(p.data)
	}
	if cursor != asm.totalLen {
		return assembledResult{}, defragPending
	}

	out := make([]byte, asm.totalLen)
	for _, p := range asm.pieces {
		copy(out[p.offset:], p.data)
	}
	res := assembledResult{
		firstHeader: asm.firstHeader,
		nextHeader:  asm.nextHeader,
		hopLimit:    asm.hopLimit,
		payload:     out,
	}
	delete(r.flows, key)
	return res, defragComplete
}

// ipKeyString formats a canonical IP map key for O(1) blast-radius counting.
func ipKeyString(ip net.IP) string {
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}
