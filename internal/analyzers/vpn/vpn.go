// SPDX-License-Identifier: GPL-3.0-or-later

package vpn

import (
	"encoding/binary"

	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

// ============================================================================
// WireGuard Analyzer (UDP)
// ============================================================================

const (
	wgTypeInit   = 1
	wgTypeResp   = 2
	wgTypeCookie = 3
	wgTypeData   = 4
)

// WireGuardAnalyzer identifies WireGuard handshakes and data frames with
// sender/receiver index correlation.
type WireGuardAnalyzer struct{}

var _ pkganalyzer.UDPAnalyzer = (*WireGuardAnalyzer)(nil)

func (a *WireGuardAnalyzer) Name() string   { return "wireguard" }
func (a *WireGuardAnalyzer) ByteLimit() int { return 4096 }

func (a *WireGuardAnalyzer) NewUDPStream(ctx pkganalyzer.Context) pkganalyzer.UDPStream {
	return &wgStream{ctx: ctx}
}

type wgIndexSlot struct {
	used  bool
	index uint32
	dir   pkganalyzer.Direction
}

type wgStream struct {
	ctx     pkganalyzer.Context
	invalid int
	awgPkts int
	ring    [8]wgIndexSlot
	ringPos int
}

func (s *wgStream) recordIndex(idx uint32, dir pkganalyzer.Direction) {
	s.ring[s.ringPos] = wgIndexSlot{used: true, index: idx, dir: dir}
	s.ringPos = (s.ringPos + 1) % len(s.ring)
}

func (s *wgStream) matchesOppositeIndex(idx uint32, dir pkganalyzer.Direction) bool {
	for _, slot := range s.ring {
		if slot.used && slot.index == idx && slot.dir != dir {
			return true
		}
	}
	return false
}

// tryAmneziaWG detects AmneziaWG obfuscated WireGuard handshakes:
// clients may prepend Jc random junk UDP packets, then send an Initiation
// (>= 148B, custom 4-byte H1 magic) with a random 32-bit sender_index at [4:8],
// which the server echoes verbatim at [8:12] of its Response (>= 92B, custom H2).
func (s *wgStream) tryAmneziaWG(dir pkganalyzer.Direction, p []byte) (*protocol.PropUpdate, bool) {
	switch s.ctx.Flow.DstPort {
	case 53, 67, 68, 123, 161, 443, 500, 1701, 4500, 5353:
		return nil, true
	}
	s.awgPkts++
	if s.awgPkts > 12 {
		return nil, true
	}
	if len(p) < 92 || len(p) > 1280 {
		return nil, false
	}
	// Skip QUIC Long Header and DTLS handshakes.
	if (p[0]&0x80) != 0 && len(p) >= 6 && p[1] == 0x00 && p[2] == 0x00 && p[3] == 0x00 && p[4] == 0x01 {
		return nil, true
	}
	if dir == pkganalyzer.DirClientToServer && len(p) >= 148 {
		sender := binary.LittleEndian.Uint32(p[4:8])
		if sender != 0 && sender != 0xffffffff && sender != 0x01000000 {
			s.recordIndex(sender, dir)
		}
		return nil, false
	}
	if dir == pkganalyzer.DirServerToClient && len(p) >= 92 {
		receiver := binary.LittleEndian.Uint32(p[8:12])
		if receiver != 0 && receiver != 0xffffffff && s.matchesOppositeIndex(receiver, dir) {
			return &protocol.PropUpdate{
				Op: protocol.UpdateReplace,
				Props: protocol.Props{
					"detected":      true,
					"variant":       "amneziawg",
					"stage":         "handshake_response",
					"index_matched": true,
				},
			}, true
		}
	}
	return nil, false
}

func (s *wgStream) Feed(dir pkganalyzer.Direction, p []byte) (*protocol.PropUpdate, bool) {
	if s.ctx.Intel != nil {
		if matched, _ := s.ctx.Intel.ClassifyGameAccelerator(s.ctx.Flow.DstIP, ""); matched {
			return nil, true
		}
	}
	if len(p) < 16 || p[1] != 0 || p[2] != 0 || p[3] != 0 {
		return s.tryAmneziaWG(dir, p)
	}
	msgType := p[0]
	props := protocol.Props{"detected": true, "message_type": int(msgType)}

	switch msgType {
	case wgTypeInit:
		if len(p) != 148 {
			return s.tryAmneziaWG(dir, p)
		}
		sender := binary.LittleEndian.Uint32(p[4:8])
		s.recordIndex(sender, dir)
		props["stage"] = "handshake_initiation"
		props["sender_index"] = sender
	case wgTypeResp:
		if len(p) != 92 {
			return s.tryAmneziaWG(dir, p)
		}
		sender := binary.LittleEndian.Uint32(p[4:8])
		receiver := binary.LittleEndian.Uint32(p[8:12])
		s.recordIndex(sender, dir)
		props["stage"] = "handshake_response"
		props["index_matched"] = s.matchesOppositeIndex(receiver, dir)
	case wgTypeCookie:
		if len(p) != 64 {
			return s.tryAmneziaWG(dir, p)
		}
		props["stage"] = "cookie_reply"
	case wgTypeData:
		if len(p) < 32 || len(p)%16 != 0 {
			return s.tryAmneziaWG(dir, p)
		}
		receiver := binary.LittleEndian.Uint32(p[4:8])
		props["stage"] = "transport_data"
		props["index_matched"] = s.matchesOppositeIndex(receiver, dir)
	default:
		return s.tryAmneziaWG(dir, p)
	}

	s.invalid = 0
	// Keep listening briefly after handshake_initiation so handshake_response can confirm
	// index_matched (bounded by ByteLimit=4096); stop immediately on response/cookie/data.
	done := msgType != wgTypeInit
	return &protocol.PropUpdate{Op: protocol.UpdateReplace, Props: props}, done
}

func (s *wgStream) Close(_ bool) *protocol.PropUpdate { return nil }

// ============================================================================
// OpenVPN Analyzer (UDP & TCP)
// ============================================================================

// OpenVPNAnalyzer detects OpenVPN control handshakes over both UDP and TCP.
type OpenVPNAnalyzer struct{}

var (
	_ pkganalyzer.UDPAnalyzer = (*OpenVPNAnalyzer)(nil)
	_ pkganalyzer.TCPAnalyzer = (*OpenVPNAnalyzer)(nil)
)

func (a *OpenVPNAnalyzer) Name() string   { return "openvpn" }
func (a *OpenVPNAnalyzer) ByteLimit() int { return 8192 }

func (a *OpenVPNAnalyzer) NewUDPStream(ctx pkganalyzer.Context) pkganalyzer.UDPStream {
	return &ovpnUDPStream{ctx: ctx}
}

func (a *OpenVPNAnalyzer) NewTCPStream(ctx pkganalyzer.Context) pkganalyzer.TCPStream {
	return &ovpnTCPStream{ctx: ctx}
}

func isOpenVPNClientReset(op byte) bool {
	return op == 1 || op == 7 || op == 10 // P_CONTROL_HARD_RESET_CLIENT_V1/V2/V3
}

func isOpenVPNServerReset(op byte) bool {
	return op == 2 || op == 8 // P_CONTROL_HARD_RESET_SERVER_V1/V2
}

func isOpenVPNValidOpcode(op byte) bool {
	return op >= 1 && op <= 11
}

type ovpnUDPStream struct {
	ctx        pkganalyzer.Context
	sawCReset  bool
	sawSReset  bool
	pkts       int
	confirmed  bool
}

func (s *ovpnUDPStream) Feed(dir pkganalyzer.Direction, p []byte) (*protocol.PropUpdate, bool) {
	if s.ctx.Intel != nil {
		if matched, _ := s.ctx.Intel.ClassifyGameAccelerator(s.ctx.Flow.DstIP, ""); matched {
			return nil, true
		}
	}
	// OpenVPN UDP initial HARD_RESET control packets are compact (14..128 bytes)
	// and always start with key_id == 0 (low 3 bits of byte 0).
	if len(p) < 14 || len(p) > 128 {
		return nil, true
	}
	if s.ctx.Flow.DstPort == 443 && len(p) > 100 {
		return nil, true
	}
	op := p[0] >> 3
	keyID := p[0] & 0x07
	if !isOpenVPNValidOpcode(op) {
		return nil, true
	}
	s.pkts++
	if dir == pkganalyzer.DirClientToServer && isOpenVPNClientReset(op) && keyID == 0 {
		s.sawCReset = true
	} else if dir == pkganalyzer.DirServerToClient && s.sawCReset && isOpenVPNServerReset(op) && keyID == 0 {
		s.sawSReset = true
		s.confirmed = true
	} else if !s.sawCReset {
		return nil, true
	}

	if s.confirmed {
		return &protocol.PropUpdate{
			Op: protocol.UpdateReplace,
			Props: protocol.Props{
				"detected": true,
				"proto":    "udp",
				"opcode":   int(op),
				"packets":  s.pkts,
			},
		}, true
	}
	return nil, s.pkts >= 12
}

func (s *ovpnUDPStream) Close(_ bool) *protocol.PropUpdate { return nil }

type ovpnTCPStream struct {
	ctx       pkganalyzer.Context
	sawCReset bool
	bufC      []byte
	bufS      []byte
}

func (s *ovpnTCPStream) Feed(dir pkganalyzer.Direction, _, _ bool, skip int, data []byte) (*protocol.PropUpdate, bool) {
	if skip != 0 || len(data) == 0 {
		return nil, skip != 0
	}
	if dir == pkganalyzer.DirClientToServer {
		if len(s.bufC)+len(data) > 4096 {
			return nil, true
		}
		s.bufC = append(s.bufC, data...)
		if len(s.bufC) < 3 {
			return nil, false
		}
		pktLen := int(binary.BigEndian.Uint16(s.bufC[0:2]))
		op := s.bufC[2] >> 3
		if pktLen < 14 || pktLen > 2048 || !isOpenVPNClientReset(op) {
			return nil, true
		}
		s.sawCReset = true
		return nil, false
	}

	if !s.sawCReset {
		return nil, true
	}
	if len(s.bufS)+len(data) > 4096 {
		return nil, true
	}
	s.bufS = append(s.bufS, data...)
	if len(s.bufS) < 3 {
		return nil, false
	}
	pktLen := int(binary.BigEndian.Uint16(s.bufS[0:2]))
	op := s.bufS[2] >> 3
	if pktLen < 14 || pktLen > 2048 || !isOpenVPNServerReset(op) {
		return nil, true
	}
	return &protocol.PropUpdate{
		Op: protocol.UpdateReplace,
		Props: protocol.Props{
			"detected": true,
			"proto":    "tcp",
			"opcode":   int(op),
		},
	}, true
}

func (s *ovpnTCPStream) Close(_ bool) *protocol.PropUpdate {
	s.bufC = nil
	s.bufS = nil
	return nil
}

// ============================================================================
// IPsec / L2TP / PPTP Analyzer (UDP & TCP)
// ============================================================================

// IPsecAnalyzer detects IKEv1/IKEv2 (UDP 500 & NAT-T 4500), L2TP (UDP 1701), and PPTP (TCP 1723).
type IPsecAnalyzer struct{}

var (
	_ pkganalyzer.UDPAnalyzer = (*IPsecAnalyzer)(nil)
	_ pkganalyzer.TCPAnalyzer = (*IPsecAnalyzer)(nil)
)

func (a *IPsecAnalyzer) Name() string   { return "ipsec" }
func (a *IPsecAnalyzer) ByteLimit() int { return 2048 }

func (a *IPsecAnalyzer) NewUDPStream(ctx pkganalyzer.Context) pkganalyzer.UDPStream {
	return &ipsecUDPStream{ctx: ctx}
}

func (a *IPsecAnalyzer) NewTCPStream(ctx pkganalyzer.Context) pkganalyzer.TCPStream {
	return &pptpTCPStream{ctx: ctx}
}

type ipsecUDPStream struct {
	ctx pkganalyzer.Context
}

func (s *ipsecUDPStream) Feed(_ pkganalyzer.Direction, p []byte) (*protocol.PropUpdate, bool) {
	// L2TPv2/v3 over UDP 1701: control bit + version 2 or 3.
	if s.ctx.Flow.DstPort == 1701 && len(p) >= 12 {
		ver := p[1] & 0x0F
		if (p[0]&0x80) != 0 && (ver == 2 || ver == 3) {
			return &protocol.PropUpdate{
				Op:    protocol.UpdateReplace,
				Props: protocol.Props{"detected": true, "subtype": "l2tp", "version": int(ver)},
			}, true
		}
	}

	// IKEv1 / IKEv2 (direct UDP 500 or NAT-T UDP 4500 with 4-byte zero Non-ESP marker).
	buf := p
	natT := false
	if len(buf) >= 32 && buf[0] == 0 && buf[1] == 0 && buf[2] == 0 && buf[3] == 0 {
		buf = buf[4:]
		natT = true
	}
	if len(buf) >= 28 {
		// IKE header: 8B initiator SPI (non-zero), 8B responder SPI, 1B next payload, 1B version, 1B exchange type, 1B flags, 4B msgID, 4B length.
		majVer := buf[17] >> 4
		minVer := buf[17] & 0x0F
		exch := buf[18]
		ikeLen := binary.BigEndian.Uint32(buf[24:28])
		nonZeroSPI := binary.BigEndian.Uint64(buf[0:8]) != 0
		if nonZeroSPI && int(ikeLen) == len(buf) && ((majVer == 1 && minVer == 0 && (exch == 2 || exch == 4)) || (majVer == 2 && minVer == 0 && (exch == 34 || exch == 35))) {
			return &protocol.PropUpdate{
				Op: protocol.UpdateReplace,
				Props: protocol.Props{
					"detected": true,
					"subtype":  "ike",
					"version":  int(majVer),
					"nat_t":    natT,
				},
			}, true
		}
	}
	return nil, true
}

func (s *ipsecUDPStream) Close(_ bool) *protocol.PropUpdate { return nil }

type pptpTCPStream struct {
	ctx pkganalyzer.Context
	buf []byte
}

func (s *pptpTCPStream) Feed(dir pkganalyzer.Direction, _, _ bool, skip int, data []byte) (*protocol.PropUpdate, bool) {
	if skip != 0 {
		return nil, true
	}
	if dir != pkganalyzer.DirClientToServer || len(data) == 0 {
		return nil, false
	}
	s.buf = append(s.buf, data...)
	if len(s.buf) < 12 {
		return nil, false
	}
	// PPTP Control Connection (RFC 2637): valid length (12..1024), Magic Cookie 0x1A2B3C4D
	// at bytes 4..8, and either standard PPTP port 1723 or strict Control Message Type == 1 & CtrlType 1..15.
	msgLen := binary.BigEndian.Uint16(s.buf[0:2])
	msgType := binary.BigEndian.Uint16(s.buf[2:4])
	ctrlType := binary.BigEndian.Uint16(s.buf[8:10])
	if binary.BigEndian.Uint32(s.buf[4:8]) == 0x1a2b3c4d &&
		msgLen >= 12 && msgLen <= 1024 &&
		(s.ctx.Flow.DstPort == 1723 || (msgType == 1 && ctrlType >= 1 && ctrlType <= 15)) {
		s.buf = nil
		return &protocol.PropUpdate{
			Op:    protocol.UpdateReplace,
			Props: protocol.Props{"detected": true, "subtype": "pptp"},
		}, true
	}
	s.buf = nil
	return nil, true
}

func (s *pptpTCPStream) Close(_ bool) *protocol.PropUpdate {
	s.buf = nil
	return nil
}
