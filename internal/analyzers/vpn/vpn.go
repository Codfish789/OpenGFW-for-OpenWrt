// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package vpn

import (
	"encoding/binary"
	"net"
	"net/netip"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/fet"
	tlsanalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/tls"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

// Official Cloudflare WARP / MASQUE endpoint prefixes (IPv4 & IPv6).
var cloudflareWARPPrefixes = []netip.Prefix{
	netip.MustParsePrefix("162.159.192.0/24"),
	netip.MustParsePrefix("162.159.193.0/24"),
	netip.MustParsePrefix("162.159.195.0/24"),
	netip.MustParsePrefix("188.114.96.0/22"),
	netip.MustParsePrefix("2606:4700:d0::/48"),
	netip.MustParsePrefix("2606:4700:d1::/48"),
}

func isCloudflareWARPIP(ip net.IP) bool {
	if len(ip) == 0 {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	for _, p := range cloudflareWARPPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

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
func (a *WireGuardAnalyzer) ByteLimit() int { return 32768 }

func (a *WireGuardAnalyzer) NewUDPStream(ctx pkganalyzer.Context) pkganalyzer.UDPStream {
	return &wgStream{ctx: ctx}
}

type wgIndexSlot struct {
	used  bool
	index uint32
	dir   pkganalyzer.Direction
}

type wgDataTrack struct {
	seen     bool
	isWARP   bool
	reserved [3]byte
	recvIdx  uint32
	lastCtr  uint64
	count    int
}

type wgStream struct {
	ctx           pkganalyzer.Context
	invalid       int
	awgPkts       int
	ring          [24]wgIndexSlot
	ringPos       int
	exemptTracker fet.UDPExemptTracker
	// Per-direction mid-stream WireGuard / Cloudflare WARP transport data validation:
	// independent C2S/S2C receiver_index and monotonic 8-byte LE counter tracking.
	dataTrack [2]wgDataTrack
	// Bidirectional handshake & Tailscale Disco confirmation tracking.
	initSeen        bool
	discoClientSeen bool
	discoClientKey  [32]byte
	// Cloudflare WARP initiation tracking (non-zero 3-byte client routing ID in p[1:4]).
	warpInitSeen   bool
	warpInitSender uint32
	warpInitRes    [3]byte
}

func (s *wgStream) recordIndex(idx uint32, dir pkganalyzer.Direction) {
	if idx == 0 || idx == 0xffffffff || idx == 0x01000000 {
		return
	}
	s.ring[s.ringPos] = wgIndexSlot{used: true, index: idx, dir: dir}
	s.ringPos = (s.ringPos + 1) % len(s.ring)
}

func (s *wgStream) matchesOppositeIndex(idx uint32, dir pkganalyzer.Direction) bool {
	if idx == 0 || idx == 0xffffffff || idx == 0x01000000 {
		return false
	}
	for _, slot := range s.ring {
		if slot.used && slot.index == idx && slot.dir != dir {
			return true
		}
	}
	return false
}

// isTailscaleDisco reports whether p begins with the deterministic 6-byte
// Tailscale Disco control magic ("TS💬" = 54 53 f0 9f 92 ac) plus a 32-byte sender key.
func isTailscaleDisco(p []byte) bool {
	return len(p) >= 38 &&
		p[0] == 0x54 && p[1] == 0x53 &&
		p[2] == 0xf0 && p[3] == 0x9f &&
		p[4] == 0x92 && p[5] == 0xac
}

// tryCloudflareWARP detects Cloudflare WARP WireGuard handshakes and mid-stream
// transport data carrying a non-zero 3-byte client routing ID in header bytes [1:4].
// Restricted to official Cloudflare WARP CIDRs so arbitrary proxy VPS endpoints cannot
// spoof WARP to obtain category-vpn allow exemptions.
func (s *wgStream) tryCloudflareWARP(dir pkganalyzer.Direction, p []byte) (upd *protocol.PropUpdate, done bool, handled bool) {
	if !isCloudflareWARPIP(s.ctx.Flow.DstIP) {
		return nil, false, false
	}
	if len(p) < 32 {
		return nil, false, false
	}
	if p[1] == 0 && p[2] == 0 && p[3] == 0 {
		return nil, false, false
	}
	switch p[0] {
	case wgTypeInit:
		if dir == pkganalyzer.DirClientToServer && len(p) == 148 {
			sender := binary.LittleEndian.Uint32(p[4:8])
			if sender != 0 && sender != 0xffffffff {
				s.warpInitSeen = true
				s.warpInitSender = sender
				s.warpInitRes = [3]byte{p[1], p[2], p[3]}
				s.recordIndex(sender, dir)
				return nil, false, true
			}
		}
	case wgTypeResp:
		if dir == pkganalyzer.DirServerToClient && len(p) == 92 && s.warpInitSeen {
			receiver := binary.LittleEndian.Uint32(p[8:12])
			if receiver == s.warpInitSender {
				return &protocol.PropUpdate{
					Op: protocol.UpdateReplace,
					Props: protocol.Props{
						"detected":      true,
						"confirmed":     true,
						"variant":       "cloudflare_warp",
						"message_type":  wgTypeResp,
						"stage":         "handshake_response",
						"index_matched": true,
					},
				}, true, true
			}
		}
	case wgTypeData:
		if len(p) >= 32 && len(p)%16 == 0 {
			recv := binary.LittleEndian.Uint32(p[4:8])
			ctr := binary.LittleEndian.Uint64(p[8:16])
			res := [3]byte{p[1], p[2], p[3]}
			if recv != 0 && recv != 0xffffffff {
				dIdx := 0
				if dir == pkganalyzer.DirServerToClient {
					dIdx = 1
				}
				dt := &s.dataTrack[dIdx]
				if !dt.seen {
					dt.seen = true
					dt.isWARP = true
					dt.reserved = res
					dt.recvIdx = recv
					dt.lastCtr = ctr
					dt.count = 1
					return nil, false, true
				}
				if dt.isWARP && dt.reserved == res && dt.recvIdx == recv && ctr > dt.lastCtr && ctr-dt.lastCtr <= 256 {
					dt.lastCtr = ctr
					dt.count++
					if dt.count >= 3 {
						return &protocol.PropUpdate{
							Op: protocol.UpdateReplace,
							Props: protocol.Props{
								"detected":     true,
								"confirmed":    true,
								"variant":      "cloudflare_warp",
								"message_type": wgTypeData,
								"stage":        "transport_data",
							},
						}, true, true
					}
					return nil, false, true
				}
			}
		}
	}
	return nil, false, false
}

// tryAmneziaWG detects AmneziaWG (1.0/1.5/2.0) obfuscated WireGuard handshakes:
// clients may prepend Jc random junk UDP packets, then send an Initiation with
// S1 random prefix bytes (0..150B) + 148B WG Initiation (custom 4-byte H1 magic) carrying
// a 32-bit sender_index at [S1+4 : S1+8], which the server echoes verbatim at
// [S2+8 : S2+12] of its Response (S2 random prefix bytes 0..150B + 92B WG Response, custom H2).
func (s *wgStream) tryAmneziaWG(dir pkganalyzer.Direction, p []byte) (*protocol.PropUpdate, bool) {
	switch s.ctx.Flow.DstPort {
	case 53, 67, 68, 123, 161, 443, 500, 1701, 4500, 5353:
		return nil, true
	}
	s.awgPkts++
	if s.awgPkts > 32 {
		return nil, true
	}
	// Skip confirmed RTP/SRTP/RTCP media streams & BitTorrent uTP so high-entropy video/P2P packets
	// NEVER collide with AmneziaWG sender/receiver index matching.
	// Note: do NOT skip single packets on IsLikelyRTPOrRTCP alone (13.1% random collision with S1/S2
	// random prefixes); rely on multi-packet exemptTracker confirmation plus SSRC offset guard below.
	if _, exempt := s.exemptTracker.TrackDir(dir, p); exempt {
		return nil, true
	}
	if fet.IsBitTorrentUTP(p) {
		return nil, false
	}
	// AmneziaWG 1.0/1.5/2.0 handshake padding S1/S2 can exceed 150B (up to 512B covered here:
	// init <= 660B, resp <= 604B), and real Noise_IKpsk2 + random prefix payloads exhibit high
	// empirical Shannon entropy (>= 5.2 bits/byte even on 92B responses).
	if len(p) < 92 || len(p) > 148+512 {
		return nil, false
	}
	if tlsanalyzer.ShannonEntropy(p) < 5.2 {
		return nil, false
	}
	// Ignore QUIC Long Header (RFC 9000 v1 / v2), DTLS, STUN/TURN packets without permanently
	// closing the stream on a single client decoy datagram.
	if (p[0]&0x80) != 0 && len(p) >= 6 &&
		((p[1] == 0x00 && p[2] == 0x00 && p[3] == 0x00 && p[4] == 0x01) ||
			(p[1] == 0x6b && p[2] == 0x33 && p[3] == 0x43 && p[4] == 0xcf)) {
		return nil, dir == pkganalyzer.DirServerToClient
	}
	if p[0] >= 0x14 && p[0] <= 0x17 && p[1] == 0xfe && (p[2] == 0xff || p[2] == 0xfd) {
		return nil, dir == pkganalyzer.DirServerToClient // DTLS
	}
	if len(p) >= 20 && p[4] == 0x21 && p[5] == 0x12 && p[6] == 0xa4 && p[7] == 0x42 {
		return nil, dir == pkganalyzer.DirServerToClient // STUN / TURN
	}
	if dir == pkganalyzer.DirClientToServer && len(p) >= 148 && len(p) <= 148+512 {
		s1 := len(p) - 148
		// Record exact AmneziaWG S1-prefixed sender_index (offset S1+4).
		s.recordIndex(binary.LittleEndian.Uint32(p[s1+4:s1+8]), dir)
		// Also record offset 4 when S1 > 0 to support H1-only / trailing-pad variants.
		if s1 > 0 {
			s.recordIndex(binary.LittleEndian.Uint32(p[4:8]), dir)
		}
		return nil, false
	}
	if dir == pkganalyzer.DirServerToClient && len(p) >= 92 && len(p) <= 92+512 {
		s2 := len(p) - 92
		isRTPLike := fet.IsLikelyRTPOrRTCP(p)
		receiverAtS2 := binary.LittleEndian.Uint32(p[s2+8 : s2+12])
		matched := false
		// Avoid matching the RTP SSRC field at offset 8..12 when s2==0 on an RTP-like packet.
		if !(s2 == 0 && isRTPLike) {
			matched = s.matchesOppositeIndex(receiverAtS2, dir)
		}
		if !matched && s2 > 0 && !isRTPLike {
			matched = s.matchesOppositeIndex(binary.LittleEndian.Uint32(p[8:12]), dir)
		}
		if matched {
			return &protocol.PropUpdate{
				Op: protocol.UpdateReplace,
				Props: protocol.Props{
					"detected":      true,
					"variant":       "amneziawg",
					"stage":         "handshake_response",
					"index_matched": true,
					"s2_padding":    s2,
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
	if isTailscaleDisco(p) {
		// Require bidirectional Tailscale Disco exchange (client + server with distinct
		// 32-byte node public keys) so a single forged client decoy packet cannot hijack
		// category-vpn allow exemptions.
		if dir == pkganalyzer.DirClientToServer {
			s.discoClientSeen = true
			copy(s.discoClientKey[:], p[6:38])
			return nil, false
		}
		if dir == pkganalyzer.DirServerToClient && s.discoClientSeen {
			var srvKey [32]byte
			copy(srvKey[:], p[6:38])
			if srvKey != s.discoClientKey {
				return &protocol.PropUpdate{
					Op: protocol.UpdateReplace,
					Props: protocol.Props{
						"detected":      true,
						"confirmed":     true,
						"bidirectional": true,
						"variant":       "tailscale_disco",
						"stage":         "disco_control",
					},
				}, true
			}
		}
		return nil, false
	}
	if len(p) < 16 {
		return s.tryAmneziaWG(dir, p)
	}
	// Check Cloudflare WARP (non-zero 3-byte client routing ID in reserved bytes [1:4])
	// and also handle WARP server responses whose reserved bytes are zeroed.
	if p[1] != 0 || p[2] != 0 || p[3] != 0 {
		if upd, done, handled := s.tryCloudflareWARP(dir, p); handled {
			return upd, done
		}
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
		s.initSeen = true
		s.recordIndex(sender, dir)
		props["stage"] = "handshake_initiation"
		props["sender_index"] = sender
		props["confirmed"] = false
	case wgTypeResp:
		if len(p) != 92 {
			return s.tryAmneziaWG(dir, p)
		}
		sender := binary.LittleEndian.Uint32(p[4:8])
		receiver := binary.LittleEndian.Uint32(p[8:12])
		s.recordIndex(sender, dir)
		props["stage"] = "handshake_response"
		if s.warpInitSeen && receiver == s.warpInitSender && isCloudflareWARPIP(s.ctx.Flow.DstIP) {
			props["variant"] = "cloudflare_warp"
			props["index_matched"] = true
			props["confirmed"] = true
		} else {
			idxMatched := s.matchesOppositeIndex(receiver, dir)
			if !idxMatched && dir == pkganalyzer.DirClientToServer {
				return s.tryAmneziaWG(dir, p)
			}
			props["index_matched"] = idxMatched
			props["confirmed"] = idxMatched
		}
	case wgTypeCookie:
		if len(p) != 64 || dir != pkganalyzer.DirServerToClient || !s.initSeen {
			return s.tryAmneziaWG(dir, p)
		}
		props["stage"] = "cookie_reply"
		props["confirmed"] = true
	case wgTypeData:
		if len(p) < 32 || len(p)%16 != 0 {
			return s.tryAmneziaWG(dir, p)
		}
		receiver := binary.LittleEndian.Uint32(p[4:8])
		ctr := binary.LittleEndian.Uint64(p[8:16])
		matched := s.matchesOppositeIndex(receiver, dir)
		confirmed := matched
		if !matched {
			// Per-direction mid-stream WireGuard transport data without prior handshake:
			// require >=2 packets per direction with identical receiver_index and strictly
			// monotonic 8-byte LE counter; require BOTH directions for confirmed=true.
			dIdx := 0
			if dir == pkganalyzer.DirServerToClient {
				dIdx = 1
			}
			dt := &s.dataTrack[dIdx]
			if !dt.seen || dt.isWARP || dt.recvIdx != receiver {
				dt.seen = true
				dt.isWARP = false
				dt.recvIdx = receiver
				dt.lastCtr = ctr
				dt.count = 1
				return nil, false
			}
			if ctr > dt.lastCtr && ctr-dt.lastCtr <= 1024 {
				dt.lastCtr = ctr
				dt.count++
			} else {
				return s.tryAmneziaWG(dir, p)
			}
			if dt.count < 2 {
				return nil, false
			}
			confirmed = s.dataTrack[0].count >= 2 && s.dataTrack[1].count >= 2
		}
		props["stage"] = "transport_data"
		props["index_matched"] = matched
		props["confirmed"] = confirmed
	default:
		return s.tryAmneziaWG(dir, p)
	}

	s.invalid = 0
	// Keep listening after unilateral handshake_initiation or unidirectional mid-stream data
	// so bidirectional server confirmation can set confirmed=true.
	done := msgType != wgTypeInit && !(msgType == wgTypeData && !props.Bool("confirmed"))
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
	cOp        byte
	cSessionID [8]byte
	cNonZeroID bool
	sawSReset  bool
	pkts       int
	confirmed  bool
}

func isNonZero8(b []byte) bool {
	if len(b) < 8 {
		return false
	}
	return binary.BigEndian.Uint64(b[:8]) != 0
}

func (s *ovpnUDPStream) Feed(dir pkganalyzer.Direction, p []byte) (*protocol.PropUpdate, bool) {
	if s.ctx.Intel != nil {
		if matched, _ := s.ctx.Intel.ClassifyGameAccelerator(s.ctx.Flow.DstIP, ""); matched {
			return nil, true
		}
	}
	if len(p) < 14 || len(p) > 1400 {
		return nil, true
	}
	op := p[0] >> 3
	keyID := p[0] & 0x07
	if !isOpenVPNValidOpcode(op) {
		return nil, true
	}
	s.pkts++
	if dir == pkganalyzer.DirClientToServer && isOpenVPNClientReset(op) && keyID == 0 {
		if op == 10 {
			// P_CONTROL_HARD_RESET_CLIENT_V3 (OpenVPN tls-crypt-v2):
			// carries a Wrapped Client Key (WKC) + 2-byte trailing WKC length,
			// so packets range from ~120B up to 1400B.
			if len(p) < 54 || !isNonZero8(p[1:9]) {
				return nil, true
			}
			if s.ctx.Flow.DstPort == 443 {
				wkcLen := int(binary.BigEndian.Uint16(p[len(p)-2:]))
				if wkcLen < 64 || wkcLen > len(p)-50 {
					return nil, true
				}
			}
		} else {
			// Classic V1/V2, tls-auth, and tls-crypt v1 HARD_RESET packets are compact (14..128B).
			if len(p) > 128 || (s.ctx.Flow.DstPort == 443 && len(p) > 100) {
				return nil, true
			}
		}
		s.sawCReset = true
		s.cOp = op
		copy(s.cSessionID[:], p[1:9])
		s.cNonZeroID = isNonZero8(p[1:9])
	} else if dir == pkganalyzer.DirServerToClient && s.sawCReset && isOpenVPNServerReset(op) && keyID == 0 {
		// Server HARD_RESET never carries a WKC and stays compact (14..140B).
		if len(p) > 140 {
			return nil, true
		}
		if s.cOp == 10 {
			// tls-crypt-v2 server reply is always P_CONTROL_HARD_RESET_SERVER_V2 (op=8)
			// with its own non-zero 8-byte session_id distinct from the client's.
			if op != 8 || len(p) < 26 || !isNonZero8(p[1:9]) {
				return nil, true
			}
			var sID [8]byte
			copy(sID[:], p[1:9])
			if sID == s.cSessionID {
				return nil, true
			}
		} else if len(p) > 128 {
			return nil, true
		}
		s.sawSReset = true
		s.confirmed = true
	} else if !s.sawCReset {
		return nil, true
	}

	if s.confirmed {
		props := protocol.Props{
			"detected": true,
			"proto":    "udp",
			"opcode":   int(op),
			"packets":  s.pkts,
		}
		if s.cOp == 10 {
			props["tls_crypt_v2"] = true
		}
		return &protocol.PropUpdate{
			Op:    protocol.UpdateReplace,
			Props: props,
		}, true
	}
	return nil, s.pkts >= 12
}

func (s *ovpnUDPStream) Close(_ bool) *protocol.PropUpdate { return nil }

type ovpnTCPStream struct {
	ctx       pkganalyzer.Context
	sawCReset bool
	cOp       byte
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
		keyID := s.bufC[2] & 0x07
		if pktLen < 14 || pktLen > 2048 || keyID != 0 || !isOpenVPNClientReset(op) {
			return nil, true
		}
		if op != 10 && pktLen > 160 {
			return nil, true
		}
		if len(s.bufC) < 16 {
			return nil, false
		}
		if op == 10 && !isNonZero8(s.bufC[3:11]) {
			return nil, true
		}
		s.sawCReset = true
		s.cOp = op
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
	keyID := s.bufS[2] & 0x07
	if pktLen < 14 || pktLen > 256 || keyID != 0 || !isOpenVPNServerReset(op) {
		return nil, true
	}
	if len(s.bufS) < 16 {
		return nil, false
	}
	if s.cOp == 10 && (op != 8 || !isNonZero8(s.bufS[3:11])) {
		return nil, true
	}
	props := protocol.Props{
		"detected": true,
		"proto":    "tcp",
		"opcode":   int(op),
	}
	if s.cOp == 10 {
		props["tls_crypt_v2"] = true
	}
	return &protocol.PropUpdate{
		Op:    protocol.UpdateReplace,
		Props: props,
	}, true
}

func (s *ovpnTCPStream) Close(_ bool) *protocol.PropUpdate {
	s.bufC = nil
	s.bufS = nil
	return nil
}

// ============================================================================
// IPsec / L2TP / PPTP / ZeroTier Analyzer (UDP & TCP)
// ============================================================================

// IPsecAnalyzer detects IKEv1/IKEv2 (UDP 500 & NAT-T 4500), L2TP (UDP 1701),
// ZeroTier VL1 (UDP 9993 / P2P bidirectional 40-bit node address swap), and PPTP (TCP 1723).
type IPsecAnalyzer struct{}

var (
	_ pkganalyzer.UDPAnalyzer = (*IPsecAnalyzer)(nil)
	_ pkganalyzer.TCPAnalyzer = (*IPsecAnalyzer)(nil)
)

func (a *IPsecAnalyzer) Name() string   { return "ipsec" }
func (a *IPsecAnalyzer) ByteLimit() int { return 4096 }

func (a *IPsecAnalyzer) NewUDPStream(ctx pkganalyzer.Context) pkganalyzer.UDPStream {
	return &ipsecUDPStream{ctx: ctx}
}

func (a *IPsecAnalyzer) NewTCPStream(ctx pkganalyzer.Context) pkganalyzer.TCPStream {
	return &pptpTCPStream{ctx: ctx}
}

type ipsecUDPStream struct {
	ctx            pkganalyzer.Context
	keepalives     int
	l2tpClientSeen bool
	ikeClientSeen  bool
	ikeInitSPI     uint64
	ztPkts         int
	ztSeen         bool
	ztCDst         [5]byte
	ztCSrc         [5]byte
}

func isZero5(b [5]byte) bool {
	return b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0 && b[4] == 0
}

func (s *ipsecUDPStream) Feed(dir pkganalyzer.Direction, p []byte) (*protocol.PropUpdate, bool) {
	// Skip RFC 3948 1-byte NAT-T keepalive packets (0xFF) instead of aborting early.
	if len(p) == 1 && p[0] == 0xFF {
		s.keepalives++
		return nil, s.keepalives > 4
	}

	// L2TPv2/v3 over UDP 1701: require bidirectional client+server control messages
	// so a single forged client packet cannot trigger category-vpn allow exemptions.
	if s.ctx.Flow.DstPort == 1701 && len(p) >= 12 {
		ver := p[1] & 0x0F
		if (p[0]&0x80) != 0 && (ver == 2 || ver == 3) {
			lengthOK := true
			if (p[0] & 0x40) != 0 {
				lengthOK = int(binary.BigEndian.Uint16(p[2:4])) == len(p)
			}
			if lengthOK {
				if dir == pkganalyzer.DirClientToServer {
					s.l2tpClientSeen = true
					return nil, false
				}
				if dir == pkganalyzer.DirServerToClient && s.l2tpClientSeen {
					return &protocol.PropUpdate{
						Op: protocol.UpdateReplace,
						Props: protocol.Props{
							"detected":      true,
							"confirmed":     true,
							"bidirectional": true,
							"subtype":       "l2tp",
							"version":       int(ver),
						},
					}, true
				}
			}
		}
	}

	// IKEv1 / IKEv2 (direct UDP 500 or NAT-T UDP 4500 with 4-byte zero Non-ESP marker).
	// Require bidirectional Initiator SPI echo from server with non-zero Responder SPI.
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
		initSPI := binary.BigEndian.Uint64(buf[0:8])
		respSPI := binary.BigEndian.Uint64(buf[8:16])
		validIKE := initSPI != 0 && int(ikeLen) == len(buf) &&
			((majVer == 1 && minVer == 0 && (exch == 2 || exch == 4)) ||
				(majVer == 2 && minVer == 0 && (exch == 34 || exch == 35)))
		if validIKE {
			if dir == pkganalyzer.DirClientToServer {
				s.ikeClientSeen = true
				s.ikeInitSPI = initSPI
				return nil, false
			}
			if dir == pkganalyzer.DirServerToClient && s.ikeClientSeen && initSPI == s.ikeInitSPI && respSPI != 0 {
				return &protocol.PropUpdate{
					Op: protocol.UpdateReplace,
					Props: protocol.Props{
						"detected":      true,
						"confirmed":     true,
						"bidirectional": true,
						"subtype":       "ike",
						"version":       int(majVer),
						"nat_t":         natT,
					},
				}, true
			}
		}
	}

	// ZeroTier VL1 deterministic bidirectional 40-bit node address swap (80-bit exact match).
	// Header: [0:8] PacketID/IV, [8:13] DstAddr (5B), [13:18] SrcAddr (5B), [18] flags/cipher/hops (3-bit hops).
	switch s.ctx.Flow.DstPort {
	case 53, 67, 68, 123, 161, 443, 500, 1701, 4500, 5353:
		return nil, true
	}
	s.ztPkts++
	if s.ztPkts > 6 || len(p) < 28 || len(p) > 1500 {
		return nil, s.ztPkts > 6
	}
	var dstAddr, srcAddr [5]byte
	copy(dstAddr[:], p[8:13])
	copy(srcAddr[:], p[13:18])
	if isZero5(dstAddr) || isZero5(srcAddr) || dstAddr == srcAddr {
		return nil, s.ztPkts >= 6
	}
	if dir == pkganalyzer.DirClientToServer && !s.ztSeen {
		s.ztSeen = true
		s.ztCDst = dstAddr
		s.ztCSrc = srcAddr
		return nil, false
	}
	if dir == pkganalyzer.DirServerToClient && s.ztSeen && dstAddr == s.ztCSrc && srcAddr == s.ztCDst {
		return &protocol.PropUpdate{
			Op: protocol.UpdateReplace,
			Props: protocol.Props{
				"detected": true,
				"subtype":  "zerotier",
			},
		}, true
	}
	return nil, s.ztPkts >= 6
}

func (s *ipsecUDPStream) Close(_ bool) *protocol.PropUpdate { return nil }

type pptpTCPStream struct {
	ctx        pkganalyzer.Context
	buf        []byte
	sBuf       []byte
	clientSeen bool
}

func (s *pptpTCPStream) Feed(dir pkganalyzer.Direction, _, _ bool, skip int, data []byte) (*protocol.PropUpdate, bool) {
	if skip != 0 {
		return nil, true
	}
	if len(data) == 0 {
		return nil, false
	}
	if !s.clientSeen {
		if dir != pkganalyzer.DirClientToServer {
			return nil, false
		}
		if len(s.buf)+len(data) > 1024 {
			s.buf = nil
			return nil, true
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
			s.clientSeen = true
			s.buf = nil
			return nil, false
		}
		s.buf = nil
		return nil, true
	}

	// Wait for bidirectional server PPTP Start-Control-Connection-Reply carrying magic 0x1A2B3C4D.
	if dir != pkganalyzer.DirServerToClient {
		return nil, false
	}
	if len(s.sBuf)+len(data) > 1024 {
		s.sBuf = nil
		return nil, true
	}
	s.sBuf = append(s.sBuf, data...)
	if len(s.sBuf) < 12 {
		return nil, false
	}
	msgLen := binary.BigEndian.Uint16(s.sBuf[0:2])
	msgType := binary.BigEndian.Uint16(s.sBuf[2:4])
	ctrlType := binary.BigEndian.Uint16(s.sBuf[8:10])
	if binary.BigEndian.Uint32(s.sBuf[4:8]) == 0x1a2b3c4d &&
		msgLen >= 12 && msgLen <= 1024 &&
		(s.ctx.Flow.DstPort == 1723 || (msgType == 1 && ctrlType >= 1 && ctrlType <= 15)) {
		s.sBuf = nil
		return &protocol.PropUpdate{
			Op:    protocol.UpdateReplace,
			Props: protocol.Props{"detected": true, "confirmed": true, "bidirectional": true, "subtype": "pptp"},
		}, true
	}
	s.sBuf = nil
	return nil, true
}

func (s *pptpTCPStream) Close(_ bool) *protocol.PropUpdate {
	s.buf = nil
	s.sBuf = nil
	return nil
}
