// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package reality

import (
	"encoding/binary"
	"strings"
	"time"

	tlsanalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/tls"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

const (
	maxBuffer           = 16384
	scoreDetectedThresh = 70
	scoreSuspectThresh  = 45
	highSessionEntropy  = 3.8 // 32-byte random/encrypted SessionID typically >= 4.2 bits/byte
	extCompressCert     = 0x001b
	extPreSharedKey     = 0x0029
)

// knownBigTechCertSuffixes lists high-profile domains frequently borrowed by VLESS+REALITY
// whose real production TLS 1.3 full handshakes ALWAYS transmit a multi-certificate CA chain
// (>= 1,800B), whereas REALITY's forged temporary Ed25519 certificate flight is only 180..820B.
var knownBigTechCertSuffixes = []string{
	"microsoft.com", "apple.com", "icloud.com", "amazon.com", "aws.amazon.com",
	"yahoo.com", "google.com", "github.com", "cloudflare.com", "samsung.com",
	"oracle.com", "nvidia.com", "paypal.com", "tesla.com", "bing.com",
	"live.com", "office.com", "windows.com", "azure.com", "adobe.com",
}

func isKnownECHOuterSNI(sni string) bool {
	s := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(sni), "."))
	if s == "" {
		return false
	}
	switch s {
	case "cloudflare-ech.com", "ech.cloudflare.com", "public.tls.goog", "ech.defo.ie", "cover.defo.ie":
		return true
	}
	return false
}

func isKnownBigTechCertDomain(sni string) bool {
	s := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(sni), "."))
	if s == "" {
		return false
	}
	for _, suf := range knownBigTechCertSuffixes {
		if s == suf || strings.HasSuffix(s, "."+suf) {
			return true
		}
	}
	return false
}

func hasExtension(exts []uint16, target uint16) bool {
	for _, e := range exts {
		if e == target {
			return true
		}
	}
	return false
}

// Analyzer detects VLESS+REALITY, ShadowTLS v3, and SNI-spoofing TLS 1.3 tunnels
// by correlating ClientHello, ServerHello, TLS 1.3 Server Certificate Flight size,
// and async DNS-SNI-IP intelligence while exempting ECH & commercial game accelerators.
type Analyzer struct{}

var _ pkganalyzer.TCPAnalyzer = (*Analyzer)(nil)

func (a *Analyzer) Name() string   { return "reality" }
func (a *Analyzer) ByteLimit() int { return maxBuffer * 3 }

func (a *Analyzer) NewTCPStream(ctx pkganalyzer.Context) pkganalyzer.TCPStream {
	return &stream{ctx: ctx}
}

type stream struct {
	ctx               pkganalyzer.Context
	cBuf              []byte
	sBuf              []byte
	chDone            bool
	shDone            bool
	hasPSK            bool
	hasCompressCert   bool
	ch                tlsanalyzer.ClientHelloInfo
	score             int
	reason            string
	consistency       pkgintel.SNIConsistency
	consistencyDetail string
	nonStdPort        bool
	tls13AuthSID      bool
	serverTLS13       bool
	serverSessionEcho bool
	serverCertBytes   int
	echoScored        bool
	certScored        bool
	ja4s              string
	shadowTLSSuspect  bool
	chTime            time.Time
	shTime            time.Time
	clientPostTime    time.Time
	certFlightDone    bool
	dataRTTChecked    bool
}

func (s *stream) Feed(dir pkganalyzer.Direction, _, _ bool, skip int, data []byte) (*protocol.PropUpdate, bool) {
	if skip != 0 {
		return nil, true
	}
	if len(data) == 0 {
		return nil, false
	}

	// Stage 1: Obtain ClientHello (zero-copy reuse from Stage-1 SharedFlowState.TLS when available).
	if !s.chDone {
		if s.ctx.Shared != nil && s.ctx.Shared.TLS.ClientHelloParsed {
			st := &s.ctx.Shared.TLS
			s.ch = tlsanalyzer.ClientHelloInfo{
				SNI:               st.SNI,
				ALPN:              st.ALPN,
				JA3:               st.JA3,
				JA4:               st.JA4,
				SessionID:         st.SessionID,
				SessionIDEntropy:  st.SessionIDEntropy,
				HasECH:            st.HasECH,
				HasESNI:           st.HasESNI,
				Extensions:        st.Extensions,
				SupportedVersions: nil,
			}
			if st.TLS13 {
				s.ch.SupportedVersions = []uint16{0x0304}
			}
			s.chTime = st.ClientHelloTime
			s.chDone = true
		} else {
			if dir != pkganalyzer.DirClientToServer {
				return nil, false
			}
			if len(s.cBuf)+len(data) > maxBuffer {
				return nil, true
			}
			s.cBuf = append(s.cBuf, data...)
			body, needMore, invalid := tlsanalyzer.ExtractClientHelloFromRecords(s.cBuf)
			if invalid {
				return nil, true
			}
			if needMore {
				return nil, false
			}
			ch, ok := tlsanalyzer.ParseClientHello(body)
			if !ok {
				return nil, true
			}
			s.ch = ch
			s.chTime = time.Now()
			s.chDone = true
			s.cBuf = nil
		}
		s.hasPSK = hasExtension(s.ch.Extensions, extPreSharedKey)
		s.hasCompressCert = hasExtension(s.ch.Extensions, extCompressCert)

		// Private/LAN TLS traffic and well-known public DoH/DoT resolvers are exempted.
		if s.ctx.Intel != nil && (s.ctx.Intel.IsPrivateOrLocal(s.ctx.Flow.DstIP) || s.ctx.Intel.IsPublicDNSResolver(s.ctx.Flow.DstIP)) {
			return &protocol.PropUpdate{
				Op: protocol.UpdateReplace,
				Props: protocol.Props{
					"detected":        false,
					"suspect":         false,
					"score":           0,
					"confidence":      "none",
					"sni":             s.ch.SNI,
					"sni_consistency": string(pkgintel.SNIConsistent),
					"reason":          "private_or_public_dns_destination",
				},
			}, true
		}
		// Verified commercial game accelerators & game services are exempted.
		if s.ctx.Intel != nil {
			if matched, vendor := s.ctx.Intel.ClassifyGameAccelerator(s.ctx.Flow.DstIP, s.ch.SNI); matched {
				s.ctx.Intel.RecordClientAccelerator(s.ctx.Flow.SrcIP, vendor, time.Now())
				return &protocol.PropUpdate{
					Op: protocol.UpdateReplace,
					Props: protocol.Props{
						"detected":        false,
						"suspect":         false,
						"score":           0,
						"confidence":      "none",
						"sni":             s.ch.SNI,
						"sni_consistency": string(pkgintel.SNIConsistent),
						"reason":          "exempt_game_accel_" + vendor,
					},
				}, true
			}
		}

		s.scoreClientHello()

		// Fast-path decision:
		//  - Confirmed high-confidence mismatch (score >= 70) -> emit and finish immediately!
		//  - Legitimate DNS-verified or non-TLS 1.3 or ECH flow -> emit and finish immediately!
		//  - Keep listening through ServerHello + Server Cert Flight for:
		//      (a) borderline / bare-IP TLS 1.3 candidates (including port 443 & async DNS warm-up!),
		//      (b) same-cloud-provider fallback matches (e.g. Azure/AWS VPS borrowing microsoft/aws SNI)
		//          where DNS did NOT directly resolve that IP, so we inspect the server cert flight size!
		isSameCloudFallback := s.consistency == pkgintel.SNIConsistent &&
			(s.consistencyDetail == "known_shared_cdn" || s.consistencyDetail == "upstream_verified" ||
				s.consistencyDetail == "upstream_provider" || s.consistencyDetail == "upstream_prefix" ||
				strings.HasPrefix(s.consistencyDetail, "cloud_provider_") || strings.HasPrefix(s.consistencyDetail, "shared_cloud_"))
		// Never skip server inspection just because GREASE ECH (0xfe0d) was sent to a non-CDN VPS!
		isVerifiedECHExempt := s.reason == "ech_outer_sni_exempt"
		needServerInspect := s.ch.SupportsTLS13() && !isVerifiedECHExempt &&
			(s.score >= 30 || s.consistencyDetail == "dns_conflict_verifying" || (!s.hasPSK && isSameCloudFallback && isKnownBigTechCertDomain(s.ch.SNI)))
		if s.score >= scoreDetectedThresh || !needServerInspect {
			return s.buildProps(), true
		}
		return s.buildProps(), false
	}

	// Stage 2: Correlate ServerHello + Server Encrypted Handshake Cert Flight.
	if !s.shDone {
		if s.ctx.Shared != nil && s.ctx.Shared.TLS.ServerHelloParsed {
			st := &s.ctx.Shared.TLS
			s.serverTLS13 = st.ServerTLS13
			s.serverSessionEcho = st.ServerSessionEcho
			s.ja4s = st.JA4S
			s.shTime = st.ServerHelloTime
			s.serverCertBytes = st.ServerCertFlightBytes
			s.shDone = true
		} else {
			if dir != pkganalyzer.DirServerToClient {
				return nil, false
			}
			if len(s.sBuf)+len(data) > maxBuffer {
				return s.buildProps(), true
			}
			s.sBuf = append(s.sBuf, data...)
			body, needMore, invalid := tlsanalyzer.ExtractHandshakeFromRecords(s.sBuf, tlsanalyzer.HandshakeServerHi)
			if invalid {
				return s.buildProps(), true
			}
			if needMore {
				return nil, false
			}
			sh, ok := tlsanalyzer.ParseServerHello(body)
			if !ok {
				return s.buildProps(), true
			}
			s.serverTLS13 = sh.SelectedVersion == 0x0304
			s.ja4s = sh.JA4S
			s.shTime = time.Now()
			if len(s.ch.SessionID) == 32 && len(sh.SessionID) == 32 && string(s.ch.SessionID) == string(sh.SessionID) {
				s.serverSessionEcho = true
			}
			s.serverCertBytes = countTrailingAppDataBytes(s.sBuf)
			s.sBuf = nil
			s.shDone = true
		}

		// Re-check SNI consistency now that 1 RTT has elapsed (async upstream DNS cache is warm!).
		if s.consistency == pkgintel.SNIBareIP && s.ctx.Intel != nil && s.ch.SNI != "" {
			if c2, d2 := pkgintel.VerifySNIForClient(s.ctx.Intel, s.ch.SNI, s.ctx.Flow.DstIP, s.ctx.Flow.SrcIP); c2 != s.consistency {
				s.consistency = c2
				s.consistencyDetail = d2
				if c2 == pkgintel.SNIMismatch {
					if isUpstreamOnlyMismatch(d2) {
						// Upstream DNS mismatch alone (vulnerable to DNS poisoning, CDN optimal-IP,
						// DoH, or reverse proxies) stays suspect until corroborated by TLS 1.3
						// forged cert flight, non-standard port echo, or ShadowTLS RTT anomaly.
						s.score = 45
						if s.tls13AuthSID {
							s.score += 15
						}
						s.reason = d2
					} else {
						s.score = 85
						s.reason = d2
						return s.buildProps(), true
					}
				} else if c2 == pkgintel.SNIConsistent {
					s.score = 0
					s.reason = d2
				}
			}
		}

		if !s.serverTLS13 {
			// VLESS+REALITY strictly requires TLS 1.3; clear suspect score for TLS 1.2 legacy servers!
			s.score = 0
			s.reason = "downgraded_tls12_not_reality"
			return s.buildProps(), true
		}

		// Evaluate ServerHello TLS 1.3 echo immediately, but ALWAYS wait for Stage 3
		// (when the client sends its first post-handshake packet, proving the entire
		// server EncryptedExtensions + Certificate + CertificateVerify + Finished flight
		// has completed across TCP segments) before scoring server cert flight length!
		s.applyServerEchoScoring()
		if s.score >= scoreDetectedThresh {
			return s.buildProps(), true
		}
		return s.buildProps(), false
	}

	// Stage 3: Capture remaining server handshake flight bytes before Client's first post-HS AppData.
	if !s.certFlightDone {
		if dir == pkganalyzer.DirServerToClient {
			if s.ctx.Shared != nil && s.ctx.Shared.TLS.ServerCertFlightBytes > s.serverCertBytes {
				s.serverCertBytes = s.ctx.Shared.TLS.ServerCertFlightBytes
			} else {
				s.serverCertBytes += countTrailingAppDataBytes(data)
			}
			return nil, false
		}
		// Ignore middlebox-compatibility client ChangeCipherSpec (0x14, 6 bytes) arriving before
		// the server's Certificate flight finishes so it never freezes serverCertBytes prematurely.
		if isOnlyChangeCipherSpec(data) {
			return nil, false
		}
		// If the client immediately sends a TLS Alert (0x15, e.g. bad_certificate when a
		// DNS-poisoned IP served the wrong certificate), the TLS 1.3 handshake failed and
		// this is NOT an established REALITY session — stop without boosting score.
		if len(data) >= 2 && data[0] == 0x15 && data[1] == 0x03 {
			s.certFlightDone = true
			return s.buildProps(), true
		}

		// Client sent real post-handshake AppData -> Server Certificate Flight is now 100% complete!
		s.certFlightDone = true
		if s.ctx.Shared != nil && s.ctx.Shared.TLS.ServerCertFlightBytes > 0 {
			s.serverCertBytes = s.ctx.Shared.TLS.ServerCertFlightBytes
		}
		s.applyServerTLS13Scoring()

		if s.score >= scoreDetectedThresh || s.consistency == pkgintel.SNIConsistent ||
			(!s.nonStdPort && s.consistency != pkgintel.SNIMismatch) ||
			s.chTime.IsZero() || s.shTime.IsZero() {
			return s.buildProps(), true
		}
		// Wait 1 server post-handshake packet to measure true server-side WAN RTT (ShadowTLS v3)
		// on non-standard TLS ports or confirmed SNI mismatches.
		s.clientPostTime = currentPacketTime(s.ctx.Shared)
		return s.buildProps(), false
	}

	// Stage 4: ShadowTLS v3 server-side WAN RTT discontinuity check (outer handshake relayed
	// proxy -> real target vs inner response generated locally on the proxy server).
	if dir != pkganalyzer.DirServerToClient {
		return nil, false
	}
	if !s.dataRTTChecked && !s.chTime.IsZero() && !s.shTime.IsZero() && !s.clientPostTime.IsZero() {
		s.dataRTTChecked = true
		serverPostTime := currentPacketTime(s.ctx.Shared)
		hsRTT := s.shTime.Sub(s.chTime)
		postRTT := serverPostTime.Sub(s.clientPostTime)
		if hsRTT >= 45*time.Millisecond && postRTT > 0 && postRTT*3 < hsRTT && s.consistency != pkgintel.SNIConsistent {
			s.shadowTLSSuspect = true
			s.score += 15
			if !s.nonStdPort && s.consistency != pkgintel.SNIMismatch && s.score >= scoreDetectedThresh {
				s.score = scoreDetectedThresh - 10
			}
			if s.score > 100 {
				s.score = 100
			}
		}
	}

	return s.buildProps(), true
}

func currentPacketTime(shared *pkganalyzer.SharedFlowState) time.Time {
	if shared != nil {
		if capTS := shared.GetLastPacketTime(); !capTS.IsZero() {
			return capTS
		}
	}
	return time.Now()
}

func isOnlyChangeCipherSpec(data []byte) bool {
	if len(data) < 6 {
		return false
	}
	pos := 0
	for pos+5 <= len(data) {
		if data[pos] != tlsanalyzer.RecordChangeSpec || data[pos+1] != 0x03 {
			return false
		}
		recLen := int(binary.BigEndian.Uint16(data[pos+3 : pos+5]))
		if recLen == 0 || recLen > 64 || pos+5+recLen > len(data) {
			return false
		}
		pos += 5 + recLen
	}
	return pos == len(data)
}

func isUpstreamOnlyMismatch(detail string) bool {
	return strings.HasPrefix(detail, "sni_ip_mismatch_upstream") ||
		strings.HasPrefix(detail, "cdn_ip_spoofed_non_cdn_sni")
}

func (s *stream) applyServerEchoScoring() {
	isDomestic := s.ctx.Intel != nil && s.ctx.Intel.IsDomesticCN(s.ctx.Flow.DstIP)
	if !s.echoScored && s.serverSessionEcho && s.tls13AuthSID && s.nonStdPort {
		if s.consistency == pkgintel.SNIMismatch && isUpstreamOnlyMismatch(s.consistencyDetail) {
			s.echoScored = true
			if s.score < 80 {
				s.score = 80
			}
			s.reason = "nonstd_tls13_echo_" + s.consistencyDetail
			return
		}
		if s.consistency == pkgintel.SNIBareIP {
			s.echoScored = true
			if isDomestic {
				if s.score >= scoreDetectedThresh {
					s.score = 55
				}
				s.reason = "domestic_bare_ip_nonstd_tls13_suspect"
			} else {
				s.score += 15
				if s.score > 100 {
					s.score = 100
				}
				s.reason = "bare_ip_nonstd_tls13_server_echo"
			}
		}
	}
}

func (s *stream) applyServerTLS13Scoring() {
	isDomestic := s.ctx.Intel != nil && s.ctx.Intel.IsDomesticCN(s.ctx.Flow.DstIP)

	// 1. REALITY forged Ed25519 certificate flight detector (full handshake without PSK resumption):
	//    Real big-tech CA chains are 1,800..6,000B (or ~550..1,100B with RFC 8879 compress_certificate);
	//    REALITY's forged temporary Ed25519 certificate flight is only ~180..520B (uncompressed <=820B).
	//    Strictly separate "confirmed domain conflict (SNIMismatch)" / "known big-tech cert chain
	//    forgery" from merely "no DNS observed (SNIBareIP)": legitimate direct HTTPS servers with
	//    compact ECDSA/Ed25519 certificates MUST NOT be auto-blocked solely because DNS wasn't seen!
	maxForgedCertBytes := 820
	if s.hasCompressCert {
		maxForgedCertBytes = 520
	}
	if !s.certScored && !s.hasPSK && s.serverCertBytes >= 180 && s.serverCertBytes <= maxForgedCertBytes {
		s.certScored = true
		if isKnownBigTechCertDomain(s.ch.SNI) && s.consistencyDetail != "dns_cache_match" {
			if s.score < 85 {
				s.score = 85
			}
			s.reason = "reality_forged_small_cert_flight"
			return
		}
		if s.consistency == pkgintel.SNIMismatch {
			if s.score < 85 {
				s.score = 85
			}
			s.reason = "sni_mismatch_small_cert_flight_tls13"
			return
		}
		if s.consistency == pkgintel.SNIBareIP && !isDomestic {
			// Audit/suspect-only signal: never promote unobserved DNS + short encrypted handshake
			// bytes into detected (>= 70) auto-block territory on its own.
			if s.score < 55 {
				s.score = 55
			}
			if s.score >= scoreDetectedThresh {
				s.score = scoreDetectedThresh - 10
			}
			s.reason = "bare_ip_small_cert_flight_tls13"
			return
		}
	}

	// 2. Classic non-standard-port bare-IP TLS 1.3 + SessionID echo corroboration.
	s.applyServerEchoScoring()
}

func countTrailingAppDataBytes(data []byte) int {
	total := 0
	pos := 0
	for pos+5 <= len(data) {
		ct := data[pos]
		if ct < 0x14 || ct > 0x17 || data[pos+1] != 0x03 {
			break
		}
		recLen := int(binary.BigEndian.Uint16(data[pos+3 : pos+5]))
		if recLen == 0 || recLen > 18432 {
			break
		}
		if ct == tlsanalyzer.RecordAppData {
			total += recLen
		}
		if pos+5+recLen > len(data) {
			break
		}
		pos += 5 + recLen
	}
	return total
}

func (s *stream) scoreClientHello() {
	ch := s.ch
	score := 0
	reason := "normal"
	consistency := pkgintel.SNIUnknown
	consistencyDetail := ""

	if s.ctx.Intel != nil && ch.SNI != "" {
		consistency, consistencyDetail = pkgintel.VerifySNIForClient(s.ctx.Intel, ch.SNI, s.ctx.Flow.DstIP, s.ctx.Flow.SrcIP)
	}
	s.consistencyDetail = consistencyDetail

	// True ECH (Encrypted Client Hello) outer SNIs (e.g. cloudflare-ech.com / public.tls.goog)
	// ONLY legitimately occur on verified shared CDN / ECH-hosting infrastructure — NEVER exempt
	// a private VPS simply because the client sent GREASE ECH (0xfe0d) + "cloudflare-ech.com"!
	if ch.HasECH && consistency != pkgintel.SNIConsistent && s.ctx.Intel != nil && s.ctx.Intel.IsKnownCDN(s.ctx.Flow.DstIP) {
		if isKnownECHOuterSNI(ch.SNI) || consistency != pkgintel.SNIMismatch {
			s.score = 0
			s.reason = "ech_outer_sni_exempt"
			s.consistency = pkgintel.SNIConsistent
			s.nonStdPort = !isStandardTLSPort(s.ctx.Flow.DstPort)
			s.tls13AuthSID = false
			return
		}
	}

	switch consistency {
	case pkgintel.SNIMismatch:
		if isUpstreamOnlyMismatch(consistencyDetail) {
			// Upstream-only SNI/IP mismatch can happen legitimately under China DNS poisoning
			// (e.g. www.google.com -> poisoned Facebook IP), CDN optimal-IP, DoH, or reverse
			// proxies. Keep as suspect (< 70) on ClientHello and require ServerHello/CertFlight/
			// non-std-port/ShadowTLS corroboration before promoting to high-confidence detected.
			score += 45
		} else {
			score += 70
		}
		reason = consistencyDetail
	case pkgintel.SNIBareIP:
		if s.ctx.Intel != nil && s.ctx.Intel.InWarmup() {
			score += 15
			reason = "bare_ip_warmup_grace"
		} else {
			score += 35
			reason = "bare_ip_tls_sni"
		}
	}

	tls13HighEntropySID := ch.SupportsTLS13() && len(ch.SessionID) == 32 && ch.SessionIDEntropy >= highSessionEntropy
	if tls13HighEntropySID && consistency != pkgintel.SNIConsistent {
		score += 15
	}

	nonStdPort := !isStandardTLSPort(s.ctx.Flow.DstPort)
	if nonStdPort && ch.SNI != "" && consistency != pkgintel.SNIConsistent {
		score += 15
		if reason == "normal" {
			reason = "non_standard_port_sni"
		}
	}

	// Never promote upstream-only mismatch to detected (>= 70) on ClientHello alone;
	// wait for TLS 1.3 ServerHello + CertFlight/echo corroboration first.
	if consistency == pkgintel.SNIMismatch && isUpstreamOnlyMismatch(consistencyDetail) && score >= scoreDetectedThresh {
		score = scoreDetectedThresh - 5
	}

	if ch.SNI == "" && tls13HighEntropySID && s.ctx.Intel != nil && !pkgintel.HasAnyDNSForClient(s.ctx.Intel, s.ctx.Flow.DstIP, s.ctx.Flow.SrcIP) {
		score += 40
		reason = "nosni_bare_ip_tls13"
	}

	if score > 100 {
		score = 100
	}
	s.score = score
	s.reason = reason
	s.consistency = consistency
	s.nonStdPort = nonStdPort
	s.tls13AuthSID = tls13HighEntropySID
}

func (s *stream) buildProps() *protocol.PropUpdate {
	conf := "none"
	switch {
	case s.score >= 85:
		conf = "high"
	case s.score >= scoreDetectedThresh:
		conf = "medium"
	case s.score >= scoreSuspectThresh:
		conf = "low"
	}
	return &protocol.PropUpdate{
		Op: protocol.UpdateReplace,
		Props: protocol.Props{
			"detected":            s.score >= scoreDetectedThresh,
			"suspect":             s.score >= scoreSuspectThresh,
			"score":               s.score,
			"confidence":          conf,
			"reason":              s.reason,
			"sni":                 s.ch.SNI,
			"ja4":                 s.ch.JA4,
			"ja4s":                s.ja4s,
			"server_tls13":        s.serverTLS13,
			"server_session_echo": s.serverSessionEcho,
			"server_cert_bytes":   s.serverCertBytes,
			"shadowtls_suspect":   s.shadowTLSSuspect,
			"sni_consistency":        string(s.consistency),
			"sni_consistency_detail": s.consistencyDetail,
			"sni_mismatch":           s.consistency == pkgintel.SNIMismatch,
			"no_dns_observed":        s.consistency == pkgintel.SNIBareIP,
			"bare_ip":                s.consistency == pkgintel.SNIBareIP,
			"non_standard_port":   s.nonStdPort,
			"tls13_auth_sid":      s.tls13AuthSID,
			"session_entropy":     s.ch.SessionIDEntropy,
			"ech":                 s.ch.HasECH,
		},
	}
}

func (s *stream) Close(_ bool) *protocol.PropUpdate {
	s.cBuf = nil
	s.sBuf = nil
	return nil
}

func isStandardTLSPort(p uint16) bool {
	switch p {
	case 443, 465, 587, 853, 990, 993, 995, 2053, 2083, 2087, 2096, 5061, 5222, 5223, 5228, 6443, 8443, 8883, 9443:
		return true
	default:
		return false
	}
}
