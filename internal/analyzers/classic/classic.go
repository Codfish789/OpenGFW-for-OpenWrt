// SPDX-License-Identifier: GPL-3.0-or-later

package classic

import (
	"bytes"
	"encoding/binary"
	"net"
	"strconv"
	"strings"
	"time"

	tlsanalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/tls"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// ============================================================================
// DNS Analyzer (UDP & TCP) — ALSO feeds shared intel.Hub DNS Cache & Pre-Route PBR
// ============================================================================

// DNSAnalyzer decodes DNS queries/responses and feeds observed A/AAAA answers
// into the shared intelligence hub to power REALITY & Hysteria 2 SNI checks
// as well as zero-reconnect Pre-Route DNS-to-PBR.
type DNSAnalyzer struct{}

var (
	_ pkganalyzer.UDPAnalyzer = (*DNSAnalyzer)(nil)
	_ pkganalyzer.TCPAnalyzer = (*DNSAnalyzer)(nil)
)

func (a *DNSAnalyzer) Name() string   { return "dns" }
func (a *DNSAnalyzer) ByteLimit() int { return 0 } // Stateless multi-message protocol

func (a *DNSAnalyzer) NewUDPStream(ctx pkganalyzer.Context) pkganalyzer.UDPStream {
	return &dnsUDPStream{ctx: ctx}
}

func (a *DNSAnalyzer) NewTCPStream(ctx pkganalyzer.Context) pkganalyzer.TCPStream {
	return &dnsTCPStream{ctx: ctx}
}

type dnsUDPStream struct {
	ctx     pkganalyzer.Context
	invalid int
}

func (s *dnsUDPStream) Feed(_ pkganalyzer.Direction, payload []byte) (*protocol.PropUpdate, bool) {
	props := decodeDNSAndFeedIntel(payload, s.ctx)
	if props == nil {
		s.invalid++
		return nil, s.invalid >= 4
	}
	s.invalid = 0
	return &protocol.PropUpdate{Op: protocol.UpdateReplace, Props: props}, false
}

func (s *dnsUDPStream) Close(_ bool) *protocol.PropUpdate { return nil }

type dnsTCPStream struct {
	ctx  pkganalyzer.Context
	cBuf []byte
	sBuf []byte
}

func (s *dnsTCPStream) Feed(dir pkganalyzer.Direction, _, _ bool, skip int, data []byte) (*protocol.PropUpdate, bool) {
	if skip != 0 {
		return nil, true
	}
	if len(data) == 0 {
		return nil, false
	}
	bufPtr := &s.cBuf
	if dir == pkganalyzer.DirServerToClient {
		bufPtr = &s.sBuf
	}
	if len(*bufPtr)+len(data) > 16384 {
		return nil, true
	}
	*bufPtr = append(*bufPtr, data...)
	if len(*bufPtr) < 2 {
		return nil, false
	}
	msgLen := int(binary.BigEndian.Uint16((*bufPtr)[0:2]))
	if msgLen < 12 || msgLen > 8192 {
		return nil, true
	}
	if len(*bufPtr) < 2+msgLen {
		return nil, false
	}
	msg := (*bufPtr)[2 : 2+msgLen]
	*bufPtr = (*bufPtr)[2+msgLen:]
	props := decodeDNSAndFeedIntel(msg, s.ctx)
	if props == nil {
		return nil, true
	}
	return &protocol.PropUpdate{Op: protocol.UpdateReplace, Props: props}, false
}

func (s *dnsTCPStream) Close(_ bool) *protocol.PropUpdate {
	s.cBuf = nil
	s.sBuf = nil
	return nil
}

func decodeDNSAndFeedIntel(raw []byte, ctx pkganalyzer.Context) (props protocol.Props) {
	if len(raw) < 12 || len(raw) > 4096 {
		return nil
	}
	// Pre-validate DNS header counts & opcode before invoking gopacket's DNS decoder
	// (prevents out-of-bounds panics in gopacket on non-DNS binary UDP streams such as WireGuard).
	flags := binary.BigEndian.Uint16(raw[2:4])
	opcode := (flags >> 11) & 0x0F
	qdCount := binary.BigEndian.Uint16(raw[4:6])
	anCount := binary.BigEndian.Uint16(raw[6:8])
	nsCount := binary.BigEndian.Uint16(raw[8:10])
	arCount := binary.BigEndian.Uint16(raw[10:12])
	if opcode > 5 || qdCount == 0 || qdCount > 16 || anCount > 64 || nsCount > 64 || arCount > 64 {
		return nil
	}
	if int(qdCount)*5+12 > len(raw) {
		return nil
	}

	defer func() {
		if recover() != nil {
			props = nil
		}
	}()

	var msg layers.DNS
	if err := msg.DecodeFromBytes(raw, gopacket.NilDecodeFeedback); err != nil {
		return nil
	}
	if len(msg.Questions) == 0 && len(msg.Answers) == 0 {
		return nil
	}

	qname := ""
	questions := make([]protocol.Props, 0, len(msg.Questions))
	for i, q := range msg.Questions {
		name := strings.ToLower(string(q.Name))
		if i == 0 {
			qname = name
		}
		questions = append(questions, protocol.Props{
			"name": name,
			"type": uint16(q.Type),
		})
	}

	var resolvedIPs []net.IP
	var resolvedIPStrs []string
	var minTTL uint32 = 300
	answers := make([]protocol.Props, 0, len(msg.Answers))
	for _, rr := range msg.Answers {
		name := strings.ToLower(string(rr.Name))
		ap := protocol.Props{
			"name": name,
			"type": uint16(rr.Type),
			"ttl":  rr.TTL,
		}
		switch rr.Type {
		case layers.DNSTypeA, layers.DNSTypeAAAA:
			if rr.IP != nil {
				ipStr := rr.IP.String()
				ap["ip"] = ipStr
				resolvedIPs = append(resolvedIPs, append(net.IP(nil), rr.IP...))
				resolvedIPStrs = append(resolvedIPStrs, ipStr)
				if rr.TTL > 0 && rr.TTL < minTTL {
					minTTL = rr.TTL
				}
				if ctx.Intel != nil && name != "" {
					ctx.Intel.RecordDNS(name, []net.IP{rr.IP}, time.Duration(rr.TTL)*time.Second)
				}
			}
		case layers.DNSTypeCNAME:
			ap["cname"] = strings.ToLower(string(rr.CNAME))
		}
		answers = append(answers, ap)
	}

	// Also associate the original question name with all resolved IPs (crucial for CNAME chains!).
	if msg.QR && ctx.Intel != nil && qname != "" && len(resolvedIPs) > 0 {
		ctx.Intel.RecordDNS(qname, resolvedIPs, time.Duration(minTTL)*time.Second)
	}

	out := protocol.Props{
		"id":        msg.ID,
		"qr":        msg.QR,
		"qname":     qname,
		"questions": questions,
		"answers":   answers,
	}
	if len(resolvedIPStrs) > 0 {
		out["resolved_ips"] = resolvedIPStrs
	}

	// Detect DNS tunneling (iodine, dnstt, dnscat2, slipstream) on outbound DNS queries:
	// long high-entropy base32/hex encoded subdomain labels bursting to the same base zone.
	if !msg.QR && qname != "" && len(msg.Questions) > 0 {
		if baseZone, maxLabelLen, ent, suspicious := inspectDNSTunnelQuery(qname); suspicious {
			qtype := uint16(msg.Questions[0].Type)
			detected := false
			count := 1
			if ctx.Intel != nil {
				count, detected = ctx.Intel.RecordDNSTunnelQuery(ctx.Flow.SrcIP, baseZone, qtype, time.Now())
			} else if maxLabelLen >= 48 && (qtype == 16 || qtype == 10) {
				detected = true
			}
			out["tunnel_suspect"] = true
			out["tunnel_detected"] = detected
			out["tunnel_zone"] = baseZone
			out["tunnel_count"] = count
			out["tunnel_entropy"] = ent
			if detected {
				out["tunnel_reason"] = "high_entropy_dns_tunnel"
			}
		}
	}
	return out
}

func inspectDNSTunnelQuery(qname string) (baseZone string, maxLabel int, entropy float64, suspicious bool) {
	q := strings.ToLower(strings.TrimSuffix(qname, "."))
	if len(q) < 42 {
		return "", 0, 0, false
	}
	// Exempt reverse DNS, DKIM/DMARC/ACME, and well-known CDN/cloud token domains.
	for _, exempt := range []string{
		".in-addr.arpa", ".ip6.arpa", "._domainkey.", "_dmarc.", "_acme-challenge.",
		".akadns.net", ".akamaiedge.net", ".cloudfront.net", ".amazonaws.com",
		".msedge.net", ".googleapis.com", ".cloudflare.net", ".fastly.net",
		".aliyuncs.com", ".alikunlun.com", ".qcloudcdn.com", ".bytedns.net",
	} {
		if strings.Contains(q, exempt) {
			return "", 0, 0, false
		}
	}
	parts := strings.Split(q, ".")
	if len(parts) < 3 {
		return "", 0, 0, false
	}
	baseLabels := 2
	if len(parts) >= 4 {
		tail2 := parts[len(parts)-2] + "." + parts[len(parts)-1]
		switch tail2 {
		case "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "co.uk", "org.uk", "co.jp", "ne.jp", "com.au", "com.hk", "com.tw", "co.kr":
			baseLabels = 3
		}
	}
	baseZone = strings.Join(parts[len(parts)-baseLabels:], ".")
	// Inspect subdomain labels (everything before baseZone).
	var encodedBuf strings.Builder
	for _, lbl := range parts[:len(parts)-baseLabels] {
		if len(lbl) > maxLabel {
			maxLabel = len(lbl)
		}
		encodedBuf.WriteString(lbl)
	}
	sub := encodedBuf.String()
	if len(sub) < 32 {
		return baseZone, maxLabel, 0, false
	}
	entropy = tlsanalyzer.ShannonEntropy([]byte(sub))
	if (maxLabel >= 32 && entropy >= 3.6) || (len(sub) >= 52 && entropy >= 3.8) {
		return baseZone, maxLabel, entropy, true
	}
	return baseZone, maxLabel, entropy, false
}

// ============================================================================
// HTTP/1.x Analyzer (Request Host/CONNECT/WebSocket + Response Status/Headers)
// ============================================================================

type HTTPAnalyzer struct{}

var _ pkganalyzer.TCPAnalyzer = (*HTTPAnalyzer)(nil)

func (a *HTTPAnalyzer) Name() string   { return "http" }
func (a *HTTPAnalyzer) ByteLimit() int { return 16384 }

func (a *HTTPAnalyzer) NewTCPStream(ctx pkganalyzer.Context) pkganalyzer.TCPStream {
	return &httpStream{ctx: ctx}
}

type httpStream struct {
	ctx     pkganalyzer.Context
	cBuf    []byte
	sBuf    []byte
	reqDone bool
	resDone bool
}

var httpMethods = [][]byte{
	[]byte("GET "), []byte("POST "), []byte("HEAD "), []byte("PUT "),
	[]byte("DELETE "), []byte("OPTIONS "), []byte("CONNECT "), []byte("PATCH "),
	[]byte("SSTP_DUPLEX_POST "),
}

func (s *httpStream) Feed(dir pkganalyzer.Direction, _, _ bool, skip int, data []byte) (*protocol.PropUpdate, bool) {
	if skip != 0 {
		return nil, true
	}
	if len(data) == 0 {
		return nil, false
	}

	if dir == pkganalyzer.DirClientToServer {
		if s.reqDone {
			return nil, s.resDone
		}
		if len(s.cBuf) == 0 {
			matched := false
			for _, m := range httpMethods {
				if len(data) >= len(m) && bytes.HasPrefix(data, m) {
					matched = true
					break
				}
				if len(data) < len(m) && bytes.HasPrefix(m, data) {
					matched = true
					break
				}
			}
			if !matched {
				return nil, true
			}
		}
		if len(s.cBuf)+len(data) > 8192 {
			return nil, true
		}
		s.cBuf = append(s.cBuf, data...)
		idx := bytes.Index(s.cBuf, []byte("\r\n\r\n"))
		if idx < 0 {
			return nil, false
		}
		lines := strings.Split(string(s.cBuf[:idx]), "\r\n")
		if len(lines) == 0 {
			return nil, true
		}
		parts := strings.SplitN(lines[0], " ", 3)
		if len(parts) < 2 {
			return nil, true
		}
		method, path := parts[0], parts[1]
		version := ""
		if len(parts) == 3 {
			version = parts[2]
		}
		headers := parseHTTPHeaders(lines[1:])
		host := strings.ToLower(headers["host"])
		if h, _, ok := strings.Cut(host, ":"); ok {
			host = h
		}
		upgrade := strings.ToLower(headers["upgrade"])
		isWS := upgrade == "websocket"
		isConnect := method == "CONNECT"
		// Detect XHTTP / SplitHTTP proxy transport (Xray/VLESS XHTTP) & NaiveProxy CONNECT padding.
		isXHTTP := detectXHTTP(method, path, headers)
		if !isXHTTP && s.ctx.Intel != nil && host != "" &&
			(strings.EqualFold(headers["transfer-encoding"], "chunked") ||
				strings.HasPrefix(strings.ToLower(headers["content-type"]), "application/octet-stream") ||
				strings.HasPrefix(strings.ToLower(headers["content-type"]), "application/grpc")) &&
			headers["referer"] == "" {
			if s.ctx.Intel.RecordHTTPSplitStream(s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, host, method, time.Now()) {
				isXHTTP = true
			}
		}
		// Require NaiveProxy's distinctive Padding header so standard corporate HTTP CONNECT proxies
		// (using Proxy-Authorization alone) are never misclassified as NaiveProxy!
		isNaiveProxy := isConnect && headers["padding"] != ""
		lp := strings.ToLower(path)
		isSoftEther := (method == "POST" || method == "GET") && (strings.HasPrefix(lp, "/vpnsvc/connect.cgi") || strings.HasPrefix(lp, "/vpnsvc/vpn.cgi"))
		isSSTP := method == "SSTP_DUPLEX_POST" || strings.Contains(lp, "/sra_{ba195980-cd49-458b-9e23-c84ee0adcd75}/")
		isAnyConnect := headers["x-cstp-version"] != "" || headers["x-cstp-address"] != "" || strings.HasPrefix(lp, "/cscosslc/tunnel")
		isTailscaleDERP := strings.EqualFold(upgrade, "derp") || (lp == "/derp" && upgrade != "")
		isObfsHTTP := detectSimpleObfsHTTP(method, path, headers)

		s.reqDone = true
		s.cBuf = nil
		return &protocol.PropUpdate{
			Op: protocol.UpdateMerge,
			Props: protocol.Props{
				"valid":             true,
				"method":            method,
				"path":              path,
				"host":              host,
				"user_agent":        headers["user-agent"],
				"is_websocket":      isWS,
				"is_connect":        isConnect,
				"is_xhttp":          isXHTTP,
				"is_naive_proxy":    isNaiveProxy,
				"is_softether":      isSoftEther,
				"is_sstp":           isSSTP,
				"is_anyconnect":     isAnyConnect,
				"is_tailscale_derp": isTailscaleDERP,
				"is_obfs_http":      isObfsHTTP,
				"req": protocol.Props{
					"method":  method,
					"path":    path,
					"version": version,
					"host":    host,
					"headers": headers,
				},
			},
		}, s.resDone
	}

	// Server-to-Client HTTP response header inspection.
	if s.resDone {
		return nil, s.reqDone
	}
	if len(s.sBuf) == 0 {
		prefix := []byte("HTTP/")
		if (len(data) >= len(prefix) && !bytes.HasPrefix(data, prefix)) ||
			(len(data) < len(prefix) && !bytes.HasPrefix(prefix, data)) {
			s.resDone = true
			return nil, s.reqDone
		}
	}
	if len(s.sBuf)+len(data) > 8192 {
		s.resDone = true
		s.sBuf = nil
		return nil, s.reqDone
	}
	s.sBuf = append(s.sBuf, data...)
	idx := bytes.Index(s.sBuf, []byte("\r\n\r\n"))
	if idx < 0 {
		return nil, false
	}
	lines := strings.Split(string(s.sBuf[:idx]), "\r\n")
	if len(lines) == 0 {
		s.resDone = true
		return nil, s.reqDone
	}
	parts := strings.SplitN(lines[0], " ", 3)
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/") {
		s.resDone = true
		return nil, s.reqDone
	}
	statusCode, err := strconv.Atoi(parts[1])
	if err != nil || statusCode < 100 || statusCode > 599 {
		s.resDone = true
		return nil, s.reqDone
	}
	headers := parseHTTPHeaders(lines[1:])
	s.resDone = true
	s.sBuf = nil
	respProps := protocol.Props{
		"resp": protocol.Props{
			"version":      parts[0],
			"status":       statusCode,
			"content_type": headers["content-type"],
			"server":       headers["server"],
			"headers":      headers,
		},
	}
	if detectXHTTPResponse(headers) {
		respProps["is_xhttp"] = true
	}
	return &protocol.PropUpdate{
		Op:    protocol.UpdateMerge,
		Props: respProps,
	}, s.reqDone
}

func parseHTTPHeaders(lines []string) map[string]string {
	headers := make(map[string]string, len(lines))
	for _, line := range lines {
		if k, v, ok := strings.Cut(line, ":"); ok {
			lk := strings.ToLower(strings.TrimSpace(k))
			if lk != "" && len(headers) < 64 {
				headers[lk] = strings.TrimSpace(v)
			}
		}
	}
	return headers
}

// detectSimpleObfsHTTP identifies Shadowsocks simple-obfs HTTP obfuscation headers
// (canonical GET / HTTP/1.1 with Upgrade: websocket, Connection: Upgrade, Content-Length > 0 on GET,
// and missing Sec-WebSocket-Version/Origin headers that real browsers always emit).
func detectSimpleObfsHTTP(method, path string, headers map[string]string) bool {
	if method != "GET" || path != "/" {
		return false
	}
	if !strings.EqualFold(headers["upgrade"], "websocket") || !strings.Contains(strings.ToLower(headers["connection"]), "upgrade") {
		return false
	}
	if headers["content-length"] != "" && headers["sec-websocket-version"] == "" && headers["origin"] == "" {
		if n, err := strconv.Atoi(headers["content-length"]); err == nil && n > 0 {
			return true
		}
	}
	return false
}

// detectXHTTP flags Xray XHTTP / SplitHTTP proxy transport heuristics:
//  1. Explicit `x_padding=` / `x-padding=` in URL path or Referer header (Xray 25/26 queryInHeader),
//     or `X-Padding` header with high-length padding, or >=64-char repeated padding run in Referer
//  2. UUID session identifier in URL path combined with octet-stream/grpc streaming POST/GET
func detectXHTTP(method, path string, headers map[string]string) bool {
	if method != "POST" && method != "GET" {
		return false
	}
	lp := strings.ToLower(path)
	lref := strings.ToLower(headers["referer"])
	if strings.Contains(lp, "x_padding=") || strings.Contains(lp, "x-padding=") ||
		strings.Contains(lref, "x_padding=") || strings.Contains(lref, "x-padding=") ||
		len(headers["x-padding"]) >= 32 || hasRepeatedPaddingRun(headers["referer"], 64) {
		return true
	}
	ct := strings.ToLower(headers["content-type"])
	if (strings.HasPrefix(ct, "application/grpc") || strings.HasPrefix(ct, "application/octet-stream")) &&
		hasUUIDSegment(lp) && headers["referer"] == "" {
		return true
	}
	return false
}

// detectXHTTPResponse catches Xray XHTTP / SplitHTTP server responses, which
// emit a distinctive long `X-Padding` response header (often paired with SSE).
func detectXHTTPResponse(headers map[string]string) bool {
	if len(headers["x-padding"]) >= 32 {
		return true
	}
	if headers["x-padding"] != "" &&
		strings.HasPrefix(strings.ToLower(headers["content-type"]), "text/event-stream") &&
		strings.EqualFold(headers["x-accel-buffering"], "no") {
		return true
	}
	return false
}

// hasRepeatedPaddingRun reports whether s contains at least minRun consecutive
// identical printable characters (typical of Xray XHTTP padding obfuscation).
func hasRepeatedPaddingRun(s string, minRun int) bool {
	if len(s) < minRun {
		return false
	}
	run := 1
	for i := 1; i < len(s); i++ {
		if s[i] == s[i-1] && s[i] > 0x20 && s[i] < 0x7f {
			run++
			if run >= minRun {
				return true
			}
		} else {
			run = 1
		}
	}
	return false
}

func hasUUIDSegment(path string) bool {
	// Match 36-char lowercase hex UUID: 8-4-4-4-12
	if q, _, ok := strings.Cut(path, "?"); ok {
		path = q
	}
	for _, seg := range strings.Split(path, "/") {
		if len(seg) != 36 {
			continue
		}
		if seg[8] == '-' && seg[13] == '-' && seg[18] == '-' && seg[23] == '-' {
			valid := true
			for i := 0; i < 36; i++ {
				if i == 8 || i == 13 || i == 18 || i == 23 {
					continue
				}
				c := seg[i]
				if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
					valid = false
					break
				}
			}
			if valid {
				return true
			}
		}
	}
	return false
}

func (s *httpStream) Close(_ bool) *protocol.PropUpdate {
	s.cBuf = nil
	s.sBuf = nil
	return nil
}

// ============================================================================
// SSH Analyzer (Bidirectional RFC 4253 Client & Server Version Exchange)
// ============================================================================

type SSHAnalyzer struct{}

var _ pkganalyzer.TCPAnalyzer = (*SSHAnalyzer)(nil)

func (a *SSHAnalyzer) Name() string   { return "ssh" }
func (a *SSHAnalyzer) ByteLimit() int { return 1024 }

func (a *SSHAnalyzer) NewTCPStream(_ pkganalyzer.Context) pkganalyzer.TCPStream {
	return &sshStream{}
}

type sshStream struct {
	cBuf       []byte
	sBuf       []byte
	clientDone bool
	serverDone bool
	sPreLines  int
}

func (s *sshStream) Feed(dir pkganalyzer.Direction, _, _ bool, skip int, data []byte) (*protocol.PropUpdate, bool) {
	if skip != 0 {
		return nil, true
	}
	if len(data) == 0 {
		return nil, false
	}

	if dir == pkganalyzer.DirClientToServer {
		if s.clientDone {
			return nil, s.serverDone
		}
		if len(s.cBuf)+len(data) > 512 {
			return nil, true
		}
		s.cBuf = append(s.cBuf, data...)
		if len(s.cBuf) >= 4 && !bytes.HasPrefix(s.cBuf, []byte("SSH-")) {
			return nil, true
		}
		idx := bytes.IndexByte(s.cBuf, '\n')
		if idx < 0 {
			return nil, false
		}
		banner := strings.TrimSpace(string(s.cBuf[:idx]))
		parsed, ok := parseSSHBanner(banner)
		if !ok {
			return nil, true
		}
		s.clientDone = true
		s.cBuf = nil
		return &protocol.PropUpdate{
			Op: protocol.UpdateMerge,
			Props: protocol.Props{
				"detected": true,
				"banner":   banner,
				"client":   parsed,
			},
		}, s.serverDone
	}

	// Server-to-Client SSH banner (RFC 4253 §4.2 allows up to a few optional lines before "SSH-").
	if s.serverDone {
		return nil, s.clientDone
	}
	if len(s.sBuf)+len(data) > 512 {
		s.serverDone = true
		s.sBuf = nil
		return nil, s.clientDone
	}
	s.sBuf = append(s.sBuf, data...)
	for {
		idx := bytes.IndexByte(s.sBuf, '\n')
		if idx < 0 {
			return nil, false
		}
		line := strings.TrimSpace(string(s.sBuf[:idx]))
		s.sBuf = s.sBuf[idx+1:]
		if parsed, ok := parseSSHBanner(line); ok {
			s.serverDone = true
			s.sBuf = nil
			return &protocol.PropUpdate{
				Op: protocol.UpdateMerge,
				Props: protocol.Props{
					"detected": true,
					"server":   parsed,
				},
			}, s.clientDone
		}
		s.sPreLines++
		if s.sPreLines >= 4 {
			s.serverDone = true
			s.sBuf = nil
			return nil, s.clientDone
		}
	}
}

func parseSSHBanner(banner string) (protocol.Props, bool) {
	if !strings.HasPrefix(banner, "SSH-1.") && !strings.HasPrefix(banner, "SSH-2.") {
		return nil, false
	}
	rest := banner[len("SSH-"):]
	protoVer, tail, ok := strings.Cut(rest, "-")
	if !ok || protoVer == "" {
		return nil, false
	}
	software, comments, _ := strings.Cut(tail, " ")
	return protocol.Props{
		"banner":   banner,
		"protocol": protoVer,
		"software": software,
		"comments": strings.TrimSpace(comments),
	}, true
}

func (s *sshStream) Close(_ bool) *protocol.PropUpdate {
	s.cBuf = nil
	s.sBuf = nil
	return nil
}

// ============================================================================
// SOCKS4 / SOCKS4a / SOCKS5 Bidirectional State-Machine Analyzer (TCP)
// ============================================================================

type SOCKSAnalyzer struct{}

var _ pkganalyzer.TCPAnalyzer = (*SOCKSAnalyzer)(nil)

func (a *SOCKSAnalyzer) Name() string   { return "socks" }
func (a *SOCKSAnalyzer) ByteLimit() int { return 2048 }

func (a *SOCKSAnalyzer) NewTCPStream(ctx pkganalyzer.Context) pkganalyzer.TCPStream {
	return &socksStream{ctx: ctx}
}

type socksState uint8

const (
	socksInit socksState = iota
	socks4WaitResp
	socks5WaitMethod
	socks5WaitAuthReq
	socks5WaitAuthResp
	socks5WaitReq
	socks5WaitResp
	socksDone
)

type socksStream struct {
	ctx            pkganalyzer.Context
	state          socksState
	offeredMethods []byte
	cBuf           []byte
	sBuf           []byte
	username       string
}

func (s *socksStream) Feed(dir pkganalyzer.Direction, _, _ bool, skip int, data []byte) (*protocol.PropUpdate, bool) {
	if skip != 0 || s.state == socksDone {
		return nil, true
	}
	if len(data) == 0 {
		return nil, false
	}
	if s.ctx.Intel != nil {
		if s.ctx.Intel.IsPrivateOrLocal(s.ctx.Flow.DstIP) {
			return nil, true
		}
		if matched, _ := s.ctx.Intel.ClassifyGameAccelerator(s.ctx.Flow.DstIP, ""); matched {
			return nil, true
		}
		if matched, _ := s.ctx.Intel.ClassifyClientAcceleratorRelay(s.ctx.Flow.SrcIP, s.ctx.Flow.DstIP, s.ctx.Flow.DstPort); matched {
			return nil, true
		}
	}

	if dir == pkganalyzer.DirClientToServer {
		if len(s.cBuf)+len(data) > 1024 {
			return nil, true
		}
		s.cBuf = append(s.cBuf, data...)
	} else {
		if len(s.sBuf)+len(data) > 1024 {
			return nil, true
		}
		s.sBuf = append(s.sBuf, data...)
	}

	switch s.state {
	case socksInit:
		if dir != pkganalyzer.DirClientToServer {
			return nil, false
		}
		switch s.cBuf[0] {
		case 0x05:
			if len(s.cBuf) < 2 {
				return nil, false
			}
			nMethods := int(s.cBuf[1])
			if nMethods == 0 || nMethods > 8 {
				return nil, true
			}
			if len(s.cBuf) < 2+nMethods {
				return nil, false
			}
			// RFC 1928 client greeting is strictly 2+nMethods bytes before server reply;
			// binary game/P2P protocols (e.g. Leigod :5438, BitTorrent) often begin with
			// 0x05 0x01 0x00 followed immediately by arbitrary binary framing.
			if len(s.cBuf) > 2+nMethods && s.cBuf[2+nMethods] != 0x05 && s.cBuf[2+nMethods] != 0x01 {
				return nil, true
			}
			for _, m := range s.cBuf[2 : 2+nMethods] {
				if m > 0x09 && m != 0x80 {
					return nil, true
				}
			}
			s.offeredMethods = append(s.offeredMethods[:0], s.cBuf[2:2+nMethods]...)
			s.cBuf = s.cBuf[2+nMethods:]
			s.state = socks5WaitMethod
			// Wait for the server's 2-byte RFC 1928 method selection reply (0x05 <method>)
			// before declaring SOCKS5 detected — eliminates binary protocol false positives
			// while still blocking/routing before any proxied application payload flows.
			return nil, false
		case 0x04:
			return s.parseSOCKS4Req()
		default:
			return nil, true
		}

	case socks4WaitResp:
		if dir != pkganalyzer.DirServerToClient {
			return nil, false
		}
		if len(s.sBuf) < 8 {
			return nil, false
		}
		if s.sBuf[0] != 0x00 {
			return nil, true
		}
		rep := int(s.sBuf[1])
		s.state = socksDone
		return &protocol.PropUpdate{
			Op:    protocol.UpdateMerge,
			Props: protocol.Props{"resp": protocol.Props{"rep": rep}},
		}, true

	case socks5WaitMethod:
		if dir != pkganalyzer.DirServerToClient {
			return nil, false
		}
		if len(s.sBuf) < 2 {
			return nil, false
		}
		// RFC 1928 server method selection is strictly 2 bytes: VER=0x05 + selected METHOD.
		if len(s.sBuf) != 2 || s.sBuf[0] != 0x05 {
			return nil, true
		}
		method := s.sBuf[1]
		offered := false
		for _, m := range s.offeredMethods {
			if m == method {
				offered = true
				break
			}
		}
		if !offered {
			return nil, true
		}
		s.sBuf = s.sBuf[2:]
		baseProps := protocol.Props{
			"detected":    true,
			"version":     5,
			"auth_method": int(method),
		}
		switch method {
		case 0x00:
			s.state = socks5WaitReq
			if upd, done := s.tryParseSOCKS5Req(); upd != nil {
				for k, v := range upd.Props {
					baseProps[k] = v
				}
				return &protocol.PropUpdate{Op: protocol.UpdateMerge, Props: baseProps}, done
			}
			return &protocol.PropUpdate{Op: protocol.UpdateMerge, Props: baseProps}, false
		case 0x02:
			s.state = socks5WaitAuthReq
			_, _ = s.tryParseSOCKS5AuthReq()
			return &protocol.PropUpdate{Op: protocol.UpdateMerge, Props: baseProps}, false
		default:
			s.state = socksDone
			return &protocol.PropUpdate{Op: protocol.UpdateMerge, Props: baseProps}, true
		}

	case socks5WaitAuthReq:
		if dir != pkganalyzer.DirClientToServer {
			return nil, false
		}
		return s.tryParseSOCKS5AuthReq()

	case socks5WaitAuthResp:
		if dir != pkganalyzer.DirServerToClient {
			return nil, false
		}
		if len(s.sBuf) < 2 {
			return nil, false
		}
		if s.sBuf[0] != 0x01 {
			return nil, true
		}
		status := s.sBuf[1]
		s.sBuf = s.sBuf[2:]
		if status != 0x00 {
			s.state = socksDone
			return nil, true
		}
		s.state = socks5WaitReq
		return s.tryParseSOCKS5Req()

	case socks5WaitReq:
		if dir != pkganalyzer.DirClientToServer {
			return nil, false
		}
		return s.tryParseSOCKS5Req()

	case socks5WaitResp:
		if dir != pkganalyzer.DirServerToClient {
			return nil, false
		}
		if len(s.sBuf) < 4 {
			return nil, false
		}
		if s.sBuf[0] != 0x05 || s.sBuf[2] != 0x00 {
			return nil, true
		}
		rep := int(s.sBuf[1])
		s.state = socksDone
		return &protocol.PropUpdate{
			Op:    protocol.UpdateMerge,
			Props: protocol.Props{"resp": protocol.Props{"rep": rep}},
		}, true
	}

	return nil, true
}

func (s *socksStream) parseSOCKS4Req() (*protocol.PropUpdate, bool) {
	if len(s.cBuf) < 9 {
		return nil, false
	}
	cmdCode := s.cBuf[1]
	if cmdCode != 0x01 && cmdCode != 0x02 {
		return nil, true
	}
	port := binary.BigEndian.Uint16(s.cBuf[2:4])
	ipBytes := s.cBuf[4:8]
	nul1 := bytes.IndexByte(s.cBuf[8:], 0x00)
	if nul1 < 0 {
		return nil, false
	}
	userID := string(s.cBuf[8 : 8+nul1])
	pos := 8 + nul1 + 1

	addr := net.IP(ipBytes).String()
	// SOCKS4a domain extension: DSTIP == 0.0.0.x (x != 0)
	if ipBytes[0] == 0 && ipBytes[1] == 0 && ipBytes[2] == 0 && ipBytes[3] != 0 {
		if pos >= len(s.cBuf) {
			return nil, false
		}
		nul2 := bytes.IndexByte(s.cBuf[pos:], 0x00)
		if nul2 < 0 {
			return nil, false
		}
		addr = strings.ToLower(string(s.cBuf[pos : pos+nul2]))
		pos += nul2 + 1
	}
	s.cBuf = s.cBuf[pos:]
	s.state = socks4WaitResp
	cmdName := "connect"
	if cmdCode == 0x02 {
		cmdName = "bind"
	}
	return &protocol.PropUpdate{
		Op: protocol.UpdateMerge,
		Props: protocol.Props{
			"detected": true,
			"version":  4,
			"req": protocol.Props{
				"cmd":      cmdName,
				"addr":     addr,
				"port":     int(port),
				"username": userID,
			},
		},
	}, false
}

func (s *socksStream) tryParseSOCKS5AuthReq() (*protocol.PropUpdate, bool) {
	if len(s.cBuf) < 2 {
		return nil, false
	}
	if s.cBuf[0] != 0x01 {
		return nil, true
	}
	uLen := int(s.cBuf[1])
	if len(s.cBuf) < 2+uLen+1 {
		return nil, false
	}
	pLen := int(s.cBuf[2+uLen])
	total := 2 + uLen + 1 + pLen
	if len(s.cBuf) < total {
		return nil, false
	}
	// Never capture or expose the plaintext password in properties or audit logs.
	s.username = string(s.cBuf[2 : 2+uLen])
	s.cBuf = s.cBuf[total:]
	s.state = socks5WaitAuthResp
	return nil, false
}

func (s *socksStream) tryParseSOCKS5Req() (*protocol.PropUpdate, bool) {
	if len(s.cBuf) < 4 {
		return nil, false
	}
	if s.cBuf[0] != 0x05 || s.cBuf[2] != 0x00 {
		return nil, true
	}
	var cmdName string
	switch s.cBuf[1] {
	case 0x01:
		cmdName = "connect"
	case 0x02:
		cmdName = "bind"
	case 0x03:
		cmdName = "udp_associate"
	default:
		return nil, true
	}

	var addr string
	var need int
	switch s.cBuf[3] {
	case 0x01: // IPv4
		need = 4 + 4 + 2
		if len(s.cBuf) < need {
			return nil, false
		}
		addr = net.IP(s.cBuf[4:8]).String()
	case 0x03: // Domain name
		if len(s.cBuf) < 5 {
			return nil, false
		}
		dLen := int(s.cBuf[4])
		need = 5 + dLen + 2
		if len(s.cBuf) < need {
			return nil, false
		}
		addr = strings.ToLower(string(s.cBuf[5 : 5+dLen]))
	case 0x04: // IPv6
		need = 4 + 16 + 2
		if len(s.cBuf) < need {
			return nil, false
		}
		addr = net.IP(s.cBuf[4:20]).String()
	default:
		return nil, true
	}
	port := binary.BigEndian.Uint16(s.cBuf[need-2 : need])
	s.cBuf = s.cBuf[need:]
	s.state = socks5WaitResp

	reqProps := protocol.Props{
		"cmd":  cmdName,
		"addr": addr,
		"port": int(port),
	}
	if s.username != "" {
		reqProps["username"] = s.username
	}
	return &protocol.PropUpdate{
		Op:    protocol.UpdateMerge,
		Props: protocol.Props{"req": reqProps},
	}, false
}

func (s *socksStream) Close(_ bool) *protocol.PropUpdate {
	s.cBuf = nil
	s.sBuf = nil
	return nil
}
