// SPDX-License-Identifier: LicenseRef-MITNC-1.0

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
	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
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

type pendingDNSQuery struct {
	qname  string
	seenAt time.Time
}

type dnsQueryTracker struct {
	pending map[uint16]pendingDNSQuery
}

func (t *dnsQueryTracker) recordQuery(txid uint16, qname string, now time.Time) {
	if qname == "" {
		return
	}
	if t.pending == nil {
		t.pending = make(map[uint16]pendingDNSQuery, 4)
	}
	if len(t.pending) >= 64 {
		cutoff := now.Add(-30 * time.Second)
		for id, q := range t.pending {
			if q.seenAt.Before(cutoff) {
				delete(t.pending, id)
			}
		}
		if len(t.pending) >= 64 {
			for id := range t.pending {
				delete(t.pending, id)
				break
			}
		}
	}
	t.pending[txid] = pendingDNSQuery{qname: qname, seenAt: now}
}

func (t *dnsQueryTracker) matchResponse(txid uint16, qname string, now time.Time) bool {
	if t.pending == nil || qname == "" {
		return false
	}
	q, ok := t.pending[txid]
	if !ok {
		return false
	}
	delete(t.pending, txid)
	if now.Sub(q.seenAt) > 30*time.Second {
		return false
	}
	return q.qname == qname
}

type dnsUDPStream struct {
	ctx     pkganalyzer.Context
	tracker dnsQueryTracker
	invalid int
}

func (s *dnsUDPStream) Feed(dir pkganalyzer.Direction, payload []byte) (*protocol.PropUpdate, bool) {
	props := decodeDNSAndFeedIntel(payload, dir, s.ctx, &s.tracker)
	if props == nil {
		s.invalid++
		return nil, s.invalid >= 4
	}
	s.invalid = 0
	return &protocol.PropUpdate{Op: protocol.UpdateReplace, Props: props}, false
}

func (s *dnsUDPStream) Close(_ bool) *protocol.PropUpdate { return nil }

type dnsTCPStream struct {
	ctx     pkganalyzer.Context
	tracker dnsQueryTracker
	cBuf    []byte
	sBuf    []byte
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
	if len(*bufPtr)+len(data) > 32768 {
		return nil, true
	}
	*bufPtr = append(*bufPtr, data...)
	var bestProps protocol.Props
	var mergedQuestions []protocol.Props
	bestPrio := -1
	for msgs := 0; msgs < 8 && len(*bufPtr) >= 2; msgs++ {
		msgLen := int(binary.BigEndian.Uint16((*bufPtr)[0:2]))
		if msgLen < 12 || msgLen > 16384 {
			return nil, true
		}
		if len(*bufPtr) < 2+msgLen {
			break
		}
		msg := (*bufPtr)[2 : 2+msgLen]
		*bufPtr = (*bufPtr)[2+msgLen:]
		props := decodeDNSAndFeedIntel(msg, dir, s.ctx, &s.tracker)
		if props == nil {
			return nil, true
		}
		if qs, ok := props["questions"].([]protocol.Props); ok && len(qs) > 0 {
			mergedQuestions = append(mergedQuestions, qs...)
		}
		prio := 0
		if props.Bool("tunnel_detected") {
			prio = 2
		} else if props.Bool("tunnel_suspect") {
			prio = 1
		}
		if prio >= bestPrio {
			bestPrio = prio
			bestProps = props
		}
	}
	if bestProps == nil {
		return nil, false
	}
	if len(mergedQuestions) > 0 {
		bestProps["questions"] = mergedQuestions
	}
	return &protocol.PropUpdate{Op: protocol.UpdateReplace, Props: bestProps}, false
}

func (s *dnsTCPStream) Close(_ bool) *protocol.PropUpdate {
	s.cBuf = nil
	s.sBuf = nil
	return nil
}

const (
	dnsTypeA     uint16 = 1
	dnsTypeCNAME uint16 = 5
	dnsTypeAAAA  uint16 = 28
	dnsTypeSVCB  uint16 = 64
	dnsTypeHTTPS uint16 = 65
)

type dnsWireQuestion struct {
	Name string
	Type uint16
}

type dnsWireRR struct {
	Name    string
	Type    uint16
	TTL     uint32
	IP      net.IP
	HintIPs []net.IP
	CNAME   string
}

type dnsWireMessage struct {
	ID        uint16
	QR        bool
	Questions []dnsWireQuestion
	Answers   []dnsWireRR
}

// readDNSWireName safely decodes an RFC 1035 domain name with strict bounds:
// max 255 wire bytes, max 63 bytes per label, max 16 backward-only compression pointers.
func readDNSWireName(raw []byte, start int) (name string, nextOff int, ok bool) {
	if start < 0 || start >= len(raw) {
		return "", 0, false
	}
	var out strings.Builder
	pos := start
	endPos := 0
	jumped := false
	hops := 0
	totalLen := 0

	for {
		if pos >= len(raw) {
			return "", 0, false
		}
		b := raw[pos]
		if b == 0 {
			if !jumped {
				endPos = pos + 1
			}
			break
		}
		if (b & 0xC0) == 0xC0 {
			if pos+1 >= len(raw) {
				return "", 0, false
			}
			ptr := int(b&0x3F)<<8 | int(raw[pos+1])
			// Strictly backward pointers only: guarantees acyclicity and defeats pointer bombs.
			if ptr >= pos || ptr >= len(raw) {
				return "", 0, false
			}
			hops++
			if hops > 16 {
				return "", 0, false
			}
			if !jumped {
				endPos = pos + 2
				jumped = true
			}
			pos = ptr
			continue
		}
		if (b & 0xC0) != 0 {
			return "", 0, false // reserved label type
		}
		lblLen := int(b)
		if lblLen > 63 || pos+1+lblLen > len(raw) {
			return "", 0, false
		}
		if out.Len() > 0 {
			totalLen++
			out.WriteByte('.')
		}
		totalLen += lblLen
		if totalLen > 253 {
			return "", 0, false
		}
		for i := 0; i < lblLen; i++ {
			c := raw[pos+1+i]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			out.WriteByte(c)
		}
		pos += 1 + lblLen
	}
	return out.String(), endPos, true
}

func parseDNSWire(raw []byte) (dnsWireMessage, bool) {
	if len(raw) < 12 || len(raw) > 16384 {
		return dnsWireMessage{}, false
	}
	id := binary.BigEndian.Uint16(raw[0:2])
	flags := binary.BigEndian.Uint16(raw[2:4])
	qr := (flags & 0x8000) != 0
	opcode := (flags >> 11) & 0x0F
	qdCount := int(binary.BigEndian.Uint16(raw[4:6]))
	anCount := int(binary.BigEndian.Uint16(raw[6:8]))
	nsCount := int(binary.BigEndian.Uint16(raw[8:10]))
	arCount := int(binary.BigEndian.Uint16(raw[10:12]))
	if opcode > 5 || qdCount == 0 || qdCount > 16 || anCount > 64 || nsCount > 64 || arCount > 64 {
		return dnsWireMessage{}, false
	}
	if qdCount*5+12 > len(raw) {
		return dnsWireMessage{}, false
	}

	msg := dnsWireMessage{
		ID:        id,
		QR:        qr,
		Questions: make([]dnsWireQuestion, 0, qdCount),
		Answers:   make([]dnsWireRR, 0, min(anCount, 32)),
	}

	off := 12
	for i := 0; i < qdCount; i++ {
		qname, next, ok := readDNSWireName(raw, off)
		if !ok || next+4 > len(raw) {
			return dnsWireMessage{}, false
		}
		qtype := binary.BigEndian.Uint16(raw[next : next+2])
		off = next + 4 // skip QTYPE + QCLASS
		msg.Questions = append(msg.Questions, dnsWireQuestion{Name: qname, Type: qtype})
	}

	for i := 0; i < anCount; i++ {
		name, next, ok := readDNSWireName(raw, off)
		if !ok || next+10 > len(raw) {
			break
		}
		rrType := binary.BigEndian.Uint16(raw[next : next+2])
		ttl := binary.BigEndian.Uint32(raw[next+4 : next+8])
		rdLen := int(binary.BigEndian.Uint16(raw[next+8 : next+10]))
		rdataStart := next + 10
		if rdataStart+rdLen > len(raw) {
			break
		}
		rr := dnsWireRR{
			Name: name,
			Type: rrType,
			TTL:  ttl,
		}
		switch rrType {
		case dnsTypeA:
			if rdLen == 4 {
				ip := make(net.IP, 4)
				copy(ip, raw[rdataStart:rdataStart+4])
				rr.IP = ip
			}
		case dnsTypeAAAA:
			if rdLen == 16 {
				ip := make(net.IP, 16)
				copy(ip, raw[rdataStart:rdataStart+16])
				rr.IP = ip
			}
		case dnsTypeCNAME:
			if cname, _, okCN := readDNSWireName(raw, rdataStart); okCN {
				rr.CNAME = cname
			}
		case dnsTypeSVCB, dnsTypeHTTPS:
			// RFC 9460 SVCB/HTTPS RR: SvcPriority(2) + TargetName(uncompressed) + SvcParams(key(2),len(2),val)...
			// Extract ipv4hint (key=4) and ipv6hint (key=6) so modern browser/iOS HTTPS RRs bind IPs!
			if rdLen >= 3 {
				endRD := rdataStart + rdLen
				p := rdataStart + 2 // skip SvcPriority
				// Skip uncompressed TargetName labels within rdata bounds.
				validName := true
				for p < endRD {
					l := int(raw[p])
					p++
					if l == 0 {
						break
					}
					if (l&0xC0) != 0 || p+l > endRD {
						validName = false
						break
					}
					p += l
				}
				if validName {
					for p+4 <= endRD && len(rr.HintIPs) < 16 {
						k := binary.BigEndian.Uint16(raw[p : p+2])
						vl := int(binary.BigEndian.Uint16(raw[p+2 : p+4]))
						p += 4
						if p+vl > endRD {
							break
						}
						switch k {
						case 4: // ipv4hint: multiples of 4 bytes
							if vl > 0 && vl%4 == 0 {
								for off4 := 0; off4 < vl && len(rr.HintIPs) < 16; off4 += 4 {
									ip := make(net.IP, 4)
									copy(ip, raw[p+off4:p+off4+4])
									rr.HintIPs = append(rr.HintIPs, ip)
								}
							}
						case 6: // ipv6hint: multiples of 16 bytes
							if vl > 0 && vl%16 == 0 {
								for off6 := 0; off6 < vl && len(rr.HintIPs) < 16; off6 += 16 {
									ip := make(net.IP, 16)
									copy(ip, raw[p+off6:p+off6+16])
									rr.HintIPs = append(rr.HintIPs, ip)
								}
							}
						}
						p += vl
					}
				}
			}
		}
		msg.Answers = append(msg.Answers, rr)
		off = rdataStart + rdLen
	}
	return msg, true
}

// buildValidCNAMEOwners walks the CNAME chain starting at qname (cycle-safe, max 16 hops)
// and returns the exact set of answer owner names authorized to bind A/AAAA records to qname.
func buildValidCNAMEOwners(qname string, answers []dnsWireRR) map[string]struct{} {
	owners := make(map[string]struct{}, 4)
	if qname == "" {
		return owners
	}
	cnameNext := make(map[string]string, 4)
	for _, rr := range answers {
		if rr.Type == dnsTypeCNAME {
			owner := strings.TrimSuffix(rr.Name, ".")
			target := strings.TrimSuffix(rr.CNAME, ".")
			if owner != "" && target != "" {
				cnameNext[owner] = target
			}
		}
	}
	cur := qname
	for hop := 0; hop < 16 && cur != ""; hop++ {
		if _, seen := owners[cur]; seen {
			break
		}
		owners[cur] = struct{}{}
		next, ok := cnameNext[cur]
		if !ok {
			break
		}
		cur = next
	}
	return owners
}

func decodeDNSAndFeedIntel(raw []byte, dir pkganalyzer.Direction, ctx pkganalyzer.Context, tracker *dnsQueryTracker) (props protocol.Props) {
	msg, ok := parseDNSWire(raw)
	if !ok || (len(msg.Questions) == 0 && len(msg.Answers) == 0) {
		return nil
	}

	now := time.Now()
	qname := ""
	questions := make([]protocol.Props, 0, len(msg.Questions))
	for i, q := range msg.Questions {
		name := strings.TrimSuffix(q.Name, ".")
		if i == 0 {
			qname = name
		}
		questions = append(questions, protocol.Props{
			"name": name,
			"type": q.Type,
		})
	}

	// Determine whether this flow actually talks to port 53 and identify resolver vs client.
	isPort53 := false
	var resolverIP, clientIP net.IP
	if ctx.Flow.DstPort == 53 && ctx.Flow.SrcPort != 53 {
		isPort53 = true
		resolverIP = ctx.Flow.DstIP
		clientIP = ctx.Flow.SrcIP
	} else if ctx.Flow.SrcPort == 53 && ctx.Flow.DstPort != 53 {
		isPort53 = true
		resolverIP = ctx.Flow.SrcIP
		clientIP = ctx.Flow.DstIP
	}

	// Track outbound queries (QR=0) on port 53 so subsequent responses can be matched by (txid, qname).
	if !msg.QR && isPort53 && tracker != nil && qname != "" {
		if (ctx.Flow.DstPort == 53 && dir == pkganalyzer.DirClientToServer) ||
			(ctx.Flow.SrcPort == 53 && dir == pkganalyzer.DirServerToClient) {
			tracker.recordQuery(msg.ID, qname, now)
		}
	}

	// Verify response direction, resolver trust, and prior query match BEFORE accepting answers.
	validRespDir := false
	if msg.QR && isPort53 {
		if ctx.Flow.DstPort == 53 && dir == pkganalyzer.DirServerToClient {
			validRespDir = true
		} else if ctx.Flow.SrcPort == 53 && dir == pkganalyzer.DirClientToServer {
			// Router->LAN DNS reply captured directly by NFQUEUE dns_snoop_out.
			validRespDir = true
		}
	}
	trustedResolver := false
	queryMatched := false
	if msg.QR && validRespDir {
		if tracker != nil {
			queryMatched = tracker.matchResponse(msg.ID, qname, now)
		}
		if scoped, ok := ctx.Intel.(pkgintel.ScopedDNSRecorder); ok && resolverIP != nil {
			trustedResolver = scoped.IsTrustedDNSResolver(resolverIP)
		}
	}

	validOwners := buildValidCNAMEOwners(qname, msg.Answers)
	var validatedIPs []net.IP
	var validatedIPStrs []string
	var resolvedIPStrs []string
	var minTTL uint32 = 300
	ownerIPs := make(map[string][]net.IP, 2)
	ownerTTL := make(map[string]uint32, 2)

	answers := make([]protocol.Props, 0, len(msg.Answers))
	for _, rr := range msg.Answers {
		name := strings.TrimSuffix(rr.Name, ".")
		ap := protocol.Props{
			"name": name,
			"type": rr.Type,
			"ttl":  rr.TTL,
		}
		switch rr.Type {
		case dnsTypeA, dnsTypeAAAA:
			if rr.IP != nil {
				ipStr := rr.IP.String()
				ap["ip"] = ipStr
				resolvedIPStrs = append(resolvedIPStrs, ipStr)
				// Only bind A/AAAA records whose owner name matches qname or its validated CNAME chain.
				if _, authorized := validOwners[name]; authorized {
					ipCopy := append(net.IP(nil), rr.IP...)
					validatedIPs = append(validatedIPs, ipCopy)
					validatedIPStrs = append(validatedIPStrs, ipStr)
					ownerIPs[name] = append(ownerIPs[name], ipCopy)
					ttlVal := rr.TTL
					if ttlVal == 0 {
						ttlVal = 300
					}
					if prev, ok := ownerTTL[name]; !ok || ttlVal < prev {
						ownerTTL[name] = ttlVal
					}
					if ttlVal < minTTL {
						minTTL = ttlVal
					}
				}
			}
		case dnsTypeCNAME:
			ap["cname"] = strings.TrimSuffix(rr.CNAME, ".")
		case dnsTypeSVCB, dnsTypeHTTPS:
			if len(rr.HintIPs) > 0 {
				_, authorized := validOwners[name]
				ttlVal := rr.TTL
				if ttlVal == 0 {
					ttlVal = 300
				}
				for _, hip := range rr.HintIPs {
					ipStr := hip.String()
					resolvedIPStrs = append(resolvedIPStrs, ipStr)
					if authorized {
						ipCopy := append(net.IP(nil), hip...)
						validatedIPs = append(validatedIPs, ipCopy)
						validatedIPStrs = append(validatedIPStrs, ipStr)
						ownerIPs[name] = append(ownerIPs[name], ipCopy)
						if prev, ok := ownerTTL[name]; !ok || ttlVal < prev {
							ownerTTL[name] = ttlVal
						}
						if ttlVal < minTTL {
							minTTL = ttlVal
						}
					}
				}
			}
		}
		answers = append(answers, ap)
	}

	// Strictly gate DNS intelligence updates on:
	//   1) Response flag QR=1 on port 53 in valid server->client direction
	//   2) Trusted local/configured resolver OR matched prior outbound query (txid + qname)
	//   3) CNAME-chain-validated owner/answer records ONLY
	// When running inside the worker engine (ctx.Shared != nil), queue observations until
	// Layer-3 policy allows the DNS packet so blocked/sinkholed DNS never poisons DNS-SNI intel.
	if msg.QR && validRespDir && (trustedResolver || queryMatched) && ctx.Intel != nil && qname != "" && len(validatedIPs) > 0 {
		recordOne := func(dom string, ips []net.IP, ttlSec uint32) {
			obs := pkgintel.DNSObservation{
				Domain:       dom,
				IPs:          ips,
				TTL:          time.Duration(ttlSec) * time.Second,
				ClientIP:     clientIP,
				ResolverIP:   resolverIP,
				Trusted:      trustedResolver,
				QueryMatched: queryMatched,
			}
			if ctx.Shared != nil {
				if len(ctx.Shared.PendingDNSObservations) < 32 {
					ctx.Shared.PendingDNSObservations = append(ctx.Shared.PendingDNSObservations, obs)
				}
				return
			}
			if scoped, ok := ctx.Intel.(pkgintel.ScopedDNSRecorder); ok {
				scoped.RecordDNSObservation(obs)
				return
			}
			ctx.Intel.RecordDNS(dom, ips, time.Duration(ttlSec)*time.Second)
		}
		// Record validated CNAME target owners (e.g. *.alikunlun.com) and original qname.
		for owner := range validOwners {
			if owner == qname {
				continue
			}
			if ips := ownerIPs[owner]; len(ips) > 0 {
				recordOne(owner, ips, ownerTTL[owner])
			} else {
				// Intermediate CNAME target in chain inherits validated leaf IPs.
				recordOne(owner, validatedIPs, minTTL)
			}
		}
		recordOne(qname, validatedIPs, minTTL)
	}

	out := protocol.Props{
		"id":               msg.ID,
		"qr":               msg.QR,
		"qname":            qname,
		"questions":        questions,
		"answers":          answers,
		"trusted_resolver": trustedResolver,
		"query_matched":    queryMatched,
	}
	if len(resolvedIPStrs) > 0 {
		out["resolved_ips"] = resolvedIPStrs
	}
	if len(validatedIPStrs) > 0 {
		out["validated_ips"] = validatedIPStrs
	}

	// Detect DNS tunneling (iodine, dnstt, dnscat2, slipstream) on outbound DNS queries:
	// long high-entropy base32/hex encoded subdomain labels bursting to the same base zone.
	if !msg.QR && qname != "" && len(msg.Questions) > 0 {
		if baseZone, maxLabelLen, ent, suspicious := inspectDNSTunnelQuery(qname); suspicious {
			qtype := uint16(msg.Questions[0].Type)
			detected := false
			count := 1
			if ctx.Intel != nil {
				if uniqRec, ok := ctx.Intel.(pkgintel.DistinctDNSTunnelRecorder); ok {
					count, detected = uniqRec.RecordDNSTunnelQueryUnique(ctx.Flow.SrcIP, baseZone, qname, qtype, now)
				} else {
					count, detected = ctx.Intel.RecordDNSTunnelQuery(ctx.Flow.SrcIP, baseZone, qtype, now)
				}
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
	// Exempt reverse DNS and well-known CDN/cloud token domains using anchored suffix checks
	// so attackers cannot bypass detection by embedding a CDN string inside a subdomain label.
	for _, suf := range []string{
		// Reverse DNS & local LAN service discovery
		".in-addr.arpa", ".ip6.arpa", ".local", ".lan", ".home.arpa",
		// Global CDN / Cloud / Telemetry / PKI scheduling zones
		".akadns.net", ".akamaiedge.net", ".akamaized.net", ".edgekey.net", ".edgesuite.net",
		".cloudfront.net", ".amazonaws.com",
		".msedge.net", ".trafficmanager.net", ".azureedge.net", ".azurefd.net",
		".googleapis.com", ".1e100.net", ".gvt1.com", ".gvt2.com",
		".cloudflare.net", ".fastly.net",
		".aaplimg.com", ".cdn-apple.com", ".steamcontent.com", ".steamserver.net", ".digicert.com",
		// Domestic China CDN / GSLB scheduling zones (Alibaba, Tencent, Huawei, ByteDance, Baidu, Wangsu, Bilibili)
		".aliyuncs.com", ".alikunlun.com", ".kunlunsl.com", ".kunluncan.com", ".kunlunaq.com",
		".kunlunpi.com", ".kunlunar.com", ".kunlunca.com", ".kunlungr.com", ".tbcache.com", ".cdngslb.com",
		".cdnhwc1.com", ".cdnhwc2.com",
		".qcloudcdn.com", ".cdntips.net", ".cdntips.com", ".dnsv1.com", ".tdnsv8.com", ".tdnsv6.com", ".cdn-go.cn",
		".bytedns.net", ".bytedns1.com", ".bytefcdn.com", ".bytecdn.cn", ".bytecdntp.com", ".volcgslb.com", ".jomodns.com",
		".bdydns.com", ".baiduyuncdn.com", ".shifen.com", ".wshifen.com",
		".wsglb0.com", ".wscdns.com", ".lxdns.com", ".ourdvs.com", ".chinanetcenter.com",
		".bilivideo.cn", ".bilivideo.com", ".hdslb.com",
	} {
		if strings.HasSuffix(q, suf) {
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
	subLabels := parts[:len(parts)-baseLabels]
	// Narrowly exempt genuine DMARC / ACME / DKIM service records without allowing attackers
	// to prepend "_dmarc." / "_acme-challenge." / "._domainkey." to tunnel payloads.
	if (subLabels[0] == "_dmarc" || subLabels[0] == "_acme-challenge") && len(subLabels) <= 2 {
		if len(subLabels) == 1 || len(subLabels[1]) <= 24 {
			return "", 0, 0, false
		}
	}
	if len(subLabels) == 2 && subLabels[1] == "_domainkey" && len(subLabels[0]) <= 24 {
		return "", 0, 0, false
	}
	if len(subLabels) == 3 && subLabels[1] == "_domainkey" && len(subLabels[0]) <= 24 && len(subLabels[2]) <= 24 {
		return "", 0, 0, false
	}
	// Inspect subdomain labels (everything before baseZone).
	var encodedBuf strings.Builder
	for _, lbl := range subLabels {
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
	if (maxLabel >= 32 && entropy >= 3.6) ||
		(len(sub) >= 52 && maxLabel >= 24 && entropy >= 3.8) ||
		(len(sub) >= 48 && len(subLabels) >= 3 && maxLabel >= 12 && entropy >= 3.9) {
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
		if len(s.cBuf)+len(data) > 16384 {
			return nil, true
		}
		s.cBuf = append(s.cBuf, data...)
		// RFC 7230 §3.5: skip up to 2 leading empty CRLF lines before the request-line.
		skippedCRLF := 0
		for skippedCRLF < 2 && bytes.HasPrefix(s.cBuf, []byte("\r\n")) {
			s.cBuf = s.cBuf[2:]
			skippedCRLF++
		}
		if len(s.cBuf) == 0 || bytes.Equal(s.cBuf, []byte("\r")) {
			return nil, false
		}
		matched := false
		for _, m := range httpMethods {
			if len(s.cBuf) >= len(m) && bytes.HasPrefix(s.cBuf, m) {
				matched = true
				break
			}
			if len(s.cBuf) < len(m) && bytes.HasPrefix(m, s.cBuf) {
				matched = true
				break
			}
		}
		if !matched {
			return nil, true
		}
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
		var host string
		if method == "CONNECT" {
			// RFC 9110 §9.3.6: CONNECT authority-form request-target defines the real target host;
			// prefer it over Host: so forged Host headers cannot mask the proxied destination.
			host = sanitizeHTTPHost(path)
		}
		if host == "" {
			host = sanitizeHTTPHost(headers["host"])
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
	if len(s.sBuf)+len(data) > 16384 {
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

func sanitizeHTTPHost(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	// Properly split IPv6 "[addr]:port" or "host:port" without corrupting IPv6 colons.
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	} else if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	} else if strings.Count(s, ":") == 1 {
		if h, _, ok := strings.Cut(s, ":"); ok {
			s = h
		}
	}
	s = strings.TrimSpace(s)
	if len(s) == 0 || len(s) > 253 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '-' || c == '_' || c == ':' {
			continue
		}
		return ""
	}
	return s
}

var securityCriticalHTTPHeaders = map[string]struct{}{
	"host": {}, "upgrade": {}, "connection": {}, "content-type": {},
	"content-length": {}, "transfer-encoding": {}, "referer": {}, "user-agent": {},
	"padding": {}, "x-padding": {}, "x-accel-buffering": {},
	"sec-websocket-version": {}, "origin": {}, "x-cstp-version": {}, "x-cstp-address": {},
}

func parseHTTPHeaders(lines []string) map[string]string {
	headers := make(map[string]string, min(len(lines), 64))
	for _, line := range lines {
		if k, v, ok := strings.Cut(line, ":"); ok {
			lk := strings.ToLower(strings.TrimSpace(k))
			if lk == "" {
				continue
			}
			_, critical := securityCriticalHTTPHeaders[lk]
			if lk == "host" {
				// First Host header wins so trailing duplicate Host headers cannot smuggle a benign domain.
				if _, exists := headers[lk]; exists {
					continue
				}
			}
			if len(headers) < 64 || critical {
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
	s4PendingReq   protocol.Props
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
			if nMethods == 0 || nMethods > 255 {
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
		// RFC SOCKS4 server reply: VN=0x00, CD in 0x5A..0x5D (90..93).
		if s.sBuf[0] != 0x00 || s.sBuf[1] < 0x5a || s.sBuf[1] > 0x5d {
			return nil, true
		}
		rep := int(s.sBuf[1])
		s.state = socksDone
		props := protocol.Props{
			"detected": true,
			"version":  4,
			"resp":     protocol.Props{"rep": rep},
		}
		if s.s4PendingReq != nil {
			props["req"] = s.s4PendingReq
		}
		return &protocol.PropUpdate{
			Op:    protocol.UpdateMerge,
			Props: props,
		}, true

	case socks5WaitMethod:
		if dir != pkganalyzer.DirServerToClient {
			return nil, false
		}
		if len(s.sBuf) < 2 {
			return nil, false
		}
		// RFC 1928 server method selection begins with VER=0x05 + selected METHOD (allow pipelined replies >=2B).
		if s.sBuf[0] != 0x05 {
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
	// Defer emitting detected=true until the server confirms with a valid 8-byte SOCKS4 reply
	// (0x00 0x5A..0x5D) to eliminate false positives on arbitrary binary protocols starting with 0x04.
	s.s4PendingReq = protocol.Props{
		"cmd":      cmdName,
		"addr":     addr,
		"port":     int(port),
		"username": userID,
	}
	return nil, false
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
