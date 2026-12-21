// SPDX-License-Identifier: LicenseRef-MITNC-1.0

// ogml-extract is the zero-skew offline feature extraction CLI for OpenGFW ML training.
// It replays .pcap / .pcapng captures (using pure-Go gopacket/pcapgo, zero libpcap CGO)
// through the EXACT same Stage-1 parsers (dns, tls, quic, http), 5-minute endpoint stats
// aggregator, and ml.FlowFeatureExtractor used in production opengfwd — guaranteeing
// bit-identical feature schemas (verified via FNV-64a schema_hash) between offline
// offline training and online router inference.
package main

import (
	"bufio"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/classic"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/quic"
	tlsanalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/tls"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/classifier"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/ml"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
	pkgml "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/ml"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// FeatureRecord is one multi-window training/evaluation sample written as JSONL.
// All windows emitted by the same flow share identical flow_uid so Group+Temporal
// dataset splitting NEVER leaks windows of the same connection across splits.
type FeatureRecord struct {
	SchemaHash           string       `json:"schema_hash"`
	ExtractorVersion     string       `json:"extractor_version"`
	ExtractorFingerprint string       `json:"extractor_fingerprint"`
	IntelProfile         string       `json:"intel_profile"`
	FlowUID              string       `json:"flow_uid"`
	OrigFlowUID     string       `json:"orig_flow_uid"`
	SourceFile      string       `json:"source_file"`
	SiteGroup       string       `json:"site_group"`
	SessionID       string       `json:"session_id"`
	Stratum         string       `json:"stratum"`
	LabelFamily     string       `json:"label_family"`
	LabelID         uint16       `json:"label_id"`
	TimestampNS     int64        `json:"timestamp_ns"`
	Proto           string       `json:"proto"`
	WindowID        string       `json:"window_id"`
	PayloadPkts     uint32       `json:"payload_pkts"`
	BytesForwarded  uint64       `json:"bytes_forwarded"`
	HasPayloadBytes bool         `json:"has_payload_bytes"`
	TabFeats        []float32    `json:"tab_feats"`
	TabMissingMask  []uint8      `json:"tab_missing_mask"`
	SeqLen          int          `json:"seq_len"`
	SeqFeats        [][8]float32 `json:"seq_feats"`
	RawPktCount     uint16       `json:"raw_pkt_count"`
	RawBytesB64     string       `json:"raw_bytes_b64,omitempty"`
}

// M0ConnectionVerdict records the REAL Go Layer-1 + Layer-2 deterministic engine verdict for one PCAP flow.
type M0ConnectionVerdict struct {
	FlowUID     string `json:"flow_uid"`
	SourceFile  string `json:"source_file"`
	SessionID   string `json:"session_id"`
	SiteGroup   string `json:"site_group"`
	LabelFamily string `json:"label_family"`
	Stratum     string `json:"stratum"`
	Proto       string `json:"proto"`
	Detected    bool   `json:"m0_detected"`
	Category    string `json:"m0_category"`
	Protocol    string `json:"m0_protocol"`
	IsProxy     bool   `json:"m0_is_proxy"`
	IsVPN       bool   `json:"m0_is_vpn"`
	Reason      string `json:"m0_reason,omitempty"`
}

type schemaSummary struct {
	SchemaHash           string            `json:"schema_hash"`
	ExtractorVersion     string            `json:"extractor_version"`
	ExtractorFingerprint string            `json:"extractor_fingerprint"`
	IntelProfile         string            `json:"intel_profile"`
	TCPTabularDims       int               `json:"tcp_tabular_dims"`
	UDPTabularDims  int               `json:"udp_tabular_dims"`
	MaxSeqSteps     int               `json:"max_seq_steps"`
	SeqStepDims     int               `json:"seq_step_dims"`
	MaxRawPackets   int               `json:"max_raw_packets"`
	RawPacketBytes  int               `json:"raw_packet_bytes"`
	TCPFeatureNames []string          `json:"tcp_feature_names"`
	UDPFeatureNames []string          `json:"udp_feature_names"`
	Families        map[string]uint16 `json:"families"`
}

func main() {
	var (
		pcapPath    = flag.String("pcap", "", "Input .pcap / .pcapng file or directory")
		cesnetCSV   = flag.String("cesnet-csv", "", "Input CESNET-TLS22/QUIC22 CSV file")
		outPath     = flag.String("out", "", "Output JSONL file path (use .jsonl.gz for gzip compression; '-' for stdout)")
		labelFamily = flag.String("label", "benign_web_tls", "Canonical ProtocolFamily label (e.g. proxy_vless_xudp, vpn_wireguard, benign_web_tls)")
		stratum     = flag.String("stratum", "", "FPR stratification bucket (enterprise_vpn|gaming|video_conferencing|cdn_web|p2p_bulk|proxy)")
		sessionID   = flag.String("session", "default", "Capture session / time-window ID for Group+Temporal split")
		siteGroup   = flag.String("site-group", "", "Explicit site/domain group override (defaults to extracted SNI eTLD+1 or dst /24)")
		maxFlows    = flag.Int("max-flows", 0, "Optional cap on extracted flows (0 = unlimited)")
		includeRaw  = flag.Bool("include-raw", true, "Include base64 anonymized 6x256B raw bytes on W1/W_FINAL for M3 NetMamba ablation")
		evalM0      = flag.Bool("eval-m0", false, "Evaluate REAL Go Layer-1 + Layer-2 deterministic rules (M0) per connection on --pcap")
		printSchema = flag.Bool("print-schema", false, "Print canonical feature schema JSON + FNV-64a hash and exit")
	)
	flag.Parse()

	if *printSchema {
		printCanonicalSchema()
		return
	}

	fam, ok := parseFamily(*labelFamily)
	if !ok {
		fmt.Fprintf(os.Stderr, "error: unknown --label %q (run --print-schema to inspect valid families)\n", *labelFamily)
		os.Exit(2)
	}
	resolvedStratum := strings.TrimSpace(*stratum)
	if resolvedStratum == "" {
		resolvedStratum = inferStratum(fam)
	}

	if *pcapPath == "" && *cesnetCSV == "" {
		fmt.Fprintln(os.Stderr, "error: specify either --pcap <path> or --cesnet-csv <path> (or --print-schema)")
		flag.Usage()
		os.Exit(2)
	}

	writer, closer, err := openOutput(*outPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: open output: %v\n", err)
		os.Exit(1)
	}
	defer closer()

	schemaHex := fmt.Sprintf("0x%016x", pkgml.ComputeSchemaHash())
	start := time.Now()
	var totalFlows, totalWindows int

	if *pcapPath != "" {
		files, err := collectPCAPFiles(*pcapPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: scan pcap path: %v\n", err)
			os.Exit(1)
		}
		if len(files) == 0 {
			fmt.Fprintf(os.Stderr, "error: no .pcap/.pcapng files found in %q\n", *pcapPath)
			os.Exit(1)
		}
		for _, f := range files {
			remFlows := 0
			if *maxFlows > 0 {
				remFlows = *maxFlows - totalFlows
				if remFlows <= 0 {
					break
				}
			}
			if *evalM0 {
				nf, err := evaluateRealGoM0PCAP(f, extractOpts{
					schemaHex:   schemaHex,
					labelFamily: fam,
					stratum:     resolvedStratum,
					sessionID:   *sessionID,
					siteGroup:   *siteGroup,
					maxFlows:    remFlows,
					writer:      writer,
				})
				if err != nil {
					fmt.Fprintf(os.Stderr, "warn: m0 %s: %v\n", f, err)
					continue
				}
				totalFlows += nf
				if *maxFlows > 0 && totalFlows >= *maxFlows {
					break
				}
				continue
			}
			nf, nw, err := extractPCAPFile(f, extractOpts{
				schemaHex:   schemaHex,
				labelFamily: fam,
				stratum:     resolvedStratum,
				sessionID:   *sessionID,
				siteGroup:   *siteGroup,
				maxFlows:    remFlows,
				includeRaw:  *includeRaw,
				writer:      writer,
			})
			if err != nil {
				fmt.Fprintf(os.Stderr, "warn: %s: %v\n", f, err)
				continue
			}
			totalFlows += nf
			totalWindows += nw
			if *maxFlows > 0 && totalFlows >= *maxFlows {
				break
			}
		}
	}

	if *cesnetCSV != "" {
		nf, nw, err := extractCESNETCSV(*cesnetCSV, extractOpts{
			schemaHex:   schemaHex,
			labelFamily: fam,
			stratum:     resolvedStratum,
			sessionID:   *sessionID,
			siteGroup:   *siteGroup,
			maxFlows:    *maxFlows,
			includeRaw:  *includeRaw,
			writer:      writer,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: extract cesnet csv: %v\n", err)
			os.Exit(1)
		}
		totalFlows += nf
		totalWindows += nw
	}

	fmt.Fprintf(os.Stderr, "ogml-extract complete: flows=%d windows=%d schema=%s label=%s stratum=%s elapsed=%s\n",
		totalFlows, totalWindows, schemaHex, fam.String(), resolvedStratum, time.Since(start).Round(time.Millisecond))
}

func printCanonicalSchema() {
	fams := make(map[string]uint16, 24)
	for id := pkgml.ProtocolFamily(0); id <= pkgml.FamilyProxyDNSTunnel; id++ {
		name := id.String()
		if name != "unknown" || id == pkgml.FamilyUnknown {
			fams[name] = uint16(id)
		}
	}
	s := schemaSummary{
		SchemaHash:           fmt.Sprintf("0x%016x", pkgml.ComputeSchemaHash()),
		ExtractorVersion:     pkgml.FeatureExtractorVersion,
		ExtractorFingerprint: fmt.Sprintf("0x%016x", pkgml.ComputeExtractorFingerprint()),
		IntelProfile:         pkgml.FeatureIntelProfile,
		TCPTabularDims:       pkgml.TCPTabularDims,
		UDPTabularDims:  pkgml.UDPTabularDims,
		MaxSeqSteps:     pkgml.MaxSeqSteps,
		SeqStepDims:     pkgml.SeqStepDims,
		MaxRawPackets:   pkgml.MaxRawPackets,
		RawPacketBytes:  pkgml.RawPacketBytes,
		TCPFeatureNames: pkgml.TCPFeatureNames[:],
		UDPFeatureNames: pkgml.UDPFeatureNames[:],
		Families:        fams,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(s)
}

func parseFamily(name string) (pkgml.ProtocolFamily, bool) {
	want := strings.ToLower(strings.TrimSpace(name))
	if want == "unknown" {
		return pkgml.FamilyUnknown, true
	}
	f := pkgml.ParseFamily(want)
	if f == pkgml.FamilyUnknown {
		return pkgml.FamilyUnknown, false
	}
	return f, true
}

func inferStratum(fam pkgml.ProtocolFamily) string {
	switch {
	case fam.IsProxyFamily():
		return "proxy"
	case fam.IsEnterpriseVPNFamily():
		return "enterprise_vpn"
	case fam == pkgml.FamilyBenignGame:
		return "gaming"
	case fam == pkgml.FamilyBenignVideoSRTP:
		return "video_conferencing"
	case fam == pkgml.FamilyBenignP2PUTP || fam == pkgml.FamilyBenignBulk:
		return "p2p_bulk"
	default:
		return "cdn_web"
	}
}

func openOutput(path string) (*bufio.Writer, func(), error) {
	if path == "" || path == "-" {
		bw := bufio.NewWriterSize(os.Stdout, 256*1024)
		return bw, func() { _ = bw.Flush() }, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, nil, err
	}
	f, err := os.Create(path)
	if err != nil {
		return nil, nil, err
	}
	if strings.HasSuffix(strings.ToLower(path), ".gz") {
		gz := gzip.NewWriter(f)
		bw := bufio.NewWriterSize(gz, 256*1024)
		return bw, func() {
			_ = bw.Flush()
			_ = gz.Close()
			_ = f.Close()
		}, nil
	}
	bw := bufio.NewWriterSize(f, 256*1024)
	return bw, func() {
		_ = bw.Flush()
		_ = f.Close()
	}, nil
}

func collectPCAPFiles(root string) ([]string, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return []string{root}, nil
	}
	var out []string
	err = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		lower := strings.ToLower(d.Name())
		if strings.HasSuffix(lower, ".pcap") || strings.HasSuffix(lower, ".pcapng") || strings.HasSuffix(lower, ".cap") {
			out = append(out, p)
		}
		return nil
	})
	return out, err
}

type extractOpts struct {
	schemaHex   string
	labelFamily pkgml.ProtocolFamily
	stratum     string
	sessionID   string
	siteGroup   string
	maxFlows    int
	includeRaw  bool
	writer      *bufio.Writer
}

type flowKey struct {
	proto uint8
	aIP   [16]byte
	bIP   [16]byte
	aPort uint16
	bPort uint16
}

func canonicalFlowKey(proto uint8, srcIP, dstIP net.IP, srcPort, dstPort uint16) (flowKey, bool) {
	s16 := srcIP.To16()
	d16 := dstIP.To16()
	var k flowKey
	k.proto = proto
	cmp := strings.Compare(string(s16), string(d16))
	if cmp < 0 || (cmp == 0 && srcPort <= dstPort) {
		copy(k.aIP[:], s16)
		copy(k.bIP[:], d16)
		k.aPort = srcPort
		k.bPort = dstPort
		return k, true
	}
	copy(k.aIP[:], d16)
	copy(k.bIP[:], s16)
	k.aPort = dstPort
	k.bPort = srcPort
	return k, false
}

type offlineFlow struct {
	uid           string
	meta          protocol.FlowMeta
	clientKeySide bool // true if canonical a==client
	shared        *pkganalyzer.SharedFlowState
	extractor     *ml.FlowFeatureExtractor
	dnsTCP        pkganalyzer.TCPStream
	tlsTCP        pkganalyzer.TCPStream
	httpTCP       pkganalyzer.TCPStream
	dnsUDP        pkganalyzer.UDPStream
	quicUDP       pkganalyzer.UDPStream
	lastSeen      time.Time
	emittedAny    bool
}

func flushPendingDNS(shared *pkganalyzer.SharedFlowState, hub pkgintel.Hub) {
	if shared == nil || len(shared.PendingDNSObservations) == 0 || hub == nil {
		return
	}
	if scoped, ok := hub.(pkgintel.ScopedDNSRecorder); ok {
		for _, obs := range shared.PendingDNSObservations {
			scoped.RecordDNSObservation(obs)
		}
	} else {
		for _, obs := range shared.PendingDNSObservations {
			hub.RecordDNS(obs.Domain, obs.IPs, obs.TTL)
		}
	}
	shared.PendingDNSObservations = shared.PendingDNSObservations[:0]
}

// normalizeLabDstIP maps RFC1918 lab WAN destinations (e.g. 172.30.2.x / 172.30.3.x in Docker
// dual-hop captures) onto RFC5737 TEST-NET-2 public-range IPs so IntelHub's 5-minute endpoint
// statistics record lab WAN servers identically to real Internet WAN endpoints.
func normalizeLabDstIP(ip net.IP) net.IP {
	if ip4 := ip.To4(); ip4 != nil && ip4[0] == 172 && ip4[1] == 30 && ip4[2] >= 2 {
		return net.IPv4(198, 51, byte(100+ip4[2]), ip4[3])
	}
	return ip
}

// labNormalizingHub wraps *intel.Hub so lab RFC1918 DNS A-records observed inside Docker
// dual-hop PCAPs are normalized identically to FlowMeta.DstIP via normalizeLabDstIP.
// Strictly label-blind: depends solely on observed packet IPs.
type labNormalizingHub struct {
	*intel.Hub
}

func (h *labNormalizingHub) RecordDNS(domain string, ips []net.IP, ttl time.Duration) {
	norm := make([]net.IP, len(ips))
	for i, ip := range ips {
		norm[i] = normalizeLabDstIP(ip)
	}
	h.Hub.RecordDNS(domain, norm, ttl)
}

func (h *labNormalizingHub) RecordDNSObservation(obs pkgintel.DNSObservation) {
	norm := make([]net.IP, len(obs.IPs))
	for i, ip := range obs.IPs {
		norm[i] = normalizeLabDstIP(ip)
	}
	obs.IPs = norm
	h.Hub.RecordDNSObservation(obs)
}

func extractPCAPFile(path string, opts extractOpts) (int, int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()

	// Detect pcapng vs classic pcap by first 4 magic bytes.
	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return 0, 0, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, 0, err
	}

	var src gopacket.PacketDataSource
	var linkType layers.LinkType
	if binary.LittleEndian.Uint32(magic[:]) == 0x0a0d0d0a {
		ngr, err := pcapgo.NewNgReader(f, pcapgo.DefaultNgReaderOptions)
		if err != nil {
			return 0, 0, fmt.Errorf("pcapng reader: %w", err)
		}
		src = ngr
		linkType = ngr.LinkType()
	} else {
		pr, err := pcapgo.NewReader(f)
		if err != nil {
			return 0, 0, fmt.Errorf("pcap reader: %w", err)
		}
		src = pr
		linkType = pr.LinkType()
	}

	// Strictly label-blind intelligence hub: ONLY real DNS packets observed inside the PCAP
	// populate the DNS cache. Changing --label NEVER alters any extracted feature byte!
	hub := &labNormalizingHub{Hub: intel.NewHub(config.IntelConfig{}, nil)}

	dnsA := &classic.DNSAnalyzer{}
	tlsA := &tlsanalyzer.Analyzer{}
	httpA := &classic.HTTPAnalyzer{}
	quicA := &quic.Analyzer{}

	flows := make(map[flowKey]*offlineFlow, 512)
	flowOrder := make([]*offlineFlow, 0, 512)
	var nextStreamID int64
	totalWindows := 0
	baseFile := filepath.Base(path)
	enc := json.NewEncoder(opts.writer)

	emitWindow := func(fl *offlineFlow, req pkgml.FlowRequest, ts time.Time) {
		rec := buildUnlabeledRecord(fl, fl.uid, req, ts, baseFile, true, opts.schemaHex, opts.sessionID, opts.siteGroup, opts.includeRaw)
		annotateRecord(&rec, opts.labelFamily, opts.stratum)
		if err := enc.Encode(rec); err == nil {
			totalWindows++
			fl.emittedAny = true
		}
	}

	for {
		data, ci, err := src.ReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			break
		}
		pkt := gopacket.NewPacket(data, linkType, gopacket.NoCopy)
		netLayer := pkt.NetworkLayer()
		trLayer := pkt.TransportLayer()
		if netLayer == nil || trLayer == nil {
			continue
		}
		var srcIP, dstIP net.IP
		switch nl := netLayer.(type) {
		case *layers.IPv4:
			srcIP = append(net.IP(nil), nl.SrcIP...)
			dstIP = append(net.IP(nil), nl.DstIP...)
		case *layers.IPv6:
			srcIP = append(net.IP(nil), nl.SrcIP...)
			dstIP = append(net.IP(nil), nl.DstIP...)
		default:
			continue
		}

		ts := ci.Timestamp
		if ts.IsZero() {
			ts = time.Now()
		}

		switch tr := trLayer.(type) {
		case *layers.TCP:
			key, sideA := canonicalFlowKey(6, srcIP, dstIP, uint16(tr.SrcPort), uint16(tr.DstPort))
			fl, ok := flows[key]
			if !ok {
				if opts.maxFlows > 0 && len(flows) >= opts.maxFlows {
					continue
				}
				nextStreamID++
				meta := protocol.FlowMeta{
					StreamID:  nextStreamID,
					Proto:     protocol.ProtoTCP,
					SrcIP:     srcIP,
					DstIP:     normalizeLabDstIP(dstIP),
					SrcPort:   uint16(tr.SrcPort),
					DstPort:   uint16(tr.DstPort),
					FirstSeen: ts,
				}
				shared := &pkganalyzer.SharedFlowState{}
				ctx := pkganalyzer.Context{Flow: meta, Intel: hub, Shared: shared}
				var ext *ml.FlowFeatureExtractor
				if meta.DstPort != 53 && meta.SrcPort != 53 {
					ext = ml.NewFlowFeatureExtractor(meta, hub, shared, ts)
				}
				fl = &offlineFlow{
					uid:           computeFlowUID(baseFile, opts.sessionID, nextStreamID, meta),
					meta:          meta,
					clientKeySide: sideA,
					shared:        shared,
					extractor:     ext,
					dnsTCP:        dnsA.NewTCPStream(ctx),
					tlsTCP:        tlsA.NewTCPStream(ctx),
					httpTCP:       httpA.NewTCPStream(ctx),
					lastSeen:      ts,
				}
				flows[key] = fl
				flowOrder = append(flowOrder, fl)
			}
			fl.lastSeen = ts
			fl.shared.SetLastPacketTime(ts)
			dir := pkganalyzer.DirClientToServer
			if sideA != fl.clientKeySide {
				dir = pkganalyzer.DirServerToClient
			}
			// Exact capture-point TCP 3-way handshake timing (T_RTT).
			if tr.SYN && !tr.ACK && fl.shared.Timing.SYNTime.IsZero() {
				fl.shared.Timing.SYNTime = ts
			} else if tr.SYN && tr.ACK && fl.shared.Timing.SYNACKTime.IsZero() {
				fl.shared.Timing.SYNACKTime = ts
				if !fl.shared.Timing.SYNTime.IsZero() && ts.After(fl.shared.Timing.SYNTime) {
					fl.shared.Timing.TCPRTT = ts.Sub(fl.shared.Timing.SYNTime)
				}
			} else if !tr.SYN && tr.ACK && dir == pkganalyzer.DirClientToServer && fl.shared.Timing.ClientACKTime.IsZero() && !fl.shared.Timing.SYNACKTime.IsZero() {
				fl.shared.Timing.ClientACKTime = ts
				if fl.shared.Timing.TCPRTT == 0 && !fl.shared.Timing.SYNTime.IsZero() && ts.After(fl.shared.Timing.SYNTime) {
					fl.shared.Timing.TCPRTT = ts.Sub(fl.shared.Timing.SYNTime)
				}
			}

			payload := tr.Payload
			if len(payload) > 0 {
				if fl.dnsTCP != nil {
					if _, done := fl.dnsTCP.Feed(dir, false, false, 0, payload); done {
						fl.dnsTCP = nil
					}
					flushPendingDNS(fl.shared, hub)
				}
				if fl.tlsTCP != nil {
					if _, done := fl.tlsTCP.Feed(dir, false, false, 0, payload); done {
						fl.tlsTCP = nil
					}
				}
				if fl.httpTCP != nil {
					if _, done := fl.httpTCP.Feed(dir, false, false, 0, payload); done {
						fl.httpTCP = nil
					}
				}
				if fl.extractor != nil {
					if win, ready := fl.extractor.ObservePayload(dir, payload, ts); ready {
						req := fl.extractor.BuildRequest(win, 0, ts)
						emitWindow(fl, req, ts)
					}
				}
			}
			if (tr.FIN || tr.RST) && fl.extractor != nil {
				if req, hasFinal := fl.extractor.Close(ts); hasFinal && req != nil {
					emitWindow(fl, *req, ts)
				}
			}

		case *layers.UDP:
			key, sideA := canonicalFlowKey(17, srcIP, dstIP, uint16(tr.SrcPort), uint16(tr.DstPort))
			fl, ok := flows[key]
			if !ok {
				if opts.maxFlows > 0 && len(flows) >= opts.maxFlows {
					continue
				}
				nextStreamID++
				meta := protocol.FlowMeta{
					StreamID:  nextStreamID,
					Proto:     protocol.ProtoUDP,
					SrcIP:     srcIP,
					DstIP:     normalizeLabDstIP(dstIP),
					SrcPort:   uint16(tr.SrcPort),
					DstPort:   uint16(tr.DstPort),
					FirstSeen: ts,
				}
				shared := &pkganalyzer.SharedFlowState{}
				ctx := pkganalyzer.Context{Flow: meta, Intel: hub, Shared: shared}
				var ext *ml.FlowFeatureExtractor
				if meta.DstPort != 53 && meta.SrcPort != 53 {
					ext = ml.NewFlowFeatureExtractor(meta, hub, shared, ts)
				}
				fl = &offlineFlow{
					uid:           computeFlowUID(baseFile, opts.sessionID, nextStreamID, meta),
					meta:          meta,
					clientKeySide: sideA,
					shared:        shared,
					extractor:     ext,
					dnsUDP:        dnsA.NewUDPStream(ctx),
					quicUDP:       quicA.NewUDPStream(ctx),
					lastSeen:      ts,
				}
				flows[key] = fl
				flowOrder = append(flowOrder, fl)
			}
			fl.lastSeen = ts
			fl.shared.SetLastPacketTime(ts)
			dir := pkganalyzer.DirClientToServer
			if sideA != fl.clientKeySide {
				dir = pkganalyzer.DirServerToClient
			}
			payload := tr.Payload
			if len(payload) == 0 {
				continue
			}
			if fl.dnsUDP != nil {
				if _, done := fl.dnsUDP.Feed(dir, payload); done {
					fl.dnsUDP = nil
				}
				flushPendingDNS(fl.shared, hub)
			}
			// Skip pure DNS port-53 control flows from ML training records (still kept in hub DNS cache!).
			if fl.meta.DstPort == 53 || fl.meta.SrcPort == 53 {
				continue
			}
			if fl.quicUDP != nil {
				if _, done := fl.quicUDP.Feed(dir, payload); done {
					fl.quicUDP = nil
				}
			}
			if fl.extractor != nil {
				if win, ready := fl.extractor.ObservePayload(dir, payload, ts); ready {
					req := fl.extractor.BuildRequest(win, 0, ts)
					emitWindow(fl, req, ts)
				}
			}
		}
	}

	// Emit W_FINAL deterministically (insertion order) for short flows remaining at EOF.
	emittedFlows := 0
	for _, fl := range flowOrder {
		if fl.meta.DstPort == 53 || fl.meta.SrcPort == 53 || fl.extractor == nil {
			continue
		}
		fl.shared.Timing.LastPacketTime = fl.lastSeen
		if req, hasFinal := fl.extractor.Close(fl.lastSeen); hasFinal && req != nil {
			emitWindow(fl, *req, fl.lastSeen)
		}
		if fl.emittedAny {
			emittedFlows++
		}
	}
	return emittedFlows, totalWindows, nil
}

// buildUnlabeledRecord constructs all model inputs strictly WITHOUT access to ground-truth labels
// or strata, guaranteeing label invariance by construction.
func buildUnlabeledRecord(
	fl *offlineFlow,
	origFlowUID string,
	req pkgml.FlowRequest,
	ts time.Time,
	sourceFile string,
	hasPayloadBytes bool,
	schemaHex string,
	sessionID string,
	siteGroupOverride string,
	includeRaw bool,
) FeatureRecord {
	tabDim := pkgml.TCPTabularDims
	protoStr := "tcp"
	if req.Proto == 17 {
		tabDim = pkgml.UDPTabularDims
		protoStr = "udp"
	}
	tab := make([]float32, tabDim)
	missing := make([]uint8, tabDim)
	copy(tab, req.TabFeats[:tabDim])
	for i, v := range tab {
		if math.IsNaN(float64(v)) || math.IsInf(float64(v), 0) {
			tab[i] = 0
			missing[i] = 1
		}
	}

	seqLen := int(req.SeqLen)
	if seqLen > pkgml.MaxSeqSteps {
		seqLen = pkgml.MaxSeqSteps
	}
	seq := make([][8]float32, seqLen)
	for i := 0; i < seqLen; i++ {
		seq[i] = req.SeqFeats[i]
		for j := 0; j < 8; j++ {
			if math.IsNaN(float64(seq[i][j])) || math.IsInf(float64(seq[i][j]), 0) {
				seq[i][j] = 0
			}
		}
	}

	rawB64 := ""
	if hasPayloadBytes && includeRaw && req.RawPktCount > 0 && (req.Window == pkgml.WindowEarly || req.Window == pkgml.WindowFinal) {
		n := int(req.RawPktCount)
		if n > pkgml.MaxRawPackets {
			n = pkgml.MaxRawPackets
		}
		buf := make([]byte, n*pkgml.RawPacketBytes)
		for i := 0; i < n; i++ {
			copy(buf[i*pkgml.RawPacketBytes:(i+1)*pkgml.RawPacketBytes], req.RawBytes[i][:])
		}
		rawB64 = base64.StdEncoding.EncodeToString(buf)
	}

	sg := siteGroupOverride
	if sg == "" {
		sg = deriveSiteGroup(fl.shared, fl.meta.DstIP)
	}
	if origFlowUID == "" {
		origFlowUID = fl.uid
	}

	return FeatureRecord{
		SchemaHash:           schemaHex,
		ExtractorVersion:     pkgml.FeatureExtractorVersion,
		ExtractorFingerprint: fmt.Sprintf("0x%016x", pkgml.ComputeExtractorFingerprint()),
		IntelProfile:         pkgml.FeatureIntelProfile,
		FlowUID:              fl.uid,
		OrigFlowUID:     origFlowUID,
		SourceFile:      sourceFile,
		SiteGroup:       sg,
		SessionID:       sessionID,
		TimestampNS:     ts.UnixNano(),
		Proto:           protoStr,
		WindowID:        req.Window.String(),
		PayloadPkts:     req.PayloadPkts,
		BytesForwarded:  req.BytesForwarded,
		HasPayloadBytes: hasPayloadBytes,
		TabFeats:        tab,
		TabMissingMask:  missing,
		SeqLen:          seqLen,
		SeqFeats:        seq,
		RawPktCount:     req.RawPktCount,
		RawBytesB64:     rawB64,
	}
}

// annotateRecord attaches ground-truth evaluation labels strictly AFTER feature extraction completes.
func annotateRecord(rec *FeatureRecord, fam pkgml.ProtocolFamily, stratum string) {
	rec.LabelFamily = fam.String()
	rec.LabelID = uint16(fam)
	rec.Stratum = stratum
}

func deriveSiteGroup(shared *pkganalyzer.SharedFlowState, dstIP net.IP) string {
	sni := ""
	if shared != nil {
		if shared.TLS.SNI != "" {
			sni = shared.TLS.SNI
		} else if shared.QUIC.SNI != "" {
			sni = shared.QUIC.SNI
		}
	}
	if sni != "" {
		parts := strings.Split(strings.ToLower(strings.TrimSuffix(sni, ".")), ".")
		if len(parts) >= 2 {
			return parts[len(parts)-2] + "." + parts[len(parts)-1]
		}
		return sni
	}
	if ip4 := dstIP.To4(); ip4 != nil {
		return fmt.Sprintf("%d.%d.%d.0/24", ip4[0], ip4[1], ip4[2])
	}
	if dstIP != nil {
		return dstIP.String()
	}
	return "unknown_site"
}

func computeFlowUID(file, session string, seq int64, meta protocol.FlowMeta) string {
	h := fnv.New64a()
	_, _ = fmt.Fprintf(h, "%s|%s|%d|%s|%s:%d->%s:%d",
		file, session, seq, meta.Proto, meta.SrcIP, meta.SrcPort, meta.DstIP, meta.DstPort)
	return fmt.Sprintf("%016x", h.Sum64())
}

// extractCESNETCSV ingests CESNET-TLS22 / CESNET-QUIC22 / Zenodo PPI CSV flows (containing
// authentic packet timing, direction, and size arrays) WITHOUT fabricating endpoints, DNS cache,
// TLS/QUIC handshakes, or synthetic payload bytes, and WITHOUT reading ground-truth labels
// during feature extraction. Unavailable payload/context fields remain explicitly NaN in
// FlowFeatureExtractor and are recorded in tab_missing_mask.
func extractCESNETCSV(path string, opts extractOpts) (int, int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()

	var r io.Reader = f
	if strings.HasSuffix(strings.ToLower(path), ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return 0, 0, err
		}
		defer gz.Close()
		r = gz
	}

	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	header, err := cr.Read()
	if err != nil {
		return 0, 0, err
	}
	colIdx := make(map[string]int, len(header))
	for i, h := range header {
		colIdx[strings.ToUpper(strings.TrimSpace(h))] = i
	}
	ppiCol, hasPPI := colIdx["PPI"]
	if !hasPPI {
		return 0, 0, fmt.Errorf("CESNET CSV missing PPI column")
	}

	enc := json.NewEncoder(opts.writer)
	baseFile := filepath.Base(path)
	flows, windows := 0, 0
	// Infer default transport strictly from file/column metadata, NEVER from --label!
	fileHintUDP := strings.Contains(strings.ToLower(baseFile), "quic") || strings.Contains(strings.ToLower(baseFile), "wireguard")

	for rowNum := 1; ; rowNum++ {
		row, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil || ppiCol >= len(row) {
			continue
		}
		if opts.maxFlows > 0 && flows >= opts.maxFlows {
			break
		}
		ppiRaw := strings.TrimSpace(row[ppiCol])
		var ppi [3][]float64 // [inter_packet_times_ms, directions (+1/-1), sizes]
		if err := json.Unmarshal([]byte(ppiRaw), &ppi); err != nil || len(ppi[2]) == 0 {
			continue
		}

		proto := protocol.ProtoTCP
		if fileHintUDP {
			proto = protocol.ProtoUDP
		}
		if pCol, ok := colIdx["PROTOCOL"]; ok && pCol < len(row) {
			switch strings.TrimSpace(row[pCol]) {
			case "17":
				proto = protocol.ProtoUDP
			case "6":
				proto = protocol.ProtoTCP
			}
		}
		dstPort := uint16(443)
		if dpCol, ok := colIdx["DST_PORT"]; ok && dpCol < len(row) {
			if p, err := strconv.Atoi(strings.TrimSpace(row[dpCol])); err == nil && p > 0 && p < 65536 {
				dstPort = uint16(p)
			}
		}
		appName := opts.siteGroup
		if appName == "" {
			if aCol, ok := colIdx["APP"]; ok && aCol < len(row) && strings.TrimSpace(row[aCol]) != "" {
				appName = strings.ToLower(strings.TrimSpace(row[aCol]))
			} else {
				appName = "cesnet_app"
			}
		}
		origFlowUID := ""
		if oCol, ok := colIdx["ORIG_FLOW_ID"]; ok && oCol < len(row) {
			origFlowUID = strings.TrimSpace(row[oCol])
		}

		// Strictly label-blind feature extraction: NO IntelHub DNS seeding, NO synthetic IPs for
		// cross-flow aggregation, NO fabricated TLS/QUIC/RTT state, NO synthetic payload bytes!
		baseTS := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(rowNum) * 200 * time.Millisecond)
		meta := protocol.FlowMeta{
			StreamID:  int64(rowNum),
			Proto:     proto,
			DstPort:   dstPort,
			FirstSeen: baseTS,
		}
		shared := &pkganalyzer.SharedFlowState{}
		ext := ml.NewFlowFeatureExtractor(meta, nil, shared, baseTS)
		uid := computeFlowUID(baseFile, opts.sessionID, int64(rowNum), meta)
		if origFlowUID == "" {
			origFlowUID = uid
		}
		fl := &offlineFlow{
			uid:       uid,
			meta:      meta,
			shared:    shared,
			extractor: ext,
		}

		// Determine ground-truth label & stratum ONLY for post-extraction annotation.
		rowFam := opts.labelFamily
		rowStratum := opts.stratum
		if cCol, ok := colIdx["CATEGORY"]; ok && cCol < len(row) {
			catLow := strings.ToLower(strings.TrimSpace(row[cCol]))
			switch {
			case strings.Contains(catLow, "videoconf") || strings.Contains(catLow, "streaming") || strings.Contains(catLow, "voip"):
				rowStratum = "video_conferencing"
			case strings.Contains(catLow, "game"):
				rowStratum = "gaming"
			case strings.Contains(catLow, "file sharing") || strings.Contains(catLow, "p2p") || strings.Contains(catLow, "software update"):
				rowStratum = "p2p_bulk"
			case strings.Contains(catLow, "vpn"):
				rowStratum = "enterprise_vpn"
				if rowFam < pkgml.FamilyVPNWireGuard || rowFam > pkgml.FamilyVPNSSL {
					rowFam = pkgml.FamilyVPNSSL
				}
			default:
				rowStratum = "cdn_web"
			}
		}

		curTS := baseTS
		nPkts := len(ppi[2])
		for i := 0; i < nPkts; i++ {
			if i < len(ppi[0]) && ppi[0][i] > 0 {
				curTS = curTS.Add(time.Duration(ppi[0][i] * float64(time.Millisecond)))
			}
			sz := int(ppi[2][i])
			if sz <= 0 {
				continue
			}
			if sz > 1460 {
				sz = 1460
			}
			dir := pkganalyzer.DirClientToServer
			if i < len(ppi[1]) && ppi[1][i] < 0 {
				dir = pkganalyzer.DirServerToClient
			}
			fl.shared.Timing.LastPacketTime = curTS
			if win, ready := ext.ObservePacketMeta(dir, sz, curTS); ready {
				req := ext.BuildRequest(win, 0, curTS)
				rec := buildUnlabeledRecord(fl, origFlowUID, req, curTS, baseFile, false, opts.schemaHex, opts.sessionID, appName, false)
				annotateRecord(&rec, rowFam, rowStratum)
				if err := enc.Encode(rec); err == nil {
					windows++
					fl.emittedAny = true
				}
			}
		}
		fl.shared.Timing.LastPacketTime = curTS
		if req, hasFinal := ext.Close(curTS); hasFinal && req != nil {
			rec := buildUnlabeledRecord(fl, origFlowUID, *req, curTS, baseFile, false, opts.schemaHex, opts.sessionID, appName, false)
			annotateRecord(&rec, rowFam, rowStratum)
			if err := enc.Encode(rec); err == nil {
				windows++
				fl.emittedAny = true
			}
		}
		if fl.emittedAny {
			flows++
		}
	}
	return flows, windows, nil
}

// evaluateRealGoM0PCAP replays a PCAP file through the COMPLETE real Go Layer-1 rule analyzers
// (analyzers.DefaultRegistry() excluding "ml") and Layer-2 classifier (classifier.Classify) to
// produce ground-truth per-connection M0 verdicts with exact FlowUID parity against extractPCAPFile.
func evaluateRealGoM0PCAP(path string, opts extractOpts) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return 0, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}

	var src gopacket.PacketDataSource
	var linkType layers.LinkType
	if binary.LittleEndian.Uint32(magic[:]) == 0x0a0d0d0a {
		ngr, err := pcapgo.NewNgReader(f, pcapgo.DefaultNgReaderOptions)
		if err != nil {
			return 0, fmt.Errorf("pcapng reader: %w", err)
		}
		src = ngr
		linkType = ngr.LinkType()
	} else {
		pr, err := pcapgo.NewReader(f)
		if err != nil {
			return 0, fmt.Errorf("pcap reader: %w", err)
		}
		src = pr
		linkType = pr.LinkType()
	}

	// Strictly label-blind lab-normalizing hub + real Layer-1 analyzers (excluding Stage-2.5 ML).
	hub := &labNormalizingHub{Hub: intel.NewHub(config.IntelConfig{}, nil)}
	var m0Analyzers []pkganalyzer.Analyzer
	for _, a := range analyzers.DefaultRegistry() {
		if a.Name() == "ml" {
			continue
		}
		m0Analyzers = append(m0Analyzers, a)
	}

	type m0TCPInst struct {
		name   string
		stream pkganalyzer.TCPStream
		done   bool
	}
	type m0UDPInst struct {
		name   string
		stream pkganalyzer.UDPStream
		done   bool
	}
	type m0Flow struct {
		uid           string
		meta          protocol.FlowMeta
		clientKeySide bool
		shared        *pkganalyzer.SharedFlowState
		bag           protocol.PropertyBag
		tcpInsts      []m0TCPInst
		udpInsts      []m0UDPInst
		lastSeen      time.Time
		payloadPkts   uint32
		verdict       classifier.Result
	}

	mergeUpdate := func(fl *m0Flow, name string, upd *protocol.PropUpdate) {
		if upd == nil {
			return
		}
		switch upd.Op {
		case protocol.UpdateDelete:
			delete(fl.bag, name)
		case protocol.UpdateReplace:
			cp := make(protocol.Props, len(upd.Props))
			for k, v := range upd.Props {
				cp[k] = v
			}
			fl.bag[name] = cp
		case protocol.UpdateMerge:
			dst := fl.bag[name]
			if dst == nil {
				dst = make(protocol.Props, len(upd.Props))
				fl.bag[name] = dst
			}
			for k, v := range upd.Props {
				dst[k] = v
			}
		default:
			if len(upd.Props) == 0 {
				return
			}
		}
		if res := classifier.Classify(fl.meta, fl.bag, hub); res.Detected {
			if !fl.verdict.Detected || (fl.verdict.Category != protocol.CategoryCircumvention && res.Category == protocol.CategoryCircumvention) {
				fl.verdict = res
			}
		}
	}

	flows := make(map[flowKey]*m0Flow, 512)
	flowOrder := make([]*m0Flow, 0, 512)
	var nextStreamID int64
	baseFile := filepath.Base(path)

	for {
		data, ci, err := src.ReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			break
		}
		pkt := gopacket.NewPacket(data, linkType, gopacket.NoCopy)
		netLayer := pkt.NetworkLayer()
		trLayer := pkt.TransportLayer()
		if netLayer == nil || trLayer == nil {
			continue
		}
		var srcIP, dstIP net.IP
		switch nl := netLayer.(type) {
		case *layers.IPv4:
			srcIP = append(net.IP(nil), nl.SrcIP...)
			dstIP = append(net.IP(nil), nl.DstIP...)
		case *layers.IPv6:
			srcIP = append(net.IP(nil), nl.SrcIP...)
			dstIP = append(net.IP(nil), nl.DstIP...)
		default:
			continue
		}
		ts := ci.Timestamp
		if ts.IsZero() {
			ts = time.Now()
		}

		switch tr := trLayer.(type) {
		case *layers.TCP:
			key, sideA := canonicalFlowKey(6, srcIP, dstIP, uint16(tr.SrcPort), uint16(tr.DstPort))
			fl, ok := flows[key]
			if !ok {
				if opts.maxFlows > 0 && len(flows) >= opts.maxFlows {
					continue
				}
				nextStreamID++
				meta := protocol.FlowMeta{
					StreamID:  nextStreamID,
					Proto:     protocol.ProtoTCP,
					SrcIP:     srcIP,
					DstIP:     normalizeLabDstIP(dstIP),
					SrcPort:   uint16(tr.SrcPort),
					DstPort:   uint16(tr.DstPort),
					FirstSeen: ts,
				}
				shared := &pkganalyzer.SharedFlowState{}
				ctx := pkganalyzer.Context{Flow: meta, Intel: hub, Shared: shared}
				fl = &m0Flow{
					uid:           computeFlowUID(baseFile, opts.sessionID, nextStreamID, meta),
					meta:          meta,
					clientKeySide: sideA,
					shared:        shared,
					bag:           make(protocol.PropertyBag, 8),
					lastSeen:      ts,
				}
				for _, a := range m0Analyzers {
					if ta, ok := a.(pkganalyzer.TCPAnalyzer); ok {
						if st := ta.NewTCPStream(ctx); st != nil {
							fl.tcpInsts = append(fl.tcpInsts, m0TCPInst{name: a.Name(), stream: st})
						}
					}
				}
				flows[key] = fl
				flowOrder = append(flowOrder, fl)
			}
			fl.lastSeen = ts
			fl.shared.SetLastPacketTime(ts)
			dir := pkganalyzer.DirClientToServer
			if sideA != fl.clientKeySide {
				dir = pkganalyzer.DirServerToClient
			}
			if tr.SYN && !tr.ACK && fl.shared.Timing.SYNTime.IsZero() {
				fl.shared.Timing.SYNTime = ts
			} else if tr.SYN && tr.ACK && fl.shared.Timing.SYNACKTime.IsZero() {
				fl.shared.Timing.SYNACKTime = ts
				if !fl.shared.Timing.SYNTime.IsZero() && ts.After(fl.shared.Timing.SYNTime) {
					fl.shared.Timing.TCPRTT = ts.Sub(fl.shared.Timing.SYNTime)
				}
			}
			if len(tr.Payload) > 0 {
				fl.payloadPkts++
				for i := range fl.tcpInsts {
					if fl.tcpInsts[i].done {
						continue
					}
					upd, done := fl.tcpInsts[i].stream.Feed(dir, false, false, 0, tr.Payload)
					if done {
						fl.tcpInsts[i].done = true
					}
					flushPendingDNS(fl.shared, hub)
					mergeUpdate(fl, fl.tcpInsts[i].name, upd)
				}
			}
			if tr.FIN || tr.RST {
				for i := range fl.tcpInsts {
					if fl.tcpInsts[i].done {
						continue
					}
					upd := fl.tcpInsts[i].stream.Close(false)
					fl.tcpInsts[i].done = true
					mergeUpdate(fl, fl.tcpInsts[i].name, upd)
				}
			}

		case *layers.UDP:
			key, sideA := canonicalFlowKey(17, srcIP, dstIP, uint16(tr.SrcPort), uint16(tr.DstPort))
			fl, ok := flows[key]
			if !ok {
				if opts.maxFlows > 0 && len(flows) >= opts.maxFlows {
					continue
				}
				nextStreamID++
				meta := protocol.FlowMeta{
					StreamID:  nextStreamID,
					Proto:     protocol.ProtoUDP,
					SrcIP:     srcIP,
					DstIP:     normalizeLabDstIP(dstIP),
					SrcPort:   uint16(tr.SrcPort),
					DstPort:   uint16(tr.DstPort),
					FirstSeen: ts,
				}
				shared := &pkganalyzer.SharedFlowState{}
				ctx := pkganalyzer.Context{Flow: meta, Intel: hub, Shared: shared}
				fl = &m0Flow{
					uid:           computeFlowUID(baseFile, opts.sessionID, nextStreamID, meta),
					meta:          meta,
					clientKeySide: sideA,
					shared:        shared,
					bag:           make(protocol.PropertyBag, 8),
					lastSeen:      ts,
				}
				for _, a := range m0Analyzers {
					if ua, ok := a.(pkganalyzer.UDPAnalyzer); ok {
						if st := ua.NewUDPStream(ctx); st != nil {
							fl.udpInsts = append(fl.udpInsts, m0UDPInst{name: a.Name(), stream: st})
						}
					}
				}
				flows[key] = fl
				flowOrder = append(flowOrder, fl)
			}
			fl.lastSeen = ts
			fl.shared.SetLastPacketTime(ts)
			dir := pkganalyzer.DirClientToServer
			if sideA != fl.clientKeySide {
				dir = pkganalyzer.DirServerToClient
			}
			if len(tr.Payload) > 0 {
				fl.payloadPkts++
				for i := range fl.udpInsts {
					if fl.udpInsts[i].done {
						continue
					}
					upd, done := fl.udpInsts[i].stream.Feed(dir, tr.Payload)
					if done {
						fl.udpInsts[i].done = true
					}
					flushPendingDNS(fl.shared, hub)
					mergeUpdate(fl, fl.udpInsts[i].name, upd)
				}
			}
		}
	}

	// Close remaining streams and emit one deterministic M0ConnectionVerdict per flow.
	enc := json.NewEncoder(opts.writer)
	emitted := 0
	vpnProtos := map[string]bool{
		"wireguard": true, "openvpn": true, "ipsec": true,
		"softether": true, "sstp": true, "anyconnect": true,
		"tailscale": true, "zerotier": true,
	}
	sort.SliceStable(flowOrder, func(i, j int) bool {
		return flowOrder[i].meta.StreamID < flowOrder[j].meta.StreamID
	})
	for _, fl := range flowOrder {
		if fl.meta.DstPort == 53 || fl.meta.SrcPort == 53 || fl.payloadPkts < 2 {
			continue
		}
		fl.shared.Timing.LastPacketTime = fl.lastSeen
		for i := range fl.tcpInsts {
			if !fl.tcpInsts[i].done {
				upd := fl.tcpInsts[i].stream.Close(false)
				fl.tcpInsts[i].done = true
				mergeUpdate(fl, fl.tcpInsts[i].name, upd)
			}
		}
		for i := range fl.udpInsts {
			if !fl.udpInsts[i].done {
				upd := fl.udpInsts[i].stream.Close(false)
				fl.udpInsts[i].done = true
				mergeUpdate(fl, fl.udpInsts[i].name, upd)
			}
		}
		sg := opts.siteGroup
		if sg == "" {
			sg = deriveSiteGroup(fl.shared, fl.meta.DstIP)
		}
		protoStr := "tcp"
		if fl.meta.Proto == protocol.ProtoUDP {
			protoStr = "udp"
		}
		isVPN := fl.verdict.Detected && vpnProtos[fl.verdict.Protocol]
		isProxy := fl.verdict.Detected && fl.verdict.Category == protocol.CategoryCircumvention && !isVPN
		v := M0ConnectionVerdict{
			FlowUID:     fl.uid,
			SourceFile:  baseFile,
			SessionID:   opts.sessionID,
			SiteGroup:   sg,
			LabelFamily: opts.labelFamily.String(),
			Stratum:     opts.stratum,
			Proto:       protoStr,
			Detected:    fl.verdict.Detected,
			Category:    string(fl.verdict.Category),
			Protocol:    fl.verdict.Protocol,
			IsProxy:     isProxy,
			IsVPN:       isVPN,
			Reason:      fl.verdict.Reason,
		}
		if err := enc.Encode(v); err == nil {
			emitted++
		}
	}
	return emitted, nil
}
