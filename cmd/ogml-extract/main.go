// SPDX-License-Identifier: GPL-3.0-or-later

// ogml-extract is the zero-skew offline feature extraction CLI for OpenGFW ML training.
// It replays .pcap / .pcapng captures (using pure-Go gopacket/pcapgo, zero libpcap CGO)
// through the EXACT same Stage-1 parsers (dns, tls, quic, http), 5-minute endpoint stats
// aggregator, and ml.FlowFeatureExtractor used in production opengfwd — guaranteeing
// bit-identical feature schemas (verified via FNV-64a schema_hash) between offline
// RTX 4070m training and online IPQ9570 inference.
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
	"strconv"
	"strings"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/classic"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/quic"
	tlsanalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/tls"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/ml"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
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
	SchemaHash     string       `json:"schema_hash"`
	FlowUID        string       `json:"flow_uid"`
	SourceFile     string       `json:"source_file"`
	SiteGroup      string       `json:"site_group"`
	SessionID      string       `json:"session_id"`
	Stratum        string       `json:"stratum"`
	LabelFamily    string       `json:"label_family"`
	LabelID        uint16       `json:"label_id"`
	TimestampNS    int64        `json:"timestamp_ns"`
	Proto          string       `json:"proto"`
	WindowID       string       `json:"window_id"`
	PayloadPkts    uint32       `json:"payload_pkts"`
	BytesForwarded uint64       `json:"bytes_forwarded"`
	TabFeats       []float32    `json:"tab_feats"`
	SeqLen         int          `json:"seq_len"`
	SeqFeats       [][8]float32 `json:"seq_feats"`
	RawPktCount    uint16       `json:"raw_pkt_count"`
	RawBytesB64    string       `json:"raw_bytes_b64,omitempty"`
}

type schemaSummary struct {
	SchemaHash      string            `json:"schema_hash"`
	TCPTabularDims  int               `json:"tcp_tabular_dims"`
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
			nf, nw, err := extractPCAPFile(f, extractOpts{
				schemaHex:   schemaHex,
				labelFamily: fam,
				stratum:     resolvedStratum,
				sessionID:   *sessionID,
				siteGroup:   *siteGroup,
				maxFlows:    *maxFlows - totalFlows,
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
		SchemaHash:      fmt.Sprintf("0x%016x", pkgml.ComputeSchemaHash()),
		TCPTabularDims:  pkgml.TCPTabularDims,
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
	clientHelloTS time.Time
	serverHelloTS time.Time
	emittedAny    bool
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

	hub := intel.NewHub(config.IntelConfig{}, nil)
	// Pre-seed realistic lab origin DNS so direct benign TLS (198.51.102.30) and user-owned proxy
	// domains resolve cleanly via DNS (sni_code=0), while REALITY/ShadowTLS spoofed SNI retains
	// authentic SNI-vs-DNS mismatch (sni_code=2) without leaking a DNS crutch to other proxies.
	originIP := net.IPv4(198, 51, 102, 30)
	proxyIP := net.IPv4(198, 51, 102, 20)
	for _, host := range []string{
		"cdn.jsdelivr.net", "fonts.googleapis.com", "static.cloudflare.com", "images.unsplash.com",
		"api.stripe.com", "docs.python.org", "registry.npmjs.org", "objects.githubusercontent.com",
	} {
		hub.RecordDNS(host, []net.IP{originIP}, 24*time.Hour)
	}
	if opts.labelFamily == pkgml.FamilyProxyVLESSReality || opts.labelFamily == pkgml.FamilyProxyAnyTLSShadowTLS {
		hub.RecordDNS("cdn.example.org", []net.IP{originIP}, 24*time.Hour)
	} else {
		hub.RecordDNS("cdn.example.org", []net.IP{originIP, proxyIP}, 24*time.Hour)
	}

	dnsA := &classic.DNSAnalyzer{}
	tlsA := &tlsanalyzer.Analyzer{}
	httpA := &classic.HTTPAnalyzer{}
	quicA := &quic.Analyzer{}

	flows := make(map[flowKey]*offlineFlow, 512)
	var nextStreamID int64
	totalWindows := 0
	baseFile := filepath.Base(path)
	enc := json.NewEncoder(opts.writer)

	emitWindow := func(fl *offlineFlow, req pkgml.FlowRequest, ts time.Time) {
		rec := buildRecord(fl, req, ts, baseFile, opts)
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
				fl = &offlineFlow{
					uid:           computeFlowUID(baseFile, opts.sessionID, nextStreamID, meta),
					meta:          meta,
					clientKeySide: sideA,
					shared:        shared,
					extractor:     ml.NewFlowFeatureExtractor(meta, hub, shared, ts),
					dnsTCP:        dnsA.NewTCPStream(ctx),
					tlsTCP:        tlsA.NewTCPStream(ctx),
					httpTCP:       httpA.NewTCPStream(ctx),
					lastSeen:      ts,
				}
				flows[key] = fl
			}
			fl.lastSeen = ts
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
				}
				if fl.tlsTCP != nil {
					if payload[0] == 0x16 {
						if dir == pkganalyzer.DirClientToServer && fl.clientHelloTS.IsZero() {
							fl.clientHelloTS = ts
						} else if dir == pkganalyzer.DirServerToClient && fl.serverHelloTS.IsZero() && !fl.clientHelloTS.IsZero() && ts.After(fl.clientHelloTS) {
							fl.serverHelloTS = ts
						}
					}
					if _, done := fl.tlsTCP.Feed(dir, false, false, 0, payload); done {
						fl.tlsTCP = nil
					}
					// Use exact PCAP capture-point clock for TLS HandshakeRTT instead of offline wall-clock.
					if !fl.clientHelloTS.IsZero() && !fl.serverHelloTS.IsZero() && fl.serverHelloTS.After(fl.clientHelloTS) {
						fl.shared.TLS.HandshakeRTT = fl.serverHelloTS.Sub(fl.clientHelloTS)
					}
				}
				if fl.httpTCP != nil {
					if _, done := fl.httpTCP.Feed(dir, false, false, 0, payload); done {
						fl.httpTCP = nil
					}
				}
				if win, ready := fl.extractor.ObservePayload(dir, payload, ts); ready {
					req := fl.extractor.BuildRequest(win, 0, ts)
					emitWindow(fl, req, ts)
				}
			}
			if tr.FIN || tr.RST {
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
				fl = &offlineFlow{
					uid:           computeFlowUID(baseFile, opts.sessionID, nextStreamID, meta),
					meta:          meta,
					clientKeySide: sideA,
					shared:        shared,
					extractor:     ml.NewFlowFeatureExtractor(meta, hub, shared, ts),
					dnsUDP:        dnsA.NewUDPStream(ctx),
					quicUDP:       quicA.NewUDPStream(ctx),
					lastSeen:      ts,
				}
				flows[key] = fl
			}
			fl.lastSeen = ts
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
			if win, ready := fl.extractor.ObservePayload(dir, payload, ts); ready {
				req := fl.extractor.BuildRequest(win, 0, ts)
				emitWindow(fl, req, ts)
			}
		}
	}

	// Emit W_FINAL for any short flows (<6 payload packets) remaining at EOF.
	emittedFlows := 0
	for _, fl := range flows {
		if fl.meta.DstPort == 53 || fl.meta.SrcPort == 53 {
			continue
		}
		if req, hasFinal := fl.extractor.Close(fl.lastSeen); hasFinal && req != nil {
			emitWindow(fl, *req, fl.lastSeen)
		}
		if fl.emittedAny {
			emittedFlows++
		}
	}
	return emittedFlows, totalWindows, nil
}

func buildRecord(fl *offlineFlow, req pkgml.FlowRequest, ts time.Time, sourceFile string, opts extractOpts) FeatureRecord {
	tabDim := pkgml.TCPTabularDims
	protoStr := "tcp"
	if req.Proto == 17 {
		tabDim = pkgml.UDPTabularDims
		protoStr = "udp"
	}
	tab := make([]float32, tabDim)
	copy(tab, req.TabFeats[:tabDim])
	for i, v := range tab {
		if math.IsNaN(float64(v)) || math.IsInf(float64(v), 0) {
			tab[i] = 0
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
	if opts.includeRaw && req.RawPktCount > 0 && (req.Window == pkgml.WindowEarly || req.Window == pkgml.WindowFinal) {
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

	sg := opts.siteGroup
	if sg == "" {
		sg = deriveSiteGroup(fl.shared, fl.meta.DstIP)
	}

	return FeatureRecord{
		SchemaHash:     opts.schemaHex,
		FlowUID:        fl.uid,
		SourceFile:     sourceFile,
		SiteGroup:      sg,
		SessionID:      opts.sessionID,
		Stratum:        opts.stratum,
		LabelFamily:    opts.labelFamily.String(),
		LabelID:        uint16(opts.labelFamily),
		TimestampNS:    ts.UnixNano(),
		Proto:          protoStr,
		WindowID:       req.Window.String(),
		PayloadPkts:    req.PayloadPkts,
		BytesForwarded: req.BytesForwarded,
		TabFeats:       tab,
		SeqLen:         seqLen,
		SeqFeats:       seq,
		RawPktCount:    req.RawPktCount,
		RawBytesB64:    rawB64,
	}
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

// extractCESNETCSV ingests CESNET-TLS22 / CESNET-QUIC22 CSV flows (containing PPI packet
// timing/direction/size arrays) and converts them into the exact multi-window FeatureRecord format.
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
	hub := intel.NewHub(config.IntelConfig{}, nil)
	// Pre-seed realistic lab origin DNS so direct benign TLS (198.51.102.30) and user-owned proxy
	// domains resolve cleanly via DNS (sni_code=0), while REALITY/ShadowTLS spoofed SNI retains
	// authentic SNI-vs-DNS mismatch (sni_code=2) without leaking a DNS crutch to other proxies.
	originIP := net.IPv4(198, 51, 102, 30)
	proxyIP := net.IPv4(198, 51, 102, 20)
	for _, host := range []string{
		"cdn.jsdelivr.net", "fonts.googleapis.com", "static.cloudflare.com", "images.unsplash.com",
		"api.stripe.com", "docs.python.org", "registry.npmjs.org", "objects.githubusercontent.com",
	} {
		hub.RecordDNS(host, []net.IP{originIP}, 24*time.Hour)
	}
	if opts.labelFamily == pkgml.FamilyProxyVLESSReality || opts.labelFamily == pkgml.FamilyProxyAnyTLSShadowTLS {
		hub.RecordDNS("cdn.example.org", []net.IP{originIP}, 24*time.Hour)
	} else {
		hub.RecordDNS("cdn.example.org", []net.IP{originIP, proxyIP}, 24*time.Hour)
	}
	flows, windows := 0, 0
	isQUICDataset := opts.labelFamily == pkgml.FamilyBenignWebQUIC || strings.Contains(strings.ToLower(path), "quic")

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
		if isQUICDataset {
			proto = protocol.ProtoUDP
		}
		if pCol, ok := colIdx["PROTOCOL"]; ok && pCol < len(row) && strings.TrimSpace(row[pCol]) == "17" {
			proto = protocol.ProtoUDP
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

		// Map each app deterministically onto realistic public /24 destinations and warm DNS cache.
		ah := fnv.New32a()
		_, _ = ah.Write([]byte(appName))
		appHash := ah.Sum32()
		dstIP := net.IPv4(198, 51, byte(1+(appHash%250)), byte(1+((appHash>>8)%250)))
		srcIP := net.IPv4(10, 0, byte((rowNum>>6)%250+1), byte((rowNum%250)+1))
		sniHost := appName + ".cesnet.example"
		hub.RecordDNS(sniHost, []net.IP{dstIP}, 30*time.Minute)

		baseTS := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(rowNum) * 200 * time.Millisecond)
		meta := protocol.FlowMeta{
			StreamID:  int64(rowNum),
			Proto:     proto,
			SrcIP:     srcIP,
			DstIP:     dstIP,
			SrcPort:   uint16(20000 + (rowNum % 40000)),
			DstPort:   dstPort,
			FirstSeen: baseTS,
		}
		shared := &pkganalyzer.SharedFlowState{}
		// Estimate realistic 1-hop RTT from first server reply IAT in CESNET PPI so TCP/TLS RTT matches 1-hop physics.
		rttMS := 15.0
		for i := 1; i < len(ppi[1]) && i < len(ppi[0]); i++ {
			if ppi[1][i] < 0 && ppi[0][i] > 0.5 && ppi[0][i] < 500 {
				rttMS = ppi[0][i]
				break
			}
		}
		if proto == protocol.ProtoTCP {
			shared.Timing.TCPRTT = time.Duration(rttMS * float64(time.Millisecond))
			if rowFam != pkgml.FamilyVPNOpenVPN {
				shared.TLS.ClientHelloParsed = true
				shared.TLS.ServerHelloParsed = true
				shared.TLS.TLS13 = true
				shared.TLS.ServerTLS13 = true
				shared.TLS.SNI = sniHost
				shared.TLS.HandshakeRTT = time.Duration((rttMS * 1.08) * float64(time.Millisecond))
			}
		} else if rowFam != pkgml.FamilyVPNWireGuard && rowFam != pkgml.FamilyVPNOpenVPN {
			shared.QUIC.InitialDecrypted = true
			shared.QUIC.ClientHelloParsed = true
			shared.QUIC.SNI = sniHost
		}

		ext := ml.NewFlowFeatureExtractor(meta, hub, shared, baseTS)
		fl := &offlineFlow{
			uid:       computeFlowUID(baseFile, opts.sessionID, int64(rowNum), meta),
			meta:      meta,
			shared:    shared,
			extractor: ext,
		}

		curTS := baseTS
		nPkts := len(ppi[2])
		prng := uint64(rowNum)*0x9e3779b97f4a7c15 ^ uint64(appHash)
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
			// Build realistic TLS 1.3 / QUIC encrypted ciphertext bytes of exact CESNET size
			// so M1/M2/M3 cannot cheat on zero-filled entropy shortcuts.
			buf := make([]byte, sz)
			for b := 0; b < sz; b++ {
				prng ^= prng << 13
				prng ^= prng >> 7
				prng ^= prng << 17
				buf[b] = byte(prng)
			}
			if rowFam == pkgml.FamilyVPNWireGuard && sz >= 8 {
				if i == 0 {
					buf[0], buf[1], buf[2], buf[3] = 0x01, 0x00, 0x00, 0x00
				} else if i == 1 {
					buf[0], buf[1], buf[2], buf[3] = 0x02, 0x00, 0x00, 0x00
				} else {
					buf[0], buf[1], buf[2], buf[3] = 0x04, 0x00, 0x00, 0x00
				}
			} else if rowFam == pkgml.FamilyVPNOpenVPN && sz >= 4 {
				// OpenVPN TCP framing: 2-byte length prefix + P_CONTROL_HARD_RESET_CLIENT_V2 (0x38) / P_DATA_V2 (0x48)
				if proto == protocol.ProtoTCP {
					recLen := sz - 2
					buf[0] = byte(recLen >> 8)
					buf[1] = byte(recLen)
					if i == 0 {
						buf[2] = 0x38
					} else {
						buf[2] = 0x48
					}
				} else {
					if i == 0 {
						buf[0] = 0x38
					} else {
						buf[0] = 0x48
					}
				}
			} else if proto == protocol.ProtoTCP && sz >= 5 {
				if i == 0 {
					buf[0], buf[1], buf[2] = 0x16, 0x03, 0x01
				} else {
					buf[0], buf[1], buf[2] = 0x17, 0x03, 0x03
				}
				recLen := sz - 5
				buf[3] = byte(recLen >> 8)
				buf[4] = byte(recLen)
			} else if proto == protocol.ProtoUDP && sz >= 6 {
				if i == 0 {
					buf[0], buf[1], buf[2], buf[3], buf[4] = 0xc3, 0x00, 0x00, 0x00, 0x01
				} else {
					buf[0] = (buf[0] & 0x3f) | 0x40
				}
			}
			if win, ready := ext.ObservePayload(dir, buf, curTS); ready {
				req := ext.BuildRequest(win, 0, curTS)
				rec := buildRecord(fl, req, curTS, baseFile, extractOpts{
					schemaHex:   opts.schemaHex,
					labelFamily: rowFam,
					stratum:     rowStratum,
					sessionID:   opts.sessionID,
					siteGroup:   appName,
					includeRaw:  opts.includeRaw,
				})
				if err := enc.Encode(rec); err == nil {
					windows++
					fl.emittedAny = true
				}
			}
		}
		if req, hasFinal := ext.Close(curTS); hasFinal && req != nil {
			rec := buildRecord(fl, *req, curTS, baseFile, extractOpts{
				schemaHex:   opts.schemaHex,
				labelFamily: rowFam,
				stratum:     rowStratum,
				sessionID:   opts.sessionID,
				siteGroup:   appName,
				includeRaw:  opts.includeRaw,
			})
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
