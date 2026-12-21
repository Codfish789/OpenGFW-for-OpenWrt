// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	pkgml "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/ml"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

func buildTestTLSClientHello(sni string) []byte {
	// Minimal valid TLS 1.3-style ClientHello with SNI extension (0x0000).
	sniBytes := []byte(sni)
	sniExt := make([]byte, 0, 9+len(sniBytes))
	sniListLen := 3 + len(sniBytes)
	sniExt = append(sniExt, 0x00, 0x00) // extension_type = server_name
	sniExt = append(sniExt, byte((sniListLen+2)>>8), byte(sniListLen+2))
	sniExt = append(sniExt, byte(sniListLen>>8), byte(sniListLen))
	sniExt = append(sniExt, 0x00) // host_name
	sniExt = append(sniExt, byte(len(sniBytes)>>8), byte(len(sniBytes)))
	sniExt = append(sniExt, sniBytes...)
	// supported_versions = TLS 1.3 (0x0304)
	svExt := []byte{0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04}
	exts := append(sniExt, svExt...)

	body := make([]byte, 0, 128+len(exts))
	body = append(body, 0x03, 0x03)              // legacy_version TLS 1.2
	body = append(body, make([]byte, 32)...)     // random
	body = append(body, 32)                      // session_id len
	body = append(body, bytes.Repeat([]byte{0x5a}, 32)...)
	body = append(body, 0x00, 0x04, 0x13, 0x01, 0x13, 0x02) // 2 cipher suites
	body = append(body, 0x01, 0x00)                         // compression null
	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)

	hs := make([]byte, 4+len(body))
	hs[0] = 0x01 // ClientHello
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	rec := make([]byte, 5+len(hs))
	rec[0], rec[1], rec[2] = 0x16, 0x03, 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func writeSyntheticPCAP(t *testing.T, path string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create pcap: %v", err)
	}
	defer f.Close()
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatalf("pcap header: %v", err)
	}

	baseTS := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	serializePkt := func(ts time.Time, ls ...gopacket.SerializableLayer) {
		buf := gopacket.NewSerializeBuffer()
		opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
		if err := gopacket.SerializeLayers(buf, opts, ls...); err != nil {
			t.Fatalf("serialize pkt: %v", err)
		}
		raw := buf.Bytes()
		ci := gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(raw), Length: len(raw)}
		if err := w.WritePacket(ci, raw); err != nil {
			t.Fatalf("write pkt: %v", err)
		}
	}

	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
		DstMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
		EthernetType: layers.EthernetTypeIPv4,
	}
	clientIP := net.IPv4(10, 0, 0, 10)
	dnsIP := net.IPv4(10, 0, 0, 1)
	srvIP := net.IPv4(198, 51, 102, 30)

	// 1. Authentic DNS response inside the PCAP resolving cdn.example.org -> srvIP.
	ipDNS := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: dnsIP, DstIP: clientIP}
	udpDNS := &layers.UDP{SrcPort: 53, DstPort: 53000}
	udpDNS.SetNetworkLayerForChecksum(ipDNS)
	dnsLayer := &layers.DNS{
		ID:      0x1234,
		QR:      true,
		OpCode:  layers.DNSOpCodeQuery,
		QDCount: 1,
		ANCount: 1,
		Questions: []layers.DNSQuestion{{
			Name:  []byte("cdn.example.org"),
			Type:  layers.DNSTypeA,
			Class: layers.DNSClassIN,
		}},
		Answers: []layers.DNSResourceRecord{{
			Name:  []byte("cdn.example.org"),
			Type:  layers.DNSTypeA,
			Class: layers.DNSClassIN,
			TTL:   300,
			IP:    srvIP,
		}},
	}
	serializePkt(baseTS, eth, ipDNS, udpDNS, dnsLayer)

	// 2. TCP 3-way handshake + TLS ClientHello + 22 encrypted AppData packets.
	ts := baseTS.Add(5 * time.Millisecond)
	writeTCP := func(c2s bool, syn, ack, fin bool, seq, ackNum uint32, payload []byte) {
		var src, dst net.IP
		var sp, dp layers.TCPPort
		if c2s {
			src, dst, sp, dp = clientIP, srvIP, 41234, 443
		} else {
			src, dst, sp, dp = srvIP, clientIP, 443, 41234
		}
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: src, DstIP: dst}
		tcp := &layers.TCP{SrcPort: sp, DstPort: dp, SYN: syn, ACK: ack, FIN: fin, Seq: seq, Ack: ackNum, Window: 65535}
		tcp.SetNetworkLayerForChecksum(ip)
		if len(payload) > 0 {
			serializePkt(ts, eth, ip, tcp, gopacket.Payload(payload))
		} else {
			serializePkt(ts, eth, ip, tcp)
		}
	}

	writeTCP(true, true, false, false, 1000, 0, nil)
	ts = ts.Add(18 * time.Millisecond)
	writeTCP(false, true, true, false, 2000, 1001, nil)
	ts = ts.Add(1 * time.Millisecond)
	writeTCP(true, false, true, false, 1001, 2001, nil)

	ch := buildTestTLSClientHello("cdn.example.org")
	ts = ts.Add(2 * time.Millisecond)
	writeTCP(true, false, true, false, 1001, 2001, ch)

	sh := append([]byte{0x16, 0x03, 0x03, 0x00, 0x40}, bytes.Repeat([]byte{0x02}, 64)...)
	ts = ts.Add(20 * time.Millisecond)
	writeTCP(false, false, true, false, 2001, 1001+uint32(len(ch)), sh)

	cSeq := 1001 + uint32(len(ch))
	sSeq := 2001 + uint32(len(sh))
	for i := 0; i < 22; i++ {
		c2s := i%2 == 0
		bodyLen := 180 + (i * 37) % 900
		rec := make([]byte, 5+bodyLen)
		rec[0], rec[1], rec[2] = 0x17, 0x03, 0x03
		binary.BigEndian.PutUint16(rec[3:5], uint16(bodyLen))
		for j := 5; j < len(rec); j++ {
			rec[j] = byte((i*31 + j*17) & 0xff)
		}
		ts = ts.Add(time.Duration(7+i%11) * time.Millisecond)
		if c2s {
			writeTCP(true, false, true, false, cSeq, sSeq, rec)
			cSeq += uint32(len(rec))
		} else {
			writeTCP(false, false, true, false, sSeq, cSeq, rec)
			sSeq += uint32(len(rec))
		}
	}

	// 3. UDP 22-packet stream to verify UDP label invariance too.
	for i := 0; i < 22; i++ {
		c2s := i%2 == 0
		var src, dst net.IP
		var sp, dp layers.UDPPort
		if c2s {
			src, dst, sp, dp = clientIP, srvIP, 51234, 443
		} else {
			src, dst, sp, dp = srvIP, clientIP, 443, 51234
		}
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: src, DstIP: dst}
		udp := &layers.UDP{SrcPort: sp, DstPort: dp}
		udp.SetNetworkLayerForChecksum(ip)
		pl := make([]byte, 128+((i*53)%800))
		pl[0] = 0x40 | byte(i&0x1f)
		for j := 1; j < len(pl); j++ {
			pl[j] = byte((i*13 + j*29) & 0xff)
		}
		ts = ts.Add(time.Duration(9+i%7) * time.Millisecond)
		serializePkt(ts, eth, ip, udp, gopacket.Payload(pl))
	}
}

type modelInputProjection struct {
	SchemaHash      string
	FlowUID         string
	OrigFlowUID     string
	SiteGroup       string
	TimestampNS     int64
	Proto           string
	WindowID        string
	PayloadPkts     uint32
	BytesForwarded  uint64
	HasPayloadBytes bool
	TabFeats        []float32
	TabMissingMask  []uint8
	SeqLen          int
	SeqFeats        [][8]float32
	RawPktCount     uint16
	RawBytesB64     string
}

func projectModelInputs(r FeatureRecord) modelInputProjection {
	return modelInputProjection{
		SchemaHash:      r.SchemaHash,
		FlowUID:         r.FlowUID,
		OrigFlowUID:     r.OrigFlowUID,
		SiteGroup:       r.SiteGroup,
		TimestampNS:     r.TimestampNS,
		Proto:           r.Proto,
		WindowID:        r.WindowID,
		PayloadPkts:     r.PayloadPkts,
		BytesForwarded:  r.BytesForwarded,
		HasPayloadBytes: r.HasPayloadBytes,
		TabFeats:        r.TabFeats,
		TabMissingMask:  r.TabMissingMask,
		SeqLen:          r.SeqLen,
		SeqFeats:        r.SeqFeats,
		RawPktCount:     r.RawPktCount,
		RawBytesB64:     r.RawBytesB64,
	}
}

func parseJSONL(t *testing.T, data []byte) []FeatureRecord {
	t.Helper()
	var out []FeatureRecord
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1024*1024), 4*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var rec FeatureRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			t.Fatalf("unmarshal record: %v", err)
		}
		out = append(out, rec)
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan jsonl: %v", err)
	}
	return out
}

func TestPCAPExtractionLabelInvariance(t *testing.T) {
	pcapFile := filepath.Join(t.TempDir(), "label_invariance.pcap")
	writeSyntheticPCAP(t, pcapFile)

	labels := []pkgml.ProtocolFamily{
		pkgml.FamilyBenignWebTLS,
		pkgml.FamilyProxyVLESSReality,
		pkgml.FamilyProxyAnyTLSShadowTLS,
		pkgml.FamilyVPNWireGuard,
	}

	var baseline []modelInputProjection
	for idx, fam := range labels {
		var buf bytes.Buffer
		bw := bufio.NewWriter(&buf)
		nf, nw, err := extractPCAPFile(pcapFile, extractOpts{
			schemaHex:   "0xtest",
			labelFamily: fam,
			stratum:     inferStratum(fam),
			sessionID:   "invariance_test",
			includeRaw:  true,
			writer:      bw,
		})
		if err != nil {
			t.Fatalf("extractPCAPFile(%s): %v", fam, err)
		}
		if err := bw.Flush(); err != nil {
			t.Fatalf("flush: %v", err)
		}
		if nf != 2 || nw < 4 {
			t.Fatalf("expected 2 flows and >=4 windows (W1+W2 for TCP+UDP), got flows=%d windows=%d", nf, nw)
		}
		recs := parseJSONL(t, buf.Bytes())
		projs := make([]modelInputProjection, len(recs))
		for i, r := range recs {
			if r.LabelFamily != fam.String() {
				t.Fatalf("record %d label=%s want=%s", i, r.LabelFamily, fam.String())
			}
			if !r.HasPayloadBytes {
				t.Fatalf("PCAP record %d expected HasPayloadBytes=true", i)
			}
			projs[i] = projectModelInputs(r)
		}
		if idx == 0 {
			baseline = projs
		} else if !reflect.DeepEqual(baseline, projs) {
			t.Fatalf("LABEL LEAKAGE DETECTED between %s and %s: model inputs diverged!", labels[0], fam)
		}
	}
}

func TestCSVExtractionLabelInvariance(t *testing.T) {
	csvPath := filepath.Join(t.TempDir(), "zenodo_sample.csv")
	csvData := "ORIG_FLOW_ID,PROTOCOL,DST_PORT,APP,CATEGORY,PPI\n" +
		"zenodo_wg_raw0,17,51820,wireguard_app,VPN,\"[[0,12,25,10,18,15,22,19],[1,-1,1,-1,1,-1,1,-1],[148,92,1280,1280,96,1280,148,1280]]\"\n" +
		"zenodo_tls_raw1,6,443,web_app,Web,\"[[0,15,2,18,12,20,14,16],[1,-1,1,-1,1,-1,1,-1],[517,1400,240,1400,180,1400,210,1400]]\"\n"
	if err := os.WriteFile(csvPath, []byte(csvData), 0o600); err != nil {
		t.Fatalf("write csv: %v", err)
	}

	labels := []pkgml.ProtocolFamily{
		pkgml.FamilyBenignWebTLS,
		pkgml.FamilyVPNWireGuard,
		pkgml.FamilyVPNOpenVPN,
		pkgml.FamilyProxyVLESSReality,
	}

	var baseline []modelInputProjection
	for idx, fam := range labels {
		var buf bytes.Buffer
		bw := bufio.NewWriter(&buf)
		nf, nw, err := extractCESNETCSV(csvPath, extractOpts{
			schemaHex:   "0xtest",
			labelFamily: fam,
			stratum:     inferStratum(fam),
			sessionID:   "csv_invariance",
			includeRaw:  true,
			writer:      bw,
		})
		if err != nil {
			t.Fatalf("extractCESNETCSV(%s): %v", fam, err)
		}
		if err := bw.Flush(); err != nil {
			t.Fatalf("flush: %v", err)
		}
		if nf != 2 || nw < 2 {
			t.Fatalf("expected 2 flows and >=2 windows, got flows=%d windows=%d", nf, nw)
		}
		recs := parseJSONL(t, buf.Bytes())
		projs := make([]modelInputProjection, len(recs))
		for i, r := range recs {
			if r.HasPayloadBytes {
				t.Fatalf("CSV record %d must have HasPayloadBytes=false", i)
			}
			if r.RawBytesB64 != "" {
				t.Fatalf("CSV record %d must NOT fabricate RawBytesB64", i)
			}
			if r.OrigFlowUID != "zenodo_wg_raw0" && r.OrigFlowUID != "zenodo_tls_raw1" {
				t.Fatalf("CSV record %d did not preserve ORIG_FLOW_ID: got %q", i, r.OrigFlowUID)
			}
			// Verify missingness mask explicitly flags unavailable payload/context fields.
			missingCnt := 0
			for _, m := range r.TabMissingMask {
				if m == 1 {
					missingCnt++
				}
			}
			if missingCnt < 15 {
				t.Fatalf("CSV record %d expected >=15 explicitly masked missing features, got %d", i, missingCnt)
			}
			projs[i] = projectModelInputs(r)
		}
		if idx == 0 {
			baseline = projs
		} else if !reflect.DeepEqual(baseline, projs) {
			t.Fatalf("CSV LABEL LEAKAGE DETECTED between %s and %s: model inputs diverged!", labels[0], fam)
		}
	}
}

// TestBlindPCAPM0DirectHTTPSZeroFP replays the real blind port-443 PCAP corpus
// (all 65 direct HTTPS flows, 260 uTP flows, and 40 WireGuard VPN flows) through
// the complete real Go Layer-1 + Layer-2 deterministic engine (M0) to guard against
// regressions such as bare_ip_small_cert_flight_tls13 false positives on direct HTTPS.
func TestBlindPCAPM0DirectHTTPSZeroFP(t *testing.T) {
	baseDir := filepath.Join("..", "..", "ml", "capture", "pcaps")
	cases := []struct {
		name      string
		relPath   string
		family    pkgml.ProtocolFamily
		minFlows  int
		wantVPN   bool
	}{
		{
			name:     "direct_https_65_flows",
			relPath:  filepath.Join("benign_web_tls", "blind_wan_p443.pcap"),
			family:   pkgml.FamilyBenignWebTLS,
			minFlows: 65,
		},
		{
			name:     "bittorrent_utp_260_flows",
			relPath:  filepath.Join("benign_p2p_utp", "blind_wan_p443.pcap"),
			family:   pkgml.FamilyBenignP2PUTP,
			minFlows: 260,
		},
		{
			name:     "wireguard_vpn_40_flows",
			relPath:  filepath.Join("vpn_wireguard", "blind_wan_p443.pcap"),
			family:   pkgml.FamilyVPNWireGuard,
			minFlows: 40,
			wantVPN:  true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pcapPath := filepath.Join(baseDir, tc.relPath)
			if _, err := os.Stat(pcapPath); os.IsNotExist(err) {
				t.Skipf("blind PCAP %s not present in this checkout", pcapPath)
			}
			var buf bytes.Buffer
			bw := bufio.NewWriter(&buf)
			n, err := evaluateRealGoM0PCAP(pcapPath, extractOpts{
				schemaHex:   "0xtest",
				labelFamily: tc.family,
				stratum:     inferStratum(tc.family),
				sessionID:   "blind_wan_p443",
				writer:      bw,
			})
			if err != nil {
				t.Fatalf("evaluateRealGoM0PCAP(%s): %v", pcapPath, err)
			}
			if err := bw.Flush(); err != nil {
				t.Fatalf("flush: %v", err)
			}
			if n < tc.minFlows {
				t.Fatalf("expected >=%d flows in %s, got %d", tc.minFlows, tc.relPath, n)
			}

			proxyFPs := 0
			vpnHits := 0
			sc := bufio.NewScanner(bytes.NewReader(buf.Bytes()))
			for sc.Scan() {
				line := bytes.TrimSpace(sc.Bytes())
				if len(line) == 0 {
					continue
				}
				var v M0ConnectionVerdict
				if err := json.Unmarshal(line, &v); err != nil {
					t.Fatalf("unmarshal verdict: %v", err)
				}
				if v.IsProxy {
					proxyFPs++
					t.Errorf("unexpected M0 proxy FP on %s: proto=%s cat=%s reason=%s", v.FlowUID, v.Protocol, v.Category, v.Reason)
				}
				if v.IsVPN {
					vpnHits++
				}
			}
			if proxyFPs != 0 {
				t.Fatalf("%s: expected 0 proxy FPs across %d flows, got %d", tc.name, n, proxyFPs)
			}
			if tc.wantVPN && vpnHits != n {
				t.Fatalf("%s: expected %d/%d VPN detections, got %d", tc.name, n, n, vpnHits)
			}
		})
	}
}
