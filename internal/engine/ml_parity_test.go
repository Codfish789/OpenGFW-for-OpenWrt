// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"math"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/mlscore"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/quic"
	tlsanalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/tls"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/dataplane"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/ml"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	pkgml "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/ml"
	pkgpolicy "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/policy"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

type parityPacket struct {
	streamID uint32
	data     []byte
	ts       time.Time
}

func (p *parityPacket) StreamID() uint32     { return p.streamID }
func (p *parityPacket) Data() []byte         { return p.data }
func (p *parityPacket) Timestamp() time.Time { return p.ts }

type replayPacketIO struct {
	packets []*parityPacket
	done    chan struct{}
	mu      sync.Mutex
	verdicts int
}

func (r *replayPacketIO) Register(ctx context.Context, cb dataplane.PacketCallback) error {
	for _, p := range r.packets {
		if !cb(p, nil) {
			break
		}
	}
	<-ctx.Done()
	return nil
}

func (r *replayPacketIO) SetVerdict(_ protocol.Packet, _ protocol.VerdictDecision) error {
	r.mu.Lock()
	r.verdicts++
	done := r.verdicts >= len(r.packets)
	r.mu.Unlock()
	if done {
		select {
		case <-r.done:
		default:
			close(r.done)
		}
	}
	return nil
}

func (r *replayPacketIO) BackendName() string { return "test-replay" }
func (r *replayPacketIO) ProtectedDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, address)
}
func (r *replayPacketIO) Close() error { return nil }

type parityPolicy struct {
	analyzers []pkganalyzer.Analyzer
	action    protocol.Action
}

func (p *parityPolicy) Mode() protocol.Mode                     { return protocol.ModeSmart }
func (p *parityPolicy) SetMode(_ protocol.Mode) error           { return nil }
func (p *parityPolicy) ActiveAnalyzers() []pkganalyzer.Analyzer { return p.analyzers }
func (p *parityPolicy) EvaluatePreRouteDomain(_ protocol.FlowMeta, _ string, _ net.IP) pkgpolicy.Decision {
	return pkgpolicy.Decision{Action: protocol.ActionMaybe}
}
func (p *parityPolicy) Evaluate(_ protocol.FlowMeta, bag protocol.PropertyBag) pkgpolicy.Decision {
	if p.action != protocol.ActionMaybe {
		if mlProps := bag["ml"]; mlProps != nil && mlProps.String("status") == "classified" {
			return pkgpolicy.Decision{
				Action:           p.action,
				RuleName:         "test-ml-block",
				DetectedProtocol: "ml_" + mlProps.String("family"),
			}
		}
	}
	return pkgpolicy.Decision{Action: protocol.ActionMaybe}
}

func serializeIPv4Packet(t *testing.T, ls ...gopacket.SerializableLayer) []byte {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, ls...); err != nil {
		t.Fatalf("serialize packet: %v", err)
	}
	cp := make([]byte, len(buf.Bytes()))
	copy(cp, buf.Bytes())
	return cp
}

func buildParityTLSClientHello(sni string) []byte {
	sniBytes := []byte(sni)
	sniListLen := 3 + len(sniBytes)
	sniExt := make([]byte, 0, 9+len(sniBytes))
	sniExt = append(sniExt, 0x00, 0x00, byte((sniListLen+2)>>8), byte(sniListLen+2), byte(sniListLen>>8), byte(sniListLen), 0x00, byte(len(sniBytes)>>8), byte(len(sniBytes)))
	sniExt = append(sniExt, sniBytes...)
	exts := append(sniExt, 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04)

	body := make([]byte, 0, 128+len(exts))
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 32)
	body = append(body, bytes.Repeat([]byte{0x42}, 32)...)
	body = append(body, 0x00, 0x04, 0x13, 0x01, 0x13, 0x02)
	body = append(body, 0x01, 0x00)
	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)

	hs := make([]byte, 4+len(body))
	hs[0] = 0x01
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

// TestOnlineOfflineFeatureParity verifies Mandate 1: replaying the exact same timestamped
// TCP & UDP packet streams through the live DPI engine (mlscore) vs offline FlowFeatureExtractor
// produces identical capture-point timestamps, IATs, sequence tensors, and tabular features.
func TestOnlineOfflineFeatureParity(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "parity-sidecar.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Skipf("unix socket unavailable on host: %v", err)
	}
	defer ln.Close()

	var capturedMu sync.Mutex
	var onlineReqs []pkgml.FlowRequest
	respPred := pkgml.Prediction{
		Status:      pkgml.StatusAbstain,
		Family:      pkgml.FamilyBenignWebTLS,
		Prob:        0.55,
		Top2Prob:    0.45,
		ActiveTier:  pkgml.TierM1,
		ModelVersion: "parity-mock",
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, pkgml.RequestWireSize)
				if _, err := io.ReadFull(conn, buf); err != nil {
					return
				}
				if req, err := pkgml.DecodeRequest(buf); err == nil {
					capturedMu.Lock()
					onlineReqs = append(onlineReqs, req)
					capturedMu.Unlock()
					p := respPred
					p.StreamID = req.StreamID
					p.Window = req.Window
					_, _ = conn.Write(p.EncodeResponse(nil))
				}
			}(c)
		}
	}()

	mlCfg := config.MLConfig{
		Mode:                pkgml.ModeRealtime,
		Shadow:              true,
		ActiveTier:          pkgml.TierM2,
		SidecarSocket:       sockPath,
		RealtimeTimeout:     200 * time.Millisecond,
		EarlyReleaseEnabled: false,
		MinProb:             0.90,
		MinMargin:           0.25,
		OSRThreshold:        3.50,
		QueueHighWatermark:  0.90,
	}
	bridge := ml.NewBridge(mlCfg, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bridge.Start(ctx)
	defer bridge.Close()

	hubOnline := intel.NewHub(config.IntelConfig{}, nil)
	hubOffline := intel.NewHub(config.IntelConfig{}, nil)

	clientIP := net.IPv4(10, 0, 0, 22)
	srvIP := net.IPv4(198, 51, 102, 44)
	hubOnline.RecordDNS("parity.example.org", []net.IP{srvIP}, time.Hour)
	hubOffline.RecordDNS("parity.example.org", []net.IP{srvIP}, time.Hour)

	baseTS := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	var pkts []*parityPacket

	// Build offline TCP reference alongside exact IPv4 wire packets.
	tcpMeta := protocol.FlowMeta{
		StreamID:  1,
		Proto:     protocol.ProtoTCP,
		SrcIP:     clientIP,
		DstIP:     srvIP,
		SrcPort:   42001,
		DstPort:   443,
		FirstSeen: baseTS,
	}
	tcpSharedOff := &pkganalyzer.SharedFlowState{}
	tcpSharedOff.Timing.LastPacketTime = baseTS
	tcpTLSOff := (&tlsanalyzer.Analyzer{}).NewTCPStream(pkganalyzer.Context{Flow: tcpMeta, Intel: hubOffline, Shared: tcpSharedOff})
	tcpExtOff := ml.NewFlowFeatureExtractor(tcpMeta, hubOffline, tcpSharedOff, baseTS)
	var offlineReqs []pkgml.FlowRequest

	ts := baseTS
	addTCP := func(c2s bool, syn, ack bool, seq, ackNum uint32, payload []byte) {
		var src, dst net.IP
		var sp, dp layers.TCPPort
		if c2s {
			src, dst, sp, dp = clientIP, srvIP, 42001, 443
		} else {
			src, dst, sp, dp = srvIP, clientIP, 443, 42001
		}
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: src, DstIP: dst}
		tcp := &layers.TCP{SrcPort: sp, DstPort: dp, SYN: syn, ACK: ack, Seq: seq, Ack: ackNum, Window: 65535}
		tcp.SetNetworkLayerForChecksum(ip)
		var raw []byte
		if len(payload) > 0 {
			raw = serializeIPv4Packet(t, ip, tcp, gopacket.Payload(payload))
		} else {
			raw = serializeIPv4Packet(t, ip, tcp)
		}
		pkts = append(pkts, &parityPacket{streamID: 1, data: raw, ts: ts})

		// Mirror exact same packet into offline extractor.
		tcpSharedOff.Timing.LastPacketTime = ts
		if syn && !ack {
			tcpSharedOff.Timing.SYNTime = ts
		} else if syn && ack {
			tcpSharedOff.Timing.SYNACKTime = ts
			tcpSharedOff.Timing.TCPRTT = ts.Sub(tcpSharedOff.Timing.SYNTime)
		} else if !syn && ack && c2s && tcpSharedOff.Timing.ClientACKTime.IsZero() && !tcpSharedOff.Timing.SYNACKTime.IsZero() {
			tcpSharedOff.Timing.ClientACKTime = ts
		}
		if len(payload) > 0 {
			dir := pkganalyzer.DirClientToServer
			if !c2s {
				dir = pkganalyzer.DirServerToClient
			}
			tcpTLSOff.Feed(dir, false, false, 0, payload)
			if win, ready := tcpExtOff.ObservePayload(dir, payload, ts); ready {
				req := tcpExtOff.BuildRequest(win, 0, ts)
				wire, _ := req.Encode(nil)
				dec, _ := pkgml.DecodeRequest(wire)
				offlineReqs = append(offlineReqs, dec)
			}
		}
	}

	addTCP(true, true, false, 1000, 0, nil)
	ts = ts.Add(22 * time.Millisecond)
	addTCP(false, true, true, 5000, 1001, nil)
	ts = ts.Add(1 * time.Millisecond)
	addTCP(true, false, true, 1001, 5001, nil)

	ch := buildParityTLSClientHello("parity.example.org")
	ts = ts.Add(3 * time.Millisecond)
	addTCP(true, false, true, 1001, 5001, ch)

	sh := append([]byte{0x16, 0x03, 0x03, 0x00, 0x40}, bytes.Repeat([]byte{0x02}, 64)...)
	ts = ts.Add(25 * time.Millisecond)
	addTCP(false, false, true, 5001, 1001+uint32(len(ch)), sh)

	cSeq := 1001 + uint32(len(ch))
	sSeq := 5001 + uint32(len(sh))
	for i := 0; i < 20; i++ {
		c2s := i%2 == 0
		bodyLen := 220 + (i * 41) % 700
		rec := make([]byte, 5+bodyLen)
		rec[0], rec[1], rec[2] = 0x17, 0x03, 0x03
		binary.BigEndian.PutUint16(rec[3:5], uint16(bodyLen))
		for j := 5; j < len(rec); j++ {
			rec[j] = byte((i*19 + j*13) & 0xff)
		}
		ts = ts.Add(time.Duration(11+i*2) * time.Millisecond)
		if c2s {
			addTCP(true, false, true, cSeq, sSeq, rec)
			cSeq += uint32(len(rec))
		} else {
			addTCP(false, false, true, sSeq, cSeq, rec)
			sSeq += uint32(len(rec))
		}
	}

	// Build UDP 20-packet stream with exact capture timestamps.
	udpStartTS := ts.Add(50 * time.Millisecond)
	udpMeta := protocol.FlowMeta{
		StreamID:  2,
		Proto:     protocol.ProtoUDP,
		SrcIP:     clientIP,
		DstIP:     srvIP,
		SrcPort:   52002,
		DstPort:   443,
		FirstSeen: udpStartTS,
	}
	udpSharedOff := &pkganalyzer.SharedFlowState{}
	udpSharedOff.Timing.LastPacketTime = udpStartTS
	udpQUICOff := (&quic.Analyzer{}).NewUDPStream(pkganalyzer.Context{Flow: udpMeta, Intel: hubOffline, Shared: udpSharedOff})
	udpExtOff := ml.NewFlowFeatureExtractor(udpMeta, hubOffline, udpSharedOff, udpStartTS)

	ts = udpStartTS
	for i := 0; i < 20; i++ {
		c2s := i%2 == 0
		var src, dst net.IP
		var sp, dp layers.UDPPort
		dir := pkganalyzer.DirClientToServer
		if c2s {
			src, dst, sp, dp = clientIP, srvIP, 52002, 443
		} else {
			src, dst, sp, dp = srvIP, clientIP, 443, 52002
			dir = pkganalyzer.DirServerToClient
		}
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: src, DstIP: dst}
		udp := &layers.UDP{SrcPort: sp, DstPort: dp}
		udp.SetNetworkLayerForChecksum(ip)
		pl := make([]byte, 160+((i*67)%900))
		pl[0] = 0x40 | byte(i&0x1f)
		for j := 1; j < len(pl); j++ {
			pl[j] = byte((i*23 + j*7) & 0xff)
		}
		raw := serializeIPv4Packet(t, ip, udp, gopacket.Payload(pl))
		pkts = append(pkts, &parityPacket{streamID: 2, data: raw, ts: ts})

		udpSharedOff.Timing.LastPacketTime = ts
		udpQUICOff.Feed(dir, pl)
		if win, ready := udpExtOff.ObservePayload(dir, pl, ts); ready {
			req := udpExtOff.BuildRequest(win, 0, ts)
			wire, _ := req.Encode(nil)
			dec, _ := pkgml.DecodeRequest(wire)
			offlineReqs = append(offlineReqs, dec)
		}
		ts = ts.Add(time.Duration(13+i) * time.Millisecond)
	}

	pio := &replayPacketIO{packets: pkts, done: make(chan struct{})}
	pol := &parityPolicy{
		analyzers: []pkganalyzer.Analyzer{
			&tlsanalyzer.Analyzer{},
			&quic.Analyzer{},
			&mlscore.Analyzer{Bridge: bridge},
		},
		action: protocol.ActionMaybe,
	}
	eng, err := New(Options{
		WorkersCfg: config.WorkersConfig{Count: 1, QueueSize: 256},
		IO:         pio,
		Policy:     pol,
		Intel:      hubOnline,
		MLBridge:   bridge,
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}

	runCtx, runCancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- eng.Run(runCtx) }()

	select {
	case <-pio.done:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for engine to process %d packets", len(pkts))
	}
	runCancel()
	<-errCh

	capturedMu.Lock()
	gotOnline := append([]pkgml.FlowRequest(nil), onlineReqs...)
	capturedMu.Unlock()

	if len(gotOnline) != len(offlineReqs) || len(gotOnline) != 4 {
		t.Fatalf("window count mismatch: online=%d offline=%d (expected 4: TCP W1+W2 & UDP W1+W2)", len(gotOnline), len(offlineReqs))
	}

	for idx := range offlineReqs {
		on := gotOnline[idx]
		off := offlineReqs[idx]
		if on.Proto != off.Proto || on.Window != off.Window || on.PayloadPkts != off.PayloadPkts || on.BytesForwarded != off.BytesForwarded {
			t.Fatalf("window[%d] header mismatch: online=(proto=%d win=%d pkts=%d bytes=%d) offline=(proto=%d win=%d pkts=%d bytes=%d)",
				idx, on.Proto, on.Window, on.PayloadPkts, on.BytesForwarded, off.Proto, off.Window, off.PayloadPkts, off.BytesForwarded)
		}
		if on.SeqLen != off.SeqLen {
			t.Fatalf("window[%d] SeqLen mismatch: online=%d offline=%d", idx, on.SeqLen, off.SeqLen)
		}
		for s := 0; s < int(off.SeqLen); s++ {
			for d := 0; d < pkgml.SeqStepDims; d++ {
				if math.Abs(float64(on.SeqFeats[s][d]-off.SeqFeats[s][d])) > 1e-4 {
					t.Fatalf("window[%d] SeqFeats[%d][%d] skew: online=%.6f offline=%.6f",
						idx, s, d, on.SeqFeats[s][d], off.SeqFeats[s][d])
				}
			}
		}
		tabDims := pkgml.TCPTabularDims
		if off.Proto == 17 {
			tabDims = pkgml.UDPTabularDims
		}
		for f := 0; f < tabDims; f++ {
			if math.Abs(float64(on.TabFeats[f]-off.TabFeats[f])) > 1e-3 {
				t.Fatalf("window[%d] proto=%d TabFeats[%d] skew: online=%.6f offline=%.6f",
					idx, off.Proto, f, on.TabFeats[f], off.TabFeats[f])
			}
		}
	}
}

// TestAsyncMLShadowBlastRadiusAndCDNBlockGuard verifies Mandate 5:
//   - Shadow mode accurately counts how many OTHER distinct connections share a flagged DstIP within 10 min.
//   - Default block_scope="flow" NEVER whole-IP bans a destination IP on an async ML verdict.
//   - Even opt-in block_scope="ip" refuses to whole-IP ban known shared CDN IPs.
func TestAsyncMLShadowBlastRadiusAndCDNBlockGuard(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{
		SharedCDNCIDRs: []string{"104.16.0.0/12"},
	}, nil)
	var blockedIPs []string
	mlCfg := config.MLConfig{
		Mode:         pkgml.ModeStreaming,
		Shadow:       true,
		ActiveTier:   pkgml.TierM2,
		BlockScope:   "flow",
		MinProb:      0.90,
		MinMargin:    0.25,
		OSRThreshold: 3.50,
	}
	bridge := ml.NewBridge(mlCfg, nil)
	pol := &parityPolicy{action: protocol.ActionBlock}
	eng, err := New(Options{
		WorkersCfg: config.WorkersConfig{Count: 1},
		IO:         &replayPacketIO{done: make(chan struct{})},
		Policy:     pol,
		Intel:      hub,
		MLBridge:   bridge,
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	eng.onBlockIP = func(ip net.IP, _ time.Duration) {
		blockedIPs = append(blockedIPs, ip.String())
	}

	cdnIP := net.ParseIP("104.16.10.20")
	now := time.Now()
	for i := 1; i <= 4; i++ {
		eng.trackFlowMeta(0, protocol.FlowMeta{
			StreamID:  int64(i),
			Proto:     protocol.ProtoTCP,
			SrcIP:     net.ParseIP("10.0.0.5"),
			DstIP:     cdnIP,
			SrcPort:   uint16(30000 + i),
			DstPort:   443,
			FirstSeen: now,
		}, &pkganalyzer.SharedFlowState{})
	}

	pred := pkgml.Prediction{
		StreamID:   1,
		Status:     pkgml.StatusClassified,
		Family:     pkgml.FamilyProxyVLESSXUDP,
		FamilyName: pkgml.FamilyProxyVLESSXUDP.String(),
		Prob:       0.98,
		Margin:     0.95,
		Window:     pkgml.WindowEarly,
		ActiveTier: pkgml.TierM2,
	}

	// 1. Shadow mode records 3 collateral flows sharing the same DstIP!
	eng.handleAsyncMLPrediction(pred)
	tel := bridge.Telemetry()
	if tel.ShadowBlastRadiusEvents != 1 || tel.ShadowBlastRadiusMaxFlows != 3 {
		t.Fatalf("expected shadow blast radius events=1 max_flows=3, got events=%d max=%d",
			tel.ShadowBlastRadiusEvents, tel.ShadowBlastRadiusMaxFlows)
	}

	// 2. Shadow=false with default block_scope="flow" must NOT whole-IP ban.
	mlCfg.Shadow = false
	mlCfg.BlockScope = "flow"
	bridge.UpdateConfig(mlCfg)
	eng.handleAsyncMLPrediction(pred)
	if len(blockedIPs) != 0 {
		t.Fatalf("block_scope=flow must never whole-IP ban, got %v", blockedIPs)
	}

	// 3. Even opt-in block_scope="ip" must NEVER whole-IP ban a known shared CDN IP!
	mlCfg.BlockScope = "ip"
	bridge.UpdateConfig(mlCfg)
	eng.handleAsyncMLPrediction(pred)
	if len(blockedIPs) != 0 {
		t.Fatalf("known CDN IP must never be whole-IP banned even under block_scope=ip, got %v", blockedIPs)
	}

	// 4. Non-CDN dedicated IP under opt-in block_scope="ip" IS banned.
	dedicatedIP := net.ParseIP("198.51.102.99")
	eng.trackFlowMeta(0, protocol.FlowMeta{
		StreamID:  10,
		Proto:     protocol.ProtoTCP,
		SrcIP:     net.ParseIP("10.0.0.5"),
		DstIP:     dedicatedIP,
		SrcPort:   40010,
		DstPort:   443,
		FirstSeen: now,
	}, &pkganalyzer.SharedFlowState{})
	pred.StreamID = 10
	eng.handleAsyncMLPrediction(pred)
	if len(blockedIPs) != 1 || blockedIPs[0] != dedicatedIP.String() {
		t.Fatalf("expected dedicated non-CDN IP ban under block_scope=ip, got %v", blockedIPs)
	}
}
