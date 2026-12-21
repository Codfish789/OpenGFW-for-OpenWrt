// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package ml

import (
	"bytes"
	"context"
	"io"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/intel"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	pkgml "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/ml"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

func TestFeatureWindowMilestonesAndShortFlowFinal(t *testing.T) {
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	meta := protocol.FlowMeta{
		StreamID:  101,
		Proto:     protocol.ProtoTCP,
		SrcIP:     net.ParseIP("192.168.1.10"),
		DstIP:     net.ParseIP("198.51.100.42"),
		SrcPort:   51234,
		DstPort:   443,
		FirstSeen: t0,
	}
	shared := &pkganalyzer.SharedFlowState{}
	shared.Timing.SYNTime = t0
	shared.Timing.SYNACKTime = t0.Add(20 * time.Millisecond)
	shared.Timing.TCPRTT = 20 * time.Millisecond

	ext := NewFlowFeatureExtractor(meta, nil, shared, t0)

	// Empty TCP payloads (pure SYN/ACK/FIN) must NEVER advance the payload-packet counter.
	if _, ready := ext.ObservePayload(pkganalyzer.DirClientToServer, nil, t0.Add(25*time.Millisecond)); ready {
		t.Fatalf("empty payload must not emit window")
	}
	if _, ready := ext.ObservePayload(pkganalyzer.DirClientToServer, []byte{}, t0.Add(26*time.Millisecond)); ready {
		t.Fatalf("zero-length payload must not advance payload window")
	}
	// Verify RFC 3948 1-byte 0xFF UDP NAT-T keepalive is excluded on UDP flows.
	udpMeta := meta
	udpMeta.Proto = protocol.ProtoUDP
	udpExt := NewFlowFeatureExtractor(udpMeta, nil, &pkganalyzer.SharedFlowState{}, t0)
	if _, ready := udpExt.ObservePayload(pkganalyzer.DirClientToServer, []byte{0xff}, t0.Add(26*time.Millisecond)); ready {
		t.Fatalf("1-byte UDP NAT-T keepalive must not emit window")
	}
	if udpExt.payloadPkts != 0 {
		t.Fatalf("1-byte UDP NAT-T keepalive must not advance payloadPkts, got %d", udpExt.payloadPkts)
	}

	// Feed 6 real bidirectional application-payload packets -> exact W1 trigger!
	var gotWin pkgml.WindowID
	var gotReady bool
	for i := 1; i <= 6; i++ {
		dir := pkganalyzer.DirClientToServer
		if i%2 == 0 {
			dir = pkganalyzer.DirServerToClient
		}
		payload := bytes.Repeat([]byte{byte(0x40 + i)}, 220)
		gotWin, gotReady = ext.ObservePayload(dir, payload, t0.Add(time.Duration(25+i*15)*time.Millisecond))
		if i < 6 && gotReady {
			t.Fatalf("unexpected early window before packet 6 (at pkt %d)", i)
		}
	}
	if !gotReady || gotWin != pkgml.WindowEarly {
		t.Fatalf("expected W1 at 6th payload packet, got ready=%v win=%v", gotReady, gotWin)
	}
	reqW1 := ext.BuildRequest(pkgml.WindowEarly, 0, t0.Add(120*time.Millisecond))
	if reqW1.PayloadPkts != 6 || reqW1.RawPktCount != 6 {
		t.Fatalf("W1 expected payload_pkts=6 raw_pkt_count=6, got %d / %d", reqW1.PayloadPkts, reqW1.RawPktCount)
	}
	// Verify cross-layer RTT features are populated from capture-point monotonic timestamps.
	if reqW1.TabFeats[0] < 19.0 || reqW1.TabFeats[0] > 21.0 {
		t.Fatalf("expected tcp_rtt_ms ~20ms, got %.2f", reqW1.TabFeats[0])
	}

	// Feed up to packet 20 -> exact W2 trigger, and raw bytes freed after W1!
	for i := 7; i <= 20; i++ {
		dir := pkganalyzer.DirClientToServer
		if i%2 == 0 {
			dir = pkganalyzer.DirServerToClient
		}
		gotWin, gotReady = ext.ObservePayload(dir, bytes.Repeat([]byte{0xab}, 300), t0.Add(time.Duration(200+i*10)*time.Millisecond))
	}
	if !gotReady || gotWin != pkgml.WindowMid {
		t.Fatalf("expected W2 at 20th payload packet, got ready=%v win=%v", gotReady, gotWin)
	}
	reqW2 := ext.BuildRequest(pkgml.WindowMid, 0, t0.Add(500*time.Millisecond))
	if reqW2.RawPktCount != 0 {
		t.Fatalf("raw 6x256B buffer must be freed after W1, got raw_pkt_count=%d", reqW2.RawPktCount)
	}

	// Short flow (<6 payload packets) MUST emit W_FINAL on Close()!
	shortMeta := meta
	shortMeta.StreamID = 102
	shortExt := NewFlowFeatureExtractor(shortMeta, nil, &pkganalyzer.SharedFlowState{}, t0)
	for i := 0; i < 3; i++ {
		_, ready := shortExt.ObservePayload(pkganalyzer.DirClientToServer, []byte("short-app-payload"), t0.Add(time.Duration(i*10)*time.Millisecond))
		if ready {
			t.Fatalf("short flow must not emit W1 at pkt %d", i+1)
		}
	}
	finalReq, hasFinal := shortExt.Close(t0.Add(50 * time.Millisecond))
	if !hasFinal || finalReq == nil || finalReq.Window != pkgml.WindowFinal {
		t.Fatalf("short flow Close() must emit W_FINAL, got hasFinal=%v req=%+v", hasFinal, finalReq)
	}
}

func TestCheapFiveMinuteEndpointStatsControlGroup(t *testing.T) {
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	hub := intel.NewHub(config.IntelConfig{}, nil)
	src := net.ParseIP("192.168.1.50")
	dst := net.ParseIP("203.0.113.88")

	// Simulate 4 concurrent flows to same endpoint across 3 distinct destination ports.
	for i := 0; i < 4; i++ {
		m := protocol.FlowMeta{
			StreamID:  int64(200 + i),
			Proto:     protocol.ProtoTCP,
			SrcIP:     src,
			DstIP:     dst,
			SrcPort:   uint16(40000 + i),
			DstPort:   uint16(443 + i%3),
			FirstSeen: t0.Add(time.Duration(i) * time.Second),
		}
		ext := NewFlowFeatureExtractor(m, hub, &pkganalyzer.SharedFlowState{}, m.FirstSeen)
		for p := 0; p < 6; p++ {
			ext.ObservePayload(pkganalyzer.DirClientToServer, bytes.Repeat([]byte{0x77}, 400), m.FirstSeen.Add(time.Duration(p*5)*time.Millisecond))
		}
		if i == 3 {
			req := ext.BuildRequest(pkgml.WindowEarly, 0, m.FirstSeen.Add(40*time.Millisecond))
			// TabFeats[52] = ep_conn_cnt_5m, TabFeats[54] = ep_distinct_dst_ports_5m
			if req.TabFeats[52] < 4 {
				t.Fatalf("expected ep_conn_cnt_5m >= 4, got %.1f", req.TabFeats[52])
			}
			if req.TabFeats[54] < 3 {
				t.Fatalf("expected ep_distinct_dst_ports_5m >= 3, got %.1f", req.TabFeats[54])
			}
		}
	}
}

func TestEarlyReleaseDormantStubAndShadowHoldoutRate(t *testing.T) {
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	// Measure deterministic 5% Shadow holdout probe rate across 2,000 synthetic flows.
	holdouts := 0
	released := 0
	for i := 1; i <= 2000; i++ {
		m := protocol.FlowMeta{
			StreamID:  int64(i),
			Proto:     protocol.ProtoTCP,
			SrcIP:     net.ParseIP("192.168.1.20"),
			DstIP:     net.ParseIP("198.51.100.1"),
			SrcPort:   uint16(10000 + (i % 50000)),
			DstPort:   443,
			FirstSeen: t0,
		}
		ext := NewFlowFeatureExtractor(m, nil, &pkganalyzer.SharedFlowState{}, t0)
		// Two consecutive low-score windows (< 0.03) trigger early release OR 5% Shadow holdout!
		ext.RecordLowScore(0.01, true, 0.05, t0.Add(1*time.Second))
		rel, ho := ext.RecordLowScore(0.01, true, 0.05, t0.Add(2*time.Second))
		if ho {
			holdouts++
		} else if rel {
			released++
		}
	}
	if holdouts < 60 || holdouts > 150 {
		t.Fatalf("expected ~5%% Shadow holdout (~100/2000), got holdouts=%d released=%d", holdouts, released)
	}

	// Verify dormant watch stub wakes up on a >=64KB burst within 5 seconds!
	m := protocol.FlowMeta{
		StreamID: 9999, Proto: protocol.ProtoTCP,
		SrcIP: net.ParseIP("192.168.1.99"), DstIP: net.ParseIP("198.51.100.99"),
		SrcPort: 45000, DstPort: 443, FirstSeen: t0,
	}
	ext := NewFlowFeatureExtractor(m, nil, &pkganalyzer.SharedFlowState{}, t0)
	ext.RecordLowScore(0.01, true, 0.0, t0.Add(1*time.Second))
	rel, _ := ext.RecordLowScore(0.01, true, 0.0, t0.Add(2*time.Second))
	if !rel {
		t.Fatalf("expected early release when holdoutRate=0")
	}
	// Small heartbeat stays dormant; 64KB burst wakes extractor back up!
	if _, ready := ext.ObservePayload(pkganalyzer.DirClientToServer, make([]byte, 128), t0.Add(3*time.Second)); ready {
		t.Fatalf("small packet must stay dormant")
	}
	woke := false
	for i := 0; i < 60; i++ {
		ext.ObservePayload(pkganalyzer.DirClientToServer, make([]byte, 1400), t0.Add(3*time.Second+time.Duration(i*10)*time.Millisecond))
		if !ext.earlyReleased {
			woke = true
			break
		}
	}
	if !woke {
		t.Fatalf("dormant watch stub failed to wake up after >64KB burst within 5s")
	}
}

func TestBinaryWireRoundTripAndMockSidecarIPC(t *testing.T) {
	// 1. Exact 4096B Request & 256B Response wire round-trip
	req := pkgml.FlowRequest{
		StreamID:       42,
		EndpointHash:   HashEndpoint(net.ParseIP("192.168.1.10"), net.ParseIP("198.51.100.7")),
		SubnetHash:     HashSubnet24(net.ParseIP("192.168.1.10"), net.ParseIP("198.51.100.7")),
		TimestampNS:    uint64(time.Now().UnixNano()),
		Proto:          6,
		Window:         pkgml.WindowEarly,
		Priority:       1,
		PayloadPkts:    6,
		BytesForwarded: 4096,
	}
	req.TabFeats[5] = 42.5
	wireReq, err := req.Encode(nil)
	if err != nil || len(wireReq) != pkgml.RequestWireSize {
		t.Fatalf("expected 4096B request frame, got len=%d err=%v", len(wireReq), err)
	}

	mockPred := pkgml.Prediction{
		StreamID:      42,
		Status:        pkgml.StatusClassified,
		Family:        pkgml.FamilyProxyVLESSXUDP,
		FamilyName:    pkgml.FamilyProxyVLESSXUDP.String(),
		Prob:          0.96,
		Top2Family:    pkgml.FamilyBenignWebTLS,
		Top2Prob:      0.03,
		Margin:        0.93,
		OSRDistance:   0.85,
		Window:        pkgml.WindowEarly,
		ActiveTier:    pkgml.TierM2,
		ModelVersion:  "test-v2-m2",
		InferenceUS:   840,
	}
	wireResp := mockPred.EncodeResponse(nil)
	if len(wireResp) != pkgml.ResponseWireSize {
		t.Fatalf("expected 256B response frame, got %d", len(wireResp))
	}
	dec, err := pkgml.DecodeResponse(wireResp, 6)
	if err != nil {
		t.Fatalf("DecodeResponse failed: %v", err)
	}
	if dec.StreamID != 42 || dec.Family != pkgml.FamilyProxyVLESSXUDP || dec.Status != pkgml.StatusClassified || dec.ActiveTier != pkgml.TierM2 {
		t.Fatalf("decoded prediction mismatch: %+v", dec)
	}

	// 2. Live mock Unix Domain Socket sidecar server test
	sockPath := filepath.Join(t.TempDir(), "opengfw-ml-test.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Skipf("unix socket unavailable on this host: %v", err)
	}
	defer ln.Close()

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
				_, _ = conn.Write(wireResp)
			}(c)
		}
	}()

	cfg := config.MLConfig{
		Mode:               pkgml.ModeRealtime,
		Shadow:             true,
		ActiveTier:         pkgml.TierM2,
		SidecarSocket:      sockPath,
		RealtimeTimeout:    200 * time.Millisecond,
		MinProb:            0.90,
		MinMargin:          0.25,
		OSRThreshold:       3.50,
		QueueHighWatermark: 0.80,
	}
	bridge := NewBridge(cfg, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bridge.Start(ctx)
	defer bridge.Close()

	got := bridge.InferRealtime(req)
	if got.Status != pkgml.StatusClassified || got.Family != pkgml.FamilyProxyVLESSXUDP {
		t.Fatalf("expected sidecar classified proxy_vless_xudp, got %+v", got)
	}
	tel := bridge.Telemetry()
	if !tel.SidecarConnected || tel.ClassifiedCount != 1 {
		t.Fatalf("expected sidecar_connected=true classified=1, got %+v", tel)
	}

	// 3. On-Device Local Benign Prototype immediately overrides sidecar without retraining!
	if err := bridge.AddLocalBenignPrototype(req.EndpointHash, "enterprise-internal-app"); err != nil {
		t.Fatalf("AddLocalBenignPrototype failed: %v", err)
	}
	if err := bridge.AddLocalBenignPrototype(0, "invalid-zero"); err == nil {
		t.Fatalf("AddLocalBenignPrototype(0) must return error")
	}
	gotBenign := bridge.InferRealtime(req)
	if !gotBenign.Family.IsBenignFamily() || gotBenign.Status != pkgml.StatusClassified {
		t.Fatalf("local benign prototype must override to benign family, got %+v", gotBenign)
	}
	// UDP local benign prototype must return FamilyBenignWebQUIC (not WebTLS).
	reqUDP := req
	reqUDP.Proto = 17
	gotUDPBenign := bridge.InferRealtime(reqUDP)
	if gotUDPBenign.Family != pkgml.FamilyBenignWebQUIC {
		t.Fatalf("expected UDP local benign prototype FamilyBenignWebQUIC, got %s", gotUDPBenign.Family)
	}
}

func TestMLBridgeAndExtractorHardening(t *testing.T) {
	t0 := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)

	// 1. Dormant watch stub keeps IsExhausted()==false so 64KB burst wakeup stays reachable!
	m := protocol.FlowMeta{
		StreamID: 777, Proto: protocol.ProtoTCP,
		SrcIP: net.ParseIP("192.168.1.77"), DstIP: net.ParseIP("198.51.100.77"),
		SrcPort: 45001, DstPort: 443, FirstSeen: t0,
	}
	ext := NewFlowFeatureExtractor(m, nil, &pkganalyzer.SharedFlowState{}, t0)
	ext.RecordLowScore(0.01, true, 0.0, t0.Add(1*time.Second))
	rel, _ := ext.RecordLowScore(0.01, true, 0.0, t0.Add(2*time.Second))
	if !rel {
		t.Fatalf("expected early release")
	}
	if ext.IsExhausted() {
		t.Fatalf("IsExhausted() must remain false while dormantWatchActive is armed")
	}

	// 2. MarkHoldoutLateFlipped counts at most once per flow!
	extH := NewFlowFeatureExtractor(m, nil, &pkganalyzer.SharedFlowState{}, t0)
	extH.RecordLowScore(0.01, true, 1.0, t0.Add(1*time.Second))
	extH.RecordLowScore(0.01, true, 1.0, t0.Add(2*time.Second))
	if !extH.IsHoldoutProbe() {
		t.Fatalf("expected holdout probe when holdoutRate=1.0")
	}
	if !extH.MarkHoldoutLateFlipped() || extH.MarkHoldoutLateFlipped() {
		t.Fatalf("MarkHoldoutLateFlipped must return true exactly once per flow")
	}

	// 3. Bridge.Close() is idempotent even when called multiple times.
	cfg := config.MLConfig{
		Mode:               pkgml.ModeStreaming,
		Shadow:             true,
		ActiveTier:         pkgml.TierM2,
		MinProb:            0.90,
		MinMargin:          0.25,
		OSRThreshold:       2.50,
		QueueHighWatermark: 0.80,
	}
	b := NewBridge(cfg, nil)
	ctx, cancel := context.WithCancel(context.Background())
	b.Start(ctx)
	cancel()
	b.Close()
	b.Close()

	// 4. applyAbstainAndOSRGuards re-checks OSR after low_prob demotion ONLY when real neural OSR centroids are active,
	//    and clears family on non-Classified!
	pLowHighOSR := b.applyAbstainAndOSRGuards(pkgml.Prediction{
		Status:       pkgml.StatusClassified,
		Family:       pkgml.FamilyProxyVLESSReality,
		Top2Family:   pkgml.FamilyBenignWebTLS,
		Prob:         0.55,
		Top2Prob:     0.10,
		Margin:       0.45,
		OSRDistance:  4.2,
		ActiveTier:   pkgml.TierM2,
		BackendFlags: 1 << 3, // has_osr centroids active
	}, cfg)
	if pLowHighOSR.Status != pkgml.StatusNovel || pLowHighOSR.Family != pkgml.FamilyUnknown {
		t.Fatalf("expected StatusNovel + FamilyUnknown on low_prob + high OSR (M2 with centroids), got %+v", pLowHighOSR)
	}
	// M1-only or missing-OSR-centroids MUST stay StatusAbstain (never false-promote to StatusNovel).
	pM1Abstain := b.applyAbstainAndOSRGuards(pkgml.Prediction{
		Status:       pkgml.StatusAbstain,
		Family:       pkgml.FamilyUnknown,
		Prob:         0.40,
		Top2Prob:     0.35,
		Margin:       0.05,
		OSRDistance:  4.2,
		ActiveTier:   pkgml.TierM1,
		BackendFlags: 1 << 1, // LGB only, no OSR
	}, cfg)
	if pM1Abstain.Status != pkgml.StatusAbstain {
		t.Fatalf("expected StatusAbstain (never StatusNovel) on M1 without OSR centroids, got %+v", pM1Abstain)
	}
	pLowMargin := b.applyAbstainAndOSRGuards(pkgml.Prediction{
		Status:      pkgml.StatusClassified,
		Family:      pkgml.FamilyProxyVLESSReality,
		Top2Family:  pkgml.FamilyBenignWebTLS,
		Prob:        0.92,
		Top2Prob:    0.85,
		Margin:      0.07,
		OSRDistance: 0.5,
	}, cfg)
	if pLowMargin.Status != pkgml.StatusAbstain || pLowMargin.Family != pkgml.FamilyUnknown {
		t.Fatalf("expected StatusAbstain + FamilyUnknown on low_margin, got %+v", pLowMargin)
	}

	// 5. Long-lived flow MUST reach IsExhausted()==true after 60s once W2 emitted!
	ext60 := NewFlowFeatureExtractor(m, nil, &pkganalyzer.SharedFlowState{}, t0)
	for i := 1; i <= 20; i++ {
		ext60.ObservePayload(pkganalyzer.DirClientToServer, bytes.Repeat([]byte{0x41}, 128), t0.Add(time.Duration(i)*100*time.Millisecond))
	}
	if ext60.IsExhausted() {
		t.Fatalf("flow must not be exhausted right after W2 at 2s")
	}
	ext60.ObservePayload(pkganalyzer.DirClientToServer, bytes.Repeat([]byte{0x41}, 128), t0.Add(65*time.Second))
	if !ext60.IsExhausted() {
		t.Fatalf("long-lived flow MUST become IsExhausted() after 60s once W2 was emitted")
	}

	// 6. Dormant watch burst wakeup after >60s gets a fresh observation window and emits W_STREAM!
	extWake := NewFlowFeatureExtractor(m, nil, &pkganalyzer.SharedFlowState{}, t0)
	for i := 1; i <= 20; i++ {
		extWake.ObservePayload(pkganalyzer.DirClientToServer, bytes.Repeat([]byte{0x42}, 128), t0.Add(time.Duration(i)*100*time.Millisecond))
	}
	extWake.RecordLowScore(0.01, true, 0.0, t0.Add(3*time.Second))
	extWake.RecordLowScore(0.01, true, 0.0, t0.Add(4*time.Second))
	if extWake.IsExhausted() {
		t.Fatalf("dormant watch flow must not be exhausted while waiting")
	}
	// Burst >= 64KB at t+75s (>60s!) wakes dormant watch and triggers a fresh streaming window.
	var wokeReady bool
	for i := 0; i < 65; i++ {
		if win, ready := extWake.ObservePayload(pkganalyzer.DirClientToServer, bytes.Repeat([]byte{0x55}, 1200), t0.Add(75*time.Second+time.Duration(i)*10*time.Millisecond)); ready && win == pkgml.WindowStream {
			wokeReady = true
		}
	}
	if !wokeReady {
		t.Fatalf("dormant watch burst after 60s must wake up and emit WindowStream")
	}
	// And then cleanly exhausts after the 30s post-wakeup window!
	extWake.ObservePayload(pkganalyzer.DirClientToServer, bytes.Repeat([]byte{0x55}, 128), t0.Add(110*time.Second))
	if !extWake.IsExhausted() {
		t.Fatalf("awakened dormant flow must exhaust after its 30s extended deadline")
	}

	// 7. p2p_fanout_score counts distinct /24 peer subnets (NOT same-/24 hosts), and
	//    RecordEndpointSignalForStream feeds ep_rule_suspect_hits_5m!
	hub := intel.NewHub(config.IntelConfig{}, nil)
	srcIP := net.ParseIP("192.168.1.88")
	// Contact 6 distinct IPs in the SAME /24 -> p2p_fanout_score must stay 0!
	for i := 1; i <= 6; i++ {
		dst := net.IPv4(198, 51, 100, byte(i))
		_ = NewFlowFeatureExtractor(protocol.FlowMeta{
			StreamID: int64(1000 + i), Proto: protocol.ProtoUDP, SrcIP: srcIP, DstIP: dst, SrcPort: 50000 + uint16(i), DstPort: 443,
		}, hub, &pkganalyzer.SharedFlowState{}, t0)
	}
	sameSubExt := NewFlowFeatureExtractor(protocol.FlowMeta{
		StreamID: 1099, Proto: protocol.ProtoUDP, SrcIP: srcIP, DstIP: net.IPv4(198, 51, 100, 99), SrcPort: 50099, DstPort: 443,
	}, hub, &pkganalyzer.SharedFlowState{}, t0)
	reqSame := sameSubExt.BuildRequest(pkgml.WindowEarly, 0, t0.Add(time.Second))
	if reqSame.TabFeats[47] != 0 {
		t.Fatalf("same-/24 hosts must NOT inflate p2p_fanout_score, got %.2f", reqSame.TabFeats[47])
	}
	// Contact 8 distinct /24 subnets -> p2p_fanout_score must reach 1.0!
	for i := 1; i <= 8; i++ {
		dst := net.IPv4(203, 0, byte(i), 10)
		_ = NewFlowFeatureExtractor(protocol.FlowMeta{
			StreamID: int64(2000 + i), Proto: protocol.ProtoUDP, SrcIP: srcIP, DstIP: dst, SrcPort: 51000 + uint16(i), DstPort: 443,
		}, hub, &pkganalyzer.SharedFlowState{}, t0)
	}
	reqFan := sameSubExt.BuildRequest(pkgml.WindowEarly, 0, t0.Add(2*time.Second))
	if reqFan.TabFeats[47] < 0.99 {
		t.Fatalf("8+ distinct /24 subnets must saturate p2p_fanout_score to 1.0, got %.2f", reqFan.TabFeats[47])
	}
	// RecordEndpointSignalForStream must populate ep_rule_suspect_hits_5m!
	hub.RecordEndpointSignalForStream(1099, srcIP, net.IPv4(198, 51, 100, 99), 443, "test_suspect", 30, t0.Add(3*time.Second))
	reqSus := sameSubExt.BuildRequest(pkgml.WindowEarly, 0, t0.Add(4*time.Second))
	if reqSus.TabFeats[45] < 1 {
		t.Fatalf("expected ep_rule_suspect_hits_5m >= 1 after RecordEndpointSignalForStream, got %.1f", reqSus.TabFeats[45])
	}
}

func TestRealtimeTimeoutDoesNotTripGlobalCircuitBreaker(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "slow_ogml.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Skipf("unix socket unavailable on this host: %v", err)
	}
	defer ln.Close()

	// Mock sidecar that takes 30ms per request: exceeds 8ms realtime timeout, succeeds within 250ms streaming timeout!
	var wireResp [pkgml.ResponseWireSize]byte
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var reqBuf [pkgml.RequestWireSize]byte
				if _, err := io.ReadFull(conn, reqBuf[:]); err != nil {
					return
				}
				time.Sleep(30 * time.Millisecond)
				resp := make([]byte, pkgml.ResponseWireSize)
				copy(resp, wireResp[:])
				// Echo magic, version, size, stream_id and return Classified BenignWebTLS.
				copy(resp[0:16], reqBuf[0:16])
				resp[6] = byte(pkgml.ResponseWireSize & 0xff)
				resp[7] = byte(pkgml.ResponseWireSize >> 8)
				// prob=0.98f, top2=0.01f, family=1, status=1, active_tier=2, flags=0x06 (LGB+ONNX)
				resp[16], resp[17], resp[18], resp[19] = 0xec, 0x51, 0x7a, 0x3f // ~0.978
				resp[20], resp[21], resp[22], resp[23] = 0x0a, 0xd7, 0x23, 0x3c // ~0.01
				resp[28] = byte(pkgml.FamilyBenignWebTLS)
				resp[32] = 1 // wire StatusCode::Classified
				resp[33] = byte(pkgml.WindowEarly)
				resp[34] = 2
				resp[35] = 0x06
				_, _ = conn.Write(resp)
			}(c)
		}
	}()

	cfg := config.MLConfig{
		Mode:               pkgml.ModeHybrid,
		Shadow:             true,
		ActiveTier:         pkgml.TierM2,
		SidecarSocket:      sockPath,
		RealtimeTimeout:    8 * time.Millisecond,
		MinProb:            0.90,
		MinMargin:          0.25,
		OSRThreshold:       2.50,
		QueueHighWatermark: 0.80,
	}
	b := NewBridge(cfg, nil)
	req := pkgml.FlowRequest{StreamID: 9001, EndpointHash: 0x1234, Proto: 6, Window: pkgml.WindowEarly}

	// Trigger 8 consecutive realtime 8ms timeouts (> breaker threshold 5).
	for i := 0; i < 8; i++ {
		p := b.InferRealtime(req)
		if p.Status != pkgml.StatusAbstain || p.AbstainReason != "timeout" {
			t.Fatalf("expected realtime timeout abstain, got %+v", p)
		}
	}
	if b.sidecarCoolNS.Load() != 0 || b.sidecarFails.Load() != 0 {
		t.Fatalf("realtime 8ms timeouts must NOT trip global sidecar circuit breaker (fails=%d cool=%d)",
			b.sidecarFails.Load(), b.sidecarCoolNS.Load())
	}

	// Healthy 250ms streaming call MUST immediately hit the live sidecar (not cooldown fallback)!
	streamReq := req
	streamReq.Priority = 0
	pStream := b.executeRequest(streamReq, 250*time.Millisecond)
	if pStream.Status != pkgml.StatusClassified || pStream.Degraded {
		t.Fatalf("streaming request must succeed against live sidecar after realtime timeouts, got %+v", pStream)
	}
}

func TestMLModeOffNotDegraded(t *testing.T) {
	cfg := config.Default().ML
	cfg.Mode = pkgml.ModeOff
	b := NewBridge(cfg, nil)
	snap := b.Telemetry()
	if snap.Degraded || snap.DegradedReason != "" || snap.Backend != "disabled" {
		t.Fatalf("ml.mode=off must report degraded=false, reason='', backend='disabled', got %+v", snap)
	}

	// Switching from streaming (degraded without sidecar) back to off must also clear degraded!
	cfg.Mode = pkgml.ModeStreaming
	b.UpdateConfig(cfg)
	b.degradedFlag.Store(true)
	b.degradedReason.Store("sidecar_not_connected")
	if !b.Telemetry().Degraded {
		t.Fatalf("expected degraded=true while streaming without sidecar")
	}
	cfg.Mode = pkgml.ModeOff
	b.UpdateConfig(cfg)
	snapOff := b.Telemetry()
	if snapOff.Degraded || snapOff.DegradedReason != "" || snapOff.Backend != "disabled" {
		t.Fatalf("toggling back to ml.mode=off must clear degraded state, got %+v", snapOff)
	}
}

func TestBridgeStartCloseConcurrentNoRaceAndAbstainReason(t *testing.T) {
	for i := 0; i < 30; i++ {
		cfg := config.Default().ML
		cfg.Mode = pkgml.ModeStreaming
		b := NewBridge(cfg, nil)
		ctx, cancel := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			b.Start(ctx)
		}()
		go func() {
			defer wg.Done()
			b.Close()
		}()
		wg.Wait()
		cancel()
		b.Close()
	}

	cfgAbstain := config.Default().ML
	cfgAbstain.Mode = pkgml.ModeStreaming
	b := NewBridge(cfgAbstain, nil)
	if !b.updateBackendState(1<<4, "unverified_model_abstain") {
		t.Fatalf("expected degraded=true for unverified_model_abstain")
	}
	snap := b.Telemetry()
	if snap.Backend != "sidecar-abstain-only" || snap.DegradedReason != "unverified_model_abstain" {
		t.Fatalf("expected sidecar-abstain-only / unverified_model_abstain, got backend=%q reason=%q",
			snap.Backend, snap.DegradedReason)
	}
}
