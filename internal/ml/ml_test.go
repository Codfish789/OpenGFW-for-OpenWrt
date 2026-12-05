// SPDX-License-Identifier: GPL-3.0-or-later

package ml

import (
	"bytes"
	"context"
	"io"
	"net"
	"path/filepath"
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
	bridge.AddLocalBenignPrototype(req.EndpointHash, "enterprise-internal-app")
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

	// 4. applyAbstainAndOSRGuards re-checks OSR after low_prob demotion and clears family on non-Classified!
	pLowHighOSR := b.applyAbstainAndOSRGuards(pkgml.Prediction{
		Status:      pkgml.StatusClassified,
		Family:      pkgml.FamilyProxyVLESSReality,
		Top2Family:  pkgml.FamilyBenignWebTLS,
		Prob:        0.55,
		Top2Prob:    0.10,
		Margin:      0.45,
		OSRDistance: 4.2,
	}, cfg)
	if pLowHighOSR.Status != pkgml.StatusNovel || pLowHighOSR.Family != pkgml.FamilyUnknown {
		t.Fatalf("expected StatusNovel + FamilyUnknown on low_prob + high OSR, got %+v", pLowHighOSR)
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
}
