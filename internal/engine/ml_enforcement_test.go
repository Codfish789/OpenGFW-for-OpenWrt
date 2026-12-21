// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package engine

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/audit"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/classifier"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/dataplane"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/ml"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/policy"
	pkgaudit "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/audit"
	pkgml "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/ml"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

type mockPkt struct {
	sid uint32
	raw []byte
	ts  time.Time
}

func (p *mockPkt) StreamID() uint32     { return p.sid }
func (p *mockPkt) Data() []byte         { return p.raw }
func (p *mockPkt) Timestamp() time.Time { return p.ts }

type testFlowPacketIO struct {
	mu             sync.Mutex
	caps           dataplane.Capabilities
	onRegisterCaps *dataplane.Capabilities // simulates AF_PACKET late readiness inside Register()
	cb             dataplane.PacketCallback
	verdicts       []protocol.VerdictDecision
	verdictErr     error
	flowBlocks     []protocol.FlowMeta
	flowBlockErr   error
	auditFlushes   int
	verdictCh      chan protocol.VerdictDecision
}

func newTestFlowPacketIO(caps dataplane.Capabilities) *testFlowPacketIO {
	return &testFlowPacketIO{
		caps:      caps,
		verdictCh: make(chan protocol.VerdictDecision, 64),
	}
}

func (m *testFlowPacketIO) Capabilities() dataplane.Capabilities {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.caps
}
func (m *testFlowPacketIO) Register(_ context.Context, cb dataplane.PacketCallback) error {
	m.mu.Lock()
	if m.onRegisterCaps != nil {
		m.caps = *m.onRegisterCaps
	}
	m.cb = cb
	m.mu.Unlock()
	return nil
}
func (m *testFlowPacketIO) FlushForAudit() error {
	m.mu.Lock()
	m.auditFlushes++
	m.flowBlocks = nil
	m.mu.Unlock()
	return nil
}
func (m *testFlowPacketIO) SetVerdict(_ protocol.Packet, dec protocol.VerdictDecision) error {
	m.mu.Lock()
	m.verdicts = append(m.verdicts, dec)
	err := m.verdictErr
	m.mu.Unlock()
	select {
	case m.verdictCh <- dec:
	default:
	}
	return err
}
func (m *testFlowPacketIO) BlockFlow5Tuple(meta protocol.FlowMeta, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.flowBlockErr != nil {
		return m.flowBlockErr
	}
	m.flowBlocks = append(m.flowBlocks, meta)
	return nil
}
func (m *testFlowPacketIO) ProtectedDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, address)
}
func (m *testFlowPacketIO) BackendName() string { return "test-flow-io" }
func (m *testFlowPacketIO) Close() error        { return nil }

func buildTestUDPPacket(t *testing.T, srcIP, dstIP string, srcPort, dstPort uint16, payload []byte) []byte {
	t.Helper()
	ip := &layers.IPv4{
		Version:  4,
		TTL:      64,
		Protocol: layers.IPProtocolUDP,
		SrcIP:    net.ParseIP(srcIP).To4(),
		DstIP:    net.ParseIP(dstIP).To4(),
	}
	udp := &layers.UDP{
		SrcPort: layers.UDPPort(srcPort),
		DstPort: layers.UDPPort(dstPort),
	}
	_ = udp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, udp, gopacket.Payload(payload)); err != nil {
		t.Fatalf("serialize udp: %v", err)
	}
	return append([]byte(nil), buf.Bytes()...)
}

func TestAsyncMLWorkerOwnedFlowEnforcementOutcomes(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{}, nil)
	aud := audit.NewRingRecorder(128)
	cls := classifier.DefaultEngine()

	mlCfg := config.Default().ML
	mlCfg.Mode = pkgml.ModeStreaming
	mlCfg.Shadow = false
	mlCfg.BlockScope = "flow"
	bridge := ml.NewBridge(mlCfg, nil)
	ml.SetDefaultBridge(bridge)

	specs := []policy.RuleSpec{
		{
			Name:        "block-ml-proxy",
			ProtocolTag: "ml_proxy",
			Action:      "block",
			Log:         true,
			Expr:        `ml.status == "classified" && ml.is_proxy_family == true`,
		},
	}
	pol, err := policy.CompileWithClassifier(specs, analyzers.DefaultRegistry(), nil, hub, cls, protocol.ModeSmart, nil)
	if err != nil {
		t.Fatalf("CompileWithClassifier: %v", err)
	}

	// Simulate AF_PACKET+nftables backend supporting strict 5-tuple FlowBlocker.
	ioMock := newTestFlowPacketIO(dataplane.Capabilities{
		Flow5TupleBlock: true,
		GlobalIPBlock:   true,
	})
	eng, err := New(Options{
		WorkersCfg: config.WorkersConfig{Count: 1, QueueSize: 32},
		IO:         ioMock,
		Policy:     pol,
		Classifier: cls,
		Intel:      hub,
		Audit:      aud,
		MLBridge:   bridge,
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	doneCh := make(chan error, 1)
	go func() { doneCh <- eng.Run(ctx) }()

	// Wait until Register completes.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		ioMock.mu.Lock()
		ready := ioMock.cb != nil
		ioMock.mu.Unlock()
		if ready {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Send one UDP packet to create an active flow owned by worker 0 (StreamID = 1).
	pkt1 := buildTestUDPPacket(t, "192.168.1.50", "198.51.100.77", 51001, 443, []byte("hello-proxy-probe-1234567890"))
	ioMock.cb(&mockPkt{sid: 100, raw: pkt1, ts: time.Now()}, nil)
	select {
	case <-ioMock.verdictCh:
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for packet 1 verdict")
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

	// Case A: Backend BlockFlow5Tuple fails -> Enforced=false, outcome=enforcement_failed, BlockedTotal=0!
	ioMock.mu.Lock()
	ioMock.flowBlockErr = errors.New("netlink EOPNOTSUPP")
	ioMock.mu.Unlock()
	eng.handleAsyncMLPrediction(pred)
	st := aud.Stats()
	if st.BlockedTotal != 0 || st.MLPolicyHits != 1 || st.MLEnforcementFailed != 1 || st.MLEnforcedOK != 0 {
		t.Fatalf("failed backend block must NOT increment BlockedTotal; stats=%+v", st)
	}
	evs := aud.Recent(5, pkgaudit.Filter{})
	if len(evs) == 0 || evs[0].Enforced || evs[0].Outcome != "enforcement_failed" {
		t.Fatalf("expected Enforced=false outcome=enforcement_failed, got %+v", evs)
	}

	// Case B: Backend BlockFlow5Tuple succeeds -> Enforced=true, outcome=enforced_ok, BlockedTotal=1,
	// AND next packet on this active stream receives VerdictDropStream directly from worker!
	ioMock.mu.Lock()
	ioMock.flowBlockErr = nil
	ioMock.mu.Unlock()
	eng.handleAsyncMLPrediction(pred)
	st = aud.Stats()
	if st.BlockedTotal != 1 || st.MLEnforcedOK != 1 || st.MLPolicyHits != 2 {
		t.Fatalf("confirmed 5-tuple block must increment BlockedTotal & MLEnforcedOK; stats=%+v", st)
	}
	ioMock.mu.Lock()
	nBlocks := len(ioMock.flowBlocks)
	ioMock.mu.Unlock()
	if nBlocks != 1 {
		t.Fatalf("expected 1 5-tuple flow block call, got %d", nBlocks)
	}

	ioMock.cb(&mockPkt{sid: 100, raw: pkt1, ts: time.Now()}, nil)
	select {
	case dec := <-ioMock.verdictCh:
		if dec.Verdict != protocol.VerdictDropStream {
			t.Fatalf("expected worker to immediately return VerdictDropStream on blocked flow, got %v", dec.Verdict)
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for packet 2 verdict")
	}

	// Case C: Flow already ended (unknown/closed streamID tracked in flowCtx but absent in worker activeUDP)
	// -> Enforced=false, outcome=flow_ended, MLFlowEnded=1, BlockedTotal unchanged!
	eng.trackFlowMeta(0, protocol.FlowMeta{
		StreamID: 999, Proto: protocol.ProtoTCP,
		SrcIP: net.ParseIP("192.168.1.51"), DstIP: net.ParseIP("198.51.100.88"),
		SrcPort: 52000, DstPort: 443,
	}, nil)
	pred.StreamID = 999
	eng.handleAsyncMLPrediction(pred)
	st = aud.Stats()
	if st.BlockedTotal != 1 || st.MLFlowEnded != 1 {
		t.Fatalf("ended flow must record flow_ended without incrementing BlockedTotal; stats=%+v", st)
	}

	// Case D: Synchronous SetVerdict error is counted in VerdictErrorsTotal (no longer silently ignored).
	ioMock.mu.Lock()
	ioMock.verdictErr = errors.New("netlink EPERM")
	ioMock.mu.Unlock()
	pkt2 := buildTestUDPPacket(t, "192.168.1.52", "198.51.100.99", 53000, 443, []byte("probe"))
	ioMock.cb(&mockPkt{sid: 200, raw: pkt2, ts: time.Now()}, nil)
	select {
	case <-ioMock.verdictCh:
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for verdict error packet")
	}
	if !waitForTestCondition(2*time.Second, func() bool { return aud.Stats().VerdictErrorsTotal > 0 }) {
		t.Fatalf("expected VerdictErrorsTotal > 0 when SetVerdict returns error")
	}

	cancel()
	<-doneCh
}

func waitForTestCondition(timeout time.Duration, fn func() bool) bool {
	deadline := time.Now().Add(timeout)
	for {
		if fn() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(time.Millisecond)
	}
}

func TestShadowRealtimeMLNeverTriggersCustomRules(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{}, nil)
	aud := audit.NewRingRecorder(64)
	cls := classifier.DefaultEngine()

	// Custom rule checks ml.status directly WITHOUT checking !ml.shadow.
	specs := []policy.RuleSpec{
		{
			Name:        "custom-ml-block",
			ProtocolTag: "ml_proxy",
			Action:      "block",
			Log:         true,
			Expr:        `ml.status == "classified"`,
		},
	}
	pol, err := policy.CompileWithClassifier(specs, analyzers.DefaultRegistry(), nil, hub, cls, protocol.ModeSmart, nil)
	if err != nil {
		t.Fatalf("CompileWithClassifier: %v", err)
	}

	// Defense-in-depth at ExprEngine: even if a bag ever contains ml.shadow=true,
	// buildEvalEnv must strip it so custom rules NEVER match.
	shadowBag := protocol.PropertyBag{
		"ml": pkgml.Prediction{
			StreamID:   7,
			Status:     pkgml.StatusClassified,
			Family:     pkgml.FamilyProxyVLESSXUDP,
			FamilyName: pkgml.FamilyProxyVLESSXUDP.String(),
			Prob:       0.99,
			Margin:     0.95,
		}.ToProps(true),
	}
	dec := pol.Evaluate(protocol.FlowMeta{
		StreamID: 7, Proto: protocol.ProtoTCP,
		SrcIP: net.ParseIP("192.168.1.10"), DstIP: net.ParseIP("198.51.100.10"),
		SrcPort: 50000, DstPort: 443,
	}, shadowBag)
	if dec.Action == protocol.ActionBlock {
		t.Fatalf("shadow ML prediction must NEVER trigger custom block rule! got %+v", dec)
	}

	// Full engine check: realtime+shadow ML mode must emit shadow audit ONLY and never block.
	mlCfg := config.Default().ML
	mlCfg.Mode = pkgml.ModeRealtime
	mlCfg.Shadow = true
	bridge := ml.NewBridge(mlCfg, nil)
	ml.SetDefaultBridge(bridge)

	ioMock := newTestFlowPacketIO(dataplane.Capabilities{
		InlinePacketDrop:   true,
		InlinePacketModify: true,
		Flow5TupleBlock:    true,
		StreamConntrack:    true,
	})
	eng, err := New(Options{
		WorkersCfg: config.WorkersConfig{Count: 1, QueueSize: 32},
		IO:         ioMock,
		Policy:     pol,
		Classifier: cls,
		Intel:      hub,
		Audit:      aud,
		MLBridge:   bridge,
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}

	// Feed 6 high-entropy UDP packets (triggers W1 realtime inference under shadow=true).
	ctx, cancel := context.WithCancel(context.Background())
	doneCh := make(chan error, 1)
	go func() { doneCh <- eng.Run(ctx) }()
	for i := 0; i < 100; i++ {
		ioMock.mu.Lock()
		ok := ioMock.cb != nil
		ioMock.mu.Unlock()
		if ok {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	payload := make([]byte, 200)
	for i := range payload {
		payload[i] = byte((i*73 + 19) & 0xFF)
	}
	baseTS := time.Now()
	for i := 0; i < 6; i++ {
		binary.BigEndian.PutUint32(payload[0:4], uint32(i+1))
		raw := buildTestUDPPacket(t, "192.168.1.60", "198.51.100.60", 54000, 443, payload)
		ioMock.cb(&mockPkt{sid: 300, raw: raw, ts: baseTS.Add(time.Duration(i) * 10 * time.Millisecond)}, nil)
		select {
		case v := <-ioMock.verdictCh:
			if v.Verdict == protocol.VerdictDrop || v.Verdict == protocol.VerdictDropStream {
				cancel()
				<-doneCh
				t.Fatalf("shadow realtime ML must NEVER return drop verdict, got %v at pkt %d", v.Verdict, i)
			}
		case <-time.After(time.Second):
			cancel()
			<-doneCh
			t.Fatalf("timed out waiting for verdict %d", i)
		}
	}
	cancel()
	<-doneCh
	if aud.Stats().BlockedTotal != 0 {
		t.Fatalf("shadow realtime ML must keep BlockedTotal=0, got %d", aud.Stats().BlockedTotal)
	}
}

// testInlineNFQueueIO simulates an inline NFQUEUE backend (StreamConntrack=true, no FlowBlocker).
type testInlineNFQueueIO struct {
	mu         sync.Mutex
	caps       dataplane.Capabilities
	cb         dataplane.PacketCallback
	verdictErr error
	verdictCh  chan protocol.VerdictDecision
}

func (m *testInlineNFQueueIO) Capabilities() dataplane.Capabilities { return m.caps }
func (m *testInlineNFQueueIO) Register(_ context.Context, cb dataplane.PacketCallback) error {
	m.mu.Lock()
	m.cb = cb
	m.mu.Unlock()
	return nil
}
func (m *testInlineNFQueueIO) SetVerdict(_ protocol.Packet, dec protocol.VerdictDecision) error {
	m.mu.Lock()
	err := m.verdictErr
	m.mu.Unlock()
	select {
	case m.verdictCh <- dec:
	default:
	}
	return err
}
func (m *testInlineNFQueueIO) ProtectedDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, address)
}
func (m *testInlineNFQueueIO) BackendName() string { return "test-nfqueue-inline" }
func (m *testInlineNFQueueIO) Close() error        { return nil }

// TestAFPacketDeferredCapabilityReadinessOnRegister verifies the exact AF_PACKET startup sequence:
// Capabilities() returns Flow5TupleBlock=false at engine.New, then flips to Flow5TupleBlock=true
// inside Register() (once nftables block table is installed). Synchronous ActionBlock MUST enforce
// VerdictDropStream instead of latching the stale pre-Register false state!
func TestAFPacketDeferredCapabilityReadinessOnRegister(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	aud := audit.NewRingRecorder(64)
	cls := classifier.DefaultEngine()
	pol, err := policy.CompileWithClassifier([]policy.RuleSpec{
		{Name: "block-wg", ProtocolTag: "wireguard", Action: "block", Log: true, Expr: `wireguard.detected == true`},
	}, analyzers.DefaultRegistry(), nil, hub, cls, protocol.ModeSmart, nil)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// Start with Flow5TupleBlock=false (before Register installs nftables table).
	ioMock := newTestFlowPacketIO(dataplane.Capabilities{})
	readyCaps := dataplane.Capabilities{
		Flow5TupleBlock:  true,
		RouteStreamReset: true,
		GlobalIPBlock:    true,
	}
	ioMock.onRegisterCaps = &readyCaps

	eng, err := New(Options{
		WorkersCfg: config.WorkersConfig{Count: 1, QueueSize: 32},
		IO:         ioMock,
		Policy:     pol,
		Classifier: cls,
		Intel:      hub,
		Audit:      aud,
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	doneCh := make(chan error, 1)
	go func() { doneCh <- eng.Run(ctx) }()
	for i := 0; i < 100; i++ {
		ioMock.mu.Lock()
		ok := ioMock.cb != nil
		ioMock.mu.Unlock()
		if ok {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	wgInit := make([]byte, 148)
	wgInit[0] = 1
	binary.LittleEndian.PutUint32(wgInit[4:8], 0x11223344)
	pkt := buildTestUDPPacket(t, "192.168.1.50", "198.51.100.40", 51820, 51820, wgInit)
	ioMock.cb(&mockPkt{sid: 501, raw: pkt, ts: time.Now()}, nil)

	select {
	case dec := <-ioMock.verdictCh:
		if dec.Verdict != protocol.VerdictDropStream {
			t.Fatalf("AF_PACKET synchronous block after Register() returned %v, want VerdictDropStream (stale pre-Register capability latch!)", dec.Verdict)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timeout waiting for verdict")
	}
	if !waitForTestCondition(2*time.Second, func() bool { return aud.Stats().BlockedTotal == 1 }) {
		t.Fatalf("expected BlockedTotal=1 after confirmed setVerdict, got %+v", aud.Stats())
	}
	cancel()
	<-doneCh
}

// TestHotSwitchToAuditAndSyncVerdictReceipt verifies:
//  1. Sync SetVerdict failure MUST NOT claim Enforced=true or increment BlockedTotal.
//  2. Hot-switching into ModeAudit increments modeEpoch, synchronously calls FlushForAudit(),
//     and immediately overrides cached VerdictDropStream on active long-lived flows to VerdictAccept.
//  3. Inline NFQUEUE async ML block reports pending_apply first, and ONLY increments
//     MLEnforcedOK & BlockedTotal after a subsequent packet confirms SetVerdict(VerdictDropStream).
func TestHotSwitchToAuditAndSyncVerdictReceipt(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	aud := audit.NewRingRecorder(64)
	cls := classifier.DefaultEngine()
	pol, err := policy.CompileWithClassifier([]policy.RuleSpec{
		{Name: "block-wg", ProtocolTag: "wireguard", Action: "block", Log: true, Expr: `wireguard.detected == true`},
		{Name: "block-ml-proxy", ProtocolTag: "ml_proxy", Action: "block", Log: true, Expr: `ml.status == "classified" && ml.is_proxy_family == true`},
	}, analyzers.DefaultRegistry(), nil, hub, cls, protocol.ModeSmart, nil)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// Part A: Sync SetVerdict failure must NOT inflate BlockedTotal.
	ioAF := newTestFlowPacketIO(dataplane.Capabilities{Flow5TupleBlock: true, GlobalIPBlock: true})
	ioAF.verdictErr = errors.New("nft EACCES")
	engAF, err := New(Options{
		WorkersCfg: config.WorkersConfig{Count: 1, QueueSize: 32},
		IO:         ioAF,
		Policy:     pol,
		Classifier: cls,
		Intel:      hub,
		Audit:      aud,
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	ctx1, cancel1 := context.WithCancel(context.Background())
	done1 := make(chan error, 1)
	go func() { done1 <- engAF.Run(ctx1) }()
	for i := 0; i < 100; i++ {
		ioAF.mu.Lock()
		ok := ioAF.cb != nil
		ioAF.mu.Unlock()
		if ok {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	wgInit := make([]byte, 148)
	wgInit[0] = 1
	binary.LittleEndian.PutUint32(wgInit[4:8], 0x55667788)
	pktWG := buildTestUDPPacket(t, "192.168.1.60", "198.51.100.60", 51820, 51820, wgInit)
	ioAF.cb(&mockPkt{sid: 601, raw: pktWG, ts: time.Now()}, nil)
	<-ioAF.verdictCh
	waitForTestCondition(2*time.Second, func() bool {
		st := aud.Stats()
		evs := aud.Recent(5, pkgaudit.Filter{})
		return st.VerdictErrorsTotal == 1 && len(evs) > 0
	})

	st := aud.Stats()
	if st.BlockedTotal != 0 || st.VerdictErrorsTotal != 1 {
		t.Fatalf("failed sync setVerdict must NOT inflate BlockedTotal: stats=%+v", st)
	}
	evs := aud.Recent(5, pkgaudit.Filter{})
	if len(evs) == 0 || evs[0].Enforced || evs[0].Outcome != "enforcement_failed" {
		t.Fatalf("expected audit event Enforced=false Outcome=enforcement_failed, got %+v", evs)
	}

	// Part B: Hot-switch to ModeAudit MUST flush dataplane synchronously AND override cached DropStream!
	ioAF.mu.Lock()
	ioAF.verdictErr = nil
	ioAF.mu.Unlock()
	prevEpoch := engAF.ModeEpoch()
	newEpoch, err := engAF.SetMode(protocol.ModeAudit)
	if err != nil || newEpoch <= prevEpoch {
		t.Fatalf("SetMode(audit) failed: epoch=%d prev=%d err=%v", newEpoch, prevEpoch, err)
	}
	ioAF.mu.Lock()
	flushes := ioAF.auditFlushes
	ioAF.mu.Unlock()
	if flushes != 1 {
		t.Fatalf("expected synchronous FlushForAudit() on ModeAudit switch, got %d", flushes)
	}

	// Send packet #2 on the ALREADY-FINALIZED stream (601): MUST be accepted (NOT cached DropStream)!
	ioAF.cb(&mockPkt{sid: 601, raw: pktWG, ts: time.Now()}, nil)
	decAfterAudit := <-ioAF.verdictCh
	if decAfterAudit.Verdict != protocol.VerdictAccept {
		t.Fatalf("cached DropStream persisted after hot-switching to ModeAudit! got verdict=%v", decAfterAudit.Verdict)
	}
	cancel1()
	<-done1

	// Part C: Inline NFQUEUE async ML block -> pending_apply BEFORE next packet, enforced_ok AFTER next packet!
	if err := pol.SetMode(protocol.ModeSmart); err != nil {
		t.Fatal(err)
	}
	aud2 := audit.NewRingRecorder(64)
	mlCfg := config.Default().ML
	mlCfg.Mode = pkgml.ModeStreaming
	mlCfg.Shadow = false
	mlCfg.BlockScope = "flow"
	bridge := ml.NewBridge(mlCfg, nil)

	nfIO := &testInlineNFQueueIO{
		caps:      dataplane.Capabilities{InlinePacketDrop: true, StreamConntrack: true},
		verdictCh: make(chan protocol.VerdictDecision, 32),
	}
	engNF, err := New(Options{
		WorkersCfg: config.WorkersConfig{Count: 1, QueueSize: 32},
		IO:         nfIO,
		Policy:     pol,
		Classifier: cls,
		Intel:      hub,
		Audit:      aud2,
		MLBridge:   bridge,
	})
	if err != nil {
		t.Fatalf("engine.New NFQUEUE: %v", err)
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan error, 1)
	go func() { done2 <- engNF.Run(ctx2) }()
	for i := 0; i < 100; i++ {
		nfIO.mu.Lock()
		ok := nfIO.cb != nil
		nfIO.mu.Unlock()
		if ok {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	pkt1 := buildTestUDPPacket(t, "192.168.1.70", "198.51.100.70", 54000, 443, []byte("hello-nfq-1"))
	nfIO.cb(&mockPkt{sid: 701, raw: pkt1, ts: time.Now()}, nil)
	<-nfIO.verdictCh

	// Trigger async ML classification on stream 1: inline NFQUEUE has NOT dropped any packet yet!
	engNF.handleAsyncMLPrediction(pkgml.Prediction{
		StreamID:   1,
		Status:     pkgml.StatusClassified,
		Family:     pkgml.FamilyProxyHysteria2,
		FamilyName: pkgml.FamilyProxyHysteria2.String(),
		Prob:       0.98,
		Margin:     0.94,
		Window:     pkgml.WindowEarly,
		ActiveTier: pkgml.TierM1,
	})
	stPre := aud2.Stats()
	if stPre.MLPendingApply != 1 || stPre.MLEnforcedOK != 0 || stPre.BlockedTotal != 0 {
		t.Fatalf("NFQUEUE async block must report pending_apply before next packet confirms verdict; got %+v", stPre)
	}

	// Now packet #2 arrives and SetVerdict(VerdictDropStream) succeeds -> NOW MLEnforcedOK=1 & BlockedTotal=1!
	pkt2 := buildTestUDPPacket(t, "192.168.1.70", "198.51.100.70", 54000, 443, []byte("hello-nfq-2"))
	nfIO.cb(&mockPkt{sid: 701, raw: pkt2, ts: time.Now()}, nil)
	dec2 := <-nfIO.verdictCh
	if dec2.Verdict != protocol.VerdictDropStream {
		t.Fatalf("expected VerdictDropStream on packet #2, got %v", dec2.Verdict)
	}
	if !waitForTestCondition(2*time.Second, func() bool {
		st := aud2.Stats()
		return st.MLEnforcedOK == 1 && st.BlockedTotal == 1
	}) {
		t.Fatalf("expected MLEnforcedOK=1 and BlockedTotal=1 after next-packet confirmation, got %+v", aud2.Stats())
	}
	cancel2()
	<-done2
}
