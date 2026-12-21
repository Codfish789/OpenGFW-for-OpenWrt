// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package engine_test

import (
	"context"
	"crypto/rand"
	"net"
	"testing"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/audit"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/engine"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/policy"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/routing"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

func TestMidStreamTCPGuardAndProtocolRulePrecedence(t *testing.T) {
	io := newMockIO()
	hub := intel.NewHub(config.IntelConfig{
		EnableUpstreamVerify: false,
		BlacklistEntries:     []string{"dst:203.0.113.99"},
	}, nil)
	rec := audit.NewRingRecorder(64)
	pbr := routing.NewManager(config.RoutingConfig{Enabled: true, MarkMask: 0x00FF0000, DefaultTTL: 5 * time.Minute}, nil, noopPBRBackend{})
	_ = pbr.ApplyTargets([]protocol.WANTarget{
		{Name: "wan2", Interface: "eth1", TableID: 201, Mark: 0x00030000, ResetTCPOnReroute: true},
	})

	// Ordered Detect -> Match Rule -> Allow / Route / Block policy:
	//   1. Client 192.168.1.51 + detected REALITY -> route to wan2
	//   2. Client 192.168.1.52 + detected REALITY -> allow (bypass)
	//   3. Global shield-reality -> block
	//   4. Global shield-fet -> block
	specs := []policy.RuleSpec{
		{
			Name:        "policy-pc-reality-route",
			ProtocolTag: "reality",
			Action:      "route",
			RouteTarget: "wan2",
			Log:         true,
			Expr:        `ip.src == "192.168.1.51" && reality.detected == true`,
		},
		{
			Name:        "policy-vip-reality-allow",
			ProtocolTag: "reality",
			Action:      "allow",
			Log:         false,
			Expr:        `ip.src == "192.168.1.52" && reality.detected == true`,
		},
		{
			Name:        "shield-reality",
			ProtocolTag: "reality",
			Action:      "block",
			Log:         true,
			Expr:        `reality.detected == true`,
		},
		{
			Name:        "shield-fet",
			ProtocolTag: "fet",
			Action:      "block",
			Log:         true,
			Expr:        `fet.yes == true`,
		},
	}
	pol, err := policy.Compile(specs, analyzers.DefaultRegistry(), nil, hub, protocol.ModeSmart, nil)
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	eng, err := engine.New(engine.Options{
		WorkersCfg: config.WorkersConfig{Count: 2, QueueSize: 32},
		IO:         io,
		Policy:     pol,
		Intel:      hub,
		Router:     pbr,
		Audit:      rec,
	})
	if err != nil {
		t.Fatalf("engine.New failed: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	doneCh := make(chan error, 1)
	go func() { doneCh <- eng.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-doneCh; err != nil {
			t.Errorf("engine shutdown returned error: %v", err)
		}
	}()
	<-io.ready

	// 1. Mid-stream established TCP packet (SYN=false) carrying random TLS ciphertext MUST NOT trigger FET!
	midCipher := make([]byte, 256)
	_, _ = rand.Read(midCipher)
	midCipher[0] = 0xAA
	midPkt := serializeTCPPacket(net.ParseIP("192.168.1.53"), net.ParseIP("198.51.100.88"), 51000, 28443, 999999, false, midCipher)
	decMid := io.inject(201, midPkt)
	if decMid.Verdict == protocol.VerdictDropStream || decMid.Verdict == protocol.VerdictDrop {
		t.Fatalf("Mid-stream TCP (SYN=false) falsely blocked by FET: %+v", decMid)
	}

	// 2. Mid-stream TCP to a globally Blacklisted IP MUST STILL be blocked immediately!
	midBlkPkt := serializeTCPPacket(net.ParseIP("192.168.1.53"), net.ParseIP("203.0.113.99"), 51001, 443, 888888, false, midCipher)
	decBlk := io.inject(202, midBlkPkt)
	if decBlk.Verdict != protocol.VerdictDropStream {
		t.Fatalf("Mid-stream TCP to globally blacklisted IP must still be dropped, got %+v", decBlk)
	}

	// 3. Brand-new TCP connection (SYN=true) carrying Shadowsocks FET MUST STILL be blocked!
	synFET := serializeTCPPacket(net.ParseIP("192.168.1.53"), net.ParseIP("198.51.100.88"), 51002, 10808, 1000, true, nil)
	_ = io.inject(203, synFET)
	dataFET := serializeTCPPacket(net.ParseIP("192.168.1.53"), net.ParseIP("198.51.100.88"), 51002, 10808, 1001, false, midCipher)
	decFET := io.inject(203, dataFET)
	if decFET.Verdict != protocol.VerdictDropStream {
		t.Fatalf("Fresh TCP Shadowsocks/FET flow (with SYN) must be blocked, got %+v", decFET)
	}

	// 4. Ordered Detect -> Match Rule -> Route / Allow / Block precedence for VLESS+REALITY:
	vpsIP := net.ParseIP("198.51.100.77")
	hub.RecordDNS("vps-node.example", []net.IP{vpsIP}, 5*time.Minute)
	ch := buildMockTLS13Record("www.microsoft.com")

	// 4a. 192.168.1.51 -> matches policy-pc-reality-route -> VerdictRouteStream (wan2)
	_ = io.inject(204, serializeTCPPacket(net.ParseIP("192.168.1.51"), vpsIP, 52001, 443, 100, true, nil))
	decRoute := io.inject(204, serializeTCPPacket(net.ParseIP("192.168.1.51"), vpsIP, 52001, 443, 101, false, ch))
	if decRoute.Verdict != protocol.VerdictRouteStream || decRoute.RouteMark != 0x00030000 {
		t.Fatalf("Client 192.168.1.51 REALITY should route to wan2, got %+v", decRoute)
	}

	// 4b. 192.168.1.52 -> matches policy-vip-reality-allow -> VerdictAcceptStream
	_ = io.inject(205, serializeTCPPacket(net.ParseIP("192.168.1.52"), vpsIP, 52002, 443, 100, true, nil))
	decAllow := io.inject(205, serializeTCPPacket(net.ParseIP("192.168.1.52"), vpsIP, 52002, 443, 101, false, ch))
	if decAllow.Verdict != protocol.VerdictAcceptStream {
		t.Fatalf("Client 192.168.1.52 REALITY should be allowed, got %+v", decAllow)
	}

	// 4c. 192.168.1.53 -> falls through to global shield-reality -> VerdictDropStream
	_ = io.inject(206, serializeTCPPacket(net.ParseIP("192.168.1.53"), vpsIP, 52003, 443, 100, true, nil))
	decDrop := io.inject(206, serializeTCPPacket(net.ParseIP("192.168.1.53"), vpsIP, 52003, 443, 101, false, ch))
	if decDrop.Verdict != protocol.VerdictDropStream {
		t.Fatalf("Client 192.168.1.53 REALITY should fall through to global block, got %+v", decDrop)
	}
}

func TestThreeLayerDetectClassifyRouteGatewayIP(t *testing.T) {
	// Verify Gateway-IP-only target (side-router with empty Interface!) validates cleanly.
	cfg := config.Default()
	cfg.Routing.Targets = []protocol.WANTarget{
		{
			Name:              "side_router",
			TargetType:        "gateway_ip",
			Interface:         "",
			Gateway:           "192.168.1.2",
			TableID:           202,
			Mark:              0x00040000,
			ResetTCPOnReroute: true,
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("gateway_ip target without explicit interface must validate cleanly: %v", err)
	}

	io := newMockIO()
	hub := intel.NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	rec := audit.NewRingRecorder(64)
	pbr := routing.NewManager(config.RoutingConfig{Enabled: true, MarkMask: 0x00FF0000, DefaultTTL: 5 * time.Minute}, nil, noopPBRBackend{})
	_ = pbr.ApplyTargets(cfg.Routing.Targets)

	// Pure Layer-2 category policy rules (no per-protocol shield rules needed!):
	//   accelerator   -> allow
	//   circumvention -> route to side_router (192.168.1.2)
	//   other         -> allow + log (audit)
	specs := []policy.RuleSpec{
		{
			Name:        "category-accelerator",
			ProtocolTag: "classify",
			Action:      "allow",
			Log:         false,
			Expr:        `classify.detected == true && classify.category == "accelerator"`,
		},
		{
			Name:        "category-circumvention",
			ProtocolTag: "classify",
			Action:      "route",
			RouteTarget: "side_router",
			Log:         true,
			Expr:        `classify.detected == true && classify.category == "circumvention"`,
		},
		{
			Name:        "category-other",
			ProtocolTag: "classify",
			Action:      "allow",
			Log:         true,
			Expr:        `classify.detected == true && classify.category == "other"`,
		},
	}
	pol, err := policy.Compile(specs, analyzers.DefaultRegistry(), nil, hub, protocol.ModeSmart, nil)
	if err != nil {
		t.Fatalf("Compile 3-layer rules failed: %v", err)
	}
	eng, err := engine.New(engine.Options{
		WorkersCfg: config.WorkersConfig{Count: 1, QueueSize: 32},
		IO:         io,
		Policy:     pol,
		Intel:      hub,
		Router:     pbr,
		Audit:      rec,
	})
	if err != nil {
		t.Fatalf("engine.New failed: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	doneCh := make(chan error, 1)
	go func() { doneCh <- eng.Run(ctx) }()
	<-io.ready

	// 1. Overseas VLESS+REALITY -> Layer 1: reality -> Layer 2: circumvention -> Layer 3: route to side_router (0x40000)!
	vpsIP := net.ParseIP("198.51.100.77")
	hub.RecordDNS("vps.example", []net.IP{vpsIP}, 5*time.Minute)
	_ = io.inject(301, serializeTCPPacket(net.ParseIP("192.168.1.50"), vpsIP, 53001, 443, 10, true, nil))
	decCirc := io.inject(301, serializeTCPPacket(net.ParseIP("192.168.1.50"), vpsIP, 53001, 443, 11, false, buildMockTLS13Record("www.microsoft.com")))
	if decCirc.Verdict != protocol.VerdictRouteStream || decCirc.RouteMark != 0x00040000 {
		cancel()
		<-doneCh
		t.Fatalf("circumvention flow should route to side_router mark=0x40000, got %+v", decCirc)
	}

	// 2. Outbound SSH -> Layer 1: ssh -> Layer 2: other -> Layer 3: audit+allow!
	cnIP := net.ParseIP("113.252.32.203")
	_ = io.inject(302, serializeTCPPacket(net.ParseIP("192.168.1.50"), cnIP, 53002, 22, 10, true, nil))
	decOther := io.inject(302, serializeTCPPacket(net.ParseIP("192.168.1.50"), cnIP, 53002, 22, 11, false, []byte("SSH-2.0-OpenSSH_9.6\r\n")))
	if decOther.Verdict != protocol.VerdictAcceptStream {
		cancel()
		<-doneCh
		t.Fatalf("other tunnel (SSH) flow should audit+allow, got %+v", decOther)
	}

	// 2b. Domestic CN high-entropy TCP (FET) -> denoised (must NOT trigger circumvention or spam other audit).
	cipherPkt := make([]byte, 256)
	_, _ = rand.Read(cipherPkt)
	cipherPkt[0] = 0xAA
	_ = io.inject(303, serializeTCPPacket(net.ParseIP("192.168.1.50"), cnIP, 53003, 80, 10, true, nil))
	decCNFET := io.inject(303, serializeTCPPacket(net.ParseIP("192.168.1.50"), cnIP, 53003, 80, 11, false, cipherPkt))
	if decCNFET.Verdict == protocol.VerdictDropStream || decCNFET.Verdict == protocol.VerdictRouteStream {
		cancel()
		<-doneCh
		t.Fatalf("domestic CN FET must not be blocked/routed, got %+v", decCNFET)
	}

	// Wait for workers to exit so post-SetVerdict deferred audit commits complete deterministically.
	cancel()
	if err := <-doneCh; err != nil {
		t.Fatalf("engine shutdown returned error: %v", err)
	}

	// 3. Verify Audit events & CategoryHits recorded BOTH Layer 1 protocol AND Layer 2 category!
	st := rec.Stats()
	if st.CategoryHits["circumvention"] < 1 || st.CategoryHits["other"] < 1 {
		t.Fatalf("expected category_hits for circumvention and other, got %+v", st.CategoryHits)
	}
}
