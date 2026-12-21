// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package engine

import (
	"context"
	"net"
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
)

type noopPacketIO struct{}

func (n *noopPacketIO) Register(_ context.Context, _ dataplane.PacketCallback) error {
	return nil
}
func (n *noopPacketIO) SetVerdict(_ protocol.Packet, _ protocol.VerdictDecision) error { return nil }
func (n *noopPacketIO) Close() error        { return nil }
func (n *noopPacketIO) BackendName() string { return "mock" }
func (n *noopPacketIO) ProtectedDialContext(_ context.Context, _, _ string) (net.Conn, error) {
	return nil, nil
}

// TestMLSeparationRecognitionVsDisposition verifies the core engineering guarantees:
// 1. Enterprise VPN recognized by ML as vpn_wireguard is ALLOWED by enterprise policy (never auto-blocked).
// 2. Open-set StatusNovel ALWAYS enters Audit-Only (never auto-blocked even when shadow=false).
// 3. Orthogonal ml.shadow=true prevents enforcement in BOTH streaming and hybrid modes.
// 4. When ml.shadow=false and policy explicitly blocks ml_proxy, async streaming verdict blocks cleanly.
func TestMLSeparationRecognitionVsDisposition(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{}, nil)
	aud := audit.NewRingRecorder(128)
	cls := classifier.DefaultEngine()

	specs := []policy.RuleSpec{
		{
			Name:        "allow-enterprise-vpn-ml",
			ProtocolTag: "ml_vpn",
			Action:      "allow",
			Log:         true,
			Expr:        `ml.status == "classified" && ml.is_vpn_family == true && ml.shadow == false`,
		},
		{
			Name:        "block-ml-proxy",
			ProtocolTag: "ml_proxy",
			Action:      "block",
			Log:         true,
			Expr:        `ml.status == "classified" && ml.is_proxy_family == true && ml.prob >= 0.90 && ml.shadow == false`,
		},
	}

	mlCfg := config.MLConfig{
		Mode:               pkgml.ModeStreaming,
		Shadow:             false,
		ActiveTier:         pkgml.TierM1,
		MinProb:            0.90,
		MinMargin:          0.25,
		OSRThreshold:       3.50,
		QueueHighWatermark: 0.80,
		RealtimeTimeout:    15 * time.Millisecond,
	}
	bridge := ml.NewBridge(mlCfg, nil)
	ml.SetDefaultBridge(bridge)
	defer ml.SetDefaultBridge(nil)

	pol, err := policy.CompileWithClassifier(specs, analyzers.DefaultRegistry(), nil, hub, cls, protocol.ModeSmart, nil)
	if err != nil {
		t.Fatalf("compile policy: %v", err)
	}
	// Verify ml analyzer is activated and ordered strictly LAST!
	active := pol.ActiveAnalyzers()
	if len(active) == 0 || active[len(active)-1].Name() != "ml" {
		t.Fatalf("expected Stage-2.5 ml analyzer strictly last in ActiveAnalyzers")
	}

	eng, err := New(Options{
		WorkersCfg: config.WorkersConfig{Count: 1},
		IO:         &noopPacketIO{},
		Policy:     pol,
		Classifier: cls,
		Intel:      hub,
		Audit:      aud,
		MLBridge:   bridge,
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}

	// Case 1: Enterprise WireGuard VPN recognized by ML -> Policy ALLOWS, NEVER blocked!
	vpnDst := net.ParseIP("198.51.100.10")
	eng.trackFlowMeta(0, protocol.FlowMeta{
		StreamID: 1, Proto: protocol.ProtoUDP,
		SrcIP: net.ParseIP("192.168.1.5"), DstIP: vpnDst, SrcPort: 51820, DstPort: 51820,
	}, nil)
	eng.handleAsyncMLPrediction(pkgml.Prediction{
		StreamID:   1,
		Status:     pkgml.StatusClassified,
		Family:     pkgml.FamilyVPNWireGuard,
		FamilyName: pkgml.FamilyVPNWireGuard.String(),
		Prob:       0.98,
		Margin:     0.95,
		Window:     pkgml.WindowEarly,
		ActiveTier: pkgml.TierM1,
	})
	if blocked, _ := hub.IsBlockedIP(vpnDst); blocked {
		t.Fatalf("enterprise VPN dst %s must NOT be blocked when policy allows ml.is_vpn_family", vpnDst)
	}

	// Case 2: Open-Set Novel traffic -> ALWAYS strictly Audit-Only (never auto-blocked)!
	novelDst := net.ParseIP("198.51.100.20")
	eng.trackFlowMeta(0, protocol.FlowMeta{
		StreamID: 2, Proto: protocol.ProtoTCP,
		SrcIP: net.ParseIP("192.168.1.6"), DstIP: novelDst, SrcPort: 55000, DstPort: 443,
	}, nil)
	eng.handleAsyncMLPrediction(pkgml.Prediction{
		StreamID:    2,
		Status:      pkgml.StatusNovel,
		Family:      pkgml.FamilyUnknown,
		FamilyName:  "unknown",
		Prob:        0.52,
		OSRDistance: 4.80,
		Window:      pkgml.WindowMid,
		ActiveTier:  pkgml.TierM2,
	})
	if blocked, _ := hub.IsBlockedIP(novelDst); blocked {
		t.Fatalf("open-set novel flow %s must NEVER be auto-blocked", novelDst)
	}
	novelEvs := aud.Recent(10, pkgaudit.Filter{Protocol: "ml_novel"})
	if len(novelEvs) != 1 || novelEvs[0].Enforced {
		t.Fatalf("expected 1 audit-only ml_novel event, got %+v", novelEvs)
	}

	// Case 3: Orthogonal Shadow=true in Hybrid mode -> proxy detection observed ONLY, NEVER blocked!
	shadowCfg := mlCfg
	shadowCfg.Mode = pkgml.ModeHybrid
	shadowCfg.Shadow = true
	bridge.UpdateConfig(shadowCfg)

	shadowDst := net.ParseIP("198.51.100.30")
	eng.trackFlowMeta(0, protocol.FlowMeta{
		StreamID: 3, Proto: protocol.ProtoTCP,
		SrcIP: net.ParseIP("192.168.1.7"), DstIP: shadowDst, SrcPort: 55001, DstPort: 443,
	}, nil)
	eng.handleAsyncMLPrediction(pkgml.Prediction{
		StreamID:   3,
		Status:     pkgml.StatusClassified,
		Family:     pkgml.FamilyProxyVLESSXUDP,
		FamilyName: pkgml.FamilyProxyVLESSXUDP.String(),
		Prob:       0.97,
		Margin:     0.92,
		Window:     pkgml.WindowEarly,
		ActiveTier: pkgml.TierM1,
	})
	if blocked, _ := hub.IsBlockedIP(shadowDst); blocked {
		t.Fatalf("shadow=true in hybrid mode must NEVER block %s", shadowDst)
	}

	// Case 4: Shadow=false in Streaming mode with opt-in block_scope="ip" -> policy blocks non-CDN proxy_vless_xudp!
	enforceIPCfg := mlCfg
	enforceIPCfg.BlockScope = "ip"
	bridge.UpdateConfig(enforceIPCfg)
	proxyDst := net.ParseIP("198.51.100.40")
	eng.trackFlowMeta(0, protocol.FlowMeta{
		StreamID: 4, Proto: protocol.ProtoTCP,
		SrcIP: net.ParseIP("192.168.1.8"), DstIP: proxyDst, SrcPort: 55002, DstPort: 443,
	}, nil)
	eng.handleAsyncMLPrediction(pkgml.Prediction{
		StreamID:   4,
		Status:     pkgml.StatusClassified,
		Family:     pkgml.FamilyProxyVLESSXUDP,
		FamilyName: pkgml.FamilyProxyVLESSXUDP.String(),
		Prob:       0.97,
		Margin:     0.92,
		Window:     pkgml.WindowEarly,
		ActiveTier: pkgml.TierM1,
	})
	if blocked, _ := hub.IsBlockedIP(proxyDst); !blocked {
		t.Fatalf("enforced streaming ML proxy rule must dynamically block %s", proxyDst)
	}
}
