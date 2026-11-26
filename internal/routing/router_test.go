// SPDX-License-Identifier: GPL-3.0-or-later

package routing

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

type mockBackend struct {
	mu       sync.Mutex
	ensured  []string
	added    map[string]string
	addCalls int
	removed  []string
	cleaned  bool
}

func newMockBackend() *mockBackend {
	return &mockBackend{added: make(map[string]string)}
}

func (m *mockBackend) Name() string { return "mock" }
func (m *mockBackend) EnsureTarget(t protocol.WANTarget, _ bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensured = append(m.ensured, t.Name)
	return nil
}
func (m *mockBackend) SyncTargetChain(_ []protocol.WANTarget) error { return nil }
func (m *mockBackend) AddDynamicEntry(t protocol.WANTarget, key string, _ bool, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.added[t.Name] = key
	m.addCalls++
	return nil
}
func (m *mockBackend) RemoveDynamicEntry(t protocol.WANTarget, key string, _ bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.removed = append(m.removed, t.Name+":"+key)
	return nil
}
func (m *mockBackend) Cleanup(_ []protocol.WANTarget) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleaned = true
	return nil
}

func TestMultiWANPolicyRouterLifecycle(t *testing.T) {
	mb := newMockBackend()
	cfg := config.RoutingConfig{
		Enabled:       true,
		MarkMask:      0x00FF0000,
		DefaultTTL:    10 * time.Minute,
		LooseRPFilter: true,
	}
	mgr := NewManager(cfg, nil, mb)

	targets := []protocol.WANTarget{
		{
			Name:              "wan2",
			Interface:         "eth1",
			TableID:           201,
			Mark:              0x00030000,
			ResetTCPOnReroute: true,
			Granularity:       protocol.GranularityDstIP,
		},
		{
			Name:              "wg_exit",
			Interface:         "wg0",
			TableID:           202,
			Mark:              0x00040000,
			ResetTCPOnReroute: false,
			Granularity:       protocol.GranularityDstEndpoint,
		},
	}

	if err := mgr.ApplyTargets(targets); err != nil {
		t.Fatalf("ApplyTargets failed: %v", err)
	}
	if len(mgr.Targets()) != 2 {
		t.Fatalf("expected 2 targets, got %d", len(mgr.Targets()))
	}

	// Route TCP flow -> should return mark=0x30000 and resetTCP=true.
	mark, resetTCP, err := mgr.RouteFlow("wan2", protocol.FlowMeta{
		Proto:   protocol.ProtoTCP,
		SrcIP:   net.ParseIP("192.168.1.50"),
		DstIP:   net.ParseIP("198.51.100.10"),
		DstPort: 443,
	}, "route-reality-wan2")
	if err != nil {
		t.Fatalf("RouteFlow wan2 failed: %v", err)
	}
	if mark != 0x00030000 || !resetTCP {
		t.Fatalf("unexpected route result: mark=0x%x resetTCP=%v", mark, resetTCP)
	}
	// Duplicate RouteFlow within TTL/2 must be deduplicated (no extra kernel write!).
	callsBefore := mb.addCalls
	_, _, err = mgr.RouteFlow("wan2", protocol.FlowMeta{
		Proto: protocol.ProtoTCP, SrcIP: net.ParseIP("192.168.1.50"), DstIP: net.ParseIP("198.51.100.10"), DstPort: 443,
	}, "route-reality-wan2")
	if err != nil || mb.addCalls != callsBefore {
		t.Fatalf("expected deduplicated RouteFlow to skip redundant backend write: before=%d after=%d err=%v", callsBefore, mb.addCalls, err)
	}

	// Route UDP flow -> resetTCP must be false even if ResetTCPOnReroute is true.
	_, resetUDP, err := mgr.RouteFlow("wan2", protocol.FlowMeta{
		Proto:   protocol.ProtoUDP,
		SrcIP:   net.ParseIP("192.168.1.50"),
		DstIP:   net.ParseIP("198.51.100.11"),
		DstPort: 443,
	}, "route-hysteria2-wan2")
	if err != nil || resetUDP {
		t.Fatalf("expected UDP resetTCP=false and nil err, got reset=%v err=%v", resetUDP, err)
	}

	// Endpoint granularity check.
	mark2, _, err := mgr.RouteFlow("wg_exit", protocol.FlowMeta{
		Proto:   protocol.ProtoTCP,
		SrcIP:   net.ParseIP("192.168.1.50"),
		DstIP:   net.ParseIP("203.0.113.20"),
		DstPort: 8443,
	}, "route-wg")
	if err != nil || mark2 != 0x00040000 {
		t.Fatalf("RouteFlow wg_exit failed: mark=0x%x err=%v", mark2, err)
	}
	if mb.added["wg_exit"] != "203.0.113.20:8443" {
		t.Fatalf("expected endpoint key 203.0.113.20:8443, got %q", mb.added["wg_exit"])
	}

	// Unknown target must fail safely.
	if _, _, err := mgr.RouteFlow("nonexistent", protocol.FlowMeta{DstIP: net.ParseIP("1.1.1.1")}, "x"); err == nil {
		t.Fatalf("expected error for unknown target")
	}

	// Remove dynamic route & close cleanly.
	if err := mgr.RemoveDynamicRoute("wan2", "198.51.100.10"); err != nil {
		t.Fatalf("RemoveDynamicRoute failed: %v", err)
	}
	if err := mgr.Close(); err != nil || !mb.cleaned {
		t.Fatalf("expected clean Close(), err=%v cleaned=%v", err, mb.cleaned)
	}
}
