// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package routing

import (
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

type mockBackend struct {
	mu          sync.Mutex
	ensured     []string
	synced      [][]string
	added       map[string]string
	addCalls    int
	removed     []string
	orphans     []OrphanedPBRResources
	cleaned     bool
	failEnsure  map[string]error
	failSyncErr error
}

func newMockBackend() *mockBackend {
	return &mockBackend{
		added:      make(map[string]string),
		failEnsure: make(map[string]error),
	}
}

func (m *mockBackend) Name() string { return "mock" }
func (m *mockBackend) EnsureTarget(t protocol.WANTarget, _ bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.failEnsure[t.Name]; err != nil {
		return err
	}
	m.ensured = append(m.ensured, t.Name)
	return nil
}
func (m *mockBackend) SyncTargetChain(targets []protocol.WANTarget) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failSyncErr != nil {
		err := m.failSyncErr
		m.failSyncErr = nil
		return err
	}
	names := make([]string, 0, len(targets))
	for _, t := range targets {
		names = append(names, t.Name)
	}
	m.synced = append(m.synced, names)
	return nil
}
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
func (m *mockBackend) ReconcileOrphans(o OrphanedPBRResources) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.orphans = append(m.orphans, o)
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
	// Private/local destination IP must NEVER be inserted into a WAN PBR set.
	if _, _, err := mgr.RouteFlow("wan2", protocol.FlowMeta{
		Proto: protocol.ProtoTCP, SrcIP: net.ParseIP("192.168.1.50"), DstIP: net.ParseIP("192.168.1.1"), DstPort: 53,
	}, "route-local-guard"); err == nil {
		t.Fatalf("expected error when routing private/local destination IP into WAN PBR set")
	}

	// Remove dynamic route & close cleanly.
	if err := mgr.RemoveDynamicRoute("wan2", "198.51.100.10"); err != nil {
		t.Fatalf("RemoveDynamicRoute failed: %v", err)
	}
	if err := mgr.Close(); err != nil || !mb.cleaned {
		t.Fatalf("expected clean Close(), err=%v cleaned=%v", err, mb.cleaned)
	}
}

// Regression test: renaming a WAN target while reusing its TableID must NEVER flush
// the reused routing table, must clean only orphaned sets/rules, and disabling routing
// cleanly tears down active targets.
func TestPBRTargetRenameTableReuseAndDisable(t *testing.T) {
	// Verify sanitizeSetSuffix avoids collisions on sanitized/truncated names.
	if sanitizeSetSuffix("wan-1") == sanitizeSetSuffix("wan_1") {
		t.Fatalf("expected collision-free suffix for wan-1 vs wan_1")
	}
	if sanitizeSetSuffix("very_long_target_name_alpha") == sanitizeSetSuffix("very_long_target_name_beta") {
		t.Fatalf("expected collision-free suffix for truncated long target names")
	}

	mb := newMockBackend()
	cfg := config.RoutingConfig{
		Enabled:       true,
		MarkMask:      0x00FF0000,
		DefaultTTL:    10 * time.Minute,
		LooseRPFilter: true,
	}
	mgr := NewManager(cfg, nil, mb)

	orig := []protocol.WANTarget{
		{Name: "wan2", Interface: "eth1", TableID: 201, Mark: 0x00030000},
		{Name: "wg_old", Interface: "wg0", TableID: 202, Mark: 0x00040000},
	}
	if err := mgr.ApplyTargets(orig); err != nil {
		t.Fatalf("initial ApplyTargets: %v", err)
	}

	// Rename wan2 -> wan_fast reusing TableID=201 AND Mark=0x00030000;
	// Rename wg_old -> wg_new reusing TableID=202 with a NEW Mark=0x00050000.
	renamed := []protocol.WANTarget{
		{Name: "wan_fast", Interface: "eth1", TableID: 201, Mark: 0x00030000},
		{Name: "wg_new", Interface: "wg0", TableID: 202, Mark: 0x00050000},
	}
	if err := mgr.ApplyTargets(renamed); err != nil {
		t.Fatalf("rename ApplyTargets: %v", err)
	}
	if len(mb.orphans) != 1 {
		t.Fatalf("expected 1 ReconcileOrphans call, got %d", len(mb.orphans))
	}
	orph := mb.orphans[0]
	// Neither table 201 nor table 202 may be flushed because active targets own them!
	if len(orph.TableIDs) != 0 {
		t.Fatalf("reused TableIDs must NEVER be flushed on rename! got orphaned tables=%v", orph.TableIDs)
	}
	// Only wg_old's old mark 0x00040000 rule is orphaned (wan2's 0x00030000 is still owned by wan_fast).
	if len(orph.Rules) != 1 || orph.Rules[0].Mark != 0x00040000 || orph.Rules[0].TableID != 202 {
		t.Fatalf("expected exactly 1 orphaned ip rule (mark=0x40000 table=202), got %+v", orph.Rules)
	}
	// Both old target names (wan2, wg_old) have orphaned sets to delete.
	if len(orph.SetTargets) != 2 {
		t.Fatalf("expected 2 orphaned set targets, got %+v", orph.SetTargets)
	}

	// Removing wg_new completely MUST mark table 202 and rule 0x00050000 as orphaned.
	if err := mgr.ApplyTargets([]protocol.WANTarget{renamed[0]}); err != nil {
		t.Fatalf("delete target ApplyTargets: %v", err)
	}
	orph2 := mb.orphans[1]
	if len(orph2.TableIDs) != 1 || orph2.TableIDs[0] != 202 {
		t.Fatalf("expected removed table 202 to be flushed, got %v", orph2.TableIDs)
	}
	if len(orph2.Rules) != 1 || orph2.Rules[0].Mark != 0x00050000 {
		t.Fatalf("expected removed rule 0x50000 to be deleted, got %+v", orph2.Rules)
	}

	// Disabling routing via ApplyConfig must tear down remaining active targets cleanly.
	cfg.Enabled = false
	cfg.Targets = nil
	if err := mgr.ApplyConfig(cfg); err != nil {
		t.Fatalf("ApplyConfig disable: %v", err)
	}
	if !mb.cleaned || len(mgr.Targets()) != 0 {
		t.Fatalf("expected Cleanup on routing disable, cleaned=%v targets=%d", mb.cleaned, len(mgr.Targets()))
	}
}

// Regression test: partial ApplyConfig / ApplyTargets failures must roll back any
// newly installed kernel PBR targets, restore the prior routing chain, and keep
// previously committed in-memory config and targets intact.
func TestApplyConfigRollsBackPartialFailure(t *testing.T) {
	mb := newMockBackend()
	origCfg := config.RoutingConfig{
		Enabled:       true,
		MarkMask:      0x00FF0000,
		DefaultTTL:    10 * time.Minute,
		LooseRPFilter: true,
		Targets: []protocol.WANTarget{
			{Name: "wan_orig", Interface: "eth1", TableID: 201, Mark: 0x00030000},
		},
	}
	mgr := NewManager(origCfg, nil, mb)
	if err := mgr.ApplyConfig(origCfg); err != nil {
		t.Fatalf("initial ApplyConfig: %v", err)
	}

	// Case 1: 2nd target EnsureTarget fails after 1st new target succeeds.
	mb.failEnsure["wan_bad"] = errors.New("ip route replace failed: nexthop unreachable")
	failedCfg := config.RoutingConfig{
		Enabled:       true,
		MarkMask:      0x00FF0000,
		DefaultTTL:    20 * time.Minute,
		LooseRPFilter: false,
		Targets: []protocol.WANTarget{
			{Name: "wan_new1", Interface: "eth2", TableID: 202, Mark: 0x00040000},
			{Name: "wan_bad", Interface: "eth3", TableID: 203, Mark: 0x00050000},
		},
	}
	if err := mgr.ApplyConfig(failedCfg); err == nil {
		t.Fatalf("expected ApplyConfig to fail when wan_bad EnsureTarget fails")
	}

	// In-memory state must remain untouched at wan_orig.
	gotTargets := mgr.Targets()
	if len(gotTargets) != 1 || gotTargets[0].Name != "wan_orig" || gotTargets[0].TableID != 201 {
		t.Fatalf("expected rollback to preserve wan_orig, got %+v", gotTargets)
	}
	if mgr.cfg.DefaultTTL != 10*time.Minute || !mgr.cfg.LooseRPFilter {
		t.Fatalf("expected rollback to preserve prior RoutingConfig, got %+v", mgr.cfg)
	}
	// Newly added wan_new1 (202) and partially-installed wan_bad (203) resources must both be reconciled away on rollback.
	if len(mb.orphans) != 1 || len(mb.orphans[0].TableIDs) != 2 {
		t.Fatalf("expected rollback to clean wan_new1 (202) and wan_bad (203), got orphans=%+v", mb.orphans)
	}
	gotTables := map[int]bool{}
	for _, tid := range mb.orphans[0].TableIDs {
		gotTables[tid] = true
	}
	if !gotTables[202] || !gotTables[203] {
		t.Fatalf("expected rollback tables {202, 203}, got %v", mb.orphans[0].TableIDs)
	}
	// Prior chain [wan_orig] must be synced back.
	lastSync := mb.synced[len(mb.synced)-1]
	if len(lastSync) != 1 || lastSync[0] != "wan_orig" {
		t.Fatalf("expected rollback to re-sync [wan_orig], got %v", lastSync)
	}

	// Case 2: SyncTargetChain fails after all EnsureTarget calls succeed.
	delete(mb.failEnsure, "wan_bad")
	mb.failSyncErr = errors.New("nft apply failed")
	if err := mgr.ApplyTargets([]protocol.WANTarget{
		{Name: "wan_new2", Interface: "eth2", TableID: 204, Mark: 0x00060000},
	}); err == nil {
		t.Fatalf("expected ApplyTargets to fail when SyncTargetChain fails")
	}
	if got := mgr.Targets(); len(got) != 1 || got[0].Name != "wan_orig" {
		t.Fatalf("expected SyncTargetChain rollback to preserve wan_orig, got %+v", got)
	}
	if len(mb.orphans) != 2 || len(mb.orphans[1].TableIDs) != 1 || mb.orphans[1].TableIDs[0] != 204 {
		t.Fatalf("expected SyncTargetChain rollback to clean table 204, got orphans=%+v", mb.orphans)
	}
}

func TestValidateTargetsHardening(t *testing.T) {
	if err := ValidateTargets([]protocol.WANTarget{
		{Name: "t1", Interface: "eth1", TableID: 253, Mark: 0x00030000},
	}); err == nil {
		t.Fatalf("expected error for reserved table_id 253")
	}
	if err := ValidateTargets([]protocol.WANTarget{
		{Name: "t1", Interface: "eth1", TableID: 201, Mark: 0x00030000},
		{Name: "t2", Interface: "eth2", TableID: 201, Mark: 0x00040000},
	}); err == nil {
		t.Fatalf("expected error for duplicate table_id")
	}
	if err := ValidateTargets([]protocol.WANTarget{
		{Name: "t1", Interface: "eth1", TableID: 201, Mark: 0x00030000},
		{Name: "t2", Interface: "eth2", TableID: 202, Mark: 0x00030000},
	}); err == nil {
		t.Fatalf("expected error for duplicate mark")
	}
	if err := ValidateTargets([]protocol.WANTarget{
		{Name: "t1", Gateway: "2001:db8::1", TableID: 201, Mark: 0x00030000},
	}); err == nil {
		t.Fatalf("expected error for IPv6 address in IPv4 gateway field")
	}
}
