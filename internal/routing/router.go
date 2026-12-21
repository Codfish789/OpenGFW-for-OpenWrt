// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package routing

import (
	"fmt"
	"hash/fnv"
	"log/slog"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
	pkgrouting "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/routing"
)

var (
	_          pkgrouting.PolicyRouter = (*Manager)(nil)
	safeNameRe                         = regexp.MustCompile(`[^a-zA-Z0-9_]`)
)

// sanitizeSetSuffix converts a WAN target name into a safe, collision-resistant
// nftables/ipset set suffix (<= 20 chars). Names that undergo character sanitization
// or truncation get a deterministic 4-hex-char FNV-1a hash suffix so distinct target
// names like "wan-1" vs "wan_1" or long shared prefixes never collide.
func sanitizeSetSuffix(name string) string {
	lower := strings.ToLower(name)
	s := safeNameRe.ReplaceAllString(lower, "_")
	if s == lower && len(s) <= 20 && s != "" {
		return s
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(name))
	tag := fmt.Sprintf("_%04x", h.Sum32()&0xFFFF)
	if len(s) > 15 {
		s = s[:15]
	}
	if s == "" {
		s = "t"
	}
	return s + tag
}

// OrphanedIPRule represents a kernel `ip rule` tuple no longer owned by any active target.
type OrphanedIPRule struct {
	Mark    uint32
	Mask    uint32
	TableID int
}

// OrphanedPBRResources holds ONLY the kernel resources (ip rules, route tables, and nft/ipset
// sets) that were owned by previous targets and are NOT owned by any active target.
type OrphanedPBRResources struct {
	Rules      []OrphanedIPRule
	TableIDs   []int
	SetTargets []protocol.WANTarget
}

// OrphanReconciler is optionally implemented by routing Backends to clean up ONLY
// truly orphaned resources without disrupting tables/marks reused by renamed targets.
type OrphanReconciler interface {
	ReconcileOrphans(orphans OrphanedPBRResources)
}

// DynamicSetFlusher is optionally implemented by routing Backends to atomically flush
// all dynamic PBR sets in bulk (avoiding per-element ENOENT and evicted-entry leaks).
type DynamicSetFlusher interface {
	FlushDynamicSets(targets []protocol.WANTarget) error
}

// ComputeOrphanedResources computes the exact set difference of kernel ownership between
// oldTargets and activeTargets so renaming a target while reusing its TableID or Mark
// NEVER flushes the active route table or deletes the active ip rule.
func ComputeOrphanedResources(oldTargets, activeTargets []protocol.WANTarget) OrphanedPBRResources {
	activeTables := make(map[int]struct{}, len(activeTargets))
	activeRules := make(map[OrphanedIPRule]struct{}, len(activeTargets))
	activeSets := make(map[string]struct{}, len(activeTargets))
	for _, t := range activeTargets {
		if t.TableID > 0 {
			activeTables[t.TableID] = struct{}{}
		}
		if t.Mark != 0 && t.TableID > 0 {
			activeRules[OrphanedIPRule{Mark: t.Mark, Mask: t.Mask, TableID: t.TableID}] = struct{}{}
		}
		activeSets[sanitizeSetSuffix(t.Name)] = struct{}{}
	}

	var out OrphanedPBRResources
	seenTables := make(map[int]struct{})
	seenRules := make(map[OrphanedIPRule]struct{})
	seenSets := make(map[string]struct{})
	for _, old := range oldTargets {
		if old.Mark != 0 && old.TableID > 0 {
			r := OrphanedIPRule{Mark: old.Mark, Mask: old.Mask, TableID: old.TableID}
			if _, stillOwned := activeRules[r]; !stillOwned {
				if _, dup := seenRules[r]; !dup {
					seenRules[r] = struct{}{}
					out.Rules = append(out.Rules, r)
				}
			}
		}
		if old.TableID > 0 {
			if _, stillOwned := activeTables[old.TableID]; !stillOwned {
				if _, dup := seenTables[old.TableID]; !dup {
					seenTables[old.TableID] = struct{}{}
					out.TableIDs = append(out.TableIDs, old.TableID)
				}
			}
		}
		sfx := sanitizeSetSuffix(old.Name)
		if _, stillOwned := activeSets[sfx]; !stillOwned {
			if _, dup := seenSets[sfx]; !dup {
				seenSets[sfx] = struct{}{}
				out.SetTargets = append(out.SetTargets, old)
			}
		}
	}
	return out
}

// MarkConfigUpdater is optionally implemented by routing Backends to synchronize
// mark mask / accept / drop values when RoutingConfig changes on live reload.
type MarkConfigUpdater interface {
	UpdateMarkConfig(markMask, acceptMark, dropMark uint32)
}

// ValidateTargets validates a candidate WANTarget list before any kernel mutation occurs.
func ValidateTargets(targets []protocol.WANTarget) error {
	return ValidateTargetsWithConfig(targets, 0, 0, 0)
}

// ValidateTargetsWithConfig validates a candidate WANTarget list against the active mark
// mask and reserved accept/drop/commit bits before any kernel mutation occurs.
func ValidateTargetsWithConfig(targets []protocol.WANTarget, markMask, acceptMark, dropMark uint32) error {
	commitBit := uint32(0)
	if markMask != 0 {
		commitBit = config.CommitBit(markMask, acceptMark, dropMark)
	}
	seenNames := make(map[string]struct{}, len(targets))
	seenSuffix := make(map[string]string, len(targets))
	seenTables := make(map[int]string, len(targets))
	seenMarks := make(map[uint32]string, len(targets))
	if acceptMark != 0 {
		seenMarks[acceptMark] = "accept_mark"
	}
	if dropMark != 0 {
		seenMarks[dropMark] = "drop_mark"
	}
	for _, t := range targets {
		name := strings.TrimSpace(t.Name)
		if name == "" {
			return fmt.Errorf("wan target name must not be empty")
		}
		if _, dup := seenNames[name]; dup {
			return fmt.Errorf("duplicate wan target name %q", name)
		}
		seenNames[name] = struct{}{}
		sfx := sanitizeSetSuffix(name)
		if prev, dup := seenSuffix[sfx]; dup {
			return fmt.Errorf("wan target %q collides with %q on set suffix %q", name, prev, sfx)
		}
		seenSuffix[sfx] = name
		if t.TableID <= 0 || t.TableID > 252 {
			return fmt.Errorf("wan target %q has invalid table_id %d (must be 1..252)", name, t.TableID)
		}
		if prev, dup := seenTables[t.TableID]; dup {
			return fmt.Errorf("wan target %q duplicates table_id %d used by %q", name, t.TableID, prev)
		}
		seenTables[t.TableID] = name
		if t.Mark == 0 {
			return fmt.Errorf("wan target %q has zero fwmark", name)
		}
		if markMask != 0 && (t.Mark & ^markMask) != 0 {
			return fmt.Errorf("wan target %q mark 0x%x lies outside mark_mask 0x%x", name, t.Mark, markMask)
		}
		if commitBit != 0 && (t.Mark&commitBit) != 0 {
			return fmt.Errorf("wan target %q mark 0x%x collides with internal NFQUEUE commit bit 0x%x", name, t.Mark, commitBit)
		}
		if markMask != 0 && t.Mask != 0 && t.Mask != markMask {
			return fmt.Errorf("wan target %q mask 0x%x must match mark_mask 0x%x", name, t.Mask, markMask)
		}
		if prev, dup := seenMarks[t.Mark]; dup {
			return fmt.Errorf("wan target %q duplicates fwmark 0x%x used by %q", name, t.Mark, prev)
		}
		seenMarks[t.Mark] = name
		if gw4 := strings.TrimSpace(t.Gateway); gw4 != "" {
			if ip := net.ParseIP(gw4); ip == nil || ip.To4() == nil {
				return fmt.Errorf("wan target %q has invalid IPv4 gateway %q", name, gw4)
			}
		}
		if gw6 := strings.TrimSpace(t.Gateway6); gw6 != "" {
			if ip := net.ParseIP(gw6); ip == nil || ip.To4() != nil {
				return fmt.Errorf("wan target %q has invalid IPv6 gateway6 %q", name, gw6)
			}
		}
		if strings.TrimSpace(t.Interface) == "" && strings.TrimSpace(t.Gateway) == "" && strings.TrimSpace(t.Gateway6) == "" {
			return fmt.Errorf("wan target %q requires interface or gateway", name)
		}
	}
	return nil
}

// Backend abstracts Linux kernel policy-routing & dynamic set mutations so the
// routing manager is fully unit-testable on any OS.
type Backend interface {
	Name() string
	EnsureTarget(target protocol.WANTarget, looseRPFilter bool) error
	SyncTargetChain(targets []protocol.WANTarget) error
	AddDynamicEntry(target protocol.WANTarget, key string, isIPv6 bool, ttl time.Duration) error
	RemoveDynamicEntry(target protocol.WANTarget, key string, isIPv6 bool) error
	Cleanup(targets []protocol.WANTarget) error
}

// Manager coordinates multi-WAN policy routing targets and active dynamic routes.
type Manager struct {
	cfg     config.RoutingConfig
	logger  *slog.Logger
	backend Backend

	mu      sync.RWMutex
	targets map[string]protocol.WANTarget
	order   []string
	entries map[string]pkgrouting.RouteEntry // compoundKey: target|key
}

// NewManager constructs a policy router with the platform backend (or injected mock).
func NewManager(cfg config.RoutingConfig, logger *slog.Logger, backend Backend) *Manager {
	if logger == nil {
		logger = slog.Default()
	}
	if backend == nil {
		backend = newPlatformBackend(cfg, logger)
	}
	return &Manager{
		cfg:     cfg,
		logger:  logger,
		backend: backend,
		targets: make(map[string]protocol.WANTarget),
		entries: make(map[string]pkgrouting.RouteEntry),
	}
}

// ApplyConfig atomically updates routing configuration, tearing down kernel PBR state
// if routing transitions from enabled -> disabled, or reconciling targets transactionally
// if enabled (rolling back partially applied kernel targets and preserving the prior
// in-memory config on any error).
func (m *Manager) ApplyConfig(cfg config.RoutingConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	wasEnabled := m.cfg.Enabled
	oldTargets := m.snapshotTargetsLocked()
	if !cfg.Enabled {
		m.cfg = cfg
		m.targets = make(map[string]protocol.WANTarget)
		m.order = nil
		clear(m.entries)
		if wasEnabled && len(oldTargets) > 0 {
			return m.backend.Cleanup(oldTargets)
		}
		return nil
	}
	return m.applyTargetsLocked(cfg, cfg.Targets)
}

func (m *Manager) snapshotTargetsLocked() []protocol.WANTarget {
	out := make([]protocol.WANTarget, 0, len(m.order))
	for _, name := range m.order {
		if t, ok := m.targets[name]; ok {
			out = append(out, t)
		}
	}
	return out
}

func (m *Manager) ApplyTargets(targets []protocol.WANTarget) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.cfg.Enabled {
		m.targets = make(map[string]protocol.WANTarget)
		m.order = nil
		return nil
	}
	nextCfg := m.cfg
	nextCfg.Targets = targets
	return m.applyTargetsLocked(nextCfg, targets)
}

func (m *Manager) applyTargetsLocked(cfg config.RoutingConfig, targets []protocol.WANTarget) error {
	if err := ValidateTargetsWithConfig(targets, cfg.MarkMask, cfg.AcceptMark, cfg.DropMark); err != nil {
		return err
	}

	oldCfg := m.cfg
	oldTargets := m.snapshotTargetsLocked()
	if upd, ok := m.backend.(MarkConfigUpdater); ok {
		upd.UpdateMarkConfig(cfg.MarkMask, cfg.AcceptMark, cfg.DropMark)
	}

	nextTargets := make(map[string]protocol.WANTarget, len(targets))
	nextOrder := make([]string, 0, len(targets))
	normalized := make([]protocol.WANTarget, 0, len(targets))
	for _, t := range targets {
		if t.Mask == 0 {
			t.Mask = cfg.MarkMask
		}
		if t.TTL <= 0 {
			t.TTL = cfg.DefaultTTL
		}
		if t.Granularity == "" {
			t.Granularity = protocol.GranularityDstIP
		}
		nextTargets[t.Name] = t
		nextOrder = append(nextOrder, t.Name)
		normalized = append(normalized, t)
	}

	rollback := func(applied []protocol.WANTarget) {
		// Remove any kernel resources introduced by the failed transaction that are
		// not owned by the previously committed target set.
		if len(applied) > 0 {
			if !oldCfg.Enabled || len(oldTargets) == 0 {
				_ = m.backend.Cleanup(applied)
			} else {
				introduced := ComputeOrphanedResources(applied, oldTargets)
				if len(introduced.Rules) > 0 || len(introduced.TableIDs) > 0 || len(introduced.SetTargets) > 0 {
					if rec, ok := m.backend.(OrphanReconciler); ok {
						rec.ReconcileOrphans(introduced)
					}
				}
			}
		}
		// Re-ensure previously committed targets and restore the PBR routing chain.
		if upd, ok := m.backend.(MarkConfigUpdater); ok {
			upd.UpdateMarkConfig(oldCfg.MarkMask, oldCfg.AcceptMark, oldCfg.DropMark)
		}
		if oldCfg.Enabled && len(oldTargets) > 0 {
			for _, ot := range oldTargets {
				_ = m.backend.EnsureTarget(ot, oldCfg.LooseRPFilter)
			}
			_ = m.backend.SyncTargetChain(oldTargets)
		}
	}

	applied := make([]protocol.WANTarget, 0, len(normalized))
	for _, t := range normalized {
		if err := m.backend.EnsureTarget(t, cfg.LooseRPFilter); err != nil {
			// Include partially installed target `t` in rollback so any ip rule / route
			// table installed before set creation failed is also cleaned up.
			rollback(append(applied, t))
			return fmt.Errorf("apply wan target %q (%s): %w", t.Name, t.Interface, err)
		}
		applied = append(applied, t)
	}
	if err := m.backend.SyncTargetChain(normalized); err != nil {
		rollback(applied)
		return fmt.Errorf("sync PBR routing chain: %w", err)
	}

	// Clean up ONLY orphaned kernel resources (tables, rules, and sets NOT owned by any
	// active target) so renaming a target while reusing TableID/Mark never wipes its table.
	orphans := ComputeOrphanedResources(oldTargets, normalized)
	for k, e := range m.entries {
		if _, ok := nextTargets[e.Target]; !ok {
			delete(m.entries, k)
		}
	}
	if len(orphans.Rules) > 0 || len(orphans.TableIDs) > 0 || len(orphans.SetTargets) > 0 {
		if rec, ok := m.backend.(OrphanReconciler); ok {
			rec.ReconcileOrphans(orphans)
		}
	}
	m.cfg = cfg
	m.targets = nextTargets
	m.order = nextOrder
	return nil
}

const maxDynamicEntries = 8192

func (m *Manager) RouteFlow(targetName string, meta protocol.FlowMeta, ruleName string) (uint32, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.cfg.Enabled {
		return 0, false, fmt.Errorf("multi-WAN policy routing is disabled")
	}
	target, ok := m.targets[targetName]
	if !ok {
		return 0, false, fmt.Errorf("unknown WAN routing target %q", targetName)
	}
	if meta.DstIP == nil {
		return 0, false, fmt.Errorf("destination IP is nil")
	}
	if isPrivateOrSpecialRouteIP(meta.DstIP) {
		return 0, false, fmt.Errorf("refusing to insert private/local destination IP %s into WAN PBR set", meta.DstIP.String())
	}

	now := time.Now()
	key, isIPv6 := buildRouteKey(target.Granularity, meta)
	compound := target.Name + "|" + key

	// Hot-path deduplication: if this exact target+key is already active in kernel sets
	// with >50% of its TTL remaining, skip redundant kernel/subprocess churn!
	if existing, ok := m.entries[compound]; ok && existing.ExpiresAt.Sub(now) > target.TTL/2 {
		return target.Mark, target.ResetTCPOnReroute && meta.Proto == protocol.ProtoTCP, nil
	}

	if err := m.backend.AddDynamicEntry(target, key, isIPv6, target.TTL); err != nil {
		return 0, false, err
	}

	m.pruneExpiredLocked(now)
	if len(m.entries) >= maxDynamicEntries {
		m.evictOldestLocked()
	}
	m.entries[compound] = pkgrouting.RouteEntry{
		Target:      target.Name,
		Key:         key,
		Granularity: target.Granularity,
		Mark:        target.Mark,
		RuleName:    ruleName,
		ExpiresAt:   now.Add(target.TTL),
	}

	return target.Mark, target.ResetTCPOnReroute && meta.Proto == protocol.ProtoTCP, nil
}

func isPrivateOrSpecialRouteIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		// Carrier-grade NAT 100.64.0.0/10 and broadcast 255.255.255.255
		if (ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127) || (ip4[0] == 255 && ip4[1] == 255 && ip4[2] == 255 && ip4[3] == 255) {
			return true
		}
	}
	return false
}

func buildRouteKey(gran protocol.RouteGranularity, meta protocol.FlowMeta) (string, bool) {
	isIPv6 := meta.DstIP.To4() == nil
	switch gran {
	case protocol.GranularityDstEndpoint:
		return net.JoinHostPort(meta.DstIP.String(), strconv.Itoa(int(meta.DstPort))), isIPv6
	case protocol.GranularitySrcDstIP:
		return meta.SrcIP.String() + "," + meta.DstIP.String(), isIPv6
	default:
		return meta.DstIP.String(), isIPv6
	}
}

func (m *Manager) Targets() []protocol.WANTarget {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]protocol.WANTarget, 0, len(m.order))
	for _, name := range m.order {
		if t, ok := m.targets[name]; ok {
			out = append(out, t)
		}
	}
	return out
}

func (m *Manager) ActiveRoutes() []pkgrouting.RouteEntry {
	now := time.Now()
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]pkgrouting.RouteEntry, 0, len(m.entries))
	for _, e := range m.entries {
		if now.After(e.ExpiresAt) {
			continue
		}
		out = append(out, e)
	}
	return out
}

func isIPv6RouteKey(gran protocol.RouteGranularity, key string) bool {
	switch gran {
	case protocol.GranularityDstEndpoint:
		if host, _, err := net.SplitHostPort(key); err == nil {
			ip := net.ParseIP(host)
			return ip != nil && ip.To4() == nil
		}
	case protocol.GranularitySrcDstIP:
		if _, dstStr, ok := strings.Cut(key, ","); ok {
			ip := net.ParseIP(strings.TrimSpace(dstStr))
			return ip != nil && ip.To4() == nil
		}
	default:
		if ip := net.ParseIP(strings.TrimSpace(key)); ip != nil {
			return ip.To4() == nil
		}
	}
	return strings.Count(key, ":") >= 2
}

func (m *Manager) RemoveDynamicRoute(targetName, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	target, ok := m.targets[targetName]
	if !ok {
		return fmt.Errorf("unknown WAN routing target %q", targetName)
	}
	isIPv6 := isIPv6RouteKey(target.Granularity, key)
	if err := m.backend.RemoveDynamicEntry(target, key, isIPv6); err != nil {
		return err
	}
	delete(m.entries, targetName+"|"+key)
	return nil
}

// FlushDynamicRoutes synchronously removes all active OpenGFW-owned dynamic PBR entries
// from kernel sets (invoked when switching into strict non-interfering audit mode).
func (m *Manager) FlushDynamicRoutes() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	allTargets := m.snapshotTargetsLocked()
	if flusher, ok := m.backend.(DynamicSetFlusher); ok {
		err := flusher.FlushDynamicSets(allTargets)
		clear(m.entries)
		return err
	}

	m.pruneExpiredLocked(time.Now())
	var firstErr error
	for k, ent := range m.entries {
		target, ok := m.targets[ent.Target]
		if ok {
			isIPv6 := isIPv6RouteKey(target.Granularity, ent.Key)
			if err := m.backend.RemoveDynamicEntry(target, ent.Key, isIPv6); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		delete(m.entries, k)
	}
	return firstErr
}

func (m *Manager) SyncInterfaces() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.cfg.Enabled {
		return nil
	}
	all := make([]protocol.WANTarget, 0, len(m.order))
	for _, name := range m.order {
		t := m.targets[name]
		all = append(all, t)
		if err := m.backend.EnsureTarget(t, m.cfg.LooseRPFilter); err != nil {
			m.logger.Warn("failed to sync WAN target route table",
				slog.String("target", t.Name),
				slog.String("interface", t.Interface),
				slog.Any("err", err))
		}
	}
	if err := m.backend.SyncTargetChain(all); err != nil {
		m.logger.Warn("failed to sync PBR prerouting chain", slog.Any("err", err))
	}
	return nil
}

func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	targets := make([]protocol.WANTarget, 0, len(m.order))
	for _, name := range m.order {
		targets = append(targets, m.targets[name])
	}
	return m.backend.Cleanup(targets)
}

func (m *Manager) pruneExpiredLocked(now time.Time) {
	for k, e := range m.entries {
		if now.After(e.ExpiresAt) {
			delete(m.entries, k)
		}
	}
}

func (m *Manager) evictOldestLocked() {
	var oldestKey string
	var oldestExp time.Time
	for k, e := range m.entries {
		if oldestKey == "" || e.ExpiresAt.Before(oldestExp) {
			oldestKey = k
			oldestExp = e.ExpiresAt
		}
	}
	if oldestKey != "" {
		delete(m.entries, oldestKey)
	}
}
