// SPDX-License-Identifier: GPL-3.0-or-later

package routing

import (
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
	pkgrouting "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/routing"
)

var _ pkgrouting.PolicyRouter = (*Manager)(nil)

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

func (m *Manager) ApplyTargets(targets []protocol.WANTarget) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.cfg.Enabled {
		m.targets = make(map[string]protocol.WANTarget)
		m.order = nil
		return nil
	}

	nextTargets := make(map[string]protocol.WANTarget, len(targets))
	nextOrder := make([]string, 0, len(targets))
	normalized := make([]protocol.WANTarget, 0, len(targets))
	for _, t := range targets {
		if t.Mask == 0 {
			t.Mask = m.cfg.MarkMask
		}
		if t.TTL <= 0 {
			t.TTL = m.cfg.DefaultTTL
		}
		if t.Granularity == "" {
			t.Granularity = protocol.GranularityDstIP
		}
		if err := m.backend.EnsureTarget(t, m.cfg.LooseRPFilter); err != nil {
			return fmt.Errorf("apply wan target %q (%s): %w", t.Name, t.Interface, err)
		}
		nextTargets[t.Name] = t
		nextOrder = append(nextOrder, t.Name)
		normalized = append(normalized, t)
	}
	if err := m.backend.SyncTargetChain(normalized); err != nil {
		return fmt.Errorf("sync PBR routing chain: %w", err)
	}
	// Clean up stale ip rules / sets for targets that were removed during hot-reload.
	var removed []protocol.WANTarget
	for oldName, oldTarget := range m.targets {
		if _, stillPresent := nextTargets[oldName]; !stillPresent {
			removed = append(removed, oldTarget)
		}
	}
	if len(removed) > 0 {
		// Remove stale dynamic entries from memory map for deleted targets.
		for k, e := range m.entries {
			if _, ok := nextTargets[e.Target]; !ok {
				delete(m.entries, k)
			}
		}
		if cleaner, ok := m.backend.(interface{ RemoveStaleTargets([]protocol.WANTarget) }); ok {
			cleaner.RemoveStaleTargets(removed)
		}
	}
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
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneExpiredLocked(time.Now())
	out := make([]pkgrouting.RouteEntry, 0, len(m.entries))
	for _, e := range m.entries {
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
