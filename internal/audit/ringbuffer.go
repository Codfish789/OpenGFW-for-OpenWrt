// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package audit

import (
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	pkgaudit "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/audit"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

const maxBlockLogTrackedKeys = 2048

type eventRing struct {
	buf   []pkgaudit.Event
	head  int
	count int
}

func newEventRing(capacity int) eventRing {
	return eventRing{buf: make([]pkgaudit.Event, capacity)}
}

func (er *eventRing) push(ev pkgaudit.Event) {
	er.buf[er.head] = ev
	er.head = (er.head + 1) % len(er.buf)
	if er.count < len(er.buf) {
		er.count++
	}
}

func (er *eventRing) atReverse(offset int) pkgaudit.Event {
	idx := (er.head - 1 - offset + len(er.buf)) % len(er.buf)
	return er.buf[idx]
}

func (er *eventRing) clear() {
	er.head = 0
	er.count = 0
	clear(er.buf)
}

type blockLogThrottle struct {
	lastLogged time.Time
	suppressed int
}

var (
	_ pkgaudit.Recorder                 = (*RingRecorder)(nil)
	_ pkgaudit.EnforcementStatsRecorder = (*RingRecorder)(nil)
)

// RingRecorder implements a bounded in-memory audit ring buffer with atomic
// statistics so embedded routers experience zero flash wear and bounded RAM use.
type RingRecorder struct {
	startTime time.Time

	packetsTotal        atomic.Uint64
	streamsTotal        atomic.Uint64
	allowedTotal        atomic.Uint64
	blockedTotal        atomic.Uint64
	droppedTotal        atomic.Uint64
	modifiedTotal       atomic.Uint64
	routedTotal         atomic.Uint64
	auditOnlyTotal      atomic.Uint64
	verdictErrorsTotal  atomic.Uint64
	mlPolicyHits        atomic.Uint64
	mlPendingApply      atomic.Uint64
	mlEnforcedOK        atomic.Uint64
	mlEnforcementFailed atomic.Uint64
	mlFlowEnded         atomic.Uint64
	eventSeq            atomic.Uint64

	mu           sync.RWMutex
	enforcedRing eventRing // enforced block/drop/route/modify events (isolated from audit noise)
	auditRing    eventRing // audit-only / shadow / allow events

	blockLogMu       sync.Mutex
	blockLogger      *slog.Logger
	blockLogEnabled  bool
	blockLogCooldown time.Duration
	blockLogSeen     map[string]*blockLogThrottle

	statsMu         sync.RWMutex
	protocolHits    map[string]uint64
	categoryHits    map[string]uint64
	routeTargetHits map[string]uint64

	tsMu       sync.Mutex
	tsRing     []pkgaudit.TimeSeriesPoint
	tsHead     int
	tsCount    int
	lastPkts   uint64
	lastAllow  uint64
	lastBlock  uint64
	lastRoute  uint64
	lastAudit  uint64
}

// NewRingRecorder allocates a bounded audit recorder with separate enforced and audit-only rings
// of the given capacity so high-volume audit-only logs never evict real block/route alerts.
func NewRingRecorder(capacity int) *RingRecorder {
	if capacity <= 0 {
		capacity = 1024
	}
	return &RingRecorder{
		startTime:       time.Now(),
		enforcedRing:    newEventRing(capacity),
		auditRing:       newEventRing(capacity),
		protocolHits:    make(map[string]uint64),
		categoryHits:    make(map[string]uint64),
		routeTargetHits: make(map[string]uint64),
		tsRing:          make([]pkgaudit.TimeSeriesPoint, 60),
	}
}

// ConfigureEnforcedBlockLog enables or updates rate-limited syslog/slog summaries for
// enforced block and drop events so operators see active RST/drops directly in logread.
func (r *RingRecorder) ConfigureEnforcedBlockLog(logger *slog.Logger, enabled bool, cooldown time.Duration) {
	if r == nil {
		return
	}
	if cooldown <= 0 {
		cooldown = 60 * time.Second
	}
	r.blockLogMu.Lock()
	r.blockLogger = logger
	r.blockLogEnabled = enabled && logger != nil
	r.blockLogCooldown = cooldown
	if r.blockLogEnabled && r.blockLogSeen == nil {
		r.blockLogSeen = make(map[string]*blockLogThrottle, 128)
	}
	r.blockLogMu.Unlock()
}

func (r *RingRecorder) IncPacket() {
	r.packetsTotal.Add(1)
}

func (r *RingRecorder) IncStream() {
	r.streamsTotal.Add(1)
}

func (r *RingRecorder) IncVerdictError() {
	r.verdictErrorsTotal.Add(1)
}

func (r *RingRecorder) IncMLOutcome(outcome string) {
	switch outcome {
	case "policy_hit":
		r.mlPolicyHits.Add(1)
	case "pending_apply":
		r.mlPendingApply.Add(1)
	case "enforced_ok":
		r.mlEnforcedOK.Add(1)
	case "enforcement_failed", "skipped_cdn", "unsupported_scope":
		r.mlEnforcementFailed.Add(1)
	case "flow_ended":
		r.mlFlowEnded.Add(1)
	}
}

func (r *RingRecorder) IncDisposition(action protocol.Action, detectedProto, routeTarget string, enforced bool) {
	if !enforced && (action == protocol.ActionBlock || action == protocol.ActionDrop || action == protocol.ActionRoute || action == protocol.ActionModify) {
		r.auditOnlyTotal.Add(1)
	} else {
		switch action {
		case protocol.ActionAllow:
			r.allowedTotal.Add(1)
		case protocol.ActionBlock:
			r.blockedTotal.Add(1)
		case protocol.ActionDrop:
			r.droppedTotal.Add(1)
		case protocol.ActionModify:
			r.modifiedTotal.Add(1)
		case protocol.ActionRoute:
			r.routedTotal.Add(1)
		}
	}

	if detectedProto != "" || routeTarget != "" {
		r.statsMu.Lock()
		if detectedProto != "" {
			r.protocolHits[detectedProto]++
		}
		if routeTarget != "" {
			r.routeTargetHits[routeTarget]++
		}
		r.statsMu.Unlock()
	}
}

func (r *RingRecorder) IncCategory(category string) {
	if category == "" {
		return
	}
	r.statsMu.Lock()
	r.categoryHits[category]++
	r.statsMu.Unlock()
}

func isEnforcedActionEvent(ev pkgaudit.Event) bool {
	if !ev.Enforced {
		return false
	}
	switch strings.ToLower(ev.Action) {
	case "block", "drop", "route", "modify", "preroute":
		return true
	default:
		return false
	}
}

func (r *RingRecorder) maybeLogEnforcedBlock(ev pkgaudit.Event) {
	if !ev.Enforced {
		return
	}
	act := strings.ToLower(ev.Action)
	if act != "block" && act != "drop" {
		return
	}
	r.blockLogMu.Lock()
	if !r.blockLogEnabled || r.blockLogger == nil {
		r.blockLogMu.Unlock()
		return
	}
	now := ev.Timestamp
	if now.IsZero() {
		now = time.Now()
	}
	cooldown := r.blockLogCooldown
	if cooldown <= 0 {
		cooldown = 60 * time.Second
	}
	key := ev.SrcIP + "|" + ev.DstIP + ":" + strconv.Itoa(int(ev.DstPort)) + "|" + ev.RuleName
	ent, ok := r.blockLogSeen[key]
	if ok && now.Sub(ent.lastLogged) < cooldown {
		ent.suppressed++
		r.blockLogMu.Unlock()
		return
	}
	suppressed := 0
	if ok {
		suppressed = ent.suppressed
		ent.suppressed = 0
		ent.lastLogged = now
	} else {
		if len(r.blockLogSeen) >= maxBlockLogTrackedKeys {
			for k, v := range r.blockLogSeen {
				if now.Sub(v.lastLogged) >= cooldown {
					delete(r.blockLogSeen, k)
				}
			}
			if len(r.blockLogSeen) >= maxBlockLogTrackedKeys {
				var oldestKey string
				var oldestTime time.Time
				for k, v := range r.blockLogSeen {
					if oldestKey == "" || v.lastLogged.Before(oldestTime) {
						oldestKey = k
						oldestTime = v.lastLogged
					}
				}
				if oldestKey != "" {
					delete(r.blockLogSeen, oldestKey)
				}
			}
		}
		r.blockLogSeen[key] = &blockLogThrottle{lastLogged: now}
	}
	logger := r.blockLogger
	r.blockLogMu.Unlock()

	attrs := []any{
		slog.String("transport", ev.Transport),
		slog.String("src", ev.SrcIP),
		slog.String("dst", ev.DstIP),
		slog.Uint64("dst_port", uint64(ev.DstPort)),
		slog.String("proto", ev.DetectedProtocol),
		slog.String("category", ev.Category),
		slog.String("rule", ev.RuleName),
		slog.String("action", ev.Action),
	}
	if ev.GeoCountry != "" {
		attrs = append(attrs, slog.String("geo", ev.GeoCountry))
	}
	if ev.Detail != "" {
		attrs = append(attrs, slog.String("detail", ev.Detail))
	}
	if suppressed > 0 {
		attrs = append(attrs, slog.Int("suppressed", suppressed))
	}
	logger.Warn("opengfw enforced block", attrs...)
}

func (r *RingRecorder) Record(ev pkgaudit.Event) {
	ev.ID = r.eventSeq.Add(1)
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now()
	}

	r.mu.Lock()
	if isEnforcedActionEvent(ev) {
		r.enforcedRing.push(ev)
	} else {
		r.auditRing.push(ev)
	}
	r.mu.Unlock()

	r.maybeLogEnforcedBlock(ev)
}

func matchesEventFilter(ev pkgaudit.Event, protoFilter, catFilter, actionFilter, query string) bool {
	if protoFilter != "" && strings.ToLower(ev.DetectedProtocol) != protoFilter {
		return false
	}
	if catFilter != "" && strings.ToLower(ev.Category) != catFilter {
		return false
	}
	if actionFilter != "" {
		switch actionFilter {
		case "enforced":
			if !ev.Enforced {
				return false
			}
		case "audit_only":
			if ev.Enforced {
				return false
			}
		default:
			if strings.ToLower(ev.Action) != actionFilter {
				return false
			}
		}
	}
	if query != "" && !matchesQuery(ev, query) {
		return false
	}
	return true
}

func (r *RingRecorder) Recent(limit int, filter pkgaudit.Filter) []pkgaudit.Event {
	r.mu.RLock()
	defer r.mu.RUnlock()

	total := r.enforcedRing.count + r.auditRing.count
	if total == 0 {
		return []pkgaudit.Event{}
	}
	if limit <= 0 || limit > total {
		limit = total
	}

	protoFilter := strings.ToLower(strings.TrimSpace(filter.Protocol))
	catFilter := strings.ToLower(strings.TrimSpace(filter.Category))
	actionFilter := strings.ToLower(strings.TrimSpace(filter.Action))
	query := strings.ToLower(strings.TrimSpace(filter.Query))

	out := make([]pkgaudit.Event, 0, limit)
	ei, ai := 0, 0
	for len(out) < limit && (ei < r.enforcedRing.count || ai < r.auditRing.count) {
		var ev pkgaudit.Event
		if ei < r.enforcedRing.count && ai < r.auditRing.count {
			eEv := r.enforcedRing.atReverse(ei)
			aEv := r.auditRing.atReverse(ai)
			if eEv.ID >= aEv.ID {
				ev = eEv
				ei++
			} else {
				ev = aEv
				ai++
			}
		} else if ei < r.enforcedRing.count {
			ev = r.enforcedRing.atReverse(ei)
			ei++
		} else {
			ev = r.auditRing.atReverse(ai)
			ai++
		}
		if !matchesEventFilter(ev, protoFilter, catFilter, actionFilter, query) {
			continue
		}
		out = append(out, ev)
	}
	return out
}

func matchesQuery(ev pkgaudit.Event, q string) bool {
	if strings.Contains(strings.ToLower(ev.SrcIP), q) ||
		strings.Contains(strings.ToLower(ev.DstIP), q) ||
		strings.Contains(strings.ToLower(ev.RuleName), q) ||
		strings.Contains(strings.ToLower(ev.DetectedProtocol), q) ||
		strings.Contains(strings.ToLower(ev.Category), q) ||
		strings.Contains(strings.ToLower(ev.GeoCountry), q) ||
		strings.Contains(strings.ToLower(ev.RouteTarget), q) ||
		strings.Contains(strings.ToLower(ev.Detail), q) {
		return true
	}
	for _, t := range ev.GeoTags {
		if strings.Contains(strings.ToLower(t), q) {
			return true
		}
	}
	return false
}

func (r *RingRecorder) Stats() pkgaudit.Stats {
	r.statsMu.RLock()
	protoCopy := make(map[string]uint64, len(r.protocolHits))
	for k, v := range r.protocolHits {
		protoCopy[k] = v
	}
	catCopy := make(map[string]uint64, len(r.categoryHits))
	for k, v := range r.categoryHits {
		catCopy[k] = v
	}
	routeCopy := make(map[string]uint64, len(r.routeTargetHits))
	for k, v := range r.routeTargetHits {
		routeCopy[k] = v
	}
	r.statsMu.RUnlock()

	return pkgaudit.Stats{
		StartTime:       r.startTime,
		UptimeSeconds:   int64(time.Since(r.startTime).Seconds()),
		PacketsTotal:    r.packetsTotal.Load(),
		StreamsTotal:    r.streamsTotal.Load(),
		AllowedTotal:    r.allowedTotal.Load(),
		BlockedTotal:    r.blockedTotal.Load(),
		DroppedTotal:    r.droppedTotal.Load(),
		ModifiedTotal:   r.modifiedTotal.Load(),
		RoutedTotal:         r.routedTotal.Load(),
		AuditOnlyTotal:      r.auditOnlyTotal.Load(),
		VerdictErrorsTotal:  r.verdictErrorsTotal.Load(),
		MLPolicyHits:        r.mlPolicyHits.Load(),
		MLPendingApply:      r.mlPendingApply.Load(),
		MLEnforcedOK:        r.mlEnforcedOK.Load(),
		MLEnforcementFailed: r.mlEnforcementFailed.Load(),
		MLFlowEnded:         r.mlFlowEnded.Load(),
		ProtocolHits:        protoCopy,
		CategoryHits:        catCopy,
		RouteTargetHits:     routeCopy,
	}
}

func (r *RingRecorder) Clear() {
	r.mu.Lock()
	r.enforcedRing.clear()
	r.auditRing.clear()
	r.mu.Unlock()
}

// SampleNow records a delta bucket from lock-free atomic counters into the 60-slot
// in-memory time-series ring buffer (zero hot-path contention on IncPacket).
func (r *RingRecorder) SampleNow() {
	pkts := r.packetsTotal.Load()
	allow := r.allowedTotal.Load()
	blk := r.blockedTotal.Load() + r.droppedTotal.Load()
	route := r.routedTotal.Load()
	aud := r.auditOnlyTotal.Load()

	r.tsMu.Lock()
	defer r.tsMu.Unlock()

	pt := pkgaudit.TimeSeriesPoint{
		Timestamp: time.Now(),
		Packets:   safeDelta(pkts, r.lastPkts),
		Allowed:   safeDelta(allow, r.lastAllow),
		Blocked:   safeDelta(blk, r.lastBlock),
		Routed:    safeDelta(route, r.lastRoute),
		AuditOnly: safeDelta(aud, r.lastAudit),
	}
	r.lastPkts = pkts
	r.lastAllow = allow
	r.lastBlock = blk
	r.lastRoute = route
	r.lastAudit = aud

	r.tsRing[r.tsHead] = pt
	r.tsHead = (r.tsHead + 1) % len(r.tsRing)
	if r.tsCount < len(r.tsRing) {
		r.tsCount++
	}
}

// TimeSeries returns chronological telemetry buckets (oldest -> newest) for LuCI trend graphs.
func (r *RingRecorder) TimeSeries(limit int) []pkgaudit.TimeSeriesPoint {
	r.tsMu.Lock()
	defer r.tsMu.Unlock()

	if r.tsCount == 0 {
		return []pkgaudit.TimeSeriesPoint{}
	}
	n := r.tsCount
	if limit > 0 && limit < n {
		n = limit
	}
	out := make([]pkgaudit.TimeSeriesPoint, 0, n)
	start := (r.tsHead - n + len(r.tsRing)) % len(r.tsRing)
	for i := 0; i < n; i++ {
		out = append(out, r.tsRing[(start+i)%len(r.tsRing)])
	}
	return out
}

func safeDelta(cur, prev uint64) uint64 {
	if cur >= prev {
		return cur - prev
	}
	return 0
}
