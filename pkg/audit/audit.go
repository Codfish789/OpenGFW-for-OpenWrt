// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package audit

import (
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

// Event represents a single audited connection verdict stored in memory.
type Event struct {
	ID               uint64        `json:"id"`
	Timestamp        time.Time     `json:"timestamp"`
	Transport        string        `json:"transport"`
	SrcIP            string        `json:"src_ip"`
	SrcPort          uint16        `json:"src_port"`
	DstIP            string        `json:"dst_ip"`
	DstPort          uint16        `json:"dst_port"`
	DetectedProtocol string        `json:"detected_protocol"`
	Category         string        `json:"category,omitempty"`
	GeoCountry       string        `json:"geo_country,omitempty"`
	GeoTags          []string      `json:"geo_tags,omitempty"`
	RuleName         string        `json:"rule_name"`
	Action           string        `json:"action"`
	Enforced         bool          `json:"enforced"`
	Outcome          string        `json:"outcome,omitempty"`
	RouteTarget      string        `json:"route_target,omitempty"`
	Detail           string        `json:"detail,omitempty"`
	Mode             protocol.Mode `json:"mode"`
}

// Filter restricts audit stream queries for the LuCI / API dashboard.
type Filter struct {
	Protocol string
	Category string
	Action   string
	Query    string
}

// Stats exposes atomic lock-free runtime counters.
type Stats struct {
	StartTime       time.Time         `json:"start_time"`
	UptimeSeconds   int64             `json:"uptime_seconds"`
	PacketsTotal    uint64            `json:"packets_total"`
	StreamsTotal    uint64            `json:"streams_total"`
	AllowedTotal    uint64            `json:"allowed_total"`
	BlockedTotal    uint64            `json:"blocked_total"`
	DroppedTotal    uint64            `json:"dropped_total"`
	ModifiedTotal   uint64            `json:"modified_total"`
	RoutedTotal         uint64            `json:"routed_total"`
	AuditOnlyTotal      uint64            `json:"audit_only_total"`
	VerdictErrorsTotal  uint64            `json:"verdict_errors_total"`
	MLPolicyHits        uint64            `json:"ml_policy_hits"`
	MLPendingApply      uint64            `json:"ml_pending_apply"`
	MLEnforcedOK        uint64            `json:"ml_enforced_ok"`
	MLEnforcementFailed uint64            `json:"ml_enforcement_failed"`
	MLFlowEnded         uint64            `json:"ml_flow_ended"`
	ProtocolHits        map[string]uint64 `json:"protocol_hits"`
	CategoryHits        map[string]uint64 `json:"category_hits"`
	RouteTargetHits     map[string]uint64 `json:"route_target_hits"`
}

// TimeSeriesPoint captures a single bounded-memory telemetry delta bucket
// for native LuCI traffic and enforcement trend graphs (zero flash wear).
type TimeSeriesPoint struct {
	Timestamp time.Time `json:"timestamp"`
	Packets   uint64    `json:"packets"`
	Allowed   uint64    `json:"allowed"`
	Blocked   uint64    `json:"blocked"`
	Routed    uint64    `json:"routed"`
	AuditOnly uint64    `json:"audit_only"`
}

// Recorder stores audit events in an in-memory ring buffer (zero flash wear)
// and tracks real-time runtime statistics and trend buckets.
type Recorder interface {
	Record(event Event)
	Recent(limit int, filter Filter) []Event
	Stats() Stats
	TimeSeries(limit int) []TimeSeriesPoint
	SampleNow()
	IncPacket()
	IncStream()
	IncDisposition(action protocol.Action, detectedProto, routeTarget string, enforced bool)
	IncCategory(category string)
	Clear()
}

// EnforcementStatsRecorder is optionally implemented by audit recorders to separately
// track kernel verdict failures and asynchronous ML enforcement outcomes.
type EnforcementStatsRecorder interface {
	IncVerdictError()
	IncMLOutcome(outcome string)
}
