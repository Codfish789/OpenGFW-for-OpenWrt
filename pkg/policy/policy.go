// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package policy

import (
	"net"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/modifier"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

// LogMatch represents a log-only (audit) rule match that observes without blocking.
type LogMatch struct {
	RuleName         string
	DetectedProtocol string
	Category         string
	Detail           string
	AutoList         string
	AutoListTTL      time.Duration
}

// Decision is the result of evaluating a stream against the active policy ruleset.
type Decision struct {
	Action           protocol.Action
	RuleName         string
	DetectedProtocol string
	Category         string
	RouteTarget      string
	AutoList         string
	AutoListTTL      time.Duration
	Detail           string
	Log              bool
	Modifier         modifier.UDPModifier
	LogMatches       []LogMatch
}

// Engine compiles and evaluates DPI rules against extracted stream properties.
type Engine interface {
	// ActiveAnalyzers returns the minimal set of analyzers required by the current ruleset.
	ActiveAnalyzers() []analyzer.Analyzer
	// Evaluate runs compiled rules in priority order against the flow's properties.
	Evaluate(meta protocol.FlowMeta, bag protocol.PropertyBag) Decision
	// EvaluatePreRouteDomain checks whether a snooped DNS answer (domain -> resolvedIP)
	// matches a domain/geo-scoped multi-WAN route rule so kernel PBR sets can be
	// pre-populated before the client sends TCP SYN #1.
	EvaluatePreRouteDomain(meta protocol.FlowMeta, domain string, resolvedIP net.IP) Decision
	// Mode returns the current operating mode (smart / audit / strict).
	Mode() protocol.Mode
	// SetMode switches the operating mode atomically without dropping connections.
	SetMode(mode protocol.Mode) error
}
