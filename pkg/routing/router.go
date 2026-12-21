// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package routing

import (
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

// RouteEntry describes an active dynamic policy-routing entry in kernel sets.
type RouteEntry struct {
	Target      string                    `json:"target"`
	Key         string                    `json:"key"`
	Granularity protocol.RouteGranularity `json:"granularity"`
	Mark        uint32                    `json:"mark"`
	RuleName    string                    `json:"rule_name"`
	ExpiresAt   time.Time                 `json:"expires_at"`
}

// PolicyRouter manages multi-WAN policy-based routing tables, ip rules,
// and dynamic destination sets (nftables sets or ipset) so matched traffic
// can be steered cleanly to alternate WAN or tunnel interfaces.
type PolicyRouter interface {
	// ApplyTargets reconciles configured WAN routing targets, routing tables,
	// and kernel policy rules idempotently.
	ApplyTargets(targets []protocol.WANTarget) error

	// RouteFlow inserts the matched flow endpoint/IP into the target WAN's
	// dynamic kernel set and returns the fwmark and whether active TCP should RST.
	RouteFlow(targetName string, meta protocol.FlowMeta, ruleName string) (mark uint32, resetTCP bool, err error)

	// Targets returns the currently configured WAN routing targets.
	Targets() []protocol.WANTarget

	// ActiveRoutes returns non-expired dynamic routes currently enforced.
	ActiveRoutes() []RouteEntry

	// RemoveDynamicRoute deletes a specific dynamic route key from kernel sets.
	RemoveDynamicRoute(targetName, key string) error

	// SyncInterfaces refreshes gateway/device routing tables (e.g. after WAN hotplug).
	SyncInterfaces() error

	// Close tears down managed ip rules and dynamic sets cleanly.
	Close() error
}
