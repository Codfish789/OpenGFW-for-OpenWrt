// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package protocol

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// TransportProto identifies the layer-4 transport protocol.
type TransportProto uint8

const (
	ProtoTCP TransportProto = iota
	ProtoUDP
	ProtoESP
	ProtoGRE
)

func (p TransportProto) String() string {
	switch p {
	case ProtoTCP:
		return "tcp"
	case ProtoUDP:
		return "udp"
	case ProtoESP:
		return "esp"
	case ProtoGRE:
		return "gre"
	default:
		return "unknown"
	}
}

// Action represents a policy decision for a network stream or packet.
type Action uint8

const (
	ActionMaybe  Action = iota // Continue inspecting stream
	ActionAllow                // Accept stream and offload to kernel fast-path
	ActionBlock                // Block entire stream (Drop or TCP RST)
	ActionDrop                 // Drop single UDP packet without blocking stream
	ActionModify               // Rewrite UDP packet payload in-place
	ActionRoute                // Policy-route traffic/endpoint to a designated WAN target
)

func (a Action) String() string {
	switch a {
	case ActionMaybe:
		return "maybe"
	case ActionAllow:
		return "allow"
	case ActionBlock:
		return "block"
	case ActionDrop:
		return "drop"
	case ActionModify:
		return "modify"
	case ActionRoute:
		return "route"
	default:
		return "unknown"
	}
}

// ParseAction parses a case-insensitive action name.
func ParseAction(s string) (Action, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "allow":
		return ActionAllow, nil
	case "block":
		return ActionBlock, nil
	case "drop":
		return ActionDrop, nil
	case "modify":
		return ActionModify, nil
	case "route":
		return ActionRoute, nil
	default:
		return ActionMaybe, fmt.Errorf("unknown action %q", s)
	}
}

// Mode controls the global enforcement posture of the router firewall.
type Mode string

const (
	ModeSmart  Mode = "smart"  // Enforce configured rules normally
	ModeAudit  Mode = "audit"  // Observe and record matches without blocking or rerouting
	ModeStrict Mode = "strict" // Enforce strict defense rules including high-confidence heuristics
)

// Valid reports whether the mode is recognized.
func (m Mode) Valid() bool {
	return m == ModeSmart || m == ModeAudit || m == ModeStrict
}

// Verdict represents the kernel dataplane disposition for a queued packet.
type Verdict uint8

const (
	VerdictAccept Verdict = iota
	VerdictAcceptModify
	VerdictAcceptStream
	VerdictDrop
	VerdictDropStream
	VerdictRoutePacket // Mark packet with fwmark and accept immediately (PREROUTING UDP/SYN)
	VerdictRouteStream // Mark stream/conntrack with target WAN fwmark (optionally RST TCP)
)

// VerdictDecision bundles the dataplane verdict with optional payload or route mark.
type VerdictDecision struct {
	Verdict         Verdict
	ModifiedPayload []byte
	RouteMark       uint32
	ResetTCP        bool
}

// RouteGranularity determines the dynamic policy-routing cache key scope.
type RouteGranularity string

const (
	GranularityDstIP       RouteGranularity = "dst_ip"
	GranularityDstEndpoint RouteGranularity = "dst_endpoint"
	GranularitySrcDstIP    RouteGranularity = "src_dst_ip"
)

// TrafficCategory classifies a Layer-1 detected proxy/VPN/tunnel flow in Layer 2
// before Layer 3 policy routing and enforcement (block / route to IP / route to WAN / allow).
type TrafficCategory string

const (
	CategoryNone          TrafficCategory = ""
	CategoryAccelerator   TrafficCategory = "accelerator"   // Commercial game accelerators & native gaming tunnels
	CategoryCircumvention TrafficCategory = "circumvention" // Overseas circumvention proxies & obfuscated tunnels
	CategoryVPN           TrafficCategory = "vpn"           // Enterprise & mesh VPNs (WireGuard, OpenVPN, IPsec, Tailscale, ZeroTier)
	CategoryOther         TrafficCategory = "other"         // Legacy/utility tunnels (SSH, SOCKS, HTTP CONNECT) & domestic encrypted flows
)

// Valid reports whether the category is one of the canonical Layer-2 traffic categories.
func (c TrafficCategory) Valid() bool {
	return c == CategoryAccelerator || c == CategoryCircumvention || c == CategoryVPN || c == CategoryOther
}

// WANTarget defines an alternate egress WAN interface OR next-hop gateway IP
// (e.g. a LAN side-router / bypass proxy gateway) for Layer-3 policy-based routing.
type WANTarget struct {
	Name              string           `yaml:"name" json:"name"`
	TargetType        string           `yaml:"target_type,omitempty" json:"target_type,omitempty"` // "wan" (default) or "gateway_ip"
	Interface         string           `yaml:"interface,omitempty" json:"interface,omitempty"`
	Gateway           string           `yaml:"gateway,omitempty" json:"gateway,omitempty"`
	Gateway6          string           `yaml:"gateway6,omitempty" json:"gateway6,omitempty"`
	TableID           int              `yaml:"table_id" json:"table_id"`
	Mark              uint32           `yaml:"mark" json:"mark"`
	Mask              uint32           `yaml:"mask,omitempty" json:"mask,omitempty"`
	TTL               time.Duration    `yaml:"ttl,omitempty" json:"ttl,omitempty"`
	ResetTCPOnReroute bool             `yaml:"reset_tcp_on_reroute" json:"reset_tcp_on_reroute"`
	Granularity       RouteGranularity `yaml:"granularity,omitempty" json:"granularity,omitempty"`
}

// FlowMeta carries immutable flow metadata extracted from L3/L4 (and optional L2 Ethernet) headers.
type FlowMeta struct {
	StreamID  int64
	Proto     TransportProto
	SrcIP     net.IP
	DstIP     net.IP
	SrcPort   uint16
	DstPort   uint16
	SrcMAC    [6]byte
	DstMAC    [6]byte
	HasMAC    bool
	FirstSeen time.Time
}

func (m FlowMeta) SrcEndpoint() string {
	return net.JoinHostPort(m.SrcIP.String(), strconv.Itoa(int(m.SrcPort)))
}

func (m FlowMeta) DstEndpoint() string {
	return net.JoinHostPort(m.DstIP.String(), strconv.Itoa(int(m.DstPort)))
}

// Props stores key-value protocol attributes emitted by a single analyzer.
type Props map[string]any

// PropertyBag aggregates Props keyed by analyzer name.
type PropertyBag map[string]Props

// Get traverses dot-separated keys inside a Props map.
func (p Props) Get(path string) any {
	if p == nil || path == "" {
		return nil
	}
	parts := strings.Split(path, ".")
	var cur any = p
	for _, k := range parts {
		m, ok := cur.(Props)
		if !ok {
			if raw, okRaw := cur.(map[string]any); okRaw {
				cur = raw[k]
				continue
			}
			return nil
		}
		cur = m[k]
	}
	return cur
}

// String returns a string value at path, or empty string if absent.
func (p Props) String(path string) string {
	v, _ := p.Get(path).(string)
	return v
}

// Bool returns a bool value at path, or false if absent.
func (p Props) Bool(path string) bool {
	v, _ := p.Get(path).(bool)
	return v
}

// Int returns an int value at path, or 0 if absent.
func (p Props) Int(path string) int {
	switch v := p.Get(path).(type) {
	case int:
		return v
	case int64:
		return int(v)
	case uint16:
		return int(v)
	case uint32:
		return int(v)
	default:
		return 0
	}
}

// Float64 returns a float64 value at path, or 0 if absent.
func (p Props) Float64(path string) float64 {
	switch v := p.Get(path).(type) {
	case float64:
		return v
	case float32:
		return float64(v)
	case int:
		return float64(v)
	case int64:
		return float64(v)
	case uint32:
		return float64(v)
	default:
		return 0
	}
}

// Get returns a nested attribute from a named analyzer.
func (b PropertyBag) Get(analyzerName, path string) any {
	if b == nil {
		return nil
	}
	return b[analyzerName].Get(path)
}

// UpdateOp describes how a PropUpdate mutates an analyzer's entry in PropertyBag.
type UpdateOp uint8

const (
	UpdateNone UpdateOp = iota
	UpdateMerge
	UpdateReplace
	UpdateDelete
)

// PropUpdate is returned by analyzers when new protocol metadata is discovered.
type PropUpdate struct {
	Op    UpdateOp
	Props Props
}

// Packet abstracts an intercepted L3 IP packet from the kernel dataplane.
type Packet interface {
	StreamID() uint32
	Data() []byte
}
