// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package dataplane

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

var (
	// ErrUnsupportedEnforcementScope is returned when a dataplane backend cannot execute
	// the requested verdict without widening its blast radius (e.g., single-packet drop
	// or payload modification on copy-only AF_PACKET). Callers must treat this as audit-only
	// / failed enforcement and NEVER claim Enforced=true.
	ErrUnsupportedEnforcementScope = errors.New("dataplane: unsupported enforcement scope")

	// ErrEnforcerNotReady is returned when kernel enforcement tables/sets are unavailable.
	ErrEnforcerNotReady = errors.New("dataplane: enforcement rules not installed")
)

// Capabilities declares the exact enforcement actions and granularities a PacketIO backend
// can execute faithfully without widening the requested blast radius.
type Capabilities struct {
	InlinePacketDrop   bool
	InlinePacketModify bool
	Flow5TupleBlock    bool
	StreamConntrack    bool
	RoutePacketMark    bool
	RouteStreamReset   bool
	GlobalIPBlock      bool
}

// CapabilityProvider is optionally implemented by PacketIO backends to advertise supported actions.
type CapabilityProvider interface {
	Capabilities() Capabilities
}

// FlowBlocker is optionally implemented by backends that support out-of-band strict 5-tuple
// flow blocking (e.g., AF_PACKET+nftables blocked_flow_v4/v6) for asynchronous verdicts.
type FlowBlocker interface {
	BlockFlow5Tuple(meta protocol.FlowMeta, ttl time.Duration) error
}

// IPBlocker is optionally implemented by backends that support explicit destination IP blocking
// with explicit error confirmation.
type IPBlocker interface {
	BlockIPNowWithErr(ip net.IP, ttl time.Duration) error
}

// AuditStateCleaner is optionally implemented by backends that maintain out-of-band kernel
// enforcement sets or offload caches which must be cleared synchronously when switching to audit mode.
type AuditStateCleaner interface {
	FlushForAudit() error
}

// RouteMarkSyncer is optionally implemented by NFQUEUE backends so constant-RHS per-target
// nftables fast-path/commit rules stay synchronized when WAN routing targets are hot-reloaded.
type RouteMarkSyncer interface {
	SyncRouteMarks(marks []uint32) error
}

// WhitelistSyncer is optionally implemented by NFQUEUE backends so kernel IP whitelist sets
// (`wl_src_v4`, `wl_src_v6`, `wl_dst_v4`, `wl_dst_v6`) bypass NFQUEUE with zero userspace copies.
type WhitelistSyncer interface {
	SyncWhitelist(srcV4, srcV6, dstV4, dstV6 []string) error
}

// WhitelistMACSyncer is optionally implemented by dataplane backends (both NFQUEUE nftables
// `wl_src_mac` and AF_PACKET L2 Ethernet capture) to fast-bypass whitelisted MAC addresses
// across both IPv4 and rotating SLAAC IPv6 addresses.
type WhitelistMACSyncer interface {
	SyncWhitelistMACs(macs []string) error
}

// MACMetadataProvider is optionally implemented by L2-captured packets (e.g. AF_PACKET)
// to expose the source and destination Ethernet MAC addresses to the DPI engine.
type MACMetadataProvider interface {
	PacketMACs() (srcMAC, dstMAC [6]byte, ok bool)
}

// ChecksumPartialPacket is optionally implemented by packets captured from Linux TX-offloaded
// interfaces (e.g., AF_PACKET PACKET_OUTGOING with CHECKSUM_PARTIAL) where L4 checksums are
// computed later by the NIC hardware and must not be discarded as invalid chaff.
type ChecksumPartialPacket interface {
	ChecksumIncomplete() bool
}

// ReassembledPacketProvider is optionally implemented by copy-based capture packets so the
// engine can attach freshly parsed 5-tuple L4 metadata after IPv4/IPv6 fragment reassembly.
type ReassembledPacketProvider interface {
	WithReassembledMeta(meta ParsedPacketMeta, data []byte) protocol.Packet
}

// PacketCallback handles each intercepted packet. Returning false unregisters the callback.
type PacketCallback func(pkt protocol.Packet, err error) bool

// PacketIO decouples kernel packet interception (NFQUEUE / AF_PACKET / mock) from the DPI engine.
type PacketIO interface {
	Register(ctx context.Context, cb PacketCallback) error
	SetVerdict(pkt protocol.Packet, dec protocol.VerdictDecision) error
	ProtectedDialContext(ctx context.Context, network, address string) (net.Conn, error)
	BackendName() string
	Close() error
}
