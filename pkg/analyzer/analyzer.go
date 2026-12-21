// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package analyzer

import (
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

// Direction indicates packet flow direction relative to stream initiation.
type Direction uint8

const (
	DirClientToServer Direction = iota
	DirServerToClient
)

// TLSRecordObs captures one observed post-handshake TLS ApplicationData record
// with its direction, payload length, and observation timestamp (for Vision/XUDP/AnyTLS/ShadowTLS/Tor).
type TLSRecordObs struct {
	Dir    Direction
	Length int
	Time   time.Time
}

// SharedTLSState holds parsed TLS handshake & post-handshake framing data populated ONCE
// per TCP flow by the Stage-1 TLS parser and consumed read-only by Stage-2 detectors
// (REALITY, VLESS/Vision/XUDP, Trojan, AnyTLS, ShadowTLS, Tor, MTProto, GameAccel).
type SharedTLSState struct {
	ClientHelloParsed bool
	ServerHelloParsed bool
	SNI               string
	ALPN              []string
	JA3               string
	JA4               string
	JA4S              string
	TLS13             bool
	ServerTLS13       bool
	HasECH            bool
	HasESNI           bool
	SessionID         []byte
	SessionIDEntropy  float64
	ServerSessionEcho bool
	ServerCipher      uint16
	KeyShareGroups    []uint16
	CipherCount       int
	ExtCount          int
	Extensions        []uint16

	// Handshake timing & server certificate flight telemetry (key for REALITY & ShadowTLS v3).
	ClientHelloTime       time.Time
	ServerHelloTime       time.Time
	HandshakeRTT          time.Duration
	ServerCertFlightBytes int // Total server 0x17 AppData bytes during TLS 1.3 handshake before client post-HS data
	ServerHSRecords       int // Number of server 0x17 records during TLS 1.3 handshake

	// Post-handshake ApplicationData record profile (bounded to first 40 records).
	PostHSRecords []TLSRecordObs
	ClientAppBytes int
	ServerAppBytes int
}

// SharedQUICState holds parsed QUIC Initial & Transport Parameter metadata populated ONCE
// per UDP flow by the Stage-1 QUIC parser and consumed read-only by Hysteria 2, TUIC, MASQUE, Juicity.
type SharedQUICState struct {
	InitialDecrypted   bool // At least one QUIC Initial packet decrypted (even if ClientHello is still fragmenting)
	ClientHelloParsed  bool
	Version            uint32
	SNI                string
	ALPN               []string
	JA4Q               string
	HasECH             bool
	HasTransportParams bool
	HasDatagram        bool
	MaxDatagramSize    uint64
	InitialMaxData     uint64
	MaxIdleTimeout     uint64
	DisableMigration   bool
}

// SharedTimingState records capture-point monotonic timestamps and exact
// bidirectional application-payload counters populated by TCP/UDP stream engines
// for NDSS'25 Cross-Layer RTT features (T_RTT, O_RTT, A_RTT) and strict windowing.
type SharedTimingState struct {
	SYNTime            time.Time     // First C->S TCP SYN (capture-point timestamp)
	SYNACKTime         time.Time     // First S->C TCP SYN+ACK
	ClientACKTime      time.Time     // First C->S TCP ACK completing handshake
	LastPacketTime     time.Time     // Capture-point timestamp of the current/most recent packet
	TCPRTT             time.Duration // T_RTT = SYNACKTime - SYNTime
	FirstAppClientTime time.Time     // First post-handshake C->S application payload
	FirstAppServerTime time.Time     // First post-handshake S->C application reply
	AppTurn1RTT        time.Duration // A_RTT = FirstAppServerTime - FirstAppClientTime
	PayloadPkts        uint32        // Bidirectional packets with len(app_payload) > 0
	BytesForwarded     uint64        // Total bidirectional payload bytes forwarded so far
	FirstVerdictBytes  uint64        // Bytes forwarded before the first ML verdict arrived
	DormantWatchActive bool          // Tiny 32B watch stub active after early-release
	DormantBytesSince  uint64        // Payload bytes observed since early-release
	DormantLastCheck   time.Time
}

// SharedFlowState is owned by a single DPI worker goroutine for one flow (lock-free)
// and eliminates redundant multi-analyzer TLS/QUIC/entropy parsing.
// Cross-goroutine readers (such as asynchronous ML callbacks) MUST use the atomic
// snapshot helpers below to avoid data races.
type SharedFlowState struct {
	TLS    SharedTLSState
	QUIC   SharedQUICState
	Timing SharedTimingState

	// PendingDNSObservations queues validated DNS answers from DNSAnalyzer until
	// Layer-3 policy allows the DNS packet (preventing blocked/sinkholed DNS from
	// poisoning the DNS-SNI cache).
	PendingDNSObservations []intel.DNSObservation

	lastPktUnixNano atomic.Int64
	tlsSNISnap      atomic.Value // string
	quicSNISnap     atomic.Value // string
	gameAccelSnap   atomic.Value // string (vendor)
	confirmedVPN    atomic.Value // string (protocol name)
}

// SetLastPacketTime records the packet's capture-point timestamp for both the owning worker
// and concurrent ML callbacks without data races.
func (s *SharedFlowState) SetLastPacketTime(ts time.Time) {
	if s == nil || ts.IsZero() {
		return
	}
	s.Timing.LastPacketTime = ts
	s.lastPktUnixNano.Store(ts.UnixNano())
}

// GetLastPacketTime returns the latest capture-point timestamp safely from any goroutine.
func (s *SharedFlowState) GetLastPacketTime() time.Time {
	if s == nil {
		return time.Time{}
	}
	if ns := s.lastPktUnixNano.Load(); ns > 0 {
		return time.Unix(0, ns)
	}
	return s.Timing.LastPacketTime
}

// PublishSNISnapshot publishes immutable TLS/QUIC SNI strings for async cross-goroutine readers.
func (s *SharedFlowState) PublishSNISnapshot(tlsSNI, quicSNI string) {
	if s == nil {
		return
	}
	if tlsSNI != "" {
		s.tlsSNISnap.Store(tlsSNI)
	}
	if quicSNI != "" {
		s.quicSNISnap.Store(quicSNI)
	}
}

// SnapshotSNI returns the latest published TLS and QUIC SNI strings safely from any goroutine.
func (s *SharedFlowState) SnapshotSNI() (tlsSNI, quicSNI string) {
	if s == nil {
		return "", ""
	}
	if v, ok := s.tlsSNISnap.Load().(string); ok {
		tlsSNI = v
	}
	if v, ok := s.quicSNISnap.Load().(string); ok {
		quicSNI = v
	}
	return tlsSNI, quicSNI
}

// PublishGameAccel records a confirmed commercial game accelerator vendor for async readers.
func (s *SharedFlowState) PublishGameAccel(vendor string) {
	if s == nil || vendor == "" {
		return
	}
	s.gameAccelSnap.Store(vendor)
}

// SnapshotGameAccel returns any published game accelerator vendor safely from any goroutine.
func (s *SharedFlowState) SnapshotGameAccel() string {
	if s == nil {
		return ""
	}
	if v, ok := s.gameAccelSnap.Load().(string); ok {
		return v
	}
	return ""
}

// PublishConfirmedVPN records a confirmed enterprise/mesh VPN protocol name for async readers.
func (s *SharedFlowState) PublishConfirmedVPN(proto string) {
	if s == nil || proto == "" {
		return
	}
	s.confirmedVPN.Store(proto)
}

// SnapshotConfirmedVPN returns any published confirmed enterprise VPN protocol name safely.
func (s *SharedFlowState) SnapshotConfirmedVPN() string {
	if s == nil {
		return ""
	}
	if v, ok := s.confirmedVPN.Load().(string); ok {
		return v
	}
	return ""
}

// Context passes immutable stream metadata, logger, shared intelligence, and
// per-flow Stage-1 parsed state to analyzers.
type Context struct {
	Flow   protocol.FlowMeta
	Logger *slog.Logger
	Intel  intel.Hub
	Shared *SharedFlowState
}

// Analyzer is the base contract implemented by every protocol detector.
type Analyzer interface {
	Name() string
	// ByteLimit specifies the maximum bytes inspected before auto-closing the analyzer
	// for a flow. Zero or negative means unlimited (for stateless protocols like DNS).
	ByteLimit() int
}

// TCPAnalyzer creates per-flow stateful TCP protocol parsers.
type TCPAnalyzer interface {
	Analyzer
	NewTCPStream(ctx Context) TCPStream
}

// TCPStream inspects reassembled TCP stream chunks.
type TCPStream interface {
	Feed(dir Direction, start, end bool, skip int, data []byte) (update *protocol.PropUpdate, done bool)
	Close(limitReached bool) *protocol.PropUpdate
}

// UDPAnalyzer creates per-flow stateful UDP protocol parsers.
type UDPAnalyzer interface {
	Analyzer
	NewUDPStream(ctx Context) UDPStream
}

// UDPStream inspects individual UDP datagrams in a flow.
type UDPStream interface {
	Feed(dir Direction, payload []byte) (update *protocol.PropUpdate, done bool)
	Close(limitReached bool) *protocol.PropUpdate
}
