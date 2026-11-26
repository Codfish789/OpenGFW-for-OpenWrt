// SPDX-License-Identifier: GPL-3.0-or-later

package analyzer

import (
	"log/slog"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

// Direction indicates packet flow direction relative to stream initiation.
type Direction uint8

const (
	DirClientToServer Direction = iota
	DirServerToClient
)

// Context passes immutable stream metadata, logger, and shared intelligence to analyzers.
type Context struct {
	Flow   protocol.FlowMeta
	Logger *slog.Logger
	Intel  intel.Hub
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
