// SPDX-License-Identifier: GPL-3.0-or-later

package dataplane

import (
	"context"
	"net"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

// PacketCallback handles each intercepted packet. Returning false unregisters the callback.
type PacketCallback func(pkt protocol.Packet, err error) bool

// PacketIO decouples kernel packet interception (NFQUEUE / mock) from the DPI engine.
type PacketIO interface {
	Register(ctx context.Context, cb PacketCallback) error
	SetVerdict(pkt protocol.Packet, dec protocol.VerdictDecision) error
	ProtectedDialContext(ctx context.Context, network, address string) (net.Conn, error)
	BackendName() string
	Close() error
}
