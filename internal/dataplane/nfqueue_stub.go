// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//go:build !linux

package dataplane

import (
	"context"
	"errors"
	"log/slog"
	"net"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

// NFQueueIO is only supported on Linux (OpenWrt routers). This stub allows
// unit tests and cross-compilation checks to run cleanly on Windows/macOS.
type NFQueueIO struct{}

func NewNFQueueIO(_ config.IOConfig, _ *slog.Logger) (*NFQueueIO, error) {
	return nil, errors.New("NFQUEUE dataplane requires Linux (OpenWrt)")
}

func NewPacketIO(_ config.IOConfig, _ *slog.Logger) (PacketIO, error) {
	return nil, errors.New("Linux packet capture requires Linux (OpenWrt)")
}

func (n *NFQueueIO) Register(_ context.Context, _ PacketCallback) error {
	return errors.New("NFQUEUE dataplane requires Linux")
}

func (n *NFQueueIO) SetVerdict(_ protocol.Packet, _ protocol.VerdictDecision) error {
	return errors.New("NFQUEUE dataplane requires Linux")
}

func (n *NFQueueIO) ProtectedDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, address)
}

func (n *NFQueueIO) BackendName() string        { return "unsupported-os" }
func (n *NFQueueIO) Capabilities() Capabilities { return Capabilities{} }
func (n *NFQueueIO) Close() error               { return nil }
