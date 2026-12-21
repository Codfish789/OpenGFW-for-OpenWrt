// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//go:build !linux

package routing

import (
	"log/slog"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

type noopBackend struct{}

func newPlatformBackend(_ config.RoutingConfig, _ *slog.Logger) Backend {
	return &noopBackend{}
}

func (n *noopBackend) Name() string                                             { return "noop-stub" }
func (n *noopBackend) EnsureTarget(_ protocol.WANTarget, _ bool) error          { return nil }
func (n *noopBackend) SyncTargetChain(_ []protocol.WANTarget) error             { return nil }
func (n *noopBackend) AddDynamicEntry(_ protocol.WANTarget, _ string, _ bool, _ time.Duration) error {
	return nil
}
func (n *noopBackend) RemoveDynamicEntry(_ protocol.WANTarget, _ string, _ bool) error { return nil }
func (n *noopBackend) Cleanup(_ []protocol.WANTarget) error                            { return nil }
