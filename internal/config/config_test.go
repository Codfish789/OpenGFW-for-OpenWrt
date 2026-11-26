// SPDX-License-Identifier: GPL-3.0-or-later

package config

import (
	"path/filepath"
	"testing"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

func TestLoadExampleConfig(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "configs", "config.example.yaml"))
	if err != nil {
		t.Fatalf("example config must validate cleanly: %v", err)
	}
	if cfg.Mode != protocol.ModeSmart || len(cfg.Routing.Targets) != 1 || cfg.Routing.Targets[0].Name != "wan2" {
		t.Fatalf("unexpected example config values: %+v", cfg)
	}
}

func TestConfigRejectsMarkCollision(t *testing.T) {
	cfg := Default()
	cfg.Routing.Targets = []protocol.WANTarget{
		{
			Name:      "bad_wan",
			Interface: "eth2",
			TableID:   201,
			Mark:      cfg.IO.AcceptMark, // Collides with IO accept mark!
		},
	}
	if err := cfg.Validate(); err == nil {
		t.Fatalf("expected validation failure on mark collision")
	}
}
