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

func TestConfigRejectsPathTraversalAndOutOfMaskMark(t *testing.T) {
	cfg := Default()
	cfg.Routing.Targets = []protocol.WANTarget{
		{
			Name:      "evil_wan",
			Interface: "../../etc/passwd",
			TableID:   201,
			Mark:      0x00030000,
		},
	}
	if err := cfg.Validate(); err == nil {
		t.Fatalf("expected validation failure on path-traversal interface name")
	}

	cfg2 := Default()
	cfg2.Routing.Targets = []protocol.WANTarget{
		{
			Name:      "bad_mask",
			Interface: "eth1",
			TableID:   201,
			Mark:      0x00000005, // Outside default 0x00FF0000 mask!
		},
	}
	if err := cfg2.Validate(); err == nil {
		t.Fatalf("expected validation failure on mark outside routing.mark_mask")
	}
}

func TestConfigRejectsUnauthenticatedNonLoopbackAPIAndUnsafeGeoPath(t *testing.T) {
	cfg := Default()
	cfg.API.ListenAddr = "0.0.0.0:18080"
	cfg.API.AuthToken = ""
	if err := cfg.Validate(); err == nil {
		t.Fatalf("expected non-loopback listen_addr without auth_token to be rejected")
	}
	cfg.API.AuthToken = "short"
	if err := cfg.Validate(); err == nil {
		t.Fatalf("expected non-loopback listen_addr with <16 char auth_token to be rejected")
	}
	cfg.API.AuthToken = "strong-router-token-123456"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected non-loopback listen_addr with strong auth_token to pass, got: %v", err)
	}

	cfgLoop := Default()
	cfgLoop.API.ListenAddr = "127.0.0.1:18080"
	if err := cfgLoop.Validate(); err != nil {
		t.Fatalf("expected loopback listen_addr without auth_token to pass, got: %v", err)
	}

	cfgGeo := Default()
	cfgGeo.Intel.GeoIPFile = "/etc/shadow"
	if err := cfgGeo.Validate(); err == nil {
		t.Fatalf("expected unsafe geoip_file /etc/shadow to be rejected")
	}
}
