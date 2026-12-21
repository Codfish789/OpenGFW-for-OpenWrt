// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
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

	// Target mark using the internal NFQUEUE commit bit (0x00800000) MUST be rejected.
	cfg3 := Default()
	cfg3.Routing.Targets = []protocol.WANTarget{
		{
			Name:      "commit_bit_collision",
			Interface: "eth1",
			TableID:   201,
			Mark:      0x00800000,
		},
	}
	if err := cfg3.Validate(); err == nil {
		t.Fatalf("expected validation failure on mark colliding with NFQUEUE commit bit 0x00800000")
	}

	// Valid target mark must populate IO.RouteMarks for portable constant-RHS nftables rules.
	cfg4 := Default()
	cfg4.Routing.Targets = []protocol.WANTarget{
		{Name: "wan2", Interface: "eth1", TableID: 201, Mark: 0x00030000},
	}
	if err := cfg4.Validate(); err != nil {
		t.Fatalf("expected valid config with wan2 target: %v", err)
	}
	if len(cfg4.IO.RouteMarks) != 1 || cfg4.IO.RouteMarks[0] != 0x00030000 {
		t.Fatalf("expected IO.RouteMarks=[0x30000], got %x", cfg4.IO.RouteMarks)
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

	// Malformed webhook URL must be rejected even when notify.enabled is false.
	cfgBadWH := Default()
	cfgBadWH.Notify.Enabled = false
	cfgBadWH.Notify.WebhookURL = "ftp://invalid.example/hook"
	if err := cfgBadWH.Validate(); err == nil {
		t.Fatalf("expected malformed notify.webhook_url to be rejected even when notify.enabled=false")
	}
}

func TestWebhookURLAndSecretFileIsolation(t *testing.T) {
	dir := t.TempDir()
	urlFile := filepath.Join(dir, "webhook.url")
	secFile := filepath.Join(dir, "webhook.secret")
	cfgFile := filepath.Join(dir, "config.yaml")

	secretURL := "https://hooks.example.com/services/T000/B000/SUPER_SECRET_TOKEN"
	secretHMAC := "hmac-super-secret-key"
	if err := os.WriteFile(urlFile, []byte(secretURL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secFile, []byte(secretHMAC+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	yamlBody := "mode: audit\nnotify:\n  enabled: true\n  webhook_url_file: " + urlFile + "\n  webhook_secret_file: " + secFile + "\n"
	if err := os.WriteFile(cfgFile, []byte(yamlBody), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(cfgFile)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.Notify.WebhookURL != secretURL {
		t.Fatalf("expected WebhookURL loaded from file, got %q", cfg.Notify.WebhookURL)
	}
	if cfg.Notify.WebhookSecret != secretHMAC {
		t.Fatalf("expected WebhookSecret loaded from file, got %q", cfg.Notify.WebhookSecret)
	}

	// JSON serialization MUST NEVER expose WebhookURL (may embed tokens), WebhookSecret, or AuthToken.
	cfg.API.AuthToken = "super-secret-api-bearer-token"
	rawJSON, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	js := string(rawJSON)
	if strings.Contains(js, "SUPER_SECRET_TOKEN") || strings.Contains(js, secretHMAC) || strings.Contains(js, "super-secret-api-bearer-token") {
		t.Fatalf("JSON serialization leaked credentials: %s", js)
	}

	// YAML .nan / .inf MUST NOT bypass ML safety bounds!
	nanCfg := filepath.Join(dir, "nan.yaml")
	if err := os.WriteFile(nanCfg, []byte("mode: smart\nml:\n  min_prob: .nan\n  osr_threshold: .inf\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(nanCfg); err == nil {
		t.Fatalf("expected YAML .nan / .inf in ML thresholds to be rejected")
	}
}
