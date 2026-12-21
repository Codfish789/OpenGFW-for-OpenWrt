// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/classifier"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/intel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/ml"
	pkgml "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/ml"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

func TestOnMLConfigChangePreservesRuntimeAuditMode(t *testing.T) {
	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "rules.yaml")
	validRules := `
- name: block-proxy
  action: block
  expr: 'classify != nil && classify.category == "circumvention"'
`
	if err := os.WriteFile(rulesPath, []byte(validRules), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.Mode = protocol.ModeSmart
	cfg.ML.Mode = pkgml.ModeOff

	hub := intel.NewHub(cfg.Intel, nil)
	cls, err := classifier.NewEngine(cfg.Classifier)
	if err != nil {
		t.Fatal(err)
	}
	mlBridge := ml.NewBridge(cfg.ML, nil)
	ml.SetDefaultBridge(mlBridge)
	defer ml.SetDefaultBridge(nil)

	pol, err := loadAndCompilePolicy(cfg, rulesPath, hub, cls, nil)
	if err != nil {
		t.Fatal(err)
	}

	rc := &runtimeController{
		rulesPath:     rulesPath,
		curCfg:        cfg,
		curClassifier: cls,
		curPolicy:     pol,
		hub:           hub,
		mlBridge:      mlBridge,
	}

	// User switches live mode from smart -> audit via runtime API.
	rc.Policy().SetMode(protocol.ModeAudit)
	if rc.Policy().Mode() != protocol.ModeAudit {
		t.Fatalf("expected ModeAudit after live switch")
	}

	// User modifies ML config (streaming + shadow=false), triggering OnMLConfigChange.
	newML := cfg.ML
	newML.Mode = pkgml.ModeStreaming
	newML.Shadow = false
	mlBridge.UpdateConfig(newML)
	rc.OnMLConfigChange()

	// Regression invariant: live audit mode MUST NOT revert back to startup smart mode!
	if got := rc.Policy().Mode(); got != protocol.ModeAudit {
		t.Fatalf("OnMLConfigChange reverted runtime mode! want=%s got=%s", protocol.ModeAudit, got)
	}
}

func TestAtomicReloadFailureLeavesLiveStateUntouched(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	rulesPath := filepath.Join(dir, "rules.yaml")

	validRules := `
- name: allow-dns
  action: allow
  expr: 'port.dst == 53'
`
	if err := os.WriteFile(rulesPath, []byte(validRules), 0o600); err != nil {
		t.Fatal(err)
	}

	origCfgYAML := `
mode: smart
intel:
  whitelist_entries:
    - "192.168.1.100"
ml:
  mode: off
  shadow: true
`
	if err := os.WriteFile(cfgPath, []byte(origCfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	hub := intel.NewHub(cfg.Intel, nil)
	cls, err := classifier.NewEngine(cfg.Classifier)
	if err != nil {
		t.Fatal(err)
	}
	mlBridge := ml.NewBridge(cfg.ML, nil)
	pol, err := loadAndCompilePolicy(cfg, rulesPath, hub, cls, nil)
	if err != nil {
		t.Fatal(err)
	}

	rc := &runtimeController{
		cfgPath:       cfgPath,
		rulesPath:     rulesPath,
		curCfg:        cfg,
		curClassifier: cls,
		curPolicy:     pol,
		hub:           hub,
		mlBridge:      mlBridge,
	}

	// Write a new config with changed whitelist + ML mode, PLUS a broken rules.yaml that fails compile.
	badCfgYAML := `
mode: strict
intel:
  whitelist_entries:
    - "192.168.1.200"
ml:
  mode: streaming
  shadow: false
`
	if err := os.WriteFile(cfgPath, []byte(badCfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rulesPath, []byte("- name: broken\n  action: block\n  expr: '((('\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := rc.Reload(); err == nil {
		t.Fatalf("expected Reload to fail on broken rules.yaml")
	}

	// Live whitelist, ML config, and policy mode must remain completely untouched!
	if !hub.IsWhitelistedIP([]byte{192, 168, 1, 100}, nil) {
		t.Fatalf("failed reload mutated live whitelist: original IP 192.168.1.100 disappeared!")
	}
	if hub.IsWhitelistedIP([]byte{192, 168, 1, 200}, nil) {
		t.Fatalf("failed reload leaked half-applied whitelist IP 192.168.1.200!")
	}
	if mlBridge.Config().Mode != pkgml.ModeOff || !mlBridge.Config().Shadow {
		t.Fatalf("failed reload mutated live ML config: %+v", mlBridge.Config())
	}
	if rc.Policy().Mode() != protocol.ModeSmart {
		t.Fatalf("failed reload mutated live policy mode: %s", rc.Policy().Mode())
	}
}

func TestReorderCtlArgs(t *testing.T) {
	got := reorderCtlArgs([]string{"audit", "-limit", "50", "-protocol=reality", "-s", "/tmp/og.sock"})
	want := []string{"-limit", "50", "-protocol=reality", "-s", "/tmp/og.sock", "audit"}
	if len(got) != len(want) {
		t.Fatalf("len mismatch: got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("arg[%d]: got %q want %q (all=%v)", i, got[i], want[i], got)
		}
	}
}
