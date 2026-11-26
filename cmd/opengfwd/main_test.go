// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCmdValidateExampleConfigs(t *testing.T) {
	cfgPath := filepath.Join("..", "..", "configs", "config.example.yaml")
	rulesPath := filepath.Join("..", "..", "configs", "rules.example.yaml")
	if err := cmdValidate([]string{"-c", cfgPath, "-r", rulesPath}); err != nil {
		t.Fatalf("expected example config+rules to validate cleanly: %v", err)
	}
}

func TestCmdValidateRejectsUndefinedRouteTargetAndBadList(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.yaml")
	rulesFile := filepath.Join(dir, "rules.yaml")

	_ = os.WriteFile(cfgFile, []byte("mode: smart\nrouting:\n  enabled: true\n  targets: []\n"), 0o644)
	_ = os.WriteFile(rulesFile, []byte("- name: r1\n  action: route\n  route_target: missing_wan\n  log: true\n  expr: 'true'\n"), 0o644)

	if err := cmdValidate([]string{"-c", cfgFile, "-r", rulesFile}); err == nil {
		t.Fatalf("expected error for undefined route_target")
	}

	// Verify fail-fast on non-existent offline IP list file (R2-05 regression).
	badListCfg := filepath.Join(dir, "badlist.yaml")
	okRules := filepath.Join(dir, "ok.yaml")
	_ = os.WriteFile(badListCfg, []byte("mode: smart\nintel:\n  ip_lists:\n    bad: /nonexistent/path/list.txt\n"), 0o644)
	_ = os.WriteFile(okRules, []byte("- name: ok\n  action: allow\n  log: false\n  expr: 'true'\n"), 0o644)

	if err := cmdValidate([]string{"-c", badListCfg, "-r", okRules}); err == nil {
		t.Fatalf("expected fail-fast error for missing offline IP list file")
	}
}
