// SPDX-License-Identifier: GPL-3.0-or-later

package dataplane

import (
	"strings"
	"testing"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
)

func extractChainBody(t *testing.T, script, chainName string) string {
	t.Helper()
	marker := "chain " + chainName + " {"
	start := strings.Index(script, marker)
	if start < 0 {
		t.Fatalf("chain %q not found in script:\n%s", chainName, script)
	}
	rest := script[start+len(marker):]
	end := strings.Index(rest, "\n  }")
	if end < 0 {
		t.Fatalf("unterminated chain %q", chainName)
	}
	return rest[:end]
}

func TestBuildNFTScriptKernelHookInvariants(t *testing.T) {
	cfg := config.Default().IO
	cfg.HookMode = "prerouting"
	cfg.RST = true
	cfg.EnableDNSSnoop = true
	cfg.BypassInterfaces = []string{"lo", "wg_mgmt"}

	script := BuildNFTScript(cfg)

	// NET-01: prerouting must NEVER contain `reject` or `oifname`, and must drop invalid conntrack state.
	preBody := extractChainBody(t, script, "prerouting")
	if strings.Contains(preBody, "reject") {
		t.Fatalf("illegal `reject` statement found inside prerouting chain:\n%s", preBody)
	}
	if strings.Contains(preBody, "oifname") {
		t.Fatalf("illegal `oifname` match found inside prerouting chain:\n%s", preBody)
	}
	if !strings.Contains(preBody, "ct state invalid counter drop") {
		t.Fatalf("prerouting missing ct state invalid counter drop:\n%s", preBody)
	}

	// NET-02: prerouting_post must exist at priority mangle + 5 to copy PBR ct mark -> meta mark.
	postBody := extractChainBody(t, script, "prerouting_post")
	if !strings.Contains(postBody, "priority mangle + 5") || !strings.Contains(postBody, "meta mark set") {
		t.Fatalf("prerouting_post missing mangle+5 mark propagation:\n%s", postBody)
	}

	// TCP RST must live in forward_enforce (legal hook).
	fwdBody := extractChainBody(t, script, "forward_enforce")
	if !strings.Contains(fwdBody, "reject with tcp reset") {
		t.Fatalf("forward_enforce missing tcp reset:\n%s", fwdBody)
	}

	// dns_snoop_out must exist, bypass loopback & accepted self-traffic, and not use iifname.
	dnsBody := extractChainBody(t, script, "dns_snoop_out")
	if strings.Contains(dnsBody, "iifname") ||
		!strings.Contains(dnsBody, `oifname "lo" accept`) ||
		!strings.Contains(dnsBody, "ct mark & $OGFW_MASK == $OGFW_ACCEPT accept") ||
		!strings.Contains(dnsBody, "udp sport 53") {
		t.Fatalf("invalid dns_snoop_out chain:\n%s", dnsBody)
	}

	// Local mode: input cannot have oifname; output cannot have iifname.
	cfg.HookMode = "local"
	cfg.RST = false
	localScript := BuildNFTScript(cfg)
	if strings.Contains(extractChainBody(t, localScript, "input"), "oifname") {
		t.Fatalf("illegal oifname in input chain")
	}
	if strings.Contains(extractChainBody(t, localScript, "output"), "iifname") {
		t.Fatalf("illegal iifname in output chain")
	}
}
