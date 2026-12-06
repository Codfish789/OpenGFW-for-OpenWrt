// SPDX-License-Identifier: GPL-3.0-or-later

package dataplane

import (
	"os"
	"os/exec"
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

	// NET-01: prerouting must NEVER contain `reject` or `oifname`, must run at priority mangle + 2
	// (strictly AFTER mwan3/pbr priority mangle = -150), and must drop invalid conntrack state.
	preBody := extractChainBody(t, script, "prerouting")
	if !strings.Contains(preBody, "priority mangle + 2") {
		t.Fatalf("prerouting must use priority mangle + 2 to run deterministically after mwan3:\n%s", preBody)
	}
	if strings.Contains(preBody, "reject") {
		t.Fatalf("illegal `reject` statement found inside prerouting chain:\n%s", preBody)
	}
	if strings.Contains(preBody, "oifname") {
		t.Fatalf("illegal `oifname` match found inside prerouting chain:\n%s", preBody)
	}
	if !strings.Contains(preBody, "ct state invalid counter drop") {
		t.Fatalf("prerouting missing ct state invalid counter drop:\n%s", preBody)
	}

	// NET-02: prerouting_post must exist at priority mangle + 5, atomically commit ct mark from
	// skb->mark commit bit (zero userspace CTA_MARK race), and NEVER emit `reject` in prerouting.
	postBody := extractChainBody(t, script, "prerouting_post")
	if !strings.Contains(postBody, "priority mangle + 5") ||
		!strings.Contains(postBody, "$OGFW_ACCEPT_COMMIT") ||
		!strings.Contains(postBody, "$OGFW_DROP_COMMIT") ||
		!strings.Contains(postBody, "ct mark set (ct mark & $OGFW_INVMASK) | (meta mark & $OGFW_VALMASK)") {
		t.Fatalf("prerouting_post missing atomic kernel ct mark commit rules:\n%s", postBody)
	}
	if strings.Contains(postBody, "reject") {
		t.Fatalf("illegal `reject` statement found inside prerouting_post chain:\n%s", postBody)
	}

	// TCP RST must live in forward_enforce (legal hook).
	fwdBody := extractChainBody(t, script, "forward_enforce")
	if !strings.Contains(fwdBody, "reject with tcp reset") {
		t.Fatalf("forward_enforce missing tcp reset:\n%s", fwdBody)
	}

	// dns_snoop_out + dns_snoop_post must exist, bypass loopback & accepted self-traffic, and not use iifname.
	dnsBody := extractChainBody(t, script, "dns_snoop_out")
	if strings.Contains(dnsBody, "iifname") ||
		!strings.Contains(dnsBody, `oifname "lo" accept`) ||
		!strings.Contains(dnsBody, "ct mark & $OGFW_MASK == $OGFW_ACCEPT accept") ||
		!strings.Contains(dnsBody, "udp sport 53") {
		t.Fatalf("invalid dns_snoop_out chain:\n%s", dnsBody)
	}
	dnsPostBody := extractChainBody(t, script, "dns_snoop_post")
	if !strings.Contains(dnsPostBody, "priority filter - 3") || !strings.Contains(dnsPostBody, "$OGFW_ACCEPT_COMMIT") {
		t.Fatalf("invalid dns_snoop_post chain:\n%s", dnsPostBody)
	}

	// Forward mode: forward_post commits ct mark and may reject TCP directly.
	cfgFwd := config.Default().IO
	cfgFwd.HookMode = "forward"
	cfgFwd.RST = true
	fwdScript := BuildNFTScript(cfgFwd)
	fwdPostBody := extractChainBody(t, fwdScript, "forward_post")
	if !strings.Contains(fwdPostBody, "reject with tcp reset") || !strings.Contains(fwdPostBody, "$OGFW_ACCEPT_COMMIT") {
		t.Fatalf("invalid forward_post chain:\n%s", fwdPostBody)
	}

	// Local mode: input cannot have oifname; output cannot have iifname; post chains exist.
	cfg.HookMode = "local"
	cfg.RST = false
	localScript := BuildNFTScript(cfg)
	if strings.Contains(extractChainBody(t, localScript, "input"), "oifname") {
		t.Fatalf("illegal oifname in input chain")
	}
	if strings.Contains(extractChainBody(t, localScript, "output"), "iifname") {
		t.Fatalf("illegal iifname in output chain")
	}
	if !strings.Contains(extractChainBody(t, localScript, "input_post"), "$OGFW_ACCEPT_COMMIT") ||
		!strings.Contains(extractChainBody(t, localScript, "output_post"), "$OGFW_ACCEPT_COMMIT") {
		t.Fatalf("local mode missing input_post / output_post commit chains:\n%s", localScript)
	}

	// nftables has no unary '~' bitwise-NOT operator; verify precomputed OGFW_INVMASK & OGFW_NOCOMMIT
	// are emitted and '~' never appears in any hook mode.
	for _, mode := range []string{"prerouting", "forward", "local"} {
		c := config.Default().IO
		c.HookMode = mode
		c.RST = true
		c.EnableDNSSnoop = true
		s := BuildNFTScript(c)
		if strings.Contains(s, "~") {
			t.Fatalf("hook_mode=%s emitted unsupported nft '~' operator:\n%s", mode, s)
		}
		if !strings.Contains(s, "define OGFW_INVMASK = 0xff00ffff") || !strings.Contains(s, "define OGFW_NOCOMMIT = 0xff7fffff") {
			t.Fatalf("hook_mode=%s missing precomputed OGFW_INVMASK / OGFW_NOCOMMIT:\n%s", mode, s)
		}
	}

	// Narrow mask fallback (no spare commit bit): must omit OGFW_COMMIT and keep legacy prerouting_post.
	narrowCfg := config.Default().IO
	narrowCfg.MarkMask = 0x00030000
	narrowCfg.AcceptMark = 0x00010000
	narrowCfg.DropMark = 0x00020000
	narrowScript := BuildNFTScript(narrowCfg)
	if strings.Contains(narrowScript, "OGFW_COMMIT") || strings.Contains(narrowScript, "~") {
		t.Fatalf("narrow mask script should fall back cleanly without OGFW_COMMIT or '~':\n%s", narrowScript)
	}
}

func TestBuildNFTScriptKernelNFTCheck(t *testing.T) {
	if os.Getenv("OPENGFW_TEST_NFT_CHECK") != "1" {
		t.Skip("set OPENGFW_TEST_NFT_CHECK=1 on Linux (root) to validate BuildNFTScript against real kernel nft -c")
	}
	nftBin, err := exec.LookPath("nft")
	if err != nil {
		t.Fatalf("nft binary not found: %v", err)
	}
	cases := []struct {
		name string
		cfg  config.IOConfig
	}{
		{
			name: "prerouting-rst-dnssnoop",
			cfg: func() config.IOConfig {
				c := config.Default().IO
				c.HookMode = "prerouting"
				c.RST = true
				c.EnableDNSSnoop = true
				c.BypassInterfaces = []string{"wg0"}
				c.BypassSubnets = []string{"10.0.0.0/8", "fd00::/8"}
				return c
			}(),
		},
		{
			name: "prerouting-norst",
			cfg: func() config.IOConfig {
				c := config.Default().IO
				c.HookMode = "prerouting"
				c.RST = false
				c.EnableDNSSnoop = false
				return c
			}(),
		},
		{
			name: "forward-rst",
			cfg: func() config.IOConfig {
				c := config.Default().IO
				c.HookMode = "forward"
				c.RST = true
				c.EnableDNSSnoop = true
				return c
			}(),
		},
		{
			name: "local",
			cfg: func() config.IOConfig {
				c := config.Default().IO
				c.HookMode = "local"
				c.RST = false
				c.EnableDNSSnoop = false
				return c
			}(),
		},
		{
			name: "narrow-mask-fallback",
			cfg: func() config.IOConfig {
				c := config.Default().IO
				c.HookMode = "prerouting"
				c.MarkMask = 0x00030000
				c.AcceptMark = 0x00010000
				c.DropMark = 0x00020000
				return c
			}(),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			script := BuildNFTScript(tc.cfg)
			cmd := exec.Command(nftBin, "-c", "-f", "-")
			cmd.Stdin = strings.NewReader(script)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("nft -c rejected %s script: %v\noutput:\n%s\nscript:\n%s", tc.name, err, string(out), script)
			}
		})
	}
}
