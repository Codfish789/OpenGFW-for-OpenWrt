// SPDX-License-Identifier: GPL-3.0-or-later

package dataplane

import (
	"fmt"
	"strings"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
)

const nftTableName = "opengfw_dpi"

// BuildNFTScript generates the Linux nftables ruleset for NFQUEUE interception.
// Kept platform-independent so unit tests verify kernel rule validity on every OS:
//   - Never emits `oifname` in prerouting/input or `iifname` in output.
//   - Never emits `reject with tcp reset` in prerouting (kernel rejects it with EOPNOTSUPP).
//   - Installs `prerouting_post` (priority mangle + 5) so VerdictRouteStream ct marks
//     propagate onto packet meta mark BEFORE the Linux routing decision (first-packet UDP PBR!).
func BuildNFTScript(cfg config.IOConfig) string {
	var b strings.Builder
	fmt.Fprintf(&b, "define OGFW_QUEUE = %d\n", cfg.QueueNum)
	fmt.Fprintf(&b, "define OGFW_MASK = 0x%x\n", cfg.MarkMask)
	fmt.Fprintf(&b, "define OGFW_INVMASK = 0x%x\n", ^cfg.MarkMask)
	fmt.Fprintf(&b, "define OGFW_ACCEPT = 0x%x\n", cfg.AcceptMark)
	fmt.Fprintf(&b, "define OGFW_DROP = 0x%x\n\n", cfg.DropMark)
	fmt.Fprintf(&b, "table inet %s {\n", nftTableName)

	writeCommonHeader := func(sb *strings.Builder, hasIif, hasOif bool) {
		if hasIif {
			sb.WriteString("    iifname \"lo\" accept\n")
		}
		if hasOif {
			sb.WriteString("    oifname \"lo\" accept\n")
		}
		for _, iface := range cfg.BypassInterfaces {
			s := strings.TrimSpace(iface)
			if s == "" || s == "lo" {
				continue
			}
			if hasIif {
				fmt.Fprintf(sb, "    iifname %q accept\n", s)
			}
			if hasOif {
				fmt.Fprintf(sb, "    oifname %q accept\n", s)
			}
		}
		for _, cidr := range cfg.BypassSubnets {
			if strings.Contains(cidr, ":") {
				fmt.Fprintf(sb, "    ip6 saddr %s accept\n", cidr)
				fmt.Fprintf(sb, "    ip6 daddr %s accept\n", cidr)
			} else {
				fmt.Fprintf(sb, "    ip saddr %s accept\n", cidr)
				fmt.Fprintf(sb, "    ip daddr %s accept\n", cidr)
			}
		}
		// Protected daemon sockets bypass DPI completely while preserving unrelated mark bits.
		sb.WriteString("    meta mark & $OGFW_MASK == $OGFW_ACCEPT ct mark set (ct mark & $OGFW_INVMASK) | $OGFW_ACCEPT accept\n")
		// Already accepted streams fast-path straight to kernel forwarding / flow offload.
		sb.WriteString("    ct mark & $OGFW_MASK == $OGFW_ACCEPT counter accept\n")
		// Restore non-zero policy route marks onto packet skb->mark prior to routing lookup.
		sb.WriteString("    ct mark & $OGFW_MASK != 0 ct mark & $OGFW_MASK != $OGFW_DROP meta mark set (meta mark & $OGFW_INVMASK) | (ct mark & $OGFW_MASK) counter accept\n")
	}

	switch cfg.HookMode {
	case "local":
		b.WriteString("  chain input {\n    type filter hook input priority filter - 5; policy accept;\n")
		writeCommonHeader(&b, true, false)
		b.WriteString("    ct mark & $OGFW_MASK == $OGFW_DROP counter drop\n")
		b.WriteString("    counter queue num $OGFW_QUEUE bypass\n  }\n")
		b.WriteString("  chain output {\n    type filter hook output priority filter - 5; policy accept;\n")
		writeCommonHeader(&b, false, true)
		b.WriteString("    ct mark & $OGFW_MASK == $OGFW_DROP counter drop\n")
		b.WriteString("    counter queue num $OGFW_QUEUE bypass\n  }\n")
	case "forward":
		b.WriteString("  chain forward {\n    type filter hook forward priority filter - 5; policy accept;\n")
		writeCommonHeader(&b, true, true)
		if cfg.RST {
			b.WriteString("    meta l4proto tcp ct mark & $OGFW_MASK == $OGFW_DROP counter reject with tcp reset\n")
		}
		b.WriteString("    ct mark & $OGFW_MASK == $OGFW_DROP counter drop\n")
		b.WriteString("    counter queue num $OGFW_QUEUE bypass\n  }\n")
	default: // "prerouting" — optimal for Multi-WAN PBR + full router DPI
		b.WriteString("  chain prerouting {\n    type filter hook prerouting priority mangle; policy accept;\n")
		writeCommonHeader(&b, true, false)
		// Router-local traffic bypasses prerouting DPI (DNS replies are captured by dns_snoop_out).
		b.WriteString("    fib daddr type local accept\n")
		// Drop invalid/bad-checksum packets before NFQUEUE to block TCP chaff/overlap desync attacks.
		b.WriteString("    ct state invalid counter drop\n")
		// NOTE: Linux nftables forbids `reject with tcp reset` in prerouting;
		// drop-marked TCP packets are rejected cleanly in `forward_enforce`.
		b.WriteString("    meta l4proto != tcp ct mark & $OGFW_MASK == $OGFW_DROP counter drop\n")
		b.WriteString("    ct mark & $OGFW_MASK == $OGFW_DROP accept\n")
		b.WriteString("    counter queue num $OGFW_QUEUE bypass\n  }\n")
		// Runs immediately after NFQUEUE verdict and BEFORE Linux routing decision so even
		// packet #1 of a newly policy-routed UDP flow receives meta mark for alternate WAN.
		b.WriteString("  chain prerouting_post {\n    type filter hook prerouting priority mangle + 5; policy accept;\n")
		b.WriteString("    ct mark & $OGFW_MASK != 0 ct mark & $OGFW_MASK != $OGFW_ACCEPT ct mark & $OGFW_MASK != $OGFW_DROP meta mark set (meta mark & $OGFW_INVMASK) | (ct mark & $OGFW_MASK) counter\n  }\n")
		// Enforces TCP RST (legal in forward hook) and drop symmetry for blocked/rerouted TCP.
		b.WriteString("  chain forward_enforce {\n    type filter hook forward priority filter - 5; policy accept;\n")
		if cfg.RST {
			b.WriteString("    meta l4proto tcp ct mark & $OGFW_MASK == $OGFW_DROP counter reject with tcp reset\n")
		}
		b.WriteString("    ct mark & $OGFW_MASK == $OGFW_DROP counter drop\n  }\n")
	}

	if cfg.EnableDNSSnoop && cfg.HookMode != "local" {
		// Capture router-local dnsmasq/AdGuardHome DNS responses sent back to LAN clients
		// so the DNS-SNI-IP correlation cache has 100% visibility.
		b.WriteString("  chain dns_snoop_out {\n    type filter hook output priority filter - 5; policy accept;\n")
		b.WriteString("    oifname \"lo\" accept\n")
		b.WriteString("    meta mark & $OGFW_MASK == $OGFW_ACCEPT accept\n")
		b.WriteString("    ct mark & $OGFW_MASK == $OGFW_ACCEPT accept\n")
		b.WriteString("    udp sport 53 counter queue num $OGFW_QUEUE bypass\n")
		b.WriteString("    tcp sport 53 counter queue num $OGFW_QUEUE bypass\n  }\n")
	}

	b.WriteString("}\n")
	return b.String()
}
