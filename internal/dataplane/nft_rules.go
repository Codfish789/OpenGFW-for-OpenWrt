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
//   - Installs `prerouting` at `priority mangle + 2` (-148) so it ALWAYS runs deterministically
//     AFTER mwan3 / pbr (`priority mangle` = -150) regardless of table reload order.
//   - Installs `*_post` chains so NFQUEUE verdicts signal ct->mark updates via a transient
//     skb->mark commit bit, letting nftables atomically mask-update live ct->mark in kernel
//     space without userspace CTA_MARK 32-bit overwrite races (protecting mwan3/QoS marks).
func BuildNFTScript(cfg config.IOConfig) string {
	commitBit := NFQCommitBit(cfg.MarkMask, cfg.AcceptMark, cfg.DropMark)
	valMask := cfg.MarkMask &^ commitBit

	var b strings.Builder
	fmt.Fprintf(&b, "define OGFW_QUEUE = %d\n", cfg.QueueNum)
	fmt.Fprintf(&b, "define OGFW_MASK = 0x%x\n", cfg.MarkMask)
	fmt.Fprintf(&b, "define OGFW_INVMASK = 0x%x\n", ^cfg.MarkMask)
	fmt.Fprintf(&b, "define OGFW_ACCEPT = 0x%x\n", cfg.AcceptMark)
	fmt.Fprintf(&b, "define OGFW_DROP = 0x%x\n", cfg.DropMark)
	if commitBit != 0 {
		fmt.Fprintf(&b, "define OGFW_COMMIT = 0x%x\n", commitBit)
		fmt.Fprintf(&b, "define OGFW_VALMASK = 0x%x\n", valMask)
		fmt.Fprintf(&b, "define OGFW_NOCOMMIT = 0x%x\n", ^commitBit)
		fmt.Fprintf(&b, "define OGFW_ACCEPT_COMMIT = 0x%x\n", cfg.AcceptMark|commitBit)
		fmt.Fprintf(&b, "define OGFW_DROP_COMMIT = 0x%x\n", cfg.DropMark|commitBit)
	}
	b.WriteString("\n")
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

	writePostCommitRules := func(sb *strings.Builder, allowDirectRST, deferTCPRST bool) {
		// VerdictAcceptStream: atomically stamp ct mark inside $OGFW_MASK and clear OpenGFW
		// bits off meta mark so third-party routing/QoS marks (e.g., mwan3) stay untouched.
		sb.WriteString("    meta mark & $OGFW_MASK == $OGFW_ACCEPT_COMMIT ct mark set (ct mark & $OGFW_INVMASK) | $OGFW_ACCEPT meta mark set meta mark & $OGFW_INVMASK counter accept\n")
		// VerdictDropStream / VerdictRouteStream(ResetTCP): atomically stamp DropMark on live ct mark.
		switch {
		case allowDirectRST && cfg.RST:
			sb.WriteString("    meta l4proto tcp meta mark & $OGFW_MASK == $OGFW_DROP_COMMIT ct mark set (ct mark & $OGFW_INVMASK) | $OGFW_DROP counter reject with tcp reset\n")
			sb.WriteString("    meta mark & $OGFW_MASK == $OGFW_DROP_COMMIT ct mark set (ct mark & $OGFW_INVMASK) | $OGFW_DROP counter drop\n")
		case deferTCPRST && cfg.RST:
			// Linux nftables forbids `reject with tcp reset` in prerouting; drop non-TCP here
			// and defer drop-marked TCP packets to `forward_enforce` for immediate TCP RST.
			sb.WriteString("    meta l4proto != tcp meta mark & $OGFW_MASK == $OGFW_DROP_COMMIT ct mark set (ct mark & $OGFW_INVMASK) | $OGFW_DROP counter drop\n")
			sb.WriteString("    meta mark & $OGFW_MASK == $OGFW_DROP_COMMIT ct mark set (ct mark & $OGFW_INVMASK) | $OGFW_DROP meta mark set meta mark & $OGFW_INVMASK counter accept\n")
		default:
			sb.WriteString("    meta mark & $OGFW_MASK == $OGFW_DROP_COMMIT ct mark set (ct mark & $OGFW_INVMASK) | $OGFW_DROP counter drop\n")
		}
		// VerdictRouteStream: atomically commit PBR mark bits to ct mark and strip only $OGFW_COMMIT
		// from meta mark so Packet #1 routes straight out the selected WAN before routing lookup.
		sb.WriteString("    meta mark & $OGFW_COMMIT == $OGFW_COMMIT ct mark set (ct mark & $OGFW_INVMASK) | (meta mark & $OGFW_VALMASK) meta mark set meta mark & $OGFW_NOCOMMIT counter accept\n")
	}

	switch cfg.HookMode {
	case "local":
		b.WriteString("  chain input {\n    type filter hook input priority filter - 5; policy accept;\n")
		writeCommonHeader(&b, true, false)
		b.WriteString("    ct mark & $OGFW_MASK == $OGFW_DROP counter drop\n")
		b.WriteString("    counter queue num $OGFW_QUEUE bypass\n  }\n")
		if commitBit != 0 {
			b.WriteString("  chain input_post {\n    type filter hook input priority filter - 3; policy accept;\n")
			writePostCommitRules(&b, false, false)
			b.WriteString("  }\n")
		}
		b.WriteString("  chain output {\n    type filter hook output priority filter - 5; policy accept;\n")
		writeCommonHeader(&b, false, true)
		b.WriteString("    ct mark & $OGFW_MASK == $OGFW_DROP counter drop\n")
		b.WriteString("    counter queue num $OGFW_QUEUE bypass\n  }\n")
		if commitBit != 0 {
			b.WriteString("  chain output_post {\n    type filter hook output priority filter - 3; policy accept;\n")
			writePostCommitRules(&b, false, false)
			b.WriteString("  }\n")
		}
	case "forward":
		b.WriteString("  chain forward {\n    type filter hook forward priority filter - 5; policy accept;\n")
		writeCommonHeader(&b, true, true)
		if cfg.RST {
			b.WriteString("    meta l4proto tcp ct mark & $OGFW_MASK == $OGFW_DROP counter reject with tcp reset\n")
		}
		b.WriteString("    ct mark & $OGFW_MASK == $OGFW_DROP counter drop\n")
		b.WriteString("    counter queue num $OGFW_QUEUE bypass\n  }\n")
		if commitBit != 0 {
			b.WriteString("  chain forward_post {\n    type filter hook forward priority filter - 3; policy accept;\n")
			writePostCommitRules(&b, true, false)
			b.WriteString("  }\n")
		}
	default: // "prerouting" — optimal for Multi-WAN PBR + full router DPI
		// Priority mangle + 2 (-148) guarantees deterministic execution AFTER mwan3/pbr (-150)
		// and BEFORE prerouting_post (-145), opengfw_pbr (-140), and Linux L3 routing (0).
		b.WriteString("  chain prerouting {\n    type filter hook prerouting priority mangle + 2; policy accept;\n")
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
		// Runs immediately after NFQUEUE verdict and BEFORE Linux routing decision so:
		//   1) ct->mark updates happen atomically in kernel space (zero CTA_MARK RMW race), and
		//   2) even packet #1 of a newly policy-routed UDP flow routes out the target WAN.
		b.WriteString("  chain prerouting_post {\n    type filter hook prerouting priority mangle + 5; policy accept;\n")
		if commitBit != 0 {
			writePostCommitRules(&b, false, true)
		} else {
			b.WriteString("    ct mark & $OGFW_MASK != 0 ct mark & $OGFW_MASK != $OGFW_ACCEPT ct mark & $OGFW_MASK != $OGFW_DROP meta mark set (meta mark & $OGFW_INVMASK) | (ct mark & $OGFW_MASK) counter\n")
		}
		b.WriteString("  }\n")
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
		if commitBit != 0 {
			b.WriteString("  chain dns_snoop_post {\n    type filter hook output priority filter - 3; policy accept;\n")
			writePostCommitRules(&b, false, false)
			b.WriteString("  }\n")
		}
	}

	b.WriteString("}\n")
	return b.String()
}
