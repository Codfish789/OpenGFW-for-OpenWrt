// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package dataplane

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
)

const nftTableName = "opengfw_dpi"

func sanitizeNFTRouteMarks(cfg config.IOConfig, commitBit uint32) []uint32 {
	if len(cfg.RouteMarks) == 0 || cfg.MarkMask == 0 {
		return nil
	}
	out := make([]uint32, 0, len(cfg.RouteMarks))
	for _, m := range cfg.RouteMarks {
		if m == 0 || m == cfg.AcceptMark || m == cfg.DropMark {
			continue
		}
		if (m & ^cfg.MarkMask) != 0 {
			continue
		}
		if commitBit != 0 && (m&commitBit) != 0 {
			continue
		}
		out = append(out, m)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func sanitizeNFTIPList(entries []string, wantV6 bool) []string {
	if len(entries) == 0 {
		return nil
	}
	out := make([]string, 0, len(entries))
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				continue
			}
			p = p.Masked()
			if p.Addr().Unmap().Is6() != wantV6 {
				continue
			}
			out = append(out, p.String())
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		a = a.Unmap()
		if a.Is6() != wantV6 {
			continue
		}
		out = append(out, a.String())
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func writeNFTIPSet(b *strings.Builder, name, addrType string, elems []string) {
	fmt.Fprintf(b, "  set %s {\n", name)
	fmt.Fprintf(b, "    type %s\n", addrType)
	b.WriteString("    flags interval\n")
	b.WriteString("    auto-merge\n")
	if len(elems) > 0 {
		fmt.Fprintf(b, "    elements = { %s }\n", strings.Join(elems, ", "))
	}
	b.WriteString("  }\n")
}

func sanitizeNFTMACList(entries []string) []string {
	if len(entries) == 0 {
		return nil
	}
	out := make([]string, 0, len(entries))
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if len(s) != 17 {
			continue
		}
		hw, err := net.ParseMAC(s)
		if err != nil || len(hw) != 6 {
			continue
		}
		if (hw[0]&0x01) != 0 || (hw[0]|hw[1]|hw[2]|hw[3]|hw[4]|hw[5]) == 0 {
			continue
		}
		out = append(out, strings.ToLower(hw.String()))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func writeNFTMACSet(b *strings.Builder, name string, elems []string) {
	fmt.Fprintf(b, "  set %s {\n", name)
	b.WriteString("    type ether_addr\n")
	if len(elems) > 0 {
		fmt.Fprintf(b, "    elements = { %s }\n", strings.Join(elems, ", "))
	}
	b.WriteString("  }\n")
}

// BuildNFTScript generates the Linux nftables ruleset for NFQUEUE interception.
// Kept platform-independent so unit tests verify kernel rule validity on every OS:
//   - Uses ONLY constant-RHS bitwise OR (`NFT_BITWISE_BOOL`), guaranteeing full compatibility
//     with every stable OpenWrt release (Linux 5.4+ / nftables 0.9.4+, including 22.03/23.05/24.10/25.12).
//   - Never emits `oifname` in prerouting/input or `iifname` in output.
//   - Never emits `reject with tcp reset` in prerouting (kernel rejects it with EOPNOTSUPP).
//   - Exposes kernel interval sets (`wl_src_v4`, `wl_src_v6`, `wl_dst_v4`, `wl_dst_v6`) so
//     whitelisted hosts/CIDRs stamp $OGFW_ACCEPT and bypass NFQUEUE with zero userspace copies.
//   - Explicitly exempts local/broadcast/multicast + ICMP/ICMPv6/IGMP and skips NFQUEUE on
//     `ct state invalid` (`accept` instead of `drop`, delegating invalid drops to native fw4).
//   - Installs `prerouting` at `priority mangle + 2` (-148) so it ALWAYS runs deterministically
//     AFTER mwan3 / pbr (`priority mangle` = -150) regardless of table reload order.
//   - Installs `*_post` chains so NFQUEUE verdicts signal ct->mark updates via a transient
//     skb->mark commit bit, letting nftables atomically mask-update live ct->mark in kernel
//     space without userspace CTA_MARK 32-bit overwrite races (protecting mwan3/QoS marks).
func BuildNFTScript(cfg config.IOConfig) string {
	commitBit := NFQCommitBit(cfg.MarkMask, cfg.AcceptMark, cfg.DropMark)
	routeMarks := sanitizeNFTRouteMarks(cfg, commitBit)
	wlSrcV4 := sanitizeNFTIPList(cfg.WhitelistSrcV4, false)
	wlSrcV6 := sanitizeNFTIPList(cfg.WhitelistSrcV6, true)
	wlDstV4 := sanitizeNFTIPList(cfg.WhitelistDstV4, false)
	wlDstV6 := sanitizeNFTIPList(cfg.WhitelistDstV6, true)
	wlSrcMAC := sanitizeNFTMACList(cfg.WhitelistSrcMAC)

	var b strings.Builder
	fmt.Fprintf(&b, "define OGFW_QUEUE = %d\n", cfg.QueueNum)
	fmt.Fprintf(&b, "define OGFW_MASK = 0x%x\n", cfg.MarkMask)
	fmt.Fprintf(&b, "define OGFW_INVMASK = 0x%x\n", ^cfg.MarkMask)
	fmt.Fprintf(&b, "define OGFW_ACCEPT = 0x%x\n", cfg.AcceptMark)
	fmt.Fprintf(&b, "define OGFW_DROP = 0x%x\n", cfg.DropMark)
	if commitBit != 0 {
		fmt.Fprintf(&b, "define OGFW_COMMIT = 0x%x\n", commitBit)
		fmt.Fprintf(&b, "define OGFW_NOCOMMIT = 0x%x\n", ^commitBit)
		fmt.Fprintf(&b, "define OGFW_ACCEPT_COMMIT = 0x%x\n", cfg.AcceptMark|commitBit)
		fmt.Fprintf(&b, "define OGFW_DROP_COMMIT = 0x%x\n", cfg.DropMark|commitBit)
	}
	b.WriteString("\n")
	fmt.Fprintf(&b, "table inet %s {\n", nftTableName)
	writeNFTIPSet(&b, "wl_src_v4", "ipv4_addr", wlSrcV4)
	writeNFTIPSet(&b, "wl_src_v6", "ipv6_addr", wlSrcV6)
	writeNFTIPSet(&b, "wl_dst_v4", "ipv4_addr", wlDstV4)
	writeNFTIPSet(&b, "wl_dst_v6", "ipv6_addr", wlDstV6)
	writeNFTMACSet(&b, "wl_src_mac", wlSrcMAC)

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
		// Kernel IP & dual-stack L2 MAC whitelist fast-path: stamp $OGFW_ACCEPT on packet #1
		// so whitelisted flows bypass NFQUEUE with 100% zero-copy direct handoff into fw4 flowtable.
		if hasIif {
			sb.WriteString("    ether saddr @wl_src_mac ct mark set (ct mark & $OGFW_INVMASK) | $OGFW_ACCEPT counter accept\n")
		}
		sb.WriteString("    ip saddr @wl_src_v4 ct mark set (ct mark & $OGFW_INVMASK) | $OGFW_ACCEPT counter accept\n")
		sb.WriteString("    ip6 saddr @wl_src_v6 ct mark set (ct mark & $OGFW_INVMASK) | $OGFW_ACCEPT counter accept\n")
		sb.WriteString("    ip daddr @wl_dst_v4 ct mark set (ct mark & $OGFW_INVMASK) | $OGFW_ACCEPT counter accept\n")
		sb.WriteString("    ip6 daddr @wl_dst_v6 ct mark set (ct mark & $OGFW_INVMASK) | $OGFW_ACCEPT counter accept\n")
		// Restore per-target PBR marks onto skb->mark using portable constant-RHS bitwise OR.
		for _, rm := range routeMarks {
			fmt.Fprintf(sb, "    ct mark & $OGFW_MASK == 0x%x meta mark set (meta mark & $OGFW_INVMASK) | 0x%x counter accept\n", rm, rm)
		}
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
			// Linux nftables forbids `reject with tcp reset` in prerouting; drop non-TCP and
			// untracked (NOTRACK) packets here, and defer tracked TCP packets to forward/input enforce.
			sb.WriteString("    ct state untracked meta mark & $OGFW_MASK == $OGFW_DROP_COMMIT counter drop\n")
			sb.WriteString("    meta l4proto != tcp meta mark & $OGFW_MASK == $OGFW_DROP_COMMIT ct mark set (ct mark & $OGFW_INVMASK) | $OGFW_DROP counter drop\n")
			sb.WriteString("    meta mark & $OGFW_MASK == $OGFW_DROP_COMMIT ct mark set (ct mark & $OGFW_INVMASK) | $OGFW_DROP meta mark set meta mark & $OGFW_INVMASK counter accept\n")
		default:
			sb.WriteString("    meta mark & $OGFW_MASK == $OGFW_DROP_COMMIT ct mark set (ct mark & $OGFW_INVMASK) | $OGFW_DROP counter drop\n")
		}
		// VerdictRouteStream: per-target constant-RHS commit to ct mark and strip only $OGFW_COMMIT
		// from meta mark so Packet #1 routes straight out the selected WAN before routing lookup.
		for _, rm := range routeMarks {
			fmt.Fprintf(sb, "    meta mark & $OGFW_MASK == 0x%x ct mark set (ct mark & $OGFW_INVMASK) | 0x%x meta mark set meta mark & $OGFW_NOCOMMIT counter accept\n", rm|commitBit, rm)
		}
	}

	switch cfg.HookMode {
	case "local":
		b.WriteString("  chain input {\n    type filter hook input priority filter - 5; policy accept;\n")
		writeCommonHeader(&b, true, false)
		b.WriteString("    ct mark & $OGFW_MASK == $OGFW_DROP counter drop\n")
		b.WriteString("    meta l4proto { tcp, udp, esp, gre } counter queue num $OGFW_QUEUE bypass\n  }\n")
		if commitBit != 0 {
			b.WriteString("  chain input_post {\n    type filter hook input priority filter - 3; policy accept;\n")
			writePostCommitRules(&b, false, false)
			b.WriteString("  }\n")
		}
		b.WriteString("  chain output {\n    type filter hook output priority filter - 5; policy accept;\n")
		writeCommonHeader(&b, false, true)
		b.WriteString("    ct mark & $OGFW_MASK == $OGFW_DROP counter drop\n")
		b.WriteString("    meta l4proto { tcp, udp, esp, gre } counter queue num $OGFW_QUEUE bypass\n  }\n")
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
		b.WriteString("    meta l4proto { tcp, udp, esp, gre } counter queue num $OGFW_QUEUE bypass\n  }\n")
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
		// Bypass broadcast, multicast, stateless control protocols (ICMP/ICMPv6/IGMP), and
		// non-DNS router-local traffic (SSH/LuCI/DHCP/router-terminated VPN) BEFORE invalid-state
		// drops so IPv6 NDP/RS/RA/NS/NA/MLD and router management are never disrupted.
		b.WriteString("    fib daddr type { broadcast, multicast } accept\n")
		b.WriteString("    meta l4proto { icmp, icmpv6, igmp } accept\n")
		b.WriteString("    fib daddr type local tcp dport != 53 accept\n")
		b.WriteString("    fib daddr type local udp dport != 53 accept\n")
		b.WriteString("    fib daddr type local meta l4proto != { tcp, udp } accept\n")
		// Skip NFQUEUE for conntrack-invalid packets (e.g. late FIN/RST under mwan3 or Wi-Fi
		// sleep/reconnect) without dropping them; leave invalid drop policy to native fw4.
		b.WriteString("    ct state invalid counter accept\n")
		// NOTE: Linux nftables forbids `reject with tcp reset` in prerouting; when RST is enabled,
		// drop-marked TCP packets are rejected cleanly in `forward_enforce` / `input_enforce`.
		if cfg.RST {
			b.WriteString("    meta l4proto != tcp ct mark & $OGFW_MASK == $OGFW_DROP counter drop\n")
			b.WriteString("    ct mark & $OGFW_MASK == $OGFW_DROP accept\n")
		} else {
			b.WriteString("    ct mark & $OGFW_MASK == $OGFW_DROP counter drop\n")
		}
		b.WriteString("    meta l4proto { tcp, udp, esp, gre } counter queue num $OGFW_QUEUE bypass\n  }\n")
		// Runs immediately after NFQUEUE verdict and BEFORE Linux routing decision so:
		//   1) ct->mark updates happen atomically in kernel space (zero CTA_MARK RMW race), and
		//   2) even packet #1 of a newly policy-routed UDP flow routes out the target WAN.
		b.WriteString("  chain prerouting_post {\n    type filter hook prerouting priority mangle + 5; policy accept;\n")
		if commitBit != 0 {
			writePostCommitRules(&b, false, true)
		} else {
			for _, rm := range routeMarks {
				fmt.Fprintf(&b, "    ct mark & $OGFW_MASK == 0x%x meta mark set (meta mark & $OGFW_INVMASK) | 0x%x counter\n", rm, rm)
			}
		}
		b.WriteString("  }\n")
		// Enforces TCP RST (legal in forward/input hooks) and drop symmetry for blocked/rerouted TCP,
		// including packets DNAT-redirected to the router (e.g., force_local_dns TCP/53).
		b.WriteString("  chain forward_enforce {\n    type filter hook forward priority filter - 5; policy accept;\n")
		if cfg.RST {
			b.WriteString("    meta l4proto tcp ct mark & $OGFW_MASK == $OGFW_DROP counter reject with tcp reset\n")
		}
		b.WriteString("    ct mark & $OGFW_MASK == $OGFW_DROP counter drop\n  }\n")
		b.WriteString("  chain input_enforce {\n    type filter hook input priority filter - 5; policy accept;\n")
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
