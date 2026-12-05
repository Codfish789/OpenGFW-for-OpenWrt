#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Gateway hardening firewall helper for OpenWrt (fw4/nftables & fw3/iptables),
# iStoreOS, ImmortalWrt, and LEDE.

. /lib/functions.sh

TABLE_NAME="opengfw_guard"
IPT_NAT_CHAIN="OPENGFW_DNS_REDIR"
IPT_FWD_CHAIN="OPENGFW_GUARD_FWD"

has_nft() {
	command -v nft >/dev/null 2>&1
}

clear_nft() {
	has_nft && nft delete table inet "$TABLE_NAME" 2>/dev/null || true
}

clear_ipt() {
	for bin in iptables ip6tables; do
		command -v "$bin" >/dev/null 2>&1 || continue
		while "$bin" -t nat -D PREROUTING -j "$IPT_NAT_CHAIN" 2>/dev/null; do :; done
		"$bin" -t nat -F "$IPT_NAT_CHAIN" 2>/dev/null || true
		"$bin" -t nat -X "$IPT_NAT_CHAIN" 2>/dev/null || true
		while "$bin" -t filter -D FORWARD -j "$IPT_FWD_CHAIN" 2>/dev/null; do :; done
		"$bin" -t filter -F "$IPT_FWD_CHAIN" 2>/dev/null || true
		"$bin" -t filter -X "$IPT_FWD_CHAIN" 2>/dev/null || true
	done
}

is_valid_ipv4_cidr() {
	printf '%s' "$1" | awk -F'/' '
	BEGIN { ok = 1 }
	{
		if (NF > 2) { ok = 0; exit }
		n = split($1, o, ".")
		if (n != 4) { ok = 0; exit }
		for (i = 1; i <= 4; i++) {
			if (o[i] !~ /^[0-9]{1,3}$/ || o[i] + 0 > 255) { ok = 0; exit }
		}
		if (NF == 2 && ($2 !~ /^[0-9]{1,2}$/ || $2 + 0 > 32)) { ok = 0; exit }
	}
	END { exit (ok ? 0 : 1) }'
}

is_valid_ipv6_cidr() {
	printf '%s' "$1" | awk -F'/' '
	BEGIN { ok = 1 }
	{
		if (NF > 2) { ok = 0; exit }
		addr = $1
		if (addr !~ /^[0-9a-fA-F:]+$/ || index(addr, ":") == 0 || index(addr, ":::") > 0) { ok = 0; exit }
		if (NF == 2 && ($2 !~ /^[0-9]{1,3}$/ || $2 + 0 > 128)) { ok = 0; exit }
		# Allow at most one "::" compression and validate 1..4 hex digits per group.
		tmp = addr
		cc = gsub(/::/, "::", tmp)
		if (cc > 1) { ok = 0; exit }
		n = split(addr, g, ":")
		nonempty = 0
		for (i = 1; i <= n; i++) {
			if (g[i] == "") continue
			if (g[i] !~ /^[0-9a-fA-F]{1,4}$/) { ok = 0; exit }
			nonempty++
		}
		if (cc == 0 && nonempty != 8) { ok = 0; exit }
		if (cc == 1 && nonempty > 7) { ok = 0; exit }
	}
	END { exit (ok ? 0 : 1) }'
}

add_whitelist_src_token() {
	local raw="$1"
	local scope="${2:-auto}"
	case "$raw" in
		src:*) raw="${raw#src:}"; scope="src" ;;
		dst:*|domain:*) return 0 ;;
	esac
	case "$scope" in
		auto|src) ;;
		*) return 0 ;;
	esac
	case "$raw" in
		*[!0-9a-fA-F.:/]*) return 0 ;;
		*.*)
			if is_valid_ipv4_cidr "$raw"; then
				WL_SRC_V4="${WL_SRC_V4} ${raw}"
			fi
			;;
		*:*)
			if is_valid_ipv6_cidr "$raw"; then
				WL_SRC_V6="${WL_SRC_V6} ${raw}"
			fi
			;;
	esac
}

collect_whitelist_src() {
	local cfg="$1"
	local enabled entry scope
	config_get_bool enabled "$cfg" enabled 1
	[ "$enabled" -eq 1 ] || return 0
	config_get entry "$cfg" entry ""
	config_get scope "$cfg" scope "auto"
	add_whitelist_src_token "$entry" "$scope"
}

collect_whitelist_file() {
	local wf="$1"
	case "$wf" in
		/etc/opengfw/*) ;;
		*) return 0 ;;
	esac
	case "$wf" in
		*..*) return 0 ;;
	esac
	[ -f "$wf" ] || return 0
	local line tok
	while IFS= read -r line || [ -n "$line" ]; do
		tok="${line%%#*}"
		tok="$(printf '%s' "$tok" | tr -d ' \t\r')"
		[ -n "$tok" ] || continue
		add_whitelist_src_token "$tok" "auto"
	done < "$wf"
}

flush_audit_kernel_sets() {
	local pbr_sets s
	if has_nft; then
		if nft list table inet opengfw_block >/dev/null 2>&1; then
			for s in blocked_v4 blocked_v6 blocked_flow_v4 blocked_flow_v6 reroute_rst_v4 reroute_rst_v6; do
				nft flush set inet opengfw_block "$s" 2>/dev/null || true
			done
		fi
		if nft list table inet opengfw_pbr >/dev/null 2>&1; then
			pbr_sets="$(nft list table inet opengfw_pbr 2>/dev/null | awk '/^[[:space:]]*set[[:space:]]+[a-zA-Z0-9_]+/{print $2}')"
			for s in $pbr_sets; do
				nft flush set inet opengfw_pbr "$s" 2>/dev/null || true
			done
		fi
	fi
	if command -v ipset >/dev/null 2>&1; then
		pbr_sets="$(ipset list -n 2>/dev/null | awk '/^ogfw_pbr/{print $1}')"
		for s in $pbr_sets; do
			ipset flush "$s" 2>/dev/null || true
		done
	fi
}

apply_rules() {
	local mode fw_backend force_dns block_dot block_quic lan_ifaces wl_file iface ip nft_err
	WL_SRC_V4=""
	WL_SRC_V6=""
	config_load opengfw
	config_get mode main mode "smart"
	if [ -n "${OPENGFW_MODE_OVERRIDE:-}" ]; then
		case "$OPENGFW_MODE_OVERRIDE" in
			smart|audit|strict) mode="$OPENGFW_MODE_OVERRIDE" ;;
		esac
	fi
	config_get fw_backend main firewall_backend "auto"
	config_get_bool force_dns main force_local_dns 1
	config_get_bool block_dot main block_dot_doq 1
	config_get_bool block_quic main block_quic_fallback 0
	config_get lan_ifaces main lan_interfaces "br-lan"
	config_get wl_file main whitelist_file "/etc/opengfw/whitelist.txt"
	config_foreach collect_whitelist_src whitelist
	collect_whitelist_file "$wl_file"

	# Normalize comma/whitespace separated LAN interface list safely with globbing disabled.
	lan_ifaces="$(printf '%s' "$lan_ifaces" | tr ',' ' ')"

	# In audit mode, never alter forwarding or redirect LAN DNS (strict non-interference),
	# and flush OpenGFW-owned kernel block & PBR dynamic sets (conntrack mark clearing
	# is executed natively via ctnetlink in opengfwd for both IPv4 & IPv6).
	if [ "$mode" = "audit" ]; then
		force_dns=0
		block_dot=0
		block_quic=0
		flush_audit_kernel_sets
	fi

	clear_nft
	clear_ipt

	local use_nft=0
	if [ "$fw_backend" = "nftables" ] || { [ "$fw_backend" = "auto" ] && has_nft; }; then
		use_nft=1
	fi

	set -f
	if [ "$use_nft" -eq 1 ]; then
		if [ "$force_dns" -eq 0 ] && [ "$block_dot" -eq 0 ] && [ "$block_quic" -eq 0 ]; then
			set +f
			return 0
		fi
		nft_err="$(
			{
				echo "table inet ${TABLE_NAME} {"
				if [ "$force_dns" -eq 1 ]; then
					echo "  chain prerouting_dns {"
					echo "    type nat hook prerouting priority dstnat; policy accept;"
					for ip in $WL_SRC_V4; do
						echo "    ip saddr ${ip} return"
					done
					for ip in $WL_SRC_V6; do
						echo "    ip6 saddr ${ip} return"
					done
					for iface in $lan_ifaces; do
						case "$iface" in
							""|*[!a-zA-Z0-9_.-]*) continue ;;
						esac
						echo "    iifname \"${iface}\" udp dport 53 redirect to :53"
						echo "    iifname \"${iface}\" tcp dport 53 redirect to :53"
					done
					echo "  }"
				fi
				if [ "$block_dot" -eq 1 ] || [ "$block_quic" -eq 1 ]; then
					echo "  chain forward_guard {"
					echo "    type filter hook forward priority filter - 10; policy accept;"
					for ip in $WL_SRC_V4; do
						echo "    ip saddr ${ip} accept"
					done
					for ip in $WL_SRC_V6; do
						echo "    ip6 saddr ${ip} accept"
					done
					if [ "$block_dot" -eq 1 ]; then
						echo "    tcp dport 853 counter reject with tcp reset"
						echo "    udp dport 853 counter drop"
					fi
					if [ "$block_quic" -eq 1 ]; then
						echo "    udp dport 443 counter drop"
					fi
					echo "  }"
				fi
				echo "}"
			} | nft -f - 2>&1
		)"
		local rc=$?
		set +f
		if [ "$rc" -ne 0 ]; then
			logger -t opengfw -p daemon.err "fw-helper nft apply failed (rc=${rc}): ${nft_err}"
			return "$rc"
		fi
	else
		if [ "$force_dns" -eq 1 ]; then
			for bin in iptables ip6tables; do
				command -v "$bin" >/dev/null 2>&1 || continue
				"$bin" -t nat -N "$IPT_NAT_CHAIN" 2>/dev/null || true
				if [ "$bin" = "iptables" ]; then
					for ip in $WL_SRC_V4; do
						"$bin" -t nat -A "$IPT_NAT_CHAIN" -s "$ip" -j RETURN
					done
				else
					for ip in $WL_SRC_V6; do
						"$bin" -t nat -A "$IPT_NAT_CHAIN" -s "$ip" -j RETURN
					done
				fi
				for iface in $lan_ifaces; do
					case "$iface" in
						""|*[!a-zA-Z0-9_.-]*) continue ;;
					esac
					"$bin" -t nat -A "$IPT_NAT_CHAIN" -i "$iface" -p udp --dport 53 -j REDIRECT --to-ports 53 2>/dev/null || true
					"$bin" -t nat -A "$IPT_NAT_CHAIN" -i "$iface" -p tcp --dport 53 -j REDIRECT --to-ports 53 2>/dev/null || true
				done
				"$bin" -t nat -I PREROUTING 1 -j "$IPT_NAT_CHAIN" 2>/dev/null || true
			done
		fi
		if [ "$block_dot" -eq 1 ] || [ "$block_quic" -eq 1 ]; then
			for bin in iptables ip6tables; do
				command -v "$bin" >/dev/null 2>&1 || continue
				"$bin" -t filter -N "$IPT_FWD_CHAIN" 2>/dev/null || true
				if [ "$bin" = "iptables" ]; then
					for ip in $WL_SRC_V4; do
						"$bin" -t filter -A "$IPT_FWD_CHAIN" -s "$ip" -j RETURN
					done
				else
					for ip in $WL_SRC_V6; do
						"$bin" -t filter -A "$IPT_FWD_CHAIN" -s "$ip" -j RETURN
					done
				fi
				if [ "$block_dot" -eq 1 ]; then
					"$bin" -t filter -A "$IPT_FWD_CHAIN" -p tcp --dport 853 -j REJECT --reject-with tcp-reset
					"$bin" -t filter -A "$IPT_FWD_CHAIN" -p udp --dport 853 -j DROP
				fi
				if [ "$block_quic" -eq 1 ]; then
					"$bin" -t filter -A "$IPT_FWD_CHAIN" -p udp --dport 443 -j DROP
				fi
				"$bin" -t filter -I FORWARD 1 -j "$IPT_FWD_CHAIN"
			done
		fi
		set +f
	fi
}

case "$1" in
	apply) apply_rules ;;
	clear) clear_nft; clear_ipt ;;
	*) echo "Usage: $0 {apply|clear}" >&2; exit 2 ;;
esac
