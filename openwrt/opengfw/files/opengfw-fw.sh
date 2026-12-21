#!/bin/sh
# SPDX-License-Identifier: LicenseRef-MITNC-1.0
# Gateway hardening firewall helper for OpenWrt (fw4/nftables & fw3/iptables),
# iStoreOS, ImmortalWrt, and LEDE.

. /lib/functions.sh

TABLE_NAME="opengfw_guard"
IPT_NAT_CHAIN="OPENGFW_DNS_REDIR"
IPT_FWD_CHAIN="OPENGFW_GUARD_FWD"
FW_LOCK_FILE="/var/lock/opengfw-fw.lock"
WL_RAW_TMP=""
trap 'if [ -n "${WL_RAW_TMP:-}" ]; then rm -f "$WL_RAW_TMP"; fi' EXIT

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

# Single-process awk validator for IPv4, IPv6 source CIDRs, and Layer-2 MAC addresses
# (avoids O(N) subshell forks on large whitelists).
# Input lines: "<scope>\t<raw_token>" -> Output lines: "v4 <cidr>", "v6 <cidr>", or "mac <aa:bb:cc:dd:ee:ff>".
filter_whitelist_tokens() {
	awk -F'\t' '
	function valid_v4(s,    parts, np, o, no, i) {
		np = split(s, parts, "/")
		if (np > 2) return 0
		no = split(parts[1], o, ".")
		if (no != 4) return 0
		for (i = 1; i <= 4; i++) {
			if (o[i] !~ /^[0-9]{1,3}$/ || o[i] ~ /^0[0-9]/ || o[i] + 0 > 255) return 0
		}
		if (np == 2 && (parts[2] !~ /^[0-9]{1,2}$/ || parts[2] ~ /^0[0-9]/ || parts[2] + 0 > 32)) return 0
		return 1
	}
	function valid_v6(s,    parts, np, addr, tmp, cc, g, ng, i, nonempty) {
		np = split(s, parts, "/")
		if (np > 2) return 0
		addr = parts[1]
		if (addr !~ /^[0-9a-fA-F:]+$/ || index(addr, ":") == 0 || index(addr, ":::") > 0) return 0
		# Reject leading/trailing single colon (e.g. ":1" or "1:") that is not "::"
		if ((substr(addr, 1, 1) == ":" && substr(addr, 1, 2) != "::") ||
		    (substr(addr, length(addr), 1) == ":" && substr(addr, length(addr) - 1, 2) != "::")) return 0
		if (np == 2 && (parts[2] !~ /^[0-9]{1,3}$/ || parts[2] + 0 > 128)) return 0
		tmp = addr
		cc = gsub(/::/, "::", tmp)
		if (cc > 1) return 0
		ng = split(addr, g, ":")
		nonempty = 0
		for (i = 1; i <= ng; i++) {
			if (g[i] == "") continue
			if (g[i] !~ /^[0-9a-fA-F]{1,4}$/) return 0
			nonempty++
		}
		if (cc == 0 && nonempty != 8) return 0
		if (cc == 1 && nonempty > 7) return 0
		return 1
	}
	function norm_mac(s,    t, b0) {
		t = tolower(s)
		gsub(/-/, ":", t)
		if (t !~ /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/) return ""
		if (t == "00:00:00:00:00:00") return ""
		# Reject multicast/broadcast MACs (LSB of first octet == 1)
		b0 = substr(t, 2, 1)
		if (b0 ~ /[13579bdf]/) return ""
		return t
	}
	{
		tab = index($0, "\t")
		if (tab <= 0) next
		scope = substr($0, 1, tab - 1)
		raw = substr($0, tab + 1)
		sub(/#.*/, "", raw)
		gsub(/[ \t\r\n]/, "", raw)
		if (raw == "") next
		if (raw ~ /^[sS][rR][cC]:/) {
			sub(/^[sS][rR][cC]:/, "", raw)
			scope = "src"
		} else if (raw ~ /^[mM][aA][cC]:/) {
			sub(/^[mM][aA][cC]:/, "", raw)
			scope = "mac"
		} else if (raw ~ /^([dD][sS][tT]|[dD][oO][mM][aA][iI][nN]|[fF][uU][lL][lL]):/) {
			next
		}
		if (scope == "mac" || scope == "auto") {
			m = norm_mac(raw)
			if (m != "") {
				if (!(m in seenm)) { seenm[m] = 1; print "mac " m }
				next
			}
			if (scope == "mac") next
		}
		if (scope != "auto" && scope != "src") next
		if (raw ~ /[^0-9a-fA-F.:\/]/) next
		if (index(raw, ".") > 0 && valid_v4(raw)) {
			if (!(raw in seen4)) { seen4[raw] = 1; print "v4 " raw }
		} else if (index(raw, ":") > 0 && valid_v6(raw)) {
			if (!(raw in seen6)) { seen6[raw] = 1; print "v6 " raw }
		}
	}'
}

collect_whitelist_src() {
	local cfg="$1"
	local enabled entry scope
	config_get_bool enabled "$cfg" enabled 1
	[ "$enabled" -eq 1 ] || return 0
	config_get entry "$cfg" entry ""
	config_get scope "$cfg" scope "auto"
	[ -n "$entry" ] && printf '%s\t%s\n' "$scope" "$entry" >> "$WL_RAW_TMP"
}

collect_whitelist_file() {
	local wf="$1"
	case "$wf" in
		/etc/opengfw/*.txt) ;;
		*) return 0 ;;
	esac
	case "$wf" in
		*..*) return 0 ;;
	esac
	[ -f "$wf" ] && [ ! -L "$wf" ] || return 0
	awk '{ sub(/^[ \t]+/, ""); print "auto\t" $0 }' "$wf" >> "$WL_RAW_TMP" 2>/dev/null || true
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
	local enabled mode fw_backend force_dns block_dot block_quic lan_ifaces wl_file iface ip mac nft_err
	local wl_v4_csv="" wl_v6_csv="" wl_mac_csv="" wl_v4_list="" wl_v6_list="" wl_mac_list="" fam val
	config_load opengfw
	config_get_bool enabled main enabled 0
	if [ "$enabled" -ne 1 ]; then
		clear_nft
		clear_ipt
		return 0
	fi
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

	WL_RAW_TMP="$(mktemp /tmp/opengfw-fw-wl.XXXXXX)" || return 1
	config_foreach collect_whitelist_src whitelist
	collect_whitelist_file "$wl_file"
	while read -r fam val; do
		[ -n "$val" ] || continue
		if [ "$fam" = "v4" ]; then
			wl_v4_list="${wl_v4_list} ${val}"
			[ -n "$wl_v4_csv" ] && wl_v4_csv="${wl_v4_csv}, ${val}" || wl_v4_csv="${val}"
		elif [ "$fam" = "v6" ]; then
			wl_v6_list="${wl_v6_list} ${val}"
			[ -n "$wl_v6_csv" ] && wl_v6_csv="${wl_v6_csv}, ${val}" || wl_v6_csv="${val}"
		elif [ "$fam" = "mac" ]; then
			wl_mac_list="${wl_mac_list} ${val}"
			[ -n "$wl_mac_csv" ] && wl_mac_csv="${wl_mac_csv}, ${val}" || wl_mac_csv="${val}"
		fi
	done <<EOF
$(filter_whitelist_tokens < "$WL_RAW_TMP")
EOF
	rm -f "$WL_RAW_TMP"
	WL_RAW_TMP=""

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
				if [ -n "$wl_v4_csv" ]; then
					echo "  set wl_src_v4 {"
					echo "    type ipv4_addr"
					echo "    flags interval"
					echo "    auto-merge"
					echo "    elements = { ${wl_v4_csv} }"
					echo "  }"
				fi
				if [ -n "$wl_v6_csv" ]; then
					echo "  set wl_src_v6 {"
					echo "    type ipv6_addr"
					echo "    flags interval"
					echo "    auto-merge"
					echo "    elements = { ${wl_v6_csv} }"
					echo "  }"
				fi
				if [ -n "$wl_mac_csv" ]; then
					echo "  set wl_src_mac {"
					echo "    type ether_addr"
					echo "    elements = { ${wl_mac_csv} }"
					echo "  }"
				fi
				if [ "$force_dns" -eq 1 ]; then
					echo "  chain prerouting_dns {"
					echo "    type nat hook prerouting priority dstnat; policy accept;"
					[ -n "$wl_mac_csv" ] && echo "    ether saddr @wl_src_mac return"
					[ -n "$wl_v4_csv" ] && echo "    ip saddr @wl_src_v4 return"
					[ -n "$wl_v6_csv" ] && echo "    ip6 saddr @wl_src_v6 return"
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
					[ -n "$wl_mac_csv" ] && echo "    ether saddr @wl_src_mac accept"
					[ -n "$wl_v4_csv" ] && echo "    ip saddr @wl_src_v4 accept"
					[ -n "$wl_v6_csv" ] && echo "    ip6 saddr @wl_src_v6 accept"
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
				for mac in $wl_mac_list; do
					"$bin" -t nat -A "$IPT_NAT_CHAIN" -m mac --mac-source "$mac" -j RETURN 2>/dev/null || true
				done
				if [ "$bin" = "iptables" ]; then
					for ip in $wl_v4_list; do
						"$bin" -t nat -A "$IPT_NAT_CHAIN" -s "$ip" -j RETURN
					done
				else
					for ip in $wl_v6_list; do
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
				for mac in $wl_mac_list; do
					"$bin" -t filter -A "$IPT_FWD_CHAIN" -m mac --mac-source "$mac" -j RETURN 2>/dev/null || true
				done
				if [ "$bin" = "iptables" ]; then
					for ip in $wl_v4_list; do
						"$bin" -t filter -A "$IPT_FWD_CHAIN" -s "$ip" -j RETURN
					done
				else
					for ip in $wl_v6_list; do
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

run_locked() {
	mkdir -p /var/lock
	if command -v flock >/dev/null 2>&1; then
		(
			local tries=0
			while ! flock -n 9 2>/dev/null; do
				tries=$((tries + 1))
				[ "$tries" -ge 15 ] && exit 1
				sleep 1
			done
			"$@"
		) 9>"$FW_LOCK_FILE"
		return $?
	fi
	"$@"
}

case "$1" in
	apply) run_locked apply_rules ;;
	clear) run_locked clear_nft; run_locked clear_ipt ;;
	*) echo "Usage: $0 {apply|clear}" >&2; exit 2 ;;
esac
