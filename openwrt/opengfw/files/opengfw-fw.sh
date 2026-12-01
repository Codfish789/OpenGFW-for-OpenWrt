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
		"$bin" -t nat -D PREROUTING -j "$IPT_NAT_CHAIN" 2>/dev/null || true
		"$bin" -t nat -F "$IPT_NAT_CHAIN" 2>/dev/null || true
		"$bin" -t nat -X "$IPT_NAT_CHAIN" 2>/dev/null || true
		"$bin" -t filter -D FORWARD -j "$IPT_FWD_CHAIN" 2>/dev/null || true
		"$bin" -t filter -F "$IPT_FWD_CHAIN" 2>/dev/null || true
		"$bin" -t filter -X "$IPT_FWD_CHAIN" 2>/dev/null || true
	done
}

collect_whitelist_src() {
	local cfg="$1"
	local enabled entry scope raw
	config_get_bool enabled "$cfg" enabled 1
	[ "$enabled" -eq 1 ] || return 0
	config_get entry "$cfg" entry ""
	config_get scope "$cfg" scope "auto"
	raw="$entry"
	case "$raw" in
		src:*) raw="${raw#src:}"; scope="src" ;;
		dst:*|domain:*) return 0 ;;
	esac
	case "$scope" in
		auto|src) ;;
		*) return 0 ;;
	esac
	# Match safe IPv4/CIDR or IPv6/CIDR tokens only.
	case "$raw" in
		*[!0-9a-fA-F.:/]*) return 0 ;;
		*.*)
			if echo "$raw" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$'; then
				WL_SRC_V4="${WL_SRC_V4} ${raw}"
			fi
			;;
		*:*)
			if echo "$raw" | grep -Eq '^[0-9a-fA-F:]+(/[0-9]{1,3})?$'; then
				WL_SRC_V6="${WL_SRC_V6} ${raw}"
			fi
			;;
	esac
}

apply_rules() {
	local mode fw_backend force_dns block_dot block_quic lan_ifaces iface ip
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
	config_foreach collect_whitelist_src whitelist

	# In audit mode, never install blocking/disruptive firewall guard rules (DoT/DoQ or QUIC drops).
	if [ "$mode" = "audit" ]; then
		block_dot=0
		block_quic=0
	fi

	clear_nft
	clear_ipt

	local use_nft=0
	if [ "$fw_backend" = "nftables" ] || { [ "$fw_backend" = "auto" ] && has_nft; }; then
		use_nft=1
	fi

	if [ "$use_nft" -eq 1 ]; then
		if [ "$force_dns" -eq 0 ] && [ "$block_dot" -eq 0 ] && [ "$block_quic" -eq 0 ]; then
			return 0
		fi
		{
			echo "table inet ${TABLE_NAME} {"
			if [ "$force_dns" -eq 1 ]; then
				echo "  chain prerouting_dns {"
				echo "    type nat hook prerouting priority dstnat; policy accept;"
				for iface in $lan_ifaces; do
					case "$iface" in
						*[!a-zA-Z0-9_.-]*) continue ;;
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
		} | nft -f - 2>/dev/null || true
	else
		if [ "$force_dns" -eq 1 ] && command -v iptables >/dev/null 2>&1; then
			iptables -t nat -N "$IPT_NAT_CHAIN" 2>/dev/null || true
			for iface in $lan_ifaces; do
				case "$iface" in
					*[!a-zA-Z0-9_.-]*) continue ;;
				esac
				iptables -t nat -A "$IPT_NAT_CHAIN" -i "$iface" -p udp --dport 53 -j REDIRECT --to-ports 53
				iptables -t nat -A "$IPT_NAT_CHAIN" -i "$iface" -p tcp --dport 53 -j REDIRECT --to-ports 53
			done
			iptables -t nat -I PREROUTING 1 -j "$IPT_NAT_CHAIN"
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
	fi
}

case "$1" in
	apply) apply_rules ;;
	clear) clear_nft; clear_ipt ;;
	*) echo "Usage: $0 {apply|clear}" >&2; exit 2 ;;
esac
