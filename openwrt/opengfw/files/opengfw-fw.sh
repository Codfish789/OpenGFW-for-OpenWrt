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

apply_rules() {
	local fw_backend force_dns block_dot block_quic lan_ifaces iface
	config_load opengfw
	config_get fw_backend main firewall_backend "auto"
	config_get_bool force_dns main force_local_dns 1
	config_get_bool block_dot main block_dot_doq 1
	config_get_bool block_quic main block_quic_fallback 0
	config_get lan_ifaces main lan_interfaces "br-lan"

	clear_nft
	clear_ipt

	local use_nft=0
	if [ "$fw_backend" = "nftables" ] || { [ "$fw_backend" = "auto" ] && has_nft; }; then
		use_nft=1
	fi

	if [ "$use_nft" -eq 1 ]; then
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
