#!/bin/sh
# SPDX-License-Identifier: LicenseRef-MITNC-1.0
# Universal installer for OpenWrt (23.05/24.10/25.12+), iStoreOS, ImmortalWrt, and LEDE.
# Auto-detects distribution, package manager (apk / opkg), firewall (fw4 / fw3), and CPU architecture.

set -eu

BIN_SRC="${1:-./opengfwd}"
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "${SCRIPT_DIR}/../.." && pwd)"

log()  { printf '[opengfw-install] %s\n' "$*"; }
warn() { printf '[opengfw-install] WARN: %s\n' "$*" >&2; }
die()  { printf '[opengfw-install] ERROR: %s\n' "$*" >&2; exit 1; }

# Pure BusyBox POSIX atomic file installer (avoids ETXTBSY when upgrading live binaries).
install_file() {
	local mode="$1"
	local src="$2"
	local dst="$3"
	local dir tmp
	dir="$(dirname "$dst")"
	mkdir -p "$dir"
	tmp="$(mktemp "${dst}.new.XXXXXX")"
	(
		umask 077
		cp -f "$src" "$tmp"
		chmod "$mode" "$tmp"
		mv -f "$tmp" "$dst"
	) || { rm -f "$tmp"; return 1; }
}

[ "$(id -u)" -eq 0 ] || die "must run as root on router"

detect_distro() {
	if [ -f /etc/openwrt_release ]; then
		# shellcheck disable=SC1091
		. /etc/openwrt_release
		printf '%s %s' "${DISTRIB_ID:-OpenWrt}" "${DISTRIB_RELEASE:-unknown}"
	else
		printf 'Unknown Linux'
	fi
}

detect_pkg_mgr() {
	if command -v apk >/dev/null 2>&1; then
		echo "apk"
	elif command -v opkg >/dev/null 2>&1; then
		echo "opkg"
	else
		echo "none"
	fi
}

detect_fw() {
	if command -v nft >/dev/null 2>&1; then
		echo "fw4 (nftables)"
	elif command -v iptables >/dev/null 2>&1; then
		echo "fw3 (iptables)"
	else
		echo "unknown"
	fi
}

install_deps() {
	local mgr="$1"
	local fw="$2"
	local kmods="kmod-nfnetlink-queue kmod-nf-conntrack-netlink"
	if [ "$fw" = "fw4 (nftables)" ]; then
		kmods="$kmods kmod-nft-queue"
	else
		kmods="$kmods iptables-mod-nfqueue ipset"
	fi

	log "Ensuring userspace & optional kernel dependencies via ${mgr}: ip-full ca-bundle ${kmods}"
	case "$mgr" in
		apk)
			apk update >/dev/null 2>&1 || true
			apk add ip-full ca-bundle || warn "Could not install ip-full/ca-bundle automatically."
			# shellcheck disable=SC2086
			apk add $kmods || warn "Some kmod packages could not be installed from remote feed (AF_PACKET + nftables fallback will be used automatically)."
			;;
		opkg)
			opkg update >/dev/null 2>&1 || true
			opkg install ip-full ca-bundle || warn "Could not install ip-full/ca-bundle automatically."
			# shellcheck disable=SC2086
			opkg install $kmods || warn "Some kmod packages could not be installed from remote feed (AF_PACKET + nftables fallback will be used automatically)."
			;;
		*)
			warn "No apk/opkg detected; skipping automatic dependency installation."
			;;
	esac
}

DISTRO="$(detect_distro)"
PKGMGR="$(detect_pkg_mgr)"
FW="$(detect_fw)"
ARCH="$(uname -m)"

log "Detected environment: distro='${DISTRO}', arch='${ARCH}', pkg='${PKGMGR}', firewall='${FW}'"

[ -x "$BIN_SRC" ] || die "opengfwd binary not found or not executable at '${BIN_SRC}'. Usage: $0 /path/to/opengfwd"

install_deps "$PKGMGR" "$FW"

log "Installing opengfwd binary and OpenWrt integration files..."
mkdir -p /usr/bin /etc/config /etc/init.d /etc/hotplug.d/iface /etc/hotplug.d/firewall /usr/libexec/opengfw /etc/opengfw
install_file 0755 "$BIN_SRC" /usr/bin/opengfwd

if [ ! -f /etc/config/opengfw ]; then
	install_file 0600 "${REPO_ROOT}/openwrt/opengfw/files/opengfw.config" /etc/config/opengfw
else
	chmod 0600 /etc/config/opengfw 2>/dev/null || true
	log "Preserving existing /etc/config/opengfw"
fi

if [ ! -f /etc/opengfw/custom-rules.yaml ]; then
	install_file 0644 "${REPO_ROOT}/openwrt/opengfw/files/custom-rules.yaml" /etc/opengfw/custom-rules.yaml
fi

if [ ! -f /etc/opengfw/whitelist.txt ]; then
	install_file 0644 "${REPO_ROOT}/openwrt/opengfw/files/whitelist.txt" /etc/opengfw/whitelist.txt
fi

if [ ! -f /etc/opengfw/blacklist.txt ]; then
	install_file 0644 "${REPO_ROOT}/openwrt/opengfw/files/blacklist.txt" /etc/opengfw/blacklist.txt
fi

install_file 0755 "${REPO_ROOT}/openwrt/opengfw/files/opengfw.init" /etc/init.d/opengfw
install_file 0644 "${REPO_ROOT}/openwrt/opengfw/files/opengfw.hotplug" /etc/hotplug.d/iface/99-opengfw
install_file 0644 "${REPO_ROOT}/openwrt/opengfw/files/opengfw.fw-hotplug" /etc/hotplug.d/firewall/99-opengfw
install_file 0755 "${REPO_ROOT}/openwrt/opengfw/files/opengfw-fw.sh" /usr/libexec/opengfw/fw-helper.sh

if [ -d /www/luci-static/resources/view ] || [ -d /usr/share/luci/menu.d ]; then
	log "Installing LuCI WebUI (OpenWrt / iStoreOS / ImmortalWrt / LEDE compatible)..."
	mkdir -p /www/luci-static/resources/view/opengfw \
		/usr/share/luci/menu.d \
		/usr/share/rpcd/acl.d \
		/usr/libexec/rpcd
	for js in "${REPO_ROOT}/openwrt/luci-app-opengfw/htdocs/luci-static/resources/view/opengfw/"*.js; do
		if [ -f "$js" ]; then
			install_file 0644 "$js" "/www/luci-static/resources/view/opengfw/$(basename "$js")"
		fi
	done
	install_file 0644 "${REPO_ROOT}/openwrt/luci-app-opengfw/root/usr/share/luci/menu.d/luci-app-opengfw.json" \
		/usr/share/luci/menu.d/luci-app-opengfw.json
	install_file 0644 "${REPO_ROOT}/openwrt/luci-app-opengfw/root/usr/share/rpcd/acl.d/luci-app-opengfw.json" \
		/usr/share/rpcd/acl.d/luci-app-opengfw.json
	install_file 0755 "${REPO_ROOT}/openwrt/luci-app-opengfw/root/usr/libexec/rpcd/opengfw" \
		/usr/libexec/rpcd/opengfw
	if [ -f "${REPO_ROOT}/openwrt/luci-app-opengfw/root/usr/share/istore/apps/opengfw.json" ]; then
		install_file 0644 "${REPO_ROOT}/openwrt/luci-app-opengfw/root/usr/share/istore/apps/opengfw.json" \
			/usr/share/istore/apps/opengfw.json
	fi
	for lmo in "${REPO_ROOT}/openwrt/luci-app-opengfw/root/usr/lib/lua/luci/i18n/"*.lmo; do
		if [ -f "$lmo" ]; then
			install_file 0644 "$lmo" "/usr/lib/lua/luci/i18n/$(basename "$lmo")"
		fi
	done
	# Bump package DB mtime so OpenWrt 25.12 LuCI ?v= browser cache-buster invalidates stale JS immediately.
	touch /lib/apk/db/installed 2>/dev/null || touch /usr/lib/opkg/status 2>/dev/null || true
	rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache* 2>/dev/null || true
	/etc/init.d/rpcd restart >/dev/null 2>&1 || true
fi

for mod in nfnetlink nfnetlink_queue nft_queue xt_NFQUEUE nf_conntrack nf_conntrack_netlink nft_connmark xt_connmark; do
	modprobe "$mod" 2>/dev/null || true
done

/etc/init.d/opengfw enable
log "Installation complete! Configure via LuCI (Services -> OpenGFW) or /etc/config/opengfw, then run: /etc/init.d/opengfw start"
