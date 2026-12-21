// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//go:build linux

package routing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
	"github.com/google/nftables"
	"golang.org/x/sys/unix"
)

const (
	pbrNftTable       = "opengfw_pbr"
	pbrIptChain       = "OGFW_PBR"
	pbrSuppressPrio   = 1400
	pbrTargetPrioBase = 1500
)

type linuxBackend struct {
	useNFT     bool
	markMask   uint32
	acceptMark uint32
	dropMark   uint32
	logger     *slog.Logger
	nlMu       sync.Mutex
	nftConn    *nftables.Conn
}

func (b *linuxBackend) UpdateMarkConfig(markMask, acceptMark, dropMark uint32) {
	if markMask != 0 {
		b.markMask = markMask
	}
	if acceptMark != 0 {
		b.acceptMark = acceptMark
	}
	if dropMark != 0 {
		b.dropMark = dropMark
	}
}

func newPlatformBackend(cfg config.RoutingConfig, logger *slog.Logger) Backend {
	useNFT := true
	switch cfg.FirewallBackend {
	case "iptables":
		useNFT = false
	case "nftables":
		useNFT = true
	default:
		if _, err := exec.LookPath("nft"); err != nil {
			useNFT = false
		}
	}
	markMask := cfg.MarkMask
	if markMask == 0 {
		markMask = 0x00FF0000
	}
	acceptMark := cfg.AcceptMark
	if acceptMark == 0 {
		acceptMark = 0x00010000
	}
	dropMark := cfg.DropMark
	if dropMark == 0 {
		dropMark = 0x00020000
	}
	var conn *nftables.Conn
	if useNFT {
		if c, err := nftables.New(); err == nil {
			conn = c
		}
	}
	return &linuxBackend{
		useNFT:     useNFT,
		markMask:   markMask,
		acceptMark: acceptMark,
		dropMark:   dropMark,
		logger:     logger,
		nftConn:    conn,
	}
}

func (b *linuxBackend) Name() string {
	b.nlMu.Lock()
	hasConn := b.nftConn != nil
	b.nlMu.Unlock()
	if b.useNFT && hasConn {
		return "linux-nftables-netlink-pbr"
	}
	if b.useNFT {
		return "linux-nftables-pbr"
	}
	return "linux-iptables-ipset-pbr"
}

// resolveOpenWrtInterface maps OpenWrt logical interface names (e.g. "wan2") to
// their active Linux L3 device (e.g. "eth1" / "pppoe-wan2") and gateway via ubus
// when the interface is not already a direct /sys/class/net device.
func resolveOpenWrtInterface(iface string) (l3Dev string, gw4 string, gw6 string) {
	l3Dev = iface
	if !config.ValidInterfaceName(iface) {
		return iface, "", ""
	}
	if _, err := os.Stat(filepath.Join("/sys/class/net", iface)); err == nil {
		return iface, "", ""
	}
	cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "ubus", "call", "network.interface."+iface, "status").Output()
	if err != nil {
		return iface, "", ""
	}
	var st struct {
		L3Device string `json:"l3_device"`
		Device   string `json:"device"`
		Route    []struct {
			Target  string `json:"target"`
			Mask    int    `json:"mask"`
			Nexthop string `json:"nexthop"`
		} `json:"route"`
	}
	if err := json.Unmarshal(out, &st); err != nil {
		return iface, "", ""
	}
	if st.L3Device != "" && config.ValidInterfaceName(st.L3Device) {
		l3Dev = st.L3Device
	} else if st.Device != "" && config.ValidInterfaceName(st.Device) {
		l3Dev = st.Device
	}
	for _, r := range st.Route {
		if r.Mask != 0 || r.Nexthop == "" {
			continue
		}
		if r.Target == "0.0.0.0" && gw4 == "" && net.ParseIP(r.Nexthop) != nil {
			gw4 = r.Nexthop
		} else if r.Target == "::" && gw6 == "" && net.ParseIP(r.Nexthop) != nil {
			gw6 = r.Nexthop
		}
	}
	return l3Dev, gw4, gw6
}

// resolveGatewayDevice determines the Linux egress device (e.g. "br-lan" for a LAN
// side-router / bypass proxy IP, or "eth1" for a WAN gateway) via `ip route get <gw>`.
func resolveGatewayDevice(gw string, ipv6 bool) string {
	ip := net.ParseIP(strings.TrimSpace(gw))
	if ip == nil {
		return ""
	}
	family := "-4"
	if ipv6 {
		family = "-6"
	}
	cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "ip", family, "route", "get", ip.String()).Output()
	if err != nil {
		return ""
	}
	fields := strings.Fields(string(out))
	for i := 0; i < len(fields)-1; i++ {
		if fields[i] == "dev" && config.ValidInterfaceName(fields[i+1]) {
			return fields[i+1]
		}
	}
	return ""
}

func (b *linuxBackend) EnsureTarget(t protocol.WANTarget, looseRPFilter bool) error {
	var dev, ubusGW4, ubusGW6 string
	if strings.TrimSpace(t.Interface) != "" {
		if !config.ValidInterfaceName(t.Interface) {
			return fmt.Errorf("unsafe interface name %q", t.Interface)
		}
		dev, ubusGW4, ubusGW6 = resolveOpenWrtInterface(t.Interface)
	} else if strings.TrimSpace(t.Gateway) != "" {
		dev = resolveGatewayDevice(t.Gateway, false)
	} else if strings.TrimSpace(t.Gateway6) != "" {
		dev = resolveGatewayDevice(t.Gateway6, true)
	}
	if !config.ValidInterfaceName(dev) {
		return fmt.Errorf("unable to resolve safe egress device for target %q (iface=%q gw=%q)", t.Name, t.Interface, t.Gateway)
	}
	if looseRPFilter {
		b.setLooseRPFilter(dev)
	}
	if strings.TrimSpace(t.Gateway) != "" {
		b.disableSendRedirects(dev)
	}
	if err := b.ensureIPRuleAndTable(t, dev, ubusGW4, ubusGW6); err != nil {
		return err
	}
	if b.useNFT {
		return b.ensureNftSets(t)
	}
	return b.ensureIPSetTarget(t)
}

func (b *linuxBackend) disableSendRedirects(dev string) {
	if !config.ValidInterfaceName(dev) {
		return
	}
	const base = "/proc/sys/net/ipv4/conf"
	devPath := filepath.Clean(filepath.Join(base, dev, "send_redirects"))
	if !strings.HasPrefix(devPath, base+"/") {
		return
	}
	for _, p := range []string{filepath.Join(base, "all", "send_redirects"), devPath} {
		_ = os.WriteFile(p, []byte("0\n"), 0o644)
	}
}

func (b *linuxBackend) setLooseRPFilter(dev string) {
	if !config.ValidInterfaceName(dev) {
		return
	}
	const base = "/proc/sys/net/ipv4/conf"
	devPath := filepath.Clean(filepath.Join(base, dev, "rp_filter"))
	if !strings.HasPrefix(devPath, base+"/") {
		return
	}
	for _, p := range []string{filepath.Join(base, "all", "rp_filter"), devPath} {
		_ = os.WriteFile(p, []byte("2\n"), 0o644)
	}
}

func isL3PointToPointDev(dev string) bool {
	if ifc, err := net.InterfaceByName(dev); err == nil {
		if (ifc.Flags & net.FlagPointToPoint) != 0 {
			return true
		}
	}
	lower := strings.ToLower(dev)
	for _, pfx := range []string{"wg", "tun", "pppoe-", "ppp", "tailscale", "zt"} {
		if strings.HasPrefix(lower, pfx) {
			return true
		}
	}
	return false
}

func (b *linuxBackend) ensureMainSuppressRule() error {
	// Ensure direct connected LAN/subnet routes in the main table (prefixlen > 0) always
	// take precedence over OpenGFW PBR rules (priority 1501..1752), while keeping priority
	// >= 1400 strictly outside mwan3's 1001..1250 rule priority window.
	prioStr := strconv.Itoa(pbrSuppressPrio)
	for _, fam := range []string{"-4", "-6"} {
		_ = runCmd("ip", fam, "rule", "del", "priority", "900", "lookup", "main", "suppress_prefixlength", "0")
		_ = runCmd("ip", fam, "rule", "del", "priority", prioStr, "lookup", "main", "suppress_prefixlength", "0")
	}
	if err := runCmd("ip", "-4", "rule", "add", "priority", prioStr, "lookup", "main", "suppress_prefixlength", "0"); err != nil {
		// BusyBox minimal `ip` omits suppress_prefixlength; warn and rely on RouteFlow private-IP guards + nft local bypass.
		b.logger.Warn("ip -4 suppress_prefixlength unsupported (install ip-full for full LAN bypass rule)", slog.Any("err", err))
		return nil
	}
	_ = runCmd("ip", "-6", "rule", "add", "priority", prioStr, "lookup", "main", "suppress_prefixlength", "0")
	return nil
}

func (b *linuxBackend) ensureIPRuleAndTable(t protocol.WANTarget, dev, ubusGW4, ubusGW6 string) error {
	_ = b.ensureMainSuppressRule()
	fwmarkExpr := fmt.Sprintf("0x%x/0x%x", t.Mark, t.Mask)
	tableStr := strconv.Itoa(t.TableID)
	prioStr := strconv.Itoa(pbrTargetPrioBase + t.TableID)
	isP2P := isL3PointToPointDev(dev)

	gw4 := strings.TrimSpace(t.Gateway)
	if gw4 == "" {
		gw4 = ubusGW4
	}
	if gw4 == "" {
		gw4 = detectInterfaceGateway(dev, false)
	}
	gw6 := strings.TrimSpace(t.Gateway6)
	if gw6 == "" {
		gw6 = ubusGW6
	}
	if gw6 == "" {
		gw6 = detectInterfaceGateway(dev, true)
	}

	v4Installed := false
	_ = runCmd("ip", "-4", "rule", "del", "fwmark", fwmarkExpr, "lookup", tableStr)
	if gw4 != "" || isP2P {
		if err := runCmd("ip", "-4", "rule", "add", "fwmark", fwmarkExpr, "lookup", tableStr, "priority", prioStr); err != nil {
			return fmt.Errorf("ip -4 rule add: %w", err)
		}
		if gw4 != "" {
			if err := runCmd("ip", "-4", "route", "replace", "default", "via", gw4, "dev", dev, "table", tableStr); err != nil {
				if isP2P {
					if err2 := runCmd("ip", "-4", "route", "replace", "default", "dev", dev, "table", tableStr); err2 != nil {
						return fmt.Errorf("ip -4 route replace default dev %s: %w", dev, err2)
					}
				} else {
					_ = runCmd("ip", "-4", "rule", "del", "fwmark", fwmarkExpr, "lookup", tableStr)
					return fmt.Errorf("ip -4 route replace default via %s dev %s: %w", gw4, dev, err)
				}
			}
		} else {
			if err := runCmd("ip", "-4", "route", "replace", "default", "dev", dev, "table", tableStr); err != nil {
				_ = runCmd("ip", "-4", "rule", "del", "fwmark", fwmarkExpr, "lookup", tableStr)
				return fmt.Errorf("ip -4 route replace default dev %s: %w", dev, err)
			}
		}
		v4Installed = true
	} else {
		_ = runCmd("ip", "-4", "route", "flush", "table", tableStr)
	}

	v6Installed := false
	_ = runCmd("ip", "-6", "rule", "del", "fwmark", fwmarkExpr, "lookup", tableStr)
	if gw6 != "" || isP2P {
		if err := runCmd("ip", "-6", "rule", "add", "fwmark", fwmarkExpr, "lookup", tableStr, "priority", prioStr); err == nil {
			if gw6 != "" {
				if err := runCmd("ip", "-6", "route", "replace", "default", "via", gw6, "dev", dev, "table", tableStr); err == nil {
					v6Installed = true
				} else {
					_ = runCmd("ip", "-6", "rule", "del", "fwmark", fwmarkExpr, "lookup", tableStr)
				}
			} else if err := runCmd("ip", "-6", "route", "replace", "default", "dev", dev, "table", tableStr); err == nil {
				v6Installed = true
			} else {
				_ = runCmd("ip", "-6", "rule", "del", "fwmark", fwmarkExpr, "lookup", tableStr)
			}
		}
	} else {
		_ = runCmd("ip", "-6", "route", "flush", "table", tableStr)
	}

	if !v4Installed && !v6Installed {
		return fmt.Errorf("no usable IPv4/IPv6 gateway detected for non-point-to-point target %q (dev=%s)", t.Name, dev)
	}
	return nil
}

func detectInterfaceGateway(dev string, ipv6 bool) string {
	family := "-4"
	if ipv6 {
		family = "-6"
	}
	cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "ip", family, "route", "show", "default", "dev", dev).Output()
	if err != nil {
		return ""
	}
	fields := strings.Fields(string(out))
	for i := 0; i < len(fields)-1; i++ {
		if fields[i] == "via" && net.ParseIP(fields[i+1]) != nil {
			return fields[i+1]
		}
	}
	return ""
}

func nftSetTypes(gran protocol.RouteGranularity) (type4, type6, expr4, expr6 string) {
	switch gran {
	case protocol.GranularityDstEndpoint:
		return "ipv4_addr . inet_service", "ipv6_addr . inet_service",
			"ip daddr . th dport", "ip6 daddr . th dport"
	case protocol.GranularitySrcDstIP:
		return "ipv4_addr . ipv4_addr", "ipv6_addr . ipv6_addr",
			"ip saddr . ip daddr", "ip6 saddr . ip6 daddr"
	default:
		return "ipv4_addr", "ipv6_addr", "ip daddr", "ip6 daddr"
	}
}

func (b *linuxBackend) ensureNftSets(t protocol.WANTarget) error {
	sfx := sanitizeSetSuffix(t.Name)
	set4 := "pbr4_" + sfx
	set6 := "pbr6_" + sfx
	ttlSec := int(t.TTL.Seconds())
	if ttlSec <= 0 {
		ttlSec = 1800
	}
	type4, type6, _, _ := nftSetTypes(t.Granularity)
	// Creates table, sets, and chain idempotently without flushing existing dynamic set entries.
	// Priority mangle + 10 runs AFTER mwan3 (-150), opengfw_dpi (mangle + 2 = -148), and
	// prerouting_post (mangle + 5 = -145), yet still BEFORE Linux L3 routing lookup (priority 0),
	// preventing pre-DPI NFQUEUE bypass.
	script := fmt.Sprintf(`
table inet %s {
  set %s {
    type %s
    size 8192
    flags timeout
    timeout %ds
  }
  set %s {
    type %s
    size 8192
    flags timeout
    timeout %ds
  }
  chain prerouting {
    type filter hook prerouting priority mangle + 10; policy accept;
  }
}
`, pbrNftTable, set4, type4, ttlSec, set6, type6, ttlSec)
	if err := runCmdStdin(script, "nft", "-f", "-"); err != nil {
		// Handle in-place upgrades from legacy priority or changed set granularity (type mismatch).
		_ = runCmd("nft", "flush", "chain", "inet", pbrNftTable, "prerouting")
		_ = runCmd("nft", "delete", "chain", "inet", pbrNftTable, "prerouting")
		_ = runCmd("nft", "delete", "set", "inet", pbrNftTable, set4)
		_ = runCmd("nft", "delete", "set", "inet", pbrNftTable, set6)
		return runCmdStdin(script, "nft", "-f", "-")
	}
	return nil
}

// SyncTargetChain atomically flushes and rebuilds the PBR prerouting ruleset
// from all active targets (eliminating duplicate rules on hotplug/reload while
// preserving active dynamic set elements!).
func (b *linuxBackend) SyncTargetChain(targets []protocol.WANTarget) error {
	if !b.useNFT {
		return b.syncIPTablesTargetChain(targets)
	}
	if len(targets) == 0 {
		if err := runCmd("nft", "flush", "chain", "inet", pbrNftTable, "prerouting"); err != nil && !isNFTNotFoundErr(err) {
			return err
		}
		return nil
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "flush chain inet %s prerouting\n", pbrNftTable)
	fmt.Fprintf(&sb, "table inet %s {\n  chain prerouting {\n", pbrNftTable)
	// Never overwrite a DropMark verdict set by opengfw_dpi!
	fmt.Fprintf(&sb, "    ct mark & 0x%x == 0x%x return\n", b.markMask, b.dropMark)

	// Multi-target gateway anti-loop guard: never re-route packets originating from ANY
	// configured side-router/gateway IP back into PBR.
	gw4Set := make(map[string]struct{})
	gw6Set := make(map[string]struct{})
	var gw4List, gw6List []string
	for _, t := range targets {
		if gw4 := net.ParseIP(strings.TrimSpace(t.Gateway)); gw4 != nil && gw4.To4() != nil {
			s := gw4.To4().String()
			if _, dup := gw4Set[s]; !dup {
				gw4Set[s] = struct{}{}
				gw4List = append(gw4List, s)
			}
		}
		if gw6 := net.ParseIP(strings.TrimSpace(t.Gateway6)); gw6 != nil && gw6.To4() == nil {
			s := gw6.String()
			if _, dup := gw6Set[s]; !dup {
				gw6Set[s] = struct{}{}
				gw6List = append(gw6List, s)
			}
		}
	}
	if len(gw4List) > 0 {
		fmt.Fprintf(&sb, "    ip saddr { %s } return\n", strings.Join(gw4List, ", "))
	}
	if len(gw6List) > 0 {
		fmt.Fprintf(&sb, "    ip6 saddr { %s } return\n", strings.Join(gw6List, ", "))
	}

	for _, t := range targets {
		// Restore target fwmark onto skb meta mark for subsequent packets of DPI-routed flows
		// (essential for UDP/QUIC and non-reset TCP streams whose ct mark was committed by opengfw_dpi).
		fmt.Fprintf(&sb, "    ct mark & 0x%x == 0x%x meta mark set (meta mark & 0x%x) | 0x%x counter return\n",
			t.Mask, t.Mark, ^t.Mask, t.Mark)
	}

	for _, t := range targets {
		sfx := sanitizeSetSuffix(t.Name)
		set4 := "pbr4_" + sfx
		set6 := "pbr6_" + sfx
		_, _, expr4, expr6 := nftSetTypes(t.Granularity)
		// C2 invariant:
		// 1) When ct mark & mask == 0 (pre-DPI SYN / in-inspection packets, or AF_PACKET mode),
		//    set ONLY skb meta mark so packet #1 exits the right WAN while packet #2+ STILL
		//    enters NFQUEUE for full DPI & blacklist enforcement.
		// 2) When ct mark & mask == AcceptMark (DPI already accepted this flow), promote BOTH
		//    meta mark and ct mark to the PBR target mark for zero-copy kernel fast-path.
		fmt.Fprintf(&sb, "    ct mark & 0x%x == 0 %s @%s meta mark set (meta mark & 0x%x) | 0x%x counter return\n",
			t.Mask, expr4, set4, ^t.Mask, t.Mark)
		fmt.Fprintf(&sb, "    ct mark & 0x%x == 0x%x %s @%s meta mark set (meta mark & 0x%x) | 0x%x ct mark set (ct mark & 0x%x) | 0x%x counter return\n",
			t.Mask, b.acceptMark, expr4, set4, ^t.Mask, t.Mark, ^t.Mask, t.Mark)
		fmt.Fprintf(&sb, "    ct mark & 0x%x == 0 %s @%s meta mark set (meta mark & 0x%x) | 0x%x counter return\n",
			t.Mask, expr6, set6, ^t.Mask, t.Mark)
		fmt.Fprintf(&sb, "    ct mark & 0x%x == 0x%x %s @%s meta mark set (meta mark & 0x%x) | 0x%x ct mark set (ct mark & 0x%x) | 0x%x counter return\n",
			t.Mask, b.acceptMark, expr6, set6, ^t.Mask, t.Mark, ^t.Mask, t.Mark)
	}
	sb.WriteString("  }\n}\n")
	return runCmdStdin(sb.String(), "nft", "-f", "-")
}

func (b *linuxBackend) ensureIPSetTarget(t protocol.WANTarget) error {
	sfx := sanitizeSetSuffix(t.Name)
	set4 := "ogfw_pbr4_" + sfx
	ttlSec := strconv.Itoa(int(t.TTL.Seconds()))
	if t.TTL <= 0 {
		ttlSec = "1800"
	}
	setType := "hash:ip"
	switch t.Granularity {
	case protocol.GranularityDstEndpoint:
		setType = "hash:ip,port"
	case protocol.GranularitySrcDstIP:
		setType = "hash:ip,ip"
	}
	if err := runCmd("ipset", "create", set4, setType, "family", "inet", "maxelem", "8192", "timeout", ttlSec, "-exist"); err != nil {
		// Handle granularity change where an existing ipset has a different type.
		_ = runCmd("iptables", "-t", "mangle", "-F", pbrIptChain)
		_ = runCmd("ipset", "destroy", set4)
		return runCmd("ipset", "create", set4, setType, "family", "inet", "maxelem", "8192", "timeout", ttlSec, "-exist")
	}
	return nil
}

func (b *linuxBackend) syncIPTablesTargetChain(targets []protocol.WANTarget) error {
	_ = runCmd("iptables", "-t", "mangle", "-N", pbrIptChain)
	_ = runCmd("iptables", "-t", "mangle", "-F", pbrIptChain)
	if len(targets) == 0 {
		return nil
	}
	// Always place OGFW_PBR at the tail of mangle PREROUTING so it runs strictly AFTER OPENGFW_DPI_POST.
	for runCmd("iptables", "-t", "mangle", "-D", "PREROUTING", "-j", pbrIptChain) == nil {
	}
	if err := runCmd("iptables", "-t", "mangle", "-A", "PREROUTING", "-j", pbrIptChain); err != nil {
		return err
	}
	// Never overwrite a DropMark verdict set by opengfw_dpi.
	dropSpec := fmt.Sprintf("0x%x/0x%x", b.dropMark, b.markMask)
	_ = runCmd("iptables", "-t", "mangle", "-A", pbrIptChain, "-m", "connmark", "--mark", dropSpec, "-j", "RETURN")

	// Multi-target gateway anti-loop guard.
	seenGW4 := make(map[string]struct{})
	for _, t := range targets {
		if gw4 := net.ParseIP(strings.TrimSpace(t.Gateway)); gw4 != nil && gw4.To4() != nil {
			s := gw4.To4().String()
			if _, dup := seenGW4[s]; !dup {
				seenGW4[s] = struct{}{}
				_ = runCmd("iptables", "-t", "mangle", "-A", pbrIptChain, "-s", s, "-j", "RETURN")
			}
		}
	}

	// Restore committed PBR target connmark onto packet skb mark before L3 routing lookup.
	for _, t := range targets {
		markSpec := fmt.Sprintf("0x%x/0x%x", t.Mark, t.Mask)
		_ = runCmd("iptables", "-t", "mangle", "-A", pbrIptChain,
			"-m", "connmark", "--mark", markSpec,
			"-j", "MARK", "--set-xmark", markSpec)
		_ = runCmd("iptables", "-t", "mangle", "-A", pbrIptChain,
			"-m", "connmark", "--mark", markSpec,
			"-j", "RETURN")
	}

	for _, t := range targets {
		sfx := sanitizeSetSuffix(t.Name)
		set4 := "ogfw_pbr4_" + sfx
		matchDir := "dst"
		switch t.Granularity {
		case protocol.GranularityDstEndpoint:
			matchDir = "dst,dst"
		case protocol.GranularitySrcDstIP:
			matchDir = "src,dst"
		}
		markSpec := fmt.Sprintf("0x%x/0x%x", t.Mark, t.Mask)
		zeroSpec := fmt.Sprintf("0x0/0x%x", t.Mask)
		acceptSpec := fmt.Sprintf("0x%x/0x%x", b.acceptMark, t.Mask)
		maskHex := fmt.Sprintf("0x%x", t.Mask)

		// Case 1: ct mark == 0 -> skb mark only (preserve NFQUEUE DPI visibility), then RETURN.
		if err := runCmd("iptables", "-t", "mangle", "-A", pbrIptChain,
			"-m", "connmark", "--mark", zeroSpec,
			"-m", "set", "--match-set", set4, matchDir,
			"-j", "MARK", "--set-xmark", markSpec); err != nil {
			return err
		}
		_ = runCmd("iptables", "-t", "mangle", "-A", pbrIptChain,
			"-m", "connmark", "--mark", zeroSpec,
			"-m", "set", "--match-set", set4, matchDir,
			"-j", "RETURN")
		// Case 2: ct mark == AcceptMark -> set skb mark, save to connmark, then RETURN.
		if err := runCmd("iptables", "-t", "mangle", "-A", pbrIptChain,
			"-m", "connmark", "--mark", acceptSpec,
			"-m", "set", "--match-set", set4, matchDir,
			"-j", "MARK", "--set-xmark", markSpec); err != nil {
			return err
		}
		_ = runCmd("iptables", "-t", "mangle", "-A", pbrIptChain,
			"-m", "connmark", "--mark", acceptSpec,
			"-m", "set", "--match-set", set4, matchDir,
			"-j", "CONNMARK", "--save-mark", "--nfmask", maskHex, "--ctmask", maskHex)
		_ = runCmd("iptables", "-t", "mangle", "-A", pbrIptChain,
			"-m", "mark", "--mark", markSpec,
			"-j", "RETURN")
	}
	return nil
}

// FlushDynamicSets implements DynamicSetFlusher so entering strict audit mode clears all
// dynamic PBR IP/endpoint entries in a single pass without removing configured targets.
func (b *linuxBackend) FlushDynamicSets(targets []protocol.WANTarget) error {
	var errs []string
	for _, t := range targets {
		sfx := sanitizeSetSuffix(t.Name)
		if b.useNFT {
			for _, setName := range []string{"pbr4_" + sfx, "pbr6_" + sfx} {
				if err := runCmd("nft", "flush", "set", "inet", pbrNftTable, setName); err != nil && !isNFTNotFoundErr(err) {
					errs = append(errs, fmt.Sprintf("%s: %v", setName, err))
				}
			}
		} else {
			if err := runCmd("ipset", "flush", "ogfw_pbr4_"+sfx); err != nil {
				errs = append(errs, fmt.Sprintf("ogfw_pbr4_%s: %v", sfx, err))
			}
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("flush dynamic PBR sets failed: %s", strings.Join(errs, "; "))
	}
	return nil
}

func isNFTNotFoundErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "No such file or directory") || strings.Contains(msg, "does not exist")
}

func formatValidatedElement(gran protocol.RouteGranularity, key string, forNFT bool) (elem string, isIPv6 bool, err error) {
	switch gran {
	case protocol.GranularityDstEndpoint:
		host, portStr, splitErr := net.SplitHostPort(key)
		if splitErr != nil {
			return "", false, fmt.Errorf("invalid dst_endpoint key %q: %w", key, splitErr)
		}
		ip := net.ParseIP(host)
		port, pErr := strconv.Atoi(portStr)
		if ip == nil || pErr != nil || port < 1 || port > 65535 {
			return "", false, fmt.Errorf("invalid dst_endpoint key %q", key)
		}
		isIPv6 = ip.To4() == nil
		if forNFT {
			return fmt.Sprintf("%s . %d", ip.String(), port), isIPv6, nil
		}
		return fmt.Sprintf("%s,%d", ip.String(), port), isIPv6, nil

	case protocol.GranularitySrcDstIP:
		srcStr, dstStr, ok := strings.Cut(key, ",")
		if !ok {
			return "", false, fmt.Errorf("invalid src_dst_ip key %q", key)
		}
		srcIP, dstIP := net.ParseIP(strings.TrimSpace(srcStr)), net.ParseIP(strings.TrimSpace(dstStr))
		if srcIP == nil || dstIP == nil {
			return "", false, fmt.Errorf("invalid IP in src_dst_ip key %q", key)
		}
		isIPv6 = dstIP.To4() == nil
		if (srcIP.To4() == nil) != isIPv6 {
			return "", false, fmt.Errorf("mismatched IP families in src_dst_ip key %q", key)
		}
		if forNFT {
			return fmt.Sprintf("%s . %s", srcIP.String(), dstIP.String()), isIPv6, nil
		}
		return fmt.Sprintf("%s,%s", srcIP.String(), dstIP.String()), isIPv6, nil

	default:
		ip := net.ParseIP(strings.TrimSpace(key))
		if ip == nil {
			return "", false, fmt.Errorf("invalid IP key %q", key)
		}
		return ip.String(), ip.To4() == nil, nil
	}
}

func (b *linuxBackend) netlinkMutateSet(setName string, keyBytes []byte, ttl time.Duration, add bool) error {
	b.nlMu.Lock()
	defer b.nlMu.Unlock()

	if b.nftConn == nil {
		c, err := nftables.New()
		if err != nil {
			return fmt.Errorf("netlink nftables connection unavailable: %w", err)
		}
		b.nftConn = c
	}
	tbl := &nftables.Table{Family: nftables.TableFamilyINet, Name: pbrNftTable}
	set, err := b.nftConn.GetSetByName(tbl, setName)
	if err != nil {
		return err
	}
	elem := nftables.SetElement{Key: keyBytes}
	if add {
		elem.Timeout = ttl
		if err := b.nftConn.SetAddElements(set, []nftables.SetElement{elem}); err != nil {
			b.nftConn = nil // Discard tainted batch on error.
			return err
		}
	} else {
		if err := b.nftConn.SetDeleteElements(set, []nftables.SetElement{elem}); err != nil {
			b.nftConn = nil
			return err
		}
	}
	if err := b.nftConn.Flush(); err != nil {
		if !add && errors.Is(err, unix.ENOENT) {
			return nil
		}
		b.nftConn = nil // Reset connection so failed batch messages cannot poison subsequent calls.
		return err
	}
	return nil
}

func (b *linuxBackend) AddDynamicEntry(t protocol.WANTarget, key string, _ bool, ttl time.Duration) error {
	keyBytes, isIPv6, err := EncodeNFTSetKey(t.Granularity, key)
	if err != nil {
		return err
	}
	ttlSec := int(ttl.Seconds())
	if ttlSec <= 0 {
		ttlSec = 1800
		ttl = 30 * time.Minute
	}
	sfx := sanitizeSetSuffix(t.Name)
	if b.useNFT {
		setName := "pbr4_" + sfx
		if isIPv6 {
			setName = "pbr6_" + sfx
		}
		// Fast path: pure Go Netlink syscall (<50us, zero fork/exec, binary safe).
		if err := b.netlinkMutateSet(setName, keyBytes, ttl, true); err == nil {
			return nil
		}
		// Safe fallback to nft CLI if kernel/netlink reports transient error.
		elem, _, fmtErr := formatValidatedElement(t.Granularity, key, true)
		if fmtErr != nil {
			return fmtErr
		}
		return runCmd("nft", "add", "element", "inet", pbrNftTable, setName, fmt.Sprintf("{ %s timeout %ds }", elem, ttlSec))
	}
	if isIPv6 {
		return fmt.Errorf("iptables/ipset PBR backend does not support IPv6 dynamic route %q", key)
	}
	if t.Granularity == protocol.GranularityDstEndpoint {
		// In ipset hash:ip,port, register both TCP and UDP so QUIC/Hysteria2 & TCP both match.
		host, portStr, _ := net.SplitHostPort(key)
		_ = runCmd("ipset", "add", "ogfw_pbr4_"+sfx, fmt.Sprintf("%s,udp:%s", host, portStr), "timeout", strconv.Itoa(ttlSec), "-exist")
		return runCmd("ipset", "add", "ogfw_pbr4_"+sfx, fmt.Sprintf("%s,tcp:%s", host, portStr), "timeout", strconv.Itoa(ttlSec), "-exist")
	}
	elem, _, fmtErr := formatValidatedElement(t.Granularity, key, false)
	if fmtErr != nil {
		return fmtErr
	}
	return runCmd("ipset", "add", "ogfw_pbr4_"+sfx, elem, "timeout", strconv.Itoa(ttlSec), "-exist")
}

func (b *linuxBackend) RemoveDynamicEntry(t protocol.WANTarget, key string, _ bool) error {
	keyBytes, isIPv6, err := EncodeNFTSetKey(t.Granularity, key)
	if err != nil {
		return err
	}
	sfx := sanitizeSetSuffix(t.Name)
	if b.useNFT {
		setName := "pbr4_" + sfx
		if isIPv6 {
			setName = "pbr6_" + sfx
		}
		if err := b.netlinkMutateSet(setName, keyBytes, 0, false); err == nil {
			return nil
		}
		elem, _, fmtErr := formatValidatedElement(t.Granularity, key, true)
		if fmtErr != nil {
			return fmtErr
		}
		if err := runCmd("nft", "delete", "element", "inet", pbrNftTable, setName, fmt.Sprintf("{ %s }", elem)); err != nil && !isNFTNotFoundErr(err) {
			return err
		}
		return nil
	}
	if isIPv6 {
		return nil
	}
	if t.Granularity == protocol.GranularityDstEndpoint {
		host, portStr, _ := net.SplitHostPort(key)
		_ = runCmd("ipset", "del", "ogfw_pbr4_"+sfx, fmt.Sprintf("%s,udp:%s", host, portStr), "-exist")
		return runCmd("ipset", "del", "ogfw_pbr4_"+sfx, fmt.Sprintf("%s,tcp:%s", host, portStr), "-exist")
	}
	elem, _, fmtErr := formatValidatedElement(t.Granularity, key, false)
	if fmtErr != nil {
		return fmtErr
	}
	return runCmd("ipset", "del", "ogfw_pbr4_"+sfx, elem, "-exist")
}

// ReconcileOrphans deletes ONLY kernel ip rules, route tables, and nftables/ipset
// sets that are no longer owned by any active WAN target. When a target is renamed
// while reusing its TableID or Mark, the active table and rule remain untouched.
func (b *linuxBackend) ReconcileOrphans(orphans OrphanedPBRResources) {
	for _, r := range orphans.Rules {
		fwmarkExpr := fmt.Sprintf("0x%x/0x%x", r.Mark, r.Mask)
		tableStr := strconv.Itoa(r.TableID)
		_ = runCmd("ip", "-4", "rule", "del", "fwmark", fwmarkExpr, "lookup", tableStr)
		_ = runCmd("ip", "-6", "rule", "del", "fwmark", fwmarkExpr, "lookup", tableStr)
	}
	for _, tableID := range orphans.TableIDs {
		tableStr := strconv.Itoa(tableID)
		_ = runCmd("ip", "-4", "route", "flush", "table", tableStr)
		_ = runCmd("ip", "-6", "route", "flush", "table", tableStr)
	}
	for _, t := range orphans.SetTargets {
		sfx := sanitizeSetSuffix(t.Name)
		if b.useNFT {
			_ = runCmd("nft", "delete", "set", "inet", pbrNftTable, "pbr4_"+sfx)
			_ = runCmd("nft", "delete", "set", "inet", pbrNftTable, "pbr6_"+sfx)
			continue
		}
		_ = runCmd("ipset", "destroy", "ogfw_pbr4_"+sfx)
	}
}

func (b *linuxBackend) Cleanup(targets []protocol.WANTarget) error {
	if b.useNFT {
		_ = runCmd("nft", "delete", "table", "inet", pbrNftTable)
	} else {
		_ = runCmd("iptables", "-t", "mangle", "-D", "PREROUTING", "-j", pbrIptChain)
		_ = runCmd("iptables", "-t", "mangle", "-F", pbrIptChain)
		_ = runCmd("iptables", "-t", "mangle", "-X", pbrIptChain)
	}
	prioStr := strconv.Itoa(pbrSuppressPrio)
	for _, fam := range []string{"-4", "-6"} {
		_ = runCmd("ip", fam, "rule", "del", "priority", "900", "lookup", "main", "suppress_prefixlength", "0")
		_ = runCmd("ip", fam, "rule", "del", "priority", prioStr, "lookup", "main", "suppress_prefixlength", "0")
	}
	for _, t := range targets {
		fwmarkExpr := fmt.Sprintf("0x%x/0x%x", t.Mark, t.Mask)
		tableStr := strconv.Itoa(t.TableID)
		_ = runCmd("ip", "-4", "rule", "del", "fwmark", fwmarkExpr, "lookup", tableStr)
		_ = runCmd("ip", "-6", "rule", "del", "fwmark", fwmarkExpr, "lookup", tableStr)
		_ = runCmd("ip", "-4", "route", "flush", "table", tableStr)
		_ = runCmd("ip", "-6", "route", "flush", "table", tableStr)
		if !b.useNFT {
			_ = runCmd("ipset", "destroy", "ogfw_pbr4_"+sanitizeSetSuffix(t.Name))
		}
	}
	return nil
}

func runCmd(name string, args ...string) error {
	cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %v failed: %w (%s)", name, args, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func runCmdStdin(stdin string, name string, args ...string) error {
	cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %v failed: %w (%s)", name, args, err, strings.TrimSpace(string(out)))
	}
	return nil
}
