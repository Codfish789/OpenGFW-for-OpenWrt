// SPDX-License-Identifier: GPL-3.0-or-later
//go:build linux

package routing

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
	"github.com/google/nftables"
)

const pbrNftTable = "opengfw_pbr"

var safeNameRe = regexp.MustCompile(`[^a-zA-Z0-9_]`)

type linuxBackend struct {
	useNFT  bool
	logger  *slog.Logger
	nlMu    sync.Mutex
	nftConn *nftables.Conn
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
	var conn *nftables.Conn
	if useNFT {
		if c, err := nftables.New(); err == nil {
			conn = c
		}
	}
	return &linuxBackend{useNFT: useNFT, logger: logger, nftConn: conn}
}

func (b *linuxBackend) Name() string {
	if b.useNFT && b.nftConn != nil {
		return "linux-nftables-netlink-pbr"
	}
	if b.useNFT {
		return "linux-nftables-pbr"
	}
	return "linux-iptables-ipset-pbr"
}

func sanitizeSetSuffix(name string) string {
	s := safeNameRe.ReplaceAllString(name, "_")
	if len(s) > 20 {
		s = s[:20]
	}
	return strings.ToLower(s)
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
	out, err := exec.Command("ubus", "call", "network.interface."+iface, "status").Output()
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
	out, err := exec.Command("ip", family, "route", "get", ip.String()).Output()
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

func (b *linuxBackend) ensureMainSuppressRule() {
	// Ensure direct connected LAN/subnet routes in the main table (prefixlen > 0) always
	// take precedence over PBR default routes (priority 1000+), preventing LAN isolation.
	for _, fam := range []string{"-4", "-6"} {
		_ = runCmd("ip", fam, "rule", "del", "priority", "900", "lookup", "main", "suppress_prefixlength", "0")
		_ = runCmd("ip", fam, "rule", "add", "priority", "900", "lookup", "main", "suppress_prefixlength", "0")
	}
}

func (b *linuxBackend) ensureIPRuleAndTable(t protocol.WANTarget, dev, ubusGW4, ubusGW6 string) error {
	b.ensureMainSuppressRule()
	fwmarkExpr := fmt.Sprintf("0x%x/0x%x", t.Mark, t.Mask)
	tableStr := strconv.Itoa(t.TableID)
	prioStr := strconv.Itoa(1000 + t.TableID)

	_ = runCmd("ip", "-4", "rule", "del", "fwmark", fwmarkExpr, "lookup", tableStr)
	if err := runCmd("ip", "-4", "rule", "add", "fwmark", fwmarkExpr, "lookup", tableStr, "priority", prioStr); err != nil {
		return fmt.Errorf("ip -4 rule add: %w", err)
	}

	gw4 := strings.TrimSpace(t.Gateway)
	if gw4 == "" {
		gw4 = ubusGW4
	}
	if gw4 == "" {
		gw4 = detectInterfaceGateway(dev, false)
	}
	if gw4 != "" {
		if err := runCmd("ip", "-4", "route", "replace", "default", "via", gw4, "dev", dev, "table", tableStr); err != nil {
			b.logger.Warn("failed to set IPv4 gateway route; falling back to dev-only route",
				slog.String("target", t.Name), slog.String("dev", dev), slog.String("gw", gw4), slog.Any("err", err))
			_ = runCmd("ip", "-4", "route", "replace", "default", "dev", dev, "table", tableStr)
		}
	} else {
		_ = runCmd("ip", "-4", "route", "replace", "default", "dev", dev, "table", tableStr)
	}

	_ = runCmd("ip", "-6", "rule", "del", "fwmark", fwmarkExpr, "lookup", tableStr)
	if err := runCmd("ip", "-6", "rule", "add", "fwmark", fwmarkExpr, "lookup", tableStr, "priority", prioStr); err == nil {
		gw6 := strings.TrimSpace(t.Gateway6)
		if gw6 == "" {
			gw6 = ubusGW6
		}
		if gw6 == "" {
			gw6 = detectInterfaceGateway(dev, true)
		}
		if gw6 != "" {
			_ = runCmd("ip", "-6", "route", "replace", "default", "via", gw6, "dev", dev, "table", tableStr)
		} else {
			_ = runCmd("ip", "-6", "route", "replace", "default", "dev", dev, "table", tableStr)
		}
	}
	return nil
}

func detectInterfaceGateway(dev string, ipv6 bool) string {
	family := "-4"
	if ipv6 {
		family = "-6"
	}
	out, err := exec.Command("ip", family, "route", "show", "default", "dev", dev).Output()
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
	// Creates table, sets, and chain idempotently without flushing existing dynamic set entries!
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
    type filter hook prerouting priority mangle - 10; policy accept;
  }
}
`, pbrNftTable, set4, type4, ttlSec, set6, type6, ttlSec)
	return runCmdStdin(script, "nft", "-f", "-")
}

// SyncTargetChain atomically flushes and rebuilds the PBR prerouting ruleset
// from all active targets (eliminating duplicate rules on hotplug/reload while
// preserving active dynamic set elements!).
func (b *linuxBackend) SyncTargetChain(targets []protocol.WANTarget) error {
	if !b.useNFT || len(targets) == 0 {
		return nil
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "flush chain inet %s prerouting\n", pbrNftTable)
	fmt.Fprintf(&sb, "table inet %s {\n  chain prerouting {\n", pbrNftTable)
	for _, t := range targets {
		sfx := sanitizeSetSuffix(t.Name)
		set4 := "pbr4_" + sfx
		set6 := "pbr6_" + sfx
		_, _, expr4, expr6 := nftSetTypes(t.Granularity)
		// Loop prevention for LAN side-router / next-hop IP routing: never re-mark
		// packets originating FROM the gateway IP itself as it forwards traffic out to WAN!
		guard4 := ""
		if gw4 := net.ParseIP(strings.TrimSpace(t.Gateway)); gw4 != nil && gw4.To4() != nil {
			guard4 = fmt.Sprintf("ip saddr != %s ", gw4.To4().String())
		}
		guard6 := ""
		if gw6 := net.ParseIP(strings.TrimSpace(t.Gateway6)); gw6 != nil && gw6.To4() == nil {
			guard6 = fmt.Sprintf("ip6 saddr != %s ", gw6.String())
		}
		fmt.Fprintf(&sb, "    %s%s @%s meta mark set (meta mark & 0x%x) | 0x%x ct mark set (ct mark & 0x%x) | 0x%x counter\n",
			guard4, expr4, set4, ^t.Mask, t.Mark, ^t.Mask, t.Mark)
		fmt.Fprintf(&sb, "    %s%s @%s meta mark set (meta mark & 0x%x) | 0x%x ct mark set (ct mark & 0x%x) | 0x%x counter\n",
			guard6, expr6, set6, ^t.Mask, t.Mark, ^t.Mask, t.Mark)
	}
	sb.WriteString("  }\n}\n")
	return runCmdStdin(sb.String(), "nft", "-f", "-")
}

func (b *linuxBackend) ensureIPSetTarget(t protocol.WANTarget) error {
	sfx := sanitizeSetSuffix(t.Name)
	set4 := "ogfw_pbr4_" + sfx
	ttlSec := strconv.Itoa(int(t.TTL.Seconds()))
	setType := "hash:ip"
	matchDir := "dst"
	switch t.Granularity {
	case protocol.GranularityDstEndpoint:
		setType = "hash:ip,port"
		matchDir = "dst,dst"
	case protocol.GranularitySrcDstIP:
		setType = "hash:ip,ip"
		matchDir = "src,dst"
	}
	_ = runCmd("ipset", "create", set4, setType, "family", "inet", "maxelem", "8192", "timeout", ttlSec, "-exist")
	markSpec := fmt.Sprintf("0x%x/0x%x", t.Mark, t.Mask)
	// Anti-loop guard for LAN side-router / next-hop gateway IP targets (mirrors nftables guard).
	baseMatch := []string{}
	if gw4 := net.ParseIP(strings.TrimSpace(t.Gateway)); gw4 != nil && gw4.To4() != nil {
		baseMatch = append(baseMatch, "!", "-s", gw4.To4().String())
	}
	baseMatch = append(baseMatch, "-m", "set", "--match-set", set4, matchDir)
	markCheck := append([]string{"-t", "mangle", "-C", "PREROUTING"}, baseMatch...)
	markCheck = append(markCheck, "-j", "MARK", "--set-xmark", markSpec)
	markAdd := append([]string{"-t", "mangle", "-A", "PREROUTING"}, baseMatch...)
	markAdd = append(markAdd, "-j", "MARK", "--set-xmark", markSpec)
	if runCmd("iptables", markCheck...) != nil {
		if err := runCmd("iptables", markAdd...); err != nil {
			return err
		}
	}
	maskHex := fmt.Sprintf("0x%x", t.Mask)
	cmCheck := append([]string{"-t", "mangle", "-C", "PREROUTING"}, baseMatch...)
	cmCheck = append(cmCheck, "-j", "CONNMARK", "--save-mark", "--nfmask", maskHex, "--ctmask", maskHex)
	cmAdd := append([]string{"-t", "mangle", "-A", "PREROUTING"}, baseMatch...)
	cmAdd = append(cmAdd, "-j", "CONNMARK", "--save-mark", "--nfmask", maskHex, "--ctmask", maskHex)
	if runCmd("iptables", cmCheck...) != nil {
		_ = runCmd("iptables", cmAdd...)
	}
	return nil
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
		return nil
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
		return runCmd("nft", "delete", "element", "inet", pbrNftTable, setName, fmt.Sprintf("{ %s }", elem))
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

// RemoveStaleTargets cleans up ip rules and iptables/ipset references left behind
// when a WAN routing target is deleted during live configuration hot-reload.
func (b *linuxBackend) RemoveStaleTargets(removed []protocol.WANTarget) {
	for _, t := range removed {
		fwmarkExpr := fmt.Sprintf("0x%x/0x%x", t.Mark, t.Mask)
		tableStr := strconv.Itoa(t.TableID)
		_ = runCmd("ip", "-4", "rule", "del", "fwmark", fwmarkExpr, "lookup", tableStr)
		_ = runCmd("ip", "-6", "rule", "del", "fwmark", fwmarkExpr, "lookup", tableStr)
		_ = runCmd("ip", "-4", "route", "flush", "table", tableStr)
		_ = runCmd("ip", "-6", "route", "flush", "table", tableStr)
	}
}

func (b *linuxBackend) Cleanup(targets []protocol.WANTarget) error {
	if b.useNFT {
		_ = runCmd("nft", "delete", "table", "inet", pbrNftTable)
	}
	for _, fam := range []string{"-4", "-6"} {
		_ = runCmd("ip", fam, "rule", "del", "priority", "900", "lookup", "main", "suppress_prefixlength", "0")
	}
	for _, t := range targets {
		fwmarkExpr := fmt.Sprintf("0x%x/0x%x", t.Mark, t.Mask)
		tableStr := strconv.Itoa(t.TableID)
		_ = runCmd("ip", "-4", "rule", "del", "fwmark", fwmarkExpr, "lookup", tableStr)
		_ = runCmd("ip", "-6", "rule", "del", "fwmark", fwmarkExpr, "lookup", tableStr)
		if !b.useNFT {
			sfx := sanitizeSetSuffix(t.Name)
			set4 := "ogfw_pbr4_" + sfx
			markSpec := fmt.Sprintf("0x%x/0x%x", t.Mark, t.Mask)
			maskHex := fmt.Sprintf("0x%x", t.Mask)
			matchDir := "dst"
			if t.Granularity == protocol.GranularityDstEndpoint {
				matchDir = "dst,dst"
			} else if t.Granularity == protocol.GranularitySrcDstIP {
				matchDir = "src,dst"
			}
			baseMatch := []string{}
			if gw4 := net.ParseIP(strings.TrimSpace(t.Gateway)); gw4 != nil && gw4.To4() != nil {
				baseMatch = append(baseMatch, "!", "-s", gw4.To4().String())
			}
			baseMatch = append(baseMatch, "-m", "set", "--match-set", set4, matchDir)
			markDel := append([]string{"-t", "mangle", "-D", "PREROUTING"}, baseMatch...)
			markDel = append(markDel, "-j", "MARK", "--set-xmark", markSpec)
			cmDel := append([]string{"-t", "mangle", "-D", "PREROUTING"}, baseMatch...)
			cmDel = append(cmDel, "-j", "CONNMARK", "--save-mark", "--nfmask", maskHex, "--ctmask", maskHex)
			_ = runCmd("iptables", markDel...)
			_ = runCmd("iptables", cmDel...)
			_ = runCmd("ipset", "destroy", set4)
		}
	}
	return nil
}

func runCmd(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %v failed: %w (%s)", name, args, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func runCmdStdin(stdin string, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %v failed: %w (%s)", name, args, err, strings.TrimSpace(string(out)))
	}
	return nil
}
