// SPDX-License-Identifier: GPL-3.0-or-later
//go:build linux

package routing

import (
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

const pbrNftTable = "opengfw_pbr"

var safeNameRe = regexp.MustCompile(`[^a-zA-Z0-9_]`)

type linuxBackend struct {
	useNFT bool
	logger *slog.Logger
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
	return &linuxBackend{useNFT: useNFT, logger: logger}
}

func (b *linuxBackend) Name() string {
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

func (b *linuxBackend) EnsureTarget(t protocol.WANTarget, looseRPFilter bool) error {
	if looseRPFilter {
		b.setLooseRPFilter(t.Interface)
	}
	if err := b.ensureIPRuleAndTable(t); err != nil {
		return err
	}
	if b.useNFT {
		return b.ensureNftTarget(t)
	}
	return b.ensureIPSetTarget(t)
}

func (b *linuxBackend) setLooseRPFilter(iface string) {
	// Multi-WAN policy routing requires loose reverse path filtering (2) so
	// replies arriving on the alternate WAN interface are accepted by the kernel.
	for _, p := range []string{
		"/proc/sys/net/ipv4/conf/all/rp_filter",
		filepath.Join("/proc/sys/net/ipv4/conf", iface, "rp_filter"),
	} {
		_ = os.WriteFile(p, []byte("2\n"), 0o644)
	}
}

func (b *linuxBackend) ensureIPRuleAndTable(t protocol.WANTarget) error {
	fwmarkExpr := fmt.Sprintf("0x%x/0x%x", t.Mark, t.Mask)
	tableStr := strconv.Itoa(t.TableID)
	prioStr := strconv.Itoa(1000 + t.TableID)

	// IPv4 policy rule (idempotent delete-then-add)
	_ = runCmd("ip", "-4", "rule", "del", "fwmark", fwmarkExpr, "lookup", tableStr)
	if err := runCmd("ip", "-4", "rule", "add", "fwmark", fwmarkExpr, "lookup", tableStr, "priority", prioStr); err != nil {
		return fmt.Errorf("ip -4 rule add: %w", err)
	}

	// Populate IPv4 default route in target table
	gw4 := strings.TrimSpace(t.Gateway)
	if gw4 == "" {
		gw4 = detectInterfaceGateway(t.Interface, false)
	}
	if gw4 != "" {
		if err := runCmd("ip", "-4", "route", "replace", "default", "via", gw4, "dev", t.Interface, "table", tableStr); err != nil {
			b.logger.Warn("failed to set IPv4 gateway route; falling back to dev-only route",
				slog.String("target", t.Name), slog.String("gw", gw4), slog.Any("err", err))
			_ = runCmd("ip", "-4", "route", "replace", "default", "dev", t.Interface, "table", tableStr)
		}
	} else {
		// Point-to-point / WireGuard / PPPoE / tunnel interfaces work with dev-only default route
		_ = runCmd("ip", "-4", "route", "replace", "default", "dev", t.Interface, "table", tableStr)
	}

	// IPv6 policy rule (best-effort; routers without IPv6 won't fail startup)
	_ = runCmd("ip", "-6", "rule", "del", "fwmark", fwmarkExpr, "lookup", tableStr)
	if err := runCmd("ip", "-6", "rule", "add", "fwmark", fwmarkExpr, "lookup", tableStr, "priority", prioStr); err == nil {
		gw6 := strings.TrimSpace(t.Gateway6)
		if gw6 == "" {
			gw6 = detectInterfaceGateway(t.Interface, true)
		}
		if gw6 != "" {
			_ = runCmd("ip", "-6", "route", "replace", "default", "via", gw6, "dev", t.Interface, "table", tableStr)
		} else {
			_ = runCmd("ip", "-6", "route", "replace", "default", "dev", t.Interface, "table", tableStr)
		}
	}
	return nil
}

func detectInterfaceGateway(iface string, ipv6 bool) string {
	family := "-4"
	if ipv6 {
		family = "-6"
	}
	out, err := exec.Command("ip", family, "route", "show", "default", "dev", iface).Output()
	if err != nil {
		return ""
	}
	fields := strings.Fields(string(out))
	for i := 0; i < len(fields)-1; i++ {
		if fields[i] == "via" {
			return fields[i+1]
		}
	}
	return ""
}

func (b *linuxBackend) ensureNftTarget(t protocol.WANTarget) error {
	sfx := sanitizeSetSuffix(t.Name)
	set4 := "pbr4_" + sfx
	set6 := "pbr6_" + sfx
	ttlSec := int(t.TTL.Seconds())
	if ttlSec <= 0 {
		ttlSec = 1800
	}

	script := fmt.Sprintf(`
table inet %s {
  set %s {
    type ipv4_addr
    flags timeout
    timeout %ds
  }
  set %s {
    type ipv6_addr
    flags timeout
    timeout %ds
  }
  chain prerouting {
    type filter hook prerouting priority mangle - 10; policy accept;
    ip daddr @%s meta mark set (meta mark & 0x%x) | 0x%x ct mark set (ct mark & 0x%x) | 0x%x counter
    ip6 daddr @%s meta mark set (meta mark & 0x%x) | 0x%x ct mark set (ct mark & 0x%x) | 0x%x counter
  }
}
`, pbrNftTable,
		set4, ttlSec,
		set6, ttlSec,
		set4, ^t.Mask, t.Mark, ^t.Mask, t.Mark,
		set6, ^t.Mask, t.Mark, ^t.Mask, t.Mark,
	)
	return runCmdStdin(script, "nft", "-f", "-")
}

func (b *linuxBackend) ensureIPSetTarget(t protocol.WANTarget) error {
	sfx := sanitizeSetSuffix(t.Name)
	set4 := "ogfw_pbr4_" + sfx
	ttlSec := strconv.Itoa(int(t.TTL.Seconds()))
	_ = runCmd("ipset", "create", set4, "hash:ip", "family", "inet", "timeout", ttlSec, "-exist")
	markSpec := fmt.Sprintf("0x%x/0x%x", t.Mark, t.Mask)
	// Ensure mangle PREROUTING mark rule exists (idempotent check)
	if runCmd("iptables", "-t", "mangle", "-C", "PREROUTING", "-m", "set", "--match-set", set4, "dst", "-j", "MARK", "--set-xmark", markSpec) != nil {
		if err := runCmd("iptables", "-t", "mangle", "-A", "PREROUTING", "-m", "set", "--match-set", set4, "dst", "-j", "MARK", "--set-xmark", markSpec); err != nil {
			return err
		}
	}
	if runCmd("iptables", "-t", "mangle", "-C", "PREROUTING", "-m", "set", "--match-set", set4, "dst", "-j", "CONNMARK", "--save-mark", "--nfmask", fmt.Sprintf("0x%x", t.Mask), "--ctmask", fmt.Sprintf("0x%x", t.Mask)) != nil {
		_ = runCmd("iptables", "-t", "mangle", "-A", "PREROUTING", "-m", "set", "--match-set", set4, "dst", "-j", "CONNMARK", "--save-mark", "--nfmask", fmt.Sprintf("0x%x", t.Mask), "--ctmask", fmt.Sprintf("0x%x", t.Mask))
	}
	return nil
}

func (b *linuxBackend) AddDynamicEntry(t protocol.WANTarget, key string, isIPv6 bool, ttl time.Duration) error {
	ipOnly := extractIPFromKey(key)
	if ipOnly == "" {
		return fmt.Errorf("invalid route key %q", key)
	}
	ttlSec := int(ttl.Seconds())
	if ttlSec <= 0 {
		ttlSec = 1800
	}
	sfx := sanitizeSetSuffix(t.Name)
	if b.useNFT {
		setName := "pbr4_" + sfx
		if isIPv6 {
			setName = "pbr6_" + sfx
		}
		elem := fmt.Sprintf("{ %s timeout %ds }", ipOnly, ttlSec)
		return runCmd("nft", "add", "element", "inet", pbrNftTable, setName, elem)
	}
	if isIPv6 {
		return nil // ipset v4 path
	}
	set4 := "ogfw_pbr4_" + sfx
	return runCmd("ipset", "add", set4, ipOnly, "timeout", strconv.Itoa(ttlSec), "-exist")
}

func (b *linuxBackend) RemoveDynamicEntry(t protocol.WANTarget, key string, isIPv6 bool) error {
	ipOnly := extractIPFromKey(key)
	sfx := sanitizeSetSuffix(t.Name)
	if b.useNFT {
		setName := "pbr4_" + sfx
		if isIPv6 {
			setName = "pbr6_" + sfx
		}
		return runCmd("nft", "delete", "element", "inet", pbrNftTable, setName, fmt.Sprintf("{ %s }", ipOnly))
	}
	set4 := "ogfw_pbr4_" + sfx
	return runCmd("ipset", "del", set4, ipOnly, "-exist")
}

func (b *linuxBackend) Cleanup(targets []protocol.WANTarget) error {
	if b.useNFT {
		_ = runCmd("nft", "delete", "table", "inet", pbrNftTable)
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
			_ = runCmd("iptables", "-t", "mangle", "-D", "PREROUTING", "-m", "set", "--match-set", set4, "dst", "-j", "MARK", "--set-xmark", markSpec)
			_ = runCmd("ipset", "destroy", set4)
		}
	}
	return nil
}

func extractIPFromKey(key string) string {
	// Handles "ip", "[ipv6]:port", "ip:port", and "src,dst".
	if idx := strings.LastIndex(key, ","); idx >= 0 {
		key = key[idx+1:]
	}
	if strings.HasPrefix(key, "[") {
		if end := strings.Index(key, "]"); end > 1 {
			return key[1:end]
		}
	}
	if strings.Count(key, ":") == 1 {
		return key[:strings.Index(key, ":")]
	}
	return key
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
