// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package intel

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
)

func TestOfflineIPSetAndDomainTrie(t *testing.T) {
	dir := t.TempDir()
	ipFile := filepath.Join(dir, "ips.txt")
	domFile := filepath.Join(dir, "domains.txt")

	_ = os.WriteFile(ipFile, []byte("# comment\n198.51.100.0/24\n203.0.113.42\n2001:db8::/32\n"), 0o644)
	_ = os.WriteFile(domFile, []byte("# domains\n*.proxy.example\nfull:exact.only.example\n"), 0o644)

	hub := NewHub(config.IntelConfig{
		WarmupGrace: 2 * time.Second,
		IPLists:     map[string]string{"vps": ipFile},
		DomainLists: map[string]string{"divert": domFile},
	}, nil)

	if !hub.InWarmup() {
		t.Fatalf("expected hub.InWarmup() == true immediately after startup")
	}

	// IP/CIDR list checks
	if !hub.IPInList(net.ParseIP("198.51.100.88"), "vps") {
		t.Fatalf("expected CIDR match in vps list")
	}
	if !hub.IPInList(net.ParseIP("203.0.113.42"), "vps") {
		t.Fatalf("expected exact IPv4 match in vps list")
	}
	if !hub.IPInList(net.ParseIP("2001:db8::1"), "vps") {
		t.Fatalf("expected IPv6 CIDR match in vps list")
	}
	if hub.IPInList(net.ParseIP("8.8.8.8"), "vps") {
		t.Fatalf("unexpected match for 8.8.8.8")
	}

	// Domain trie checks
	if !hub.DomainInList("edge.proxy.example", "divert") || !hub.DomainInList("proxy.example", "divert") {
		t.Fatalf("expected wildcard suffix match")
	}
	if !hub.DomainInList("exact.only.example", "divert") {
		t.Fatalf("expected exact full: match")
	}
	if hub.DomainInList("sub.exact.only.example", "divert") {
		t.Fatalf("full: rule must not match subdomains")
	}
	if hub.DomainInList("other.example", "divert") {
		t.Fatalf("unexpected domain match")
	}
}

func TestDualStackMACAccessList(t *testing.T) {
	hub := NewHub(config.IntelConfig{}, nil)
	if err := hub.ReloadAccessLists(
		[]string{"mac:AA:BB:CC:DD:EE:02", "02-11-22-33-44-55", "src:192.168.1.116"},
		[]string{"mac:02:99:88:77:66:55"},
		"", "",
	); err != nil {
		t.Fatalf("ReloadAccessLists failed: %v", err)
	}

	mac1, canon1, ok1 := ParseCanonicalMAC("AA:BB:CC:DD:EE:02")
	if !ok1 || canon1 != "aa:bb:cc:dd:ee:02" {
		t.Fatalf("ParseCanonicalMAC failed: ok=%v canon=%q", ok1, canon1)
	}
	mac2, _, ok2 := ParseCanonicalMAC("02-11-22-33-44-55")
	if !ok2 {
		t.Fatalf("ParseCanonicalMAC hyphen form failed")
	}
	blMAC, _, _ := ParseCanonicalMAC("02:99:88:77:66:55")

	if !hub.IsWhitelistedMAC(mac1) || !hub.IsWhitelistedMAC(mac2) {
		t.Fatalf("expected both explicit mac: and auto-detected MAC to be whitelisted")
	}
	if !hub.IsBlacklistedMAC(blMAC) {
		t.Fatalf("expected blacklisted MAC to match")
	}
	snap := hub.SnapshotWhitelistIPs()
	if len(snap.SrcMACs) != 2 || snap.SrcMACs[0] != "02:11:22:33:44:55" || snap.SrcMACs[1] != "aa:bb:cc:dd:ee:02" {
		t.Fatalf("unexpected SnapshotWhitelistIPs.SrcMACs: %+v", snap.SrcMACs)
	}
	if st := hub.GeoStats(); st.WhitelistMACs != 2 || st.BlacklistMACs != 1 {
		t.Fatalf("unexpected GeoStats MAC counts: %+v", st)
	}

	// Dual-stack SLAAC IPv6 rotation mapped to whitelisted MAC via ObserveIPMAC!
	slaacV6 := net.ParseIP("240e:3b4:1234:5678:a1b2:c3d4:e5f6:1234")
	hub.ObserveIPMAC(slaacV6, mac1, time.Now())
	if !hub.IsWhitelistedIP(slaacV6, net.ParseIP("1.1.1.1")) {
		t.Fatalf("expected rotating SLAAC IPv6 bound to whitelisted MAC to match IsWhitelistedIP")
	}

	// Reject multicast/broadcast and invalid MACs for explicit mac: scope.
	if err := hub.ReloadAccessLists([]string{"mac:ff:ff:ff:ff:ff:ff"}, nil, "", ""); err == nil {
		t.Fatalf("expected broadcast MAC to be rejected")
	}
	if err := hub.ReloadAccessLists([]string{"mac:01:00:5e:00:00:01"}, nil, "", ""); err == nil {
		t.Fatalf("expected multicast MAC to be rejected")
	}
}
