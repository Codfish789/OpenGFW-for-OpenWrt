// SPDX-License-Identifier: GPL-3.0-or-later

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
