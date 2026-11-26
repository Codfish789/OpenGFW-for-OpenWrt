// SPDX-License-Identifier: GPL-3.0-or-later

package intel

import (
	"bufio"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
)

// IPSet matches IPv4/IPv6 addresses against exact IPs and CIDR prefixes with zero external dependencies.
type IPSet struct {
	exact    map[netip.Addr]struct{}
	prefixes []netip.Prefix
}

// NewIPSet parses a slice of IP or CIDR strings into an IPSet.
func NewIPSet(entries []string) (*IPSet, error) {
	s := &IPSet{exact: make(map[netip.Addr]struct{})}
	for _, line := range entries {
		if err := s.Add(line); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// LoadIPSetFile reads a newline-delimited IP/CIDR list file (ignoring `#` comments).
func LoadIPSetFile(path string) (*IPSet, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	s := &IPSet{exact: make(map[netip.Addr]struct{})}
	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := stripComment(sc.Text())
		if line == "" {
			continue
		}
		if err := s.Add(line); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, lineNo, err)
		}
	}
	return s, sc.Err()
}

// Add inserts a single IP address or CIDR block.
func (s *IPSet) Add(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if strings.Contains(raw, "/") {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return fmt.Errorf("invalid CIDR %q: %w", raw, err)
		}
		s.prefixes = append(s.prefixes, p.Masked())
		return nil
	}
	a, err := netip.ParseAddr(raw)
	if err != nil {
		return fmt.Errorf("invalid IP %q: %w", raw, err)
	}
	s.exact[a.Unmap()] = struct{}{}
	return nil
}

// Contains reports whether ip is covered by any exact IP or CIDR in the set.
func (s *IPSet) Contains(ip net.IP) bool {
	if s == nil || ip == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if _, found := s.exact[addr]; found {
		return true
	}
	for _, p := range s.prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// DomainTrie matches hostnames against exact domains and wildcard/suffix rules
// in O(label_count) time with compact router-friendly memory usage.
type DomainTrie struct {
	root *trieNode
}

type trieNode struct {
	children map[string]*trieNode
	exact    bool
	suffix   bool // matches this label and all subdomains
}

// NewDomainTrie builds a suffix trie from domain patterns (e.g. "example.com" or "*.example.com" or "full:exact.example").
func NewDomainTrie(patterns []string) *DomainTrie {
	t := &DomainTrie{root: &trieNode{}}
	for _, p := range patterns {
		t.Add(p)
	}
	return t
}

// LoadDomainTrieFile reads a newline-delimited domain list file (ignoring `#` comments).
func LoadDomainTrieFile(path string) (*DomainTrie, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	t := &DomainTrie{root: &trieNode{}}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := stripComment(sc.Text())
		if line == "" {
			continue
		}
		t.Add(line)
	}
	return t, sc.Err()
}

// Add inserts a domain rule. Patterns prefixed with "full:" match exact hostnames only;
// "*.example.com" or bare "example.com" match the domain and all subdomains.
func (t *DomainTrie) Add(pattern string) {
	p := strings.ToLower(strings.TrimSpace(pattern))
	if p == "" {
		return
	}
	exactOnly := false
	if strings.HasPrefix(p, "full:") {
		exactOnly = true
		p = strings.TrimPrefix(p, "full:")
	} else {
		p = strings.TrimPrefix(p, "*.")
		p = strings.TrimPrefix(p, ".")
	}
	p = strings.TrimSuffix(p, ".")
	if p == "" {
		return
	}

	labels := strings.Split(p, ".")
	cur := t.root
	for i := len(labels) - 1; i >= 0; i-- {
		lbl := labels[i]
		if cur.children == nil {
			cur.children = make(map[string]*trieNode, 2)
		}
		next, ok := cur.children[lbl]
		if !ok {
			next = &trieNode{}
			cur.children[lbl] = next
		}
		cur = next
	}
	if exactOnly {
		cur.exact = true
	} else {
		cur.suffix = true
	}
}

// Matches reports whether host matches any exact or suffix rule in the trie.
func (t *DomainTrie) Matches(host string) bool {
	if t == nil || t.root == nil {
		return false
	}
	h := normalizeDomain(host)
	if h == "" {
		return false
	}
	labels := strings.Split(h, ".")
	cur := t.root
	for i := len(labels) - 1; i >= 0; i-- {
		if cur.suffix {
			return true
		}
		if cur.children == nil {
			return false
		}
		next, ok := cur.children[labels[i]]
		if !ok {
			return false
		}
		cur = next
	}
	return cur.exact || cur.suffix
}

func stripComment(line string) string {
	if idx := strings.IndexByte(line, '#'); idx >= 0 {
		line = line[:idx]
	}
	return strings.TrimSpace(line)
}
