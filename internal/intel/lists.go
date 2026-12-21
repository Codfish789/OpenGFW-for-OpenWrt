// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package intel

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
)

type v4Range struct {
	start uint32
	end   uint32
}

type u128 struct {
	hi uint64
	lo uint64
}

func (a u128) cmp(b u128) int {
	if a.hi < b.hi {
		return -1
	}
	if a.hi > b.hi {
		return 1
	}
	if a.lo < b.lo {
		return -1
	}
	if a.lo > b.lo {
		return 1
	}
	return 0
}

func (a u128) addOne() (u128, bool) {
	if a.lo == ^uint64(0) {
		if a.hi == ^uint64(0) {
			return a, false
		}
		return u128{hi: a.hi + 1, lo: 0}, true
	}
	return u128{hi: a.hi, lo: a.lo + 1}, true
}

type v6Range struct {
	start u128
	end   u128
}

// IPSet matches IPv4/IPv6 addresses against exact IPs and CIDR prefixes with zero
// external dependencies. Once finalized via Finalize (done automatically by NewIPSet
// and LoadIPSetFile), lookups run in O(log N) binary search with zero allocations.
type IPSet struct {
	exact    map[netip.Addr]struct{}
	v4Ranges []v4Range
	v6Ranges []v6Range
	sorted   bool
}

// NewIPSet parses a slice of IP or CIDR strings into a finalized IPSet.
func NewIPSet(entries []string) (*IPSet, error) {
	s := &IPSet{exact: make(map[netip.Addr]struct{})}
	for _, line := range entries {
		if err := s.Add(line); err != nil {
			return nil, err
		}
	}
	s.Finalize()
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
	if err := sc.Err(); err != nil {
		return nil, err
	}
	s.Finalize()
	return s, nil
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
		s.AddPrefix(p)
		return nil
	}
	a, err := netip.ParseAddr(raw)
	if err != nil {
		return fmt.Errorf("invalid IP %q: %w", raw, err)
	}
	if s.exact == nil {
		s.exact = make(map[netip.Addr]struct{})
	}
	s.exact[a.Unmap()] = struct{}{}
	return nil
}

// AddPrefix inserts a validated netip.Prefix directly into the IPSet without string formatting.
func (s *IPSet) AddPrefix(p netip.Prefix) {
	if !p.IsValid() {
		return
	}
	p = p.Masked()
	origAddr := p.Addr()
	bits := p.Bits()
	if origAddr.Is4In6() {
		if bits < 96 {
			return
		}
		bits -= 96
	}
	addr := origAddr.Unmap()
	if addr.Is4() {
		if bits > 32 {
			bits = 32
		}
		b4 := addr.As4()
		start := binary.BigEndian.Uint32(b4[:])
		var mask uint32
		if bits == 0 {
			mask = 0
		} else {
			mask = ^uint32(0) << (32 - bits)
		}
		start &= mask
		end := start | ^mask
		s.v4Ranges = append(s.v4Ranges, v4Range{start: start, end: end})
		s.sorted = false
		return
	}
	if addr.Is6() {
		if bits > 128 {
			bits = 128
		}
		b16 := addr.As16()
		hi := binary.BigEndian.Uint64(b16[0:8])
		lo := binary.BigEndian.Uint64(b16[8:16])
		var maskHi, maskLo uint64
		switch {
		case bits == 0:
			maskHi, maskLo = 0, 0
		case bits <= 64:
			maskHi = ^uint64(0) << (64 - bits)
			maskLo = 0
		default:
			maskHi = ^uint64(0)
			maskLo = ^uint64(0) << (128 - bits)
		}
		start := u128{hi: hi & maskHi, lo: lo & maskLo}
		end := u128{hi: start.hi | ^maskHi, lo: start.lo | ^maskLo}
		s.v6Ranges = append(s.v6Ranges, v6Range{start: start, end: end})
		s.sorted = false
	}
}

// Finalize sorts and merges overlapping or adjacent CIDR ranges so subsequent
// concurrent Contains calls execute in O(log N) binary search without locks.
func (s *IPSet) Finalize() {
	if s == nil {
		return
	}
	if len(s.v4Ranges) > 1 {
		sort.Slice(s.v4Ranges, func(i, j int) bool {
			if s.v4Ranges[i].start != s.v4Ranges[j].start {
				return s.v4Ranges[i].start < s.v4Ranges[j].start
			}
			return s.v4Ranges[i].end < s.v4Ranges[j].end
		})
		merged := s.v4Ranges[:1]
		for _, cur := range s.v4Ranges[1:] {
			last := &merged[len(merged)-1]
			if cur.start <= last.end || (last.end < ^uint32(0) && cur.start == last.end+1) {
				if cur.end > last.end {
					last.end = cur.end
				}
			} else {
				merged = append(merged, cur)
			}
		}
		s.v4Ranges = merged
	}
	if len(s.v6Ranges) > 1 {
		sort.Slice(s.v6Ranges, func(i, j int) bool {
			if c := s.v6Ranges[i].start.cmp(s.v6Ranges[j].start); c != 0 {
				return c < 0
			}
			return s.v6Ranges[i].end.cmp(s.v6Ranges[j].end) < 0
		})
		merged := s.v6Ranges[:1]
		for _, cur := range s.v6Ranges[1:] {
			last := &merged[len(merged)-1]
			nextEnd, ok := last.end.addOne()
			if cur.start.cmp(last.end) <= 0 || (ok && cur.start.cmp(nextEnd) == 0) {
				if cur.end.cmp(last.end) > 0 {
					last.end = cur.end
				}
			} else {
				merged = append(merged, cur)
			}
		}
		s.v6Ranges = merged
	}
	s.sorted = true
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
	if len(s.exact) > 0 {
		if _, found := s.exact[addr]; found {
			return true
		}
	}
	if addr.Is4() {
		if len(s.v4Ranges) == 0 {
			return false
		}
		b4 := addr.As4()
		val := binary.BigEndian.Uint32(b4[:])
		if s.sorted {
			idx := sort.Search(len(s.v4Ranges), func(i int) bool {
				return s.v4Ranges[i].end >= val
			})
			return idx < len(s.v4Ranges) && s.v4Ranges[idx].start <= val
		}
		for _, r := range s.v4Ranges {
			if val >= r.start && val <= r.end {
				return true
			}
		}
		return false
	}
	if len(s.v6Ranges) == 0 {
		return false
	}
	b16 := addr.As16()
	val := u128{
		hi: binary.BigEndian.Uint64(b16[0:8]),
		lo: binary.BigEndian.Uint64(b16[8:16]),
	}
	if s.sorted {
		idx := sort.Search(len(s.v6Ranges), func(i int) bool {
			return s.v6Ranges[i].end.cmp(val) >= 0
		})
		return idx < len(s.v6Ranges) && s.v6Ranges[idx].start.cmp(val) <= 0
	}
	for _, r := range s.v6Ranges {
		if val.cmp(r.start) >= 0 && val.cmp(r.end) <= 0 {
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
