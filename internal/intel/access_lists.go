// SPDX-License-Identifier: GPL-3.0-or-later

package intel

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"

	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
)

// accessList holds compiled fast-lookup IP/CIDR sets (directional or bidirectional)
// and a suffix domain trie for a global whitelist or blacklist.
type accessList struct {
	srcIPs      *IPSet
	dstIPs      *IPSet
	allIPs      *IPSet
	domains     *DomainTrie
	ipCount     int
	domainCount int
}

func newEmptyAccessList() *accessList {
	return &accessList{
		srcIPs:  &IPSet{exact: make(map[netip.Addr]struct{})},
		dstIPs:  &IPSet{exact: make(map[netip.Addr]struct{})},
		allIPs:  &IPSet{exact: make(map[netip.Addr]struct{})},
		domains: NewDomainTrie(nil),
	}
}

func compileAccessList(inline []string, filePath string) (*accessList, error) {
	al := newEmptyAccessList()

	addOne := func(raw string) error {
		entry := stripComment(raw)
		if entry == "" {
			return nil
		}
		scope := "auto"
		lower := strings.ToLower(entry)
		switch {
		case strings.HasPrefix(lower, "src:"):
			scope = "src"
			entry = strings.TrimSpace(entry[4:])
		case strings.HasPrefix(lower, "dst:"):
			scope = "dst"
			entry = strings.TrimSpace(entry[4:])
		case strings.HasPrefix(lower, "domain:"):
			scope = "domain"
			entry = strings.TrimSpace(entry[7:])
		}
		if entry == "" {
			return nil
		}

		if scope == "domain" {
			al.domains.Add(entry)
			al.domainCount++
			return nil
		}

		// Auto-detect IP or CIDR (IPv4 or IPv6).
		isIP := false
		if strings.Contains(entry, "/") {
			if _, err := netip.ParsePrefix(entry); err == nil {
				isIP = true
			}
		} else if _, err := netip.ParseAddr(entry); err == nil {
			isIP = true
		}

		if isIP {
			if err := al.allIPs.Add(entry); err != nil {
				return err
			}
			switch scope {
			case "src":
				_ = al.srcIPs.Add(entry)
			case "dst":
				_ = al.dstIPs.Add(entry)
			default:
				_ = al.srcIPs.Add(entry)
				_ = al.dstIPs.Add(entry)
			}
			al.ipCount++
			return nil
		}

		if scope == "src" || scope == "dst" {
			return fmt.Errorf("invalid IP/CIDR entry %q for scope %s", entry, scope)
		}
		al.domains.Add(entry)
		al.domainCount++
		return nil
	}

	for _, e := range inline {
		if err := addOne(e); err != nil {
			return nil, err
		}
	}

	if p := strings.TrimSpace(filePath); p != "" {
		f, err := os.Open(p)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("open access list %q: %w", p, err)
			}
		} else {
			defer f.Close()
			sc := bufio.NewScanner(f)
			lineNo := 0
			for sc.Scan() {
				lineNo++
				if err := addOne(sc.Text()); err != nil {
					return nil, fmt.Errorf("%s:%d: %w", p, lineNo, err)
				}
			}
			if err := sc.Err(); err != nil {
				return nil, err
			}
		}
	}

	al.srcIPs.Finalize()
	al.dstIPs.Finalize()
	al.allIPs.Finalize()
	return al, nil
}

func (al *accessList) matchesIP(srcIP, dstIP net.IP) bool {
	if al == nil || al.ipCount == 0 {
		return false
	}
	if srcIP != nil && al.srcIPs.Contains(srcIP) {
		return true
	}
	if dstIP != nil && al.dstIPs.Contains(dstIP) {
		return true
	}
	return false
}

func (al *accessList) matchesDomain(dom string) bool {
	if al == nil || al.domainCount == 0 || dom == "" {
		return false
	}
	return al.domains.Matches(dom)
}

// ReloadAccessLists atomically reloads global whitelist and blacklist entries from
// inline configuration and optional mixed IP/CIDR/domain files.
func (h *Hub) ReloadAccessLists(whitelistEntries, blacklistEntries []string, whitelistFile, blacklistFile string) error {
	wl, err := compileAccessList(whitelistEntries, whitelistFile)
	if err != nil {
		return fmt.Errorf("compile whitelist: %w", err)
	}
	bl, err := compileAccessList(blacklistEntries, blacklistFile)
	if err != nil {
		return fmt.Errorf("compile blacklist: %w", err)
	}
	h.listMu.Lock()
	h.whitelist = wl
	h.blacklist = bl
	h.listMu.Unlock()
	return nil
}

// IsWhitelistedIP reports whether srcIP or dstIP matches the static or Layer-3 runtime whitelist.
func (h *Hub) IsWhitelistedIP(srcIP, dstIP net.IP) bool {
	h.listMu.RLock()
	wl := h.whitelist
	h.listMu.RUnlock()
	if wl.matchesIP(srcIP, dstIP) {
		return true
	}
	return h.matchesAutoAccessList("whitelist", srcIP, dstIP)
}

// IsWhitelistedDomain reports whether domain matches the global whitelist.
func (h *Hub) IsWhitelistedDomain(domain string) bool {
	h.listMu.RLock()
	wl := h.whitelist
	h.listMu.RUnlock()
	return wl.matchesDomain(domain)
}

// IsBlacklistedIP reports whether srcIP or dstIP matches the static or Layer-3 runtime blacklist.
func (h *Hub) IsBlacklistedIP(srcIP, dstIP net.IP) bool {
	h.listMu.RLock()
	bl := h.blacklist
	h.listMu.RUnlock()
	if bl.matchesIP(srcIP, dstIP) {
		return true
	}
	return h.matchesAutoAccessList("blacklist", srcIP, dstIP)
}

// IsBlacklistedDomain reports whether domain matches the global persistent blacklist.
func (h *Hub) IsBlacklistedDomain(domain string) bool {
	h.listMu.RLock()
	bl := h.blacklist
	h.listMu.RUnlock()
	return bl.matchesDomain(domain)
}

const maxAutoListEntries = 4096

func autoEntryExpired(e pkgintel.AutoListEntry, now time.Time) bool {
	return !e.ExpiresAt.IsZero() && now.After(e.ExpiresAt)
}

func (h *Hub) matchesAutoAccessList(kind string, srcIP, dstIP net.IP) bool {
	now := time.Now()
	h.autoListMu.RLock()
	m := h.autoWhitelist
	if kind == "blacklist" {
		m = h.autoBlacklist
	}
	if len(m) == 0 {
		h.autoListMu.RUnlock()
		return false
	}
	matched := false
	if srcIP != nil {
		if e, ok := m["src:"+srcIP.String()]; ok && !autoEntryExpired(e, now) {
			matched = true
		}
	}
	if !matched && dstIP != nil {
		if e, ok := m["dst:"+dstIP.String()]; ok && !autoEntryExpired(e, now) {
			matched = true
		}
	}
	h.autoListMu.RUnlock()
	return matched
}

// AddAutoAccessIP inserts a bounded runtime IP entry into Layer-0 whitelist or blacklist
// triggered by a Layer-3 rule (zero flash wear). Safety guards:
//   - Never auto-blacklists a private/LAN destination IP (prevents LAN lockout).
//   - Never auto-blacklists an IP already present in the Layer-0 whitelist.
func (h *Hub) AddAutoAccessIP(kind, scope string, ip net.IP, reason string, ttl time.Duration) bool {
	if h == nil || ip == nil {
		return false
	}
	kind = strings.ToLower(strings.TrimSpace(kind))
	scope = strings.ToLower(strings.TrimSpace(scope))
	if (kind != "whitelist" && kind != "blacklist") || (scope != "src" && scope != "dst") {
		return false
	}
	if kind == "blacklist" {
		if scope == "src" && h.isRouterLocalIP(ip) {
			return false
		}
		if scope == "dst" && h.IsPrivateOrLocal(ip) {
			return false
		}
		if scope == "src" && h.IsWhitelistedIP(ip, nil) {
			return false
		}
		if scope == "dst" && h.IsWhitelistedIP(nil, ip) {
			return false
		}
	}

	now := time.Now()
	var exp time.Time
	if ttl > 0 {
		exp = now.Add(ttl)
	}
	ipStr := ip.String()
	key := scope + ":" + ipStr

	h.autoListMu.Lock()
	defer h.autoListMu.Unlock()
	m := h.autoWhitelist
	if kind == "blacklist" {
		m = h.autoBlacklist
	}
	if m == nil {
		m = make(map[string]pkgintel.AutoListEntry)
		if kind == "blacklist" {
			h.autoBlacklist = m
		} else {
			h.autoWhitelist = m
		}
	}
	if len(m) >= maxAutoListEntries {
		for k, e := range m {
			if autoEntryExpired(e, now) {
				delete(m, k)
			}
		}
		if len(m) >= maxAutoListEntries {
			var oldestKey string
			var oldestAdded time.Time
			for k, e := range m {
				if oldestKey == "" || e.AddedAt.Before(oldestAdded) {
					oldestKey = k
					oldestAdded = e.AddedAt
				}
			}
			if oldestKey != "" {
				delete(m, oldestKey)
			}
		}
	}
	m[key] = pkgintel.AutoListEntry{
		Kind:      kind,
		Scope:     scope,
		IP:        ipStr,
		Reason:    reason,
		AddedAt:   now,
		ExpiresAt: exp,
	}
	return true
}

// RemoveAutoAccessIP deletes a runtime Layer-3 auto-added whitelist or blacklist IP.
func (h *Hub) RemoveAutoAccessIP(kind, scope string, ip net.IP) bool {
	if h == nil || ip == nil {
		return false
	}
	kind = strings.ToLower(strings.TrimSpace(kind))
	scope = strings.ToLower(strings.TrimSpace(scope))
	ipStr := ip.String()
	h.autoListMu.Lock()
	defer h.autoListMu.Unlock()
	m := h.autoWhitelist
	if kind == "blacklist" {
		m = h.autoBlacklist
	}
	removed := false
	if scope == "src" || scope == "dst" {
		key := scope + ":" + ipStr
		if _, ok := m[key]; ok {
			delete(m, key)
			removed = true
		}
	} else {
		for _, sc := range []string{"src", "dst"} {
			key := sc + ":" + ipStr
			if _, ok := m[key]; ok {
				delete(m, key)
				removed = true
			}
		}
	}
	return removed
}

// ListAutoAccessIPs returns all active non-expired runtime Layer-3 auto-added entries.
func (h *Hub) ListAutoAccessIPs(kind string) []pkgintel.AutoListEntry {
	if h == nil {
		return nil
	}
	kind = strings.ToLower(strings.TrimSpace(kind))
	now := time.Now()
	var out []pkgintel.AutoListEntry
	h.autoListMu.Lock()
	collect := func(m map[string]pkgintel.AutoListEntry) {
		for k, e := range m {
			if autoEntryExpired(e, now) {
				delete(m, k)
				continue
			}
			out = append(out, e)
		}
	}
	if kind == "" || kind == "all" || kind == "whitelist" {
		collect(h.autoWhitelist)
	}
	if kind == "" || kind == "all" || kind == "blacklist" {
		collect(h.autoBlacklist)
	}
	h.autoListMu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		return out[i].AddedAt.After(out[j].AddedAt)
	})
	return out
}

func (h *Hub) countActiveAutoLists() (wlCount, blCount int) {
	now := time.Now()
	h.autoListMu.RLock()
	for _, e := range h.autoWhitelist {
		if !autoEntryExpired(e, now) {
			wlCount++
		}
	}
	for _, e := range h.autoBlacklist {
		if !autoEntryExpired(e, now) {
			blCount++
		}
	}
	h.autoListMu.RUnlock()
	return wlCount, blCount
}
