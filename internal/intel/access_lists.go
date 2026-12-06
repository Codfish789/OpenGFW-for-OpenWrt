// SPDX-License-Identifier: GPL-3.0-or-later

package intel

import (
	"bufio"
	"container/list"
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

func (h *Hub) blacklistIPGuard(raw string) error {
	if h == nil {
		return nil
	}
	if strings.Contains(raw, "/") {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return err
		}
		p = p.Masked()
		if p.Bits() == 0 {
			return fmt.Errorf("refusing catch-all CIDR %q in global blacklist", raw)
		}
		for _, lo := range []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")} {
			if p.Contains(lo) {
				return fmt.Errorf("refusing blacklist CIDR %q covering loopback %s", raw, lo)
			}
		}
		h.ifaceMu.RLock()
		defer h.ifaceMu.RUnlock()
		for ipStr := range h.localIfaceIPs {
			if a, err := netip.ParseAddr(ipStr); err == nil && p.Contains(a.Unmap()) {
				return fmt.Errorf("refusing blacklist CIDR %q covering router interface IP %s", raw, ipStr)
			}
		}
		return nil
	}
	ip := net.ParseIP(raw)
	if ip != nil && h.isRouterLocalIP(ip) {
		return fmt.Errorf("refusing router/local IP %q in global blacklist", raw)
	}
	return nil
}

func compileAccessList(inline []string, filePath string, ipGuard func(string) error) (*accessList, error) {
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
			if ipGuard != nil {
				if err := ipGuard(entry); err != nil {
					return err
				}
			}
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
	wl, err := compileAccessList(whitelistEntries, whitelistFile, nil)
	if err != nil {
		return fmt.Errorf("compile whitelist: %w", err)
	}
	bl, err := compileAccessList(blacklistEntries, blacklistFile, h.blacklistIPGuard)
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

type autoListItem struct {
	key   string
	entry pkgintel.AutoListEntry
}

// autoAccessLRU maintains O(1) lookup, insertion, update, and eviction for runtime Layer-0 auto-lists.
type autoAccessLRU struct {
	ll    *list.List
	items map[string]*list.Element
}

func newAutoAccessLRU() *autoAccessLRU {
	return &autoAccessLRU{
		ll:    list.New(),
		items: make(map[string]*list.Element, 64),
	}
}

func (l *autoAccessLRU) get(key string) (pkgintel.AutoListEntry, bool) {
	if l == nil {
		return pkgintel.AutoListEntry{}, false
	}
	elem, ok := l.items[key]
	if !ok {
		return pkgintel.AutoListEntry{}, false
	}
	return elem.Value.(*autoListItem).entry, true
}

func (l *autoAccessLRU) put(key string, entry pkgintel.AutoListEntry, now time.Time) {
	if elem, ok := l.items[key]; ok {
		elem.Value.(*autoListItem).entry = entry
		l.ll.MoveToFront(elem)
		return
	}
	if l.ll.Len() >= maxAutoListEntries {
		// Sweep all expired entries before evicting live LRU entries.
		l.sweepExpired(now)
	}
	for l.ll.Len() >= maxAutoListEntries {
		back := l.ll.Back()
		if back == nil {
			break
		}
		it := back.Value.(*autoListItem)
		delete(l.items, it.key)
		l.ll.Remove(back)
	}
	// Opportunistically drop one expired tail entry if present.
	if back := l.ll.Back(); back != nil {
		if it := back.Value.(*autoListItem); autoEntryExpired(it.entry, now) {
			delete(l.items, it.key)
			l.ll.Remove(back)
		}
	}
	elem := l.ll.PushFront(&autoListItem{key: key, entry: entry})
	l.items[key] = elem
}

func (l *autoAccessLRU) remove(key string) bool {
	if l == nil {
		return false
	}
	elem, ok := l.items[key]
	if !ok {
		return false
	}
	delete(l.items, key)
	l.ll.Remove(elem)
	return true
}

func (l *autoAccessLRU) sweepExpired(now time.Time) {
	if l == nil {
		return
	}
	for elem := l.ll.Back(); elem != nil; {
		prev := elem.Prev()
		it := elem.Value.(*autoListItem)
		if autoEntryExpired(it.entry, now) {
			delete(l.items, it.key)
			l.ll.Remove(elem)
		}
		elem = prev
	}
}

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
	if m == nil || len(m.items) == 0 {
		h.autoListMu.RUnlock()
		return false
	}
	matched := false
	if srcIP != nil {
		if e, ok := m.get("src:" + srcIP.String()); ok && !autoEntryExpired(e, now) {
			matched = true
		}
	}
	if !matched && dstIP != nil {
		if e, ok := m.get("dst:" + dstIP.String()); ok && !autoEntryExpired(e, now) {
			matched = true
		}
	}
	h.autoListMu.RUnlock()
	return matched
}

// AddAutoAccessIP inserts a bounded runtime IP entry into Layer-0 whitelist or blacklist
// triggered by a Layer-3 rule (zero flash wear). Safety guards:
//   - Never auto-blacklists a private/LAN destination IP, known shared CDN, or public DNS resolver.
//   - Never auto-blacklists an IP already present in the Layer-0 whitelist.
//   - Never auto-whitelists an IP explicitly blocked in the admin's static persistent blacklist.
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
		if scope == "dst" && (h.IsPrivateOrLocal(ip) || h.IsKnownCDN(ip) || h.IsPublicDNSResolver(ip)) {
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

	// Canonical lock ordering: listMu.RLock -> autoListMu.Lock prevents TOCTOU races
	// between static/auto whitelist/blacklist checks and insertion.
	h.listMu.RLock()
	defer h.listMu.RUnlock()
	h.autoListMu.Lock()
	defer h.autoListMu.Unlock()

	if kind == "blacklist" {
		if h.whitelist != nil && ((scope == "src" && h.whitelist.matchesIP(ip, nil)) || (scope == "dst" && h.whitelist.matchesIP(nil, ip))) {
			return false
		}
		if h.autoWhitelist != nil {
			if e, ok := h.autoWhitelist.get(key); ok && !autoEntryExpired(e, now) {
				return false
			}
		}
	} else {
		// Auto-whitelist must never override an admin's explicit static persistent blacklist!
		if h.blacklist != nil && ((scope == "src" && h.blacklist.matchesIP(ip, nil)) || (scope == "dst" && h.blacklist.matchesIP(nil, ip))) {
			return false
		}
	}

	m := h.autoWhitelist
	if kind == "blacklist" {
		m = h.autoBlacklist
	}
	if m == nil {
		m = newAutoAccessLRU()
		if kind == "blacklist" {
			h.autoBlacklist = m
		} else {
			h.autoWhitelist = m
		}
	}
	m.put(key, pkgintel.AutoListEntry{
		Kind:      kind,
		Scope:     scope,
		IP:        ipStr,
		Reason:    reason,
		AddedAt:   now,
		ExpiresAt: exp,
	}, now)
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
	if m == nil {
		return false
	}
	removed := false
	if scope == "src" || scope == "dst" {
		removed = m.remove(scope + ":" + ipStr)
	} else {
		for _, sc := range []string{"src", "dst"} {
			if m.remove(sc + ":" + ipStr) {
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
	collect := func(m *autoAccessLRU) {
		if m == nil {
			return
		}
		for elem := m.ll.Front(); elem != nil; {
			next := elem.Next()
			it := elem.Value.(*autoListItem)
			if autoEntryExpired(it.entry, now) {
				delete(m.items, it.key)
				m.ll.Remove(elem)
				elem = next
				continue
			}
			out = append(out, it.entry)
			elem = next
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
	if h.autoWhitelist != nil {
		for _, elem := range h.autoWhitelist.items {
			if !autoEntryExpired(elem.Value.(*autoListItem).entry, now) {
				wlCount++
			}
		}
	}
	if h.autoBlacklist != nil {
		for _, elem := range h.autoBlacklist.items {
			if !autoEntryExpired(elem.Value.(*autoListItem).entry, now) {
				blCount++
			}
		}
	}
	h.autoListMu.RUnlock()
	return wlCount, blCount
}
