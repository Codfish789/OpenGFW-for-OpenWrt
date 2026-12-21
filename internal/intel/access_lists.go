// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package intel

import (
	"bufio"
	"container/list"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
)

// accessList holds compiled fast-lookup IP/CIDR sets (directional or bidirectional),
// dual-stack Layer-2 MAC sets, and a suffix domain trie for a global whitelist or blacklist.
type accessList struct {
	srcIPs      *IPSet
	dstIPs      *IPSet
	allIPs      *IPSet
	srcV4       []string
	srcV6       []string
	dstV4       []string
	dstV6       []string
	macs        map[[6]byte]struct{}
	macList     []string
	domains     *DomainTrie
	ipCount     int
	macCount    int
	domainCount int
}

// WhitelistIPSnapshot contains canonical deduplicated IPv4/IPv6 CIDR/IP and Layer-2 MAC entries
// from both static and active runtime whitelists for kernel NFQUEUE / AF_PACKET fast-path sync.
type WhitelistIPSnapshot struct {
	SrcV4   []string
	SrcV6   []string
	DstV4   []string
	DstV6   []string
	SrcMACs []string
}

func newEmptyAccessList() *accessList {
	return &accessList{
		srcIPs:  &IPSet{exact: make(map[netip.Addr]struct{})},
		dstIPs:  &IPSet{exact: make(map[netip.Addr]struct{})},
		allIPs:  &IPSet{exact: make(map[netip.Addr]struct{})},
		macs:    make(map[[6]byte]struct{}),
		domains: NewDomainTrie(nil),
	}
}

// ParseCanonicalMAC validates a 48-bit unicast IEEE 802 MAC address (colon or hyphen separated)
// and returns its 6-byte array and canonical lowercase colon-delimited string.
func ParseCanonicalMAC(raw string) ([6]byte, string, bool) {
	var zero [6]byte
	s := strings.TrimSpace(raw)
	if len(s) != 17 {
		return zero, "", false
	}
	hw, err := net.ParseMAC(s)
	if err != nil || len(hw) != 6 {
		return zero, "", false
	}
	var out [6]byte
	copy(out[:], hw)
	// Reject all-zero and multicast/broadcast MAC addresses (LSB of first octet == 1).
	if out == zero || (out[0]&0x01) != 0 {
		return zero, "", false
	}
	return out, strings.ToLower(hw.String()), true
}

func (h *Hub) blacklistMACGuard(mac [6]byte, canonical string) error {
	if h == nil {
		return nil
	}
	h.ifaceMu.RLock()
	_, isLocal := h.localIfaceMACs[mac]
	h.ifaceMu.RUnlock()
	if isLocal {
		return fmt.Errorf("refusing router local interface MAC %q in global blacklist", canonical)
	}
	return nil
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

func compileAccessList(inline []string, filePath string, ipGuard func(string) error, macGuard func([6]byte, string) error) (*accessList, error) {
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
		case strings.HasPrefix(lower, "mac:"):
			scope = "mac"
			entry = strings.TrimSpace(entry[4:])
		}
		if entry == "" {
			return nil
		}

		if scope == "domain" {
			al.domains.Add(entry)
			al.domainCount++
			return nil
		}

		if scope == "mac" {
			mac, canon, ok := ParseCanonicalMAC(entry)
			if !ok {
				return fmt.Errorf("invalid unicast MAC address entry %q for scope mac", entry)
			}
			if macGuard != nil {
				if err := macGuard(mac, canon); err != nil {
					return err
				}
			}
			if _, exists := al.macs[mac]; !exists {
				al.macs[mac] = struct{}{}
				al.macList = append(al.macList, canon)
				al.macCount++
			}
			return nil
		}

		// Auto-detect IP or CIDR (IPv4 or IPv6).
		isIP := false
		isV6 := false
		canonicalIP := ""
		if strings.Contains(entry, "/") {
			if p, err := netip.ParsePrefix(entry); err == nil {
				p = p.Masked()
				isIP = true
				isV6 = p.Addr().Unmap().Is6()
				canonicalIP = p.String()
			}
		} else if a, err := netip.ParseAddr(entry); err == nil {
			a = a.Unmap()
			isIP = true
			isV6 = a.Is6()
			canonicalIP = a.String()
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
				if isV6 {
					al.srcV6 = append(al.srcV6, canonicalIP)
				} else {
					al.srcV4 = append(al.srcV4, canonicalIP)
				}
			case "dst":
				_ = al.dstIPs.Add(entry)
				if isV6 {
					al.dstV6 = append(al.dstV6, canonicalIP)
				} else {
					al.dstV4 = append(al.dstV4, canonicalIP)
				}
			default:
				_ = al.srcIPs.Add(entry)
				_ = al.dstIPs.Add(entry)
				if isV6 {
					al.srcV6 = append(al.srcV6, canonicalIP)
					al.dstV6 = append(al.dstV6, canonicalIP)
				} else {
					al.srcV4 = append(al.srcV4, canonicalIP)
					al.dstV4 = append(al.dstV4, canonicalIP)
				}
			}
			al.ipCount++
			return nil
		}

		// Auto-detect bare 48-bit MAC address (e.g. aa:bb:cc:dd:ee:ff) when scope == "auto".
		if scope == "auto" {
			if mac, canon, ok := ParseCanonicalMAC(entry); ok {
				if macGuard != nil {
					if err := macGuard(mac, canon); err != nil {
						return err
					}
				}
				if _, exists := al.macs[mac]; !exists {
					al.macs[mac] = struct{}{}
					al.macList = append(al.macList, canon)
					al.macCount++
				}
				return nil
			}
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
	slices.Sort(al.srcV4)
	al.srcV4 = slices.Compact(al.srcV4)
	slices.Sort(al.srcV6)
	al.srcV6 = slices.Compact(al.srcV6)
	slices.Sort(al.dstV4)
	al.dstV4 = slices.Compact(al.dstV4)
	slices.Sort(al.dstV6)
	al.dstV6 = slices.Compact(al.dstV6)
	slices.Sort(al.macList)
	al.macList = slices.Compact(al.macList)
	return al, nil
}

func (al *accessList) matchesMAC(mac [6]byte) bool {
	if al == nil || al.macCount == 0 {
		return false
	}
	_, ok := al.macs[mac]
	return ok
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
// inline configuration and optional mixed IP/CIDR/MAC/domain files.
func (h *Hub) ReloadAccessLists(whitelistEntries, blacklistEntries []string, whitelistFile, blacklistFile string) error {
	wl, err := compileAccessList(whitelistEntries, whitelistFile, nil, nil)
	if err != nil {
		return fmt.Errorf("compile whitelist: %w", err)
	}
	bl, err := compileAccessList(blacklistEntries, blacklistFile, h.blacklistIPGuard, h.blacklistMACGuard)
	if err != nil {
		return fmt.Errorf("compile blacklist: %w", err)
	}
	h.listMu.Lock()
	h.whitelist = wl
	h.blacklist = bl
	h.listMu.Unlock()
	return nil
}

// IsWhitelistedMAC reports whether mac matches the static global MAC whitelist.
func (h *Hub) IsWhitelistedMAC(mac [6]byte) bool {
	h.listMu.RLock()
	wl := h.whitelist
	h.listMu.RUnlock()
	return wl.matchesMAC(mac)
}

// IsBlacklistedMAC reports whether mac matches the static persistent MAC blacklist.
func (h *Hub) IsBlacklistedMAC(mac [6]byte) bool {
	h.listMu.RLock()
	bl := h.blacklist
	h.listMu.RUnlock()
	return bl.matchesMAC(mac)
}

// ObserveIPMAC records an observed L2 MAC <-> L3 IPv4/IPv6 mapping from live traffic
// so dual-stack MAC access lists remain accurate across rotating SLAAC IPv6 addresses.
func (h *Hub) ObserveIPMAC(ip net.IP, mac [6]byte, now time.Time) {
	if h == nil || ip == nil {
		return
	}
	var zero [6]byte
	if mac == zero || (mac[0]&0x01) != 0 {
		return
	}
	// Never associate the router's own bridge/NIC MAC with forwarded WAN IPs.
	h.ifaceMu.RLock()
	_, isLocalMAC := h.localIfaceMACs[mac]
	h.ifaceMu.RUnlock()
	if isLocalMAC {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	key := ip.String()
	exp := now.Add(15 * time.Minute)
	h.neighMu.Lock()
	if h.ipToMAC == nil {
		h.ipToMAC = make(map[string]ipMACEntry, 64)
	}
	if len(h.ipToMAC) >= 2048 {
		for k, v := range h.ipToMAC {
			if now.After(v.expiresAt) {
				delete(h.ipToMAC, k)
			}
		}
		if len(h.ipToMAC) >= 2048 {
			dropped := 0
			for k := range h.ipToMAC {
				delete(h.ipToMAC, k)
				dropped++
				if dropped >= 256 {
					break
				}
			}
		}
	}
	h.ipToMAC[key] = ipMACEntry{mac: mac, expiresAt: exp}
	h.neighMu.Unlock()
}

// lookupIPMAC performs a strictly non-blocking O(1) lookup in the in-memory IP->MAC
// neighbor cache so DPI worker goroutines NEVER stall on fork/exec of `ip -6 neigh show`.
// When a refresh window elapses on Linux, it triggers a singleflight background refresh.
func (h *Hub) lookupIPMAC(ip net.IP) ([6]byte, bool) {
	var zero [6]byte
	if h == nil || ip == nil {
		return zero, false
	}
	now := time.Now()
	key := ip.String()
	h.neighMu.RLock()
	if ent, ok := h.ipToMAC[key]; ok && now.Before(ent.expiresAt) {
		h.neighMu.RUnlock()
		return ent.mac, true
	}
	lastRefresh := h.neighLastRefresh
	h.neighMu.RUnlock()

	// Avoid kicking background neighbor polls on remote public IPv4 destinations.
	if runtime.GOOS == "linux" && (ip.To4() == nil || h.IsPrivateOrLocal(ip)) && now.Sub(lastRefresh) >= 15*time.Second {
		h.triggerSystemNeighborRefreshAsync(now)
	}
	return zero, false
}

func (h *Hub) triggerSystemNeighborRefreshAsync(now time.Time) {
	if !h.neighRefreshing.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer h.neighRefreshing.Store(false)
		h.refreshSystemNeighbors(now)
	}()
}

func (h *Hub) refreshSystemNeighbors(now time.Time) {
	h.neighMu.Lock()
	if now.Sub(h.neighLastRefresh) < 15*time.Second {
		h.neighMu.Unlock()
		return
	}
	h.neighLastRefresh = now
	h.neighMu.Unlock()

	h.ifaceMu.RLock()
	localMACs := make(map[[6]byte]struct{}, len(h.localIfaceMACs))
	for m := range h.localIfaceMACs {
		localMACs[m] = struct{}{}
	}
	h.ifaceMu.RUnlock()

	parsed := make(map[string][6]byte, 32)
	if f, err := os.Open("/proc/net/arp"); err == nil {
		sc := bufio.NewScanner(f)
		first := true
		for sc.Scan() {
			if first {
				first = false
				continue
			}
			fields := strings.Fields(sc.Text())
			if len(fields) >= 4 {
				if mac, _, ok := ParseCanonicalMAC(fields[3]); ok {
					if _, isLocal := localMACs[mac]; isLocal {
						continue
					}
					if a, err := netip.ParseAddr(fields[0]); err == nil {
						parsed[a.Unmap().String()] = mac
					}
				}
			}
		}
		_ = f.Close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "ip", "-6", "neigh", "show").Output(); err == nil {
		sc := bufio.NewScanner(strings.NewReader(string(out)))
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 5 {
				continue
			}
			a, err := netip.ParseAddr(fields[0])
			if err != nil {
				continue
			}
			for i := 1; i+1 < len(fields); i++ {
				if fields[i] == "lladdr" {
					if mac, _, ok := ParseCanonicalMAC(fields[i+1]); ok {
						if _, isLocal := localMACs[mac]; !isLocal {
							parsed[a.Unmap().String()] = mac
						}
					}
					break
				}
			}
		}
	}
	if len(parsed) == 0 {
		return
	}
	exp := now.Add(2 * time.Minute)
	h.neighMu.Lock()
	if h.ipToMAC == nil {
		h.ipToMAC = make(map[string]ipMACEntry, len(parsed))
	}
	for k, v := range h.ipToMAC {
		if now.After(v.expiresAt) {
			delete(h.ipToMAC, k)
		}
	}
	for ipStr, mac := range parsed {
		if len(h.ipToMAC) >= 2048 {
			if _, exists := h.ipToMAC[ipStr]; !exists {
				break
			}
		}
		h.ipToMAC[ipStr] = ipMACEntry{mac: mac, expiresAt: exp}
	}
	h.neighMu.Unlock()
}

// IsWhitelistedIP reports whether srcIP or dstIP matches the static, MAC-resolved, or Layer-3 runtime whitelist.
func (h *Hub) IsWhitelistedIP(srcIP, dstIP net.IP) bool {
	h.listMu.RLock()
	wl := h.whitelist
	h.listMu.RUnlock()
	if wl.matchesIP(srcIP, dstIP) {
		return true
	}
	if wl != nil && wl.macCount > 0 {
		if mac, ok := h.lookupIPMAC(srcIP); ok && wl.matchesMAC(mac) {
			return true
		}
		if mac, ok := h.lookupIPMAC(dstIP); ok && wl.matchesMAC(mac) {
			return true
		}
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

// IsBlacklistedIP reports whether srcIP or dstIP matches the static, MAC-resolved, or Layer-3 runtime blacklist.
func (h *Hub) IsBlacklistedIP(srcIP, dstIP net.IP) bool {
	h.listMu.RLock()
	bl := h.blacklist
	h.listMu.RUnlock()
	if bl.matchesIP(srcIP, dstIP) {
		return true
	}
	if bl != nil && bl.macCount > 0 {
		if mac, ok := h.lookupIPMAC(srcIP); ok && bl.matchesMAC(mac) {
			return true
		}
		if mac, ok := h.lookupIPMAC(dstIP); ok && bl.matchesMAC(mac) {
			return true
		}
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

func (l *autoAccessLRU) sweepExpired(now time.Time) bool {
	if l == nil {
		return false
	}
	removed := false
	for elem := l.ll.Back(); elem != nil; {
		prev := elem.Prev()
		it := elem.Value.(*autoListItem)
		if autoEntryExpired(it.entry, now) {
			delete(l.items, it.key)
			l.ll.Remove(elem)
			removed = true
		}
		elem = prev
	}
	return removed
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

// SetOnWhitelistChange registers a callback fired (without holding locks) when runtime
// auto-whitelist entries are added or removed so kernel nftables sets stay synchronized.
func (h *Hub) SetOnWhitelistChange(fn func()) {
	if h == nil {
		return
	}
	h.listMu.Lock()
	h.onWhitelistChange = fn
	h.listMu.Unlock()
}

func (h *Hub) notifyWhitelistChange() {
	h.listMu.RLock()
	fn := h.onWhitelistChange
	h.listMu.RUnlock()
	if fn != nil {
		fn()
	}
}

// SnapshotWhitelistIPs returns canonical IPv4/IPv6 src and dst CIDRs/IPs from both static
// configuration and active non-expired runtime auto-whitelist entries.
func (h *Hub) SnapshotWhitelistIPs() WhitelistIPSnapshot {
	if h == nil {
		return WhitelistIPSnapshot{}
	}
	var snap WhitelistIPSnapshot
	h.listMu.RLock()
	if h.whitelist != nil {
		snap.SrcV4 = append(snap.SrcV4, h.whitelist.srcV4...)
		snap.SrcV6 = append(snap.SrcV6, h.whitelist.srcV6...)
		snap.DstV4 = append(snap.DstV4, h.whitelist.dstV4...)
		snap.DstV6 = append(snap.DstV6, h.whitelist.dstV6...)
		snap.SrcMACs = append(snap.SrcMACs, h.whitelist.macList...)
	}
	h.listMu.RUnlock()

	now := time.Now()
	h.autoListMu.RLock()
	if h.autoWhitelist != nil {
		for _, elem := range h.autoWhitelist.items {
			it := elem.Value.(*autoListItem)
			if autoEntryExpired(it.entry, now) {
				continue
			}
			a, err := netip.ParseAddr(it.entry.IP)
			if err != nil {
				continue
			}
			a = a.Unmap()
			s := a.String()
			switch it.entry.Scope {
			case "src":
				if a.Is6() {
					snap.SrcV6 = append(snap.SrcV6, s)
				} else {
					snap.SrcV4 = append(snap.SrcV4, s)
				}
			case "dst":
				if a.Is6() {
					snap.DstV6 = append(snap.DstV6, s)
				} else {
					snap.DstV4 = append(snap.DstV4, s)
				}
			}
		}
	}
	h.autoListMu.RUnlock()

	slices.Sort(snap.SrcV4)
	snap.SrcV4 = slices.Compact(snap.SrcV4)
	slices.Sort(snap.SrcV6)
	snap.SrcV6 = slices.Compact(snap.SrcV6)
	slices.Sort(snap.DstV4)
	snap.DstV4 = slices.Compact(snap.DstV4)
	slices.Sort(snap.DstV6)
	snap.DstV6 = slices.Compact(snap.DstV6)
	slices.Sort(snap.SrcMACs)
	snap.SrcMACs = slices.Compact(snap.SrcMACs)
	return snap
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
	h.autoListMu.Lock()

	if kind == "blacklist" {
		if h.whitelist != nil && ((scope == "src" && h.whitelist.matchesIP(ip, nil)) || (scope == "dst" && h.whitelist.matchesIP(nil, ip))) {
			h.autoListMu.Unlock()
			h.listMu.RUnlock()
			return false
		}
		if h.autoWhitelist != nil {
			if e, ok := h.autoWhitelist.get(key); ok && !autoEntryExpired(e, now) {
				h.autoListMu.Unlock()
				h.listMu.RUnlock()
				return false
			}
		}
	} else {
		// Auto-whitelist must never override an admin's explicit static persistent blacklist!
		if h.blacklist != nil && ((scope == "src" && h.blacklist.matchesIP(ip, nil)) || (scope == "dst" && h.blacklist.matchesIP(nil, ip))) {
			h.autoListMu.Unlock()
			h.listMu.RUnlock()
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
	h.autoListMu.Unlock()
	h.listMu.RUnlock()
	if kind == "whitelist" {
		h.notifyWhitelistChange()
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
	m := h.autoWhitelist
	if kind == "blacklist" {
		m = h.autoBlacklist
	}
	if m == nil {
		h.autoListMu.Unlock()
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
	h.autoListMu.Unlock()
	if removed && kind == "whitelist" {
		h.notifyWhitelistChange()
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
