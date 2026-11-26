// SPDX-License-Identifier: GPL-3.0-or-later

package intel

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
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

// IsWhitelistedIP reports whether srcIP or dstIP matches the global whitelist.
func (h *Hub) IsWhitelistedIP(srcIP, dstIP net.IP) bool {
	h.listMu.RLock()
	wl := h.whitelist
	h.listMu.RUnlock()
	return wl.matchesIP(srcIP, dstIP)
}

// IsWhitelistedDomain reports whether domain matches the global whitelist.
func (h *Hub) IsWhitelistedDomain(domain string) bool {
	h.listMu.RLock()
	wl := h.whitelist
	h.listMu.RUnlock()
	return wl.matchesDomain(domain)
}

// IsBlacklistedIP reports whether srcIP or dstIP matches the global persistent blacklist.
func (h *Hub) IsBlacklistedIP(srcIP, dstIP net.IP) bool {
	h.listMu.RLock()
	bl := h.blacklist
	h.listMu.RUnlock()
	return bl.matchesIP(srcIP, dstIP)
}

// IsBlacklistedDomain reports whether domain matches the global persistent blacklist.
func (h *Hub) IsBlacklistedDomain(domain string) bool {
	h.listMu.RLock()
	bl := h.blacklist
	h.listMu.RUnlock()
	return bl.matchesDomain(domain)
}
