// SPDX-License-Identifier: GPL-3.0-or-later

package intel

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
)

const (
	// Wire types defined by Protocol Buffers binary encoding specification.
	pbWireVarint  = 0
	pbWireFixed64 = 1
	pbWireBytes   = 2
	pbWireFixed32 = 5

	// V2Ray GeoSite Domain.Type enum values.
	geoDomainPlain  = 0 // substring match
	geoDomainRegex  = 1 // regular expression
	geoDomainRoot   = 2 // domain and subdomains
	geoDomainFull   = 3 // exact hostname
	maxGeoCacheKeys = 512
)

var errMalformedProtobuf = errors.New("malformed protobuf wire stream")

// GeoIPDB provides lazy, memory-efficient matching against standard V2Ray
// geoip.dat binary files using a pure zero-dependency wire decoder.
// Only country codes actually queried by active rules are decoded into O(log N) IPSets.
type GeoIPDB struct {
	codesCount int
	raw        map[string][][]byte // lower(country_code) -> raw GeoIP message payloads (freed once allLoaded)

	mu         sync.RWMutex
	compiled   map[string]*IPSet // nil entry caches negative/empty lookups
	allLoaded  bool
	sortedKeys []string
}

// LoadGeoIPFile reads and indexes a V2Ray geoip.dat file from disk.
func LoadGeoIPFile(path string) (*GeoIPDB, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read geoip file %q: %w", path, err)
	}
	db, err := ParseGeoIPData(data)
	if err != nil {
		return nil, fmt.Errorf("parse geoip file %q: %w", path, err)
	}
	return db, nil
}

// ParseGeoIPData indexes top-level GeoIPList entries without allocating per-country
// prefix tables until first queried, minimizing RAM usage on embedded routers.
func ParseGeoIPData(data []byte) (*GeoIPDB, error) {
	raw := make(map[string][][]byte, 64)
	rem := data
	for len(rem) > 0 {
		fieldNum, wireType, val, next, err := consumePBField(rem)
		if err != nil {
			return nil, err
		}
		rem = next
		if fieldNum == 1 && wireType == pbWireBytes {
			code, err := extractFirstStringField(val, 1)
			if err != nil {
				return nil, err
			}
			code = strings.ToLower(strings.TrimSpace(code))
			if code != "" {
				raw[code] = append(raw[code], val)
			}
		}
	}
	return &GeoIPDB{
		codesCount: len(raw),
		raw:        raw,
		compiled:   make(map[string]*IPSet, 8),
	}, nil
}

// CodesCount returns the number of distinct country/category codes indexed in the file.
func (db *GeoIPDB) CodesCount() int {
	if db == nil {
		return 0
	}
	return db.codesCount
}

// HasCode reports whether the specified country/category code exists in this GeoIP database.
func (db *GeoIPDB) HasCode(code string) bool {
	if db == nil {
		return false
	}
	key := strings.ToLower(strings.TrimSpace(code))
	if key == "" {
		return false
	}
	db.mu.RLock()
	defer db.mu.RUnlock()
	if db.allLoaded {
		set, ok := db.compiled[key]
		return ok && set != nil
	}
	return len(db.raw[key]) > 0
}

// Match reports whether ip belongs to the specified country/category code (case-insensitive).
func (db *GeoIPDB) Match(ip net.IP, code string) bool {
	if db == nil || ip == nil {
		return false
	}
	key := strings.ToLower(strings.TrimSpace(code))
	if key == "" {
		return false
	}

	db.mu.RLock()
	set, cached := db.compiled[key]
	db.mu.RUnlock()
	if cached {
		return set.Contains(ip)
	}

	db.mu.Lock()
	if set, cached = db.compiled[key]; cached {
		db.mu.Unlock()
		return set.Contains(ip)
	}
	payloads := db.raw[key]
	if len(payloads) == 0 {
		if len(db.compiled) < maxGeoCacheKeys {
			db.compiled[key] = nil
		}
		db.mu.Unlock()
		return false
	}
	built := decodeGeoIPSet(payloads)
	if len(db.compiled) < maxGeoCacheKeys {
		db.compiled[key] = built
	}
	db.mu.Unlock()
	return built.Contains(ip)
}

// LookupCodes returns all matching country & service category codes from geoip.dat for ip
// (e.g. ["us", "cloudflare"] or ["cn"]). All sets are lazily compiled once on first
// reverse lookup and searched via O(log N) binary search, then raw protobuf bytes are freed.
func (db *GeoIPDB) LookupCodes(ip net.IP) []string {
	if db == nil || ip == nil || db.codesCount == 0 {
		return nil
	}
	db.mu.RLock()
	loaded := db.allLoaded
	keys := db.sortedKeys
	db.mu.RUnlock()

	if !loaded {
		db.mu.Lock()
		if !db.allLoaded {
			keys = make([]string, 0, len(db.raw))
			for code, payloads := range db.raw {
				keys = append(keys, code)
				if _, ok := db.compiled[code]; !ok {
					db.compiled[code] = decodeGeoIPSet(payloads)
				}
			}
			sort.Strings(keys)
			db.sortedKeys = keys
			db.raw = nil // free raw 16+ MB protobuf slice once all IPSets are compiled
			db.allLoaded = true
			db.mu.Unlock()
			debug.FreeOSMemory()
		} else {
			keys = db.sortedKeys
			db.mu.Unlock()
		}
	}

	db.mu.RLock()
	defer db.mu.RUnlock()
	var matched []string
	for _, code := range keys {
		if set := db.compiled[code]; set != nil && set.Contains(ip) {
			matched = append(matched, code)
		}
	}
	return matched
}

func decodeGeoIPSet(entries [][]byte) *IPSet {
	set := &IPSet{}
	for _, entry := range entries {
		rem := entry
		for len(rem) > 0 {
			fieldNum, wireType, val, next, err := consumePBField(rem)
			if err != nil {
				break
			}
			rem = next
			if fieldNum == 2 && wireType == pbWireBytes {
				if p, ok := decodePBCIDR(val); ok {
					set.AddPrefix(p)
				}
			}
		}
	}
	set.Finalize()
	return set
}

func decodePBCIDR(msg []byte) (netip.Prefix, bool) {
	var ipBytes []byte
	var prefix uint64
	hasPrefix := false
	rem := msg
	for len(rem) > 0 {
		fieldNum, wireType, val, next, err := consumePBField(rem)
		if err != nil {
			return netip.Prefix{}, false
		}
		rem = next
		switch {
		case fieldNum == 1 && wireType == pbWireBytes:
			ipBytes = val
		case fieldNum == 2 && wireType == pbWireVarint:
			prefix, _ = binary.Uvarint(val)
			hasPrefix = true
		}
	}
	addr, ok := netip.AddrFromSlice(ipBytes)
	if !ok {
		return netip.Prefix{}, false
	}
	addr = addr.Unmap()
	maxBits := uint64(32)
	if addr.Is6() {
		maxBits = 128
	}
	if !hasPrefix {
		prefix = maxBits
	}
	if prefix > maxBits {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, int(prefix)).Masked(), true
}

// GeoSiteDB provides lazy, memory-efficient matching against standard V2Ray
// geosite.dat binary files, supporting Plain, Regex, RootDomain, Full rules and
// `@attr` / `@!attr` attribute filtering.
type GeoSiteDB struct {
	raw map[string][][]byte // lower(tag) -> raw GeoSite message payloads

	mu       sync.RWMutex
	compiled map[string]*geoSiteMatcher
}

type geoSiteMatcher struct {
	trie    *DomainTrie
	plains  []string
	regexps []*regexp.Regexp
}

func (m *geoSiteMatcher) match(host string) bool {
	if m == nil || host == "" {
		return false
	}
	if m.trie != nil && m.trie.Matches(host) {
		return true
	}
	for _, sub := range m.plains {
		if strings.Contains(host, sub) {
			return true
		}
	}
	for _, re := range m.regexps {
		if re.MatchString(host) {
			return true
		}
	}
	return false
}

// LoadGeoSiteFile reads and indexes a V2Ray geosite.dat file from disk.
func LoadGeoSiteFile(path string) (*GeoSiteDB, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read geosite file %q: %w", path, err)
	}
	db, err := ParseGeoSiteData(data)
	if err != nil {
		return nil, fmt.Errorf("parse geosite file %q: %w", path, err)
	}
	return db, nil
}

// ParseGeoSiteData indexes top-level GeoSiteList entries lazily for low router RAM overhead.
func ParseGeoSiteData(data []byte) (*GeoSiteDB, error) {
	raw := make(map[string][][]byte, 64)
	rem := data
	for len(rem) > 0 {
		fieldNum, wireType, val, next, err := consumePBField(rem)
		if err != nil {
			return nil, err
		}
		rem = next
		if fieldNum == 1 && wireType == pbWireBytes {
			tag, err := extractFirstStringField(val, 1)
			if err != nil {
				return nil, err
			}
			tag = strings.ToLower(strings.TrimSpace(tag))
			if tag != "" {
				raw[tag] = append(raw[tag], val)
			}
		}
	}
	return &GeoSiteDB{
		raw:      raw,
		compiled: make(map[string]*geoSiteMatcher, 8),
	}, nil
}

// TagsCount returns the number of distinct site tags indexed in the file.
func (db *GeoSiteDB) TagsCount() int {
	if db == nil {
		return 0
	}
	return len(db.raw)
}

// Match reports whether domain matches the GeoSite query (e.g. "google", "google@cn", "google@!cn").
func (db *GeoSiteDB) Match(domain, query string) bool {
	if db == nil {
		return false
	}
	host := normalizeDomain(domain)
	key := strings.ToLower(strings.TrimSpace(query))
	if host == "" || key == "" {
		return false
	}

	db.mu.RLock()
	m, cached := db.compiled[key]
	db.mu.RUnlock()
	if cached {
		return m.match(host)
	}

	tag, attr, negate := splitGeoSiteQuery(key)

	db.mu.Lock()
	if m, cached = db.compiled[key]; cached {
		db.mu.Unlock()
		return m.match(host)
	}
	payloads := db.raw[tag]
	if len(payloads) == 0 {
		if len(db.compiled) < maxGeoCacheKeys {
			db.compiled[key] = nil
		}
		db.mu.Unlock()
		return false
	}
	built := decodeGeoSiteMatcher(payloads, attr, negate)
	if len(db.compiled) < maxGeoCacheKeys {
		db.compiled[key] = built
	}
	db.mu.Unlock()
	return built.match(host)
}

func splitGeoSiteQuery(q string) (tag, attr string, negate bool) {
	if t, a, ok := strings.Cut(q, "@"); ok {
		tag = strings.TrimSpace(t)
		a = strings.TrimSpace(a)
		if strings.HasPrefix(a, "!") {
			negate = true
			a = strings.TrimPrefix(a, "!")
		}
		return tag, a, negate
	}
	return q, "", false
}

func decodeGeoSiteMatcher(entries [][]byte, wantAttr string, negateAttr bool) *geoSiteMatcher {
	m := &geoSiteMatcher{trie: &DomainTrie{root: &trieNode{}}}
	for _, entry := range entries {
		rem := entry
		for len(rem) > 0 {
			fieldNum, wireType, val, next, err := consumePBField(rem)
			if err != nil {
				break
			}
			rem = next
			if fieldNum == 2 && wireType == pbWireBytes {
				dType, dVal, attrs, ok := decodePBDomain(val)
				if !ok || dVal == "" {
					continue
				}
				if wantAttr != "" {
					has := hasAttribute(attrs, wantAttr)
					if (!negateAttr && !has) || (negateAttr && has) {
						continue
					}
				}
				switch dType {
				case geoDomainFull:
					m.trie.Add("full:" + dVal)
				case geoDomainRoot:
					m.trie.Add(dVal)
				case geoDomainPlain:
					m.plains = append(m.plains, strings.ToLower(dVal))
				case geoDomainRegex:
					if len(dVal) <= 512 {
						if re, err := regexp.Compile("(?i)" + dVal); err == nil {
							m.regexps = append(m.regexps, re)
						}
					}
				}
			}
		}
	}
	return m
}

func decodePBDomain(msg []byte) (domType uint64, value string, attrs []string, ok bool) {
	rem := msg
	for len(rem) > 0 {
		fieldNum, wireType, val, next, err := consumePBField(rem)
		if err != nil {
			return 0, "", nil, false
		}
		rem = next
		switch {
		case fieldNum == 1 && wireType == pbWireVarint:
			domType, _ = binary.Uvarint(val)
		case fieldNum == 2 && wireType == pbWireBytes:
			value = strings.TrimSpace(string(val))
		case fieldNum == 3 && wireType == pbWireBytes:
			if k, active := decodePBAttr(val); active && k != "" {
				attrs = append(attrs, k)
			}
		}
	}
	return domType, value, attrs, true
}

func decodePBAttr(msg []byte) (string, bool) {
	var key string
	active := true
	rem := msg
	for len(rem) > 0 {
		fieldNum, wireType, val, next, err := consumePBField(rem)
		if err != nil {
			return "", false
		}
		rem = next
		switch {
		case fieldNum == 1 && wireType == pbWireBytes:
			key = strings.ToLower(strings.TrimSpace(string(val)))
		case fieldNum == 2 && wireType == pbWireVarint:
			v, _ := binary.Uvarint(val)
			active = v != 0
		}
	}
	return key, active
}

func hasAttribute(attrs []string, want string) bool {
	for _, a := range attrs {
		if a == want {
			return true
		}
	}
	return false
}

func extractFirstStringField(msg []byte, targetField uint64) (string, error) {
	rem := msg
	for len(rem) > 0 {
		fieldNum, wireType, val, next, err := consumePBField(rem)
		if err != nil {
			return "", err
		}
		rem = next
		if fieldNum == targetField && wireType == pbWireBytes {
			return string(val), nil
		}
	}
	return "", nil
}

// consumePBField parses a single Protocol Buffers wire-encoded field strictly within bounds.
func consumePBField(buf []byte) (fieldNum uint64, wireType uint64, val []byte, rest []byte, err error) {
	tag, n := binary.Uvarint(buf)
	if n <= 0 {
		return 0, 0, nil, nil, errMalformedProtobuf
	}
	buf = buf[n:]
	fieldNum = tag >> 3
	wireType = tag & 0x07
	if fieldNum == 0 {
		return 0, 0, nil, nil, errMalformedProtobuf
	}

	switch wireType {
	case pbWireVarint:
		_, vn := binary.Uvarint(buf)
		if vn <= 0 {
			return 0, 0, nil, nil, errMalformedProtobuf
		}
		return fieldNum, wireType, buf[:vn], buf[vn:], nil
	case pbWireFixed64:
		if len(buf) < 8 {
			return 0, 0, nil, nil, errMalformedProtobuf
		}
		return fieldNum, wireType, buf[:8], buf[8:], nil
	case pbWireBytes:
		length, ln := binary.Uvarint(buf)
		if ln <= 0 {
			return 0, 0, nil, nil, errMalformedProtobuf
		}
		buf = buf[ln:]
		if length > uint64(len(buf)) {
			return 0, 0, nil, nil, errMalformedProtobuf
		}
		l := int(length)
		return fieldNum, wireType, buf[:l], buf[l:], nil
	case pbWireFixed32:
		if len(buf) < 4 {
			return 0, 0, nil, nil, errMalformedProtobuf
		}
		return fieldNum, wireType, buf[:4], buf[4:], nil
	default:
		return 0, 0, nil, nil, errMalformedProtobuf
	}
}
