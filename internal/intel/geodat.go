// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package intel

import (
	"container/list"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// Wire types defined by Protocol Buffers binary encoding specification.
	pbWireVarint  = 0
	pbWireFixed64 = 1
	pbWireBytes   = 2
	pbWireFixed32 = 5

	// V2Ray GeoSite Domain.Type enum values.
	geoDomainPlain         = 0 // substring match
	geoDomainRegex         = 1 // regular expression
	geoDomainRoot          = 2 // domain and subdomains
	geoDomainFull          = 3 // exact hostname
	maxGeoCacheKeys        = 512
	maxRegexPerGeoSiteTag  = 256
	maxGeoSiteRegexLen     = 256
)

func readBoundedGeoFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil && fi.Size() > maxGeoDownloadBytes {
		return nil, fmt.Errorf("file size %d exceeds %d byte safety cap", fi.Size(), maxGeoDownloadBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxGeoDownloadBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxGeoDownloadBytes {
		return nil, fmt.Errorf("file exceeds %d byte safety cap", maxGeoDownloadBytes)
	}
	return data, nil
}

var errMalformedProtobuf = errors.New("malformed protobuf wire stream")

type flatV4Range struct {
	start   uint32
	end     uint32
	codeOff uint32
	codeLen uint16
}

type flatV6Range struct {
	start   u128
	end     u128
	codeOff uint32
	codeLen uint16
}

type u128Pos struct {
	v        u128
	overflow bool // represents 2^128 (exclusive upper bound for ffff:...:ffff)
}

func (a u128Pos) cmp(b u128Pos) int {
	if a.overflow != b.overflow {
		if a.overflow {
			return 1
		}
		return -1
	}
	if a.overflow {
		return 0
	}
	return a.v.cmp(b.v)
}

func u128NextPos(v u128) u128Pos {
	next, ok := v.addOne()
	if !ok {
		return u128Pos{overflow: true}
	}
	return u128Pos{v: next}
}

func (p u128Pos) subOne() u128 {
	if p.overflow {
		return u128{hi: ^uint64(0), lo: ^uint64(0)}
	}
	if p.v.lo == 0 {
		return u128{hi: p.v.hi - 1, lo: ^uint64(0)}
	}
	return u128{hi: p.v.hi, lo: p.v.lo - 1}
}

// GeoIPDB provides lazy, memory-efficient matching against standard V2Ray
// geoip.dat binary files using a pure zero-dependency wire decoder.
// Single-code Match() queries decode only requested codes lazily; once reverse
// LookupCodes() is invoked, all codes are merged into a unified O(log M) disjoint
// flat interval index and both raw protobuf payloads and per-code sets are freed.
type GeoIPDB struct {
	codesCount int
	raw        map[string][][]byte // lower(country_code) -> raw GeoIP message payloads (freed once allLoaded)

	mu         sync.RWMutex
	compiled   map[string]*IPSet // lazy per-code cache before allLoaded; freed once allLoaded
	allLoaded  bool
	sortedKeys []string
	codeToID   map[string]uint16
	flatV4     []flatV4Range
	flatV6     []flatV6Range
	codeSlab   []uint16
}

// LoadGeoIPFile reads and indexes a V2Ray geoip.dat file from disk.
func LoadGeoIPFile(path string) (*GeoIPDB, error) {
	data, err := readBoundedGeoFile(path)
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

// ValidateContent verifies that inner CIDR records decode cleanly and that the database
// contains usable IP prefixes (preventing corrupt or shell-only downloads from replacing live data).
func (db *GeoIPDB) ValidateContent() error {
	if db == nil || db.codesCount == 0 {
		return fmt.Errorf("geoip database has no country/category entries")
	}
	db.mu.RLock()
	defer db.mu.RUnlock()
	totalCIDRs := 0
	cnCIDRs := 0
	for code, entries := range db.raw {
		for _, entry := range entries {
			rem := entry
			for len(rem) > 0 {
				fieldNum, wireType, val, next, err := consumePBField(rem)
				if err != nil {
					return fmt.Errorf("geoip %q malformed inner protobuf: %w", code, err)
				}
				rem = next
				if fieldNum == 2 && wireType == pbWireBytes {
					if _, ok := decodePBCIDR(val); ok {
						totalCIDRs++
						if code == "cn" {
							cnCIDRs++
						}
					}
				}
			}
		}
	}
	if totalCIDRs == 0 {
		return fmt.Errorf("geoip database contains zero valid CIDR entries")
	}
	// If the file looks like a full GeoIP DB (>10 country codes), ensure "cn" is non-empty.
	if db.codesCount > 10 && cnCIDRs == 0 {
		return fmt.Errorf("geoip database missing required 'cn' CIDR entries")
	}
	return nil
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
		_, ok := db.codeToID[key]
		return ok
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
	if db.allLoaded {
		wantID, ok := db.codeToID[key]
		if !ok {
			db.mu.RUnlock()
			return false
		}
		ids := db.lookupIDsLocked(ip)
		db.mu.RUnlock()
		for _, id := range ids {
			if id == wantID {
				return true
			}
		}
		return false
	}
	set, cached := db.compiled[key]
	db.mu.RUnlock()
	if cached {
		return set.Contains(ip)
	}

	db.mu.Lock()
	if db.allLoaded {
		wantID, ok := db.codeToID[key]
		if !ok {
			db.mu.Unlock()
			return false
		}
		ids := db.lookupIDsLocked(ip)
		db.mu.Unlock()
		for _, id := range ids {
			if id == wantID {
				return true
			}
		}
		return false
	}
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
// (e.g. ["us", "cloudflare"] or ["cn"]). On first call, all sets are merged into a single
// disjoint sorted flat interval index for O(log M) reverse lookups and minimal router RAM.
func (db *GeoIPDB) LookupCodes(ip net.IP) []string {
	if db == nil || ip == nil || db.codesCount == 0 {
		return nil
	}
	db.mu.RLock()
	loaded := db.allLoaded
	db.mu.RUnlock()

	if !loaded {
		db.mu.Lock()
		if !db.allLoaded {
			db.buildFlatIndexLocked()
			db.mu.Unlock()
			debug.FreeOSMemory()
		} else {
			db.mu.Unlock()
		}
	}

	db.mu.RLock()
	ids := db.lookupIDsLocked(ip)
	if len(ids) == 0 {
		db.mu.RUnlock()
		return nil
	}
	matched := make([]string, len(ids))
	for i, id := range ids {
		matched[i] = db.sortedKeys[id]
	}
	db.mu.RUnlock()
	return matched
}

func (db *GeoIPDB) lookupIDsLocked(ip net.IP) []uint16 {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return nil
	}
	addr = addr.Unmap()
	if addr.Is4() {
		if len(db.flatV4) == 0 {
			return nil
		}
		b4 := addr.As4()
		val := binary.BigEndian.Uint32(b4[:])
		idx := sort.Search(len(db.flatV4), func(i int) bool {
			return db.flatV4[i].end >= val
		})
		if idx < len(db.flatV4) && db.flatV4[idx].start <= val {
			r := db.flatV4[idx]
			return db.codeSlab[r.codeOff : r.codeOff+uint32(r.codeLen)]
		}
		return nil
	}
	if len(db.flatV6) == 0 {
		return nil
	}
	b16 := addr.As16()
	val := u128{
		hi: binary.BigEndian.Uint64(b16[0:8]),
		lo: binary.BigEndian.Uint64(b16[8:16]),
	}
	idx := sort.Search(len(db.flatV6), func(i int) bool {
		return db.flatV6[i].end.cmp(val) >= 0
	})
	if idx < len(db.flatV6) && db.flatV6[idx].start.cmp(val) <= 0 {
		r := db.flatV6[idx]
		return db.codeSlab[r.codeOff : r.codeOff+uint32(r.codeLen)]
	}
	return nil
}

func (db *GeoIPDB) buildFlatIndexLocked() {
	keys := make([]string, 0, len(db.raw))
	for code := range db.raw {
		keys = append(keys, code)
	}
	sort.Strings(keys)
	if len(keys) > 65535 {
		keys = keys[:65535]
	}
	codeToID := make(map[string]uint16, len(keys))
	for i, k := range keys {
		codeToID[k] = uint16(i)
	}

	type v4Ev struct {
		pos   uint64
		id    uint16
		delta int8
	}
	type v6Ev struct {
		pos   u128Pos
		id    uint16
		delta int8
	}
	var ev4 []v4Ev
	var ev6 []v6Ev

	for i, code := range keys {
		id := uint16(i)
		set, ok := db.compiled[code]
		if !ok || set == nil {
			set = decodeGeoIPSet(db.raw[code])
		}
		for _, r := range set.v4Ranges {
			ev4 = append(ev4, v4Ev{pos: uint64(r.start), id: id, delta: 1})
			ev4 = append(ev4, v4Ev{pos: uint64(r.end) + 1, id: id, delta: -1})
		}
		for _, r := range set.v6Ranges {
			ev6 = append(ev6, v6Ev{pos: u128Pos{v: r.start}, id: id, delta: 1})
			ev6 = append(ev6, v6Ev{pos: u128NextPos(r.end), id: id, delta: -1})
		}
	}

	var codeSlab []uint16
	slabDedup := make(map[string]uint32, len(keys)*2)
	var keyScratch []byte
	internCodes := func(ids []uint16) (uint32, uint16) {
		keyScratch = keyScratch[:0]
		for _, id := range ids {
			keyScratch = append(keyScratch, byte(id>>8), byte(id))
		}
		if off, ok := slabDedup[string(keyScratch)]; ok {
			return off, uint16(len(ids))
		}
		off := uint32(len(codeSlab))
		codeSlab = append(codeSlab, ids...)
		slabDedup[string(keyScratch)] = off
		return off, uint16(len(ids))
	}

	var flatV4 []flatV4Range
	if len(ev4) > 0 {
		sort.Slice(ev4, func(i, j int) bool { return ev4[i].pos < ev4[j].pos })
		active := make(map[uint16]int, 8)
		var curIDs []uint16
		var prevPos uint64
		for i := 0; i < len(ev4); {
			pos := ev4[i].pos
			if i > 0 && pos > prevPos && len(active) > 0 {
				curIDs = curIDs[:0]
				for id := range active {
					curIDs = append(curIDs, id)
				}
				sort.Slice(curIDs, func(a, b int) bool { return curIDs[a] < curIDs[b] })
				off, ln := internCodes(curIDs)
				s, e := uint32(prevPos), uint32(pos-1)
				if n := len(flatV4); n > 0 && flatV4[n-1].codeOff == off && flatV4[n-1].codeLen == ln && flatV4[n-1].end < ^uint32(0) && flatV4[n-1].end+1 == s {
					flatV4[n-1].end = e
				} else {
					flatV4 = append(flatV4, flatV4Range{start: s, end: e, codeOff: off, codeLen: ln})
				}
			}
			for i < len(ev4) && ev4[i].pos == pos {
				active[ev4[i].id] += int(ev4[i].delta)
				if active[ev4[i].id] <= 0 {
					delete(active, ev4[i].id)
				}
				i++
			}
			prevPos = pos
		}
	}

	var flatV6 []flatV6Range
	if len(ev6) > 0 {
		sort.Slice(ev6, func(i, j int) bool { return ev6[i].pos.cmp(ev6[j].pos) < 0 })
		active := make(map[uint16]int, 8)
		var curIDs []uint16
		var prevPos u128Pos
		for i := 0; i < len(ev6); {
			pos := ev6[i].pos
			if i > 0 && pos.cmp(prevPos) > 0 && len(active) > 0 {
				curIDs = curIDs[:0]
				for id := range active {
					curIDs = append(curIDs, id)
				}
				sort.Slice(curIDs, func(a, b int) bool { return curIDs[a] < curIDs[b] })
				off, ln := internCodes(curIDs)
				s, e := prevPos.v, pos.subOne()
				if n := len(flatV6); n > 0 && flatV6[n-1].codeOff == off && flatV6[n-1].codeLen == ln {
					if nextEnd, ok := flatV6[n-1].end.addOne(); ok && nextEnd.cmp(s) == 0 {
						flatV6[n-1].end = e
					} else {
						flatV6 = append(flatV6, flatV6Range{start: s, end: e, codeOff: off, codeLen: ln})
					}
				} else {
					flatV6 = append(flatV6, flatV6Range{start: s, end: e, codeOff: off, codeLen: ln})
				}
			}
			for i < len(ev6) && ev6[i].pos.cmp(pos) == 0 {
				active[ev6[i].id] += int(ev6[i].delta)
				if active[ev6[i].id] <= 0 {
					delete(active, ev6[i].id)
				}
				i++
			}
			prevPos = pos
		}
	}

	db.sortedKeys = keys
	db.codeToID = codeToID
	db.flatV4 = flatV4
	db.flatV6 = flatV6
	db.codeSlab = codeSlab
	db.raw = nil      // free raw 16+ MB protobuf payloads
	db.compiled = nil // free duplicate per-code IPSets now served by unified flat index
	db.allLoaded = true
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

type geoSiteSpan struct {
	offset int64
	length uint32
}

// GeoSiteDB provides lazy, memory-efficient matching against standard V2Ray
// geosite.dat binary files, supporting Plain, Regex, RootDomain, Full rules and
// `@attr` / `@!attr` attribute filtering with bounded LRU caching.
// When loaded from disk via LoadGeoSiteFile, only a tiny tag->file-offset index
// is kept in RAM (~0 MB payload resident) and individual tag payloads are read
// on demand via ReadAt only when a policy rule actually queries that tag.
type GeoSiteDB struct {
	filePath    string
	fileSize    int64
	fileModTime time.Time
	spans       map[string][]geoSiteSpan // disk-backed immutable offset index (LoadGeoSiteFile)
	raw         map[string][][]byte      // in-memory fallback (ParseGeoSiteData)

	mu       sync.Mutex
	lru      *list.List
	compiled map[string]*list.Element
}

type geoSiteCacheEntry struct {
	key     string
	matcher *geoSiteMatcher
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

type geoFileCursor struct {
	r     io.ReaderAt
	pos   int64
	limit int64
}

func (c *geoFileCursor) readVarint() (uint64, error) {
	rem := c.limit - c.pos
	if rem <= 0 {
		return 0, errMalformedProtobuf
	}
	n := int64(binary.MaxVarintLen64)
	if rem < n {
		n = rem
	}
	var buf [binary.MaxVarintLen64]byte
	readN, err := c.r.ReadAt(buf[:n], c.pos)
	if err != nil && !errors.Is(err, io.EOF) {
		return 0, err
	}
	if readN <= 0 {
		return 0, errMalformedProtobuf
	}
	v, vn := binary.Uvarint(buf[:readN])
	if vn <= 0 {
		return 0, errMalformedProtobuf
	}
	c.pos += int64(vn)
	return v, nil
}

func (c *geoFileCursor) readFieldHeader() (fieldNum, wireType uint64, err error) {
	tag, err := c.readVarint()
	if err != nil {
		return 0, 0, err
	}
	fieldNum = tag >> 3
	wireType = tag & 0x07
	if fieldNum == 0 {
		return 0, 0, errMalformedProtobuf
	}
	return fieldNum, wireType, nil
}

func (c *geoFileCursor) skipField(wireType uint64) error {
	switch wireType {
	case pbWireVarint:
		_, err := c.readVarint()
		return err
	case pbWireFixed64:
		if c.limit-c.pos < 8 {
			return errMalformedProtobuf
		}
		c.pos += 8
		return nil
	case pbWireBytes:
		length, err := c.readVarint()
		if err != nil {
			return err
		}
		if length > uint64(c.limit-c.pos) {
			return errMalformedProtobuf
		}
		c.pos += int64(length)
		return nil
	case pbWireFixed32:
		if c.limit-c.pos < 4 {
			return errMalformedProtobuf
		}
		c.pos += 4
		return nil
	default:
		return errMalformedProtobuf
	}
}

func extractFirstStringFieldAt(r io.ReaderAt, start, end int64, targetField uint64) (string, error) {
	sub := geoFileCursor{r: r, pos: start, limit: end}
	for sub.pos < sub.limit {
		fieldNum, wireType, err := sub.readFieldHeader()
		if err != nil {
			return "", err
		}
		if fieldNum == targetField && wireType == pbWireBytes {
			length, err := sub.readVarint()
			if err != nil {
				return "", err
			}
			if length > uint64(sub.limit-sub.pos) || length > 4096 {
				return "", errMalformedProtobuf
			}
			buf := make([]byte, int(length))
			n, err := r.ReadAt(buf, sub.pos)
			if err != nil && !errors.Is(err, io.EOF) {
				return "", err
			}
			if n != len(buf) {
				return "", errMalformedProtobuf
			}
			return string(buf), nil
		}
		if err := sub.skipField(wireType); err != nil {
			return "", err
		}
	}
	return "", nil
}

func indexGeoSiteReaderAt(r io.ReaderAt, fileSize int64) (map[string][]geoSiteSpan, error) {
	spans := make(map[string][]geoSiteSpan, 64)
	cur := geoFileCursor{r: r, pos: 0, limit: fileSize}
	for cur.pos < cur.limit {
		fieldNum, wireType, err := cur.readFieldHeader()
		if err != nil {
			return nil, err
		}
		if fieldNum == 1 && wireType == pbWireBytes {
			length, err := cur.readVarint()
			if err != nil {
				return nil, err
			}
			if length > uint64(cur.limit-cur.pos) || length > uint64(maxGeoDownloadBytes) {
				return nil, errMalformedProtobuf
			}
			entryStart := cur.pos
			entryEnd := entryStart + int64(length)
			tag, err := extractFirstStringFieldAt(r, entryStart, entryEnd, 1)
			if err != nil {
				return nil, err
			}
			tag = strings.ToLower(strings.TrimSpace(tag))
			if tag != "" {
				spans[tag] = append(spans[tag], geoSiteSpan{
					offset: entryStart,
					length: uint32(length),
				})
			}
			cur.pos = entryEnd
			continue
		}
		if err := cur.skipField(wireType); err != nil {
			return nil, err
		}
	}
	return spans, nil
}

// LoadGeoSiteFile builds a compact disk-offset index for a V2Ray geosite.dat file
// without pinning the raw file contents in router RAM.
func LoadGeoSiteFile(path string) (*GeoSiteDB, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read geosite file %q: %w", path, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat geosite file %q: %w", path, err)
	}
	if fi.Size() > maxGeoDownloadBytes {
		return nil, fmt.Errorf("read geosite file %q: file size %d exceeds %d byte safety cap", path, fi.Size(), maxGeoDownloadBytes)
	}
	spans, err := indexGeoSiteReaderAt(f, fi.Size())
	if err != nil {
		return nil, fmt.Errorf("parse geosite file %q: %w", path, err)
	}
	return &GeoSiteDB{
		filePath:    path,
		fileSize:    fi.Size(),
		fileModTime: fi.ModTime(),
		spans:       spans,
		lru:         list.New(),
		compiled:    make(map[string]*list.Element, 8),
	}, nil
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
		lru:      list.New(),
		compiled: make(map[string]*list.Element, 8),
	}, nil
}

// TagsCount returns the number of distinct site tags indexed in the file.
func (db *GeoSiteDB) TagsCount() int {
	if db == nil {
		return 0
	}
	if db.filePath != "" {
		return len(db.spans)
	}
	return len(db.raw)
}

func (db *GeoSiteDB) readTagPayloads(tag string) [][]byte {
	if db == nil {
		return nil
	}
	if db.raw != nil {
		return db.raw[tag]
	}
	spans := db.spans[tag]
	if db.filePath == "" || len(spans) == 0 {
		return nil
	}
	f, err := os.Open(db.filePath)
	if err != nil {
		return nil
	}
	defer f.Close()
	if fi, stErr := f.Stat(); stErr != nil || fi.Size() != db.fileSize || (!db.fileModTime.IsZero() && !fi.ModTime().Equal(db.fileModTime)) {
		return nil
	}
	payloads := make([][]byte, 0, len(spans))
	for _, sp := range spans {
		if sp.length == 0 || int64(sp.length) > maxGeoDownloadBytes {
			continue
		}
		buf := make([]byte, sp.length)
		n, rErr := f.ReadAt(buf, sp.offset)
		if (rErr != nil && !errors.Is(rErr, io.EOF)) || n != len(buf) {
			return nil
		}
		payloads = append(payloads, buf)
	}
	return payloads
}

// ValidateContent verifies inner domain protobuf records decode cleanly and contain usable rules.
func (db *GeoSiteDB) ValidateContent() error {
	if db == nil || db.TagsCount() == 0 {
		return fmt.Errorf("geosite database has no domain tag entries")
	}
	validateEntry := func(tag string, entry []byte) (int, error) {
		count := 0
		rem := entry
		for len(rem) > 0 {
			fieldNum, wireType, val, next, err := consumePBField(rem)
			if err != nil {
				return 0, fmt.Errorf("geosite %q malformed inner protobuf: %w", tag, err)
			}
			rem = next
			if fieldNum == 2 && wireType == pbWireBytes && len(val) > 0 {
				count++
			}
		}
		return count, nil
	}
	totalDomains := 0
	if db.filePath != "" {
		f, err := os.Open(db.filePath)
		if err != nil {
			return fmt.Errorf("open geosite file %q: %w", db.filePath, err)
		}
		defer f.Close()
		var scratch []byte
		for tag, spans := range db.spans {
			for _, sp := range spans {
				if cap(scratch) < int(sp.length) {
					scratch = make([]byte, sp.length)
				}
				buf := scratch[:sp.length]
				n, rErr := f.ReadAt(buf, sp.offset)
				if (rErr != nil && !errors.Is(rErr, io.EOF)) || n != len(buf) {
					return fmt.Errorf("geosite %q truncated span at offset %d", tag, sp.offset)
				}
				cnt, vErr := validateEntry(tag, buf)
				if vErr != nil {
					return vErr
				}
				totalDomains += cnt
			}
		}
	} else {
		for tag, entries := range db.raw {
			for _, entry := range entries {
				cnt, vErr := validateEntry(tag, entry)
				if vErr != nil {
					return vErr
				}
				totalDomains += cnt
			}
		}
	}
	if totalDomains == 0 {
		return fmt.Errorf("geosite database contains zero valid domain entries")
	}
	return nil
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

	db.mu.Lock()
	if elem, ok := db.compiled[key]; ok {
		db.lru.MoveToFront(elem)
		m := elem.Value.(*geoSiteCacheEntry).matcher
		db.mu.Unlock()
		return m.match(host)
	}
	db.mu.Unlock()

	tag, attr, negate := splitGeoSiteQuery(key)
	payloads := db.readTagPayloads(tag)
	var built *geoSiteMatcher
	if len(payloads) > 0 {
		built = decodeGeoSiteMatcher(payloads, attr, negate)
	}

	db.mu.Lock()
	if elem, ok := db.compiled[key]; ok {
		db.lru.MoveToFront(elem)
		m := elem.Value.(*geoSiteCacheEntry).matcher
		db.mu.Unlock()
		return m.match(host)
	}
	if db.lru == nil {
		db.lru = list.New()
	}
	if db.lru.Len() >= maxGeoCacheKeys {
		if oldest := db.lru.Back(); oldest != nil {
			oldEnt := oldest.Value.(*geoSiteCacheEntry)
			delete(db.compiled, oldEnt.key)
			db.lru.Remove(oldest)
		}
	}
	elem := db.lru.PushFront(&geoSiteCacheEntry{key: key, matcher: built})
	db.compiled[key] = elem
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
					if len(dVal) <= maxGeoSiteRegexLen && len(m.regexps) < maxRegexPerGeoSiteTag {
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
