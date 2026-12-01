// SPDX-License-Identifier: GPL-3.0-or-later

package intel

import (
	"context"
	"errors"
	"net"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
)

var _ pkgintel.Hub = (*Hub)(nil)

// DialFunc performs a protected outbound dial that bypasses NFQUEUE.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// Built-in well-known shared CDN prefixes to minimize false positives when
// DNS edge nodes rotate across a shared CDN pool.
var defaultSharedCDNCIDRs = []string{
	// Cloudflare IPv4
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
	"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
	"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
	"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	// Cloudflare IPv6
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
	"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
	// Fastly
	"23.235.32.0/20", "43.249.72.0/22", "103.244.50.0/24", "104.156.80.0/20",
	"146.75.0.0/17", "151.101.0.0/16", "157.52.64.0/18", "167.82.0.0/17",
	"185.31.16.0/22", "199.27.72.0/21", "199.232.0.0/16", "2a04:4e40::/32", "2a04:4e42::/32",
}

var privateNets []*net.IPNet

func init() {
	cidrs := []string{
		"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
		"127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10",
		"224.0.0.0/4", "240.0.0.0/4",
		"::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
	}
	for _, c := range cidrs {
		_, ipNet, err := net.ParseCIDR(c)
		if err == nil {
			privateNets = append(privateNets, ipNet)
		}
	}
}

type ipRecord struct {
	domains   map[string]time.Time
	lastTouch time.Time
}

type verifyEntry struct {
	ips       map[string]struct{}
	prefixes  map[string]struct{} // /16 for IPv4 GeoDNS clusters, /48 for IPv6
	providers map[string]struct{} // major cloud/CDN providers of the real upstream IPs
	hasV4     bool                // upstream returned at least one IPv4 A record
	hasV6     bool                // upstream returned at least one IPv6 AAAA record
	failed    bool                // negative cache entry to prevent repeat DoS queries
	expiresAt time.Time
}

type ptrEntry struct {
	provider  string
	expiresAt time.Time
}

type akamaiPoPEntry struct {
	zones     map[string]struct{}
	expiresAt time.Time
}

type peerObs struct {
	prefix string
	ts     time.Time
}

type fanoutTracker struct {
	obs       []peerObs
	lastTouch time.Time
}

type portObservation struct {
	port uint16
	ts   time.Time
}

type hopTracker struct {
	obs       []portObservation
	lastTouch time.Time
}

type splitPairObs struct {
	sawGET    bool
	sawPOST   bool
	lastTouch time.Time
}

type tlsSplitObs struct {
	sawUpload   bool
	sawDownload bool
	lastTouch   time.Time
}

type endpointRiskEntry struct {
	signals   map[string]int // signalName -> max weight observed
	flows     int
	lastTouch time.Time
}

type dnsTunnelEntry struct {
	hits      []time.Time
	lastTouch time.Time
}

// Hub implements pkg/intel.Hub with strict memory bounds, concurrency caps,
// startup warmup grace, offline IP/Domain lists, V2Ray geoip/geosite databases,
// and runtime dynamic IP blocklisting.
type Hub struct {
	cfg           config.IntelConfig
	startedAt     time.Time
	protectedDial DialFunc
	resolver      *net.Resolver
	cdnNets       []*net.IPNet
	localIfaceIPs map[string]struct{} // router's own interface IPs (protected from blacklist_src lockout)
	verifySem     chan struct{}       // caps concurrent upstream lookups to prevent worker-starvation DoS

	dnsMu        sync.RWMutex
	ipIndex      map[string]*ipRecord
	dynCDNPrefix map[string]time.Time // /24 (IPv4) or /56 (IPv6) prefixes learned from local multi-tenant CDN DNS

	verifyMu       sync.RWMutex
	verifyCache    map[string]*verifyEntry
	verifyInflight map[string]struct{}

	ptrMu       sync.RWMutex
	ptrCache    map[string]*ptrEntry
	ptrInflight map[string]struct{}

	akamaiPoPMu    sync.RWMutex
	akamaiPoPZones map[string]*akamaiPoPEntry

	accelSessMu   sync.RWMutex
	accelSessions map[string]accelSession

	lookupMu    sync.RWMutex
	lookupCache map[string]*lookupEntry

	hopMu       sync.Mutex
	hopTrackers map[string]*hopTracker

	splitMu    sync.Mutex
	splitPairs map[string]splitPairObs

	tlsSplitMu    sync.Mutex
	tlsSplitPairs map[string]tlsSplitObs

	endpointMu       sync.Mutex
	endpointTrackers map[string]*endpointRiskEntry

	epStatMu    sync.Mutex
	epStats     map[string]*epAggregateEntry
	epSubnets24 map[string]*epSubnetEntry

	dnsTunMu       sync.Mutex
	dnsTunTrackers map[string]*dnsTunnelEntry

	fanoutMu       sync.Mutex
	fanoutTrackers map[string]*fanoutTracker

	udpSockMu       sync.Mutex
	udpSockTrackers map[string]*fanoutTracker

	listMu          sync.RWMutex
	ipLists         map[string]*IPSet
	domainLists     map[string]*DomainTrie
	whitelist       *accessList
	blacklist       *accessList
	geoIP           *GeoIPDB
	geoIPPath       string
	geoIPSize       int64
	geoIPModTime    time.Time
	geoSite         *GeoSiteDB
	geoSitePath     string
	geoSiteSize     int64
	geoSiteModTime  time.Time
	geoLastErr      string
	geoLookupMu     sync.RWMutex
	geoLookupCache  map[string]pkgintel.IPGeoInfo
	accel           *gameAccelClassifier

	blockMu       sync.RWMutex
	blocked       map[string]pkgintel.BlockedEntry
	autoListMu    sync.RWMutex
	autoWhitelist map[string]pkgintel.AutoListEntry
	autoBlacklist map[string]pkgintel.AutoListEntry
}

type lookupEntry struct {
	ips       []string
	failed    bool
	expiresAt time.Time
}

// NewHub constructs a bounded cross-layer intelligence hub.
func NewHub(cfg config.IntelConfig, protectedDial DialFunc) *Hub {
	if cfg.DNSCacheMaxEntries <= 0 {
		cfg.DNSCacheMaxEntries = 8192
	}
	if cfg.DNSMinTTL <= 0 {
		cfg.DNSMinTTL = 2 * time.Minute
	}
	if cfg.DNSMaxTTL <= 0 {
		cfg.DNSMaxTTL = time.Hour
	}
	if cfg.VerifyTimeout <= 0 {
		cfg.VerifyTimeout = 1200 * time.Millisecond
	}
	if cfg.PortHopWindow <= 0 {
		cfg.PortHopWindow = 60 * time.Second
	}
	if cfg.PortHopThreshold <= 1 {
		cfg.PortHopThreshold = 4
	}
	if cfg.PortHopMaxTracked <= 0 {
		cfg.PortHopMaxTracked = 4096
	}

	cdnNets := make([]*net.IPNet, 0, len(defaultSharedCDNCIDRs)+len(cfg.SharedCDNCIDRs))
	for _, c := range append(append([]string{}, defaultSharedCDNCIDRs...), cfg.SharedCDNCIDRs...) {
		if _, ipNet, err := net.ParseCIDR(c); err == nil {
			cdnNets = append(cdnNets, ipNet)
		}
	}

	var res *net.Resolver
	if cfg.EnableUpstreamVerify {
		upstream := strings.TrimSpace(cfg.UpstreamDNS)
		res = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				target := address
				if upstream != "" {
					target = upstream
				}
				if protectedDial != nil {
					return protectedDial(ctx, network, target)
				}
				var d net.Dialer
				return d.DialContext(ctx, network, target)
			},
		}
	}

	h := &Hub{
		cfg:           cfg,
		startedAt:     time.Now(),
		protectedDial: protectedDial,
		resolver:      res,
		cdnNets:       cdnNets,
		localIfaceIPs: discoverLocalInterfaceIPs(),
		verifySem:        make(chan struct{}, 8),
		ipIndex:          make(map[string]*ipRecord, 256),
		dynCDNPrefix:     make(map[string]time.Time, 64),
		verifyCache:      make(map[string]*verifyEntry, 128),
		verifyInflight:   make(map[string]struct{}, 16),
		ptrCache:         make(map[string]*ptrEntry, 128),
		ptrInflight:      make(map[string]struct{}, 16),
		akamaiPoPZones:   make(map[string]*akamaiPoPEntry, 64),
		accelSessions:    make(map[string]accelSession, 32),
		lookupCache:      make(map[string]*lookupEntry, 64),
		hopTrackers:      make(map[string]*hopTracker, 128),
		splitPairs:       make(map[string]splitPairObs, 64),
		tlsSplitPairs:    make(map[string]tlsSplitObs, 64),
		endpointTrackers: make(map[string]*endpointRiskEntry, 128),
		epStats:          make(map[string]*epAggregateEntry, 256),
		epSubnets24:      make(map[string]*epSubnetEntry, 128),
		dnsTunTrackers:   make(map[string]*dnsTunnelEntry, 64),
		fanoutTrackers:   make(map[string]*fanoutTracker, 64),
		udpSockTrackers:  make(map[string]*fanoutTracker, 64),
		ipLists:        make(map[string]*IPSet),
		domainLists:    make(map[string]*DomainTrie),
		geoLookupCache: make(map[string]pkgintel.IPGeoInfo, 256),
		whitelist:      newEmptyAccessList(),
		blacklist:     newEmptyAccessList(),
		accel:         newGameAccelClassifier(cfg.AcceleratorDomains, cfg.AcceleratorCIDRs),
		blocked:       make(map[string]pkgintel.BlockedEntry),
		autoWhitelist: make(map[string]pkgintel.AutoListEntry),
		autoBlacklist: make(map[string]pkgintel.AutoListEntry),
	}
	_ = h.ReloadLists(cfg.IPLists, cfg.DomainLists)
	_ = h.ReloadAccessLists(cfg.WhitelistEntries, cfg.BlacklistEntries, cfg.WhitelistFile, cfg.BlacklistFile)
	_ = h.ReloadGeoData(cfg.GeoIPFile, cfg.GeoSiteFile)
	return h
}

// GeoUpdateSettings exposes live GeoIP/GeoSite auto-update configuration.
type GeoUpdateSettings struct {
	AutoUpdate  bool
	Interval    time.Duration
	GeoIPPath   string
	GeoSitePath string
	GeoIPURL    string
	GeoSiteURL  string
}

// GeoUpdateConfig returns the current GeoIP/GeoSite auto-update settings.
func (h *Hub) GeoUpdateConfig() GeoUpdateSettings {
	h.listMu.RLock()
	defer h.listMu.RUnlock()
	interval := h.cfg.GeoUpdateInterval
	if interval <= 0 {
		interval = 7 * 24 * time.Hour
	}
	return GeoUpdateSettings{
		AutoUpdate:  h.cfg.GeoAutoUpdate,
		Interval:    interval,
		GeoIPPath:   strings.TrimSpace(h.cfg.GeoIPFile),
		GeoSitePath: strings.TrimSpace(h.cfg.GeoSiteFile),
		GeoIPURL:    strings.TrimSpace(h.cfg.GeoIPURL),
		GeoSiteURL:  strings.TrimSpace(h.cfg.GeoSiteURL),
	}
}

// UpdateGeoConfig updates GeoIP/GeoSite auto-update settings on hot-reload.
func (h *Hub) UpdateGeoConfig(autoUpdate bool, interval time.Duration, geoIPPath, geoSitePath, geoIPURL, geoSiteURL string) {
	h.listMu.Lock()
	h.cfg.GeoAutoUpdate = autoUpdate
	if interval > 0 {
		h.cfg.GeoUpdateInterval = interval
	}
	h.cfg.GeoIPFile = strings.TrimSpace(geoIPPath)
	h.cfg.GeoSiteFile = strings.TrimSpace(geoSitePath)
	h.cfg.GeoIPURL = strings.TrimSpace(geoIPURL)
	h.cfg.GeoSiteURL = strings.TrimSpace(geoSiteURL)
	h.listMu.Unlock()
}

// SetGeoLastUpdateError records the most recent GeoIP/GeoSite updater status string.
func (h *Hub) SetGeoLastUpdateError(errStr string) {
	h.listMu.Lock()
	h.geoLastErr = errStr
	h.listMu.Unlock()
}

// ReloadGeoData loads V2Ray geoip.dat and/or geosite.dat files atomically.
// Missing files (os.ErrNotExist) are tolerated gracefully so first-boot auto-update
// can download them into the configured path without blocking daemon startup.
func (h *Hub) ReloadGeoData(geoIPPath, geoSitePath string) error {
	var nextGeoIP *GeoIPDB
	var nextGeoIPSize int64
	var nextGeoIPMod time.Time
	var nextGeoSite *GeoSiteDB
	var nextGeoSiteSize int64
	var nextGeoSiteMod time.Time
	if p := strings.TrimSpace(geoIPPath); p != "" {
		db, err := LoadGeoIPFile(p)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return err
			}
		} else {
			nextGeoIP = db
			if st, stErr := os.Stat(p); stErr == nil {
				nextGeoIPSize = st.Size()
				nextGeoIPMod = st.ModTime()
			}
		}
	}
	if p := strings.TrimSpace(geoSitePath); p != "" {
		db, err := LoadGeoSiteFile(p)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return err
			}
		} else {
			nextGeoSite = db
			if st, stErr := os.Stat(p); stErr == nil {
				nextGeoSiteSize = st.Size()
				nextGeoSiteMod = st.ModTime()
			}
		}
	}
	h.listMu.Lock()
	h.geoIP = nextGeoIP
	h.geoIPPath = strings.TrimSpace(geoIPPath)
	h.geoIPSize = nextGeoIPSize
	h.geoIPModTime = nextGeoIPMod
	h.geoSite = nextGeoSite
	h.geoSitePath = strings.TrimSpace(geoSitePath)
	h.geoSiteSize = nextGeoSiteSize
	h.geoSiteModTime = nextGeoSiteMod
	h.listMu.Unlock()

	h.geoLookupMu.Lock()
	clear(h.geoLookupCache)
	h.geoLookupMu.Unlock()
	if nextGeoIP != nil || nextGeoSite != nil {
		debug.FreeOSMemory()
	}
	return nil
}

// ReloadAccelerators updates custom game accelerator domains/CIDRs atomically on hot-reload.
func (h *Hub) ReloadAccelerators(extraDomains, extraCIDRs []string) {
	next := newGameAccelClassifier(extraDomains, extraCIDRs)
	h.listMu.Lock()
	h.accel = next
	h.cfg.AcceleratorDomains = append([]string(nil), extraDomains...)
	h.cfg.AcceleratorCIDRs = append([]string(nil), extraCIDRs...)
	h.listMu.Unlock()
}

// GeoStats returns current loaded GeoIP/GeoSite/offline list counts for LuCI & API observability.
func (h *Hub) GeoStats() pkgintel.GeoStats {
	h.listMu.RLock()
	defer h.listMu.RUnlock()
	st := pkgintel.GeoStats{
		GeoIPLoaded:        h.geoIP != nil,
		GeoIPFile:          h.geoIPPath,
		GeoIPCodes:         h.geoIP.CodesCount(),
		GeoIPSizeBytes:     h.geoIPSize,
		GeoSiteLoaded:      h.geoSite != nil,
		GeoSiteFile:        h.geoSitePath,
		GeoSiteTags:        h.geoSite.TagsCount(),
		GeoSiteSizeBytes:   h.geoSiteSize,
		GeoAutoUpdate:      h.cfg.GeoAutoUpdate,
		GeoUpdateInterval:  h.cfg.GeoUpdateInterval.String(),
		GeoLastUpdateError: h.geoLastErr,
		IPListsCount:       len(h.ipLists),
		DomainListsCount:   len(h.domainLists),
		AccelCustomDomains: len(h.cfg.AcceleratorDomains),
		AccelCustomCIDRs:   len(h.cfg.AcceleratorCIDRs),
	}
	if !h.geoIPModTime.IsZero() {
		st.GeoIPUpdatedAt = h.geoIPModTime.UTC().Format(time.RFC3339)
	}
	if !h.geoSiteModTime.IsZero() {
		st.GeoSiteUpdatedAt = h.geoSiteModTime.UTC().Format(time.RFC3339)
	}
	if h.accel != nil {
		st.AccelVendorsCount = len(h.accel.vendors)
	}
	if h.whitelist != nil {
		st.WhitelistIPs = h.whitelist.ipCount
		st.WhitelistDomains = h.whitelist.domainCount
	}
	if h.blacklist != nil {
		st.BlacklistIPs = h.blacklist.ipCount
		st.BlacklistDomains = h.blacklist.domainCount
	}
	autoWL, autoBL := h.countActiveAutoLists()
	st.AutoWhitelistIPs = autoWL
	st.AutoBlacklistIPs = autoBL
	st.WhitelistIPs += autoWL
	st.BlacklistIPs += autoBL
	return st
}

// SetGeoIP replaces the in-memory GeoIP database (useful for tests and custom loaders).
func (h *Hub) SetGeoIP(db *GeoIPDB) {
	h.listMu.Lock()
	h.geoIP = db
	h.listMu.Unlock()
}

// SetGeoSite replaces the in-memory GeoSite database (useful for tests and custom loaders).
func (h *Hub) SetGeoSite(db *GeoSiteDB) {
	h.listMu.Lock()
	h.geoSite = db
	h.listMu.Unlock()
}

func (h *Hub) MatchGeoIP(ip net.IP, code string) bool {
	h.listMu.RLock()
	db := h.geoIP
	h.listMu.RUnlock()
	return db.Match(ip, code)
}

// LookupGeoIP returns structured region/country/category classification for ip using
// loaded geoip.dat (ISO country codes + service categories like cloudflare/google/telegram),
// built-in cloud/CDN ranges, domestic China detection, and accelerator vendor databases.
func (h *Hub) LookupGeoIP(ip net.IP) pkgintel.IPGeoInfo {
	if ip == nil {
		return pkgintel.IPGeoInfo{}
	}
	key := ip.String()
	h.geoLookupMu.RLock()
	if cached, ok := h.geoLookupCache[key]; ok {
		h.geoLookupMu.RUnlock()
		return cached
	}
	h.geoLookupMu.RUnlock()

	info := pkgintel.IPGeoInfo{
		IP:      key,
		Private: h.IsPrivateOrLocal(ip),
	}
	if info.Private {
		info.Country = "LAN"
		info.RegionGroup = "private"
	} else {
		h.listMu.RLock()
		db := h.geoIP
		h.listMu.RUnlock()
		if db != nil {
			codes := db.LookupCodes(ip)
			if len(codes) > 0 {
				info.AllCodes = make([]string, 0, len(codes))
				for _, c := range codes {
					up := strings.ToUpper(c)
					info.AllCodes = append(info.AllCodes, up)
					if len(c) == 2 && info.Country == "" && c != "ap" && c != "eu" {
						info.Country = up
					} else if len(c) > 2 {
						info.Categories = append(info.Categories, up)
					}
				}
				if info.Country == "" {
					for _, c := range codes {
						if len(c) == 2 {
							info.Country = strings.ToUpper(c)
							break
						}
					}
				}
			}
		}
		info.DomesticCN = h.IsDomesticCN(ip)
		if info.DomesticCN {
			info.RegionGroup = "domestic_cn"
			if info.Country == "" {
				info.Country = "CN"
			}
		} else {
			info.RegionGroup = "overseas"
		}
		if prov := ipCloudProvider(ip); prov != "" && prov != "china_domestic" {
			info.CloudCDN = prov
		}
		if h.IsPublicDNSResolver(ip) {
			info.Categories = append(info.Categories, "PUBLIC_DNS")
		}
		if matched, vendor := h.ClassifyGameAccelerator(ip, ""); matched {
			info.Accelerator = vendor
		}
	}

	h.geoLookupMu.Lock()
	if len(h.geoLookupCache) >= 4096 {
		dropped := 0
		for k := range h.geoLookupCache {
			delete(h.geoLookupCache, k)
			dropped++
			if dropped >= 512 {
				break
			}
		}
	}
	h.geoLookupCache[key] = info
	h.geoLookupMu.Unlock()
	return info
}

func (h *Hub) MatchGeoSite(domain, tag string) bool {
	h.listMu.RLock()
	db := h.geoSite
	h.listMu.RUnlock()
	return db.Match(domain, tag)
}

// LookupDNS performs a concurrency-bounded, NFQUEUE-bypassed DNS lookup for policy rules.
func (h *Hub) LookupDNS(domain, dnsServer string) []string {
	dom := normalizeDomain(domain)
	if dom == "" {
		return nil
	}
	srv := strings.TrimSpace(dnsServer)
	if srv != "" && !strings.Contains(srv, ":") {
		srv = net.JoinHostPort(srv, "53")
	}
	cacheKey := dom + "|" + srv

	now := time.Now()
	h.lookupMu.RLock()
	ent, ok := h.lookupCache[cacheKey]
	h.lookupMu.RUnlock()
	if ok && now.Before(ent.expiresAt) {
		if ent.failed {
			return nil
		}
		cp := make([]string, len(ent.ips))
		copy(cp, ent.ips)
		return cp
	}

	select {
	case h.verifySem <- struct{}{}:
		defer func() { <-h.verifySem }()
	default:
		return nil
	}

	timeout := h.cfg.VerifyTimeout
	if timeout <= 0 || timeout > 500*time.Millisecond {
		timeout = 500 * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	res := h.resolver
	if srv != "" || res == nil {
		targetSrv := srv
		if targetSrv == "" {
			targetSrv = strings.TrimSpace(h.cfg.UpstreamDNS)
		}
		res = &net.Resolver{
			PreferGo: true,
			Dial: func(dctx context.Context, network, address string) (net.Conn, error) {
				dst := address
				if targetSrv != "" {
					dst = targetSrv
				}
				if h.protectedDial != nil {
					return h.protectedDial(dctx, network, dst)
				}
				var d net.Dialer
				return d.DialContext(dctx, network, dst)
			},
		}
	}

	addrs, err := res.LookupIPAddr(ctx, dom)
	if err != nil || len(addrs) == 0 {
		h.storeLookupEntry(cacheKey, &lookupEntry{failed: true, expiresAt: now.Add(30 * time.Second)}, now)
		return nil
	}
	ips := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if a.IP != nil {
			ips = append(ips, a.IP.String())
		}
	}
	h.storeLookupEntry(cacheKey, &lookupEntry{ips: ips, expiresAt: now.Add(5 * time.Minute)}, now)
	cp := make([]string, len(ips))
	copy(cp, ips)
	return cp
}

func (h *Hub) storeLookupEntry(key string, entry *lookupEntry, now time.Time) {
	h.lookupMu.Lock()
	defer h.lookupMu.Unlock()
	if len(h.lookupCache) >= 2048 {
		for k, v := range h.lookupCache {
			if now.After(v.expiresAt) {
				delete(h.lookupCache, k)
			}
		}
		if len(h.lookupCache) >= 2048 {
			dropped := 0
			for k := range h.lookupCache {
				delete(h.lookupCache, k)
				dropped++
				if dropped >= 512 {
					break
				}
			}
		}
	}
	h.lookupCache[key] = entry
}

const maxDynamicBlockedIPs = 4096

// BlockIP inserts an IP into the bounded runtime dynamic blocklist.
func (h *Hub) BlockIP(ip net.IP, reason string, ttl time.Duration) error {
	if ip == nil {
		return net.InvalidAddrError("nil ip")
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	now := time.Now()
	key := ip.String()

	h.blockMu.Lock()
	defer h.blockMu.Unlock()
	for k, e := range h.blocked {
		if now.After(e.ExpiresAt) {
			delete(h.blocked, k)
		}
	}
	if len(h.blocked) >= maxDynamicBlockedIPs {
		var oldestKey string
		var oldestExp time.Time
		for k, e := range h.blocked {
			if oldestKey == "" || e.ExpiresAt.Before(oldestExp) {
				oldestKey = k
				oldestExp = e.ExpiresAt
			}
		}
		if oldestKey != "" {
			delete(h.blocked, oldestKey)
		}
	}
	if reason == "" {
		reason = "manual-block"
	}
	h.blocked[key] = pkgintel.BlockedEntry{
		IP:        key,
		Reason:    reason,
		AddedAt:   now,
		ExpiresAt: now.Add(ttl),
	}
	return nil
}

// UnblockIP removes an IP from the runtime dynamic blocklist.
func (h *Hub) UnblockIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	h.blockMu.Lock()
	defer h.blockMu.Unlock()
	key := ip.String()
	_, ok := h.blocked[key]
	if ok {
		delete(h.blocked, key)
	}
	return ok
}

// IsBlockedIP reports whether ip is currently blocked in the runtime dynamic blocklist.
func (h *Hub) IsBlockedIP(ip net.IP) (bool, string) {
	if ip == nil {
		return false, ""
	}
	now := time.Now()
	h.blockMu.RLock()
	ent, ok := h.blocked[ip.String()]
	h.blockMu.RUnlock()
	if !ok || now.After(ent.ExpiresAt) {
		return false, ""
	}
	return true, ent.Reason
}

// ListBlockedIPs returns all active non-expired runtime blocklist entries.
func (h *Hub) ListBlockedIPs() []pkgintel.BlockedEntry {
	now := time.Now()
	h.blockMu.Lock()
	defer h.blockMu.Unlock()
	out := make([]pkgintel.BlockedEntry, 0, len(h.blocked))
	for k, e := range h.blocked {
		if now.After(e.ExpiresAt) {
			delete(h.blocked, k)
			continue
		}
		out = append(out, e)
	}
	return out
}

// ReloadLists loads named offline IP/CIDR and domain list files atomically.
func (h *Hub) ReloadLists(ipFiles, domainFiles map[string]string) error {
	nextIP := make(map[string]*IPSet, len(ipFiles))
	for name, path := range ipFiles {
		set, err := LoadIPSetFile(path)
		if err != nil {
			return err
		}
		nextIP[name] = set
	}
	nextDom := make(map[string]*DomainTrie, len(domainFiles))
	for name, path := range domainFiles {
		trie, err := LoadDomainTrieFile(path)
		if err != nil {
			return err
		}
		nextDom[name] = trie
	}
	h.listMu.Lock()
	h.ipLists = nextIP
	h.domainLists = nextDom
	h.listMu.Unlock()
	return nil
}

// RegisterIPList registers an in-memory named IP/CIDR set.
func (h *Hub) RegisterIPList(name string, set *IPSet) {
	h.listMu.Lock()
	h.ipLists[name] = set
	h.listMu.Unlock()
}

// RegisterDomainList registers an in-memory named domain suffix trie.
func (h *Hub) RegisterDomainList(name string, trie *DomainTrie) {
	h.listMu.Lock()
	h.domainLists[name] = trie
	h.listMu.Unlock()
}

func (h *Hub) InWarmup() bool {
	if h.cfg.WarmupGrace <= 0 {
		return false
	}
	return time.Since(h.startedAt) < h.cfg.WarmupGrace
}

func (h *Hub) DNSCacheSize() int {
	h.dnsMu.RLock()
	defer h.dnsMu.RUnlock()
	return len(h.ipIndex)
}

func (h *Hub) IPInList(ip net.IP, listName string) bool {
	h.listMu.RLock()
	set := h.ipLists[listName]
	if set == nil {
		switch listName {
		case "whitelist":
			if h.whitelist != nil {
				set = h.whitelist.allIPs
			}
		case "blacklist":
			if h.blacklist != nil {
				set = h.blacklist.allIPs
			}
		}
	}
	h.listMu.RUnlock()
	return set.Contains(ip)
}

func (h *Hub) DomainInList(domain, listName string) bool {
	h.listMu.RLock()
	trie := h.domainLists[listName]
	if trie == nil {
		switch listName {
		case "whitelist":
			if h.whitelist != nil {
				trie = h.whitelist.domains
			}
		case "blacklist":
			if h.blacklist != nil {
				trie = h.blacklist.domains
			}
		}
	}
	h.listMu.RUnlock()
	return trie.Matches(domain)
}

func normalizeDomain(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	return strings.TrimSuffix(d, ".")
}

// RecordDNS stores observed domain -> IP mappings from live DNS responses.
func (h *Hub) RecordDNS(domain string, ips []net.IP, ttl time.Duration) {
	dom := normalizeDomain(domain)
	if dom == "" || len(ips) == 0 {
		return
	}
	if ttl < h.cfg.DNSMinTTL {
		ttl = h.cfg.DNSMinTTL
	}
	if ttl > h.cfg.DNSMaxTTL {
		ttl = h.cfg.DNSMaxTTL
	}
	now := time.Now()
	exp := now.Add(ttl)

	h.dnsMu.Lock()
	defer h.dnsMu.Unlock()

	if len(h.ipIndex) >= h.cfg.DNSCacheMaxEntries {
		h.evictDNSEntriesLocked(now)
	}

	isCDN := isSharedCDNSuffix(dom)
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		key := ip.String()
		rec, ok := h.ipIndex[key]
		if !ok {
			rec = &ipRecord{domains: make(map[string]time.Time, 2)}
			h.ipIndex[key] = rec
		}
		rec.domains[dom] = exp
		rec.lastTouch = now
		if isCDN {
			// Learn tight /24 (IPv4) or /56 (IPv6) edge prefix rather than /16 (65,536 IPs)
			// so unrelated VPS neighbors inside the same ISP/cloud /16 are never exempted.
			if p := peerPrefix24(ip); p != "" && len(h.dynCDNPrefix) < 1024 {
				h.dynCDNPrefix[p] = now.Add(6 * time.Hour)
			}
		}
	}
}

func (h *Hub) evictDNSEntriesLocked(now time.Time) {
	// Pass 1: prune expired entries.
	for ip, rec := range h.ipIndex {
		for dom, exp := range rec.domains {
			if now.After(exp) {
				delete(rec.domains, dom)
			}
		}
		if len(rec.domains) == 0 {
			delete(h.ipIndex, ip)
		}
	}
	// Pass 2: if still above 85% capacity, drop oldest quarter.
	limit := (h.cfg.DNSCacheMaxEntries * 85) / 100
	if len(h.ipIndex) < limit {
		return
	}
	toRemove := len(h.ipIndex) - limit
	for ip := range h.ipIndex {
		delete(h.ipIndex, ip)
		toRemove--
		if toRemove <= 0 {
			break
		}
	}
}

func (h *Hub) LookupIPDomains(ip net.IP) []string {
	if ip == nil {
		return nil
	}
	now := time.Now()
	h.dnsMu.RLock()
	defer h.dnsMu.RUnlock()
	rec, ok := h.ipIndex[ip.String()]
	if !ok {
		return nil
	}
	out := make([]string, 0, len(rec.domains))
	for dom, exp := range rec.domains {
		if now.Before(exp) {
			out = append(out, dom)
		}
	}
	return out
}

func (h *Hub) HasAnyDNSRecord(ip net.IP) bool {
	return len(h.LookupIPDomains(ip)) > 0
}

func (h *Hub) MatchesDNS(domain string, ip net.IP) bool {
	dom := normalizeDomain(domain)
	if dom == "" || ip == nil {
		return false
	}
	domains := h.LookupIPDomains(ip)
	for _, observed := range domains {
		if domainsShareRegistrableOrMatch(dom, observed) {
			return true
		}
	}
	return false
}

// VerifySNIConsistency correlates a TLS/QUIC SNI with observed local DNS answers
// and (when enabled) protected upstream DNS verification.
func (h *Hub) VerifySNIConsistency(sni string, dstIP net.IP) (pkgintel.SNIConsistency, string) {
	dom := normalizeDomain(sni)
	if dom == "" || dstIP == nil {
		return pkgintel.SNIUnknown, "empty_sni_or_ip"
	}
	if h.IsPrivateOrLocal(dstIP) {
		return pkgintel.SNIConsistent, "private_ip"
	}

	// Fast path 1: exact or same-zone match in local snooped DNS cache.
	observed := h.LookupIPDomains(dstIP)
	for _, obs := range observed {
		if domainsShareRegistrableOrMatch(dom, obs) {
			return pkgintel.SNIConsistent, "dns_cache_match"
		}
	}

	// Fast path 2: shared CDN pool (static Cloudflare/Fastly anycast OR dynamically learned
	// multi-tenant CDN dstIP/prefix from local DNS). If upstream verify ALREADY proved the SNI
	// does NOT reside on this CDN provider, do not blindly trust a spoofed SNI on a CDN IP.
	if h.IsKnownCDN(dstIP) {
		if h.cfg.EnableUpstreamVerify && h.resolver != nil {
			h.verifyMu.RLock()
			ent, ok := h.verifyCache[dom]
			h.verifyMu.RUnlock()
			if ok && ent != nil && !ent.failed && time.Now().Before(ent.expiresAt) {
				if !matchVerifyEntry(ent, dstIP) {
					dstProv := ipCloudProvider(dstIP)
					if dstProv != "" {
						if _, same := ent.providers[dstProv]; !same && len(ent.ips) > 0 {
							return pkgintel.SNIMismatch, "cdn_ip_spoofed_non_cdn_sni"
						}
					}
				}
			}
		}
		return pkgintel.SNIConsistent, "known_shared_cdn"
	}

	// Fast path 3: destination IP WAS resolved locally, but for a DIFFERENT domain!
	// Example: client resolved my-vps.example.com -> 1.2.3.4, then sent SNI=www.microsoft.com.
	if len(observed) > 0 {
		// Double-check upstream resolution of SNI in case it is a legitimate virtual-hosted alias.
		if h.verifyAgainstUpstream(dom, dstIP) {
			return pkgintel.SNIConsistent, "upstream_verified_alias"
		}
		return pkgintel.SNIMismatch, "resolved_as_" + observed[0]
	}

	// No local DNS record for dstIP at all (bare-IP connection or bypassed DNS/DoH/HTTPDNS).
	if h.cfg.EnableUpstreamVerify && h.resolver != nil {
		matched, verified := h.lookupUpstreamVerified(dom, dstIP)
		if verified {
			if matched {
				return pkgintel.SNIConsistent, "upstream_verified"
			}
			// Upstream returned legitimate IPs for SNI, and dstIP is nowhere near them.
			return pkgintel.SNIMismatch, "sni_ip_mismatch_upstream"
		}
	}

	return pkgintel.SNIBareIP, "no_dns_record"
}

func (h *Hub) verifyAgainstUpstream(dom string, dstIP net.IP) bool {
	if !h.cfg.EnableUpstreamVerify || h.resolver == nil {
		return false
	}
	matched, verified := h.lookupUpstreamVerified(dom, dstIP)
	return verified && matched
}

func (h *Hub) lookupUpstreamVerified(dom string, dstIP net.IP) (matched bool, verified bool) {
	now := time.Now()
	entry, ok := h.resolveVerifyEntry(dom, now)
	if !ok || entry == nil || entry.failed {
		return false, false
	}
	if matchVerifyEntry(entry, dstIP) {
		return true, true
	}

	// Track Akamai ISP-embedded PoP nodes: Akamai deploys thousands of cache servers
	// inside local ISP ASNs (outside Akamai's own 23.x/104.64.x prefixes). If >= 2
	// distinct Akamai-backed base zones (e.g. gamepass.com + intel.com) hit the exact
	// same dstIP, recognize it as a multi-tenant Akamai ISP-embedded PoP.
	// Single-SNI REALITY spoofers (or non-Akamai CloudFront spoofers) never satisfy this.
	if _, isAkamai := entry.providers["akamai"]; isAkamai {
		if h.recordAkamaiPoPZone(dstIP, dom, now) {
			return true, true
		}
	}

	// IP-family guard: if the client connected over IPv4 but upstream DNS returned ONLY
	// IPv6 AAAA records (or vice versa), do not falsely declare SNIMismatch against a
	// different address family — leave unverified (SNIBareIP) instead.
	isV4 := dstIP.To4() != nil
	if (isV4 && !entry.hasV4) || (!isV4 && !entry.hasV6) {
		return false, false
	}

	// Unforgeable destination PTR fallback: if upstream proved the SNI is hosted on a
	// major cloud/CDN (e.g. CloudFront/Akamai/Microsoft/Fastly/Google) and the destination
	// IP's reverse PTR belongs to that exact same CDN provider (e.g. *.r.cloudfront.net),
	// treat it as consistent even if the CDN recently allocated a new edge prefix.
	// Private/VPS REALITY servers lack valid CDN PTRs and remain SNIMismatch.
	if len(entry.providers) > 0 {
		if ptrProv := h.lookupPTRProvider(dstIP, now); ptrProv != "" {
			if _, same := entry.providers[ptrProv]; same {
				return true, true
			}
		}
	}

	return false, true
}

func (h *Hub) resolveVerifyEntry(dom string, now time.Time) (*verifyEntry, bool) {
	h.verifyMu.RLock()
	entry, ok := h.verifyCache[dom]
	h.verifyMu.RUnlock()

	if ok && now.Before(entry.expiresAt) {
		return entry, true
	}

	// Non-blocking async singleflight upstream DNS resolution:
	// NEVER stall a DPI worker goroutine on 500ms+ network I/O (which would overflow
	// w.ch and cause fail-open blindness on unrelated flows). By the time ServerHello
	// arrives 1 RTT later (or on subsequent flows), verifyCache is warm in RAM!
	h.verifyMu.Lock()
	if entry, ok = h.verifyCache[dom]; ok && now.Before(entry.expiresAt) {
		h.verifyMu.Unlock()
		return entry, true
	}
	if _, busy := h.verifyInflight[dom]; busy {
		h.verifyMu.Unlock()
		return nil, false
	}
	select {
	case h.verifySem <- struct{}{}:
		h.verifyInflight[dom] = struct{}{}
	default:
		h.verifyMu.Unlock()
		return nil, false
	}
	h.verifyMu.Unlock()

	go func(targetDom string) {
		defer func() {
			h.verifyMu.Lock()
			delete(h.verifyInflight, targetDom)
			h.verifyMu.Unlock()
			<-h.verifySem
		}()
		timeout := h.cfg.VerifyTimeout
		if timeout <= 0 || timeout > 500*time.Millisecond {
			timeout = 500 * time.Millisecond
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		ts := time.Now()
		addrs, err := h.resolver.LookupIPAddr(ctx, targetDom)
		if err != nil || len(addrs) == 0 {
			h.storeVerifyEntry(targetDom, &verifyEntry{failed: true, expiresAt: ts.Add(30 * time.Second)}, ts)
			return
		}
		built := &verifyEntry{
			ips:       make(map[string]struct{}, len(addrs)),
			prefixes:  make(map[string]struct{}, len(addrs)),
			providers: make(map[string]struct{}, 2),
			expiresAt: ts.Add(5 * time.Minute),
		}
		for _, a := range addrs {
			if a.IP == nil {
				continue
			}
			if a.IP.To4() != nil {
				built.hasV4 = true
			} else {
				built.hasV6 = true
			}
			built.ips[a.IP.String()] = struct{}{}
			if p := coarsePrefix(a.IP); p != "" {
				built.prefixes[p] = struct{}{}
			}
			if prov := ipCloudProvider(a.IP); prov != "" {
				built.providers[prov] = struct{}{}
			}
		}
		h.storeVerifyEntry(targetDom, built, ts)
	}(dom)

	return nil, false
}

func (h *Hub) recordAkamaiPoPZone(dstIP net.IP, dom string, now time.Time) bool {
	zone := baseZone(dom)
	if dstIP == nil || zone == "" {
		return false
	}
	key := dstIP.String()
	exp := now.Add(6 * time.Hour)

	h.akamaiPoPMu.Lock()
	defer h.akamaiPoPMu.Unlock()
	if len(h.akamaiPoPZones) >= 2048 {
		for k, v := range h.akamaiPoPZones {
			if now.After(v.expiresAt) {
				delete(h.akamaiPoPZones, k)
			}
		}
		if len(h.akamaiPoPZones) >= 2048 {
			dropped := 0
			for k := range h.akamaiPoPZones {
				delete(h.akamaiPoPZones, k)
				dropped++
				if dropped >= 256 {
					break
				}
			}
		}
	}
	ent, ok := h.akamaiPoPZones[key]
	if !ok || now.After(ent.expiresAt) {
		ent = &akamaiPoPEntry{zones: make(map[string]struct{}, 4)}
		h.akamaiPoPZones[key] = ent
	}
	ent.zones[zone] = struct{}{}
	ent.expiresAt = exp
	if len(ent.zones) >= 2 {
		return true
	}
	// Also detect ISP-embedded Akamai /24 edge clusters (e.g. 211.239.236.11 & .25 serving
	// catalog.gamepass.com under a Korea game accelerator route): if >= 2 sibling IPs in the
	// exact same /24 have served Akamai-backed domains, recognize the /24 edge cluster.
	if p24 := peerPrefix24(dstIP); p24 != "" {
		cKey := "cluster:" + p24
		cent, cok := h.akamaiPoPZones[cKey]
		if !cok || now.After(cent.expiresAt) {
			cent = &akamaiPoPEntry{zones: make(map[string]struct{}, 4)}
			h.akamaiPoPZones[cKey] = cent
		}
		cent.zones[key] = struct{}{}
		cent.expiresAt = exp
		return len(cent.zones) >= 2
	}
	return false
}

func (h *Hub) lookupPTRProvider(dstIP net.IP, now time.Time) string {
	if dstIP == nil || h.resolver == nil {
		return ""
	}
	key := dstIP.String()
	h.ptrMu.RLock()
	ent, ok := h.ptrCache[key]
	h.ptrMu.RUnlock()
	if ok && now.Before(ent.expiresAt) {
		return ent.provider
	}

	// Non-blocking async singleflight reverse PTR lookup (eliminates 250ms inline worker stalls).
	h.ptrMu.Lock()
	if ent, ok = h.ptrCache[key]; ok && now.Before(ent.expiresAt) {
		h.ptrMu.Unlock()
		return ent.provider
	}
	if _, busy := h.ptrInflight[key]; busy {
		h.ptrMu.Unlock()
		return ""
	}
	select {
	case h.verifySem <- struct{}{}:
		h.ptrInflight[key] = struct{}{}
	default:
		h.ptrMu.Unlock()
		return ""
	}
	h.ptrMu.Unlock()

	go func(targetIP string) {
		defer func() {
			h.ptrMu.Lock()
			delete(h.ptrInflight, targetIP)
			h.ptrMu.Unlock()
			<-h.verifySem
		}()
		timeout := h.cfg.VerifyTimeout
		if timeout <= 0 || timeout > 250*time.Millisecond {
			timeout = 250 * time.Millisecond
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()

		names, err := h.resolver.LookupAddr(ctx, targetIP)
		prov := ""
		if err == nil {
			for _, raw := range names {
				if p := ptrCloudProvider(raw); p != "" {
					prov = p
					break
				}
			}
		}
		ttl := 30 * time.Minute
		if err != nil {
			ttl = 5 * time.Minute
		}
		ts := time.Now()
		h.ptrMu.Lock()
		if len(h.ptrCache) >= 2048 {
			for k, v := range h.ptrCache {
				if ts.After(v.expiresAt) {
					delete(h.ptrCache, k)
				}
			}
			if len(h.ptrCache) >= 2048 {
				dropped := 0
				for k := range h.ptrCache {
					delete(h.ptrCache, k)
					dropped++
					if dropped >= 256 {
						break
					}
				}
			}
		}
		h.ptrCache[targetIP] = &ptrEntry{provider: prov, expiresAt: ts.Add(ttl)}
		h.ptrMu.Unlock()
	}(key)

	return ""
}

func ptrCloudProvider(ptr string) string {
	d := normalizeDomain(ptr)
	if d == "" {
		return ""
	}
	switch {
	case strings.HasSuffix(d, ".cloudfront.net"):
		return "cloudfront"
	case strings.HasSuffix(d, ".akamaitechnologies.com"),
		strings.HasSuffix(d, ".akamaiedge.net"),
		strings.HasSuffix(d, ".akamai.net"):
		return "akamai"
	case strings.HasSuffix(d, ".fastly.net"):
		return "fastly"
	case strings.HasSuffix(d, ".cloudflare.net"),
		strings.HasSuffix(d, ".cloudflare.com"):
		return "cloudflare"
	case strings.HasSuffix(d, ".msedge.net"),
		strings.HasSuffix(d, ".azureedge.net"),
		strings.HasSuffix(d, ".msn.com"),
		strings.HasSuffix(d, ".microsoft.com"):
		return "microsoft"
	case strings.HasSuffix(d, ".1e100.net"),
		strings.HasSuffix(d, ".googleusercontent.com"):
		return "google"
	default:
		return ""
	}
}

func (h *Hub) storeVerifyEntry(dom string, entry *verifyEntry, now time.Time) {
	h.verifyMu.Lock()
	defer h.verifyMu.Unlock()
	if len(h.verifyCache) >= 2048 {
		for k, v := range h.verifyCache {
			if now.After(v.expiresAt) {
				delete(h.verifyCache, k)
			}
		}
		if len(h.verifyCache) >= 2048 {
			dropped := 0
			for k := range h.verifyCache {
				delete(h.verifyCache, k)
				dropped++
				if dropped >= 512 {
					break
				}
			}
		}
	}
	h.verifyCache[dom] = entry
}

func matchVerifyEntry(entry *verifyEntry, dstIP net.IP) bool {
	if _, ok := entry.ips[dstIP.String()]; ok {
		return true
	}
	if p := coarsePrefix(dstIP); p != "" {
		if _, ok := entry.prefixes[p]; ok {
			return true
		}
	}
	// Same-provider GeoDNS rotation (e.g. ecs.office.com resolving 20.x while client hits 52.123.x
	// or 172.215.x — BOTH belong to Microsoft Azure). A VPS IP (provider=="") borrowing
	// fastcdn.hoyoverse.com (CloudFront) or www.microsoft.com (Akamai/Microsoft) will NEVER match!
	if dstProv := ipCloudProvider(dstIP); dstProv != "" {
		if _, ok := entry.providers[dstProv]; ok {
			return true
		}
	}
	return false
}

func coarsePrefix(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		// /16 absorbs ISP/CDN GeoDNS PoP rotation across sibling edge nodes.
		masked := v4.Mask(net.CIDRMask(16, 32))
		return masked.String() + "/16"
	}
	if v6 := ip.To16(); v6 != nil {
		masked := v6.Mask(net.CIDRMask(48, 128))
		return masked.String() + "/48"
	}
	return ""
}

// RecordUDPPort tracks distinct destination UDP ports between srcIP and dstIP
// inside a sliding time window to flag Hysteria 2 / port-hopping tunnels.
func (h *Hub) RecordUDPPort(srcIP, dstIP net.IP, dstPort uint16, now time.Time) (int, bool) {
	if srcIP == nil || dstIP == nil || dstPort == 0 {
		return 0, false
	}
	if h.IsPrivateOrLocal(dstIP) {
		return 0, false
	}
	if now.IsZero() {
		now = time.Now()
	}
	key := srcIP.String() + "->" + dstIP.String()
	cutoff := now.Add(-h.cfg.PortHopWindow)

	h.hopMu.Lock()
	defer h.hopMu.Unlock()

	if len(h.hopTrackers) >= h.cfg.PortHopMaxTracked {
		for k, tr := range h.hopTrackers {
			if tr.lastTouch.Before(cutoff) {
				delete(h.hopTrackers, k)
			}
		}
	}

	tr, ok := h.hopTrackers[key]
	if !ok {
		tr = &hopTracker{obs: make([]portObservation, 0, 8)}
		h.hopTrackers[key] = tr
	}
	tr.lastTouch = now

	// Prune expired observations and update existing port timestamp.
	kept := tr.obs[:0]
	found := false
	for _, o := range tr.obs {
		if o.ts.Before(cutoff) {
			continue
		}
		if o.port == dstPort {
			o.ts = now
			found = true
		}
		kept = append(kept, o)
	}
	if !found {
		kept = append(kept, portObservation{port: dstPort, ts: now})
	}
	// Bound per-pair observations to prevent abuse.
	if len(kept) > 64 {
		kept = kept[len(kept)-64:]
	}
	tr.obs = kept
	distinct := len(tr.obs)
	return distinct, distinct >= h.cfg.PortHopThreshold
}

// RecordHTTPSplitStream correlates paired streaming GET + POST connections to the same
// host within a 5-second window (characteristic of XHTTP / SplitHTTP packet-up / stream-up).
func (h *Hub) RecordHTTPSplitStream(srcIP, dstIP net.IP, host, method string, now time.Time) bool {
	if srcIP == nil || dstIP == nil || host == "" {
		return false
	}
	if method != "GET" && method != "POST" {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	cutoff := now.Add(-5 * time.Second)
	key := srcIP.String() + "|" + dstIP.String() + "|" + normalizeDomain(host)

	h.splitMu.Lock()
	defer h.splitMu.Unlock()
	if len(h.splitPairs) >= 2048 {
		for k, v := range h.splitPairs {
			if v.lastTouch.Before(cutoff) {
				delete(h.splitPairs, k)
			}
		}
	}
	obs := h.splitPairs[key]
	if obs.lastTouch.Before(cutoff) {
		obs = splitPairObs{}
	}
	if method == "GET" {
		obs.sawGET = true
	} else {
		obs.sawPOST = true
	}
	obs.lastTouch = now
	h.splitPairs[key] = obs
	return obs.sawGET && obs.sawPOST
}

// RecordP2PFanout detects high-port (>1024) P2P/PCDN/BitTorrent MSE/uTP fan-out bursts
// where a single LAN client contacts >= 5 distinct /24 peer prefixes (or /56 IPv6) within
// 120 seconds (catches both fast BitTorrent swarms and slow-drip mobile video PCDN).
// Dedicated Shadowsocks/VMess/Hysteria2/Mieru proxy clients talk to 1-3 VPS IPs and never trip this guard.
func (h *Hub) RecordP2PFanout(srcIP, dstIP net.IP, dstPort uint16, now time.Time) bool {
	if srcIP == nil || dstIP == nil || dstPort <= 1024 || h.IsPrivateOrLocal(dstIP) {
		return false
	}
	prefix := peerPrefix24(dstIP)
	if prefix == "" {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	cutoff := now.Add(-120 * time.Second)
	key := srcIP.String()

	h.fanoutMu.Lock()
	defer h.fanoutMu.Unlock()
	if len(h.fanoutTrackers) >= 1024 {
		for k, tr := range h.fanoutTrackers {
			if tr.lastTouch.Before(cutoff) {
				delete(h.fanoutTrackers, k)
			}
		}
	}
	tr, ok := h.fanoutTrackers[key]
	if !ok {
		tr = &fanoutTracker{obs: make([]peerObs, 0, 8)}
		h.fanoutTrackers[key] = tr
	}
	tr.lastTouch = now
	kept := tr.obs[:0]
	found := false
	for _, o := range tr.obs {
		if o.ts.Before(cutoff) {
			continue
		}
		if o.prefix == prefix {
			o.ts = now
			found = true
		}
		kept = append(kept, o)
	}
	if !found {
		kept = append(kept, peerObs{prefix: prefix, ts: now})
	}
	if len(kept) > 64 {
		kept = kept[len(kept)-64:]
	}
	tr.obs = kept
	return len(tr.obs) >= 5
}

func peerPrefix24(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		masked := v4.Mask(net.CIDRMask(24, 32))
		return masked.String() + "/24"
	}
	if v6 := ip.To16(); v6 != nil {
		masked := v6.Mask(net.CIDRMask(56, 128))
		return masked.String() + "/56"
	}
	return ""
}

// RecordUDPSocketPeer tracks distinct public dstIPs contacted from one local UDP socket
// (srcIP:srcPort) over a 60s sliding window. Returns true once >= 3 distinct remote public
// IPs share the exact same local UDP source port (characteristic of BitTorrent uTP/DHT and
// PCDN swarm sockets, never a single-VPS Hysteria 2 / Shadowsocks-UDP / Mieru client).
func (h *Hub) RecordUDPSocketPeer(srcIP net.IP, srcPort uint16, dstIP net.IP, now time.Time) bool {
	if h == nil || srcIP == nil || dstIP == nil || srcPort <= 1024 || h.IsPrivateOrLocal(dstIP) {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	cutoff := now.Add(-60 * time.Second)
	sockKey := srcIP.String() + ":" + strconv.Itoa(int(srcPort))
	dstKey := dstIP.String()

	h.udpSockMu.Lock()
	defer h.udpSockMu.Unlock()
	if len(h.udpSockTrackers) >= 2048 {
		for k, tr := range h.udpSockTrackers {
			if tr.lastTouch.Before(cutoff) {
				delete(h.udpSockTrackers, k)
			}
		}
		if len(h.udpSockTrackers) >= 2048 {
			dropped := 0
			for k := range h.udpSockTrackers {
				delete(h.udpSockTrackers, k)
				dropped++
				if dropped >= 256 {
					break
				}
			}
		}
	}
	tr, ok := h.udpSockTrackers[sockKey]
	if !ok {
		tr = &fanoutTracker{obs: make([]peerObs, 0, 6)}
		h.udpSockTrackers[sockKey] = tr
	}
	tr.lastTouch = now
	kept := tr.obs[:0]
	found := false
	for _, o := range tr.obs {
		if o.ts.Before(cutoff) {
			continue
		}
		if o.prefix == dstKey {
			o.ts = now
			found = true
		}
		kept = append(kept, o)
	}
	if !found {
		kept = append(kept, peerObs{prefix: dstKey, ts: now})
	}
	if len(kept) > 32 {
		kept = kept[len(kept)-32:]
	}
	tr.obs = kept
	return len(tr.obs) >= 3
}

// Well-known global and regional multi-tenant CDN / cloud front-door CNAME suffixes.
var sharedCDNSuffixes = []string{
	".alikunlun.com", ".kunlunar.com", ".kunlunsl.com", ".kunlunca.com", ".kunlungr.com",
	".alicdn.com", ".tbcdn.cn", ".aliyuncs.com", ".cdngslb.com", ".cdnhwc1.com", ".cdnhwc2.com",
	".wscdns.com", ".wsglb0.com", ".lxdns.com", ".ourdvs.com", ".qcloudcdn.com", ".dnsv1.com",
	".bytedns.net", ".bytedns1.com", ".bytefcdn.com", ".bytecdntp.com", ".bdydns.com", ".jomodns.com",
	".akamaiedge.net", ".akadns.net", ".edgekey.net", ".edgesuite.net", ".cloudfront.net",
	".fastly.net", ".cloudflare.net", ".msedge.net", ".trafficmanager.net", ".azureedge.net",
	".azurefd.net", ".1e100.net", ".gvt1.com",
}

func isSharedCDNSuffix(dom string) bool {
	if dom == "" {
		return false
	}
	for _, suf := range sharedCDNSuffixes {
		if strings.HasSuffix(dom, suf) {
			return true
		}
	}
	return false
}

type cloudProviderNet struct {
	provider string
	net      *net.IPNet
}

var majorCloudProviders []cloudProviderNet

func init() {
	spec := []struct {
		name  string
		cidrs []string
	}{
		{"cloudflare", []string{
			"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
			"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
			"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
			"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22", "2606:4700::/32",
		}},
		{"fastly", []string{
			"23.235.32.0/20", "151.101.0.0/16", "199.232.0.0/16", "146.75.0.0/17", "2a04:4e40::/32",
		}},
		{"cloudfront", []string{
			"3.160.0.0/12", "13.32.0.0/15", "13.224.0.0/14", "18.64.0.0/14", "18.154.0.0/15",
			"18.160.0.0/12", "18.172.0.0/14", "18.238.0.0/15", "18.244.0.0/15",
			"52.84.0.0/15", "52.222.128.0/17", "54.182.0.0/16", "54.192.0.0/16",
			"54.230.0.0/16", "54.239.128.0/18", "64.252.64.0/18", "65.8.0.0/14",
			"70.132.0.0/18", "99.84.0.0/16", "99.86.0.0/16", "108.138.0.0/15",
			"108.156.0.0/14", "116.129.224.0/19", "130.176.0.0/16", "143.204.0.0/16",
			"144.220.0.0/16", "204.246.164.0/22", "204.246.168.0/22", "205.251.192.0/19",
			"205.251.249.0/24", "2600:9000::/28",
		}},
		{"akamai", []string{
			"2.16.0.0/13", "23.0.0.0/12", "23.32.0.0/11", "23.64.0.0/14",
			"23.192.0.0/11", "104.64.0.0/10", "184.24.0.0/13", "184.50.0.0/15", "184.84.0.0/14",
			"2600:1400::/24", "2a02:26f0::/32",
		}},
		{"microsoft", []string{
			"4.144.0.0/12", "4.192.0.0/10",
			"13.64.0.0/11", "13.96.0.0/13", "13.104.0.0/14", "20.0.0.0/8",
			"40.64.0.0/10", "48.192.0.0/10",
			"51.104.0.0/13", "51.120.0.0/13", "51.136.0.0/13", "51.144.0.0/14",
			"52.96.0.0/11", "52.120.0.0/14", "52.160.0.0/11",
			"68.216.0.0/13", "74.224.0.0/11",
			"131.253.0.0/16", "135.224.0.0/12", "150.171.0.0/16",
			"172.160.0.0/11", "172.192.0.0/12", "172.208.0.0/13",
			"204.79.197.0/24", "216.220.208.0/20",
			"2603:1000::/24", "2620:1ec::/32",
		}},
		{"google", []string{
			"142.250.0.0/15", "172.217.0.0/16", "216.58.192.0/19", "216.239.32.0/19", "2607:f8b0::/32",
		}},
	}
	for _, s := range spec {
		for _, c := range s.cidrs {
			if _, ipNet, err := net.ParseCIDR(c); err == nil {
				majorCloudProviders = append(majorCloudProviders, cloudProviderNet{provider: s.name, net: ipNet})
			}
		}
	}
}

func ipCloudProvider(ip net.IP) string {
	if ip == nil {
		return ""
	}
	for _, entry := range majorCloudProviders {
		if entry.net.Contains(ip) {
			return entry.provider
		}
	}
	// Mainland China multi-CDN GSLB pool (Bilibili/Douyin/WeChat/Taobao/Baidu/Wangsu
	// rotate seamlessly across China Telecom/Unicom/Mobile/Alibaba/Tencent/Huawei/Baidu CN).
	// Overseas proxy VPS servers never satisfy this, nor do domestic IPs spoofing foreign CDNs.
	if isDomesticChinaRelayIP(ip) {
		return "china_domestic"
	}
	return ""
}

func (h *Hub) IsKnownCDN(ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, n := range h.cdnNets {
		if n.Contains(ip) {
			return true
		}
	}
	// Check locally learned regional multi-tenant CDN /24 (or /56) prefixes (e.g. Alikunlun/Wangsu/ByteDance PoPs).
	if p := peerPrefix24(ip); p != "" {
		now := time.Now()
		h.dnsMu.RLock()
		exp, ok := h.dynCDNPrefix[p]
		h.dnsMu.RUnlock()
		if ok && now.Before(exp) {
			return true
		}
	}
	// Dynamic multi-tenant CDN learning from observed live DNS cache:
	// an IP mapped to a known CDN CNAME suffix OR >= 2 unrelated registrable zones is a shared CDN node.
	domains := h.LookupIPDomains(ip)
	if len(domains) == 0 {
		return false
	}
	firstZone := ""
	for _, d := range domains {
		if isSharedCDNSuffix(d) {
			return true
		}
		z := baseZone(d)
		if z == "" {
			continue
		}
		if firstZone == "" {
			firstZone = z
		} else if z != firstZone {
			return true
		}
	}
	return false
}

func (h *Hub) IsPrivateOrLocal(ip net.IP) bool {
	if ip == nil {
		return true
	}
	for _, n := range privateNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// IsDomesticCN reports whether ip belongs to Mainland China.
// When an authoritative geoip.dat with a "cn" code is loaded, it is used directly so
// HK/TW/JP/SG endpoints inside shared APNIC /8 allocations are never misclassified as CN;
// otherwise it falls back to the built-in Mainland China ISP/IDC range table.
func (h *Hub) IsDomesticCN(ip net.IP) bool {
	if ip == nil || h.IsPrivateOrLocal(ip) {
		return false
	}
	if h != nil {
		h.listMu.RLock()
		db := h.geoIP
		h.listMu.RUnlock()
		if db != nil && db.HasCode("cn") {
			return db.Match(ip, "cn")
		}
	}
	return isDomesticChinaRelayIP(ip)
}

var publicDNSResolvers = map[string]struct{}{
	"1.1.1.1": {}, "1.0.0.1": {},
	"8.8.8.8": {}, "8.8.4.4": {},
	"9.9.9.9": {}, "149.112.112.112": {},
	"223.5.5.5": {}, "223.6.6.6": {},
	"119.29.29.29": {}, "1.12.12.12": {}, "120.53.53.53": {},
	"114.114.114.114": {}, "114.114.115.115": {},
	"2606:4700:4700::1111": {}, "2606:4700:4700::1001": {},
	"2001:4860:4860::8888": {}, "2001:4860:4860::8844": {},
	"2400:3200::1": {}, "2400:3200:baba::1": {},
}

// IsPublicDNSResolver identifies well-known public DoH/DoT resolver IPs so structured
// DNS-over-HTTPS query bursts never trigger Trojan TLS-in-TLS or REALITY false positives.
func (h *Hub) IsPublicDNSResolver(ip net.IP) bool {
	if ip == nil {
		return false
	}
	_, ok := publicDNSResolvers[ip.String()]
	return ok
}

func domainsShareRegistrableOrMatch(a, b string) bool {
	if a == b {
		return true
	}
	if strings.HasSuffix(a, "."+b) || strings.HasSuffix(b, "."+a) {
		return true
	}
	// Compare effective second-level domain (e.g., api.apple.com vs cdn.apple.com)
	return baseZone(a) != "" && baseZone(a) == baseZone(b)
}

func discoverLocalInterfaceIPs() map[string]struct{} {
	out := make(map[string]struct{}, 8)
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil {
			out[ipNet.IP.String()] = struct{}{}
		}
	}
	return out
}

// isRouterLocalIP reports whether ip is loopback, link-local, multicast, unspecified,
// or one of this router's own local interface addresses (must never be auto-blacklisted).
func (h *Hub) isRouterLocalIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return true
	}
	if h != nil && len(h.localIfaceIPs) > 0 {
		if _, ok := h.localIfaceIPs[ip.String()]; ok {
			return true
		}
	}
	return false
}

// StartCleanup periodically sweeps expired entries from all bounded runtime caches
// so stale blocklist/auto-list/DNS/tracker entries free memory even during idle periods.
func (h *Hub) StartCleanup(ctx context.Context) {
	if h == nil {
		return
	}
	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				h.SweepExpired(time.Now())
			}
		}
	}()
}

// SweepExpired prunes expired entries across runtime maps safely without blocking traffic.
func (h *Hub) SweepExpired(now time.Time) {
	if h == nil {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}

	h.blockMu.Lock()
	for k, e := range h.blocked {
		if now.After(e.ExpiresAt) {
			delete(h.blocked, k)
		}
	}
	h.blockMu.Unlock()
	h.sweepEndpointStats(now)

	h.autoListMu.Lock()
	for k, e := range h.autoWhitelist {
		if autoEntryExpired(e, now) {
			delete(h.autoWhitelist, k)
		}
	}
	for k, e := range h.autoBlacklist {
		if autoEntryExpired(e, now) {
			delete(h.autoBlacklist, k)
		}
	}
	h.autoListMu.Unlock()

	h.dnsMu.Lock()
	for ipKey, rec := range h.ipIndex {
		for dom, exp := range rec.domains {
			if now.After(exp) {
				delete(rec.domains, dom)
			}
		}
		if len(rec.domains) == 0 {
			delete(h.ipIndex, ipKey)
		}
	}
	for p, exp := range h.dynCDNPrefix {
		if now.After(exp) {
			delete(h.dynCDNPrefix, p)
		}
	}
	h.dnsMu.Unlock()

	h.verifyMu.Lock()
	for k, e := range h.verifyCache {
		if now.After(e.expiresAt) {
			delete(h.verifyCache, k)
		}
	}
	h.verifyMu.Unlock()

	h.ptrMu.Lock()
	for k, e := range h.ptrCache {
		if now.After(e.expiresAt) {
			delete(h.ptrCache, k)
		}
	}
	h.ptrMu.Unlock()

	h.akamaiPoPMu.Lock()
	for k, e := range h.akamaiPoPZones {
		if now.After(e.expiresAt) {
			delete(h.akamaiPoPZones, k)
		}
	}
	h.akamaiPoPMu.Unlock()

	h.lookupMu.Lock()
	for k, e := range h.lookupCache {
		if now.After(e.expiresAt) {
			delete(h.lookupCache, k)
		}
	}
	h.lookupMu.Unlock()

	hopCutoff := now.Add(-h.cfg.PortHopWindow)
	h.hopMu.Lock()
	for k, tr := range h.hopTrackers {
		if tr.lastTouch.Before(hopCutoff) {
			delete(h.hopTrackers, k)
		}
	}
	h.hopMu.Unlock()

	splitCutoff := now.Add(-2 * time.Minute)
	h.splitMu.Lock()
	for k, obs := range h.splitPairs {
		if obs.lastTouch.Before(splitCutoff) {
			delete(h.splitPairs, k)
		}
	}
	h.splitMu.Unlock()

	fanCutoff := now.Add(-120 * time.Second)
	h.fanoutMu.Lock()
	for k, tr := range h.fanoutTrackers {
		if tr.lastTouch.Before(fanCutoff) {
			delete(h.fanoutTrackers, k)
		}
	}
	h.fanoutMu.Unlock()

	sockCutoff := now.Add(-60 * time.Second)
	h.udpSockMu.Lock()
	for k, tr := range h.udpSockTrackers {
		if tr.lastTouch.Before(sockCutoff) {
			delete(h.udpSockTrackers, k)
		}
	}
	h.udpSockMu.Unlock()

	h.accelSessMu.Lock()
	for k, sess := range h.accelSessions {
		if now.After(sess.expiresAt) {
			delete(h.accelSessions, k)
		}
	}
	h.accelSessMu.Unlock()

	tlsSplitCutoff := now.Add(-15 * time.Second)
	h.tlsSplitMu.Lock()
	for k, obs := range h.tlsSplitPairs {
		if obs.lastTouch.Before(tlsSplitCutoff) {
			delete(h.tlsSplitPairs, k)
		}
	}
	h.tlsSplitMu.Unlock()

	epCutoff := now.Add(-5 * time.Minute)
	h.endpointMu.Lock()
	for k, ent := range h.endpointTrackers {
		if ent.lastTouch.Before(epCutoff) {
			delete(h.endpointTrackers, k)
		}
	}
	h.endpointMu.Unlock()

	dnsTunCutoff := now.Add(-2 * time.Minute)
	h.dnsTunMu.Lock()
	for k, ent := range h.dnsTunTrackers {
		if ent.lastTouch.Before(dnsTunCutoff) {
			delete(h.dnsTunTrackers, k)
		}
	}
	h.dnsTunMu.Unlock()
}

// RecordEndpointSignal aggregates behavioral/heuristic proxy signals across multiple flows
// to the same (srcIP, dstIP, dstPort) endpoint over a 5-minute window, enabling high-precision
// multi-flow confirmation for encrypted tunnels (VLESS+TLS+XUDP, Vision, Trojan, AnyTLS, NaiveProxy)
// while keeping single-flow false positives near zero.
func (h *Hub) RecordEndpointSignal(srcIP, dstIP net.IP, dstPort uint16, signal string, weight int, now time.Time) (int, int, int) {
	if h == nil || srcIP == nil || dstIP == nil || signal == "" || weight <= 0 || h.IsPrivateOrLocal(dstIP) {
		return 0, 0, 0
	}
	if now.IsZero() {
		now = time.Now()
	}
	cutoff := now.Add(-5 * time.Minute)
	key := srcIP.String() + "|" + dstIP.String() + ":" + strconv.Itoa(int(dstPort))

	h.endpointMu.Lock()
	defer h.endpointMu.Unlock()
	if len(h.endpointTrackers) >= 2048 {
		for k, v := range h.endpointTrackers {
			if v.lastTouch.Before(cutoff) {
				delete(h.endpointTrackers, k)
			}
		}
		if len(h.endpointTrackers) >= 2048 {
			dropped := 0
			for k := range h.endpointTrackers {
				delete(h.endpointTrackers, k)
				dropped++
				if dropped >= 256 {
					break
				}
			}
		}
	}
	ent, ok := h.endpointTrackers[key]
	if !ok || ent.lastTouch.Before(cutoff) {
		ent = &endpointRiskEntry{signals: make(map[string]int, 4)}
		h.endpointTrackers[key] = ent
	}
	ent.lastTouch = now
	ent.flows++
	if prev, exists := ent.signals[signal]; !exists || weight > prev {
		ent.signals[signal] = weight
	}
	total := 0
	for _, w := range ent.signals {
		total += w
	}
	// Repeat corroboration bonus: seeing the same behavioral signature across >=2 separate flows
	// to the same non-CDN endpoint boosts confidence cleanly without single-flow FPs.
	if ent.flows >= 2 {
		bonus := (ent.flows - 1) * 15
		if bonus > 30 {
			bonus = 30
		}
		total += bonus
	}
	if total > 100 {
		total = 100
	}
	return total, len(ent.signals), ent.flows
}

// RecordTLSSplitStream correlates paired concurrent TLS connections from the same client
// to the same (dstIP, sni) within 4 seconds where one flow is upload-dominant and a sibling
// flow is download-dominant (characteristic of encrypted VLESS+XHTTP / SplitHTTP over TLS/H2).
func (h *Hub) RecordTLSSplitStream(srcIP, dstIP net.IP, sni string, isUploadDominant bool, now time.Time) bool {
	if h == nil || srcIP == nil || dstIP == nil || h.IsPrivateOrLocal(dstIP) {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	cutoff := now.Add(-4 * time.Second)
	key := srcIP.String() + "|" + dstIP.String() + "|" + normalizeDomain(sni)

	h.tlsSplitMu.Lock()
	defer h.tlsSplitMu.Unlock()
	if len(h.tlsSplitPairs) >= 2048 {
		for k, v := range h.tlsSplitPairs {
			if v.lastTouch.Before(cutoff) {
				delete(h.tlsSplitPairs, k)
			}
		}
	}
	obs := h.tlsSplitPairs[key]
	if obs.lastTouch.Before(cutoff) {
		obs = tlsSplitObs{}
	}
	if isUploadDominant {
		obs.sawUpload = true
	} else {
		obs.sawDownload = true
	}
	obs.lastTouch = now
	h.tlsSplitPairs[key] = obs
	return obs.sawUpload && obs.sawDownload
}

// RecordDNSTunnelQuery tracks high-entropy long-label DNS queries per (srcIP, baseZone)
// over a 30-second sliding window to flag DNS tunneling tools (iodine, dnstt, dnscat2).
func (h *Hub) RecordDNSTunnelQuery(srcIP net.IP, baseZone string, qtype uint16, now time.Time) (int, bool) {
	if h == nil || srcIP == nil || baseZone == "" {
		return 0, false
	}
	if now.IsZero() {
		now = time.Now()
	}
	cutoff := now.Add(-30 * time.Second)
	key := srcIP.String() + "|" + normalizeDomain(baseZone)

	h.dnsTunMu.Lock()
	defer h.dnsTunMu.Unlock()
	if len(h.dnsTunTrackers) >= 1024 {
		for k, v := range h.dnsTunTrackers {
			if v.lastTouch.Before(cutoff) {
				delete(h.dnsTunTrackers, k)
			}
		}
	}
	ent, ok := h.dnsTunTrackers[key]
	if !ok {
		ent = &dnsTunnelEntry{hits: make([]time.Time, 0, 12)}
		h.dnsTunTrackers[key] = ent
	}
	ent.lastTouch = now
	kept := ent.hits[:0]
	for _, ts := range ent.hits {
		if !ts.Before(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	if len(kept) > 64 {
		kept = kept[len(kept)-64:]
	}
	ent.hits = kept
	// TXT(16)/NULL(10)/CNAME(5) heavy tunnels trigger at >= 6 queries/30s; standard A/AAAA at >= 10.
	thresh := 10
	if qtype == 10 || qtype == 16 || qtype == 5 {
		thresh = 6
	}
	return len(kept), len(kept) >= thresh
}

func baseZone(d string) string {
	parts := strings.Split(d, ".")
	if len(parts) < 2 {
		return d
	}
	// Handle common two-label public suffixes such as .co.uk / .com.cn.
	last := parts[len(parts)-1]
	prev := parts[len(parts)-2]
	if len(parts) >= 3 && len(last) == 2 && (prev == "co" || prev == "com" || prev == "net" || prev == "org" || prev == "gov" || prev == "edu") {
		return strings.Join(parts[len(parts)-3:], ".")
	}
	return strings.Join(parts[len(parts)-2:], ".")
}
