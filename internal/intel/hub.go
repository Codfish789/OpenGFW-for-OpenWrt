// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package intel

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
)

var (
	_ pkgintel.Hub                       = (*Hub)(nil)
	_ pkgintel.ScopedDNSRecorder         = (*Hub)(nil)
	_ pkgintel.DistinctDNSTunnelRecorder = (*Hub)(nil)
	_ pkgintel.ClientPeerFanoutReader    = (*Hub)(nil)
	_ pkgintel.TrustedProviderClassifier = (*Hub)(nil)
	_ pkgintel.P2PActivityTracker        = (*Hub)(nil)
	_ pkgintel.MACAccessListChecker      = (*Hub)(nil)
)

const maxDomainsPerIP = 32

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
	"185.31.16.0/22", "199.27.72.0/21", "199.232.0.0/16",
	"2a04:4e40::/32", "2a04:4e42::/32", "2606:50c0::/32",
}

var privateIPSet *IPSet

func init() {
	cidrs := []string{
		"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
		"127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10",
		"224.0.0.0/4", "240.0.0.0/4",
		"::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
	}
	s, _ := NewIPSet(cidrs)
	privateIPSet = s
}

type dnsDomainEntry struct {
	expiresAt   time.Time
	trusted     bool
	resolverIP  string
	clientScope string // empty for trusted/global entries; client IP string for untrusted query-matched entries
}

type ipRecord struct {
	domains   map[string]dnsDomainEntry
	lastTouch time.Time
}

type verifyEntry struct {
	ips       map[string]struct{}
	sampleIPs []string            // up to 3 sorted resolved IPs for forensic audit details
	prefixes  map[string]struct{} // /24 for IPv4, /56 for IPv6
	providers map[string]struct{} // verified multi-tenant edge/CDN providers only (no public IaaS VM pools)
	hasV4     bool                // upstream returned at least one IPv4 A record
	hasV6     bool                // upstream returned at least one IPv6 AAAA record
	failed    bool                // negative cache entry to prevent repeat DoS queries
	expiresAt time.Time
}

type verifyMatchTier uint8

const (
	verifyMatchNone verifyMatchTier = iota
	verifyMatchProvider
	verifyMatchPrefix
	verifyMatchExact
)

type ptrEntry struct {
	provider  string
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
	signals     map[string]int // signalName -> max weight observed
	seenStreams map[int64]struct{}
	flows       int
	lastTouch   time.Time
}

type dnsTunnelEntry struct {
	hits       []time.Time
	subdomains map[string]time.Time
	lastTouch  time.Time
}

// hubRuntimeCfg holds immutable reloadable scalar/string hot-path settings read
// lock-free via atomic.Pointer so CommitConfigReload never races with live packet workers.
type hubRuntimeCfg struct {
	warmupGrace        time.Duration
	upstreamDNS        string
	dnsMinTTL          time.Duration
	dnsMaxTTL          time.Duration
	dnsCacheMaxEntries int
	portHopWindow      time.Duration
	portHopThreshold   int
	portHopMaxTracked  int
}

// Hub implements pkg/intel.Hub with strict memory bounds, concurrency caps,
// startup warmup grace, offline IP/Domain lists, V2Ray geoip/geosite databases,
// and runtime dynamic IP blocklisting.
type Hub struct {
	cfg           config.IntelConfig
	rtCfg         atomic.Pointer[hubRuntimeCfg]
	startedAt     time.Time
	protectedDial DialFunc
	resolver      *net.Resolver
	cdnSet        *IPSet
	ifaceMu        sync.RWMutex
	localIfaceIPs  map[string]struct{}  // router's own interface IPs (protected from blacklist_src lockout)
	localIfaceMACs map[[6]byte]struct{} // router's own interface MACs (protected from blacklist MAC lockout)
	neighMu          sync.RWMutex
	ipToMAC          map[string]ipMACEntry
	neighLastRefresh time.Time
	neighRefreshing  atomic.Bool
	verifySem     chan struct{}       // caps concurrent upstream SNI/PTR lookups
	lookupSem     chan struct{}       // isolated concurrency cap for policy lookup() calls

	dnsMu        sync.RWMutex
	ipIndex      map[string]*ipRecord
	dynCDNPrefix map[string]time.Time // /24 (IPv4) or /56 (IPv6) prefixes learned from local multi-tenant CDN DNS

	verifyMu       sync.RWMutex
	verifyCache    map[string]*verifyEntry
	verifyInflight map[string]struct{}

	ptrMu       sync.RWMutex
	ptrCache    map[string]*ptrEntry
	ptrInflight map[string]struct{}

	accelSessMu   sync.RWMutex
	accelSessions map[string]accelSession

	lookupMu       sync.RWMutex
	lookupCache    map[string]*lookupEntry
	lookupInflight map[string]struct{}

	hopMu       sync.Mutex
	hopTrackers map[string]*hopTracker

	splitMu    sync.Mutex
	splitPairs map[string]splitPairObs

	tlsSplitMu    sync.Mutex
	tlsSplitPairs map[string]tlsSplitObs

	endpointMu       sync.Mutex
	endpointTrackers map[string]*endpointRiskEntry

	epStatMu     sync.RWMutex
	epStats      map[string]*epAggregateEntry
	epSubnets24  map[string]*epSubnetEntry
	srcSubnets24 map[string]*epSubnetEntry

	dnsTunMu       sync.Mutex
	dnsTunTrackers map[string]*dnsTunnelEntry

	fanoutMu       sync.Mutex
	fanoutTrackers map[string]*fanoutTracker

	udpSockMu       sync.Mutex
	udpSockTrackers map[string]*fanoutTracker

	p2pClientsMu sync.RWMutex
	p2pClients   map[string]time.Time

	listMu            sync.RWMutex
	ipLists           map[string]*IPSet
	domainLists       map[string]*DomainTrie
	whitelist         *accessList
	blacklist         *accessList
	onWhitelistChange func()
	geoIP             *GeoIPDB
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
	autoWhitelist *autoAccessLRU
	autoBlacklist *autoAccessLRU
}

type ipMACEntry struct {
	mac       [6]byte
	expiresAt time.Time
}

type lookupEntry struct {
	ips       []string
	failed    bool
	expiresAt time.Time
}

func buildIntelResolver(cfg config.IntelConfig, protectedDial DialFunc) *net.Resolver {
	if !cfg.EnableUpstreamVerify {
		return nil
	}
	upstream := strings.TrimSpace(cfg.UpstreamDNS)
	return &net.Resolver{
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

func buildCDNSet(extra []string) *IPSet {
	s := &IPSet{}
	for _, c := range defaultSharedCDNCIDRs {
		_ = s.Add(c)
	}
	for _, c := range extra {
		_ = s.Add(c)
	}
	s.Finalize()
	return s
}

func makeHubRuntimeCfg(cfg config.IntelConfig) *hubRuntimeCfg {
	return &hubRuntimeCfg{
		warmupGrace:        cfg.WarmupGrace,
		upstreamDNS:        strings.TrimSpace(cfg.UpstreamDNS),
		dnsMinTTL:          cfg.DNSMinTTL,
		dnsMaxTTL:          cfg.DNSMaxTTL,
		dnsCacheMaxEntries: cfg.DNSCacheMaxEntries,
		portHopWindow:      cfg.PortHopWindow,
		portHopThreshold:   cfg.PortHopThreshold,
		portHopMaxTracked:  cfg.PortHopMaxTracked,
	}
}

func (h *Hub) runtimeCfg() *hubRuntimeCfg {
	if p := h.rtCfg.Load(); p != nil {
		return p
	}
	return makeHubRuntimeCfg(h.cfg)
}

// NewHub constructs a bounded cross-layer intelligence hub and eagerly loads configured lists and Geo databases.
func NewHub(cfg config.IntelConfig, protectedDial DialFunc) *Hub {
	h := NewHubDeferred(cfg, protectedDial)
	_ = h.ReloadLists(cfg.IPLists, cfg.DomainLists)
	_ = h.ReloadAccessLists(cfg.WhitelistEntries, cfg.BlacklistEntries, cfg.WhitelistFile, cfg.BlacklistFile)
	_ = h.ReloadGeoData(cfg.GeoIPFile, cfg.GeoSiteFile)
	return h
}

// NewHubDeferred constructs a bounded cross-layer intelligence hub without eagerly loading
// lists or Geo databases so callers that explicitly call ReloadLists/ReloadAccessLists/ReloadGeoData
// (such as opengfwd startup/validate) avoid duplicate peak heap allocations.
func NewHubDeferred(cfg config.IntelConfig, protectedDial DialFunc) *Hub {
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
		cfg.VerifyTimeout = 500 * time.Millisecond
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

	cdnSet := buildCDNSet(cfg.SharedCDNCIDRs)
	res := buildIntelResolver(cfg, protectedDial)

	h := &Hub{
		cfg:              cfg,
		startedAt:        time.Now(),
		protectedDial:    protectedDial,
		resolver:         res,
		cdnSet:           cdnSet,
		localIfaceIPs:    discoverLocalInterfaceIPs(),
		localIfaceMACs:   discoverLocalInterfaceMACs(),
		ipToMAC:          make(map[string]ipMACEntry, 64),
		verifySem:        make(chan struct{}, 8),
		lookupSem:        make(chan struct{}, 4),
		ipIndex:          make(map[string]*ipRecord, 256),
		dynCDNPrefix:     make(map[string]time.Time, 64),
		verifyCache:      make(map[string]*verifyEntry, 128),
		verifyInflight:   make(map[string]struct{}, 16),
		ptrCache:         make(map[string]*ptrEntry, 128),
		ptrInflight:      make(map[string]struct{}, 16),
		accelSessions:    make(map[string]accelSession, 32),
		lookupCache:      make(map[string]*lookupEntry, 64),
		lookupInflight:   make(map[string]struct{}, 16),
		hopTrackers:      make(map[string]*hopTracker, 128),
		splitPairs:       make(map[string]splitPairObs, 64),
		tlsSplitPairs:    make(map[string]tlsSplitObs, 64),
		endpointTrackers: make(map[string]*endpointRiskEntry, 128),
		epStats:          make(map[string]*epAggregateEntry, 256),
		epSubnets24:      make(map[string]*epSubnetEntry, 128),
		srcSubnets24:     make(map[string]*epSubnetEntry, 64),
		ipLists:          make(map[string]*IPSet),
		domainLists:      make(map[string]*DomainTrie),
		geoLookupCache:   make(map[string]pkgintel.IPGeoInfo, 256),
		whitelist:        newEmptyAccessList(),
		blacklist:        newEmptyAccessList(),
		accel:            newGameAccelClassifier(cfg.AcceleratorDomains, cfg.AcceleratorCIDRs),
		blocked:          make(map[string]pkgintel.BlockedEntry),
		autoWhitelist:    newAutoAccessLRU(),
		autoBlacklist:    newAutoAccessLRU(),
		dnsTunTrackers:   make(map[string]*dnsTunnelEntry, 64),
		fanoutTrackers:   make(map[string]*fanoutTracker, 64),
		udpSockTrackers:  make(map[string]*fanoutTracker, 64),
		p2pClients:       make(map[string]time.Time, 32),
	}
	h.rtCfg.Store(makeHubRuntimeCfg(cfg))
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

// ReloadSnapshot holds pre-loaded and validated offline lists, access lists, GeoIP/GeoSite
// databases, and accelerators so hot-reload can commit atomically only after policy compilation succeeds.
type ReloadSnapshot struct {
	cfg           config.IntelConfig
	ipLists       map[string]*IPSet
	domainLists   map[string]*DomainTrie
	whitelist     *accessList
	blacklist     *accessList
	geoIP         *GeoIPDB
	geoIPPath     string
	geoIPSize     int64
	geoIPModTime  time.Time
	geoSite       *GeoSiteDB
	geoSitePath   string
	geoSiteSize   int64
	geoSiteMod    time.Time
	accel         *gameAccelClassifier
}

// HasDomainAccessLists reports whether the candidate reload snapshot contains any
// global whitelist or blacklist domain rules (so policy compilation before commit
// activates Stage-1 tls/quic/http/dns parsers accurately).
func (s *ReloadSnapshot) HasDomainAccessLists() bool {
	if s == nil {
		return false
	}
	if s.whitelist != nil && s.whitelist.domainCount > 0 {
		return true
	}
	if s.blacklist != nil && s.blacklist.domainCount > 0 {
		return true
	}
	return false
}

// PrepareConfigReload loads and validates all configured lists and Geo databases WITHOUT
// mutating any live state on the Hub.
func (h *Hub) PrepareConfigReload(cfg config.IntelConfig) (*ReloadSnapshot, error) {
	nextIP := make(map[string]*IPSet, len(cfg.IPLists))
	for name, path := range cfg.IPLists {
		set, err := LoadIPSetFile(path)
		if err != nil {
			return nil, err
		}
		nextIP[name] = set
	}
	nextDom := make(map[string]*DomainTrie, len(cfg.DomainLists))
	for name, path := range cfg.DomainLists {
		trie, err := LoadDomainTrieFile(path)
		if err != nil {
			return nil, err
		}
		nextDom[name] = trie
	}
	wl, err := compileAccessList(cfg.WhitelistEntries, cfg.WhitelistFile, nil, nil)
	if err != nil {
		return nil, err
	}
	bl, err := compileAccessList(cfg.BlacklistEntries, cfg.BlacklistFile, h.blacklistIPGuard, h.blacklistMACGuard)
	if err != nil {
		return nil, err
	}
	var nextGeoIP *GeoIPDB
	var nextGeoIPSize int64
	var nextGeoIPMod time.Time
	if p := strings.TrimSpace(cfg.GeoIPFile); p != "" {
		db, err := LoadGeoIPFile(p)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
		} else {
			nextGeoIP = db
			if st, stErr := os.Stat(p); stErr == nil {
				nextGeoIPSize = st.Size()
				nextGeoIPMod = st.ModTime()
			}
		}
	}
	var nextGeoSite *GeoSiteDB
	var nextGeoSiteSize int64
	var nextGeoSiteMod time.Time
	if p := strings.TrimSpace(cfg.GeoSiteFile); p != "" {
		db, err := LoadGeoSiteFile(p)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
		} else {
			nextGeoSite = db
			if st, stErr := os.Stat(p); stErr == nil {
				nextGeoSiteSize = st.Size()
				nextGeoSiteMod = st.ModTime()
			}
		}
	}
	return &ReloadSnapshot{
		cfg:          cfg,
		ipLists:      nextIP,
		domainLists:  nextDom,
		whitelist:    wl,
		blacklist:    bl,
		geoIP:        nextGeoIP,
		geoIPPath:    strings.TrimSpace(cfg.GeoIPFile),
		geoIPSize:    nextGeoIPSize,
		geoIPModTime: nextGeoIPMod,
		geoSite:      nextGeoSite,
		geoSitePath:  strings.TrimSpace(cfg.GeoSiteFile),
		geoSiteSize:  nextGeoSiteSize,
		geoSiteMod:   nextGeoSiteMod,
		accel:        newGameAccelClassifier(cfg.AcceleratorDomains, cfg.AcceleratorCIDRs),
	}, nil
}

// CommitConfigReload atomically swaps a pre-validated ReloadSnapshot into the live Hub.
func (h *Hub) CommitConfigReload(snap *ReloadSnapshot) {
	if snap == nil {
		return
	}
	h.listMu.Lock()
	h.ipLists = snap.ipLists
	h.domainLists = snap.domainLists
	h.whitelist = snap.whitelist
	h.blacklist = snap.blacklist
	h.geoIP = snap.geoIP
	h.geoIPPath = snap.geoIPPath
	h.geoIPSize = snap.geoIPSize
	h.geoIPModTime = snap.geoIPModTime
	h.geoSite = snap.geoSite
	h.geoSitePath = snap.geoSitePath
	h.geoSiteSize = snap.geoSiteSize
	h.geoSiteModTime = snap.geoSiteMod
	h.accel = snap.accel
	h.cfg.GeoAutoUpdate = snap.cfg.GeoAutoUpdate
	if snap.cfg.GeoUpdateInterval > 0 {
		h.cfg.GeoUpdateInterval = snap.cfg.GeoUpdateInterval
	}
	h.cfg.GeoIPFile = snap.geoIPPath
	h.cfg.GeoSiteFile = snap.geoSitePath
	h.cfg.GeoIPURL = strings.TrimSpace(snap.cfg.GeoIPURL)
	h.cfg.GeoSiteURL = strings.TrimSpace(snap.cfg.GeoSiteURL)
	h.cfg.AcceleratorDomains = append([]string(nil), snap.cfg.AcceleratorDomains...)
	h.cfg.AcceleratorCIDRs = append([]string(nil), snap.cfg.AcceleratorCIDRs...)
	if snap.cfg.DNSCacheMaxEntries > 0 {
		h.cfg.DNSCacheMaxEntries = snap.cfg.DNSCacheMaxEntries
	}
	if snap.cfg.DNSMinTTL > 0 {
		h.cfg.DNSMinTTL = snap.cfg.DNSMinTTL
	}
	if snap.cfg.DNSMaxTTL > 0 {
		h.cfg.DNSMaxTTL = snap.cfg.DNSMaxTTL
	}
	if snap.cfg.WarmupGrace >= 0 {
		h.cfg.WarmupGrace = snap.cfg.WarmupGrace
	}
	if snap.cfg.VerifyTimeout > 0 {
		h.cfg.VerifyTimeout = snap.cfg.VerifyTimeout
	}
	if snap.cfg.PortHopWindow > 0 {
		h.cfg.PortHopWindow = snap.cfg.PortHopWindow
	}
	if snap.cfg.PortHopThreshold > 1 {
		h.cfg.PortHopThreshold = snap.cfg.PortHopThreshold
	}
	if snap.cfg.PortHopMaxTracked > 0 {
		h.cfg.PortHopMaxTracked = snap.cfg.PortHopMaxTracked
	}
	h.cfg.EnableUpstreamVerify = snap.cfg.EnableUpstreamVerify
	h.cfg.UpstreamDNS = strings.TrimSpace(snap.cfg.UpstreamDNS)
	h.cfg.SharedCDNCIDRs = append([]string(nil), snap.cfg.SharedCDNCIDRs...)
	h.cdnSet = buildCDNSet(h.cfg.SharedCDNCIDRs)
	h.resolver = buildIntelResolver(h.cfg, h.protectedDial)
	h.rtCfg.Store(makeHubRuntimeCfg(h.cfg))
	h.listMu.Unlock()

	h.geoLookupMu.Lock()
	clear(h.geoLookupCache)
	h.geoLookupMu.Unlock()
	if snap.geoIP != nil || snap.geoSite != nil {
		debug.FreeOSMemory()
	}
}

// ReloadAccelerators updates custom game accelerator domains/CIDRs atomically on hot-reload.
func (h *Hub) ReloadAccelerators(extraDomains, extraCIDRs []string) {
	next := newGameAccelClassifier(extraDomains, extraCIDRs)
	h.listMu.Lock()
	h.accel = next
	h.cfg.AcceleratorDomains = append([]string(nil), extraDomains...)
	h.cfg.AcceleratorCIDRs = append([]string(nil), extraCIDRs...)
	h.listMu.Unlock()

	h.geoLookupMu.Lock()
	clear(h.geoLookupCache)
	h.geoLookupMu.Unlock()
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
		st.WhitelistMACs = h.whitelist.macCount
	}
	if h.blacklist != nil {
		st.BlacklistIPs = h.blacklist.ipCount
		st.BlacklistDomains = h.blacklist.domainCount
		st.BlacklistMACs = h.blacklist.macCount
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

	h.geoLookupMu.Lock()
	clear(h.geoLookupCache)
	h.geoLookupMu.Unlock()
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
	cached, ok := h.geoLookupCache[key]
	h.geoLookupMu.RUnlock()
	if ok {
		// Compute dynamic game accelerator session status live so expired/newly learned
		// accelerator sessions never return stale cached values.
		if !cached.Private {
			if matched, vendor := h.ClassifyGameAccelerator(ip, ""); matched {
				cached.Accelerator = vendor
			} else {
				cached.Accelerator = ""
			}
		}
		return cached
	}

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
		if prov := h.cloudProviderForIP(ip); prov != "" && prov != "china_domestic" {
			info.CloudCDN = prov
		}
		if h.IsPublicDNSResolver(ip) {
			info.Categories = append(info.Categories, "PUBLIC_DNS")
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
	if !info.Private {
		if matched, vendor := h.ClassifyGameAccelerator(ip, ""); matched {
			info.Accelerator = vendor
		}
	}
	return info
}

func (h *Hub) MatchGeoSite(domain, tag string) bool {
	h.listMu.RLock()
	db := h.geoSite
	h.listMu.RUnlock()
	return db.Match(domain, tag)
}

func (h *Hub) validateLookupDNSServer(raw string) (string, bool) {
	srv := strings.TrimSpace(raw)
	if srv == "" {
		return "", true
	}
	host, portStr, err := net.SplitHostPort(srv)
	if err != nil {
		host = strings.Trim(srv, "[]")
		portStr = "53"
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "", false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port != 53 {
		return "", false
	}
	// Reject internal/link-local/multicast SSRF targets unless it is a trusted local DNS resolver.
	if (ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsLoopback()) &&
		!h.IsTrustedDNSResolver(ip) {
		return "", false
	}
	return net.JoinHostPort(ip.String(), "53"), true
}

// LookupDNS performs a non-blocking cache lookup for policy rules and triggers an isolated
// asynchronous singleflight refresh on cache miss so DPI workers NEVER stall on network I/O.
func (h *Hub) LookupDNS(domain, dnsServer string) []string {
	dom := normalizeDomain(domain)
	if dom == "" {
		return nil
	}
	srv, okSrv := h.validateLookupDNSServer(dnsServer)
	if !okSrv {
		return nil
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

	h.lookupMu.Lock()
	if ent, ok = h.lookupCache[cacheKey]; ok && now.Before(ent.expiresAt) {
		h.lookupMu.Unlock()
		if ent.failed {
			return nil
		}
		cp := make([]string, len(ent.ips))
		copy(cp, ent.ips)
		return cp
	}
	if _, busy := h.lookupInflight[cacheKey]; busy {
		h.lookupMu.Unlock()
		return nil
	}
	select {
	case h.lookupSem <- struct{}{}:
		h.lookupInflight[cacheKey] = struct{}{}
	default:
		h.lookupMu.Unlock()
		return nil
	}
	h.lookupMu.Unlock()

	h.listMu.RLock()
	timeout := h.cfg.VerifyTimeout
	baseRes := h.resolver
	upstreamDNS := strings.TrimSpace(h.cfg.UpstreamDNS)
	h.listMu.RUnlock()

	go func(targetDom, targetSrv, key string) {
		defer func() {
			h.lookupMu.Lock()
			delete(h.lookupInflight, key)
			h.lookupMu.Unlock()
			<-h.lookupSem
		}()
		if timeout <= 0 {
			timeout = 500 * time.Millisecond
		}
		if timeout > 2*time.Second {
			timeout = 2 * time.Second
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()

		res := baseRes
		if targetSrv != "" || res == nil {
			dstSrv := targetSrv
			if dstSrv == "" {
				dstSrv = upstreamDNS
			}
			res = &net.Resolver{
				PreferGo: true,
				Dial: func(dctx context.Context, network, address string) (net.Conn, error) {
					dst := address
					if dstSrv != "" {
						dst = dstSrv
					}
					if h.protectedDial != nil {
						return h.protectedDial(dctx, network, dst)
					}
					var d net.Dialer
					return d.DialContext(dctx, network, dst)
				},
			}
		}
		ts := time.Now()
		addrs, err := res.LookupIPAddr(ctx, targetDom)
		if err != nil || len(addrs) == 0 {
			h.storeLookupEntry(key, &lookupEntry{failed: true, expiresAt: ts.Add(30 * time.Second)}, ts)
			return
		}
		ips := make([]string, 0, len(addrs))
		for _, a := range addrs {
			if a.IP != nil {
				ips = append(ips, a.IP.String())
			}
		}
		h.storeLookupEntry(key, &lookupEntry{ips: ips, expiresAt: ts.Add(5 * time.Minute)}, ts)
	}(dom, srv, cacheKey)

	return nil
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
	if h.isRouterLocalIP(ip) {
		return fmt.Errorf("refusing to block router or local interface IP %s", ip.String())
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
	h.blockMu.RLock()
	defer h.blockMu.RUnlock()
	out := make([]pkgintel.BlockedEntry, 0, len(h.blocked))
	for _, e := range h.blocked {
		if now.After(e.ExpiresAt) {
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
	grace := h.runtimeCfg().warmupGrace
	if grace <= 0 {
		return false
	}
	return time.Since(h.startedAt) < grace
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

// IsTrustedDNSResolver reports whether ip is a trusted local resolver (router interface /
// loopback) or the explicitly configured upstream DNS server.
func (h *Hub) IsTrustedDNSResolver(ip net.IP) bool {
	if h == nil || ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	ipStr := ip.String()
	h.ifaceMu.RLock()
	_, ok := h.localIfaceIPs[ipStr]
	h.ifaceMu.RUnlock()
	if ok {
		return true
	}
	if up := h.runtimeCfg().upstreamDNS; up != "" {
		host := up
		if parsedHost, _, err := net.SplitHostPort(up); err == nil {
			host = parsedHost
		}
		if upIP := net.ParseIP(host); upIP != nil && upIP.Equal(ip) {
			return true
		}
	}
	return false
}

// RecordDNS stores trusted forward DNS resolution (domain -> IPs) with TTL.
func (h *Hub) RecordDNS(domain string, ips []net.IP, ttl time.Duration) {
	h.RecordDNSObservation(pkgintel.DNSObservation{
		Domain:  domain,
		IPs:     ips,
		TTL:     ttl,
		Trusted: true,
	})
}

// RecordDNSObservation stores observed DNS answers while enforcing provenance, client
// scoping, per-IP domain caps, untrusted quota isolation, and strict trust gates on global CDN learning.
func (h *Hub) RecordDNSObservation(obs pkgintel.DNSObservation) {
	// Reject unsolicited/unmatched responses from untrusted resolvers AND untrusted responses lacking a client scope.
	if !obs.Trusted && (!obs.QueryMatched || obs.ClientIP == nil) {
		return
	}
	dom := normalizeDomain(obs.Domain)
	if dom == "" || len(obs.IPs) == 0 {
		return
	}
	rc := h.runtimeCfg()
	ttl := obs.TTL
	if ttl < rc.dnsMinTTL {
		ttl = rc.dnsMinTTL
	}
	if ttl > rc.dnsMaxTTL {
		ttl = rc.dnsMaxTTL
	}
	now := time.Now()
	exp := now.Add(ttl)

	clientScope := ""
	if !obs.Trusted && obs.ClientIP != nil {
		clientScope = obs.ClientIP.String()
	}
	resolverStr := ""
	if obs.ResolverIP != nil {
		resolverStr = obs.ResolverIP.String()
	}

	h.dnsMu.Lock()
	defer h.dnsMu.Unlock()

	if len(h.ipIndex) >= rc.dnsCacheMaxEntries {
		h.evictDNSEntriesLocked(now, rc.dnsCacheMaxEntries)
	}
	// Partition untrusted DNS quota (at most 25% of cache capacity) so untrusted floods
	// can never crowd out trusted local resolver records.
	if !obs.Trusted {
		untrustedCap := rc.dnsCacheMaxEntries / 4
		if untrustedCap < 64 {
			untrustedCap = 64
		}
		if len(h.ipIndex) >= untrustedCap {
			untrustedRecs := 0
			for _, rec := range h.ipIndex {
				if recordOnlyUntrusted(rec) {
					untrustedRecs++
				}
			}
			if untrustedRecs >= untrustedCap {
				h.evictUntrustedOnlyLocked(now, untrustedCap/4)
			}
		}
	}

	isCDN := isSharedCDNSuffix(dom)
	for _, ip := range obs.IPs {
		if ip == nil {
			continue
		}
		key := ip.String()
		rec, ok := h.ipIndex[key]
		if !ok {
			rec = &ipRecord{domains: make(map[string]dnsDomainEntry, 2)}
			h.ipIndex[key] = rec
		}
		// Enforce per-IP domain cap (maxDomainsPerIP = 32) to prevent DNS cache bloat/poisoning.
		if _, exists := rec.domains[dom]; !exists && len(rec.domains) >= maxDomainsPerIP {
			for d, e := range rec.domains {
				if now.After(e.expiresAt) {
					delete(rec.domains, d)
				}
			}
			if len(rec.domains) >= maxDomainsPerIP {
				if !obs.Trusted {
					continue
				}
				// Trusted entry may evict the oldest/earliest-expiring entry (preferring untrusted).
				var victim string
				var victimExp time.Time
				victimUntrusted := false
				for d, e := range rec.domains {
					if victim == "" || (!e.trusted && !victimUntrusted) || ((!e.trusted == victimUntrusted) && e.expiresAt.Before(victimExp)) {
						victim = d
						victimExp = e.expiresAt
						victimUntrusted = !e.trusted
					}
				}
				if victim != "" {
					delete(rec.domains, victim)
				}
			}
		}
		// Never allow an untrusted observation to downgrade an existing trusted global entry.
		if prev, exists := rec.domains[dom]; exists && prev.trusted && now.Before(prev.expiresAt) && !obs.Trusted {
			continue
		}
		rec.domains[dom] = dnsDomainEntry{
			expiresAt:   exp,
			trusted:     obs.Trusted,
			resolverIP:  resolverStr,
			clientScope: clientScope,
		}
		rec.lastTouch = now
		// ONLY trusted local/configured resolver answers may update global CDN edge exemptions.
		if obs.Trusted && isCDN {
			// Learn tight /24 (IPv4) or /56 (IPv6) edge prefix rather than /16 (65,536 IPs)
			// so unrelated VPS neighbors inside the same ISP/cloud /16 are never exempted.
			if p := peerPrefix24(ip); p != "" && len(h.dynCDNPrefix) < 1024 {
				h.dynCDNPrefix[p] = now.Add(6 * time.Hour)
			}
		}
	}
}

func recordOnlyUntrusted(rec *ipRecord) bool {
	if rec == nil || len(rec.domains) == 0 {
		return true
	}
	for _, ent := range rec.domains {
		if ent.trusted {
			return false
		}
	}
	return true
}

func (h *Hub) evictUntrustedOnlyLocked(now time.Time, maxRemove int) {
	if maxRemove <= 0 {
		maxRemove = 64
	}
	removed := 0
	for ip, rec := range h.ipIndex {
		if recordOnlyUntrusted(rec) {
			delete(h.ipIndex, ip)
			removed++
			if removed >= maxRemove {
				return
			}
		} else {
			for dom, ent := range rec.domains {
				if !ent.trusted && now.After(ent.expiresAt) {
					delete(rec.domains, dom)
				}
			}
		}
	}
}

func (h *Hub) evictDNSEntriesLocked(now time.Time, maxEntries int) {
	// Pass 1: prune expired entries.
	for ip, rec := range h.ipIndex {
		for dom, ent := range rec.domains {
			if now.After(ent.expiresAt) {
				delete(rec.domains, dom)
			}
		}
		if len(rec.domains) == 0 {
			delete(h.ipIndex, ip)
		}
	}
	limit := (maxEntries * 85) / 100
	if len(h.ipIndex) < limit {
		return
	}
	// Pass 2: evict untrusted-only IP records first so trusted local DNS is preserved.
	toRemove := len(h.ipIndex) - limit
	for ip, rec := range h.ipIndex {
		if recordOnlyUntrusted(rec) {
			delete(h.ipIndex, ip)
			toRemove--
			if toRemove <= 0 {
				return
			}
		}
	}
	// Pass 3: if still above 85%, drop remaining oldest entries.
	for ip := range h.ipIndex {
		delete(h.ipIndex, ip)
		toRemove--
		if toRemove <= 0 {
			break
		}
	}
}

func (h *Hub) LookupIPDomains(ip net.IP) []string {
	return h.LookupIPDomainsForClient(ip, nil)
}

func (h *Hub) LookupIPDomainsForClient(ip, clientIP net.IP) []string {
	if ip == nil {
		return nil
	}
	clientStr := ""
	if clientIP != nil {
		clientStr = clientIP.String()
	}
	now := time.Now()
	h.dnsMu.RLock()
	defer h.dnsMu.RUnlock()
	rec, ok := h.ipIndex[ip.String()]
	if !ok {
		return nil
	}
	out := make([]string, 0, len(rec.domains))
	for dom, ent := range rec.domains {
		if !now.Before(ent.expiresAt) {
			continue
		}
		// Trusted/global entries are visible to all clients; untrusted query-matched
		// entries are strictly scoped to the originating clientIP.
		if ent.trusted || ent.clientScope == "" || (clientStr != "" && ent.clientScope == clientStr) {
			out = append(out, dom)
		}
	}
	return out
}

func (h *Hub) MatchesDNSForClient(domain string, ip, clientIP net.IP) bool {
	dom := normalizeDomain(domain)
	if dom == "" || ip == nil {
		return false
	}
	for _, observed := range h.LookupIPDomainsForClient(ip, clientIP) {
		if domainsShareRegistrableOrMatch(dom, observed) {
			return true
		}
	}
	return false
}

func (h *Hub) HasAnyDNSRecord(ip net.IP) bool {
	return len(h.LookupIPDomains(ip)) > 0
}

func (h *Hub) HasAnyDNSRecordForClient(ip, clientIP net.IP) bool {
	return len(h.LookupIPDomainsForClient(ip, clientIP)) > 0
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

// VerifySNIConsistency correlates a TLS/QUIC SNI with observed global DNS answers
// and (when enabled) protected upstream DNS verification.
func (h *Hub) VerifySNIConsistency(sni string, dstIP net.IP) (pkgintel.SNIConsistency, string) {
	return h.VerifySNIConsistencyForClient(sni, dstIP, nil)
}

func (h *Hub) lookupIPDomainsByTrust(ip, clientIP net.IP) (trusted []string, untrustedClient []string) {
	if ip == nil {
		return nil, nil
	}
	clientStr := ""
	if clientIP != nil {
		clientStr = clientIP.String()
	}
	now := time.Now()
	h.dnsMu.RLock()
	defer h.dnsMu.RUnlock()
	rec, ok := h.ipIndex[ip.String()]
	if !ok {
		return nil, nil
	}
	for dom, ent := range rec.domains {
		if !now.Before(ent.expiresAt) {
			continue
		}
		if ent.trusted {
			trusted = append(trusted, dom)
		} else if clientStr != "" && ent.clientScope == clientStr {
			untrustedClient = append(untrustedClient, dom)
		}
	}
	return trusted, untrustedClient
}

// VerifySNIConsistencyForClient correlates a TLS/QUIC SNI with observed global AND
// client-scoped DNS answers (for clientIP) plus optional protected upstream verification.
func (h *Hub) VerifySNIConsistencyForClient(sni string, dstIP, clientIP net.IP) (pkgintel.SNIConsistency, string) {
	dom := normalizeDomain(sni)
	if dom == "" || dstIP == nil {
		return pkgintel.SNIUnknown, "empty_sni_or_ip"
	}
	if h.IsPrivateOrLocal(dstIP) {
		return pkgintel.SNIConsistent, "private_ip"
	}

	// Fast path 1: exact or same-zone match in TRUSTED local snooped DNS cache.
	trustedObs, clientObs := h.lookupIPDomainsByTrust(dstIP, clientIP)
	for _, obs := range trustedObs {
		if domainsShareRegistrableOrMatch(dom, obs) {
			return pkgintel.SNIConsistent, "dns_cache_match"
		}
	}

	// Fast path 2: shared CDN pool (static Cloudflare/Fastly anycast OR dynamically learned
	// multi-tenant CDN dstIP/prefix from local DNS). Trigger async upstream resolution on
	// cache miss so spoofed non-CDN SNIs on CDN IPs are caught on subsequent checks.
	h.listMu.RLock()
	upstreamEnabled := h.cfg.EnableUpstreamVerify && h.resolver != nil
	h.listMu.RUnlock()
	if h.IsKnownCDN(dstIP) {
		if upstreamEnabled {
			ent, ok := h.resolveVerifyEntry(dom, time.Now())
			if ok && ent != nil && !ent.failed {
				if h.matchVerifyEntryTier(ent, dstIP) == verifyMatchNone {
					dstProv := h.cloudProviderForIP(dstIP)
					if dstProv != "" {
						if _, same := ent.providers[dstProv]; !same && len(ent.ips) > 0 {
							return pkgintel.SNIMismatch, upstreamMismatchDetail("cdn_ip_spoofed_non_cdn_sni", ent)
						}
					}
				}
			}
		}
		return pkgintel.SNIConsistent, "known_shared_cdn"
	}

	// Fast path 2b: untrusted client-scoped external DNS cache match.
	// Check upstream verify first (if enabled) so a client cannot spoof an external DNS
	// answer to mask a REALITY/SNI mismatch when upstream verify already proved mismatch!
	for _, obs := range clientObs {
		if domainsShareRegistrableOrMatch(dom, obs) {
			if upstreamEnabled {
				tier, verified, ent := h.lookupUpstreamVerifiedTier(dom, dstIP)
				if verified {
					if tier != verifyMatchNone {
						return pkgintel.SNIConsistent, verifyTierReason(tier)
					}
					return pkgintel.SNIMismatch, upstreamMismatchDetail("sni_ip_mismatch_upstream", ent)
				}
			}
			return pkgintel.SNIConsistent, "client_dns_cache_match"
		}
	}

	// Fast path 3: destination IP WAS resolved locally, but for a DIFFERENT domain!
	// Example: client resolved my-vps.example.com -> 1.2.3.4, then sent SNI=www.microsoft.com.
	// Guard against legitimate multi-tenant shared IPs (virtual hosts, reverse proxies, public
	// BitTorrent trackers) where multiple distinct domains share one IPv4/IPv6 address:
	//   1) When upstream verification is enabled and cold (async lookup in flight), defer 1 RTT
	//      as SNIBareIP so Reality re-checks on ServerHello once upstream confirms or refutes.
	//   2) Once confirmed consistent upstream, also cache dom -> dstIP in ipIndex so subsequent
	//      connections hit Fast Path 1 immediately.
	//   3) When dstIP already has >= 2 distinct locally observed registrable zones (proven
	//      shared host), downgrade mismatches to suspect-only sni_ip_mismatch_upstream instead
	//      of firing a hard Packet-1 resolved_as_* block.
	observed := trustedObs
	if len(observed) == 0 {
		observed = clientObs
	}
	if len(observed) > 0 {
		sharedMultiZone := countDistinctBaseZones(observed) >= 2
		if upstreamEnabled {
			tier, verified, ent := h.lookupUpstreamVerifiedTier(dom, dstIP)
			if !verified {
				return pkgintel.SNIBareIP, "dns_conflict_verifying"
			}
			if tier != verifyMatchNone {
				if tier == verifyMatchExact {
					h.recordVerifiedAlias(dom, dstIP)
				}
				return pkgintel.SNIConsistent, verifyTierReason(tier)
			}
			if sharedMultiZone {
				return pkgintel.SNIMismatch, upstreamMismatchDetail("sni_ip_mismatch_upstream", ent)
			}
		}
		if sharedMultiZone {
			return pkgintel.SNIMismatch, "sni_ip_mismatch_upstream(shared_ip:" + observed[0] + ")"
		}
		return pkgintel.SNIMismatch, "resolved_as_" + observed[0]
	}

	// No local DNS record for dstIP at all (bare-IP connection or bypassed DNS/DoH/HTTPDNS).
	if upstreamEnabled {
		tier, verified, ent := h.lookupUpstreamVerifiedTier(dom, dstIP)
		if verified {
			if tier != verifyMatchNone {
				return pkgintel.SNIConsistent, verifyTierReason(tier)
			}
			// Upstream returned legitimate IPs for SNI, and dstIP is nowhere near them.
			return pkgintel.SNIMismatch, upstreamMismatchDetail("sni_ip_mismatch_upstream", ent)
		}
	}

	return pkgintel.SNIBareIP, "no_dns_record"
}

func formatVerifySampleIPs(ent *verifyEntry) string {
	if ent == nil {
		return ""
	}
	if len(ent.sampleIPs) > 0 {
		return strings.Join(ent.sampleIPs, ",")
	}
	if len(ent.ips) == 0 {
		return ""
	}
	ips := make([]string, 0, len(ent.ips))
	for ip := range ent.ips {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	if len(ips) > 3 {
		ips = ips[:3]
	}
	return strings.Join(ips, ",")
}

func upstreamMismatchDetail(base string, ent *verifyEntry) string {
	if ips := formatVerifySampleIPs(ent); ips != "" {
		return base + "(upstream=" + ips + ")"
	}
	return base
}

func verifyTierReason(tier verifyMatchTier) string {
	switch tier {
	case verifyMatchExact:
		return "upstream_exact"
	case verifyMatchPrefix:
		return "upstream_prefix"
	case verifyMatchProvider:
		return "upstream_provider"
	default:
		return "upstream_verified"
	}
}

func (h *Hub) lookupUpstreamVerifiedTier(dom string, dstIP net.IP) (tier verifyMatchTier, verified bool, entry *verifyEntry) {
	now := time.Now()
	ent, ok := h.resolveVerifyEntry(dom, now)
	if !ok || ent == nil || ent.failed {
		return verifyMatchNone, false, nil
	}
	if t := h.matchVerifyEntryTier(ent, dstIP); t != verifyMatchNone {
		return t, true, ent
	}

	// IP-family guard: if the client connected over IPv4 but upstream DNS returned ONLY
	// IPv6 AAAA records (or vice versa), do not falsely declare SNIMismatch against a
	// different address family — leave unverified (SNIBareIP) instead.
	isV4 := dstIP.To4() != nil
	if (isV4 && !ent.hasV4) || (!isV4 && !ent.hasV6) {
		return verifyMatchNone, false, ent
	}

	// Unforgeable destination PTR fallback: if upstream proved the SNI is hosted on a
	// PTR-verifiable CDN (CloudFront/Akamai/Microsoft/Fastly/Cloudflare/Google) and the
	// destination IP's reverse PTR belongs to that exact same CDN provider, treat it as
	// provider-equivalent even if the CDN recently allocated a new edge prefix.
	// On a cold PTR cache miss, return unverified (false) while the async PTR lookup
	// completes instead of firing a premature SNIMismatch false positive!
	if hasPTRVerifiableProvider(ent.providers) {
		ptrProv, ptrReady := h.lookupPTRProviderReady(dstIP, now)
		if !ptrReady {
			return verifyMatchNone, false, ent
		}
		if ptrProv != "" {
			if _, same := ent.providers[ptrProv]; same {
				return verifyMatchProvider, true, ent
			}
		}
	}

	return verifyMatchNone, true, ent
}

func hasPTRVerifiableProvider(providers map[string]struct{}) bool {
	for p := range providers {
		switch p {
		case "cloudfront", "akamai", "fastly", "cloudflare", "microsoft", "google":
			return true
		}
	}
	return false
}

func (h *Hub) resolveVerifyEntry(dom string, now time.Time) (*verifyEntry, bool) {
	h.verifyMu.RLock()
	entry, ok := h.verifyCache[dom]
	h.verifyMu.RUnlock()

	if ok && now.Before(entry.expiresAt) {
		return entry, true
	}

	// Check resolver availability BEFORE acquiring verifySem / verifyInflight so a
	// concurrent reload disabling upstream verification never leaks semaphore slots.
	h.listMu.RLock()
	res := h.resolver
	timeout := h.cfg.VerifyTimeout
	h.listMu.RUnlock()
	if res == nil {
		return nil, false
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

	go func(targetDom string, r *net.Resolver, to time.Duration) {
		defer func() {
			h.verifyMu.Lock()
			delete(h.verifyInflight, targetDom)
			h.verifyMu.Unlock()
			<-h.verifySem
		}()
		if to <= 0 {
			to = 500 * time.Millisecond
		}
		if to > 2*time.Second {
			to = 2 * time.Second
		}
		ctx, cancel := context.WithTimeout(context.Background(), to)
		defer cancel()
		ts := time.Now()
		addrs, err := r.LookupIPAddr(ctx, targetDom)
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
			if prov := h.cloudProviderForIP(a.IP); prov != "" {
				built.providers[prov] = struct{}{}
			}
		}
		if len(built.ips) > 0 {
			samples := make([]string, 0, len(built.ips))
			for ipStr := range built.ips {
				samples = append(samples, ipStr)
			}
			sort.Strings(samples)
			if len(samples) > 3 {
				samples = samples[:3]
			}
			built.sampleIPs = samples
		}
		h.storeVerifyEntry(targetDom, built, ts)
	}(dom, res, timeout)

	return nil, false
}

func (h *Hub) lookupPTRProviderReady(dstIP net.IP, now time.Time) (string, bool) {
	h.listMu.RLock()
	res := h.resolver
	timeout := h.cfg.VerifyTimeout
	h.listMu.RUnlock()
	if dstIP == nil || res == nil {
		return "", true
	}
	key := dstIP.String()
	h.ptrMu.RLock()
	ent, ok := h.ptrCache[key]
	h.ptrMu.RUnlock()
	if ok && now.Before(ent.expiresAt) {
		return ent.provider, true
	}

	// Non-blocking async singleflight reverse PTR lookup (eliminates 250ms inline worker stalls).
	h.ptrMu.Lock()
	if ent, ok = h.ptrCache[key]; ok && now.Before(ent.expiresAt) {
		h.ptrMu.Unlock()
		return ent.provider, true
	}
	if _, busy := h.ptrInflight[key]; busy {
		h.ptrMu.Unlock()
		return "", false
	}
	select {
	case h.verifySem <- struct{}{}:
		h.ptrInflight[key] = struct{}{}
	default:
		h.ptrMu.Unlock()
		return "", false
	}
	h.ptrMu.Unlock()

	go func(targetIP string, r *net.Resolver, to time.Duration) {
		defer func() {
			h.ptrMu.Lock()
			delete(h.ptrInflight, targetIP)
			h.ptrMu.Unlock()
			<-h.verifySem
		}()
		if to <= 0 {
			to = 250 * time.Millisecond
		}
		if to > time.Second {
			to = time.Second
		}
		ctx, cancel := context.WithTimeout(context.Background(), to)
		defer cancel()

		names, err := r.LookupAddr(ctx, targetIP)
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
	}(key, res, timeout)

	return "", false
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
	return (*Hub)(nil).matchVerifyEntryTier(entry, dstIP) != verifyMatchNone
}

func (h *Hub) matchVerifyEntryTier(entry *verifyEntry, dstIP net.IP) verifyMatchTier {
	if _, ok := entry.ips[dstIP.String()]; ok {
		return verifyMatchExact
	}
	if p := coarsePrefix(dstIP); p != "" {
		if _, ok := entry.prefixes[p]; ok {
			return verifyMatchPrefix
		}
	}
	// Same-provider dedicated CDN/edge GeoDNS rotation (excluding generic IaaS VM pools
	// and regional ISP aggregates so a rented VPS IP can never spoof a first-party SNI).
	if dstProv := h.cloudProviderForIP(dstIP); dstProv != "" {
		if _, ok := entry.providers[dstProv]; ok {
			return verifyMatchProvider
		}
	}
	return verifyMatchNone
}

func coarsePrefix(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		// /24 limits GeoDNS sibling matching to a single PoP edge cluster without exempting
		// unrelated VPS tenants across a /16 hosting allocation.
		masked := v4.Mask(net.CIDRMask(24, 32))
		return masked.String() + "/24"
	}
	if v6 := ip.To16(); v6 != nil {
		masked := v6.Mask(net.CIDRMask(56, 128))
		return masked.String() + "/56"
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
	rc := h.runtimeCfg()
	key := srcIP.String() + "->" + dstIP.String()
	cutoff := now.Add(-rc.portHopWindow)

	h.hopMu.Lock()
	defer h.hopMu.Unlock()

	if len(h.hopTrackers) >= rc.portHopMaxTracked {
		for k, tr := range h.hopTrackers {
			if tr.lastTouch.Before(cutoff) {
				delete(h.hopTrackers, k)
			}
		}
		if len(h.hopTrackers) >= rc.portHopMaxTracked {
			dropped := 0
			for k := range h.hopTrackers {
				delete(h.hopTrackers, k)
				dropped++
				if dropped >= 256 {
					break
				}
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
	return distinct, distinct >= rc.portHopThreshold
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
		if len(h.splitPairs) >= 2048 {
			dropped := 0
			for k := range h.splitPairs {
				delete(h.splitPairs, k)
				dropped++
				if dropped >= 256 {
					break
				}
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
		if len(h.fanoutTrackers) >= 1024 {
			dropped := 0
			for k := range h.fanoutTrackers {
				delete(h.fanoutTrackers, k)
				dropped++
				if dropped >= 128 {
					break
				}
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
	fanout := len(tr.obs) >= 5
	if fanout {
		h.RecordP2PClient(srcIP, now)
	}
	return fanout
}

// RecordP2PClient marks a LAN client as running active BitTorrent/DHT/uTP/P2P swarm traffic
// for a bounded 10-minute sliding window so concurrent encrypted BitTorrent MSE/PE peers
// are downgraded to suspect instead of falsely blocked as Mieru/FET proxies.
func (h *Hub) RecordP2PClient(srcIP net.IP, now time.Time) {
	if h == nil || srcIP == nil {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	key := srcIP.String()
	exp := now.Add(10 * time.Minute)
	h.p2pClientsMu.Lock()
	if h.p2pClients == nil {
		h.p2pClients = make(map[string]time.Time, 32)
	}
	if len(h.p2pClients) >= 1024 {
		for k, v := range h.p2pClients {
			if now.After(v) {
				delete(h.p2pClients, k)
			}
		}
		if len(h.p2pClients) >= 1024 {
			dropped := 0
			for k := range h.p2pClients {
				delete(h.p2pClients, k)
				dropped++
				if dropped >= 128 {
					break
				}
			}
		}
	}
	h.p2pClients[key] = exp
	h.p2pClientsMu.Unlock()
}

// IsActiveP2PClient reports whether srcIP has recently demonstrated verified BitTorrent/P2P activity.
func (h *Hub) IsActiveP2PClient(srcIP net.IP, now time.Time) bool {
	if h == nil || srcIP == nil {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	h.p2pClientsMu.RLock()
	exp, ok := h.p2pClients[srcIP.String()]
	h.p2pClientsMu.RUnlock()
	return ok && now.Before(exp)
}

func countDistinctBaseZones(domains []string) int {
	if len(domains) <= 1 {
		return len(domains)
	}
	seen := make(map[string]struct{}, len(domains))
	for _, d := range domains {
		z := baseZone(d)
		if z == "" {
			z = d
		}
		seen[z] = struct{}{}
	}
	return len(seen)
}

func (h *Hub) recordVerifiedAlias(dom string, dstIP net.IP) {
	if h == nil || dom == "" || dstIP == nil {
		return
	}
	h.RecordDNSObservation(pkgintel.DNSObservation{
		Domain:       dom,
		IPs:          []net.IP{dstIP},
		TTL:          5 * time.Minute,
		Trusted:      true,
		QueryMatched: true,
	})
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
	fanout := len(tr.obs) >= 3
	if fanout {
		h.RecordP2PClient(srcIP, now)
	}
	return fanout
}

// Well-known global and regional multi-tenant CDN / cloud front-door CNAME suffixes.
var sharedCDNSuffixes = []string{
	".alikunlun.com", ".kunlunar.com", ".kunlunsl.com", ".kunlunca.com", ".kunlungr.com",
	".alicdn.com", ".tbcdn.cn", ".cdngslb.com", ".cdnhwc1.com", ".cdnhwc2.com",
	".wscdns.com", ".wsglb0.com", ".lxdns.com", ".ourdvs.com", ".qcloudcdn.com", ".dnsv1.com",
	".cdntips.net", ".cdntips.com", ".tdnsv8.com", ".tdnsv6.com", ".cdn-go.cn",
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

type cloudProviderSet struct {
	provider string
	set      *IPSet
}

var majorCloudProviders []cloudProviderSet

func init() {
	spec := []struct {
		name  string
		cidrs []string
	}{
		{"cloudflare", []string{
			"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
			"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
			"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
			"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
			"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
			"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
		}},
		{"fastly", []string{
			"23.235.32.0/20", "151.101.0.0/16", "199.232.0.0/16", "146.75.0.0/17",
			"2a04:4e40::/32", "2a04:4e42::/32", "2606:50c0::/32",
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
			// Dedicated Microsoft first-party edge / FrontDoor / M365 Exchange Online / Xbox Live
			// prefixes ONLY. Public Azure customer VM allocations (20.0.0.0/8, 4.144.0.0/12,
			// 4.192.0.0/10, 40.64.0.0/11, 40.112.0.0/12, 48.192.0.0/10, 52.100.0.0/14+,
			// 172.160.0.0/11) remain excluded so rented Azure proxy VMs cannot spoof microsoft.com.
			"13.104.0.0/14", "40.96.0.0/13", "52.96.0.0/14", "52.120.0.0/14",
			"131.253.0.0/16", "150.171.0.0/16", "204.79.197.0/24", "216.220.208.0/20",
			"2603:1006::/36", "2603:1016::/36", "2603:1026::/36", "2603:1036::/36",
			"2603:1046::/36", "2603:1056::/36", "2620:1ec::/32",
		}},
		{"google", []string{
			"74.125.0.0/16", "142.250.0.0/15", "172.217.0.0/16", "173.194.0.0/16",
			"192.178.0.0/15", "209.85.128.0/17", "216.58.192.0/19", "216.239.32.0/19",
			"2001:4860::/32", "2404:6800::/32", "2607:f8b0::/32", "2a00:1450::/32", "2800:3f0::/32",
		}},
		{"apple", []string{
			"17.0.0.0/8", "2620:149::/32", "2403:300::/32", "2a01:b740::/32",
		}},
	}
	for _, s := range spec {
		ipSet, _ := NewIPSet(s.cidrs)
		if ipSet != nil {
			majorCloudProviders = append(majorCloudProviders, cloudProviderSet{provider: s.name, set: ipSet})
		}
	}
}

func (h *Hub) cloudProviderForIP(ip net.IP) string {
	if ip == nil {
		return ""
	}
	for _, entry := range majorCloudProviders {
		if entry.set.Contains(ip) {
			return entry.provider
		}
	}
	// Domestic Mainland China multi-CDN GSLB rotation (e.g. Baidu/Tencent/Alibaba/ISP CN):
	// returns provider-tier "china_domestic" (which Layer-0 domain whitelist strictly rejects
	// since only exact DNS/upstream IP matches are trusted for whitelisting).
	if h != nil && h.IsDomesticCN(ip) {
		return "china_domestic"
	}
	return ""
}

func ipCloudProvider(ip net.IP) string {
	return (*Hub)(nil).cloudProviderForIP(ip)
}

func (h *Hub) IsKnownCDN(ip net.IP) bool {
	if ip == nil {
		return false
	}
	h.listMu.RLock()
	cdnSet := h.cdnSet
	geoDB := h.geoIP
	h.listMu.RUnlock()
	if cdnSet != nil && cdnSet.Contains(ip) {
		return true
	}
	if geoDB != nil {
		for _, code := range []string{"cloudflare", "fastly", "cloudfront"} {
			if geoDB.Match(ip, code) {
				return true
			}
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
	// Dynamic multi-tenant CDN recognition from trusted live DNS cache:
	// ONLY accept entries from trusted resolvers whose domain matches a verified shared CDN
	// CNAME suffix (never treat 2 arbitrary zones pointing to the same VPS IP as a CDN!).
	now := time.Now()
	h.dnsMu.RLock()
	rec, ok := h.ipIndex[ip.String()]
	if ok {
		for d, ent := range rec.domains {
			if ent.trusted && now.Before(ent.expiresAt) && isSharedCDNSuffix(d) {
				h.dnsMu.RUnlock()
				return true
			}
		}
	}
	h.dnsMu.RUnlock()
	return false
}

// IsTrustedMajorProvider reports whether ip belongs to a verified first-party major technology
// or CDN provider (Google, Microsoft M365/FrontDoor, Apple, Fastly, Cloudflare, CloudFront,
// Akamai, Facebook, Netflix — never generic customer IaaS VM pools) so pure statistical
// heuristics dampen false positives on legitimate push, gRPC, and sync connections.
func (h *Hub) IsTrustedMajorProvider(ip net.IP, _ string) (bool, string) {
	if ip == nil {
		return false, ""
	}
	for _, entry := range majorCloudProviders {
		if entry.set.Contains(ip) {
			return true, entry.provider
		}
	}
	if h != nil {
		if h.IsKnownCDN(ip) {
			return true, "cdn"
		}
		h.listMu.RLock()
		geoDB := h.geoIP
		h.listMu.RUnlock()
		if geoDB != nil {
			for _, code := range []string{"google", "fastly", "cloudflare", "cloudfront", "apple", "facebook", "netflix"} {
				if geoDB.Match(ip, code) {
					return true, code
				}
			}
		}
	}
	return false, ""
}

func (h *Hub) IsPrivateOrLocal(ip net.IP) bool {
	if ip == nil {
		return true
	}
	return privateIPSet.Contains(ip)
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

func discoverLocalInterfaceMACs() map[[6]byte]struct{} {
	out := make(map[[6]byte]struct{}, 8)
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, ifc := range ifaces {
		if len(ifc.HardwareAddr) == 6 {
			var mac [6]byte
			copy(mac[:], ifc.HardwareAddr)
			var zero [6]byte
			if mac != zero {
				out[mac] = struct{}{}
			}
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
	if h != nil {
		h.ifaceMu.RLock()
		_, ok := h.localIfaceIPs[ip.String()]
		h.ifaceMu.RUnlock()
		if ok {
			return true
		}
	}
	return false
}

func (h *Hub) refreshLocalInterfaceIPs() {
	freshIPs := discoverLocalInterfaceIPs()
	freshMACs := discoverLocalInterfaceMACs()
	h.ifaceMu.Lock()
	if len(freshIPs) > 0 {
		h.localIfaceIPs = freshIPs
	}
	if len(freshMACs) > 0 {
		h.localIfaceMACs = freshMACs
	}
	h.ifaceMu.Unlock()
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

	h.refreshLocalInterfaceIPs()

	h.autoListMu.Lock()
	var wlExpiredRemoved bool
	if h.autoWhitelist != nil {
		wlExpiredRemoved = h.autoWhitelist.sweepExpired(now)
	}
	if h.autoBlacklist != nil {
		_ = h.autoBlacklist.sweepExpired(now)
	}
	h.autoListMu.Unlock()
	if wlExpiredRemoved {
		h.notifyWhitelistChange()
	}

	h.p2pClientsMu.Lock()
	for k, exp := range h.p2pClients {
		if now.After(exp) {
			delete(h.p2pClients, k)
		}
	}
	h.p2pClientsMu.Unlock()

	h.neighMu.Lock()
	for k, ent := range h.ipToMAC {
		if now.After(ent.expiresAt) {
			delete(h.ipToMAC, k)
		}
	}
	h.neighMu.Unlock()

	h.dnsMu.Lock()
	for ipKey, rec := range h.ipIndex {
		for dom, ent := range rec.domains {
			if now.After(ent.expiresAt) {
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

	h.lookupMu.Lock()
	for k, e := range h.lookupCache {
		if now.After(e.expiresAt) {
			delete(h.lookupCache, k)
		}
	}
	h.lookupMu.Unlock()

	hopCutoff := now.Add(-h.runtimeCfg().portHopWindow)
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
	return h.RecordEndpointSignalForStream(0, srcIP, dstIP, dstPort, signal, weight, now)
}

// RecordEndpointSignalForStream aggregates behavioral/heuristic proxy signals across multiple
// distinct flows to the same (srcIP, dstIP, dstPort) endpoint, deduplicating repeated signals
// emitted by multiple analyzers on the same streamID.
func (h *Hub) RecordEndpointSignalForStream(streamID int64, srcIP, dstIP net.IP, dstPort uint16, signal string, weight int, now time.Time) (int, int, int) {
	if h == nil || srcIP == nil || dstIP == nil || signal == "" || weight <= 0 || h.IsPrivateOrLocal(dstIP) {
		return 0, 0, 0
	}
	if now.IsZero() {
		now = time.Now()
	}
	cutoff := now.Add(-5 * time.Minute)
	key := srcIP.String() + "|" + dstIP.String() + ":" + strconv.Itoa(int(dstPort))

	h.endpointMu.Lock()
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
		ent = &endpointRiskEntry{
			signals:     make(map[string]int, 4),
			seenStreams: make(map[int64]struct{}, 4),
		}
		h.endpointTrackers[key] = ent
	}
	ent.lastTouch = now
	newSuspectEvent := false
	if streamID > 0 {
		if ent.seenStreams == nil {
			ent.seenStreams = make(map[int64]struct{}, 4)
		}
		if _, dup := ent.seenStreams[streamID]; !dup {
			if len(ent.seenStreams) < 32 {
				ent.seenStreams[streamID] = struct{}{}
			}
			ent.flows++
			newSuspectEvent = true
		}
	} else {
		ent.flows++
		newSuspectEvent = true
	}
	if prev, exists := ent.signals[signal]; !exists || weight > prev {
		ent.signals[signal] = weight
		if !exists {
			newSuspectEvent = true
		}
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
	distinctSignals := len(ent.signals)
	flows := ent.flows
	h.endpointMu.Unlock()

	if newSuspectEvent {
		h.RecordEndpointFlowStat(pkgintel.EndpointFlowUpdate{
			SrcIP:          srcIP,
			DstIP:          dstIP,
			DstPort:        dstPort,
			CrossRTTDelta:  math.NaN(),
			RuleSuspectHit: true,
			Now:            now,
		})
	}
	return total, distinctSignals, flows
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
		if len(h.tlsSplitPairs) >= 2048 {
			dropped := 0
			for k := range h.tlsSplitPairs {
				delete(h.tlsSplitPairs, k)
				dropped++
				if dropped >= 256 {
					break
				}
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
	return h.recordDNSTunnelQuery(srcIP, baseZone, "", qtype, now)
}

// RecordDNSTunnelQueryUnique tracks distinct high-entropy long-label FQDNs per (srcIP, baseZone)
// over a 30-second sliding window. Deduplicating by normalized qname eliminates false positives
// caused by concurrent A/AAAA/HTTPS lookups or client retries for the exact same CDN hostname.
func (h *Hub) RecordDNSTunnelQueryUnique(srcIP net.IP, baseZone, qname string, qtype uint16, now time.Time) (int, bool) {
	return h.recordDNSTunnelQuery(srcIP, baseZone, qname, qtype, now)
}

func (h *Hub) recordDNSTunnelQuery(srcIP net.IP, baseZone, qname string, qtype uint16, now time.Time) (int, bool) {
	if h == nil || srcIP == nil || baseZone == "" {
		return 0, false
	}
	if now.IsZero() {
		now = time.Now()
	}
	cutoff := now.Add(-30 * time.Second)
	key := srcIP.String() + "|" + normalizeDomain(baseZone)
	normQ := normalizeDomain(qname)

	h.dnsTunMu.Lock()
	defer h.dnsTunMu.Unlock()
	if len(h.dnsTunTrackers) >= 1024 {
		for k, v := range h.dnsTunTrackers {
			if v.lastTouch.Before(cutoff) {
				delete(h.dnsTunTrackers, k)
			}
		}
		if len(h.dnsTunTrackers) >= 1024 {
			dropped := 0
			for k := range h.dnsTunTrackers {
				delete(h.dnsTunTrackers, k)
				dropped++
				if dropped >= 128 {
					break
				}
			}
		}
	}
	ent, ok := h.dnsTunTrackers[key]
	if !ok {
		ent = &dnsTunnelEntry{
			hits:       make([]time.Time, 0, 12),
			subdomains: make(map[string]time.Time, 12),
		}
		h.dnsTunTrackers[key] = ent
	}
	ent.lastTouch = now

	// TXT(16)/NULL(10)/CNAME(5) heavy tunnels trigger at >= 6 distinct queries/30s; standard A/AAAA at >= 10.
	thresh := 10
	if qtype == 10 || qtype == 16 || qtype == 5 {
		thresh = 6
	}

	if normQ != "" {
		if ent.subdomains == nil {
			ent.subdomains = make(map[string]time.Time, 12)
		}
		for qk, ts := range ent.subdomains {
			if ts.Before(cutoff) {
				delete(ent.subdomains, qk)
			}
		}
		if _, exists := ent.subdomains[normQ]; !exists && len(ent.subdomains) >= 64 {
			var oldestKey string
			var oldestTS time.Time
			for qk, ts := range ent.subdomains {
				if oldestKey == "" || ts.Before(oldestTS) {
					oldestKey = qk
					oldestTS = ts
				}
			}
			if oldestKey != "" {
				delete(ent.subdomains, oldestKey)
			}
		}
		ent.subdomains[normQ] = now
		return len(ent.subdomains), len(ent.subdomains) >= thresh
	}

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
	return len(kept), len(kept) >= thresh
}

var multiTenantPublicSuffixes = map[string]struct{}{
	"github.io":         {},
	"gitlab.io":         {},
	"workers.dev":       {},
	"pages.dev":         {},
	"duckdns.org":       {},
	"vercel.app":        {},
	"netlify.app":       {},
	"herokuapp.com":     {},
	"cloudfront.net":    {},
	"amazonaws.com":     {},
	"azurewebsites.net": {},
	"appspot.com":       {},
	"firebaseapp.com":   {},
	"onrender.com":      {},
	"fly.dev":           {},
	"hf.space":          {},
	"ngrok.io":          {},
	"trycloudflare.com": {},
	"ddns.net":          {},
	"no-ip.org":         {},
	"synology.me":       {},
	"myfritz.net":       {},
	"eu.org":            {},
	"us.kg":             {},
	"js.org":            {},
}

func baseZone(d string) string {
	parts := strings.Split(d, ".")
	if len(parts) < 2 {
		return d
	}
	// Handle common two-label public suffixes (.co.uk / .com.cn) and multi-tenant hosting
	// suffixes (.github.io / .workers.dev / .duckdns.org) so unrelated tenants do not share a zone.
	last := parts[len(parts)-1]
	prev := parts[len(parts)-2]
	twoLabel := prev + "." + last
	if len(parts) >= 3 {
		if len(last) == 2 && (prev == "co" || prev == "com" || prev == "net" || prev == "org" || prev == "gov" || prev == "edu") {
			return strings.Join(parts[len(parts)-3:], ".")
		}
		if _, ok := multiTenantPublicSuffixes[twoLabel]; ok {
			return strings.Join(parts[len(parts)-3:], ".")
		}
	}
	return twoLabel
}
