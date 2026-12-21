// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package intel

import (
	"net"
	"time"
)

// SNIConsistency classifies how well a TLS/QUIC SNI matches the destination IP.
type SNIConsistency string

const (
	SNIConsistent SNIConsistency = "consistent" // Destination IP matches observed DNS or verified IP/CDN
	SNIMismatch   SNIConsistency = "mismatch"   // SNI belongs elsewhere; strong REALITY / spoofing signal
	SNIBareIP     SNIConsistency = "bare_ip"    // Client connected without any DNS record for dstIP
	SNIUnknown    SNIConsistency = "unknown"    // Insufficient evidence (e.g. verification timed out)
)

// BlockedEntry represents a dynamically blocked IP address managed via API/CLI/LuCI.
type BlockedEntry struct {
	IP        string    `json:"ip"`
	Reason    string    `json:"reason,omitempty"`
	AddedAt   time.Time `json:"added_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// AutoListEntry represents a runtime whitelist or blacklist IP entry automatically
// populated by a Layer-3 policy rule.
type AutoListEntry struct {
	Kind      string    `json:"kind"`  // "whitelist" | "blacklist"
	Scope     string    `json:"scope"` // "src" | "dst"
	IP        string    `json:"ip"`
	Reason    string    `json:"reason,omitempty"`
	AddedAt   time.Time `json:"added_at"`
	ExpiresAt time.Time `json:"expires_at"` // zero time = until daemon restart
}

// IPGeoInfo summarizes geographic region and service category classification for an IP.
type IPGeoInfo struct {
	IP          string   `json:"ip"`
	Country     string   `json:"country,omitempty"`      // 2-letter ISO country/region code (e.g. "CN", "US", "JP", "HK")
	RegionGroup string   `json:"region_group,omitempty"` // "domestic_cn" | "overseas" | "private"
	Categories  []string `json:"categories,omitempty"`   // Service/category codes from geoip.dat (e.g. "cloudflare", "google", "telegram")
	AllCodes    []string `json:"all_codes,omitempty"`    // All matched codes from geoip.dat
	CloudCDN    string   `json:"cloud_cdn,omitempty"`    // Built-in major cloud/CDN provider if matched
	DomesticCN  bool     `json:"domestic_cn"`
	Private     bool     `json:"private"`
	Accelerator string   `json:"accelerator,omitempty"` // Commercial game accelerator vendor if matched
}

// GeoStats exposes loaded GeoIP/GeoSite and intelligence database telemetry.
type GeoStats struct {
	GeoIPLoaded        bool   `json:"geoip_loaded"`
	GeoIPFile          string `json:"geoip_file,omitempty"`
	GeoIPCodes         int    `json:"geoip_codes"`
	GeoIPSizeBytes     int64  `json:"geoip_size_bytes,omitempty"`
	GeoIPUpdatedAt     string `json:"geoip_updated_at,omitempty"`
	GeoSiteLoaded      bool   `json:"geosite_loaded"`
	GeoSiteFile        string `json:"geosite_file,omitempty"`
	GeoSiteTags        int    `json:"geosite_tags"`
	GeoSiteSizeBytes   int64  `json:"geosite_size_bytes,omitempty"`
	GeoSiteUpdatedAt   string `json:"geosite_updated_at,omitempty"`
	GeoAutoUpdate      bool   `json:"geo_auto_update"`
	GeoUpdateInterval  string `json:"geo_update_interval,omitempty"`
	GeoLastUpdateError string `json:"geo_last_update_error,omitempty"`
	IPListsCount       int    `json:"ip_lists_count"`
	DomainListsCount   int    `json:"domain_lists_count"`
	AccelVendorsCount  int    `json:"accel_vendors_count"`
	AccelCustomDomains int    `json:"accel_custom_domains"`
	AccelCustomCIDRs   int    `json:"accel_custom_cidrs"`
	WhitelistIPs       int    `json:"whitelist_ips"`
	WhitelistDomains   int    `json:"whitelist_domains"`
	WhitelistMACs      int    `json:"whitelist_macs,omitempty"`
	BlacklistIPs       int    `json:"blacklist_ips"`
	BlacklistDomains   int    `json:"blacklist_domains"`
	BlacklistMACs      int    `json:"blacklist_macs,omitempty"`
	AutoWhitelistIPs   int    `json:"auto_whitelist_ips"`
	AutoBlacklistIPs   int    `json:"auto_blacklist_ips"`
}

// EndpointFlowUpdate reports cheap per-flow metadata into the 5-minute endpoint
// sliding-window aggregator (used as the M1 LightGBM baseline control group vs Flow-GAT).
type EndpointFlowUpdate struct {
	SrcIP          net.IP
	DstIP          net.IP
	SrcPort        uint16
	DstPort        uint16
	SNI            string
	ClientBytes    uint64
	ServerBytes    uint64
	CrossRTTDelta  float64 // A_RTT - T_RTT in milliseconds (NaN if unavailable)
	IsShortFlow    bool
	IsOpening      bool
	IsClosing      bool
	RuleSuspectHit bool
	Now            time.Time
}

// EndpointStatsSnapshot captures the 12 cheap 5-minute sliding-window endpoint
// aggregate features used by M1 LightGBM as the direct baseline against Endpoint Flow-GAT.
type EndpointStatsSnapshot struct {
	ConnCount5m        int
	ConcurrentCount    int
	DistinctDstPorts5m int
	DistinctSrcPorts5m int
	Subnet24DstIPs5m   int
	SNIDiversity5m     int
	DuplexAsymPairs5m  int
	RTTDeltaMean5m     float64
	RTTDeltaStd5m      float64
	RuleSuspectHits5m  int
	ByteRatio5m        float64
	ShortLongMix5m     float64
}

// Hub provides thread-safe cross-layer network intelligence shared across
// analyzers and workers (DNS snooping cache, SNI-IP consistency verifier,
// UDP port-hopping detector, GeoIP/GeoSite databases, and dynamic IP blocklist).
type Hub interface {
	// RecordDNS records a forward DNS resolution (domain -> IPs) with TTL.
	RecordDNS(domain string, ips []net.IP, ttl time.Duration)

	// LookupIPDomains returns all non-expired domains recently resolved to ip.
	LookupIPDomains(ip net.IP) []string

	// MatchesDNS reports whether domain (or a wildcard parent) was recently resolved to ip.
	MatchesDNS(domain string, ip net.IP) bool

	// HasAnyDNSRecord reports whether ip appeared in any recent DNS response.
	HasAnyDNSRecord(ip net.IP) bool

	// VerifySNIConsistency correlates a TLS/QUIC SNI against the observed DNS cache,
	// shared CDN prefixes, and optional protected upstream verification.
	VerifySNIConsistency(sni string, dstIP net.IP) (SNIConsistency, string)

	// RecordUDPPort tracks destination UDP ports contacted by srcIP -> dstIP
	// within a sliding time window to detect port-hopping tunnels (e.g., Hysteria 2).
	RecordUDPPort(srcIP, dstIP net.IP, dstPort uint16, now time.Time) (distinctPorts int, hopping bool)

	// IsKnownCDN reports whether ip falls inside configured shared CDN ranges.
	IsKnownCDN(ip net.IP) bool

	// IsPrivateOrLocal reports whether ip is loopback, private, link-local, or multicast.
	IsPrivateOrLocal(ip net.IP) bool

	// IsDomesticCN reports whether ip belongs to a Mainland China domestic ISP/IDC prefix
	// or matches GeoIP "cn" (used by Layer-2 traffic classification and domestic CDN checks).
	IsDomesticCN(ip net.IP) bool

	// IsPublicDNSResolver reports whether ip is a well-known public DoH/DoT DNS resolver
	// (e.g. 1.1.1.1, 8.8.8.8, 223.5.5.5, 119.29.29.29) to prevent TLS-in-TLS false positives.
	IsPublicDNSResolver(ip net.IP) bool

	// InWarmup reports whether the daemon is still inside its startup DNS cache warmup window.
	InWarmup() bool

	// DNSCacheSize returns the current number of cached IP entries for observability.
	DNSCacheSize() int

	// IPInList reports whether ip matches a named offline IP/CIDR list.
	IPInList(ip net.IP, listName string) bool

	// DomainInList reports whether domain matches a named offline domain suffix list.
	DomainInList(domain, listName string) bool

	// MatchGeoIP reports whether ip belongs to a V2Ray geoip.dat country/category code.
	MatchGeoIP(ip net.IP, code string) bool

	// LookupGeoIP classifies an IP into its country/region code, service categories,
	// cloud/CDN provider, and domestic-CN / private / accelerator attributes.
	LookupGeoIP(ip net.IP) IPGeoInfo

	// MatchGeoSite reports whether domain matches a V2Ray geosite.dat tag (supports tag@attr and tag@!attr).
	MatchGeoSite(domain, tag string) bool

	// LookupDNS performs a bounded, NFQUEUE-bypassed DNS lookup for policy expr rules.
	LookupDNS(domain, dnsServer string) []string

	// BlockIP inserts an IP into the bounded runtime dynamic blocklist.
	BlockIP(ip net.IP, reason string, ttl time.Duration) error

	// UnblockIP removes an IP from the runtime dynamic blocklist.
	UnblockIP(ip net.IP) bool

	// IsBlockedIP reports whether ip is currently dynamically blocked along with its reason.
	IsBlockedIP(ip net.IP) (bool, string)

	// ListBlockedIPs returns all active non-expired runtime dynamic blocklist entries.
	ListBlockedIPs() []BlockedEntry

	// ClassifyGameAccelerator reports whether dstIP and/or domain belongs to a known
	// commercial game accelerator (UU, Leigod, Qiyou, XunYou, Biubiu, GearUP, ExitLag, etc.)
	// or verified game network so heuristic proxy detectors never false-positive on them.
	ClassifyGameAccelerator(dstIP net.IP, domain string) (matched bool, vendor string)

	// RecordClientAccelerator records that a LAN client (srcIP) has an active session
	// with a verified commercial game accelerator so its subsequent domestic bare-IP
	// relay tunnels are cleanly classified as game_accel instead of circumvention proxies.
	RecordClientAccelerator(srcIP net.IP, vendor string, now time.Time)

	// ClassifyClientAcceleratorRelay reports whether srcIP has an active commercial game
	// accelerator session and dstIP:dstPort targets a domestic ISP/IDC relay node.
	ClassifyClientAcceleratorRelay(srcIP, dstIP net.IP, dstPort uint16) (matched bool, vendor string)

	// RecordHTTPSplitStream tracks paired streaming POST/GET requests from the same
	// client to the same host within a short window to detect XHTTP/SplitHTTP tunnels.
	RecordHTTPSplitStream(srcIP, dstIP net.IP, host, method string, now time.Time) bool

	// RecordP2PFanout tracks high-port (>1024) peer fan-out per LAN client across
	// distinct /24 destination subnets within 20s to distinguish P2P/PCDN/BitTorrent MSE
	// bursts from dedicated single-server encrypted proxies.
	RecordP2PFanout(srcIP, dstIP net.IP, dstPort uint16, now time.Time) bool

	// RecordUDPSocketPeer tracks distinct public destination IPs contacted from a single
	// local UDP socket (srcIP:srcPort) within 60s. BitTorrent uTP/DHT and PCDN multiplex
	// one local UDP port across many peer IPs (>=3), whereas proxy tunnels (Hysteria 2,
	// Shadowsocks-UDP, Mieru-UDP) target a single VPS IP per client socket.
	RecordUDPSocketPeer(srcIP net.IP, srcPort uint16, dstIP net.IP, now time.Time) bool

	// GeoStats returns observability metadata for loaded GeoIP/GeoSite/offline lists.
	GeoStats() GeoStats

	// IsWhitelistedIP reports whether srcIP or dstIP matches the global whitelist (highest priority allow).
	IsWhitelistedIP(srcIP, dstIP net.IP) bool

	// IsWhitelistedDomain reports whether domain matches the global whitelist (highest priority allow).
	IsWhitelistedDomain(domain string) bool

	// IsBlacklistedIP reports whether srcIP or dstIP matches the global persistent blacklist.
	IsBlacklistedIP(srcIP, dstIP net.IP) bool

	// IsBlacklistedDomain reports whether domain matches the global persistent blacklist.
	IsBlacklistedDomain(domain string) bool

	// AddAutoAccessIP inserts a runtime IP entry into Layer-0 whitelist or blacklist
	// triggered by a Layer-3 rule (kind: "whitelist"|"blacklist", scope: "src"|"dst").
	// Returns true when newly added or refreshed; false if skipped by safety guards.
	AddAutoAccessIP(kind, scope string, ip net.IP, reason string, ttl time.Duration) bool

	// RemoveAutoAccessIP deletes a runtime Layer-3 auto-added whitelist or blacklist IP.
	RemoveAutoAccessIP(kind, scope string, ip net.IP) bool

	// ListAutoAccessIPs returns active runtime auto-added entries filtered by kind ("whitelist"|"blacklist"|"").
	ListAutoAccessIPs(kind string) []AutoListEntry

	// RecordEndpointSignal aggregates behavioral/heuristic proxy evidence across multiple flows
	// targeting the same (srcIP, dstIP, dstPort) endpoint within a sliding 5-minute window.
	// Returns cumulative capped score, count of distinct signal types, and flow count.
	RecordEndpointSignal(srcIP, dstIP net.IP, dstPort uint16, signal string, weight int, now time.Time) (totalScore int, distinctSignals int, flowCount int)

	// RecordTLSSplitStream correlates paired concurrent TLS/QUIC connections from the same
	// client to the same (dstIP, sni) where one stream is heavily upload-biased and a sibling
	// stream is heavily download-biased (signature of encrypted VLESS+XHTTP / SplitHTTP over TLS).
	RecordTLSSplitStream(srcIP, dstIP net.IP, sni string, isUploadDominant bool, now time.Time) bool

	// RecordDNSTunnelQuery tracks high-entropy long-label DNS queries per (srcIP, baseZone)
	// inside a sliding window to detect DNS tunneling tools (iodine, dnstt, dnscat2, slipstream).
	RecordDNSTunnelQuery(srcIP net.IP, baseZone string, qtype uint16, now time.Time) (count int, detected bool)

	// RecordEndpointFlowStat updates the 12 cheap 5-minute endpoint aggregate statistics
	// (serving as the M1 LightGBM baseline control group against Flow-GAT).
	RecordEndpointFlowStat(u EndpointFlowUpdate)

	// GetEndpointStats returns a point-in-time snapshot of the 12 cheap 5-minute endpoint
	// aggregate statistics for (srcIP, dstIP).
	GetEndpointStats(srcIP, dstIP net.IP, now time.Time) EndpointStatsSnapshot
}

// DNSObservation carries a validated DNS response along with its resolver provenance
// and client scope so untrusted or unmatched DNS packets cannot poison global caches.
type DNSObservation struct {
	Domain       string
	IPs          []net.IP
	TTL          time.Duration
	ClientIP     net.IP
	ResolverIP   net.IP
	Trusted      bool
	QueryMatched bool
}

// ScopedDNSRecorder is optionally implemented by intelligence hubs that track DNS
// provenance, client scope, and resolver trust boundaries.
type ScopedDNSRecorder interface {
	IsTrustedDNSResolver(ip net.IP) bool
	RecordDNSObservation(obs DNSObservation)
	LookupIPDomainsForClient(ip, clientIP net.IP) []string
	MatchesDNSForClient(domain string, ip, clientIP net.IP) bool
	HasAnyDNSRecordForClient(ip, clientIP net.IP) bool
	VerifySNIConsistencyForClient(sni string, dstIP, clientIP net.IP) (SNIConsistency, string)
}

// VerifySNIForClient correlates SNI against dstIP while consulting client-scoped DNS
// observations for clientIP when supported by hub.
func VerifySNIForClient(hub Hub, sni string, dstIP, clientIP net.IP) (SNIConsistency, string) {
	if hub == nil {
		return SNIUnknown, "no_intel_hub"
	}
	if scoped, ok := hub.(ScopedDNSRecorder); ok {
		return scoped.VerifySNIConsistencyForClient(sni, dstIP, clientIP)
	}
	return hub.VerifySNIConsistency(sni, dstIP)
}

// HasAnyDNSForClient reports whether dstIP has any non-expired DNS observation visible
// globally or scoped to clientIP.
func HasAnyDNSForClient(hub Hub, dstIP, clientIP net.IP) bool {
	if hub == nil {
		return false
	}
	if scoped, ok := hub.(ScopedDNSRecorder); ok {
		return scoped.HasAnyDNSRecordForClient(dstIP, clientIP)
	}
	return hub.HasAnyDNSRecord(dstIP)
}

// StreamScopedSignalRecorder is optionally implemented by intelligence hubs that
// deduplicate multi-analyzer behavioral signals emitted for the same flow StreamID.
type StreamScopedSignalRecorder interface {
	RecordEndpointSignalForStream(streamID int64, srcIP, dstIP net.IP, dstPort uint16, signal string, weight int, now time.Time) (int, int, int)
}

// RecordEndpointSignalForFlow records an endpoint behavioral risk signal while
// deduplicating repeated signals emitted by distinct analyzers on the same streamID.
func RecordEndpointSignalForFlow(hub Hub, streamID int64, srcIP, dstIP net.IP, dstPort uint16, signal string, weight int, now time.Time) (int, int, int) {
	if hub == nil {
		return 0, 0, 0
	}
	if scoped, ok := hub.(StreamScopedSignalRecorder); ok {
		return scoped.RecordEndpointSignalForStream(streamID, srcIP, dstIP, dstPort, signal, weight, now)
	}
	return hub.RecordEndpointSignal(srcIP, dstIP, dstPort, signal, weight, now)
}

// DistinctDNSTunnelRecorder is optionally implemented by intelligence hubs that
// deduplicate repeated DNS queries for the same FQDN before triggering DNS tunnel alerts.
type DistinctDNSTunnelRecorder interface {
	RecordDNSTunnelQueryUnique(srcIP net.IP, baseZone, qname string, qtype uint16, now time.Time) (distinctCount int, detected bool)
}

// ClientPeerFanoutReader is optionally implemented by intelligence hubs that track
// distinct remote /24 (IPv4) or /56 (IPv6) destination subnets contacted by each LAN client.
type ClientPeerFanoutReader interface {
	GetClientPeerSubnets24(srcIP net.IP, now time.Time) int
}

// TrustedProviderClassifier is optionally implemented by intelligence hubs to identify
// verified first-party major technology/CDN provider IP ranges (Google, Microsoft M365/
// FrontDoor, Apple, Fastly, Cloudflare, CloudFront, Akamai, etc.) so pure statistical
// heuristics (VLESS XUDP/XHTTP over TLS, Trojan TLS-in-TLS, Mieru/FET) do not false-positive
// on official push/sync/gRPC services while deterministic signatures remain fully active.
type TrustedProviderClassifier interface {
	IsTrustedMajorProvider(ip net.IP, sni string) (bool, string)
}

// IsTrustedMajorProvider reports whether ip belongs to a verified first-party major cloud/CDN
// provider (excluding generic rented IaaS VM pools) so statistical heuristics can dampen FPs.
func IsTrustedMajorProvider(hub Hub, ip net.IP, sni string) (bool, string) {
	if hub == nil || ip == nil {
		return false, ""
	}
	if tc, ok := hub.(TrustedProviderClassifier); ok {
		return tc.IsTrustedMajorProvider(ip, sni)
	}
	if hub.IsKnownCDN(ip) {
		return true, "cdn"
	}
	return false, ""
}

// P2PActivityTracker is optionally implemented by intelligence hubs that remember LAN clients
// with recently observed BitTorrent / DHT / uTP / P2P swarm activity so concurrent encrypted
// BitTorrent MSE/PE peer connections are downgraded to suspect instead of hard-blocked as Mieru/FET.
type P2PActivityTracker interface {
	RecordP2PClient(srcIP net.IP, now time.Time)
	IsActiveP2PClient(srcIP net.IP, now time.Time) bool
}

// RecordP2PClient records verified BitTorrent/DHT/uTP/P2P swarm activity for srcIP.
func RecordP2PClient(hub Hub, srcIP net.IP, now time.Time) {
	if hub == nil || srcIP == nil {
		return
	}
	if tr, ok := hub.(P2PActivityTracker); ok {
		tr.RecordP2PClient(srcIP, now)
	}
}

// IsActiveP2PClient reports whether srcIP has recently demonstrated active BitTorrent/P2P swarm traffic.
func IsActiveP2PClient(hub Hub, srcIP net.IP, now time.Time) bool {
	if hub == nil || srcIP == nil {
		return false
	}
	if tr, ok := hub.(P2PActivityTracker); ok {
		return tr.IsActiveP2PClient(srcIP, now)
	}
	return false
}

// MACAccessListChecker is optionally implemented by intelligence hubs that support
// dual-stack Layer-2 MAC address whitelist/blacklist matching (covering IPv4 + rotating SLAAC IPv6).
type MACAccessListChecker interface {
	IsWhitelistedMAC(mac [6]byte) bool
	IsBlacklistedMAC(mac [6]byte) bool
	ObserveIPMAC(ip net.IP, mac [6]byte, now time.Time)
}

// IsWhitelistedMAC reports whether mac matches the global MAC whitelist.
func IsWhitelistedMAC(hub Hub, mac [6]byte) bool {
	if hub == nil {
		return false
	}
	if mc, ok := hub.(MACAccessListChecker); ok {
		return mc.IsWhitelistedMAC(mac)
	}
	return false
}

// IsBlacklistedMAC reports whether mac matches the global persistent MAC blacklist.
func IsBlacklistedMAC(hub Hub, mac [6]byte) bool {
	if hub == nil {
		return false
	}
	if mc, ok := hub.(MACAccessListChecker); ok {
		return mc.IsBlacklistedMAC(mac)
	}
	return false
}

// ObserveIPMAC records an observed L2 MAC <-> L3 IPv4/IPv6 mapping into the intelligence hub.
func ObserveIPMAC(hub Hub, ip net.IP, mac [6]byte, now time.Time) {
	if hub == nil || ip == nil {
		return
	}
	if mc, ok := hub.(MACAccessListChecker); ok {
		mc.ObserveIPMAC(ip, mac, now)
	}
}
