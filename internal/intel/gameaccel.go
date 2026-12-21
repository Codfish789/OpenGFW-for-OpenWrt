// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package intel

import (
	"net"
	"strings"
	"time"

	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
)

const (
	clientAccelSessionTTL = 15 * time.Minute
	maxClientAccelTracked = 1024
)

type accelSession struct {
	vendor    string
	expiresAt time.Time
}

// Curated Mainland China domestic ISP/IDC prefixes used by commercial game accelerators
// (Leigod, NetEase UU, Qiyou, XunYou, Biubiu, Tencent) for their local domestic ingress
// relay nodes. Strictly excludes overseas VPS ranges so cross-border proxy servers can
// NEVER bypass detection even while a LAN client is actively running a game accelerator.
var domesticChinaRelayNets []*net.IPNet

func init() {
	cidrs := []string{
		// China Telecom / China Unicom / China Mobile domestic backbone & provincial ISP pools
		"1.24.0.0/13", "1.56.0.0/13", "1.68.0.0/14", "1.80.0.0/13", "1.180.0.0/14",
		"1.188.0.0/14", "1.192.0.0/13", "1.202.0.0/15", "1.204.0.0/14",
		"27.8.0.0/13", "27.16.0.0/12", "27.36.0.0/14", "27.40.0.0/13", "27.128.0.0/12",
		"27.148.0.0/14", "27.152.0.0/13", "27.184.0.0/13", "27.192.0.0/11", "27.224.0.0/14",
		"36.0.0.0/10", "39.128.0.0/10",
		"42.0.0.0/11", "42.48.0.0/12", "42.56.0.0/13", "42.80.0.0/12", "42.96.0.0/11",
		"42.192.0.0/12", "42.224.0.0/12",
		"58.32.0.0/12", "58.192.0.0/10", "59.32.0.0/11",
		"60.0.0.0/11", "60.160.0.0/11", "60.194.0.0/15", "60.200.0.0/13", "60.208.0.0/12", "60.224.0.0/12",
		"61.128.0.0/10", "101.64.0.0/10",
		"106.32.0.0/11", "106.80.0.0/12", "106.112.0.0/12",
		"110.16.0.0/12", "110.240.0.0/12",
		"111.0.0.0/10", "111.120.0.0/13", "112.0.0.0/10", "112.80.0.0/12", "112.192.0.0/10",
		"113.64.0.0/10", "113.128.0.0/10", "113.192.0.0/10",
		"114.80.0.0/12", "114.216.0.0/13", "114.240.0.0/12", "115.192.0.0/10",
		"116.16.0.0/12", "116.128.0.0/10", "116.192.0.0/10",
		"117.64.0.0/10", "117.128.0.0/10", "118.112.0.0/12", "119.120.0.0/13",
		"120.192.0.0/10", "121.8.0.0/13", "121.224.0.0/12",
		"122.0.0.0/11", "122.96.0.0/12", "122.192.0.0/12",
		"123.112.0.0/12", "123.128.0.0/10", "123.192.0.0/10",
		"124.64.0.0/10", "125.32.0.0/11", "125.64.0.0/10", "153.0.0.0/14", "157.148.0.0/16", "171.8.0.0/13",
		"175.0.0.0/11", "180.96.0.0/11", "182.32.0.0/11", "182.48.0.0/12",
		"183.0.0.0/10", "183.192.0.0/10", "202.96.0.0/12", "218.0.0.0/10",
		"219.128.0.0/11", "219.144.0.0/12",
		"220.160.0.0/11", "221.128.0.0/10", "221.192.0.0/11", "221.224.0.0/12",
		"222.64.0.0/10", "223.64.0.0/10",
		// Domestic China Cloud IDCs (Huawei Cloud CN, Alibaba Cloud CN, Tencent Cloud CN, Baidu Cloud CN, NetEase CN)
		"120.46.0.0/16", "121.36.0.0/15", "124.70.0.0/15", "114.115.0.0/16", "114.116.0.0/16",
		"119.3.0.0/16", "122.112.0.0/16",
		"47.92.0.0/14", "47.96.0.0/12", "47.112.0.0/12", "101.132.0.0/15", "106.14.0.0/15",
		"112.124.0.0/15", "118.178.0.0/16", "120.24.0.0/14", "121.40.0.0/14", "139.196.0.0/15",
		"49.232.0.0/14", "81.68.0.0/14", "82.156.0.0/15", "106.52.0.0/14", "111.229.0.0/16",
		"118.24.0.0/15", "119.45.0.0/16", "121.4.0.0/15", "129.204.0.0/16", "132.232.0.0/16",
		"150.158.0.0/16", "152.136.0.0/16", "175.24.0.0/15",
		"106.12.0.0/15", "180.76.0.0/16",
		"59.111.0.0/16", "115.236.0.0/16", "115.238.0.0/16", "123.58.160.0/19", "182.50.0.0/16",
		// Mainland China IPv6 ISP allocations (China Unicom / China Mobile / China Telecom)
		"2408::/16", "2409::/16", "240e::/16",
	}
	for _, c := range cidrs {
		if _, ipNet, err := net.ParseCIDR(c); err == nil {
			domesticChinaRelayNets = append(domesticChinaRelayNets, ipNet)
		}
	}
}

func isDomesticChinaRelayIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, n := range domesticChinaRelayNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// isCommercialAcceleratorVendor returns true only for dedicated commercial game booster
// vendors (not ordinary game publishers), ensuring visiting a game website never activates
// domestic relay correlation.
func isCommercialAcceleratorVendor(vendor string) bool {
	switch vendor {
	case "netease_uu", "leigod", "qiyou", "xunyou", "biubiu",
		"tencent_jiasu", "gearup", "exitlag", "mudfish", "custom_accelerator":
		return true
	default:
		return false
	}
}

type accelVendorEntry struct {
	vendor string
	trie   *DomainTrie
}

// Built-in curated suffixes for mainstream commercial game accelerators and verified
// multiplayer game relay networks, used to cleanly distinguish gaming tunnels from
// circumvention proxies and eliminate false positives.
var defaultAcceleratorVendors = []struct {
	vendor  string
	domains []string
}{
	{
		vendor: "netease_uu",
		domains: []string{
			"uu.163.com", "uu.netease.com", "uubooster.com",
			"uu-booster.com", "uugamebooster.com", "netease-uu.com",
		},
	},
	{
		vendor: "leigod",
		domains: []string{
			"leigod.com", "nn.com", "leishen.cn", "leishen.com", "leigod.cn",
		},
	},
	{
		vendor: "qiyou",
		domains: []string{
			"qiyou.cn", "qeeyou.cn", "qiyou.com", "qeeyou.com", "qiyou.net",
		},
	},
	{
		vendor: "xunyou",
		domains: []string{
			"xunyou.com", "xunyou.cn", "xunyoujsq.com", "subao.com",
		},
	},
	{
		vendor: "biubiu",
		domains: []string{
			"biubiu001.com", "biubiujiasu.com", "biubiu.com",
		},
	},
	{
		vendor: "tencent_jiasu",
		domains: []string{
			"jiasu.qq.com", "gcloud.qq.com", "wegame.com.cn", "tgp.qq.com",
		},
	},
	{
		vendor: "gearup",
		domains: []string{
			"gearupbooster.com", "gearup.gg",
		},
	},
	{
		vendor: "exitlag",
		domains: []string{
			"exitlag.com",
		},
	},
	{
		vendor: "mudfish",
		domains: []string{
			"mudfish.net",
		},
	},
	{
		vendor: "steam_valve",
		domains: []string{
			"steampowered.com", "steamcontent.com", "steamserver.net", "valvesoftware.com",
		},
	},
	{
		vendor: "riot_games",
		domains: []string{
			"riotgames.com", "riotcdn.net", "pvp.net",
		},
	},
	{
		vendor: "blizzard",
		domains: []string{
			"battle.net", "blizzard.com",
		},
	},
	{
		vendor: "epic_games",
		domains: []string{
			"epicgames.com", "unrealengine.com",
		},
	},
	{
		vendor: "hoyoverse",
		domains: []string{
			"mihoyo.com", "hoyoverse.com", "yuanshen.com", "starrails.com",
		},
	},
}

type gameAccelClassifier struct {
	vendors      []accelVendorEntry
	customDom    *DomainTrie
	customCIDRs  *IPSet
}

func newGameAccelClassifier(extraDomains, extraCIDRs []string) *gameAccelClassifier {
	c := &gameAccelClassifier{
		vendors: make([]accelVendorEntry, 0, len(defaultAcceleratorVendors)),
	}
	for _, v := range defaultAcceleratorVendors {
		c.vendors = append(c.vendors, accelVendorEntry{
			vendor: v.vendor,
			trie:   NewDomainTrie(v.domains),
		})
	}
	if len(extraDomains) > 0 {
		c.customDom = NewDomainTrie(extraDomains)
	}
	if len(extraCIDRs) > 0 {
		if set, err := NewIPSet(extraCIDRs); err == nil {
			c.customCIDRs = set
		}
	}
	return c
}

func (c *gameAccelClassifier) matchDomain(domain string) (bool, string) {
	if c == nil {
		return false, ""
	}
	d := normalizeDomain(domain)
	if d == "" {
		return false, ""
	}
	if c.customDom != nil && c.customDom.Matches(d) {
		return true, "custom_accelerator"
	}
	for _, v := range c.vendors {
		if v.trie.Matches(d) {
			return true, v.vendor
		}
	}
	return false, ""
}

func (c *gameAccelClassifier) matchCustomCIDR(ip net.IP) bool {
	return c != nil && c.customCIDRs != nil && c.customCIDRs.Contains(ip)
}

// ClassifyGameAccelerator correlates dstIP and domain against known commercial
// game accelerators, verified gaming networks, snooped DNS answers for accelerator
// relays, and user-configured accelerator CIDRs/domains.
//
// Security invariant (Anti-SNI-Spoofing): A client-supplied TLS/QUIC SNI matching a
// game or accelerator domain (e.g. fastcdn.hoyoverse.com, uu.163.com, steampowered.com)
// is NEVER blindly trusted to exempt an arbitrary VPS IP! It must either match an
// explicit accelerator CIDR, a locally snooped DNS mapping for dstIP, or pass
// VerifySNIConsistency == SNIConsistent.
func (h *Hub) ClassifyGameAccelerator(dstIP net.IP, domain string) (bool, string) {
	if h == nil {
		return false, ""
	}
	h.listMu.RLock()
	accel := h.accel
	h.listMu.RUnlock()
	if accel == nil {
		return false, ""
	}
	// 1. User-configured explicit accelerator CIDR whitelist.
	if dstIP != nil && accel.matchCustomCIDR(dstIP) {
		return true, "custom_accelerator"
	}
	// 2. Trusted cross-layer DNS cache lookup: dstIP was resolved by the router's DNS
	//    from a legitimate game/accelerator domain (covers subsequent raw UDP/KCP flows).
	if dstIP != nil {
		for _, resolvedDom := range h.LookupIPDomains(dstIP) {
			if ok, vendor := accel.matchDomain(resolvedDom); ok {
				return true, vendor
			}
		}
	}
	// 3. Direct domain / TLS SNI / QUIC SNI / HTTP Host match — strictly gated by
	//    DNS-SNI-IP consistency so VLESS+REALITY borrowing a game CDN SNI cannot bypass DPI!
	if dom := strings.TrimSpace(domain); dom != "" {
		if ok, vendor := accel.matchDomain(dom); ok {
			if dstIP == nil {
				return true, vendor
			}
			cons, _ := h.VerifySNIConsistency(dom, dstIP)
			if cons == pkgintel.SNIConsistent {
				return true, vendor
			}
		}
	}
	return false, ""
}

// RecordClientAccelerator binds a LAN client IP to an active commercial game accelerator
// session (15-minute sliding TTL) once its control plane is verified via DNS/TLS/CIDR.
func (h *Hub) RecordClientAccelerator(srcIP net.IP, vendor string, now time.Time) {
	if h == nil || srcIP == nil || !isCommercialAcceleratorVendor(vendor) {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	key := srcIP.String()
	exp := now.Add(clientAccelSessionTTL)

	h.accelSessMu.Lock()
	defer h.accelSessMu.Unlock()
	if len(h.accelSessions) >= maxClientAccelTracked {
		for k, s := range h.accelSessions {
			if now.After(s.expiresAt) {
				delete(h.accelSessions, k)
			}
		}
		if len(h.accelSessions) >= maxClientAccelTracked {
			for k := range h.accelSessions {
				delete(h.accelSessions, k)
				break
			}
		}
	}
	h.accelSessions[key] = accelSession{vendor: vendor, expiresAt: exp}
}

// ClassifyClientAcceleratorRelay applies strict 2-factor correlation to identify raw
// bare-IP domestic relay tunnels opened by commercial game accelerators (e.g. Leigod
// TCP/UDP nodes, NetEase UU domestic relays):
//   - Factor A: srcIP has a verified active commercial accelerator session within 15m.
//   - Factor B: dstIP is a domestic China ISP/IDC relay (or GeoIP "cn") on port > 1024.
//
// Security invariant: Overseas proxy VPS servers fail Factor B and are NEVER exempted.
func (h *Hub) ClassifyClientAcceleratorRelay(srcIP, dstIP net.IP, dstPort uint16) (bool, string) {
	if h == nil || srcIP == nil || dstIP == nil || dstPort <= 1024 || h.IsPrivateOrLocal(dstIP) {
		return false, ""
	}
	now := time.Now()
	h.accelSessMu.RLock()
	sess, ok := h.accelSessions[srcIP.String()]
	h.accelSessMu.RUnlock()
	if !ok || now.After(sess.expiresAt) {
		return false, ""
	}
	if h.IsDomesticCN(dstIP) {
		return true, sess.vendor + "_relay"
	}
	return false, ""
}
