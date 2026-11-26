// SPDX-License-Identifier: GPL-3.0-or-later

package intel

import (
	"net"
	"strings"

	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
)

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
	if h == nil || h.accel == nil {
		return false, ""
	}
	// 1. User-configured explicit accelerator CIDR whitelist.
	if dstIP != nil && h.accel.matchCustomCIDR(dstIP) {
		return true, "custom_accelerator"
	}
	// 2. Trusted cross-layer DNS cache lookup: dstIP was resolved by the router's DNS
	//    from a legitimate game/accelerator domain (covers subsequent raw UDP/KCP flows).
	if dstIP != nil {
		for _, resolvedDom := range h.LookupIPDomains(dstIP) {
			if ok, vendor := h.accel.matchDomain(resolvedDom); ok {
				return true, vendor
			}
		}
	}
	// 3. Direct domain / TLS SNI / QUIC SNI / HTTP Host match — strictly gated by
	//    DNS-SNI-IP consistency so VLESS+REALITY borrowing a game CDN SNI cannot bypass DPI!
	if dom := strings.TrimSpace(domain); dom != "" {
		if ok, vendor := h.accel.matchDomain(dom); ok {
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
