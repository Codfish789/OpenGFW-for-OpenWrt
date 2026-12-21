// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package intel

import (
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
)

// TestEndpointStatsConcurrentWriteAndSweepNoRace guards against the P0 RLock-for-write
// crash in RecordEndpointFlowStat and sweepEndpointStats under multi-worker concurrency.
func TestEndpointStatsConcurrentWriteAndSweepNoRace(t *testing.T) {
	hub := NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	now := time.Now()

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			src := net.IPv4(192, 168, 1, byte(10+id))
			for i := 0; i < 100; i++ {
				dst := net.IPv4(198, 51, 100, byte(1+(i%40)))
				hub.RecordEndpointFlowStat(pkgintel.EndpointFlowUpdate{
					SrcIP:       src,
					DstIP:       dst,
					SrcPort:     uint16(40000 + i),
					DstPort:     443,
					SNI:         "example.org",
					ClientBytes: uint64(200 + i),
					ServerBytes: uint64(500 + i),
					IsOpening:   true,
					IsClosing:   i%3 == 0,
					IsShortFlow: i%2 == 0,
					Now:         now.Add(time.Duration(i) * time.Millisecond),
				})
				_ = hub.GetEndpointStats(src, dst, now.Add(time.Duration(i)*time.Millisecond))
				if i%25 == 0 {
					hub.SweepExpired(now.Add(10 * time.Minute))
				}
			}
		}(g)
	}
	wg.Wait()
}

// TestGameAccelConcurrentReloadNoRace guards against unlocked reads of Hub.accel during hot-reload.
func TestGameAccelConcurrentReloadNoRace(t *testing.T) {
	hub := NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	dst := net.ParseIP("203.0.113.50")

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			_, _ = hub.ClassifyGameAccelerator(dst, "uu.163.com")
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			hub.ReloadAccelerators([]string{"custom-game.example"}, []string{"203.0.113.0/24"})
		}
	}()
	wg.Wait()
}

// TestCloudProviderRespectsAuthoritativeGeoIPOverAPNICFallback verifies that when geoip.dat
// classifies an IP inside a coarse APNIC /10 fallback range (e.g. 36.1.2.3) as non-CN (JP),
// cloudProviderForIP does NOT misclassify it as "china_domestic".
func TestCloudProviderRespectsAuthoritativeGeoIPOverAPNICFallback(t *testing.T) {
	hub := NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	jpIP := net.ParseIP("36.1.2.3")
	if !isDomesticChinaRelayIP(jpIP) {
		t.Fatalf("expected 36.1.2.3 to fall inside legacy APNIC /10 fallback")
	}

	// Build minimal GeoIPDB assigning 36.1.0.0/16 to "jp" (and 114.114.114.0/24 to "cn").
	jpSet, err := NewIPSet([]string{"36.1.0.0/16"})
	if err != nil {
		t.Fatal(err)
	}
	cnSet, err := NewIPSet([]string{"114.114.114.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	db := &GeoIPDB{
		codesCount: 2,
		raw: map[string][][]byte{
			"jp": {{0}},
			"cn": {{0}},
		},
		compiled: map[string]*IPSet{
			"jp": jpSet,
			"cn": cnSet,
		},
	}
	hub.SetGeoIP(db)

	if prov := hub.cloudProviderForIP(jpIP); prov != "" {
		t.Fatalf("authoritative GeoIP=jp must prevent APNIC /10 china_domestic misclassification, got %q", prov)
	}
	if prov := hub.cloudProviderForIP(net.ParseIP("114.114.114.114")); prov != "china_domestic" {
		t.Fatalf("authoritative GeoIP=cn should map to china_domestic, got %q", prov)
	}
}

// TestHubConfigReloadConcurrentNoRace guards against unlocked hot-path reads of reloadable
// IntelConfig scalar/string fields racing with CommitConfigReload.
func TestHubConfigReloadConcurrentNoRace(t *testing.T) {
	baseCfg := config.Default().Intel
	baseCfg.EnableUpstreamVerify = false
	hub := NewHub(baseCfg, nil)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		now := time.Now()
		for i := 0; i < 200; i++ {
			_ = hub.InWarmup()
			_ = hub.IsTrustedDNSResolver(net.ParseIP("127.0.0.1"))
			hub.RecordDNSObservation(pkgintel.DNSObservation{
				Domain:     "example.org",
				IPs:        []net.IP{net.IPv4(198, 51, 100, byte(1+i%20))},
				TTL:        60 * time.Second,
				ResolverIP: net.ParseIP("127.0.0.1"),
				Trusted:    true,
			})
			_, _ = hub.RecordUDPPort(net.ParseIP("192.168.1.50"), net.ParseIP("198.51.100.1"), uint16(10000+i), now)
			if i%40 == 0 {
				hub.SweepExpired(now.Add(2 * time.Hour))
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			next := baseCfg
			if i%2 == 0 {
				next.UpstreamDNS = "127.0.0.1:53"
				next.PortHopThreshold = 4
				next.DNSCacheMaxEntries = 512
			} else {
				next.UpstreamDNS = "192.168.1.1:53"
				next.PortHopThreshold = 6
				next.DNSCacheMaxEntries = 1024
			}
			staged, err := hub.PrepareConfigReload(next)
			if err != nil {
				t.Errorf("PrepareConfigReload failed: %v", err)
				return
			}
			hub.CommitConfigReload(staged)
		}
	}()
	wg.Wait()
}

// TestResolveVerifyEntryNilResolverDoesNotLeakSem verifies that calling resolveVerifyEntry
// after disabling upstream verify never leaks verifySem slots or verifyInflight keys.
func TestResolveVerifyEntryNilResolverDoesNotLeakSem(t *testing.T) {
	hub := NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	for i := 0; i < 20; i++ {
		ent, ok := hub.resolveVerifyEntry("example.org", time.Now())
		if ok || ent != nil {
			t.Fatalf("expected nil entry when upstream verify disabled, got ent=%+v ok=%v", ent, ok)
		}
	}
	if got := len(hub.verifySem); got != 0 {
		t.Fatalf("verifySem leaked %d slots when resolver was nil", got)
	}
	hub.verifyMu.RLock()
	inflight := len(hub.verifyInflight)
	hub.verifyMu.RUnlock()
	if inflight != 0 {
		t.Fatalf("verifyInflight leaked %d entries when resolver was nil", inflight)
	}
}

// TestAutoWhitelistExpiryTriggersNotification ensures SweepExpired invokes onWhitelistChange
// when runtime auto-whitelist entries expire so kernel NFQUEUE fast-path sets stay in sync.
func TestAutoWhitelistExpiryTriggersNotification(t *testing.T) {
	hub := NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	var notified atomic.Int32
	hub.SetOnWhitelistChange(func() {
		notified.Add(1)
	})
	hub.AddAutoAccessIP("whitelist", "src", net.ParseIP("192.168.1.77"), "test-ttl", 15*time.Millisecond)
	before := notified.Load()
	hub.SweepExpired(time.Now().Add(time.Minute))
	if notified.Load() <= before {
		t.Fatalf("expected SweepExpired to trigger onWhitelistChange when auto-whitelist entry expires")
	}
}
