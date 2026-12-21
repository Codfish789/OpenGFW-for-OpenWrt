// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package intel

import (
	"net"
	"sync"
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
