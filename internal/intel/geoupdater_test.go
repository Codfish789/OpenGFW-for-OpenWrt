// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package intel

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
)

func buildRichTestGeoIPDat() []byte {
	// Entry 1: "CN" -> 113.252.32.0/24
	cCN := append(pbBytesField(1, net.ParseIP("113.252.32.0").To4()), pbVarintField(2, 24)...)
	eCN := append(pbBytesField(1, []byte("CN")), pbBytesField(2, cCN)...)

	// Entry 2: "US" -> 1.1.1.0/24
	cUS := append(pbBytesField(1, net.ParseIP("1.1.1.0").To4()), pbVarintField(2, 24)...)
	eUS := append(pbBytesField(1, []byte("US")), pbBytesField(2, cUS)...)

	// Entry 3: "CLOUDFLARE" -> 1.1.1.0/24 (service category alongside ISO country!)
	eCF := append(pbBytesField(1, []byte("CLOUDFLARE")), pbBytesField(2, cUS)...)

	var list []byte
	list = append(list, pbBytesField(1, eCN)...)
	list = append(list, pbBytesField(1, eUS)...)
	list = append(list, pbBytesField(1, eCF)...)
	return list
}

func TestGeoUpdaterDownloadValidateAndLookup(t *testing.T) {
	geoIPBytes := buildRichTestGeoIPDat()
	geoSiteBytes := buildTestGeoSiteDat()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/geoip.dat":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(geoIPBytes)
		case "/geosite.dat":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(geoSiteBytes)
		case "/bad.dat":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html>404 Not Found mirror error page</html>"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	geoIPPath := filepath.Join(dir, "geoip.dat")
	geoSitePath := filepath.Join(dir, "geosite.dat")

	hub := NewHub(config.IntelConfig{
		GeoIPFile:         geoIPPath,
		GeoSiteFile:       geoSitePath,
		GeoAutoUpdate:     true,
		GeoUpdateInterval: 24 * time.Hour,
		GeoIPURL:          srv.URL + "/geoip.dat",
		GeoSiteURL:        srv.URL + "/geosite.dat",
	}, nil)

	updater := NewGeoUpdater(hub, nil, nil)
	updater.allowInsecureLocal = true
	res := updater.UpdateNow(context.Background())
	if !res.Updated || res.Error != "" {
		t.Fatalf("expected successful GeoUpdater.UpdateNow, got %+v", res)
	}
	if res.GeoIPCodes != 3 || res.GeoSiteTags != 1 {
		t.Fatalf("unexpected counts: codes=%d tags=%d", res.GeoIPCodes, res.GeoSiteTags)
	}
	if _, err := os.Stat(geoIPPath); err != nil {
		t.Fatalf("expected geoip.dat written on disk: %v", err)
	}

	// Verify structured IP reverse classification (Country + RegionGroup + Service Categories + Public DNS + CloudCDN).
	cfInfo := hub.LookupGeoIP(net.ParseIP("1.1.1.1"))
	if cfInfo.Country != "US" || cfInfo.RegionGroup != "overseas" {
		t.Fatalf("unexpected 1.1.1.1 LookupGeoIP: %+v", cfInfo)
	}
	hasCF, hasDNS := false, false
	for _, cat := range cfInfo.Categories {
		if cat == "CLOUDFLARE" {
			hasCF = true
		}
		if cat == "PUBLIC_DNS" {
			hasDNS = true
		}
	}
	if !hasCF || !hasDNS {
		t.Fatalf("expected CLOUDFLARE + PUBLIC_DNS in 1.1.1.1 categories, got %+v", cfInfo.Categories)
	}
	cdnInfo := hub.LookupGeoIP(net.ParseIP("104.16.1.1"))
	if cdnInfo.CloudCDN != "cloudflare" {
		t.Fatalf("expected cloud_cdn=cloudflare for 104.16.1.1, got %+v", cdnInfo)
	}

	cnInfo := hub.LookupGeoIP(net.ParseIP("113.252.32.203"))
	if cnInfo.Country != "CN" || !cnInfo.DomesticCN || cnInfo.RegionGroup != "domestic_cn" {
		t.Fatalf("unexpected CN LookupGeoIP: %+v", cnInfo)
	}

	lanInfo := hub.LookupGeoIP(net.ParseIP("192.168.1.10"))
	if !lanInfo.Private || lanInfo.Country != "LAN" || lanInfo.RegionGroup != "private" {
		t.Fatalf("unexpected private LookupGeoIP: %+v", lanInfo)
	}

	// First-boot tolerance: non-existent geoip.dat / geosite.dat paths must NOT error on ReloadGeoData.
	if err := hub.ReloadGeoData(filepath.Join(dir, "missing-geoip.dat"), filepath.Join(dir, "missing-geosite.dat")); err != nil {
		t.Fatalf("missing geoip/geosite files on first boot must not error, got: %v", err)
	}
	if err := hub.ReloadGeoData(geoIPPath, geoSitePath); err != nil {
		t.Fatalf("reload back to valid geoip/geosite failed: %v", err)
	}

	// Corrupt payload must NOT overwrite valid on-disk geoip.dat!
	origDefaults := DefaultGeoIPMirrors
	DefaultGeoIPMirrors = nil
	defer func() { DefaultGeoIPMirrors = origDefaults }()
	hub.UpdateGeoConfig(true, 24*time.Hour, geoIPPath, geoSitePath, srv.URL+"/bad.dat", srv.URL+"/bad.dat")
	badRes := updater.UpdateNow(context.Background())
	if badRes.Updated || badRes.Error == "" {
		t.Fatalf("expected corrupt geoip.dat download to fail safely, got %+v", badRes)
	}
	// Existing loaded DB must remain intact.
	if !hub.MatchGeoIP(net.ParseIP("1.1.1.1"), "cloudflare") {
		t.Fatalf("existing loaded GeoIP DB was corrupted after failed update")
	}
}

func TestGeoUpdaterSSRFAndPathTraversalRejected(t *testing.T) {
	// 1. Unsafe destination paths must be strictly rejected before any download/write.
	for _, bad := range []string{"/etc/shadow", "/etc/opengfw/../../etc/passwd", "relative/geoip.dat", "/usr/bin/opengfwd", "/tmp/geoip.dat", "/etc/opengfw/models/evil.dat", "/etc/opengfw/config.yaml"} {
		if err := ValidateGeoPath(bad); err == nil {
			t.Fatalf("expected ValidateGeoPath to reject unsafe path %q", bad)
		}
	}
	for _, good := range []string{"/etc/opengfw/geoip.dat", "/var/etc/opengfw/geosite.dat"} {
		if err := ValidateGeoPath(good); err != nil {
			t.Fatalf("expected ValidateGeoPath to accept safe path %q, got: %v", good, err)
		}
	}
	if err := validateGeoPathInternal(filepath.Join(t.TempDir(), "geoip.dat"), true); err != nil {
		t.Fatalf("expected allowTemp test path to pass, got: %v", err)
	}

	// 2. Default GeoUpdater (allowInsecureLocal=false) must refuse HTTP & loopback SSRF targets.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(buildRichTestGeoIPDat())
	}))
	defer srv.Close()

	origIP := DefaultGeoIPMirrors
	origSite := DefaultGeoSiteMirrors
	DefaultGeoIPMirrors = nil
	DefaultGeoSiteMirrors = nil
	defer func() {
		DefaultGeoIPMirrors = origIP
		DefaultGeoSiteMirrors = origSite
	}()

	dir := t.TempDir()
	hub := NewHub(config.IntelConfig{
		GeoIPFile:  filepath.Join(dir, "geoip.dat"),
		GeoIPURL:   srv.URL + "/geoip.dat",
		GeoSiteURL: "https://127.0.0.1/geosite.dat",
	}, nil)
	updater := NewGeoUpdater(hub, nil, nil)
	res := updater.UpdateNow(context.Background())
	if res.Updated || res.Error == "" {
		t.Fatalf("expected SSRF/non-HTTPS geo update to be rejected, got %+v", res)
	}
	if _, err := updater.validateDownloadURL("https://192.168.1.1/geoip.dat"); err == nil {
		t.Fatalf("expected private LAN IP URL to be rejected")
	}
	if _, err := updater.validateDownloadURL("https://localhost/geoip.dat"); err == nil {
		t.Fatalf("expected localhost URL to be rejected")
	}
}
