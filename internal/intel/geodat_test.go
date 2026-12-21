// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package intel

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
)

// Helper encoders to synthesize valid V2Ray protobuf wire fixtures in clean-room tests.
func pbTag(field uint64, wire uint64) []byte {
	return binary.AppendUvarint(nil, (field<<3)|wire)
}

func pbBytesField(field uint64, data []byte) []byte {
	out := pbTag(field, pbWireBytes)
	out = binary.AppendUvarint(out, uint64(len(data)))
	return append(out, data...)
}

func pbVarintField(field uint64, v uint64) []byte {
	out := pbTag(field, pbWireVarint)
	return binary.AppendUvarint(out, v)
}

func buildTestGeoIPDat() []byte {
	// Entry 1: "CN" -> 1.2.4.0/24, 2400:3200::/32
	c1 := append(pbBytesField(1, net.ParseIP("1.2.4.0").To4()), pbVarintField(2, 24)...)
	c2 := append(pbBytesField(1, net.ParseIP("2400:3200::").To16()), pbVarintField(2, 32)...)
	cnEntry := append(pbBytesField(1, []byte("CN")), pbBytesField(2, c1)...)
	cnEntry = append(cnEntry, pbBytesField(2, c2)...)

	// Entry 2: "US" -> 8.8.8.0/24
	c3 := append(pbBytesField(1, net.ParseIP("8.8.8.0").To4()), pbVarintField(2, 24)...)
	usEntry := append(pbBytesField(1, []byte("US")), pbBytesField(2, c3)...)

	var list []byte
	list = append(list, pbBytesField(1, cnEntry)...)
	list = append(list, pbBytesField(1, usEntry)...)
	return list
}

func buildTestGeoSiteDat() []byte {
	attrCN := append(pbBytesField(1, []byte("cn")), pbVarintField(2, 1)...)
	attrAds := append(pbBytesField(1, []byte("ads")), pbVarintField(2, 1)...)

	// Domain 1: RootDomain "google.com" (no attr)
	d1 := append(pbVarintField(1, geoDomainRoot), pbBytesField(2, []byte("google.com"))...)
	// Domain 2: Full "dl.google.cn" @cn
	d2 := append(pbVarintField(1, geoDomainFull), pbBytesField(2, []byte("dl.google.cn"))...)
	d2 = append(d2, pbBytesField(3, attrCN)...)
	// Domain 3: Plain "doubleclick" @ads
	d3 := append(pbVarintField(1, geoDomainPlain), pbBytesField(2, []byte("doubleclick"))...)
	d3 = append(d3, pbBytesField(3, attrAds)...)
	// Domain 4: Regex "^googlevideo-[0-9]+\\.example\\.net$"
	d4 := append(pbVarintField(1, geoDomainRegex), pbBytesField(2, []byte(`^googlevideo-[0-9]+\.example\.net$`))...)

	googleSite := pbBytesField(1, []byte("GOOGLE"))
	googleSite = append(googleSite, pbBytesField(2, d1)...)
	googleSite = append(googleSite, pbBytesField(2, d2)...)
	googleSite = append(googleSite, pbBytesField(2, d3)...)
	googleSite = append(googleSite, pbBytesField(2, d4)...)

	return pbBytesField(1, googleSite)
}

func TestGeoIPAndGeoSitePureGoDecoder(t *testing.T) {
	dir := t.TempDir()
	geoIPPath := filepath.Join(dir, "geoip.dat")
	geoSitePath := filepath.Join(dir, "geosite.dat")
	if err := os.WriteFile(geoIPPath, buildTestGeoIPDat(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(geoSitePath, buildTestGeoSiteDat(), 0o600); err != nil {
		t.Fatal(err)
	}

	geoIP, err := LoadGeoIPFile(geoIPPath)
	if err != nil {
		t.Fatalf("LoadGeoIPFile failed: %v", err)
	}
	if geoIP.CodesCount() != 2 {
		t.Fatalf("expected 2 geoip codes, got %d", geoIP.CodesCount())
	}
	if !geoIP.Match(net.ParseIP("1.2.4.99"), "cn") {
		t.Fatalf("expected 1.2.4.99 to match cn")
	}
	if !geoIP.Match(net.ParseIP("2400:3200::1"), "CN") {
		t.Fatalf("expected 2400:3200::1 to match CN")
	}
	if geoIP.Match(net.ParseIP("8.8.8.8"), "cn") {
		t.Fatalf("8.8.8.8 must not match cn")
	}
	if !geoIP.Match(net.ParseIP("8.8.8.8"), "us") {
		t.Fatalf("expected 8.8.8.8 to match us")
	}
	if geoIP.Match(net.ParseIP("8.8.8.8"), "nonexistent") {
		t.Fatalf("nonexistent code must not match")
	}

	geoSite, err := LoadGeoSiteFile(geoSitePath)
	if err != nil {
		t.Fatalf("LoadGeoSiteFile failed: %v", err)
	}
	if geoSite.TagsCount() != 1 {
		t.Fatalf("expected 1 geosite tag, got %d", geoSite.TagsCount())
	}
	if geoSite.raw != nil {
		t.Fatalf("LoadGeoSiteFile must stay disk-indexed with zero pinned raw payload in RAM")
	}
	if err := geoSite.ValidateContent(); err != nil {
		t.Fatalf("disk-backed GeoSiteDB ValidateContent failed: %v", err)
	}
	if !geoSite.Match("mail.google.com", "google") {
		t.Fatalf("expected RootDomain match for mail.google.com")
	}
	if !geoSite.Match("dl.google.cn", "google@cn") {
		t.Fatalf("expected @cn Full match for dl.google.cn")
	}
	if geoSite.Match("sub.dl.google.cn", "google@cn") {
		t.Fatalf("Full domain must not match subdomain")
	}
	if geoSite.Match("mail.google.com", "google@cn") {
		t.Fatalf("google.com without @cn attr must not match google@cn")
	}
	if !geoSite.Match("mail.google.com", "google@!cn") {
		t.Fatalf("google.com must match negated attribute google@!cn")
	}
	if geoSite.Match("dl.google.cn", "google@!cn") {
		t.Fatalf("dl.google.cn with @cn must not match google@!cn")
	}
	if !geoSite.Match("ad.doubleclick.net", "google@ads") {
		t.Fatalf("expected Plain substring match for doubleclick @ads")
	}
	if !geoSite.Match("googlevideo-42.example.net", "google") {
		t.Fatalf("expected Regex match for googlevideo-42.example.net")
	}
	if geoSite.Match("googlevideo-abc.example.net", "google") {
		t.Fatalf("unexpected Regex match for non-numeric suffix")
	}
}

func TestGeoDatMalformedInputSafe(t *testing.T) {
	badInputs := [][]byte{
		{0xFF, 0xFF, 0xFF},
		{0x0A, 0x7F, 0x01}, // truncated length-delimited field
		{0x00, 0x01},       // invalid field number 0
		{0x0B, 0x01},       // unsupported group wire type 3
	}
	for _, raw := range badInputs {
		if _, err := ParseGeoIPData(raw); err == nil {
			t.Fatalf("expected error on malformed geoip bytes %x", raw)
		}
		if _, err := ParseGeoSiteData(raw); err == nil {
			t.Fatalf("expected error on malformed geosite bytes %x", raw)
		}
	}
}

func FuzzGeoDatParsers(f *testing.F) {
	f.Add(buildTestGeoIPDat())
	f.Add(buildTestGeoSiteDat())
	f.Add([]byte{0x0A, 0x02, 0x0A, 0x00})
	f.Fuzz(func(_ *testing.T, data []byte) {
		if db, err := ParseGeoIPData(data); err == nil {
			_ = db.Match(net.ParseIP("1.2.4.8"), "cn")
			_ = db.Match(net.ParseIP("2400:3200::1"), "cn")
		}
		if db, err := ParseGeoSiteData(data); err == nil {
			_ = db.Match("mail.google.com", "google")
			_ = db.Match("dl.google.cn", "google@cn")
		}
	})
}

func TestGeoIPUnifiedFlatIndexOverlappingV4V6AndGeoSiteLRU(t *testing.T) {
	// Build overlapping v4 & v6 ranges:
	//   "CN": 1.1.0.0/16, 2400:3200::/32
	//   "CLOUDFLARE": 1.1.1.0/24, 2400:3200:1::/48
	//   "EDGE": 255.255.255.255/32, ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128 (upper-bound overflow test!)
	cCN4 := append(pbBytesField(1, net.ParseIP("1.1.0.0").To4()), pbVarintField(2, 16)...)
	cCN6 := append(pbBytesField(1, net.ParseIP("2400:3200::").To16()), pbVarintField(2, 32)...)
	eCN := append(pbBytesField(1, []byte("CN")), pbBytesField(2, cCN4)...)
	eCN = append(eCN, pbBytesField(2, cCN6)...)

	cCF4 := append(pbBytesField(1, net.ParseIP("1.1.1.0").To4()), pbVarintField(2, 24)...)
	cCF6 := append(pbBytesField(1, net.ParseIP("2400:3200:1::").To16()), pbVarintField(2, 48)...)
	eCF := append(pbBytesField(1, []byte("CLOUDFLARE")), pbBytesField(2, cCF4)...)
	eCF = append(eCF, pbBytesField(2, cCF6)...)

	cMax4 := append(pbBytesField(1, net.ParseIP("255.255.255.255").To4()), pbVarintField(2, 32)...)
	cMax6 := append(pbBytesField(1, net.ParseIP("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff").To16()), pbVarintField(2, 128)...)
	eEdge := append(pbBytesField(1, []byte("EDGE")), pbBytesField(2, cMax4)...)
	eEdge = append(eEdge, pbBytesField(2, cMax6)...)

	var raw []byte
	raw = append(raw, pbBytesField(1, eCN)...)
	raw = append(raw, pbBytesField(1, eCF)...)
	raw = append(raw, pbBytesField(1, eEdge)...)

	db, err := ParseGeoIPData(raw)
	if err != nil {
		t.Fatalf("ParseGeoIPData: %v", err)
	}

	// Trigger unified flat index build via LookupCodes and verify exact overlapping matches.
	codes := db.LookupCodes(net.ParseIP("1.1.1.1"))
	if len(codes) != 2 || codes[0] != "cloudflare" || codes[1] != "cn" {
		t.Fatalf("expected [cloudflare cn] for 1.1.1.1, got %v", codes)
	}
	codesOnlyCN := db.LookupCodes(net.ParseIP("1.1.2.1"))
	if len(codesOnlyCN) != 1 || codesOnlyCN[0] != "cn" {
		t.Fatalf("expected [cn] for 1.1.2.1, got %v", codesOnlyCN)
	}
	codesV6 := db.LookupCodes(net.ParseIP("2400:3200:1::42"))
	if len(codesV6) != 2 || codesV6[0] != "cloudflare" || codesV6[1] != "cn" {
		t.Fatalf("expected [cloudflare cn] for 2400:3200:1::42, got %v", codesV6)
	}
	if maxV4 := db.LookupCodes(net.ParseIP("255.255.255.255")); len(maxV4) != 1 || maxV4[0] != "edge" {
		t.Fatalf("expected [edge] for 255.255.255.255, got %v", maxV4)
	}
	if maxV6 := db.LookupCodes(net.ParseIP("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")); len(maxV6) != 1 || maxV6[0] != "edge" {
		t.Fatalf("expected [edge] for max IPv6, got %v", maxV6)
	}
	// Verify Match() and HasCode() continue working after raw+compiled maps are freed!
	if !db.HasCode("cloudflare") || db.HasCode("missing") {
		t.Fatalf("HasCode mismatch after flat index build")
	}
	if !db.Match(net.ParseIP("1.1.1.1"), "cloudflare") || !db.Match(net.ParseIP("1.1.1.1"), "cn") || db.Match(net.ParseIP("1.1.2.1"), "cloudflare") {
		t.Fatalf("Match mismatch after flat index build")
	}

	// Verify GeoSiteDB LRU stays strictly bounded at maxGeoCacheKeys (512) without thrashing.
	gs, err := ParseGeoSiteData(buildTestGeoSiteDat())
	if err != nil {
		t.Fatalf("ParseGeoSiteData: %v", err)
	}
	for i := 0; i < maxGeoCacheKeys+50; i++ {
		_ = gs.Match("example.com", "tag-"+string(rune('a'+(i%26)))+string(rune('a'+((i/26)%26)))+string(rune('0'+(i%10))))
	}
	if gs.lru.Len() > maxGeoCacheKeys || len(gs.compiled) > maxGeoCacheKeys {
		t.Fatalf("GeoSiteDB LRU exceeded cap %d: lru=%d map=%d", maxGeoCacheKeys, gs.lru.Len(), len(gs.compiled))
	}
	if !gs.Match("mail.google.com", "google") {
		t.Fatalf("GeoSiteDB must still cache and match new queries after LRU eviction")
	}
}
