// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package analyzers_test

import (
	"crypto/rand"
	"net"
	"testing"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/anytls"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/classic"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/fet"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/gameaccel"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/mieru"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/quic"
	tlsanalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/tls"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/trojan"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/tuic"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/vpn"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/intel"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
)

func FuzzTLSClientHello(f *testing.F) {
	f.Add(buildTLS13ClientHello("www.example.com", []string{"h2"}, false)[4:])
	f.Add([]byte{0x03, 0x03})
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = tlsanalyzer.ParseClientHello(data)
	})
}

func FuzzTLSServerHello(f *testing.F) {
	f.Add([]byte{0x03, 0x03, 0, 0, 0, 0})
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = tlsanalyzer.ParseServerHello(data)
	})
}

func FuzzQUICDecryptInitial(f *testing.F) {
	dcid := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	f.Add(buildQUICv1Initial(dcid, "example.com", []string{"h3"}))
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _, _, _, _ = quic.DecryptInitial(data)
	})
}

func FuzzFETAnalyze(f *testing.F) {
	f.Add([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	f.Fuzz(func(_ *testing.T, data []byte) {
		_ = fet.AnalyzeTCP(data)
		_ = fet.AnalyzeUDP(data)
	})
}

func FuzzDNSAndVPNAnalyzers(f *testing.F) {
	f.Add(make([]byte, 148))
	f.Add([]byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	f.Fuzz(func(_ *testing.T, data []byte) {
		ctx := pkganalyzer.Context{}
		ds := (&classic.DNSAnalyzer{}).NewUDPStream(ctx)
		_, _ = ds.Feed(pkganalyzer.DirClientToServer, data)
		wgs := (&vpn.WireGuardAnalyzer{}).NewUDPStream(ctx)
		_, _ = wgs.Feed(pkganalyzer.DirClientToServer, data)
		ovs := (&vpn.OpenVPNAnalyzer{}).NewUDPStream(ctx)
		_, _ = ovs.Feed(pkganalyzer.DirClientToServer, data)
		ips := (&vpn.IPsecAnalyzer{}).NewUDPStream(ctx)
		_, _ = ips.Feed(pkganalyzer.DirClientToServer, data)
		trs := (&trojan.Analyzer{}).NewTCPStream(ctx)
		_, _ = trs.Feed(pkganalyzer.DirClientToServer, true, false, 0, data)
		sks := (&classic.SOCKSAnalyzer{}).NewTCPStream(ctx)
		_, _ = sks.Feed(pkganalyzer.DirClientToServer, true, false, 0, data)
		_, _ = sks.Feed(pkganalyzer.DirServerToClient, false, false, 0, data)
		shs := (&classic.SSHAnalyzer{}).NewTCPStream(ctx)
		_, _ = shs.Feed(pkganalyzer.DirClientToServer, true, false, 0, data)
		_, _ = shs.Feed(pkganalyzer.DirServerToClient, false, false, 0, data)
		hts := (&classic.HTTPAnalyzer{}).NewTCPStream(ctx)
		_, _ = hts.Feed(pkganalyzer.DirClientToServer, true, false, 0, data)
		_, _ = hts.Feed(pkganalyzer.DirServerToClient, false, false, 0, data)
		gas := (&gameaccel.Analyzer{}).NewUDPStream(ctx)
		_, _ = gas.Feed(pkganalyzer.DirClientToServer, data)
		tus := (&tuic.Analyzer{}).NewUDPStream(ctx)
		_, _ = tus.Feed(pkganalyzer.DirClientToServer, data)
		ats := (&anytls.Analyzer{}).NewTCPStream(ctx)
		_, _ = ats.Feed(pkganalyzer.DirClientToServer, true, false, 0, data)
		_, _ = ats.Feed(pkganalyzer.DirServerToClient, false, false, 0, data)
		mt := (&mieru.Analyzer{}).NewTCPStream(ctx)
		_, _ = mt.Feed(pkganalyzer.DirClientToServer, true, false, 0, data)
		_, _ = mt.Feed(pkganalyzer.DirServerToClient, false, false, 0, data)
		mu := (&mieru.Analyzer{}).NewUDPStream(ctx)
		_, _ = mu.Feed(pkganalyzer.DirClientToServer, data)
	})
}

func BenchmarkTLSClientHelloJA4(b *testing.B) {
	raw := buildTLS13ClientHello("www.microsoft.com", []string{"h2", "http/1.1"}, false)[4:]
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = tlsanalyzer.ParseClientHello(raw)
	}
}

func BenchmarkQUICInitialDecrypt(b *testing.B) {
	dcid := []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08}
	pkt := buildQUICv1Initial(dcid, "www.apple.com", []string{"h3"})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, _, _, _ = quic.DecryptInitial(pkt)
	}
}

func BenchmarkFETAnalyzeTCP(b *testing.B) {
	buf := make([]byte, 256)
	_, _ = rand.Read(buf)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = fet.AnalyzeTCP(buf)
	}
}

func BenchmarkDomainTrieLookup(b *testing.B) {
	trie := intel.NewDomainTrie([]string{"*.microsoft.com", "*.apple.com", "*.google.com", "full:exact.example.net"})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = trie.Matches("swdist.cdn.apple.com")
	}
}

func BenchmarkIPSetLookup(b *testing.B) {
	set, _ := intel.NewIPSet([]string{"104.16.0.0/13", "198.51.100.0/24", "203.0.113.5"})
	ip := net.ParseIP("198.51.100.42")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = set.Contains(ip)
	}
}
