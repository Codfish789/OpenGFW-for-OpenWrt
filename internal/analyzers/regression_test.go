// SPDX-License-Identifier: GPL-3.0-or-later

package analyzers_test

import (
	"crypto/rand"
	"crypto/sha256"
	"net"
	"testing"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/analyzers/fet"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/intel"
	pkganalyzer "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/analyzer"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

// Regression test for EVAS-01: splitting a fully encrypted TCP stream into tiny
// initial chunks (<16 bytes each) must NOT evade FET detection.
func TestFETResistsSmallChunkSplittingEvasion(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{}, nil)
	an := &fet.TCPAnalyzer{}
	st := an.NewTCPStream(pkganalyzer.Context{
		Flow:  protocol.FlowMeta{DstIP: net.ParseIP("198.51.100.55"), DstPort: 8388},
		Intel: hub,
	})

	// Deterministic high-entropy ciphertext fixture (eliminates statistical CI flakes).
	full := make([]byte, 0, 96)
	for i := byte(0); i < 3; i++ {
		h := sha256.Sum256([]byte{'s', 's', '-', '2', '0', '2', '2', i})
		full = append(full, h[:]...)
	}
	full[0] = 0xAA // Non-TLS

	var upd *protocol.PropUpdate
	var done bool
	for off := 0; off < len(full) && !done; off += 8 {
		end := off + 8
		if end > len(full) {
			end = len(full)
		}
		upd, done = st.Feed(pkganalyzer.DirClientToServer, off == 0, false, 0, full[off:end])
	}
	if !done || upd == nil || !upd.Props.Bool("yes") {
		t.Fatalf("split-chunk TCP FET evasion succeeded! done=%v upd=%+v", done, upd)
	}
}

// Fuzz-style resilience test: malformed and random garbage inputs of varying sizes
// must NEVER panic any registered TCP or UDP analyzer.
func TestAllAnalyzersSurviveMalformedGarbageWithoutPanic(t *testing.T) {
	hub := intel.NewHub(config.IntelConfig{EnableUpstreamVerify: false}, nil)
	ctx := pkganalyzer.Context{
		Flow: protocol.FlowMeta{
			SrcIP:   net.ParseIP("192.168.1.9"),
			DstIP:   net.ParseIP("198.51.100.9"),
			SrcPort: 40000,
			DstPort: 443,
		},
		Intel: hub,
	}

	sizes := []int{0, 1, 2, 3, 4, 5, 11, 12, 16, 32, 64, 148, 256, 1200}
	for _, a := range analyzers.DefaultRegistry() {
		for _, sz := range sizes {
			buf := make([]byte, sz)
			_, _ = rand.Read(buf)
			if ta, ok := a.(pkganalyzer.TCPAnalyzer); ok {
				s := ta.NewTCPStream(ctx)
				_, _ = s.Feed(pkganalyzer.DirClientToServer, true, false, 0, buf)
				_, _ = s.Feed(pkganalyzer.DirServerToClient, false, false, 0, buf)
				_ = s.Close(false)
			}
			if ua, ok := a.(pkganalyzer.UDPAnalyzer); ok {
				s := ua.NewUDPStream(ctx)
				_, _ = s.Feed(pkganalyzer.DirClientToServer, buf)
				_, _ = s.Feed(pkganalyzer.DirServerToClient, buf)
				_ = s.Close(false)
			}
		}
	}
}
