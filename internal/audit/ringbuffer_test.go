// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package audit

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	pkgaudit "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/audit"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

func TestRingRecorderBoundedWraparoundAndFilters(t *testing.T) {
	rec := NewRingRecorder(4)
	for i := 1; i <= 6; i++ {
		proto := "reality"
		act := "block"
		if i%2 == 0 {
			proto = "hysteria2"
			act = "route"
		}
		rec.Record(pkgaudit.Event{
			SrcIP:            "192.168.1.10",
			DstIP:            fmt.Sprintf("198.51.100.%d", i),
			DetectedProtocol: proto,
			Action:           act,
			RouteTarget:      "wan2",
			Enforced:         true,
		})
		rec.IncPacket()
		rec.IncStream()
		rec.IncDisposition(protocol.ActionRoute, proto, "wan2", true)
	}

	// Capacity is 4: only newest 4 events (#6, #5, #4, #3) must be retained, newest-first.
	all := rec.Recent(10, pkgaudit.Filter{})
	if len(all) != 4 || all[0].DstIP != "198.51.100.6" || all[3].DstIP != "198.51.100.3" {
		t.Fatalf("unexpected ring contents: %+v", all)
	}

	filtered := rec.Recent(10, pkgaudit.Filter{Protocol: "hysteria2", Action: "route", Query: "100.6"})
	if len(filtered) != 1 || filtered[0].DstIP != "198.51.100.6" {
		t.Fatalf("filter mismatch: %+v", filtered)
	}

	st := rec.Stats()
	if st.PacketsTotal != 6 || st.StreamsTotal != 6 || st.RoutedTotal != 6 || st.RouteTargetHits["wan2"] != 6 {
		t.Fatalf("unexpected stats: %+v", st)
	}

	rec.Clear()
	if len(rec.Recent(10, pkgaudit.Filter{})) != 0 {
		t.Fatalf("expected empty ring after Clear")
	}
}

func TestTimeSeriesRingSamplingAndWraparound(t *testing.T) {
	rec := NewRingRecorder(16)
	if len(rec.TimeSeries(10)) != 0 {
		t.Fatalf("expected empty timeseries initially")
	}
	for i := 1; i <= 65; i++ {
		rec.IncPacket()
		rec.IncPacket()
		rec.IncDisposition(protocol.ActionBlock, "reality", "", true)
		rec.IncDisposition(protocol.ActionRoute, "wireguard", "wan2", true)
		rec.SampleNow()
	}
	all := rec.TimeSeries(60)
	if len(all) != 60 {
		t.Fatalf("expected bounded 60 timeseries points after wraparound, got %d", len(all))
	}
	last := all[len(all)-1]
	if last.Packets != 2 || last.Blocked != 1 || last.Routed != 1 {
		t.Fatalf("unexpected delta bucket: %+v", last)
	}
	sub := rec.TimeSeries(5)
	if len(sub) != 5 {
		t.Fatalf("expected 5 points with limit=5, got %d", len(sub))
	}
}

func TestRingRecorderSplitsEnforcedAndAuditOnlyAndRateLimitsSyslog(t *testing.T) {
	rec := NewRingRecorder(8)
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	rec.ConfigureEnforcedBlockLog(logger, true, time.Minute)

	// 1. Record 3 real enforced blocks, then flood 200 audit-only events (e.g. FET noise).
	baseTS := time.Now()
	for i := 1; i <= 3; i++ {
		rec.Record(pkgaudit.Event{
			Timestamp:        baseTS,
			Transport:        "tcp",
			SrcIP:            "192.168.1.50",
			DstIP:            "198.51.100.77",
			DstPort:          443,
			DetectedProtocol: "reality",
			Category:         "circumvention",
			RuleName:         "category-circumvention",
			Action:           "block",
			Enforced:         true,
			Detail:           fmt.Sprintf("block-%d", i),
		})
	}
	for i := 1; i <= 200; i++ {
		rec.Record(pkgaudit.Event{
			Timestamp:        baseTS.Add(time.Duration(i) * time.Millisecond),
			Transport:        "udp",
			SrcIP:            "192.168.1.224",
			DstIP:            "120.27.224.14",
			DstPort:          28443,
			DetectedProtocol: "udp_fet",
			Category:         "other",
			RuleName:         "category-other",
			Action:           "allow",
			Enforced:         false,
		})
	}

	// All 3 enforced blocks MUST survive untouched despite 200 audit-only events overflowing auditRing!
	blocks := rec.Recent(10, pkgaudit.Filter{Action: "block"})
	if len(blocks) != 3 || blocks[0].Detail != "block-3" || blocks[2].Detail != "block-1" {
		t.Fatalf("audit-only flood evicted enforced blocks: got %+v", blocks)
	}
	enforced := rec.Recent(10, pkgaudit.Filter{Action: "enforced"})
	if len(enforced) != 3 {
		t.Fatalf("expected 3 enforced events, got %d", len(enforced))
	}

	// Rate-limited syslog: 3 identical blocks within 1 minute must emit exactly 1 warning line.
	lines := strings.Split(strings.TrimSpace(logBuf.String()), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], "opengfw enforced block") {
		t.Fatalf("expected exactly 1 rate-limited block syslog line, got %d: %q", len(lines), logBuf.String())
	}

	// Next block after cooldown expires must emit a second line reporting suppressed=2.
	rec.Record(pkgaudit.Event{
		Timestamp:        baseTS.Add(65 * time.Second),
		Transport:        "tcp",
		SrcIP:            "192.168.1.50",
		DstIP:            "198.51.100.77",
		DstPort:          443,
		DetectedProtocol: "reality",
		Category:         "circumvention",
		RuleName:         "category-circumvention",
		Action:           "block",
		Enforced:         true,
	})
	lines = strings.Split(strings.TrimSpace(logBuf.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[1], "suppressed=2") {
		t.Fatalf("expected second block syslog line with suppressed=2, got %q", logBuf.String())
	}
}
