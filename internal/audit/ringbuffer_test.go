// SPDX-License-Identifier: GPL-3.0-or-later

package audit

import (
	"fmt"
	"testing"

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
