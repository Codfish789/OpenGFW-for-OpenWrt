// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package intel

import (
	"hash/fnv"
	"math"
	"net"
	"time"

	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
)

func hashSNI64(s string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(s))
	return h.Sum64()
}

const (
	epStatsWindow      = 5 * time.Minute
	epStatsMaxEntries  = 8192
	epDuplexWindow     = 10 * time.Second
	epMaxTrackedSetLen = 32
)

// epAggregateEntry stores cheap O(1)-amortized 5-minute sliding-window statistics
// for a single (srcIP, dstIP) endpoint pair (M1 LightGBM baseline control group vs Flow-GAT).
type epAggregateEntry struct {
	windowStart     time.Time
	lastTouch       time.Time
	connCount       int
	concurrent      int
	shortCount      int
	longCount       int
	ruleSuspectHits int
	clientBytes     uint64
	serverBytes     uint64
	dstPorts        map[uint16]struct{}
	srcPorts        map[uint16]struct{}
	snis            map[uint64]struct{}

	// Welford online mean/variance for cross-layer RTT delta (ms).
	rttN    int
	rttMean float64
	rttM2   float64

	// 10-second asymmetric upload/download pairing (cheap encrypted XHTTP signal).
	lastUploadDom   time.Time
	lastDownloadDom time.Time
	duplexPairs     int
}

type epSubnetEntry struct {
	windowStart time.Time
	lastTouch   time.Time
	dstIPs      map[string]struct{}
}

func (e *epAggregateEntry) reset(now time.Time) {
	e.windowStart = now
	e.lastTouch = now
	e.connCount = 0
	// Preserve e.concurrent across 5-minute window rolls because live flows opened in the
	// previous window are still open and will decrement concurrent when they close.
	e.shortCount = 0
	e.longCount = 0
	e.ruleSuspectHits = 0
	e.clientBytes = 0
	e.serverBytes = 0
	clear(e.dstPorts)
	clear(e.srcPorts)
	clear(e.snis)
	e.rttN = 0
	e.rttMean = 0
	e.rttM2 = 0
	e.lastUploadDom = time.Time{}
	e.lastDownloadDom = time.Time{}
	e.duplexPairs = 0
}

// RecordEndpointFlowStat updates the 12 cheap 5-minute endpoint aggregate features.
func (h *Hub) RecordEndpointFlowStat(u pkgintel.EndpointFlowUpdate) {
	if h == nil || u.SrcIP == nil || u.DstIP == nil || h.IsPrivateOrLocal(u.DstIP) {
		return
	}
	now := u.Now
	if now.IsZero() {
		now = time.Now()
	}
	epKey := u.SrcIP.String() + "|" + u.DstIP.String()
	subKey := u.SrcIP.String() + "|" + peerPrefix24(u.DstIP)

	h.epStatMu.Lock()
	defer h.epStatMu.Unlock()

	if len(h.epStats) >= epStatsMaxEntries {
		cutoff := now.Add(-epStatsWindow)
		for k, v := range h.epStats {
			if v.lastTouch.Before(cutoff) {
				delete(h.epStats, k)
			}
		}
		if len(h.epStats) >= epStatsMaxEntries {
			dropped := 0
			for k := range h.epStats {
				delete(h.epStats, k)
				dropped++
				if dropped >= 512 {
					break
				}
			}
		}
	}

	ent, ok := h.epStats[epKey]
	if !ok {
		ent = &epAggregateEntry{
			windowStart: now,
			dstPorts:    make(map[uint16]struct{}, 4),
			srcPorts:    make(map[uint16]struct{}, 8),
			snis:        make(map[uint64]struct{}, 4),
		}
		h.epStats[epKey] = ent
	} else if now.Sub(ent.windowStart) > epStatsWindow {
		ent.reset(now)
	}
	ent.lastTouch = now

	if u.IsOpening {
		ent.connCount++
		ent.concurrent++
	}
	if u.IsClosing {
		if ent.concurrent > 0 {
			ent.concurrent--
		}
		if u.IsShortFlow {
			ent.shortCount++
		} else {
			ent.longCount++
		}
	}
	if u.DstPort != 0 && len(ent.dstPorts) < epMaxTrackedSetLen {
		ent.dstPorts[u.DstPort] = struct{}{}
	}
	if u.SrcPort != 0 && len(ent.srcPorts) < epMaxTrackedSetLen {
		ent.srcPorts[u.SrcPort] = struct{}{}
	}
	if u.SNI != "" && len(ent.snis) < epMaxTrackedSetLen {
		if norm := normalizeDomain(u.SNI); norm != "" {
			ent.snis[hashSNI64(norm)] = struct{}{}
		}
	}
	if u.RuleSuspectHit {
		ent.ruleSuspectHits++
	}
	ent.clientBytes += u.ClientBytes
	ent.serverBytes += u.ServerBytes

	// Detect paired upload-dominant + download-dominant sibling flows within 10s.
	if u.ClientBytes+u.ServerBytes >= 2048 {
		if u.ClientBytes >= u.ServerBytes*3 {
			ent.lastUploadDom = now
			if !ent.lastDownloadDom.IsZero() && now.Sub(ent.lastDownloadDom) <= epDuplexWindow {
				ent.duplexPairs++
				ent.lastDownloadDom = time.Time{}
			}
		} else if u.ServerBytes >= u.ClientBytes*3 {
			ent.lastDownloadDom = now
			if !ent.lastUploadDom.IsZero() && now.Sub(ent.lastUploadDom) <= epDuplexWindow {
				ent.duplexPairs++
				ent.lastUploadDom = time.Time{}
			}
		}
	}

	if !math.IsNaN(u.CrossRTTDelta) && !math.IsInf(u.CrossRTTDelta, 0) && u.CrossRTTDelta >= -500 && u.CrossRTTDelta <= 10000 {
		ent.rttN++
		delta := u.CrossRTTDelta - ent.rttMean
		ent.rttMean += delta / float64(ent.rttN)
		delta2 := u.CrossRTTDelta - ent.rttMean
		ent.rttM2 += delta * delta2
	}

	// Track distinct destination IPs contacted within the same /24 subnet.
	if len(h.epSubnets24) >= epStatsMaxEntries/2 {
		cutoff := now.Add(-epStatsWindow)
		for k, v := range h.epSubnets24 {
			if v.lastTouch.Before(cutoff) {
				delete(h.epSubnets24, k)
			}
		}
		if len(h.epSubnets24) >= epStatsMaxEntries/2 {
			dropped := 0
			for k := range h.epSubnets24 {
				delete(h.epSubnets24, k)
				dropped++
				if dropped >= 256 {
					break
				}
			}
		}
	}
	sub, ok := h.epSubnets24[subKey]
	if !ok {
		sub = &epSubnetEntry{
			windowStart: now,
			dstIPs:      make(map[string]struct{}, 4),
		}
		h.epSubnets24[subKey] = sub
	} else if now.Sub(sub.windowStart) > epStatsWindow {
		sub.windowStart = now
		clear(sub.dstIPs)
	}
	sub.lastTouch = now
	if len(sub.dstIPs) < epMaxTrackedSetLen {
		sub.dstIPs[u.DstIP.String()] = struct{}{}
	}

	// Track distinct remote /24 (or /56) subnets per LAN client for accurate P2P fanout features.
	srcKey := u.SrcIP.String()
	dstPrefix := peerPrefix24(u.DstIP)
	if dstPrefix != "" {
		if h.srcSubnets24 == nil {
			h.srcSubnets24 = make(map[string]*epSubnetEntry, 64)
		}
		if len(h.srcSubnets24) >= epStatsMaxEntries/4 {
			cutoff := now.Add(-epStatsWindow)
			for k, v := range h.srcSubnets24 {
				if v.lastTouch.Before(cutoff) {
					delete(h.srcSubnets24, k)
				}
			}
		}
		ss, ok := h.srcSubnets24[srcKey]
		if !ok {
			ss = &epSubnetEntry{
				windowStart: now,
				dstIPs:      make(map[string]struct{}, 8),
			}
			h.srcSubnets24[srcKey] = ss
		} else if now.Sub(ss.windowStart) > epStatsWindow {
			ss.windowStart = now
			clear(ss.dstIPs)
		}
		ss.lastTouch = now
		if len(ss.dstIPs) < epMaxTrackedSetLen {
			ss.dstIPs[dstPrefix] = struct{}{}
		}
	}
}

// GetClientPeerSubnets24 returns the number of distinct public /24 (IPv4) or /56 (IPv6)
// destination subnets contacted by srcIP within the current 5-minute window.
func (h *Hub) GetClientPeerSubnets24(srcIP net.IP, now time.Time) int {
	if h == nil || srcIP == nil {
		return 0
	}
	if now.IsZero() {
		now = time.Now()
	}
	cutoff := now.Add(-epStatsWindow)
	h.epStatMu.RLock()
	defer h.epStatMu.RUnlock()
	if ss, ok := h.srcSubnets24[srcIP.String()]; ok && !ss.lastTouch.Before(cutoff) {
		return len(ss.dstIPs)
	}
	return 0
}

// GetEndpointStats returns the 12 cheap 5-minute sliding-window endpoint features.
func (h *Hub) GetEndpointStats(srcIP, dstIP net.IP, now time.Time) pkgintel.EndpointStatsSnapshot {
	if h == nil || srcIP == nil || dstIP == nil {
		return pkgintel.EndpointStatsSnapshot{RTTDeltaMean5m: math.NaN(), RTTDeltaStd5m: math.NaN()}
	}
	if now.IsZero() {
		now = time.Now()
	}
	epKey := srcIP.String() + "|" + dstIP.String()
	subKey := srcIP.String() + "|" + peerPrefix24(dstIP)
	cutoff := now.Add(-epStatsWindow)

	h.epStatMu.RLock()
	defer h.epStatMu.RUnlock()

	snap := pkgintel.EndpointStatsSnapshot{
		RTTDeltaMean5m: math.NaN(),
		RTTDeltaStd5m:  math.NaN(),
	}
	if sub, ok := h.epSubnets24[subKey]; ok && !sub.lastTouch.Before(cutoff) {
		snap.Subnet24DstIPs5m = len(sub.dstIPs)
	}
	ent, ok := h.epStats[epKey]
	if !ok || ent.lastTouch.Before(cutoff) {
		return snap
	}
	snap.ConnCount5m = ent.connCount
	snap.ConcurrentCount = ent.concurrent
	snap.DistinctDstPorts5m = len(ent.dstPorts)
	snap.DistinctSrcPorts5m = len(ent.srcPorts)
	snap.SNIDiversity5m = len(ent.snis)
	snap.DuplexAsymPairs5m = ent.duplexPairs
	snap.RuleSuspectHits5m = ent.ruleSuspectHits
	if ent.rttN > 0 {
		snap.RTTDeltaMean5m = ent.rttMean
		if ent.rttN > 1 {
			snap.RTTDeltaStd5m = math.Sqrt(ent.rttM2 / float64(ent.rttN-1))
		} else {
			snap.RTTDeltaStd5m = 0
		}
	}
	if ent.serverBytes > 0 {
		snap.ByteRatio5m = float64(ent.clientBytes) / float64(ent.serverBytes)
	} else if ent.clientBytes > 0 {
		snap.ByteRatio5m = float64(ent.clientBytes)
	}
	totClosed := ent.shortCount + ent.longCount
	if totClosed > 0 {
		// 1.0 when perfectly mixed (50% short + 50% long), 0.0 when all identical.
		pShort := float64(ent.shortCount) / float64(totClosed)
		snap.ShortLongMix5m = 4.0 * pShort * (1.0 - pShort)
	}
	return snap
}

func (h *Hub) sweepEndpointStats(now time.Time) {
	cutoff := now.Add(-epStatsWindow)
	h.epStatMu.Lock()
	defer h.epStatMu.Unlock()
	for k, v := range h.epStats {
		if v.lastTouch.Before(cutoff) {
			delete(h.epStats, k)
		}
	}
	for k, v := range h.epSubnets24 {
		if v.lastTouch.Before(cutoff) {
			delete(h.epSubnets24, k)
		}
	}
	for k, v := range h.srcSubnets24 {
		if v.lastTouch.Before(cutoff) {
			delete(h.srcSubnets24, k)
		}
	}
}
