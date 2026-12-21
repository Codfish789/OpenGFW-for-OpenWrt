// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package ml

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	pkgml "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/ml"
)

const (
	defaultStreamQueueCap = 1024
	quantileRingSize      = 512
)

// AsyncVerdictHandler receives asynchronous streaming ML recognition updates
// for live flows (never blocking the packet forwarding path).
type AsyncVerdictHandler func(pred pkgml.Prediction)

// Bridge manages communication between opengfwd and the decoupled C++20 opengfw-ml
// inference sidecar (dual-channel: bounded-timeout realtime + non-blocking streaming),
// enforces backpressure watermarks, tracks IPQ9570 benchmark telemetry, and applies
// strict pure-recognition abstain & open-set audit-only guards.
type Bridge struct {
	mu      sync.RWMutex
	cfg     config.MLConfig
	logger  *slog.Logger
	handler AsyncVerdictHandler

	streamChs [2]chan streamJob
	stopCh    chan struct{}
	closeOnce sync.Once
	lifeMu    sync.Mutex
	closed    bool
	wg        sync.WaitGroup
	started   atomic.Bool

	// Sidecar connection state & lightweight fail-open circuit breaker.
	sidecarOK      atomic.Bool
	sidecarFails   atomic.Int32
	sidecarCoolNS  atomic.Int64
	observedTier   atomic.Value // pkgml.Tier actually executed by sidecar/fallback
	modelVersion   atomic.Value // string
	backendName    atomic.Value // string
	degradedFlag   atomic.Bool
	degradedReason atomic.Value // string
	bundleSHA256   atomic.Value // string

	// Per-stream async post-score callbacks (enables early-release & 5% holdout in streaming mode).
	cbMu      sync.RWMutex
	streamCBs map[uint64]func(pkgml.Prediction)

	// Local benign prototype store (1-click LuCI adaptation without retraining).
	protoMu        sync.RWMutex
	protoPersistMu sync.Mutex
	prototypes     map[uint64]string // endpointHash -> note

	// Telemetry counters for IPQ9570 gating, cascade cost & shadow blast-radius evaluation.
	windowsSubmitted         atomic.Uint64
	windowsCompleted         atomic.Uint64
	windowsDropped           atomic.Uint64
	realtimeTimeouts         atomic.Uint64
	m2Escalations            atomic.Uint64
	classifiedCount          atomic.Uint64
	abstainCount             atomic.Uint64
	novelCount               atomic.Uint64
	earlyReleasedFlows       atomic.Uint64
	holdoutProbedFlows       atomic.Uint64
	holdoutLateFlips         atomic.Uint64
	shadowBlastEvents        atomic.Uint64
	shadowBlastMaxFlows      atomic.Uint64
	shadowBlastTotalFlows    atomic.Uint64

	statMu         sync.Mutex
	bytesRing      [quantileRingSize]uint64
	bytesRingPos   int
	bytesRingFull  bool
	latRingUS      [quantileRingSize]uint32
	latRingPos     int
	latRingFull    bool
}

type streamJob struct {
	req pkgml.FlowRequest
}

// NewBridge creates a configured ML bridge. Call Start(ctx) to spawn async streaming workers.
func NewBridge(cfg config.MLConfig, logger *slog.Logger) *Bridge {
	if logger == nil {
		logger = slog.Default()
	}
	b := &Bridge{
		cfg: cfg,
		logger: logger,
		streamChs: [2]chan streamJob{
			make(chan streamJob, defaultStreamQueueCap/2),
			make(chan streamJob, defaultStreamQueueCap/2),
		},
		stopCh:     make(chan struct{}),
		streamCBs:  make(map[uint64]func(pkgml.Prediction), 256),
		prototypes: make(map[uint64]string, 64),
	}
	b.observedTier.Store(pkgml.TierM1)
	b.modelVersion.Store("builtin-m1-fallback")
	if cfg.Mode == pkgml.ModeOff {
		b.backendName.Store("disabled")
		b.degradedFlag.Store(false)
		b.degradedReason.Store("")
	} else {
		b.backendName.Store("builtin-fallback")
		b.degradedFlag.Store(true)
		b.degradedReason.Store("sidecar_not_connected")
	}
	b.bundleSHA256.Store("")
	b.loadPrototypes(cfg.PrototypeFile)
	return b
}

func (b *Bridge) loadPrototypes(path string) {
	if path == "" {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	b.protoMu.Lock()
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if h, err := strconv.ParseUint(fields[0], 0, 64); err == nil && h != 0 && len(b.prototypes) < 256 {
			note := "persisted"
			if idx := strings.IndexByte(line, '#'); idx >= 0 {
				note = strings.TrimSpace(line[idx+1:])
			}
			b.prototypes[h] = note
		}
	}
	b.protoMu.Unlock()
}

// RegisterStreamCallback attaches a per-stream async post-score hook (for streaming early-release).
func (b *Bridge) RegisterStreamCallback(streamID uint64, fn func(pkgml.Prediction)) {
	if streamID == 0 || fn == nil {
		return
	}
	b.cbMu.Lock()
	if len(b.streamCBs) < 16384 {
		b.streamCBs[streamID] = fn
	}
	b.cbMu.Unlock()
}

// UnregisterStreamCallback removes a closed stream's async post-score hook.
func (b *Bridge) UnregisterStreamCallback(streamID uint64) {
	if streamID == 0 {
		return
	}
	b.cbMu.Lock()
	delete(b.streamCBs, streamID)
	b.cbMu.Unlock()
}

// SetBundleMetadata records the verified active .ogml2 bundle hash and version.
func (b *Bridge) SetBundleMetadata(sha256Hex, version string) {
	if sha256Hex != "" {
		b.bundleSHA256.Store(sha256Hex)
	}
	if version != "" {
		b.modelVersion.Store(version)
	}
}

// RecordShadowBlastRadius tracks how many OTHER distinct active connections to the same DstIP
// would have been collaterally impacted by a 10-minute whole-IP block during Shadow observation.
func (b *Bridge) RecordShadowBlastRadius(otherFlows uint64) {
	b.shadowBlastEvents.Add(1)
	b.shadowBlastTotalFlows.Add(otherFlows)
	for {
		cur := b.shadowBlastMaxFlows.Load()
		if otherFlows <= cur {
			break
		}
		if b.shadowBlastMaxFlows.CompareAndSwap(cur, otherFlows) {
			break
		}
	}
}

// SetAsyncHandler registers the callback invoked when streaming predictions arrive.
func (b *Bridge) SetAsyncHandler(fn AsyncVerdictHandler) {
	b.mu.Lock()
	b.handler = fn
	b.mu.Unlock()
}

// EmitShadowObservation routes a realtime/hybrid prediction made under ml.shadow=true
// to the audit-only observation handler WITHOUT exposing PropertyBag["ml"] to policy rules.
func (b *Bridge) EmitShadowObservation(pred pkgml.Prediction) {
	b.mu.RLock()
	h := b.handler
	b.mu.RUnlock()
	if h != nil {
		h(pred)
	}
}

// Config returns a snapshot of the active ML configuration.
func (b *Bridge) Config() config.MLConfig {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.cfg
}

// UpdateConfig hot-reloads ML mode, orthogonal shadow switch, and thresholds without restart.
func (b *Bridge) UpdateConfig(cfg config.MLConfig) {
	b.mu.Lock()
	b.cfg = cfg
	b.mu.Unlock()
}

// ModifyConfig atomically reads, mutates, and commits MLConfig under the bridge lock
// to prevent concurrent read-modify-write races.
func (b *Bridge) ModifyConfig(fn func(*config.MLConfig)) config.MLConfig {
	b.mu.Lock()
	defer b.mu.Unlock()
	if fn != nil {
		fn(&b.cfg)
	}
	return b.cfg
}

// Start launches non-blocking streaming inference dispatcher workers sharded by StreamID%2
// so escalated M2 neural inferences never head-of-line block other flows while preserving
// strict per-flow FIFO window ordering.
func (b *Bridge) Start(ctx context.Context) {
	b.lifeMu.Lock()
	if b.closed || b.started.Load() {
		b.lifeMu.Unlock()
		return
	}
	b.started.Store(true)
	for w := 0; w < len(b.streamChs); w++ {
		ch := b.streamChs[w]
		b.wg.Add(1)
		go func(q <-chan streamJob) {
			defer b.wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case <-b.stopCh:
					return
				case job := <-q:
					pred := b.executeRequest(job.req, 250*time.Millisecond)
					b.recordPredictionStats(pred)
					b.cbMu.RLock()
					cb := b.streamCBs[pred.StreamID]
					b.cbMu.RUnlock()
					if cb != nil {
						cb(pred)
					}
					b.mu.RLock()
					h := b.handler
					b.mu.RUnlock()
					if h != nil {
						h(pred)
					}
				}
			}
		}(ch)
	}
	b.lifeMu.Unlock()
}

// Close gracefully and idempotently stops background streaming workers.
func (b *Bridge) Close() {
	b.lifeMu.Lock()
	if !b.closed {
		b.closed = true
		b.closeOnce.Do(func() {
			close(b.stopCh)
		})
	}
	wait := b.started.Load()
	b.lifeMu.Unlock()
	if wait {
		b.wg.Wait()
		b.lifeMu.Lock()
		b.started.Store(false)
		b.lifeMu.Unlock()
	}
}

// SubmitStreaming queues a non-blocking streaming window snapshot onto its StreamID-sharded worker.
// Under overload (> QueueHighWatermark), low-priority W_STREAM / W2 windows are dropped
// cleanly instead of stalling packet forwarding, incrementing WindowsDropped.
func (b *Bridge) SubmitStreaming(req pkgml.FlowRequest) bool {
	cfg := b.Config()
	if cfg.Mode == pkgml.ModeOff {
		return false
	}
	b.windowsSubmitted.Add(1)

	ch := b.streamChs[req.StreamID%uint64(len(b.streamChs))]
	fill := float64(len(ch)) / float64(cap(ch))
	if fill >= cfg.QueueHighWatermark && (req.Window == pkgml.WindowStream || req.Window == pkgml.WindowMid) {
		b.windowsDropped.Add(1)
		return false
	}

	select {
	case ch <- streamJob{req: req}:
		return true
	default:
		b.windowsDropped.Add(1)
		return false
	}
}

// InferRealtime executes a bounded-timeout synchronous prediction (for realtime / hybrid W1).
// If the sidecar exceeds cfg.RealtimeTimeout, it fails open immediately with StatusAbstain("timeout").
func (b *Bridge) InferRealtime(req pkgml.FlowRequest) pkgml.Prediction {
	cfg := b.Config()
	if cfg.Mode == pkgml.ModeOff {
		return pkgml.Prediction{
			StreamID:      req.StreamID,
			Status:        pkgml.StatusAbstain,
			AbstainReason: "ml_off",
			Window:        req.Window,
			PayloadPkts:   req.PayloadPkts,
		}
	}
	b.windowsSubmitted.Add(1)
	req.Priority = 1
	pred := b.executeRequest(req, cfg.RealtimeTimeout)
	b.recordPredictionStats(pred)
	return pred
}

// AddLocalBenignPrototype registers an endpoint hash as locally benign (On-Device Adaptation)
// and atomically persists it to cfg.PrototypeFile (when configured) so restarts and opengfw-ml stay in sync.
func (b *Bridge) AddLocalBenignPrototype(endpointHash uint64, note string) error {
	if endpointHash == 0 {
		return errors.New("endpoint hash must be non-zero")
	}

	b.protoPersistMu.Lock()
	defer b.protoPersistMu.Unlock()

	b.protoMu.Lock()
	_, existed := b.prototypes[endpointHash]
	prevNote := b.prototypes[endpointHash]
	if !existed && len(b.prototypes) >= 256 {
		b.protoMu.Unlock()
		return errors.New("local benign prototype limit reached (max 256)")
	}
	b.prototypes[endpointHash] = note
	snapshot := make(map[uint64]string, len(b.prototypes))
	for k, v := range b.prototypes {
		snapshot[k] = v
	}
	b.protoMu.Unlock()

	path := b.Config().PrototypeFile
	if path == "" {
		return nil
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		b.rollbackPrototype(endpointHash, existed, prevNote)
		return fmt.Errorf("create prototype dir: %w", err)
	}
	var sb strings.Builder
	sb.WriteString("# OpenGFW local benign endpoint prototypes (read by opengfwd and opengfw-ml)\n")
	keys := make([]uint64, 0, len(snapshot))
	for k := range snapshot {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	for _, k := range keys {
		cleanNote := strings.ReplaceAll(strings.ReplaceAll(snapshot[k], "\n", " "), "\r", " ")
		fmt.Fprintf(&sb, "0x%x # %s\n", k, cleanNote)
	}
	tmpFile, err := os.CreateTemp(dir, ".ml_local_benign.*.tmp")
	if err != nil {
		b.rollbackPrototype(endpointHash, existed, prevNote)
		return fmt.Errorf("create temp prototype file: %w", err)
	}
	tmpPath := tmpFile.Name()
	if _, err := tmpFile.WriteString(sb.String()); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		b.rollbackPrototype(endpointHash, existed, prevNote)
		return fmt.Errorf("write temp prototype file: %w", err)
	}
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		b.rollbackPrototype(endpointHash, existed, prevNote)
		return fmt.Errorf("chmod temp prototype file: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		b.rollbackPrototype(endpointHash, existed, prevNote)
		return fmt.Errorf("sync temp prototype file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		b.rollbackPrototype(endpointHash, existed, prevNote)
		return fmt.Errorf("close temp prototype file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		b.rollbackPrototype(endpointHash, existed, prevNote)
		return fmt.Errorf("replace prototype file: %w", err)
	}
	return nil
}

func (b *Bridge) rollbackPrototype(endpointHash uint64, existed bool, prevNote string) {
	b.protoMu.Lock()
	if existed {
		b.prototypes[endpointHash] = prevNote
	} else {
		delete(b.prototypes, endpointHash)
	}
	b.protoMu.Unlock()
}

// IsLocalBenignPrototype reports whether endpointHash was marked benign locally by the admin.
func (b *Bridge) IsLocalBenignPrototype(endpointHash uint64) bool {
	b.protoMu.RLock()
	_, ok := b.prototypes[endpointHash]
	b.protoMu.RUnlock()
	return ok
}

// RecordEarlyRelease increments telemetry for the Shadow early-release holdout experiment.
func (b *Bridge) RecordEarlyRelease(isHoldout bool) {
	if isHoldout {
		b.holdoutProbedFlows.Add(1)
	} else {
		b.earlyReleasedFlows.Add(1)
	}
}

// RecordHoldoutLateFlip records when a 5% Shadow holdout flow flipped to proxy after early-release time.
func (b *Bridge) RecordHoldoutLateFlip() {
	b.holdoutLateFlips.Add(1)
}

// Telemetry returns a full IPQ9570 operational & benchmark snapshot.
func (b *Bridge) Telemetry() pkgml.TelemetrySnapshot {
	cfg := b.Config()
	sub := b.windowsSubmitted.Load()
	drop := b.windowsDropped.Load()
	dropRate := 0.0
	if sub > 0 {
		dropRate = float64(drop) / float64(sub)
	}
	mv, _ := b.modelVersion.Load().(string)
	bn, _ := b.backendName.Load().(string)
	dr, _ := b.degradedReason.Load().(string)
	degraded := b.degradedFlag.Load()
	sidecarConn := b.sidecarOK.Load()
	if cfg.Mode == pkgml.ModeOff {
		bn = "disabled"
		degraded = false
		dr = ""
	}
	bsha, _ := b.bundleSHA256.Load().(string)
	actualTier, _ := b.observedTier.Load().(pkgml.Tier)
	if actualTier == "" {
		actualTier = pkgml.TierM1
	}
	b.protoMu.RLock()
	protoCnt := len(b.prototypes)
	b.protoMu.RUnlock()

	p50B, p95B, p99B, p50L, p99L := b.computeQuantiles()
	return pkgml.TelemetrySnapshot{
		Mode:                        cfg.Mode,
		Shadow:                      cfg.Shadow,
		RequestedTier:               cfg.ActiveTier.Normalize(),
		ActiveTier:                  actualTier,
		EscalatePolicy:              cfg.EscalatePolicy,
		BlockScope:                  cfg.BlockScope,
		SidecarConnected:            sidecarConn,
		Backend:                     bn,
		Degraded:                    degraded,
		DegradedReason:              dr,
		BundleSHA256:                bsha,
		ModelVersion:                mv,
		SchemaHash:                  fmt.Sprintf("0x%016x", pkgml.ComputeSchemaHash()),
		ExtractorVersion:            pkgml.FeatureExtractorVersion,
		ExtractorFingerprint:        fmt.Sprintf("0x%016x", pkgml.ComputeExtractorFingerprint()),
		WindowsSubmitted:            sub,
		WindowsCompleted:            b.windowsCompleted.Load(),
		WindowsDropped:              drop,
		WindowDropRate:              dropRate,
		RealtimeTimeouts:            b.realtimeTimeouts.Load(),
		M2Escalations:               b.m2Escalations.Load(),
		ClassifiedCount:             b.classifiedCount.Load(),
		AbstainCount:                b.abstainCount.Load(),
		NovelCount:                  b.novelCount.Load(),
		EarlyReleasedFlows:          b.earlyReleasedFlows.Load(),
		HoldoutProbedFlows:          b.holdoutProbedFlows.Load(),
		HoldoutLateFlips:            b.holdoutLateFlips.Load(),
		ShadowBlastRadiusEvents:     b.shadowBlastEvents.Load(),
		ShadowBlastRadiusMaxFlows:   b.shadowBlastMaxFlows.Load(),
		ShadowBlastRadiusTotalFlows: b.shadowBlastTotalFlows.Load(),
		BytesBeforeVerdictP50:       p50B,
		BytesBeforeVerdictP95:       p95B,
		BytesBeforeVerdictP99:       p99B,
		InferenceLatencyP50US:       p50L,
		InferenceLatencyP99US:       p99L,
		LocalBenignPrototypes:       protoCnt,
	}
}

func (b *Bridge) executeRequest(req pkgml.FlowRequest, timeout time.Duration) pkgml.Prediction {
	start := time.Now()
	cfg := b.Config()

	// Local benign prototype adaptation overrides OSR/proxy false positives immediately!
	if b.IsLocalBenignPrototype(req.EndpointHash) {
		fam := pkgml.FamilyBenignWebTLS
		if req.Proto == 17 {
			fam = pkgml.FamilyBenignWebQUIC
		}
		return pkgml.Prediction{
			StreamID:           req.StreamID,
			Status:             pkgml.StatusClassified,
			Family:             fam,
			FamilyName:         fam.String(),
			Prob:               0.99,
			Margin:             0.98,
			Window:             req.Window,
			PayloadPkts:        req.PayloadPkts,
			BytesBeforeVerdict: req.BytesForwarded,
			ActiveTier:         pkgml.TierM1,
			HoldoutProbe:       (req.Flags & 1) != 0,
			TopFeatures:        "local_benign_prototype:+1.00",
			ModelVersion:       "local-prototype",
			InferenceUS:        uint32(time.Since(start).Microseconds()),
		}
	}

	// Attempt C++20 opengfw-ml sidecar over binary Unix socket when configured (with fail-open circuit breaker).
	if cfg.SidecarSocket != "" {
		coolUntil := b.sidecarCoolNS.Load()
		if coolUntil == 0 || start.UnixNano() >= coolUntil {
			if pred, err := b.callSidecar(cfg.SidecarSocket, req, timeout); err == nil {
				b.sidecarOK.Store(true)
				b.sidecarFails.Store(0)
				b.sidecarCoolNS.Store(0)
				if pred.ActiveTier != "" {
					b.observedTier.Store(pred.ActiveTier.Normalize())
				}
				if pred.ModelVersion != "" {
					b.modelVersion.Store(pred.ModelVersion)
				}
				if b.updateBackendState(pred.BackendFlags, pred.AbstainReason) {
					pred.Degraded = true
					pred.BackendFlags |= (1 << 4)
				}
				pred.PayloadPkts = req.PayloadPkts
				pred.BytesBeforeVerdict = req.BytesForwarded
				pred.HoldoutProbe = (req.Flags & 1) != 0
				return b.applyAbstainAndOSRGuards(pred, cfg)
			} else {
				// Isolate tight realtime deadline timeouts (e.g. 8ms M2 spike) from the global
				// sidecar connectivity circuit breaker so healthy 250ms streaming workers are NOT
				// tripped into heuristic fallback mode!
				if req.Priority == 1 && (errors.Is(err, context.DeadlineExceeded) || isNetTimeout(err)) {
					b.realtimeTimeouts.Add(1)
					return pkgml.Prediction{
						StreamID:           req.StreamID,
						Status:             pkgml.StatusAbstain,
						Family:             pkgml.FamilyUnknown,
						FamilyName:         pkgml.FamilyUnknown.String(),
						AbstainReason:      "timeout",
						Window:             req.Window,
						PayloadPkts:        req.PayloadPkts,
						BytesBeforeVerdict: req.BytesForwarded,
						ActiveTier:         pkgml.TierM1,
						HoldoutProbe:       (req.Flags & 1) != 0,
						Degraded:           true,
						BackendFlags:       1 << 4,
						InferenceUS:        uint32(time.Since(start).Microseconds()),
					}
				}
				b.sidecarOK.Store(false)
				b.observedTier.Store(pkgml.TierM1)
				b.backendName.Store("builtin-fallback")
				b.degradedFlag.Store(true)
				b.degradedReason.Store("sidecar_unreachable")
				if b.sidecarFails.Add(1) >= 5 || coolUntil != 0 {
					b.sidecarCoolNS.Store(time.Now().Add(2 * time.Second).UnixNano())
					b.sidecarFails.Store(0)
				}
			}
		}
	}

	// Fail-Open built-in lightweight M1 fallback scorer (pure recognition + explicit abstain).
	// Always marked Degraded=true so heuristic fallback results default to audit-only and
	// NEVER silently trigger automatic production blocking when the verified sidecar is down!
	pred := evaluateBuiltinM1(req)
	pred.Degraded = true
	pred.BackendFlags |= (1 << 4)
	pred.InferenceUS = uint32(time.Since(start).Microseconds())
	return b.applyAbstainAndOSRGuards(pred, cfg)
}

func (b *Bridge) callSidecar(sockPath string, req pkgml.FlowRequest, timeout time.Duration) (pkgml.Prediction, error) {
	if timeout <= 0 {
		timeout = 8 * time.Millisecond
	}
	deadline := time.Now().Add(timeout)
	dialer := net.Dialer{Deadline: deadline}
	conn, err := dialer.Dial("unix", sockPath)
	if err != nil {
		return pkgml.Prediction{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline)

	var wireReq [pkgml.RequestWireSize]byte
	buf, err := req.Encode(wireReq[:])
	if err != nil {
		return pkgml.Prediction{}, err
	}
	if _, err := conn.Write(buf); err != nil {
		return pkgml.Prediction{}, err
	}
	var wireResp [pkgml.ResponseWireSize]byte
	if _, err := io.ReadFull(conn, wireResp[:]); err != nil {
		return pkgml.Prediction{}, err
	}
	pred, err := pkgml.DecodeResponse(wireResp[:], req.Proto)
	if err != nil {
		return pkgml.Prediction{}, err
	}
	if pred.StreamID != req.StreamID {
		return pkgml.Prediction{}, fmt.Errorf("ml sidecar stream_id mismatch: got %d want %d", pred.StreamID, req.StreamID)
	}
	return pred, nil
}

// applyAbstainAndOSRGuards enforces the architectural contract:
//  1. Open-set anomaly (OSRDistance >= OSRThreshold) -> StatusNovel (Audit-Only!)
//  2. Insufficient calibrated probability or top1-top2 margin -> StatusAbstain!
func (b *Bridge) applyAbstainAndOSRGuards(pred pkgml.Prediction, cfg config.MLConfig) pkgml.Prediction {
	if pred.FamilyName == "" {
		pred.FamilyName = pred.Family.String()
	}
	if isNonFinite32(pred.Prob) || isNonFinite32(pred.Top2Prob) || isNonFinite32(pred.Margin) {
		pred.Prob = 0
		pred.Top2Prob = 0
		pred.Margin = 0
		pred.Status = pkgml.StatusAbstain
		pred.Family = pkgml.FamilyUnknown
		pred.FamilyName = pkgml.FamilyUnknown.String()
		pred.AbstainReason = "invalid_float"
		return pred
	}
	if isNonFinite32(pred.OSRDistance) {
		pred.OSRDistance = 0
	}
	// Only promote to StatusNovel when the sidecar actually ran a neural embedding tier (>=M2)
	// backed by loaded OSR centroids (BackendFlags bit 3) and probability fell below MinProb.
	// M1-only / uncalibrated fallback predictions must remain StatusAbstain, never false-novel.
	hasOSR := (pred.BackendFlags & (1 << 3)) != 0
	canPromoteOSR := hasOSR && pred.ActiveTier != pkgml.TierM1 && pred.OSRDistance > 0 && pred.OSRDistance >= float32(cfg.OSRThreshold)
	if pred.Status == pkgml.StatusNovel || (canPromoteOSR && pred.Prob < float32(cfg.MinProb) && pred.Status != pkgml.StatusClassified) {
		pred.Status = pkgml.StatusNovel
		pred.Family = pkgml.FamilyUnknown
		pred.FamilyName = pkgml.FamilyUnknown.String()
		pred.Top2Family = pkgml.FamilyUnknown
		if pred.AbstainReason == "" {
			pred.AbstainReason = "osr_distance_exceeded"
		}
		return pred
	}
	if pred.Status == pkgml.StatusClassified {
		if pred.Prob < float32(cfg.MinProb) {
			if canPromoteOSR {
				pred.Status = pkgml.StatusNovel
				pred.AbstainReason = "osr_distance_exceeded"
			} else {
				pred.Status = pkgml.StatusAbstain
				pred.AbstainReason = "low_prob"
			}
			pred.Family = pkgml.FamilyUnknown
			pred.FamilyName = pkgml.FamilyUnknown.String()
			pred.Top2Family = pkgml.FamilyUnknown
			return pred
		}
		if pred.Margin < float32(cfg.MinMargin) {
			pred.Status = pkgml.StatusAbstain
			pred.AbstainReason = "low_margin"
			pred.Family = pkgml.FamilyUnknown
			pred.FamilyName = pkgml.FamilyUnknown.String()
			pred.Top2Family = pkgml.FamilyUnknown
			return pred
		}
	}
	if pred.Status == pkgml.StatusAbstain {
		pred.Family = pkgml.FamilyUnknown
		pred.FamilyName = pkgml.FamilyUnknown.String()
		pred.Top2Family = pkgml.FamilyUnknown
	}
	return pred
}

// evaluateBuiltinM1 is a deterministic M1 tabular baseline scorer used when the C++20 sidecar
// is not running. It combines cross-layer RTT, bimodal XUDP/TLS framing, and the 12 cheap
// 5-minute endpoint aggregates while strictly respecting explicit Abstain and OSR Novelty.
func evaluateBuiltinM1(req pkgml.FlowRequest) pkgml.Prediction {
	f := req.TabFeats
	pred := pkgml.Prediction{
		StreamID:           req.StreamID,
		Status:             pkgml.StatusAbstain,
		Family:             pkgml.FamilyUnknown,
		FamilyName:         pkgml.FamilyUnknown.String(),
		AbstainReason:      "insufficient_evidence",
		Window:             req.Window,
		PayloadPkts:        req.PayloadPkts,
		BytesBeforeVerdict: req.BytesForwarded,
		ActiveTier:         pkgml.TierM1,
		HoldoutProbe:       (req.Flags & 1) != 0,
		ModalityWeights:    [4]float32{0, 0, 1.0, 0},
		ModelVersion:       "builtin-m1-fallback",
	}
	if req.Proto == 6 {
		// TCP M1 baseline signals:
		sniCode := f[48]      // 0=consistent, 2=bare_ip, 3=mismatch
		isCDN := f[49] > 0.5
		hasPSK := f[44] > 0.5
		certBytes := f[45]
		ratioAT := f[4]       // A_RTT / T_RTT (NDSS'25)
		deltaCross := f[5]    // A_RTT - T_RTT (ms)
		bimodal := f[25]      // XUDP small+MTU bimodal score
		duplexPairs := f[58]  // cheap 5m paired upload/download XHTTP
		epConns := f[52]
		ent := f[31]
		isTLS := f[36] > 0.5

		// Do NOT blindly exempt GREASE ECH (0xfe0d) when SNI mismatches; only trust CDN + DNS-consistent SNI!
		if isCDN && sniCode == 0 {
			pred.Status = pkgml.StatusClassified
			pred.Family = pkgml.FamilyBenignWebTLS
			pred.FamilyName = pred.Family.String()
			pred.Prob = 0.96
			pred.Top2Family = pkgml.FamilyBenignBulk
			pred.Top2Prob = 0.02
			pred.Margin = 0.94
			pred.AbstainReason = ""
			pred.TopFeatures = "is_known_cdn:+1.80,sni_consistency_code:+1.20"
			return pred
		}

		// Forged small TLS 1.3 cert flight + non-PSK + mismatch/bare-IP SNI -> proxy_vless_reality
		if !hasPSK && !isNaN32(certBytes) && certBytes >= 180 && certBytes <= 820 && sniCode >= 2 {
			pred.Status = pkgml.StatusClassified
			pred.Family = pkgml.FamilyProxyVLESSReality
			pred.FamilyName = pred.Family.String()
			pred.Prob = 0.96
			pred.Top2Family = pkgml.FamilyBenignWebTLS
			pred.Top2Prob = 0.03
			pred.Margin = 0.93
			pred.AbstainReason = ""
			pred.TopFeatures = "server_cert_flight_bytes:+2.40,sni_consistency_code:+1.85"
			return pred
		}

		// Strong cross-layer RTT spike + bimodal XUDP record cluster -> proxy_vless_xudp
		if !isNaN32(ratioAT) && ratioAT >= 2.2 && !isNaN32(deltaCross) && deltaCross >= 25 && bimodal >= 0.45 && !isCDN {
			pred.Status = pkgml.StatusClassified
			pred.Family = pkgml.FamilyProxyVLESSXUDP
			pred.FamilyName = pred.Family.String()
			pred.Prob = 0.94
			pred.Top2Family = pkgml.FamilyProxyVLESSVision
			pred.Top2Prob = 0.04
			pred.Margin = 0.90
			pred.AbstainReason = ""
			pred.TopFeatures = "ratio_a_t:+2.10,delta_cross_ms:+1.75,bimodal_gap_score:+1.50"
			return pred
		}

		// Paired upload/download streams (cheap 5m endpoint stat) -> proxy_xhttp_naive
		if duplexPairs >= 1 && !isCDN && epConns >= 2 {
			pred.Status = pkgml.StatusClassified
			pred.Family = pkgml.FamilyProxyXHTTPNaive
			pred.FamilyName = pred.Family.String()
			pred.Prob = 0.93
			pred.Top2Family = pkgml.FamilyBenignWebTLS
			pred.Top2Prob = 0.05
			pred.Margin = 0.88
			pred.AbstainReason = ""
			pred.TopFeatures = "ep_duplex_asym_pairs_5m:+2.30,ep_conn_cnt_5m:+0.90"
			return pred
		}

		// High-entropy non-TLS stream with anomalous cross-layer RTT -> open-set novel (Audit-Only!)
		if !isTLS && !isNaN32(ent) && ent >= 7.2 && !isNaN32(deltaCross) && deltaCross >= 40 {
			pred.Status = pkgml.StatusNovel
			pred.Family = pkgml.FamilyUnknown
			pred.FamilyName = pred.Family.String()
			pred.Prob = 0.72
			pred.OSRDistance = 0.84
			pred.AbstainReason = ""
			pred.TopFeatures = "shannon_entropy:+1.90,delta_cross_ms:+1.60"
			return pred
		}
		return pred
	}

	// UDP M1 baseline signals:
	entMean := f[22]
	largeMTU := f[20]
	distPorts := f[42]
	quicDatagram := f[32] > 0.5
	quicNonH3 := f[35] > 0.5
	sniCode := f[36]
	mod16 := f[28]

	if quicDatagram && (quicNonH3 || sniCode >= 2) {
		pred.Status = pkgml.StatusClassified
		pred.Family = pkgml.FamilyProxyHysteria2
		pred.FamilyName = pred.Family.String()
		pred.Prob = 0.95
		pred.Top2Family = pkgml.FamilyProxyTUICMasque
		pred.Top2Prob = 0.03
		pred.Margin = 0.92
		pred.AbstainReason = ""
		pred.TopFeatures = "quic_has_datagram:+2.20,sni_consistency_code:+1.70"
		return pred
	}
	if !isNaN32(mod16) && mod16 >= 0.95 && !isNaN32(entMean) && entMean >= 7.0 && f[39] != 1 && f[26] <= 0.15 {
		// Require low first-byte uniqueness (WireGuard Type 1/2/4 headers) so AES-padded UDP proxies
		// with random first bytes are NOT misclassified as enterprise WireGuard!
		// Recognized cleanly as VPN WireGuard (policy layer decides allow/route/block!).
		pred.Status = pkgml.StatusClassified
		pred.Family = pkgml.FamilyVPNWireGuard
		pred.FamilyName = pred.Family.String()
		pred.Prob = 0.93
		pred.Top2Family = pkgml.FamilyBenignGame
		pred.Top2Prob = 0.04
		pred.Margin = 0.89
		pred.AbstainReason = ""
		pred.TopFeatures = "payload_len_mod16_ratio:+2.10,shannon_entropy_mean:+1.20"
		return pred
	}
	if !isNaN32(entMean) && entMean >= 7.5 && largeMTU >= 0.6 && distPorts >= 4 {
		pred.Status = pkgml.StatusNovel
		pred.OSRDistance = 0.81
		pred.Prob = 0.74
		pred.AbstainReason = ""
		pred.TopFeatures = "ep_distinct_dst_ports_5m:+2.00,large_mtu_ratio:+1.50"
		return pred
	}
	return pred
}

func (b *Bridge) updateBackendState(flags uint8, abstainReason string) bool {
	hasLGB := (flags & (1 << 1)) != 0
	hasONNX := (flags & (1 << 2)) != 0
	degraded := (flags & (1 << 4)) != 0
	if abstainReason == "unverified_model_abstain" && !hasLGB && !hasONNX {
		b.backendName.Store("sidecar-abstain-only")
		b.degradedFlag.Store(true)
		b.degradedReason.Store("unverified_model_abstain")
		return true
	}
	switch {
	case hasLGB && hasONNX:
		b.backendName.Store("lightgbm+onnxruntime")
	case hasLGB:
		b.backendName.Store("lightgbm-only")
	case hasONNX:
		b.backendName.Store("onnxruntime-only")
	default:
		b.backendName.Store("sidecar-builtin-fallback")
		degraded = true
	}
	b.degradedFlag.Store(degraded)
	if degraded {
		if !hasLGB && !hasONNX {
			b.degradedReason.Store("sidecar_compiled_without_lgb_or_onnx")
		} else if !hasONNX {
			b.degradedReason.Store("onnx_model_not_loaded")
		} else {
			b.degradedReason.Store("sidecar_degraded")
		}
	} else {
		b.degradedReason.Store("")
	}
	return degraded
}

func (b *Bridge) recordPredictionStats(pred pkgml.Prediction) {
	b.windowsCompleted.Add(1)
	if pred.ActiveTier == pkgml.TierM2 || pred.ActiveTier == pkgml.TierM3 || pred.ActiveTier == pkgml.TierM4 {
		b.m2Escalations.Add(1)
	}
	switch pred.Status {
	case pkgml.StatusClassified:
		b.classifiedCount.Add(1)
	case pkgml.StatusNovel:
		b.novelCount.Add(1)
	default:
		b.abstainCount.Add(1)
	}
	b.statMu.Lock()
	b.bytesRing[b.bytesRingPos] = pred.BytesBeforeVerdict
	b.bytesRingPos = (b.bytesRingPos + 1) % quantileRingSize
	if b.bytesRingPos == 0 {
		b.bytesRingFull = true
	}
	b.latRingUS[b.latRingPos] = pred.InferenceUS
	b.latRingPos = (b.latRingPos + 1) % quantileRingSize
	if b.latRingPos == 0 {
		b.latRingFull = true
	}
	b.statMu.Unlock()
}

func (b *Bridge) computeQuantiles() (p50B, p95B, p99B uint64, p50L, p99L uint32) {
	b.statMu.Lock()
	bn := b.bytesRingPos
	if b.bytesRingFull {
		bn = quantileRingSize
	}
	bytesCopy := make([]uint64, bn)
	copy(bytesCopy, b.bytesRing[:bn])

	ln := b.latRingPos
	if b.latRingFull {
		ln = quantileRingSize
	}
	latCopy := make([]uint32, ln)
	copy(latCopy, b.latRingUS[:ln])
	b.statMu.Unlock()

	if len(bytesCopy) > 0 {
		sort.Slice(bytesCopy, func(i, j int) bool { return bytesCopy[i] < bytesCopy[j] })
		p50B = bytesCopy[(len(bytesCopy)-1)*50/100]
		p95B = bytesCopy[(len(bytesCopy)-1)*95/100]
		p99B = bytesCopy[(len(bytesCopy)-1)*99/100]
	}
	if len(latCopy) > 0 {
		sort.Slice(latCopy, func(i, j int) bool { return latCopy[i] < latCopy[j] })
		p50L = latCopy[(len(latCopy)-1)*50/100]
		p99L = latCopy[(len(latCopy)-1)*99/100]
	}
	return
}

func isNaN32(v float32) bool { return v != v }

func isNonFinite32(v float32) bool {
	return math.IsNaN(float64(v)) || math.IsInf(float64(v), 0)
}

func isNetTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// Global default bridge registry so Stage-2.5 mlscore analyzer stays cleanly decoupled from Context ABI.
var defaultBridge atomic.Pointer[Bridge]

// SetDefaultBridge installs the process-wide ML Bridge used by the mlscore analyzer.
func SetDefaultBridge(b *Bridge) {
	defaultBridge.Store(b)
}

// DefaultBridge returns the currently installed ML Bridge (may be nil when ML is disabled).
func DefaultBridge() *Bridge {
	return defaultBridge.Load()
}

// Ensure binary package is referenced for little-endian framing helpers.
var _ = binary.LittleEndian
