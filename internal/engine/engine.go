// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/classifier"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/dataplane"
	pkgaudit "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/audit"
	pkgintel "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/intel"
	pkgpolicy "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/policy"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
	pkgrouting "github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/routing"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// EventSink receives high-priority audit events asynchronously (e.g., Webhook/Syslog alerts).
type EventSink interface {
	Emit(ev pkgaudit.Event)
}

// Options wires decoupled subsystems into the DPI engine via dependency injection.
type Options struct {
	WorkersCfg config.WorkersConfig
	IO         dataplane.PacketIO
	Policy     pkgpolicy.Engine
	Classifier *classifier.Engine
	Intel      pkgintel.Hub
	Router     pkgrouting.PolicyRouter
	Audit      pkgaudit.Recorder
	Notifier   EventSink
	Logger     *slog.Logger
}

// Engine coordinates sharded flow-pinned DPI workers and the PacketIO callback.
type Engine struct {
	io      dataplane.PacketIO
	audit   pkgaudit.Recorder
	logger  *slog.Logger
	workers []*worker

	streamSeq atomic.Int64
}

// New constructs a multi-worker DPI engine with strict memory budgets.
func New(opts Options) (*Engine, error) {
	if opts.IO == nil {
		return nil, fmt.Errorf("engine: PacketIO is required")
	}
	if opts.Policy == nil {
		return nil, fmt.Errorf("engine: Policy engine is required")
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	numWorkers := opts.WorkersCfg.Count
	if numWorkers <= 0 {
		numWorkers = runtime.NumCPU()
		if numWorkers < 1 {
			numWorkers = 1
		}
	}

	e := &Engine{
		io:      opts.IO,
		audit:   opts.Audit,
		logger:  logger,
		workers: make([]*worker, numWorkers),
	}

	type kernelBlocker interface {
		BlockIPNow(net.IP, time.Duration)
	}
	var onBlockIP func(net.IP, time.Duration)
	if kb, ok := opts.IO.(kernelBlocker); ok {
		onBlockIP = kb.BlockIPNow
	}

	for i := 0; i < numWorkers; i++ {
		e.workers[i] = newWorker(workerOptions{
			id:         i,
			cfg:        opts.WorkersCfg,
			policy:     opts.Policy,
			classifier: opts.Classifier,
			intel:      opts.Intel,
			router:     opts.Router,
			audit:      opts.Audit,
			notifier:   opts.Notifier,
			onBlockIP:  onBlockIP,
			logger:     logger,
			nextStream: func() int64 { return e.streamSeq.Add(1) },
		})
	}
	return e, nil
}

// UpdatePolicy hot-swaps the active policy ruleset across all workers lock-free.
func (e *Engine) UpdatePolicy(p pkgpolicy.Engine) {
	for _, w := range e.workers {
		w.setPolicy(p)
	}
}

// UpdateClassifier hot-swaps the active Layer-2 traffic classifier across all workers lock-free.
func (e *Engine) UpdateClassifier(c *classifier.Engine) {
	if c == nil {
		c = classifier.DefaultEngine()
	}
	for _, w := range e.workers {
		w.setClassifier(c)
	}
}

// Run starts all workers and processes packets until ctx is cancelled or a fatal IO error occurs.
func (e *Engine) Run(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() {
		cancel()
		wg.Wait()
	}()

	for _, w := range e.workers {
		w := w
		wg.Add(1)
		go func() {
			defer wg.Done()
			w.run(runCtx)
		}()
	}

	errCh := make(chan error, 1)
	if err := e.io.Register(runCtx, func(pkt protocol.Packet, err error) bool {
		if err != nil {
			select {
			case errCh <- err:
			default:
			}
			return false
		}
		return e.dispatch(runCtx, pkt)
	}); err != nil {
		return err
	}

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		return nil
	}
}

func (e *Engine) dispatch(ctx context.Context, pkt protocol.Packet) bool {
	if e.audit != nil {
		e.audit.IncPacket()
	}
	raw := pkt.Data()
	if len(raw) < 20 {
		_ = e.io.SetVerdict(pkt, protocol.VerdictDecision{Verdict: protocol.VerdictAcceptStream})
		return true
	}

	var layerType gopacket.LayerType
	switch raw[0] >> 4 {
	case 4:
		layerType = layers.LayerTypeIPv4
	case 6:
		layerType = layers.LayerTypeIPv6
	default:
		_ = e.io.SetVerdict(pkt, protocol.VerdictDecision{Verdict: protocol.VerdictAcceptStream})
		return true
	}

	gp := gopacket.NewPacket(raw, layerType, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
	idx := int(pkt.StreamID() % uint32(len(e.workers)))
	wp := &workerPacket{
		streamID: pkt.StreamID(),
		packet:   gp,
		setVerdict: func(dec protocol.VerdictDecision) error {
			return e.io.SetVerdict(pkt, dec)
		},
	}

	// Non-blocking fallback under extreme burst saturation: fail open rather than deadlock NFQUEUE.
	select {
	case e.workers[idx].ch <- wp:
	case <-ctx.Done():
		_ = e.io.SetVerdict(pkt, protocol.VerdictDecision{Verdict: protocol.VerdictAccept})
		return false
	default:
		_ = e.io.SetVerdict(pkt, protocol.VerdictDecision{Verdict: protocol.VerdictAccept})
	}
	return true
}
