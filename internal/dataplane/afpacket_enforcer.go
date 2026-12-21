// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package dataplane

import (
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

// nftSetOperator abstracts Linux nf_tables Netlink / nft CLI set element mutations so
// AF_PACKET enforcement scope and fallback behavior can be verified cross-platform.
type nftSetOperator interface {
	MutateElement(setName string, keyBytes []byte, cliElem string, ttl time.Duration, add bool) error
}

type blockedFlowRecord struct {
	setName         string
	keyBytes        []byte
	cliDelete       string
	remoteKey       string
	refreshAt       time.Time
	kernelExpiresAt time.Time
}

// afFlowEnforcer enforces AF_PACKET verdicts strictly within the requested scope:
//   - Single-flow drops (VerdictDropStream / BlockFlow5Tuple) ONLY write 5-tuple entries
//     to blocked_flow_v4/v6 and NEVER widen to client-dst pair or global destination IP.
//   - Single-packet drops (VerdictDrop) and inline rewrites (VerdictAcceptModify) return
//     ErrUnsupportedEnforcementScope because copy-only AF_PACKET cannot drop/modify one packet.
//   - Explicit IP blocks (BlockIP) ONLY run when explicitly requested (e.g. manual blocklist
//     or opt-in IP scope), never as a fallback from a failed 5-tuple write.
type afFlowEnforcer struct {
	useNFT    bool
	rst       bool
	localNets []*net.IPNet
	op        nftSetOperator
	logger    *slog.Logger

	// opMu serializes element additions (RLock) against FlushAll / UnblockIP (Lock) so
	// no concurrent kernel MutateElement can land after a flush or unblock completes.
	opMu           sync.RWMutex
	mu             sync.Mutex
	rulesInstalled atomic.Bool
	blockedIPs     map[string]time.Time
	blockedFlows   map[CanonicalFlowKey]blockedFlowRecord
	flowsByRemote  map[string]map[CanonicalFlowKey]struct{}
	rerouteSeen    map[CanonicalFlowKey]time.Time
	onBlock        func(net.IP, time.Duration)
}

func newAFFlowEnforcer(useNFT, rst bool, localNets []*net.IPNet, op nftSetOperator, logger *slog.Logger) *afFlowEnforcer {
	if logger == nil {
		logger = slog.Default()
	}
	return &afFlowEnforcer{
		useNFT:        useNFT,
		rst:           rst,
		localNets:     localNets,
		op:            op,
		logger:        logger,
		blockedIPs:    make(map[string]time.Time, 256),
		blockedFlows:  make(map[CanonicalFlowKey]blockedFlowRecord, 512),
		flowsByRemote: make(map[string]map[CanonicalFlowKey]struct{}, 256),
		rerouteSeen:   make(map[CanonicalFlowKey]time.Time, 64),
	}
}

func (e *afFlowEnforcer) SetRulesInstalled(installed bool) {
	e.rulesInstalled.Store(installed)
}

func (e *afFlowEnforcer) RulesInstalled() bool {
	return e.rulesInstalled.Load()
}

func (e *afFlowEnforcer) SetBlockNotifier(fn func(net.IP, time.Duration)) {
	e.mu.Lock()
	e.onBlock = fn
	e.mu.Unlock()
}

func (e *afFlowEnforcer) Capabilities() Capabilities {
	ready := e.useNFT && e.RulesInstalled()
	return Capabilities{
		InlinePacketDrop:   false,
		InlinePacketModify: false,
		Flow5TupleBlock:    ready,
		StreamConntrack:    false,
		RoutePacketMark:    false,
		RouteStreamReset:   ready && e.rst,
		GlobalIPBlock:      ready,
	}
}

func (e *afFlowEnforcer) isLocalClientIP(ip net.IP) bool {
	if IsPrivateOrSpecialIP(ip) {
		return true
	}
	for _, n := range e.localNets {
		if n != nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

func (e *afFlowEnforcer) normalizeFlowDirection(srcIP, dstIP net.IP, srcPort, dstPort uint16) (clientIP, remoteIP net.IP, clientPort, remotePort uint16) {
	if !e.isLocalClientIP(srcIP) && e.isLocalClientIP(dstIP) {
		return dstIP, srcIP, dstPort, srcPort
	}
	return srcIP, dstIP, srcPort, dstPort
}

func protoNumberToNFT(proto uint8) (string, bool) {
	switch proto {
	case 6:
		return "tcp", true
	case 17:
		return "udp", true
	default:
		return "", false
	}
}

func transportProtoToIPProto(p protocol.TransportProto) (uint8, bool) {
	switch p {
	case protocol.ProtoTCP:
		return 6, true
	case protocol.ProtoUDP:
		return 17, true
	default:
		return 0, false
	}
}

// EnforceVerdict executes a packet/stream verdict strictly within AF_PACKET's declared capabilities.
func (e *afFlowEnforcer) EnforceVerdict(meta ParsedPacketMeta, dec protocol.VerdictDecision) error {
	switch dec.Verdict {
	case protocol.VerdictAccept, protocol.VerdictAcceptStream:
		return nil
	case protocol.VerdictAcceptModify, protocol.VerdictRoutePacket, protocol.VerdictDrop:
		// Copy-based AF_PACKET cannot drop a single packet, rewrite payload in-place, or
		// mark an individual packet inline without widening blast radius.
		return fmt.Errorf("%w: verdict=%d unsupported on afpacket", ErrUnsupportedEnforcementScope, dec.Verdict)
	case protocol.VerdictRouteStream:
		if dec.ResetTCP {
			if !e.rst || meta.Proto != 6 {
				return fmt.Errorf("%w: tcp reroute reset disabled or non-TCP flow", ErrUnsupportedEnforcementScope)
			}
			return e.EnforceRerouteReset(meta)
		}
		return nil
	case protocol.VerdictDropStream:
		if meta.NonFirstFrag {
			return fmt.Errorf("%w: non-first fragment lacks L4 ports for 5-tuple block", ErrUnsupportedEnforcementScope)
		}
		return e.BlockFlow5Tuple(meta.SrcIP, meta.DstIP, meta.Proto, meta.SrcPort, meta.DstPort, 10*time.Minute)
	default:
		return nil
	}
}

// EnforceRerouteReset inserts a short-lived 4-tuple TCP reset entry for a rerouted flow.
func (e *afFlowEnforcer) EnforceRerouteReset(meta ParsedPacketMeta) error {
	e.opMu.RLock()
	defer e.opMu.RUnlock()
	if !e.useNFT || !e.RulesInstalled() {
		return ErrEnforcerNotReady
	}
	if meta.Proto != 6 || meta.SrcPort == 0 || meta.DstPort == 0 {
		return fmt.Errorf("%w: tcp reroute reset requires non-zero TCP ports", ErrUnsupportedEnforcementScope)
	}
	clientIP, remoteIP, clientPort, remotePort := e.normalizeFlowDirection(meta.SrcIP, meta.DstIP, meta.SrcPort, meta.DstPort)
	keyBytes, isV6, ok := EncodeNFTRerouteTupleKey(clientIP, remoteIP, clientPort, remotePort)
	if !ok {
		return fmt.Errorf("%w: invalid 4-tuple for reroute reset", ErrUnsupportedEnforcementScope)
	}
	now := time.Now()
	fk, okKey := CanonicalFlowKeyFromEndpoints(clientIP, remoteIP, 6, clientPort, remotePort)
	if okKey {
		e.mu.Lock()
		if exp, seen := e.rerouteSeen[fk]; seen && now.Before(exp) {
			e.mu.Unlock()
			return nil
		}
		e.mu.Unlock()
	}
	setName := "reroute_rst_v4"
	if isV6 {
		setName = "reroute_rst_v6"
	}
	cliElem := fmt.Sprintf("{ %s . %s . %d . %d timeout 3s }", clientIP.String(), remoteIP.String(), clientPort, remotePort)
	if err := e.op.MutateElement(setName, keyBytes, cliElem, 3*time.Second, true); err != nil {
		return err
	}
	if okKey {
		e.mu.Lock()
		if len(e.rerouteSeen) >= 2048 {
			for k, exp := range e.rerouteSeen {
				if now.After(exp) {
					delete(e.rerouteSeen, k)
				}
			}
			if len(e.rerouteSeen) >= 2048 {
				clear(e.rerouteSeen)
			}
		}
		e.rerouteSeen[fk] = now.Add(2 * time.Second)
		e.mu.Unlock()
	}
	return nil
}

// BlockFlow5Tuple enforces a strict 5-tuple block in blocked_flow_v4/v6.
// If the backend cannot insert the 5-tuple element, it returns an error and NEVER
// falls back to blocking the client-destination pair or the destination IP.
func (e *afFlowEnforcer) BlockFlow5Tuple(srcIP, dstIP net.IP, proto uint8, srcPort, dstPort uint16, ttl time.Duration) error {
	e.opMu.RLock()
	defer e.opMu.RUnlock()
	if !e.useNFT || !e.RulesInstalled() {
		return ErrEnforcerNotReady
	}
	protoName, okProto := protoNumberToNFT(proto)
	if !okProto || srcPort == 0 || dstPort == 0 {
		return fmt.Errorf("%w: 5-tuple block requires TCP/UDP with non-zero ports", ErrUnsupportedEnforcementScope)
	}
	clientIP, remoteIP, clientPort, remotePort := e.normalizeFlowDirection(srcIP, dstIP, srcPort, dstPort)
	keyBytes, isV6, ok := EncodeNFTFlow5TupleKey(clientIP, remoteIP, proto, clientPort, remotePort)
	if !ok {
		return fmt.Errorf("%w: invalid 5-tuple endpoints", ErrUnsupportedEnforcementScope)
	}
	flowKey, okKey := CanonicalFlowKeyFromEndpoints(clientIP, remoteIP, proto, clientPort, remotePort)
	if !okKey {
		return fmt.Errorf("%w: invalid canonical 5-tuple", ErrUnsupportedEnforcementScope)
	}

	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	if ttl > 24*time.Hour {
		ttl = 24 * time.Hour
	}
	now := time.Now()

	e.mu.Lock()
	if rec, exists := e.blockedFlows[flowKey]; exists && now.Before(rec.refreshAt) {
		e.mu.Unlock()
		return nil
	}
	e.mu.Unlock()

	setName := "blocked_flow_v4"
	if isV6 {
		setName = "blocked_flow_v6"
	}
	secs := int(ttl.Seconds())
	if secs < 10 {
		secs = 10
	}
	cliAdd := fmt.Sprintf("{ %s . %s . %s . %d . %d timeout %ds }",
		clientIP.String(), remoteIP.String(), protoName, clientPort, remotePort, secs)
	cliDel := fmt.Sprintf("{ %s . %s . %s . %d . %d }",
		clientIP.String(), remoteIP.String(), protoName, clientPort, remotePort)

	if err := e.op.MutateElement(setName, keyBytes, cliAdd, ttl, true); err != nil {
		// Strict blast-radius invariant: NEVER widen to pair or destination IP on failure.
		e.logger.Warn("nft 5-tuple flow block failed; refusing to widen blast radius",
			slog.String("set", setName),
			slog.String("client", clientIP.String()),
			slog.String("remote", remoteIP.String()),
			slog.String("proto", protoName),
			slog.Int("sport", int(clientPort)),
			slog.Int("dport", int(remotePort)),
			slog.Any("err", err))
		return err
	}

	remStr := remoteIP.String()
	e.mu.Lock()
	evicted := e.pruneLocked(now)
	e.blockedFlows[flowKey] = blockedFlowRecord{
		setName:         setName,
		keyBytes:        keyBytes,
		cliDelete:       cliDel,
		remoteKey:       remStr,
		refreshAt:       now.Add(ttl / 2),
		kernelExpiresAt: now.Add(ttl),
	}
	if e.flowsByRemote[remStr] == nil {
		e.flowsByRemote[remStr] = make(map[CanonicalFlowKey]struct{}, 2)
	}
	e.flowsByRemote[remStr][flowKey] = struct{}{}
	e.mu.Unlock()
	for _, rec := range evicted {
		_ = e.op.MutateElement(rec.setName, rec.keyBytes, rec.cliDelete, 0, false)
	}
	return nil
}

// BlockIP explicitly adds a destination IP to blocked_v4/v6 (for manual blocklists or explicit IP scope).
func (e *afFlowEnforcer) BlockIP(ip net.IP, ttl time.Duration, notify, force bool) error {
	e.opMu.RLock()
	defer e.opMu.RUnlock()
	if ip == nil || e.isLocalClientIP(ip) {
		return fmt.Errorf("%w: refusing to globally block local/private/special IP", ErrUnsupportedEnforcementScope)
	}
	if !e.useNFT || !e.RulesInstalled() {
		return ErrEnforcerNotReady
	}
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	if ttl > 24*time.Hour {
		ttl = 24 * time.Hour
	}

	key := ip.String()
	now := time.Now()
	e.mu.Lock()
	if !force {
		if exp, ok := e.blockedIPs[key]; ok && now.Before(exp) {
			e.mu.Unlock()
			return nil
		}
	}
	cb := e.onBlock
	e.mu.Unlock()

	keyBytes, isV6 := EncodeNFTIPKey(ip)
	if len(keyBytes) == 0 {
		return fmt.Errorf("%w: invalid IP address", ErrUnsupportedEnforcementScope)
	}
	setName := "blocked_v4"
	if isV6 {
		setName = "blocked_v6"
	}
	secs := int(ttl.Seconds())
	if secs < 10 {
		secs = 10
	}
	cliElem := fmt.Sprintf("{ %s timeout %ds }", key, secs)
	if err := e.op.MutateElement(setName, keyBytes, cliElem, ttl, true); err != nil {
		return err
	}

	e.mu.Lock()
	evicted := e.pruneLocked(now)
	e.blockedIPs[key] = now.Add(ttl / 2)
	e.mu.Unlock()
	for _, rec := range evicted {
		_ = e.op.MutateElement(rec.setName, rec.keyBytes, rec.cliDelete, 0, false)
	}

	if notify && cb != nil {
		cb(ip, ttl)
	}
	return nil
}

// UnblockIP removes ip from blocked_v4/v6 and cleans up any active 5-tuple blocks referencing ip.
func (e *afFlowEnforcer) UnblockIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	e.opMu.Lock()
	defer e.opMu.Unlock()
	key := ip.String()
	e.mu.Lock()
	_, wasCached := e.blockedIPs[key]
	delete(e.blockedIPs, key)
	var flowRecs []blockedFlowRecord
	if fset := e.flowsByRemote[key]; len(fset) > 0 {
		flowRecs = make([]blockedFlowRecord, 0, len(fset))
		for fk := range fset {
			if rec, ok := e.blockedFlows[fk]; ok {
				flowRecs = append(flowRecs, rec)
				delete(e.blockedFlows, fk)
			}
		}
		delete(e.flowsByRemote, key)
	}
	installed := e.rulesInstalled.Load()
	e.mu.Unlock()

	removed := wasCached || len(flowRecs) > 0
	if !installed || !e.useNFT {
		return removed
	}
	if keyBytes, isV6 := EncodeNFTIPKey(ip); len(keyBytes) > 0 {
		setName := "blocked_v4"
		if isV6 {
			setName = "blocked_v6"
		}
		if err := e.op.MutateElement(setName, keyBytes, fmt.Sprintf("{ %s }", key), 0, false); err == nil {
			removed = true
		}
	}
	for _, rec := range flowRecs {
		if err := e.op.MutateElement(rec.setName, rec.keyBytes, rec.cliDelete, 0, false); err == nil {
			removed = true
		}
	}
	return removed
}

// FlushAll clears all tracked in-memory blocked IPs and 5-tuple flows (used when entering audit mode).
func (e *afFlowEnforcer) FlushAll() {
	e.opMu.Lock()
	defer e.opMu.Unlock()
	e.mu.Lock()
	clear(e.blockedIPs)
	clear(e.blockedFlows)
	clear(e.flowsByRemote)
	clear(e.rerouteSeen)
	e.mu.Unlock()
}

// FlushAllWithBarrier clears in-memory state and executes kernelFlush while holding opMu.Lock
// so no concurrent BlockFlow5Tuple/BlockIP/EnforceRerouteReset can race and re-insert elements.
func (e *afFlowEnforcer) FlushAllWithBarrier(kernelFlush func() error) error {
	e.opMu.Lock()
	defer e.opMu.Unlock()
	e.mu.Lock()
	clear(e.blockedIPs)
	clear(e.blockedFlows)
	clear(e.flowsByRemote)
	clear(e.rerouteSeen)
	e.mu.Unlock()
	if kernelFlush != nil {
		return kernelFlush()
	}
	return nil
}

func (e *afFlowEnforcer) pruneLocked(now time.Time) []blockedFlowRecord {
	var evicted []blockedFlowRecord
	if len(e.blockedIPs) >= 4096 {
		for k, exp := range e.blockedIPs {
			if now.After(exp) {
				delete(e.blockedIPs, k)
			}
		}
		if len(e.blockedIPs) >= 4096 {
			removed := 0
			for k := range e.blockedIPs {
				delete(e.blockedIPs, k)
				removed++
				if removed >= 512 {
					break
				}
			}
		}
	}
	if len(e.blockedFlows) >= 4096 {
		for fk, rec := range e.blockedFlows {
			if now.After(rec.kernelExpiresAt) {
				delete(e.blockedFlows, fk)
				if m := e.flowsByRemote[rec.remoteKey]; m != nil {
					delete(m, fk)
					if len(m) == 0 {
						delete(e.flowsByRemote, rec.remoteKey)
					}
				}
			}
		}
		if len(e.blockedFlows) >= 4096 {
			// Evict bounded batch and return records so kernel elements are deleted too.
			for fk, rec := range e.blockedFlows {
				delete(e.blockedFlows, fk)
				if m := e.flowsByRemote[rec.remoteKey]; m != nil {
					delete(m, fk)
					if len(m) == 0 {
						delete(e.flowsByRemote, rec.remoteKey)
					}
				}
				evicted = append(evicted, rec)
				if len(evicted) >= 512 {
					break
				}
			}
		}
	}
	return evicted
}
