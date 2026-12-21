// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//go:build linux

package dataplane

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
	"github.com/google/nftables"
	"golang.org/x/sys/unix"
)

var (
	_ PacketIO           = (*AFPacketIO)(nil)
	_ CapabilityProvider = (*AFPacketIO)(nil)
	_ FlowBlocker        = (*AFPacketIO)(nil)
	_ IPBlocker          = (*AFPacketIO)(nil)
	_ WhitelistMACSyncer = (*AFPacketIO)(nil)
)

type afPacket struct {
	meta        ParsedPacketMeta
	ts          time.Time
	data        []byte
	csumPartial bool
}

func (p *afPacket) StreamID() uint32         { return p.meta.StreamID }
func (p *afPacket) Data() []byte             { return p.data }
func (p *afPacket) Timestamp() time.Time     { return p.ts }
func (p *afPacket) ChecksumIncomplete() bool { return p.csumPartial }
func (p *afPacket) PacketMACs() ([6]byte, [6]byte, bool) {
	return p.meta.SrcMAC, p.meta.DstMAC, p.meta.HasMAC
}
func (p *afPacket) WithReassembledMeta(meta ParsedPacketMeta, data []byte) protocol.Packet {
	if !meta.HasMAC && p.meta.HasMAC {
		meta.SrcMAC = p.meta.SrcMAC
		meta.DstMAC = p.meta.DstMAC
		meta.HasMAC = true
	}
	return &afPacket{
		meta:        meta,
		ts:          p.ts,
		data:        data,
		csumPartial: p.csumPartial,
	}
}

// AFPacketIO is a zero-kmod Linux AF_PACKET + nftables fallback dataplane.
// It enables full 18-analyzer DPI, live audit, trend graphs, DNS-SNI intelligence,
// Multi-WAN PBR, and strict 5-tuple nftables drop/TCP-RST enforcement on OpenWrt routers
// whose custom kernels omit kmod-nfnetlink-queue / kmod-nft-queue.
type AFPacketIO struct {
	cfg             config.IOConfig
	logger          *slog.Logger
	useNFT          bool
	ifaces          []net.Interface
	ifaceRawIP      []bool
	localIPs        map[string]struct{}
	bypassNets      []*net.IPNet
	protectedDialer *net.Dialer

	nlMu    sync.Mutex
	nftConn *nftables.Conn

	enforcer *afFlowEnforcer

	mu         sync.Mutex
	fds        []int
	loopCancel context.CancelFunc
	wg         sync.WaitGroup

	// Fast-path accepted/finalized stream bypass cache keyed by exact canonical 5-tuple
	// (no 32-bit FNV collision risk).
	fastMu        sync.RWMutex
	fastSkipFlows map[CanonicalFlowKey]int64

	// Dual-stack Layer-2 MAC whitelist fast-bypass table (covers IPv4 + rotating SLAAC IPv6).
	wlMACMu sync.RWMutex
	wlMACs  map[[6]byte]struct{}
}

// SyncWhitelistMACs atomically updates the L2 Ethernet MAC fast-bypass table on AF_PACKET.
func (a *AFPacketIO) SyncWhitelistMACs(macs []string) error {
	next := make(map[[6]byte]struct{}, len(macs))
	for _, s := range sanitizeNFTMACList(macs) {
		if hw, err := net.ParseMAC(s); err == nil && len(hw) == 6 {
			var b [6]byte
			copy(b[:], hw)
			next[b] = struct{}{}
		}
	}
	a.wlMACMu.Lock()
	a.wlMACs = next
	a.wlMACMu.Unlock()
	return nil
}

func (a *AFPacketIO) isWhitelistedMAC(srcMAC, dstMAC [6]byte) bool {
	a.wlMACMu.RLock()
	if len(a.wlMACs) == 0 {
		a.wlMACMu.RUnlock()
		return false
	}
	_, sOK := a.wlMACs[srcMAC]
	_, dOK := a.wlMACs[dstMAC]
	a.wlMACMu.RUnlock()
	return sOK || dOK
}

// SetBlockNotifier registers a callback invoked whenever an explicit global IP block is inserted.
func (a *AFPacketIO) SetBlockNotifier(fn func(net.IP, time.Duration)) {
	a.enforcer.SetBlockNotifier(fn)
}

// Capabilities advertises AF_PACKET's exact enforcement capabilities without scope widening.
func (a *AFPacketIO) Capabilities() Capabilities {
	return a.enforcer.Capabilities()
}

// NewAFPacketIO creates a zero-kmod AF_PACKET capture backend bound to LAN bridge(s).
func NewAFPacketIO(cfg config.IOConfig, logger *slog.Logger) (*AFPacketIO, error) {
	if logger == nil {
		logger = slog.Default()
	}

	useNFT := true
	switch cfg.FirewallBackend {
	case "iptables":
		useNFT = false
	case "nftables":
		useNFT = true
	default:
		if _, err := exec.LookPath("nft"); err != nil {
			useNFT = false
		}
	}

	ifaces, err := resolveCaptureInterfaces(cfg.CaptureInterfaces)
	if err != nil {
		return nil, err
	}

	localIPs := make(map[string]struct{}, 8)
	var localNets []*net.IPNet
	for _, ifc := range ifaces {
		if addrs, err := ifc.Addrs(); err == nil {
			for _, a := range addrs {
				if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil {
					localIPs[ipNet.IP.String()] = struct{}{}
					// Record LAN CIDR (including IPv6 GUA /64 prefixes) so LAN clients
					// are never misclassified as remote destinations.
					if !ipNet.IP.IsLoopback() && !ipNet.IP.IsLinkLocalUnicast() {
						localNets = append(localNets, ipNet)
					}
				}
			}
		}
	}

	acceptMark := int(cfg.AcceptMark)
	dialer := &net.Dialer{
		Control: func(_, _ string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, acceptMark)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}

	var conn *nftables.Conn
	if useNFT {
		if c, err := nftables.New(); err == nil {
			conn = c
		}
	}

	ifaceRawIP := make([]bool, len(ifaces))
	for i, ifc := range ifaces {
		// L3 point-to-point interfaces (WireGuard, TUN, PPP/PPPoE L3) deliver raw IP packets without an Ethernet header.
		ifaceRawIP[i] = (ifc.Flags&net.FlagPointToPoint) != 0 || len(ifc.HardwareAddr) == 0
	}
	var bypassNets []*net.IPNet
	for _, cidr := range cfg.BypassSubnets {
		if _, ipNet, err := net.ParseCIDR(strings.TrimSpace(cidr)); err == nil && ipNet != nil {
			bypassNets = append(bypassNets, ipNet)
		}
	}

	io := &AFPacketIO{
		cfg:             cfg,
		logger:          logger,
		useNFT:          useNFT,
		ifaces:          ifaces,
		ifaceRawIP:      ifaceRawIP,
		localIPs:        localIPs,
		bypassNets:      bypassNets,
		protectedDialer: dialer,
		nftConn:         conn,
		fastSkipFlows:   make(map[CanonicalFlowKey]int64, 1024),
	}
	io.enforcer = newAFFlowEnforcer(useNFT, cfg.RST, localNets, io, logger)
	return io, nil
}

func resolveCaptureInterfaces(requested []string) ([]net.Interface, error) {
	if len(requested) > 0 {
		out := make([]net.Interface, 0, len(requested))
		for _, name := range requested {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			ifc, err := net.InterfaceByName(name)
			if err != nil {
				return nil, fmt.Errorf("afpacket capture interface %q: %w", name, err)
			}
			out = append(out, *ifc)
		}
		if len(out) > 0 {
			return out, nil
		}
	}
	// Default on OpenWrt: LAN bridge captures both client->WAN and WAN->client plus dnsmasq DNS.
	if br, err := net.InterfaceByName("br-lan"); err == nil && (br.Flags&net.FlagUp) != 0 {
		return []net.Interface{*br}, nil
	}
	all, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, ifc := range all {
		if (ifc.Flags&net.FlagUp) != 0 && (ifc.Flags&net.FlagLoopback) == 0 {
			return []net.Interface{ifc}, nil
		}
	}
	return nil, errors.New("afpacket: no active non-loopback network interface found")
}

func htons(v uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return binary.NativeEndian.Uint16(b[:])
}

func (a *AFPacketIO) BackendName() string {
	names := make([]string, 0, len(a.ifaces))
	for _, ifc := range a.ifaces {
		names = append(names, ifc.Name)
	}
	fw := "iptables(fw3)"
	if a.useNFT {
		fw = "nftables(fw4)"
	}
	return fmt.Sprintf("afpacket(%s)+%s", strings.Join(names, ","), fw)
}

func (a *AFPacketIO) Register(ctx context.Context, cb PacketCallback) error {
	a.mu.Lock()
	if a.cfg.ManageFirewall && !a.enforcer.RulesInstalled() && a.useNFT {
		if err := a.installNFTBlockEnforcer(); err != nil {
			a.logger.Warn("unable to install zero-kmod nft block enforcer; running passive audit", slog.Any("err", err))
		} else {
			a.enforcer.SetRulesInstalled(true)
		}
	}

	protoBE := htons(unix.ETH_P_ALL)
	opened := make([]int, 0, len(a.ifaces))
	auxEnabled := make([]bool, 0, len(a.ifaces))
	for i, ifc := range a.ifaces {
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(protoBE))
		if err != nil {
			for _, old := range opened {
				_ = unix.Close(old)
			}
			a.mu.Unlock()
			return fmt.Errorf("open AF_PACKET socket on %s: %w", ifc.Name, err)
		}
		if a.cfg.ReadBuffer > 0 {
			_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, a.cfg.ReadBuffer)
		}
		_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 250000})
		auxOK := unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_AUXDATA, 1) == nil
		// Attach Classic BPF filter in kernel for Ethernet interfaces only: accept IPv4 (0x0800),
		// IPv6 (0x86DD), 802.1Q/802.1ad/QinQ VLANs (0x8100/0x88A8/0x9100), and PPPoE Session (0x8864).
		// Skip Ethernet BPF filter on raw L3 interfaces (WireGuard, TUN, PPP).
		if !a.ifaceRawIP[i] {
			bpfProg := []unix.SockFilter{
				{Code: 0x28, Jt: 0, Jf: 0, K: 12},     // ldh [12] (EtherType)
				{Code: 0x15, Jt: 5, Jf: 0, K: 0x0800}, // jeq #0x0800 -> accept
				{Code: 0x15, Jt: 4, Jf: 0, K: 0x86DD}, // jeq #0x86DD -> accept
				{Code: 0x15, Jt: 3, Jf: 0, K: 0x8100}, // jeq #0x8100 -> accept
				{Code: 0x15, Jt: 2, Jf: 0, K: 0x88A8}, // jeq #0x88A8 -> accept
				{Code: 0x15, Jt: 1, Jf: 0, K: 0x9100}, // jeq #0x9100 -> accept
				{Code: 0x15, Jt: 0, Jf: 1, K: 0x8864}, // jeq #0x8864 (PPPoE Session) -> accept, else drop
				{Code: 0x06, Jt: 0, Jf: 0, K: 65535},  // ret #65535 (accept)
				{Code: 0x06, Jt: 0, Jf: 0, K: 0},      // ret #0 (drop)
			}
			_ = unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{
				Len:    uint16(len(bpfProg)),
				Filter: &bpfProg[0],
			})
		}
		sll := &unix.SockaddrLinklayer{
			Protocol: protoBE,
			Ifindex:  ifc.Index,
		}
		if err := unix.Bind(fd, sll); err != nil {
			_ = unix.Close(fd)
			for _, old := range opened {
				_ = unix.Close(old)
			}
			a.mu.Unlock()
			return fmt.Errorf("bind AF_PACKET socket to %s: %w", ifc.Name, err)
		}
		opened = append(opened, fd)
		auxEnabled = append(auxEnabled, auxOK)
	}
	loopCtx, loopCancel := context.WithCancel(ctx)
	a.fds = opened
	a.loopCancel = loopCancel
	a.mu.Unlock()

	for i, fd := range opened {
		fd := fd
		ifName := a.ifaces[i].Name
		rawIP := a.ifaceRawIP[i]
		auxOK := auxEnabled[i]
		a.wg.Add(1)
		go func() {
			defer a.wg.Done()
			a.readLoop(loopCtx, fd, ifName, rawIP, auxOK, cb)
		}()
	}
	return nil
}

func (a *AFPacketIO) isRouterMgmtPacket(m ParsedPacketMeta) bool {
	if m.Proto != 6 {
		return false
	}
	_, srcLocal := a.localIPs[m.SrcIP.String()]
	_, dstLocal := a.localIPs[m.DstIP.String()]
	if !srcLocal && !dstLocal {
		return false
	}
	// Skip router-local SSH/HTTP/HTTPS management sessions while keeping DNS (53) visible.
	return m.DstPort == 22 || m.SrcPort == 22 ||
		m.DstPort == 80 || m.SrcPort == 80 ||
		m.DstPort == 443 || m.SrcPort == 443
}

func (a *AFPacketIO) isFastSkipped(fk CanonicalFlowKey, nowSec int64) bool {
	a.fastMu.RLock()
	exp, ok := a.fastSkipFlows[fk]
	a.fastMu.RUnlock()
	return ok && nowSec < exp
}

func (a *AFPacketIO) markFastSkip(meta ParsedPacketMeta, ttlSec int64) {
	fk, ok := CanonicalFlowKeyFromEndpoints(meta.SrcIP, meta.DstIP, meta.Proto, meta.SrcPort, meta.DstPort)
	if !ok {
		return
	}
	nowSec := time.Now().Unix()
	exp := nowSec + ttlSec
	a.fastMu.Lock()
	if len(a.fastSkipFlows) >= 16384 {
		for k, v := range a.fastSkipFlows {
			if nowSec >= v {
				delete(a.fastSkipFlows, k)
			}
		}
		if len(a.fastSkipFlows) >= 16384 {
			dropped := 0
			for k := range a.fastSkipFlows {
				delete(a.fastSkipFlows, k)
				dropped++
				if dropped >= 2048 {
					break
				}
			}
		}
	}
	a.fastSkipFlows[fk] = exp
	a.fastMu.Unlock()
}

func (a *AFPacketIO) isBypassedSubnet(m ParsedPacketMeta) bool {
	if len(a.bypassNets) == 0 {
		return false
	}
	for _, n := range a.bypassNets {
		if n.Contains(m.SrcIP) || n.Contains(m.DstIP) {
			return true
		}
	}
	return false
}

func (a *AFPacketIO) readLoop(ctx context.Context, fd int, ifName string, rawIP bool, auxdataEnabled bool, cb PacketCallback) {
	defer func() {
		if r := recover(); r != nil {
			a.logger.Error("recovered panic in afpacket readLoop", slog.String("iface", ifName), slog.Any("panic", r))
		}
	}()
	buf := make([]byte, 65536)
	oob := make([]byte, 128)
	for {
		if ctx.Err() != nil {
			return
		}
		n, oobn, _, from, err := unix.Recvmsg(fd, buf, oob, 0)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EINTR) {
				continue
			}
			if ctx.Err() != nil || errors.Is(err, unix.EBADF) {
				return
			}
			a.logger.Warn("afpacket read error", slog.String("iface", ifName), slog.Any("err", err))
			continue
		}
		capTS := time.Now()
		csumPartial := false
		if auxdataEnabled && oobn > 0 {
			if cmsgs, parseErr := unix.ParseSocketControlMessage(oob[:oobn]); parseErr == nil {
				for _, cm := range cmsgs {
					if cm.Header.Level == unix.SOL_PACKET && cm.Header.Type == unix.PACKET_AUXDATA && len(cm.Data) >= 4 {
						tpStatus := binary.NativeEndian.Uint32(cm.Data[0:4])
						if (tpStatus & unix.TP_STATUS_CSUMNOTREADY) != 0 {
							csumPartial = true
						}
					}
				}
			}
		}
		if sll, ok := from.(*unix.SockaddrLinklayer); ok {
			if sll.Pkttype == unix.PACKET_BROADCAST || sll.Pkttype == unix.PACKET_MULTICAST {
				continue
			}
			// Fallback only when PACKET_AUXDATA sockopt is unavailable on legacy kernels.
			if !auxdataEnabled && sll.Pkttype == unix.PACKET_OUTGOING {
				csumPartial = true
			}
		}
		var (
			ipPayload      []byte
			srcMAC, dstMAC [6]byte
			hasMAC         bool
			ok             bool
		)
		if rawIP {
			ipPayload, ok = ParseRawIP(buf[:n])
		} else {
			ipPayload, srcMAC, dstMAC, hasMAC, ok = ParseEthernetToIPWithMAC(buf[:n])
		}
		if !ok {
			continue
		}
		meta, ok := ComputeCanonicalStreamID(ipPayload)
		if !ok {
			continue
		}
		if hasMAC {
			meta.SrcMAC = srcMAC
			meta.DstMAC = dstMAC
			meta.HasMAC = true
		}
		if a.isRouterMgmtPacket(meta) || a.isBypassedSubnet(meta) {
			continue
		}
		// Never fast-skip DNS (port 53), non-first fragments, or TCP SYN (new connection on reused 5-tuple).
		isDNS := meta.SrcPort == 53 || meta.DstPort == 53
		// Dual-stack Layer-2 MAC whitelist fast-bypass (covers both IPv4 & rotating SLAAC IPv6)
		// while still permitting port-53 DNS responses through DNSAnalyzer to keep DNS cache warm.
		if hasMAC && !isDNS && a.isWhitelistedMAC(srcMAC, dstMAC) {
			continue
		}
		isTCPSYN := false
		if meta.Proto == 6 && !meta.NonFirstFrag && len(ipPayload) >= meta.L4Offset+14 && (ipPayload[meta.L4Offset+13]&0x02) != 0 {
			isTCPSYN = true
		}
		if fk, okKey := CanonicalFlowKeyFromEndpoints(meta.SrcIP, meta.DstIP, meta.Proto, meta.SrcPort, meta.DstPort); okKey {
			if !isDNS && !isTCPSYN && !meta.NonFirstFrag && a.isFastSkipped(fk, capTS.Unix()) {
				continue
			}
			if isTCPSYN {
				a.fastMu.Lock()
				delete(a.fastSkipFlows, fk)
				a.fastMu.Unlock()
			}
		}
		pkt := &afPacket{
			meta:        meta,
			ts:          capTS,
			data:        ipPayload,
			csumPartial: csumPartial,
		}
		if !cb(pkt, nil) {
			return
		}
	}
}

// MutateElement implements nftSetOperator using Netlink fast-path with nft CLI fallback
// strictly targeting the SAME requested set (never changing set granularity).
func (a *AFPacketIO) MutateElement(setName string, keyBytes []byte, cliElem string, ttl time.Duration, add bool) error {
	if len(keyBytes) > 0 {
		if err := a.netlinkMutateSet(setName, keyBytes, ttl, add); err == nil {
			return nil
		}
	}
	action := "delete"
	if add {
		action = "add"
	}
	cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "nft", action, "element", "inet", nftBlockTableName, setName, cliElem).CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft %s element %s: %w (%s)", action, setName, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (a *AFPacketIO) netlinkMutateSet(setName string, keyBytes []byte, ttl time.Duration, add bool) error {
	a.nlMu.Lock()
	defer a.nlMu.Unlock()

	if a.nftConn == nil {
		c, err := nftables.New()
		if err != nil {
			return err
		}
		a.nftConn = c
	}
	tbl := &nftables.Table{Family: nftables.TableFamilyINet, Name: nftBlockTableName}
	set, err := a.nftConn.GetSetByName(tbl, setName)
	if err != nil {
		return err
	}
	elem := nftables.SetElement{Key: keyBytes}
	if add {
		elem.Timeout = ttl
		if err := a.nftConn.SetAddElements(set, []nftables.SetElement{elem}); err != nil {
			a.nftConn = nil
			return err
		}
	} else {
		if err := a.nftConn.SetDeleteElements(set, []nftables.SetElement{elem}); err != nil {
			a.nftConn = nil
			return err
		}
	}
	if err := a.nftConn.Flush(); err != nil {
		if !add && errors.Is(err, unix.ENOENT) {
			return nil
		}
		a.nftConn = nil
		return err
	}
	return nil
}

func (a *AFPacketIO) SetVerdict(pkt protocol.Packet, dec protocol.VerdictDecision) error {
	ap, ok := pkt.(*afPacket)
	if !ok {
		return nil
	}
	// Fast-path offload in AF_PACKET mode: once DPI finalizes an accepted stream,
	// skip userspace gopacket/reassembly for subsequent packets (never skip port 53 DNS).
	if dec.Verdict == protocol.VerdictAcceptStream {
		if ap.meta.SrcPort != 53 && ap.meta.DstPort != 53 {
			a.markFastSkip(ap.meta, 120)
		}
		return nil
	}
	err := a.enforcer.EnforceVerdict(ap.meta, dec)
	if err == nil {
		if dec.Verdict == protocol.VerdictDropStream {
			a.markFastSkip(ap.meta, 60)
		} else if dec.Verdict == protocol.VerdictRouteStream && !dec.ResetTCP && ap.meta.SrcPort != 53 && ap.meta.DstPort != 53 {
			a.markFastSkip(ap.meta, 120)
		}
	}
	return err
}

// BlockFlow5Tuple enforces an out-of-band strict 5-tuple block for async ML verdicts.
func (a *AFPacketIO) BlockFlow5Tuple(meta protocol.FlowMeta, ttl time.Duration) error {
	ipProto, ok := transportProtoToIPProto(meta.Proto)
	if !ok {
		return fmt.Errorf("%w: non-TCP/UDP flow %s", ErrUnsupportedEnforcementScope, meta.Proto)
	}
	err := a.enforcer.BlockFlow5Tuple(meta.SrcIP, meta.DstIP, ipProto, meta.SrcPort, meta.DstPort, ttl)
	if err == nil {
		a.markFastSkip(ParsedPacketMeta{
			SrcIP:   meta.SrcIP,
			DstIP:   meta.DstIP,
			SrcPort: meta.SrcPort,
			DstPort: meta.DstPort,
			Proto:   ipProto,
		}, 60)
	}
	return err
}

// BlockIPNowWithErr immediately enforces a manual/explicit IP blocklist entry in nftables.
func (a *AFPacketIO) BlockIPNowWithErr(ip net.IP, ttl time.Duration) error {
	return a.enforcer.BlockIP(ip, ttl, false, true)
}

// BlockIPNow immediately enforces a manual blocklist entry in the nftables set.
func (a *AFPacketIO) BlockIPNow(ip net.IP, ttl time.Duration) {
	if err := a.BlockIPNowWithErr(ip, ttl); err != nil {
		a.logger.Debug("nft explicit IP block skipped", slog.String("ip", fmt.Sprint(ip)), slog.Any("err", err))
	}
}

// UnblockIPNow immediately removes an IP from both global and 5-tuple nftables sets.
func (a *AFPacketIO) UnblockIPNow(ip net.IP) bool {
	return a.enforcer.UnblockIP(ip)
}

// FlushForAudit synchronously clears all OpenGFW-owned nftables block/reset sets and
// userspace fast-skip caches when switching into strict non-interfering audit mode.
func (a *AFPacketIO) FlushForAudit() error {
	a.fastMu.Lock()
	clear(a.fastSkipFlows)
	a.fastMu.Unlock()

	return a.enforcer.FlushAllWithBarrier(func() error {
		if !a.useNFT || !a.enforcer.RulesInstalled() {
			return nil
		}
		var errs []string
		for _, setName := range []string{
			"blocked_v4", "blocked_v6",
			"blocked_flow_v4", "blocked_flow_v6",
			"reroute_rst_v4", "reroute_rst_v6",
		} {
			cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			cmd := exec.CommandContext(cctx, "nft", "flush", "set", "inet", nftBlockTableName, setName)
			out, err := cmd.CombinedOutput()
			cancel()
			if err != nil {
				msg := strings.TrimSpace(string(out))
				if !strings.Contains(msg, "No such file or directory") {
					errs = append(errs, fmt.Sprintf("%s: %v (%s)", setName, err, msg))
				}
			}
		}
		if len(errs) > 0 {
			return fmt.Errorf("afpacket flush for audit failed: %s", strings.Join(errs, "; "))
		}
		return nil
	})
}

func (a *AFPacketIO) installNFTBlockEnforcer() error {
	delCtx, delCancel := context.WithTimeout(context.Background(), 5*time.Second)
	_ = exec.CommandContext(delCtx, "nft", "delete", "table", "inet", nftBlockTableName).Run()
	delCancel()
	script := BuildNFTBlockEnforcerScript(a.cfg.RST)
	cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft block table apply: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (a *AFPacketIO) ProtectedDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return a.protectedDialer.DialContext(ctx, network, address)
}

func (a *AFPacketIO) Close() error {
	a.mu.Lock()
	fds := a.fds
	a.fds = nil
	cancelLoop := a.loopCancel
	a.loopCancel = nil
	hadRules := a.enforcer.RulesInstalled()
	a.enforcer.SetRulesInstalled(false)
	a.mu.Unlock()

	// Cancel and join readLoops BEFORE closing raw socket FDs to prevent closing
	// an FD concurrently in Recvmsg (which could race with FD reuse).
	if cancelLoop != nil {
		cancelLoop()
	}
	a.wg.Wait()

	for _, fd := range fds {
		_ = unix.Close(fd)
	}

	if hadRules && a.useNFT {
		cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = exec.CommandContext(cctx, "nft", "delete", "table", "inet", nftBlockTableName).Run()
		cancel()
	}
	return nil
}
