// SPDX-License-Identifier: GPL-3.0-or-later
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

var _ PacketIO = (*AFPacketIO)(nil)

type afPacket struct {
	streamID uint32
	dstIP    net.IP
	srcIP    net.IP
	srcPort  uint16
	dstPort  uint16
	proto    uint8
	data     []byte
}

func (p *afPacket) StreamID() uint32 { return p.streamID }
func (p *afPacket) Data() []byte     { return p.data }

// AFPacketIO is a zero-kmod Linux AF_PACKET + nftables fallback dataplane.
// It enables full 18-analyzer DPI, live audit, trend graphs, DNS-SNI intelligence,
// Multi-WAN PBR, and dynamic nftables drop/TCP-RST enforcement on OpenWrt routers
// whose custom kernels omit kmod-nfnetlink-queue / kmod-nft-queue.
type AFPacketIO struct {
	cfg             config.IOConfig
	logger          *slog.Logger
	useNFT          bool
	ifaces          []net.Interface
	localIPs        map[string]struct{}
	protectedDialer *net.Dialer

	nlMu    sync.Mutex
	nftConn *nftables.Conn

	mu             sync.Mutex
	fds            []int
	wg             sync.WaitGroup
	rulesInstalled bool
	blockedCache   map[string]time.Time
	blockedPairs   map[string]map[string]time.Time // remoteIP -> clientIP -> expiry
	onBlock        func(net.IP, time.Duration)

	// Fast-path accepted/finalized stream bypass cache: once DPI accepts a high-throughput
	// stream (video/download), readLoop skips heap copy & gopacket decode for 120s!
	fastMu        sync.RWMutex
	fastSkipFlows map[uint32]int64 // canonical StreamID -> unix expiry seconds
}

// SetBlockNotifier registers a callback invoked whenever DPI auto-blocks an IP in nftables.
func (a *AFPacketIO) SetBlockNotifier(fn func(net.IP, time.Duration)) {
	a.mu.Lock()
	a.onBlock = fn
	a.mu.Unlock()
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
	for _, ifc := range ifaces {
		if addrs, err := ifc.Addrs(); err == nil {
			for _, a := range addrs {
				if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil {
					localIPs[ipNet.IP.String()] = struct{}{}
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

	return &AFPacketIO{
		cfg:             cfg,
		logger:          logger,
		useNFT:          useNFT,
		ifaces:          ifaces,
		localIPs:        localIPs,
		protectedDialer: dialer,
		nftConn:         conn,
		blockedCache:    make(map[string]time.Time, 256),
		blockedPairs:    make(map[string]map[string]time.Time, 256),
		fastSkipFlows:   make(map[uint32]int64, 1024),
	}, nil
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
	if a.cfg.ManageFirewall && !a.rulesInstalled && a.useNFT {
		if err := a.installNFTBlockEnforcer(); err != nil {
			a.logger.Warn("unable to install zero-kmod nft block enforcer; running passive audit", slog.Any("err", err))
		} else {
			a.rulesInstalled = true
		}
	}

	protoBE := htons(unix.ETH_P_ALL)
	opened := make([]int, 0, len(a.ifaces))
	for _, ifc := range a.ifaces {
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
		// Attach Classic BPF filter in kernel: accept only IPv4 (0x0800), IPv6 (0x86DD),
		// and 802.1Q/802.1ad VLANs (0x8100/0x88A8); drop ARP/STP/LLDP/EAPOL before userspace copy.
		bpfProg := []unix.SockFilter{
			{Code: 0x28, Jt: 0, Jf: 0, K: 12},     // ldh [12] (EtherType)
			{Code: 0x15, Jt: 3, Jf: 0, K: 0x0800}, // jeq #0x0800 -> accept
			{Code: 0x15, Jt: 2, Jf: 0, K: 0x86DD}, // jeq #0x86DD -> accept
			{Code: 0x15, Jt: 1, Jf: 0, K: 0x8100}, // jeq #0x8100 -> accept
			{Code: 0x15, Jt: 0, Jf: 1, K: 0x88A8}, // jeq #0x88A8 -> accept, else drop
			{Code: 0x06, Jt: 0, Jf: 0, K: 65535},  // ret #65535 (accept)
			{Code: 0x06, Jt: 0, Jf: 0, K: 0},      // ret #0 (drop)
		}
		_ = unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{
			Len:    uint16(len(bpfProg)),
			Filter: &bpfProg[0],
		})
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
	}
	a.fds = opened
	a.mu.Unlock()

	for i, fd := range opened {
		fd := fd
		ifName := a.ifaces[i].Name
		a.wg.Add(1)
		go func() {
			defer a.wg.Done()
			a.readLoop(ctx, fd, ifName, cb)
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

func (a *AFPacketIO) isFastSkipped(streamID uint32, nowSec int64) bool {
	a.fastMu.RLock()
	exp, ok := a.fastSkipFlows[streamID]
	a.fastMu.RUnlock()
	return ok && nowSec < exp
}

func (a *AFPacketIO) markFastSkip(streamID uint32, ttlSec int64) {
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
	a.fastSkipFlows[streamID] = exp
	a.fastMu.Unlock()
}

func (a *AFPacketIO) readLoop(ctx context.Context, fd int, ifName string, cb PacketCallback) {
	buf := make([]byte, 65536)
	for {
		if ctx.Err() != nil {
			return
		}
		n, from, err := unix.Recvfrom(fd, buf, 0)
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
		if sll, ok := from.(*unix.SockaddrLinklayer); ok {
			if sll.Pkttype == unix.PACKET_BROADCAST || sll.Pkttype == unix.PACKET_MULTICAST {
				continue
			}
		}
		ipPayload, ok := ParseEthernetToIP(buf[:n])
		if !ok {
			continue
		}
		meta, ok := ComputeCanonicalStreamID(ipPayload)
		if !ok {
			continue
		}
		if a.isRouterMgmtPacket(meta) {
			continue
		}
		// Never fast-skip DNS (port 53) or TCP SYN (new connection on reused 5-tuple!).
		isDNS := meta.SrcPort == 53 || meta.DstPort == 53
		isTCPSYN := false
		if meta.Proto == 6 {
			l4Off := 20
			if (ipPayload[0] >> 4) == 4 {
				l4Off = int(ipPayload[0]&0x0F) * 4
			} else if (ipPayload[0] >> 4) == 6 {
				l4Off = 40
			}
			if len(ipPayload) >= l4Off+14 && (ipPayload[l4Off+13]&0x02) != 0 {
				isTCPSYN = true
			}
		}
		if !isDNS && !isTCPSYN && a.isFastSkipped(meta.StreamID, time.Now().Unix()) {
			continue
		}
		if isTCPSYN {
			a.fastMu.Lock()
			delete(a.fastSkipFlows, meta.StreamID)
			a.fastMu.Unlock()
		}
		pkt := &afPacket{
			streamID: meta.StreamID,
			srcIP:    meta.SrcIP,
			dstIP:    meta.DstIP,
			srcPort:  meta.SrcPort,
			dstPort:  meta.DstPort,
			proto:    meta.Proto,
			data:     ipPayload,
		}
		if !cb(pkt, nil) {
			return
		}
	}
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
		a.nftConn = nil
		return err
	}
	return nil
}

func (a *AFPacketIO) pruneBlockedMapsLocked(now time.Time) {
	if len(a.blockedCache) >= 4096 {
		for k, exp := range a.blockedCache {
			if now.After(exp) {
				delete(a.blockedCache, k)
			}
		}
		if len(a.blockedCache) >= 4096 {
			a.blockedCache = make(map[string]time.Time, 256)
		}
	}
	if len(a.blockedPairs) >= 2048 {
		for rem, clients := range a.blockedPairs {
			for cli, exp := range clients {
				if now.After(exp) {
					delete(clients, cli)
				}
			}
			if len(clients) == 0 {
				delete(a.blockedPairs, rem)
			}
		}
		if len(a.blockedPairs) >= 2048 {
			a.blockedPairs = make(map[string]map[string]time.Time, 256)
		}
	}
}

func (a *AFPacketIO) SetVerdict(pkt protocol.Packet, dec protocol.VerdictDecision) error {
	ap, ok := pkt.(*afPacket)
	if !ok {
		return nil
	}
	// Fast-path offload in AF_PACKET mode: once DPI finalizes an accepted stream,
	// skip userspace gopacket/reassembly for subsequent packets (never skip port 53 DNS).
	if dec.Verdict == protocol.VerdictAcceptStream {
		if ap.srcPort != 53 && ap.dstPort != 53 {
			a.markFastSkip(ap.streamID, 120)
		}
		return nil
	}
	if !a.useNFT {
		return nil
	}
	if dec.Verdict == protocol.VerdictRouteStream {
		if dec.ResetTCP && a.cfg.RST && ap.proto == 6 {
			a.enforceNFTRerouteReset(ap)
		}
		return nil
	}
	if dec.Verdict != protocol.VerdictDrop && dec.Verdict != protocol.VerdictDropStream {
		return nil
	}
	if dec.Verdict == protocol.VerdictDropStream {
		a.markFastSkip(ap.streamID, 60)
	}
	srcPriv := IsPrivateOrSpecialIP(ap.srcIP)
	dstPriv := IsPrivateOrSpecialIP(ap.dstIP)
	// Per-device composite block (client . remote) prevents blocking other whitelisted LAN clients!
	if srcPriv && !dstPriv {
		a.enforceNFTPairBlock(ap.srcIP, ap.dstIP, 10*time.Minute)
		return nil
	}
	if dstPriv && !srcPriv {
		a.enforceNFTPairBlock(ap.dstIP, ap.srcIP, 10*time.Minute)
		return nil
	}
	if !dstPriv {
		a.enforceNFTBlock(ap.dstIP, 10*time.Minute, true, false)
	}
	return nil
}

func (a *AFPacketIO) enforceNFTRerouteReset(ap *afPacket) {
	a.mu.Lock()
	installed := a.rulesInstalled
	a.mu.Unlock()
	if !installed || ap.srcPort == 0 || ap.dstPort == 0 {
		return
	}
	clientIP, remoteIP := ap.srcIP, ap.dstIP
	clientPort, remotePort := ap.srcPort, ap.dstPort
	// Normalize direction so the 4-tuple matches client -> remote packets in forward_block.
	if !IsPrivateOrSpecialIP(ap.srcIP) && IsPrivateOrSpecialIP(ap.dstIP) {
		clientIP, remoteIP = ap.dstIP, ap.srcIP
		clientPort, remotePort = ap.dstPort, ap.srcPort
	}
	keyBytes, isV6, ok := EncodeNFTRerouteTupleKey(clientIP, remoteIP, clientPort, remotePort)
	if !ok {
		return
	}
	setName := "reroute_rst_v4"
	if isV6 {
		setName = "reroute_rst_v6"
	}
	if err := a.netlinkMutateSet(setName, keyBytes, 3*time.Second, true); err == nil {
		return
	}
	elem := fmt.Sprintf("{ %s . %s . %d . %d timeout 3s }", clientIP.String(), remoteIP.String(), clientPort, remotePort)
	_ = exec.Command("nft", "add", "element", "inet", nftBlockTableName, setName, elem).Run()
}

// BlockIPNow immediately enforces a manual blocklist entry in the nftables set.
func (a *AFPacketIO) BlockIPNow(ip net.IP, ttl time.Duration) {
	if ip == nil || IsPrivateOrSpecialIP(ip) || !a.useNFT {
		return
	}
	a.enforceNFTBlock(ip, ttl, false, true)
}

// UnblockIPNow immediately removes an IP from both global and per-device nftables sets.
func (a *AFPacketIO) UnblockIPNow(ip net.IP) bool {
	if ip == nil {
		return false
	}
	key := ip.String()
	a.mu.Lock()
	_, wasCached := a.blockedCache[key]
	delete(a.blockedCache, key)
	clients := make([]string, 0, len(a.blockedPairs[key]))
	for cli := range a.blockedPairs[key] {
		clients = append(clients, cli)
		delete(a.blockedCache, cli+"->"+key)
	}
	delete(a.blockedPairs, key)
	installed := a.rulesInstalled
	a.mu.Unlock()

	if !installed || !a.useNFT {
		return wasCached || len(clients) > 0
	}
	setName := "blocked_v6"
	pairSet := "blocked_pair_v6"
	if ip.To4() != nil {
		setName = "blocked_v4"
		pairSet = "blocked_pair_v4"
	}
	removed := wasCached || len(clients) > 0
	if keyBytes, _ := EncodeNFTIPKey(ip); len(keyBytes) > 0 {
		if err := a.netlinkMutateSet(setName, keyBytes, 0, false); err == nil {
			removed = true
		} else if err := exec.Command("nft", "delete", "element", "inet", nftBlockTableName, setName, fmt.Sprintf("{ %s }", key)).Run(); err == nil {
			removed = true
		}
	}
	for _, cli := range clients {
		cliIP := net.ParseIP(cli)
		if pKey, _, ok := EncodeNFTPairKey(cliIP, ip); ok {
			if err := a.netlinkMutateSet(pairSet, pKey, 0, false); err == nil {
				removed = true
				continue
			}
		}
		if err := exec.Command("nft", "delete", "element", "inet", nftBlockTableName, pairSet, fmt.Sprintf("{ %s . %s }", cli, key)).Run(); err == nil {
			removed = true
		}
	}
	return removed
}

func (a *AFPacketIO) enforceNFTPairBlock(clientIP, remoteIP net.IP, ttl time.Duration) {
	if clientIP == nil || remoteIP == nil {
		return
	}
	// Ensure matching address family before inserting into concatenated nftables set.
	keyBytes, isV6, ok := EncodeNFTPairKey(clientIP, remoteIP)
	if !ok {
		a.enforceNFTBlock(remoteIP, ttl, true, false)
		return
	}
	cliStr := clientIP.String()
	remStr := remoteIP.String()
	pairKey := cliStr + "->" + remStr
	now := time.Now()
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}

	a.mu.Lock()
	if !a.rulesInstalled {
		a.mu.Unlock()
		return
	}
	if exp, ok := a.blockedCache[pairKey]; ok && now.Before(exp) {
		a.mu.Unlock()
		return
	}
	a.pruneBlockedMapsLocked(now)
	a.blockedCache[pairKey] = now.Add(ttl / 2)
	if a.blockedPairs[remStr] == nil {
		a.blockedPairs[remStr] = make(map[string]time.Time, 2)
	}
	a.blockedPairs[remStr][cliStr] = now.Add(ttl)
	a.mu.Unlock()

	pairSet := "blocked_pair_v4"
	if isV6 {
		pairSet = "blocked_pair_v6"
	}
	// Fast path: pure Go Netlink syscall (<50us, zero fork/exec).
	if err := a.netlinkMutateSet(pairSet, keyBytes, ttl, true); err == nil {
		// Per-device pair blocks intentionally do NOT invoke global onBlock(remoteIP),
		// preventing collateral blocking of other LAN devices sharing the same destination IP.
		return
	}
	secs := int(ttl.Seconds())
	if secs < 10 {
		secs = 10
	}
	elem := fmt.Sprintf("{ %s . %s timeout %ds }", cliStr, remStr, secs)
	if out, err := exec.Command("nft", "add", "element", "inet", nftBlockTableName, pairSet, elem).CombinedOutput(); err != nil {
		// Graceful fallback to destination-only set on older kernels without concatenated timeout support.
		a.logger.Debug("nft pair block fallback to dst set", slog.String("pair", pairKey), slog.String("out", strings.TrimSpace(string(out))))
		a.enforceNFTBlock(remoteIP, ttl, true, false)
		return
	}
}

func (a *AFPacketIO) enforceNFTBlock(ip net.IP, ttl time.Duration, notify bool, force bool) {
	key := ip.String()
	now := time.Now()
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	if ttl > 24*time.Hour {
		ttl = 24 * time.Hour
	}

	a.mu.Lock()
	if !a.rulesInstalled {
		a.mu.Unlock()
		return
	}
	if !force {
		if exp, ok := a.blockedCache[key]; ok && now.Before(exp) {
			a.mu.Unlock()
			return
		}
	}
	a.pruneBlockedMapsLocked(now)
	a.blockedCache[key] = now.Add(ttl / 2)
	cb := a.onBlock
	a.mu.Unlock()

	keyBytes, isV6 := EncodeNFTIPKey(ip)
	setName := "blocked_v4"
	if isV6 {
		setName = "blocked_v6"
	}
	if len(keyBytes) > 0 {
		if err := a.netlinkMutateSet(setName, keyBytes, ttl, true); err == nil {
			if notify && cb != nil {
				cb(ip, ttl)
			}
			return
		}
	}
	secs := int(ttl.Seconds())
	if secs < 10 {
		secs = 10
	}
	elem := fmt.Sprintf("{ %s timeout %ds }", key, secs)
	if out, err := exec.Command("nft", "add", "element", "inet", nftBlockTableName, setName, elem).CombinedOutput(); err != nil {
		a.logger.Debug("nft dynamic block insert skipped", slog.String("ip", key), slog.String("out", strings.TrimSpace(string(out))), slog.Any("err", err))
		return
	}
	if notify && cb != nil {
		cb(ip, ttl)
	}
}

func (a *AFPacketIO) installNFTBlockEnforcer() error {
	_ = exec.Command("nft", "delete", "table", "inet", nftBlockTableName).Run()
	script := BuildNFTBlockEnforcerScript(a.cfg.RST)
	cmd := exec.Command("nft", "-f", "-")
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
	hadRules := a.rulesInstalled
	a.rulesInstalled = false
	a.mu.Unlock()

	for _, fd := range fds {
		_ = unix.Close(fd)
	}
	a.wg.Wait()

	if hadRules && a.useNFT {
		_ = exec.Command("nft", "delete", "table", "inet", nftBlockTableName).Run()
	}
	return nil
}
