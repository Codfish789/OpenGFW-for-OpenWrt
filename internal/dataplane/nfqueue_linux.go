// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//go:build linux

package dataplane

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
	nfqueue "github.com/florianl/go-nfqueue/v2"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

const (
	nfqueueMaxPacketLen = 0xFFFF
	iptChainMain        = "OPENGFW_DPI"
	iptChainPost        = "OPENGFW_DPI_POST"
	iptChainOut         = "OPENGFW_DPI_OUT"
	iptChainOutPost     = "OPENGFW_DPI_OUT_POST"
	iptChainFwd         = "OPENGFW_DPI_FWD"
	iptChainInEnforce   = "OPENGFW_DPI_IN"
	iptChainDNS         = "OPENGFW_DNS_OUT"
	iptChainDNSPost     = "OPENGFW_DNS_POST"
)

var (
	_ PacketIO           = (*NFQueueIO)(nil)
	_ CapabilityProvider = (*NFQueueIO)(nil)
	_ AuditStateCleaner  = (*NFQueueIO)(nil)
	_ RouteMarkSyncer    = (*NFQueueIO)(nil)
	_ WhitelistSyncer    = (*NFQueueIO)(nil)
	_ WhitelistMACSyncer = (*NFQueueIO)(nil)
)

var _ MACMetadataProvider = (*nfPacket)(nil)

type nfPacket struct {
	id          uint32
	streamID    uint32
	origCtMark  uint32
	origSkbMark uint32
	srcMAC      [6]byte
	hasMAC      bool
	ts          time.Time
	data        []byte
}

func (p *nfPacket) StreamID() uint32     { return p.streamID }
func (p *nfPacket) Data() []byte         { return p.data }
func (p *nfPacket) Timestamp() time.Time { return p.ts }
func (p *nfPacket) PacketMACs() (srcMAC, dstMAC [6]byte, ok bool) {
	if !p.hasMAC {
		return srcMAC, dstMAC, false
	}
	return p.srcMAC, dstMAC, true
}

// NFQueueIO bridges Linux Netfilter NFQUEUE and dual firewall4/firewall3 hooks.
type NFQueueIO struct {
	cfg             config.IOConfig
	logger          *slog.Logger
	nfq             *nfqueue.Nfqueue
	useNFT          bool
	commitBit       uint32
	rulesInstalled  bool
	mu              sync.Mutex
	verdictMu       sync.Mutex
	closed          bool
	protectedDialer *net.Dialer
}

// NewNFQueueIO opens the NFQUEUE handle and prepares the protected dialer.
func NewNFQueueIO(cfg config.IOConfig, logger *slog.Logger) (*NFQueueIO, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.QueueSize == 0 {
		cfg.QueueSize = 512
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

	nfq, err := nfqueue.Open(&nfqueue.Config{
		NfQueue:      cfg.QueueNum,
		MaxPacketLen: nfqueueMaxPacketLen,
		MaxQueueLen:  cfg.QueueSize,
		Copymode:     nfqueue.NfQnlCopyPacket,
		Flags:        nfqueue.NfQaCfgFlagConntrack | nfqueue.NfQaCfgFlagFailOpen,
		WriteTimeout: 500 * time.Millisecond,
	})
	if err != nil {
		return nil, fmt.Errorf("open nfqueue %d: %w", cfg.QueueNum, err)
	}

	if cfg.ReadBuffer > 0 {
		if err := nfq.Con.SetReadBuffer(cfg.ReadBuffer); err != nil {
			logger.Warn("unable to raise nfqueue read buffer", slog.Int("bytes", cfg.ReadBuffer), slog.Any("err", err))
		}
	}
	if cfg.WriteBuffer > 0 {
		if err := nfq.Con.SetWriteBuffer(cfg.WriteBuffer); err != nil {
			logger.Warn("unable to raise nfqueue write buffer", slog.Int("bytes", cfg.WriteBuffer), slog.Any("err", err))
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

	return &NFQueueIO{
		cfg:             cfg,
		logger:          logger,
		nfq:             nfq,
		useNFT:          useNFT,
		commitBit:       NFQCommitBit(cfg.MarkMask, cfg.AcceptMark, cfg.DropMark),
		protectedDialer: dialer,
	}, nil
}

// useKernelMarkCommit reports whether NFQUEUE verdicts should signal ct->mark
// updates through the packet-exclusive skb->mark commit bit so kernel nftables /
// iptables post-queue chains perform atomic bitmasked ct->mark updates instead
// of userspace full-32-bit CTA_MARK overwrites.
func (n *NFQueueIO) useKernelMarkCommit() bool {
	return n.cfg.ManageFirewall && n.commitBit != 0
}

func (n *NFQueueIO) BackendName() string {
	if n.useNFT {
		return "nfqueue+nftables(fw4)"
	}
	return "nfqueue+iptables(fw3)"
}

func (n *NFQueueIO) Capabilities() Capabilities {
	return Capabilities{
		InlinePacketDrop:   true,
		InlinePacketModify: true,
		Flow5TupleBlock:    true,
		StreamConntrack:    true,
		RoutePacketMark:    true,
		RouteStreamReset:   true,
		GlobalIPBlock:      false,
	}
}

func (n *NFQueueIO) Register(ctx context.Context, cb PacketCallback) error {
	err := n.nfq.RegisterWithErrorFunc(ctx,
		func(a nfqueue.Attribute) int {
			if a.PacketID == nil {
				return 0
			}
			if a.Payload == nil || len(*a.Payload) < 20 {
				n.verdictMu.Lock()
				if !n.closed {
					_ = n.nfq.SetVerdict(*a.PacketID, nfqueue.NfAccept)
				}
				n.verdictMu.Unlock()
				return 0
			}
			var ctMeta ConntrackMeta
			if a.Ct != nil {
				ctMeta = ExtractConntrackMeta(*a.Ct)
			}
			sid := ctMeta.ID
			if sid == 0 {
				// Fallback to canonical bidirectional 5-tuple hash when nf_conntrack_netlink
				// omits CTA_ID so UDP/TCP flows never collapse onto worker 0 / streamID 0.
				if pm, ok := ComputeCanonicalStreamID(*a.Payload); ok {
					sid = pm.StreamID
				}
			}
			capTS := time.Now()
			if a.Timestamp != nil && !a.Timestamp.IsZero() {
				capTS = *a.Timestamp
			}
			var origSkbMark uint32
			if a.Mark != nil {
				origSkbMark = *a.Mark
			}
			var srcMAC [6]byte
			var hasMAC bool
			if a.HwAddr != nil && len(*a.HwAddr) == 6 {
				copy(srcMAC[:], *a.HwAddr)
				hasMAC = true
			}
			pkt := &nfPacket{
				id:          *a.PacketID,
				streamID:    sid,
				origCtMark:  ctMeta.Mark,
				origSkbMark: origSkbMark,
				srcMAC:      srcMAC,
				hasMAC:      hasMAC,
				ts:          capTS,
				data:        *a.Payload,
			}
			if cb(pkt, nil) {
				return 0
			}
			return 1
		},
		func(e error) int {
			var opErr *netlink.OpError
			if errors.As(e, &opErr) && (errors.Is(opErr.Err, unix.ENOBUFS) || errors.Is(opErr.Err, unix.EINTR) || errors.Is(opErr.Err, unix.EAGAIN) || errors.Is(opErr.Err, unix.EWOULDBLOCK)) {
				// Transient kernel buffer overrun or signal interruption; fail-open keeps traffic flowing.
				return 0
			}
			if errors.Is(e, unix.EINTR) || errors.Is(e, unix.EAGAIN) || errors.Is(e, unix.EWOULDBLOCK) {
				return 0
			}
			if cb(nil, e) {
				return 0
			}
			return 1
		},
	)
	if err != nil {
		return err
	}

	n.mu.Lock()
	defer n.mu.Unlock()
	if n.cfg.ManageFirewall && !n.rulesInstalled {
		if err := n.installFirewallRules(); err != nil {
			return fmt.Errorf("install firewall rules (%s): %w", n.BackendName(), err)
		}
		n.rulesInstalled = true
	}
	return nil
}

func (n *NFQueueIO) SetVerdict(pkt protocol.Packet, dec protocol.VerdictDecision) error {
	np, ok := pkt.(*nfPacket)
	if !ok {
		return errors.New("packet does not belong to NFQueueIO")
	}
	// Serialize netlink verdict submissions across worker goroutines to prevent
	// concurrent nfqnl_recv_verdict contention on the same queue (also mitigating
	// Linux 6.18/6.19 CVE-2026-43084) and synchronize cleanly with Close().
	n.verdictMu.Lock()
	defer n.verdictMu.Unlock()
	if n.closed {
		return net.ErrClosed
	}
	switch dec.Verdict {
	case protocol.VerdictAccept:
		return n.nfq.SetVerdict(np.id, nfqueue.NfAccept)
	case protocol.VerdictAcceptModify:
		return n.nfq.SetVerdictWithOption(np.id, nfqueue.NfAccept, nfqueue.WithAlteredPacket(dec.ModifiedPayload))
	case protocol.VerdictAcceptStream:
		if n.useKernelMarkCommit() {
			// Signal kernel post-queue chain via this packet's exclusive skb->mark
			// so live ct->mark is bitmask-updated without clobbering mwan3/QoS bits.
			merged := MergeConntrackMark(np.origSkbMark, n.cfg.AcceptMark|n.commitBit, n.cfg.MarkMask)
			return n.nfq.SetVerdictWithOption(np.id, nfqueue.NfAccept, nfqueue.WithMark(merged))
		}
		merged := MergeConntrackMark(np.origCtMark, n.cfg.AcceptMark, n.cfg.MarkMask)
		return n.nfq.SetVerdictWithOption(np.id, nfqueue.NfAccept, nfqueue.WithConnMark(merged))
	case protocol.VerdictDrop:
		return n.nfq.SetVerdict(np.id, nfqueue.NfDrop)
	case protocol.VerdictDropStream:
		if n.useKernelMarkCommit() {
			// Pass DropMark|commitBit to post-queue chain which atomically stamps
			// ct->mark and drops non-TCP immediately (or hands TCP to forward_enforce RST).
			merged := MergeConntrackMark(np.origSkbMark, n.cfg.DropMark|n.commitBit, n.cfg.MarkMask)
			return n.nfq.SetVerdictWithOption(np.id, nfqueue.NfAccept, nfqueue.WithMark(merged))
		}
		merged := MergeConntrackMark(np.origCtMark, n.cfg.DropMark, n.cfg.MarkMask)
		return n.nfq.SetVerdictWithOption(np.id, nfqueue.NfDrop, nfqueue.WithConnMark(merged))
	case protocol.VerdictRoutePacket:
		// Clear commitBit so post-queue chains leave ct->mark untouched for single-packet PBR.
		merged := MergeConntrackMark(np.origSkbMark, dec.RouteMark&^n.commitBit, n.cfg.MarkMask)
		return n.nfq.SetVerdictWithOption(np.id, nfqueue.NfAccept, nfqueue.WithMark(merged))
	case protocol.VerdictRouteStream:
		if dec.ResetTCP {
			// Reset current TCP connection established on default WAN so client reconnects
			// cleanly through the target WAN via the PREROUTING policy-routing set.
			if n.useKernelMarkCommit() {
				merged := MergeConntrackMark(np.origSkbMark, n.cfg.DropMark|n.commitBit, n.cfg.MarkMask)
				return n.nfq.SetVerdictWithOption(np.id, nfqueue.NfAccept, nfqueue.WithMark(merged))
			}
			merged := MergeConntrackMark(np.origCtMark, n.cfg.DropMark, n.cfg.MarkMask)
			return n.nfq.SetVerdictWithOption(np.id, nfqueue.NfDrop, nfqueue.WithConnMark(merged))
		}
		if n.useKernelMarkCommit() && (dec.RouteMark&n.commitBit) == 0 {
			// Kernel post-queue chain commits RouteMark atomically into ct->mark and
			// strips commitBit off skb->mark before L3 routing lookup (first-packet UDP PBR).
			merged := MergeConntrackMark(np.origSkbMark, dec.RouteMark|n.commitBit, n.cfg.MarkMask)
			return n.nfq.SetVerdictWithOption(np.id, nfqueue.NfAccept, nfqueue.WithMark(merged))
		}
		// Fallback for custom masks without a spare commit bit or unmanaged firewall.
		merged := MergeConntrackMark(np.origCtMark, dec.RouteMark, n.cfg.MarkMask)
		return n.nfq.SetVerdictWithOption(np.id, nfqueue.NfAccept, nfqueue.WithConnMark(merged))
	default:
		return n.nfq.SetVerdict(np.id, nfqueue.NfAccept)
	}
}

func (n *NFQueueIO) ProtectedDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return n.protectedDialer.DialContext(ctx, network, address)
}

// FlushForAudit clears all OpenGFW-owned kernel conntrack marks (drop, route, and accept)
// across both IPv4 and IPv6 via NFNL_SUBSYS_CTNETLINK when hot-switching into Global Audit Mode.
func (n *NFQueueIO) FlushForAudit() error {
	cleared, err := ClearConntrackMarkBits(n.cfg.MarkMask)
	if err != nil {
		n.logger.Warn("nfqueue ctnetlink audit mark clear encountered error",
			slog.Int("cleared", cleared), slog.Any("err", err))
		return err
	}
	if cleared > 0 {
		n.logger.Info("cleared kernel conntrack marks for audit mode", slog.Int("entries", cleared))
	}
	return nil
}

// UnblockIPNow clears OpenGFW's conntrack mark bits for active flows involving ip
// so retrying UDP/WireGuard connections stamped with DropMark are released immediately.
func (n *NFQueueIO) UnblockIPNow(ip net.IP) bool {
	if ip == nil {
		return false
	}
	cleared, err := ClearConntrackMarkForIP(ip, n.cfg.MarkMask)
	if err != nil {
		n.logger.Warn("nfqueue ctnetlink unblock clear encountered error",
			slog.String("ip", ip.String()), slog.Int("cleared", cleared), slog.Any("err", err))
		return cleared > 0
	}
	return cleared > 0
}

// SyncRouteMarks updates per-target constant-RHS nftables rules when WAN targets change on reload.
func (n *NFQueueIO) SyncRouteMarks(marks []uint32) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	prev := sanitizeNFTRouteMarks(n.cfg, n.commitBit)
	nextCfg := n.cfg
	nextCfg.RouteMarks = append([]uint32(nil), marks...)
	next := sanitizeNFTRouteMarks(nextCfg, n.commitBit)
	if slices.Equal(prev, next) {
		return nil
	}
	n.cfg.RouteMarks = next
	if !n.cfg.ManageFirewall || !n.rulesInstalled || !n.useNFT {
		return nil
	}
	return n.installNFTRules()
}

// SyncWhitelist atomically synchronizes IPv4/IPv6 src/dst whitelist sets in kernel opengfw_dpi
// so whitelisted hosts and CIDRs bypass NFQUEUE with zero userspace copies.
func (n *NFQueueIO) SyncWhitelist(srcV4, srcV6, dstV4, dstV6 []string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	nextSrcV4 := sanitizeNFTIPList(srcV4, false)
	nextSrcV6 := sanitizeNFTIPList(srcV6, true)
	nextDstV4 := sanitizeNFTIPList(dstV4, false)
	nextDstV6 := sanitizeNFTIPList(dstV6, true)
	if slices.Equal(n.cfg.WhitelistSrcV4, nextSrcV4) &&
		slices.Equal(n.cfg.WhitelistSrcV6, nextSrcV6) &&
		slices.Equal(n.cfg.WhitelistDstV4, nextDstV4) &&
		slices.Equal(n.cfg.WhitelistDstV6, nextDstV6) {
		return nil
	}
	n.cfg.WhitelistSrcV4 = nextSrcV4
	n.cfg.WhitelistSrcV6 = nextSrcV6
	n.cfg.WhitelistDstV4 = nextDstV4
	n.cfg.WhitelistDstV6 = nextDstV6
	if !n.cfg.ManageFirewall || !n.rulesInstalled {
		return nil
	}
	if n.useNFT {
		var b strings.Builder
		writeSetSync := func(setName string, elems []string) {
			fmt.Fprintf(&b, "flush set inet %s %s\n", nftTableName, setName)
			if len(elems) > 0 {
				fmt.Fprintf(&b, "add element inet %s %s { %s }\n", nftTableName, setName, strings.Join(elems, ", "))
			}
		}
		writeSetSync("wl_src_v4", nextSrcV4)
		writeSetSync("wl_src_v6", nextSrcV6)
		writeSetSync("wl_dst_v4", nextDstV4)
		writeSetSync("wl_dst_v6", nextDstV6)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "nft", "-f", "-")
		cmd.Stdin = strings.NewReader(b.String())
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("nft whitelist sync failed: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	return n.installIPTablesRules()
}

// SyncWhitelistMACs atomically synchronizes dual-stack Layer-2 MAC whitelist entries into
// kernel opengfw_dpi (`set wl_src_mac`) so whitelisted devices bypass NFQUEUE across both
// IPv4 and rotating SLAAC IPv6 addresses with zero userspace copies.
func (n *NFQueueIO) SyncWhitelistMACs(macs []string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	nextMACs := sanitizeNFTMACList(macs)
	if slices.Equal(n.cfg.WhitelistSrcMAC, nextMACs) {
		return nil
	}
	n.cfg.WhitelistSrcMAC = nextMACs
	if !n.cfg.ManageFirewall || !n.rulesInstalled {
		return nil
	}
	if n.useNFT {
		var b strings.Builder
		fmt.Fprintf(&b, "flush set inet %s wl_src_mac\n", nftTableName)
		if len(nextMACs) > 0 {
			fmt.Fprintf(&b, "add element inet %s wl_src_mac { %s }\n", nftTableName, strings.Join(nextMACs, ", "))
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "nft", "-f", "-")
		cmd.Stdin = strings.NewReader(b.String())
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("nft MAC whitelist sync failed: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	return n.installIPTablesRules()
}

func (n *NFQueueIO) Close() error {
	n.mu.Lock()
	if n.rulesInstalled {
		_ = n.removeFirewallRules()
		n.rulesInstalled = false
	}
	n.mu.Unlock()

	// Release verdictMu BEFORE calling n.nfq.Close() (which blocks in nfq.wg.Wait()
	// waiting for socketCallback to exit); otherwise socketCallback calling SetVerdict()
	// would deadlock against Close() in an AB-BA lock cycle.
	n.verdictMu.Lock()
	if n.closed {
		n.verdictMu.Unlock()
		return nil
	}
	n.closed = true
	n.verdictMu.Unlock()
	return n.nfq.Close()
}

func (n *NFQueueIO) installFirewallRules() error {
	if n.useNFT {
		return n.installNFTRules()
	}
	return n.installIPTablesRules()
}

func runNFQCmd(name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).Run()
}

func (n *NFQueueIO) removeFirewallRules() error {
	if n.useNFT {
		_ = runNFQCmd("nft", "delete", "table", "inet", nftTableName)
		return nil
	}
	for _, bin := range []string{"iptables", "ip6tables"} {
		for _, hook := range []string{"PREROUTING", "FORWARD", "INPUT"} {
			_ = runNFQCmd(bin, "-t", "mangle", "-D", hook, "-j", iptChainMain)
			_ = runNFQCmd(bin, "-t", "mangle", "-D", hook, "-j", iptChainPost)
			_ = runNFQCmd(bin, "-t", "filter", "-D", hook, "-j", iptChainMain)
			_ = runNFQCmd(bin, "-t", "filter", "-D", hook, "-j", iptChainPost)
		}
		_ = runNFQCmd(bin, "-t", "filter", "-D", "OUTPUT", "-j", iptChainOut)
		_ = runNFQCmd(bin, "-t", "filter", "-D", "OUTPUT", "-j", iptChainOutPost)
		_ = runNFQCmd(bin, "-t", "filter", "-D", "FORWARD", "-j", iptChainFwd)
		_ = runNFQCmd(bin, "-t", "filter", "-D", "INPUT", "-j", iptChainInEnforce)
		_ = runNFQCmd(bin, "-t", "filter", "-D", "OUTPUT", "-j", iptChainDNS)
		_ = runNFQCmd(bin, "-t", "filter", "-D", "OUTPUT", "-j", iptChainDNSPost)

		for _, ch := range []string{iptChainMain, iptChainPost, iptChainOut, iptChainOutPost, iptChainFwd, iptChainInEnforce, iptChainDNS, iptChainDNSPost} {
			_ = runNFQCmd(bin, "-t", "mangle", "-F", ch)
			_ = runNFQCmd(bin, "-t", "mangle", "-X", ch)
			_ = runNFQCmd(bin, "-t", "filter", "-F", ch)
			_ = runNFQCmd(bin, "-t", "filter", "-X", ch)
		}
	}
	return nil
}

func (n *NFQueueIO) installNFTRules() error {
	_ = runNFQCmd("nft", "delete", "table", "inet", nftTableName)
	script := BuildNFTScript(n.cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft apply failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (n *NFQueueIO) installIPTablesRules() error {
	if _, err := exec.LookPath("iptables"); err != nil {
		return fmt.Errorf("iptables binary not found: %w", err)
	}
	_ = n.removeFirewallRules()
	qNum := strconv.Itoa(int(n.cfg.QueueNum))
	accMark := fmt.Sprintf("0x%x/0x%x", n.cfg.AcceptMark, n.cfg.MarkMask)
	drpMark := fmt.Sprintf("0x%x/0x%x", n.cfg.DropMark, n.cfg.MarkMask)
	maskHex := fmt.Sprintf("0x%x", n.cfg.MarkMask)

	runIPT := func(bin string, args ...string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, bin, args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s %s: %w (%s)", bin, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
		return nil
	}

	createChain := func(bin, table, chain string) error {
		if err := runIPT(bin, "-t", table, "-N", chain); err != nil {
			// If chain already existed despite cleanup, flush it cleanly before failing.
			if flushErr := runIPT(bin, "-t", table, "-F", chain); flushErr != nil {
				return err
			}
		}
		return nil
	}

	populateChain := func(bin, table, chain string, isOutput, isForward, allowRST bool) error {
		if err := createChain(bin, table, chain); err != nil {
			return err
		}
		if isOutput {
			if err := runIPT(bin, "-t", table, "-A", chain, "-o", "lo", "-j", "RETURN"); err != nil {
				return err
			}
		} else {
			if err := runIPT(bin, "-t", table, "-A", chain, "-i", "lo", "-j", "RETURN"); err != nil {
				return err
			}
			if isForward {
				if err := runIPT(bin, "-t", table, "-A", chain, "-o", "lo", "-j", "RETURN"); err != nil {
					return err
				}
			}
		}
		for _, iface := range n.cfg.BypassInterfaces {
			iface = strings.TrimSpace(iface)
			if iface == "" || iface == "lo" || !config.ValidInterfaceName(iface) {
				continue
			}
			if isForward {
				if err := runIPT(bin, "-t", table, "-A", chain, "-i", iface, "-j", "RETURN"); err != nil {
					return err
				}
				if err := runIPT(bin, "-t", table, "-A", chain, "-o", iface, "-j", "RETURN"); err != nil {
					return err
				}
				continue
			}
			flag := "-i"
			if isOutput {
				flag = "-o"
			}
			if err := runIPT(bin, "-t", table, "-A", chain, flag, iface, "-j", "RETURN"); err != nil {
				return err
			}
		}
		isV6Bin := bin == "ip6tables"
		for _, cidr := range n.cfg.BypassSubnets {
			cidr = strings.TrimSpace(cidr)
			if cidr == "" || strings.Contains(cidr, ":") != isV6Bin {
				continue
			}
			if err := runIPT(bin, "-t", table, "-A", chain, "-s", cidr, "-j", "RETURN"); err != nil {
				return err
			}
			if err := runIPT(bin, "-t", table, "-A", chain, "-d", cidr, "-j", "RETURN"); err != nil {
				return err
			}
		}
		if err := runIPT(bin, "-t", table, "-A", chain, "-m", "mark", "--mark", accMark, "-j", "CONNMARK", "--save-mark", "--nfmask", maskHex, "--ctmask", maskHex); err != nil {
			return err
		}
		if err := runIPT(bin, "-t", table, "-A", chain, "-m", "connmark", "--mark", accMark, "-j", "RETURN"); err != nil {
			return err
		}
		if !isOutput && len(n.cfg.WhitelistSrcMAC) > 0 {
			macWarned := false
			for _, mac := range n.cfg.WhitelistSrcMAC {
				if err := runIPT(bin, "-t", table, "-A", chain, "-m", "mac", "--mac-source", mac, "-j", "CONNMARK", "--set-xmark", accMark); err != nil {
					if !macWarned {
						n.logger.Warn("fw3 xt_mac whitelist rule failed; falling back to userspace MAC check",
							slog.String("bin", bin), slog.String("mac", mac), slog.Any("err", err))
						macWarned = true
					}
					continue
				}
				if err := runIPT(bin, "-t", table, "-A", chain, "-m", "mac", "--mac-source", mac, "-j", "RETURN"); err != nil && !macWarned {
					n.logger.Warn("fw3 xt_mac whitelist return rule failed",
						slog.String("bin", bin), slog.String("mac", mac), slog.Any("err", err))
					macWarned = true
				}
			}
		}
		wlSrc := n.cfg.WhitelistSrcV4
		wlDst := n.cfg.WhitelistDstV4
		if isV6Bin {
			wlSrc = n.cfg.WhitelistSrcV6
			wlDst = n.cfg.WhitelistDstV6
		}
		for _, cidr := range wlSrc {
			if err := runIPT(bin, "-t", table, "-A", chain, "-s", cidr, "-j", "CONNMARK", "--set-xmark", accMark); err != nil {
				return err
			}
			if err := runIPT(bin, "-t", table, "-A", chain, "-s", cidr, "-j", "RETURN"); err != nil {
				return err
			}
		}
		for _, cidr := range wlDst {
			if err := runIPT(bin, "-t", table, "-A", chain, "-d", cidr, "-j", "CONNMARK", "--set-xmark", accMark); err != nil {
				return err
			}
			if err := runIPT(bin, "-t", table, "-A", chain, "-d", cidr, "-j", "RETURN"); err != nil {
				return err
			}
		}
		if table == "mangle" || isForward {
			// Restore/bypass non-drop PBR connmark bits so routed flows skip NFQUEUE in both prerouting and forward modes.
			if table == "mangle" {
				if err := runIPT(bin, "-t", table, "-A", chain, "-m", "connmark", "!", "--mark", "0/"+maskHex, "-m", "connmark", "!", "--mark", drpMark, "-j", "CONNMARK", "--restore-mark", "--nfmask", maskHex, "--ctmask", maskHex); err != nil {
					return err
				}
			}
			if err := runIPT(bin, "-t", table, "-A", chain, "-m", "connmark", "!", "--mark", "0/"+maskHex, "-m", "connmark", "!", "--mark", drpMark, "-j", "RETURN"); err != nil {
				return err
			}
		}
		if table == "mangle" {
			// Bypass broadcast, multicast, stateless ICMP/ICMPv6/IGMP control traffic, and
			// non-DNS router-local traffic BEFORE TCP-only INVALID drop so IPv6 NDP/MLD and
			// router management are never disrupted while local port-53 DNS stays inspectable.
			for _, dstType := range []string{"BROADCAST", "MULTICAST"} {
				if err := runIPT(bin, "-t", table, "-A", chain, "-m", "addrtype", "--dst-type", dstType, "-j", "RETURN"); err != nil {
					return err
				}
			}
			if isV6Bin {
				if err := runIPT(bin, "-t", table, "-A", chain, "-p", "ipv6-icmp", "-j", "RETURN"); err != nil {
					return err
				}
			} else {
				if err := runIPT(bin, "-t", table, "-A", chain, "-p", "icmp", "-j", "RETURN"); err != nil {
					return err
				}
				if err := runIPT(bin, "-t", table, "-A", chain, "-p", "igmp", "-j", "RETURN"); err != nil {
					return err
				}
			}
			if err := runIPT(bin, "-t", table, "-A", chain, "-m", "addrtype", "--dst-type", "LOCAL", "-p", "tcp", "!", "--dport", "53", "-j", "RETURN"); err != nil {
				return err
			}
			if err := runIPT(bin, "-t", table, "-A", chain, "-m", "addrtype", "--dst-type", "LOCAL", "-p", "udp", "!", "--dport", "53", "-j", "RETURN"); err != nil {
				return err
			}
			// Skip NFQUEUE for conntrack-invalid packets without dropping them; delegate drop policy to native fw3.
			if err := runIPT(bin, "-t", table, "-A", chain, "-m", "conntrack", "--ctstate", "INVALID", "-j", "RETURN"); err != nil {
				return err
			}
		}
		if allowRST && n.cfg.RST {
			if err := runIPT(bin, "-t", table, "-A", chain, "-p", "tcp", "-m", "connmark", "--mark", drpMark, "-j", "REJECT", "--reject-with", "tcp-reset"); err != nil {
				return err
			}
		}
		if table == "mangle" && n.cfg.RST {
			// Defer TCP drop/RST to filter FORWARD/INPUT where tcp-reset is legal.
			if err := runIPT(bin, "-t", table, "-A", chain, "!", "-p", "tcp", "-m", "connmark", "--mark", drpMark, "-j", "DROP"); err != nil {
				return err
			}
			if err := runIPT(bin, "-t", table, "-A", chain, "-m", "connmark", "--mark", drpMark, "-j", "RETURN"); err != nil {
				return err
			}
		} else {
			if err := runIPT(bin, "-t", table, "-A", chain, "-m", "connmark", "--mark", drpMark, "-j", "DROP"); err != nil {
				return err
			}
		}
		for _, proto := range []string{"tcp", "udp", "esp", "gre"} {
			if err := runIPT(bin, "-t", table, "-A", chain, "-p", proto, "-j", "NFQUEUE", "--queue-num", qNum, "--queue-bypass"); err != nil {
				return err
			}
		}
		return nil
	}

	populatePostChain := func(bin, table, chain string, allowDirectRST, deferTCPRST bool) error {
		if err := createChain(bin, table, chain); err != nil {
			return err
		}
		if n.commitBit == 0 {
			if table == "mangle" {
				// Narrow-mask fallback: restore PBR connmark onto skb->mark after NFQUEUE verdict for packet #1 UDP PBR.
				return runIPT(bin, "-t", table, "-A", chain, "-m", "connmark", "!", "--mark", "0/"+maskHex, "-m", "connmark", "!", "--mark", accMark, "-m", "connmark", "!", "--mark", drpMark, "-j", "CONNMARK", "--restore-mark", "--nfmask", maskHex, "--ctmask", maskHex)
			}
			return nil
		}
		accCommit := fmt.Sprintf("0x%x/0x%x", n.cfg.AcceptMark|n.commitBit, n.cfg.MarkMask)
		drpCommit := fmt.Sprintf("0x%x/0x%x", n.cfg.DropMark|n.commitBit, n.cfg.MarkMask)
		commitMatch := fmt.Sprintf("0x%x/0x%x", n.commitBit, n.commitBit)
		clearMask := fmt.Sprintf("0x0/0x%x", n.cfg.MarkMask)
		clearCommit := fmt.Sprintf("0x0/0x%x", n.commitBit)
		valMaskHex := fmt.Sprintf("0x%x", n.cfg.MarkMask&^n.commitBit)

		// VerdictAcceptStream: atomically stamp AcceptMark into ct->mark and strip OpenGFW bits off skb->mark.
		if err := runIPT(bin, "-t", table, "-A", chain, "-m", "mark", "--mark", accCommit, "-j", "CONNMARK", "--set-xmark", accMark); err != nil {
			return err
		}
		if err := runIPT(bin, "-t", table, "-A", chain, "-m", "mark", "--mark", accCommit, "-j", "MARK", "--set-xmark", clearMask); err != nil {
			return err
		}
		// VerdictDropStream / VerdictRouteStream(ResetTCP): atomically stamp DropMark into ct->mark.
		if err := runIPT(bin, "-t", table, "-A", chain, "-m", "mark", "--mark", drpCommit, "-j", "CONNMARK", "--set-xmark", drpMark); err != nil {
			return err
		}
		switch {
		case allowDirectRST && n.cfg.RST:
			if err := runIPT(bin, "-t", table, "-A", chain, "-p", "tcp", "-m", "mark", "--mark", drpCommit, "-j", "REJECT", "--reject-with", "tcp-reset"); err != nil {
				return err
			}
			if err := runIPT(bin, "-t", table, "-A", chain, "-m", "mark", "--mark", drpCommit, "-j", "DROP"); err != nil {
				return err
			}
		case deferTCPRST && n.cfg.RST:
			if err := runIPT(bin, "-t", table, "-A", chain, "!", "-p", "tcp", "-m", "mark", "--mark", drpCommit, "-j", "DROP"); err != nil {
				return err
			}
			if err := runIPT(bin, "-t", table, "-A", chain, "-m", "mark", "--mark", drpCommit, "-j", "MARK", "--set-xmark", clearMask); err != nil {
				return err
			}
		default:
			if err := runIPT(bin, "-t", table, "-A", chain, "-m", "mark", "--mark", drpCommit, "-j", "DROP"); err != nil {
				return err
			}
		}
		// VerdictRouteStream: copy PBR bits (valMask) into ct->mark (clearing full mask) and strip commitBit.
		if err := runIPT(bin, "-t", table, "-A", chain, "-m", "mark", "--mark", commitMatch, "-j", "CONNMARK", "--save-mark", "--nfmask", valMaskHex, "--ctmask", maskHex); err != nil {
			return err
		}
		return runIPT(bin, "-t", table, "-A", chain, "-m", "mark", "--mark", commitMatch, "-j", "MARK", "--set-xmark", clearCommit)
	}

	installFor := func(bin string) error {
		switch n.cfg.HookMode {
		case "local":
			if err := populateChain(bin, "filter", iptChainMain, false, false, false); err != nil {
				return err
			}
			if err := populatePostChain(bin, "filter", iptChainPost, false, false); err != nil {
				return err
			}
			if err := populateChain(bin, "filter", iptChainOut, true, false, false); err != nil {
				return err
			}
			if err := populatePostChain(bin, "filter", iptChainOutPost, false, false); err != nil {
				return err
			}
			if n.commitBit != 0 {
				if err := runIPT(bin, "-t", "filter", "-I", "INPUT", "1", "-j", iptChainPost); err != nil {
					return err
				}
			}
			if err := runIPT(bin, "-t", "filter", "-I", "INPUT", "1", "-j", iptChainMain); err != nil {
				return err
			}
			if n.commitBit != 0 {
				if err := runIPT(bin, "-t", "filter", "-I", "OUTPUT", "1", "-j", iptChainOutPost); err != nil {
					return err
				}
			}
			if err := runIPT(bin, "-t", "filter", "-I", "OUTPUT", "1", "-j", iptChainOut); err != nil {
				return err
			}
		case "forward":
			if err := populateChain(bin, "filter", iptChainMain, false, true, true); err != nil {
				return err
			}
			if err := populatePostChain(bin, "filter", iptChainPost, true, false); err != nil {
				return err
			}
			if n.commitBit != 0 {
				if err := runIPT(bin, "-t", "filter", "-I", "FORWARD", "1", "-j", iptChainPost); err != nil {
					return err
				}
			}
			if err := runIPT(bin, "-t", "filter", "-I", "FORWARD", "1", "-j", iptChainMain); err != nil {
				return err
			}
		default: // prerouting
			if err := populateChain(bin, "mangle", iptChainMain, false, false, false); err != nil {
				return err
			}
			if err := populatePostChain(bin, "mangle", iptChainPost, false, true); err != nil {
				return err
			}
			// Append in mangle PREROUTING so mwan3_hook (inserted at head) ALWAYS runs before OPENGFW_DPI,
			// and keep OGFW_PBR strictly AFTER OPENGFW_DPI_POST if already installed.
			if err := runIPT(bin, "-t", "mangle", "-A", "PREROUTING", "-j", iptChainMain); err != nil {
				return err
			}
			if err := runIPT(bin, "-t", "mangle", "-A", "PREROUTING", "-j", iptChainPost); err != nil {
				return err
			}
			if runNFQCmd(bin, "-t", "mangle", "-C", "PREROUTING", "-j", "OGFW_PBR") == nil {
				_ = runNFQCmd(bin, "-t", "mangle", "-D", "PREROUTING", "-j", "OGFW_PBR")
				_ = runNFQCmd(bin, "-t", "mangle", "-A", "PREROUTING", "-j", "OGFW_PBR")
			}
			// Enforce TCP RST & drop symmetry cleanly in filter FORWARD and INPUT (covers DNATed TCP/53).
			for _, hookChain := range []struct {
				hook  string
				chain string
			}{
				{"FORWARD", iptChainFwd},
				{"INPUT", iptChainInEnforce},
			} {
				if err := createChain(bin, "filter", hookChain.chain); err != nil {
					return err
				}
				if n.cfg.RST {
					if err := runIPT(bin, "-t", "filter", "-A", hookChain.chain, "-p", "tcp", "-m", "connmark", "--mark", drpMark, "-j", "REJECT", "--reject-with", "tcp-reset"); err != nil {
						return err
					}
				}
				if err := runIPT(bin, "-t", "filter", "-A", hookChain.chain, "-m", "connmark", "--mark", drpMark, "-j", "DROP"); err != nil {
					return err
				}
				if err := runIPT(bin, "-t", "filter", "-I", hookChain.hook, "1", "-j", hookChain.chain); err != nil {
					return err
				}
			}
		}

		if n.cfg.EnableDNSSnoop && n.cfg.HookMode != "local" {
			if err := createChain(bin, "filter", iptChainDNS); err != nil {
				return err
			}
			if err := runIPT(bin, "-t", "filter", "-A", iptChainDNS, "-o", "lo", "-j", "RETURN"); err != nil {
				return err
			}
			if err := runIPT(bin, "-t", "filter", "-A", iptChainDNS, "-m", "mark", "--mark", accMark, "-j", "RETURN"); err != nil {
				return err
			}
			if err := runIPT(bin, "-t", "filter", "-A", iptChainDNS, "-m", "connmark", "--mark", accMark, "-j", "RETURN"); err != nil {
				return err
			}
			if err := runIPT(bin, "-t", "filter", "-A", iptChainDNS, "-p", "udp", "--sport", "53", "-j", "NFQUEUE", "--queue-num", qNum, "--queue-bypass"); err != nil {
				return err
			}
			if err := runIPT(bin, "-t", "filter", "-A", iptChainDNS, "-p", "tcp", "--sport", "53", "-j", "NFQUEUE", "--queue-num", qNum, "--queue-bypass"); err != nil {
				return err
			}
			if err := populatePostChain(bin, "filter", iptChainDNSPost, false, false); err != nil {
				return err
			}
			if n.commitBit != 0 {
				if err := runIPT(bin, "-t", "filter", "-I", "OUTPUT", "1", "-j", iptChainDNSPost); err != nil {
					return err
				}
			}
			if err := runIPT(bin, "-t", "filter", "-I", "OUTPUT", "1", "-j", iptChainDNS); err != nil {
				return err
			}
		}
		return nil
	}

	if err := installFor("iptables"); err != nil {
		_ = n.removeFirewallRules()
		return err
	}
	if _, err := exec.LookPath("ip6tables"); err == nil {
		if err := installFor("ip6tables"); err != nil {
			n.logger.Warn("ip6tables NFQUEUE hook installation failed; IPv6 traffic will bypass fw3 hooks", slog.Any("err", err))
		}
	}
	return nil
}
