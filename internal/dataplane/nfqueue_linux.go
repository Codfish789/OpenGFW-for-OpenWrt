// SPDX-License-Identifier: GPL-3.0-or-later
//go:build linux

package dataplane

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
	"github.com/florianl/go-nfqueue"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

const (
	nfqueueMaxPacketLen = 0xFFFF
	iptChainMain        = "OPENGFW_DPI"
	iptChainOut         = "OPENGFW_DPI_OUT"
	iptChainFwd         = "OPENGFW_DPI_FWD"
	iptChainDNS         = "OPENGFW_DNS_OUT"
)

var (
	_ PacketIO           = (*NFQueueIO)(nil)
	_ CapabilityProvider = (*NFQueueIO)(nil)
	_ AuditStateCleaner  = (*NFQueueIO)(nil)
)

type nfPacket struct {
	id          uint32
	streamID    uint32
	origCtMark  uint32
	origSkbMark uint32
	ts          time.Time
	data        []byte
}

func (p *nfPacket) StreamID() uint32     { return p.streamID }
func (p *nfPacket) Data() []byte         { return p.data }
func (p *nfPacket) Timestamp() time.Time { return p.ts }

// NFQueueIO bridges Linux Netfilter NFQUEUE and dual firewall4/firewall3 hooks.
type NFQueueIO struct {
	cfg             config.IOConfig
	logger          *slog.Logger
	nfq             *nfqueue.Nfqueue
	useNFT          bool
	rulesInstalled  bool
	mu              sync.Mutex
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
		protectedDialer: dialer,
	}, nil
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
				_ = n.nfq.SetVerdict(*a.PacketID, nfqueue.NfAccept)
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
			pkt := &nfPacket{
				id:          *a.PacketID,
				streamID:    sid,
				origCtMark:  ctMeta.Mark,
				origSkbMark: origSkbMark,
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
			if errors.As(e, &opErr) && errors.Is(opErr.Err, unix.ENOBUFS) {
				// Transient kernel buffer overrun under burst load; fail-open keeps traffic flowing.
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
	switch dec.Verdict {
	case protocol.VerdictAccept:
		return n.nfq.SetVerdict(np.id, nfqueue.NfAccept)
	case protocol.VerdictAcceptModify:
		return n.nfq.SetVerdictModPacket(np.id, nfqueue.NfAccept, dec.ModifiedPayload)
	case protocol.VerdictAcceptStream:
		merged := MergeConntrackMark(np.origCtMark, n.cfg.AcceptMark, n.cfg.MarkMask)
		return n.nfq.SetVerdictWithConnMark(np.id, nfqueue.NfAccept, int(merged))
	case protocol.VerdictDrop:
		return n.nfq.SetVerdict(np.id, nfqueue.NfDrop)
	case protocol.VerdictDropStream:
		merged := MergeConntrackMark(np.origCtMark, n.cfg.DropMark, n.cfg.MarkMask)
		return n.nfq.SetVerdictWithConnMark(np.id, nfqueue.NfDrop, int(merged))
	case protocol.VerdictRoutePacket:
		merged := MergeConntrackMark(np.origSkbMark, dec.RouteMark, n.cfg.MarkMask)
		return n.nfq.SetVerdictWithMark(np.id, nfqueue.NfAccept, int(merged))
	case protocol.VerdictRouteStream:
		if dec.ResetTCP {
			// Reset current TCP connection established on default WAN so client reconnects
			// cleanly through the target WAN via the PREROUTING policy-routing set.
			merged := MergeConntrackMark(np.origCtMark, n.cfg.DropMark, n.cfg.MarkMask)
			return n.nfq.SetVerdictWithConnMark(np.id, nfqueue.NfDrop, int(merged))
		}
		// Preserve external conntrack mark bits while writing our target WAN route mark.
		merged := MergeConntrackMark(np.origCtMark, dec.RouteMark, n.cfg.MarkMask)
		return n.nfq.SetVerdictWithConnMark(np.id, nfqueue.NfAccept, int(merged))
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

func (n *NFQueueIO) Close() error {
	n.mu.Lock()
	if n.rulesInstalled {
		_ = n.removeFirewallRules()
		n.rulesInstalled = false
	}
	n.mu.Unlock()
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
			_ = runNFQCmd(bin, "-t", "filter", "-D", hook, "-j", iptChainMain)
		}
		_ = runNFQCmd(bin, "-t", "filter", "-D", "OUTPUT", "-j", iptChainOut)
		_ = runNFQCmd(bin, "-t", "filter", "-D", "FORWARD", "-j", iptChainFwd)
		_ = runNFQCmd(bin, "-t", "filter", "-D", "OUTPUT", "-j", iptChainDNS)

		for _, ch := range []string{iptChainMain, iptChainOut, iptChainFwd, iptChainDNS} {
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

	populateChain := func(bin, table, chain string, isOutput, allowRST bool) error {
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
		}
		for _, iface := range n.cfg.BypassInterfaces {
			iface = strings.TrimSpace(iface)
			if iface == "" || iface == "lo" || !config.ValidInterfaceName(iface) {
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
		if table == "mangle" {
			// Restore non-drop PBR connmark bits onto packet mark prior to routing lookup and return so routed flows bypass NFQUEUE.
			if err := runIPT(bin, "-t", table, "-A", chain, "-m", "connmark", "!", "--mark", "0/"+maskHex, "-m", "connmark", "!", "--mark", drpMark, "-j", "CONNMARK", "--restore-mark", "--nfmask", maskHex, "--ctmask", maskHex); err != nil {
				return err
			}
			if err := runIPT(bin, "-t", table, "-A", chain, "-m", "connmark", "!", "--mark", "0/"+maskHex, "-m", "connmark", "!", "--mark", drpMark, "-j", "RETURN"); err != nil {
				return err
			}
			// Router-local traffic bypasses prerouting DPI (mirrors nftables `fib daddr type local accept`).
			if err := runIPT(bin, "-t", table, "-A", chain, "-m", "addrtype", "--dst-type", "LOCAL", "-j", "RETURN"); err != nil {
				return err
			}
			// Drop invalid/bad-checksum packets before NFQUEUE to block TCP chaff/overlap desync attacks.
			if err := runIPT(bin, "-t", table, "-A", chain, "-m", "conntrack", "--ctstate", "INVALID", "-j", "DROP"); err != nil {
				return err
			}
		}
		if allowRST && n.cfg.RST {
			if err := runIPT(bin, "-t", table, "-A", chain, "-p", "tcp", "-m", "connmark", "--mark", drpMark, "-j", "REJECT", "--reject-with", "tcp-reset"); err != nil {
				return err
			}
		}
		if table == "mangle" && n.cfg.RST {
			// Defer TCP drop/RST to filter FORWARD where tcp-reset is legal.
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
		return runIPT(bin, "-t", table, "-A", chain, "-j", "NFQUEUE", "--queue-num", qNum, "--queue-bypass")
	}

	installFor := func(bin string) error {
		switch n.cfg.HookMode {
		case "local":
			if err := populateChain(bin, "filter", iptChainMain, false, false); err != nil {
				return err
			}
			if err := populateChain(bin, "filter", iptChainOut, true, false); err != nil {
				return err
			}
			if err := runIPT(bin, "-t", "filter", "-I", "INPUT", "1", "-j", iptChainMain); err != nil {
				return err
			}
			if err := runIPT(bin, "-t", "filter", "-I", "OUTPUT", "1", "-j", iptChainOut); err != nil {
				return err
			}
		case "forward":
			if err := populateChain(bin, "filter", iptChainMain, false, true); err != nil {
				return err
			}
			if err := runIPT(bin, "-t", "filter", "-I", "FORWARD", "1", "-j", iptChainMain); err != nil {
				return err
			}
		default: // prerouting
			if err := populateChain(bin, "mangle", iptChainMain, false, false); err != nil {
				return err
			}
			if err := runIPT(bin, "-t", "mangle", "-I", "PREROUTING", "1", "-j", iptChainMain); err != nil {
				return err
			}
			// Enforce TCP RST & drop symmetry cleanly in filter FORWARD.
			if err := createChain(bin, "filter", iptChainFwd); err != nil {
				return err
			}
			if n.cfg.RST {
				if err := runIPT(bin, "-t", "filter", "-A", iptChainFwd, "-p", "tcp", "-m", "connmark", "--mark", drpMark, "-j", "REJECT", "--reject-with", "tcp-reset"); err != nil {
					return err
				}
			}
			if err := runIPT(bin, "-t", "filter", "-A", iptChainFwd, "-m", "connmark", "--mark", drpMark, "-j", "DROP"); err != nil {
				return err
			}
			if err := runIPT(bin, "-t", "filter", "-I", "FORWARD", "1", "-j", iptChainFwd); err != nil {
				return err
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
