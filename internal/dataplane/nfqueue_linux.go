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

var _ PacketIO = (*NFQueueIO)(nil)

type nfPacket struct {
	id         uint32
	streamID   uint32
	origCtMark uint32
	data       []byte
}

func (p *nfPacket) StreamID() uint32 { return p.streamID }
func (p *nfPacket) Data() []byte     { return p.data }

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
			pkt := &nfPacket{
				id:         *a.PacketID,
				streamID:   sid,
				origCtMark: ctMeta.Mark,
				data:       *a.Payload,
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
		merged := MergeConntrackMark(np.origCtMark, dec.RouteMark, n.cfg.MarkMask)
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

func (n *NFQueueIO) removeFirewallRules() error {
	if n.useNFT {
		_ = exec.Command("nft", "delete", "table", "inet", nftTableName).Run()
		return nil
	}
	for _, bin := range []string{"iptables", "ip6tables"} {
		for _, hook := range []string{"PREROUTING", "FORWARD", "INPUT"} {
			_ = exec.Command(bin, "-t", "mangle", "-D", hook, "-j", iptChainMain).Run()
			_ = exec.Command(bin, "-t", "filter", "-D", hook, "-j", iptChainMain).Run()
		}
		_ = exec.Command(bin, "-t", "filter", "-D", "OUTPUT", "-j", iptChainOut).Run()
		_ = exec.Command(bin, "-t", "filter", "-D", "FORWARD", "-j", iptChainFwd).Run()
		_ = exec.Command(bin, "-t", "filter", "-D", "OUTPUT", "-j", iptChainDNS).Run()

		for _, ch := range []string{iptChainMain, iptChainOut, iptChainFwd, iptChainDNS} {
			_ = exec.Command(bin, "-t", "mangle", "-F", ch).Run()
			_ = exec.Command(bin, "-t", "mangle", "-X", ch).Run()
			_ = exec.Command(bin, "-t", "filter", "-F", ch).Run()
			_ = exec.Command(bin, "-t", "filter", "-X", ch).Run()
		}
	}
	return nil
}

func (n *NFQueueIO) installNFTRules() error {
	_ = exec.Command("nft", "delete", "table", "inet", nftTableName).Run()
	script := BuildNFTScript(n.cfg)
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft apply failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (n *NFQueueIO) installIPTablesRules() error {
	_ = n.removeFirewallRules()
	qNum := strconv.Itoa(int(n.cfg.QueueNum))
	accMark := fmt.Sprintf("0x%x/0x%x", n.cfg.AcceptMark, n.cfg.MarkMask)
	drpMark := fmt.Sprintf("0x%x/0x%x", n.cfg.DropMark, n.cfg.MarkMask)
	maskHex := fmt.Sprintf("0x%x", n.cfg.MarkMask)

	populateChain := func(bin, table, chain string, isOutput, allowRST bool) {
		_ = exec.Command(bin, "-t", table, "-N", chain).Run()
		if isOutput {
			_ = exec.Command(bin, "-t", table, "-A", chain, "-o", "lo", "-j", "RETURN").Run()
		} else {
			_ = exec.Command(bin, "-t", table, "-A", chain, "-i", "lo", "-j", "RETURN").Run()
		}
		_ = exec.Command(bin, "-t", table, "-A", chain, "-m", "mark", "--mark", accMark, "-j", "CONNMARK", "--save-mark", "--nfmask", maskHex, "--ctmask", maskHex).Run()
		_ = exec.Command(bin, "-t", table, "-A", chain, "-m", "connmark", "--mark", accMark, "-j", "RETURN").Run()
		if table == "mangle" {
			// Restore non-drop PBR connmark bits onto packet mark prior to routing lookup.
			_ = exec.Command(bin, "-t", table, "-A", chain, "-m", "connmark", "!", "--mark", "0/"+maskHex, "-m", "connmark", "!", "--mark", drpMark, "-j", "CONNMARK", "--restore-mark", "--nfmask", maskHex, "--ctmask", maskHex).Run()
		}
		if allowRST && n.cfg.RST {
			_ = exec.Command(bin, "-t", table, "-A", chain, "-p", "tcp", "-m", "connmark", "--mark", drpMark, "-j", "REJECT", "--reject-with", "tcp-reset").Run()
		}
		if table == "mangle" && n.cfg.RST {
			// Defer TCP drop/RST to filter FORWARD where tcp-reset is legal.
			_ = exec.Command(bin, "-t", table, "-A", chain, "!", "-p", "tcp", "-m", "connmark", "--mark", drpMark, "-j", "DROP").Run()
			_ = exec.Command(bin, "-t", table, "-A", chain, "-m", "connmark", "--mark", drpMark, "-j", "RETURN").Run()
		} else {
			_ = exec.Command(bin, "-t", table, "-A", chain, "-m", "connmark", "--mark", drpMark, "-j", "DROP").Run()
		}
		_ = exec.Command(bin, "-t", table, "-A", chain, "-j", "NFQUEUE", "--queue-num", qNum, "--queue-bypass").Run()
	}

	for _, bin := range []string{"iptables", "ip6tables"} {
		if _, err := exec.LookPath(bin); err != nil {
			continue
		}
		switch n.cfg.HookMode {
		case "local":
			populateChain(bin, "filter", iptChainMain, false, false)
			populateChain(bin, "filter", iptChainOut, true, false)
			if err := exec.Command(bin, "-t", "filter", "-I", "INPUT", "1", "-j", iptChainMain).Run(); err != nil && bin == "iptables" {
				return err
			}
			if err := exec.Command(bin, "-t", "filter", "-I", "OUTPUT", "1", "-j", iptChainOut).Run(); err != nil && bin == "iptables" {
				return err
			}
		case "forward":
			populateChain(bin, "filter", iptChainMain, false, true)
			if err := exec.Command(bin, "-t", "filter", "-I", "FORWARD", "1", "-j", iptChainMain).Run(); err != nil && bin == "iptables" {
				return err
			}
		default: // prerouting
			populateChain(bin, "mangle", iptChainMain, false, false)
			if err := exec.Command(bin, "-t", "mangle", "-I", "PREROUTING", "1", "-j", iptChainMain).Run(); err != nil && bin == "iptables" {
				return err
			}
			// Enforce TCP RST & drop symmetry cleanly in filter FORWARD.
			_ = exec.Command(bin, "-t", "filter", "-N", iptChainFwd).Run()
			if n.cfg.RST {
				_ = exec.Command(bin, "-t", "filter", "-A", iptChainFwd, "-p", "tcp", "-m", "connmark", "--mark", drpMark, "-j", "REJECT", "--reject-with", "tcp-reset").Run()
			}
			_ = exec.Command(bin, "-t", "filter", "-A", iptChainFwd, "-m", "connmark", "--mark", drpMark, "-j", "DROP").Run()
			_ = exec.Command(bin, "-t", "filter", "-I", "FORWARD", "1", "-j", iptChainFwd).Run()
		}

		if n.cfg.EnableDNSSnoop && n.cfg.HookMode != "local" {
			_ = exec.Command(bin, "-t", "filter", "-N", iptChainDNS).Run()
			_ = exec.Command(bin, "-t", "filter", "-A", iptChainDNS, "-m", "mark", "--mark", accMark, "-j", "RETURN").Run()
			_ = exec.Command(bin, "-t", "filter", "-A", iptChainDNS, "-p", "udp", "--sport", "53", "-j", "NFQUEUE", "--queue-num", qNum, "--queue-bypass").Run()
			_ = exec.Command(bin, "-t", "filter", "-A", iptChainDNS, "-p", "tcp", "--sport", "53", "-j", "NFQUEUE", "--queue-num", qNum, "--queue-bypass").Run()
			_ = exec.Command(bin, "-t", "filter", "-I", "OUTPUT", "1", "-j", iptChainDNS).Run()
		}
	}
	return nil
}
