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
	nftTableName        = "opengfw_dpi"
	iptChainName        = "OPENGFW_DPI"
)

var _ PacketIO = (*NFQueueIO)(nil)

type nfPacket struct {
	id       uint32
	streamID uint32
	data     []byte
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
			var sid uint32
			if a.Ct != nil {
				sid = extractConntrackID(*a.Ct)
			}
			pkt := &nfPacket{
				id:       *a.PacketID,
				streamID: sid,
				data:     *a.Payload,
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
		return n.nfq.SetVerdictWithConnMark(np.id, nfqueue.NfAccept, int(n.cfg.AcceptMark))
	case protocol.VerdictDrop:
		return n.nfq.SetVerdict(np.id, nfqueue.NfDrop)
	case protocol.VerdictDropStream:
		return n.nfq.SetVerdictWithConnMark(np.id, nfqueue.NfDrop, int(n.cfg.DropMark))
	case protocol.VerdictRoutePacket:
		return n.nfq.SetVerdictWithMark(np.id, nfqueue.NfAccept, int(dec.RouteMark))
	case protocol.VerdictRouteStream:
		if dec.ResetTCP {
			// Reset current TCP connection established on default WAN so client reconnects
			// cleanly through the target WAN via the PREROUTING policy-routing set.
			return n.nfq.SetVerdictWithConnMark(np.id, nfqueue.NfDrop, int(n.cfg.DropMark))
		}
		// Mark both packet and conntrack for immediate alternate-WAN routing & fast-path bypass.
		return n.nfq.SetVerdictWithConnMark(np.id, nfqueue.NfAccept, int(dec.RouteMark))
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
		for _, hook := range []string{"PREROUTING", "FORWARD", "INPUT", "OUTPUT"} {
			_ = exec.Command(bin, "-t", "mangle", "-D", hook, "-j", iptChainName).Run()
			_ = exec.Command(bin, "-t", "filter", "-D", hook, "-j", iptChainName).Run()
		}
		_ = exec.Command(bin, "-t", "mangle", "-F", iptChainName).Run()
		_ = exec.Command(bin, "-t", "mangle", "-X", iptChainName).Run()
		_ = exec.Command(bin, "-t", "filter", "-F", iptChainName).Run()
		_ = exec.Command(bin, "-t", "filter", "-X", iptChainName).Run()
	}
	return nil
}

func (n *NFQueueIO) installNFTRules() error {
	_ = exec.Command("nft", "delete", "table", "inet", nftTableName).Run()
	script := n.buildNFTScript()
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft apply failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (n *NFQueueIO) buildNFTScript() string {
	var b strings.Builder
	fmt.Fprintf(&b, "define OGFW_QUEUE = %d\n", n.cfg.QueueNum)
	fmt.Fprintf(&b, "define OGFW_MASK = 0x%x\n", n.cfg.MarkMask)
	fmt.Fprintf(&b, "define OGFW_ACCEPT = 0x%x\n", n.cfg.AcceptMark)
	fmt.Fprintf(&b, "define OGFW_DROP = 0x%x\n\n", n.cfg.DropMark)
	fmt.Fprintf(&b, "table inet %s {\n", nftTableName)

	writeCommonHeader := func(sb *strings.Builder) {
		sb.WriteString("    iifname \"lo\" accept\n")
		sb.WriteString("    oifname \"lo\" accept\n")
		for _, iface := range n.cfg.BypassInterfaces {
			if s := strings.TrimSpace(iface); s != "" {
				fmt.Fprintf(sb, "    iifname %q accept\n", s)
				fmt.Fprintf(sb, "    oifname %q accept\n", s)
			}
		}
		for _, cidr := range n.cfg.BypassSubnets {
			if strings.Contains(cidr, ":") {
				fmt.Fprintf(sb, "    ip6 saddr %s accept\n", cidr)
				fmt.Fprintf(sb, "    ip6 daddr %s accept\n", cidr)
			} else {
				fmt.Fprintf(sb, "    ip saddr %s accept\n", cidr)
				fmt.Fprintf(sb, "    ip daddr %s accept\n", cidr)
			}
		}
		// Protected daemon sockets bypass DPI completely.
		sb.WriteString("    meta mark & $OGFW_MASK == $OGFW_ACCEPT ct mark set (ct mark & ~$OGFW_MASK) | $OGFW_ACCEPT accept\n")
		// Already-marked PBR / accepted connections fast-path out immediately.
		sb.WriteString("    ct mark & $OGFW_MASK == $OGFW_ACCEPT counter accept\n")
		// Restore non-zero policy route marks onto packets prior to routing lookup.
		sb.WriteString("    ct mark & $OGFW_MASK != 0 ct mark & $OGFW_MASK != $OGFW_DROP meta mark set (meta mark & ~$OGFW_MASK) | (ct mark & $OGFW_MASK) counter accept\n")
	}

	switch n.cfg.HookMode {
	case "local":
		b.WriteString("  chain input {\n    type filter hook input priority filter - 5; policy accept;\n")
		writeCommonHeader(&b)
		b.WriteString("    ct mark & $OGFW_MASK == $OGFW_DROP counter drop\n")
		b.WriteString("    counter queue num $OGFW_QUEUE bypass\n  }\n")
		b.WriteString("  chain output {\n    type filter hook output priority filter - 5; policy accept;\n")
		writeCommonHeader(&b)
		b.WriteString("    ct mark & $OGFW_MASK == $OGFW_DROP counter drop\n")
		b.WriteString("    counter queue num $OGFW_QUEUE bypass\n  }\n")
	case "forward":
		b.WriteString("  chain forward {\n    type filter hook forward priority filter - 5; policy accept;\n")
		writeCommonHeader(&b)
		if n.cfg.RST {
			b.WriteString("    meta l4proto tcp ct mark & $OGFW_MASK == $OGFW_DROP counter reject with tcp reset\n")
		}
		b.WriteString("    ct mark & $OGFW_MASK == $OGFW_DROP counter drop\n")
		b.WriteString("    counter queue num $OGFW_QUEUE bypass\n  }\n")
	default: // "prerouting" — optimal for Multi-WAN PBR + full router DPI
		b.WriteString("  chain prerouting {\n    type filter hook prerouting priority mangle; policy accept;\n")
		writeCommonHeader(&b)
		// Do not intercept router management traffic unless DNS snoop handles port 53 separately.
		b.WriteString("    fib daddr type local accept\n")
		if n.cfg.RST {
			b.WriteString("    meta l4proto tcp ct mark & $OGFW_MASK == $OGFW_DROP counter reject with tcp reset\n")
		}
		b.WriteString("    ct mark & $OGFW_MASK == $OGFW_DROP counter drop\n")
		b.WriteString("    counter queue num $OGFW_QUEUE bypass\n  }\n")
		// Also catch drop verdicts in forward to guarantee TCP RST symmetry.
		b.WriteString("  chain forward_enforce {\n    type filter hook forward priority filter - 5; policy accept;\n")
		if n.cfg.RST {
			b.WriteString("    meta l4proto tcp ct mark & $OGFW_MASK == $OGFW_DROP counter reject with tcp reset\n")
		}
		b.WriteString("    ct mark & $OGFW_MASK == $OGFW_DROP counter drop\n  }\n")
	}

	if n.cfg.EnableDNSSnoop && n.cfg.HookMode != "local" {
		// Capture router-local dnsmasq/AdGuardHome DNS responses sent back to LAN clients
		// so the DNS-SNI-IP correlation cache has 100% visibility.
		b.WriteString("  chain dns_snoop_out {\n    type filter hook output priority filter - 5; policy accept;\n")
		b.WriteString("    meta mark & $OGFW_MASK == $OGFW_ACCEPT accept\n")
		b.WriteString("    udp sport 53 counter queue num $OGFW_QUEUE bypass\n")
		b.WriteString("    tcp sport 53 counter queue num $OGFW_QUEUE bypass\n  }\n")
	}

	b.WriteString("}\n")
	return b.String()
}

func (n *NFQueueIO) installIPTablesRules() error {
	_ = n.removeFirewallRules()
	qNum := strconv.Itoa(int(n.cfg.QueueNum))
	accMark := fmt.Sprintf("0x%x/0x%x", n.cfg.AcceptMark, n.cfg.MarkMask)
	drpMark := fmt.Sprintf("0x%x/0x%x", n.cfg.DropMark, n.cfg.MarkMask)

	table := "filter"
	hooks := []string{"FORWARD"}
	if n.cfg.HookMode == "local" {
		hooks = []string{"INPUT", "OUTPUT"}
	} else if n.cfg.HookMode == "prerouting" {
		table = "mangle"
		hooks = []string{"PREROUTING"}
	}

	for _, bin := range []string{"iptables", "ip6tables"} {
		if _, err := exec.LookPath(bin); err != nil {
			continue
		}
		_ = exec.Command(bin, "-t", table, "-N", iptChainName).Run()
		_ = exec.Command(bin, "-t", table, "-A", iptChainName, "-i", "lo", "-j", "RETURN").Run()
		_ = exec.Command(bin, "-t", table, "-A", iptChainName, "-m", "mark", "--mark", accMark, "-j", "CONNMARK", "--save-mark").Run()
		_ = exec.Command(bin, "-t", table, "-A", iptChainName, "-m", "connmark", "--mark", accMark, "-j", "RETURN").Run()
		if n.cfg.RST && table == "filter" {
			_ = exec.Command(bin, "-t", table, "-A", iptChainName, "-p", "tcp", "-m", "connmark", "--mark", drpMark, "-j", "REJECT", "--reject-with", "tcp-reset").Run()
		}
		_ = exec.Command(bin, "-t", table, "-A", iptChainName, "-m", "connmark", "--mark", drpMark, "-j", "DROP").Run()
		_ = exec.Command(bin, "-t", table, "-A", iptChainName, "-j", "NFQUEUE", "--queue-num", qNum, "--queue-bypass").Run()
		for _, h := range hooks {
			if err := exec.Command(bin, "-t", table, "-I", h, "1", "-j", iptChainName).Run(); err != nil && bin == "iptables" {
				return err
			}
		}
		if n.cfg.EnableDNSSnoop && n.cfg.HookMode != "local" {
			_ = exec.Command(bin, "-t", "filter", "-I", "OUTPUT", "1", "-p", "udp", "--sport", "53", "-j", "NFQUEUE", "--queue-num", qNum, "--queue-bypass").Run()
		}
	}
	return nil
}

func extractConntrackID(ct []byte) uint32 {
	attrs, err := netlink.UnmarshalAttributes(ct)
	if err != nil {
		return 0
	}
	for _, a := range attrs {
		if a.Type == 12 && len(a.Data) == 4 { // CTA_ID
			return binary.BigEndian.Uint32(a.Data)
		}
	}
	return 0
}
