// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//go:build linux

package dataplane

import (
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/config"
	"github.com/Codfish789/OpenGFW-for-OpenWrt/internal/sysinfo"
)

func kernelHasModule(name string) bool {
	if st, err := os.Stat(filepath.Join("/sys/module", name)); err == nil && st.IsDir() {
		return true
	}
	raw, err := os.ReadFile("/proc/modules")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] == name {
			return true
		}
	}
	return false
}

func nfqueueKernelReady(cfg config.IOConfig) bool {
	if !kernelHasModule("nfnetlink_queue") {
		return false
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
	if useNFT {
		return kernelHasModule("nft_queue")
	}
	return kernelHasModule("xt_NFQUEUE")
}

// NewPacketIO selects NFQUEUE when kernel queue modules are available, or automatically
// falls back to zero-kmod AF_PACKET + nftables enforcement when capture_mode is "auto".
func NewPacketIO(cfg config.IOConfig, logger *slog.Logger) (PacketIO, error) {
	if logger == nil {
		logger = slog.Default()
	}
	switch strings.ToLower(strings.TrimSpace(cfg.CaptureMode)) {
	case "nfqueue":
		return NewNFQueueIO(cfg, logger)
	case "afpacket":
		return NewAFPacketIO(cfg, logger)
	default: // "auto"
		if nfqueueKernelReady(cfg) {
			// Proactively avoid upstream Linux 6.18/6.19 nf_nat_oif_changed / CVE-2026-43084
			// kernel panics when multi-WAN mwan3 is active by switching auto mode to safe AF_PACKET.
			if risk := sysinfo.DetectMwan3NFQueueRisk("", ""); risk.MultiWAN && risk.RiskyKernel {
				logger.Warn("mwan3 multi-WAN detected on Linux 6.18/6.19 kernel (upstream nf_nat_oif_changed / CVE-2026-43084 risk); capture_mode=auto switching to safe AF_PACKET + nftables dataplane (set capture_mode='nfqueue' explicitly to override)",
					slog.String("kernel", risk.KernelRelease),
					slog.Int("mwan3_ifaces", risk.EnabledIfaces),
					slog.Int("non_sticky_rules", risk.NonStickyRules))
				return NewAFPacketIO(cfg, logger)
			}
			return NewNFQueueIO(cfg, logger)
		}
		logger.Warn("kernel lacks nfnetlink_queue/nft_queue; automatically activating zero-kmod AF_PACKET + nftables dataplane fallback")
		return NewAFPacketIO(cfg, logger)
	}
}
