// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package sysinfo

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// CheckStatus summarizes a single read-only environment diagnostic item.
type CheckStatus string

const (
	StatusOK    CheckStatus = "ok"
	StatusWarn  CheckStatus = "warn"
	StatusError CheckStatus = "error"
)

// DiagnosticCheck represents one read-only router environment health assertion.
type DiagnosticCheck struct {
	Name   string      `json:"name"`
	Status CheckStatus `json:"status"`
	Detail string      `json:"detail"`
}

// DoctorReport is returned by /api/v1/doctor and `opengfwd ctl doctor`.
// Diagnostics are strictly read-only and never mutate system binaries.
type DoctorReport struct {
	Healthy bool              `json:"healthy"`
	OS      string            `json:"os"`
	Arch    string            `json:"arch"`
	Backend string            `json:"backend"`
	Checks  []DiagnosticCheck `json:"checks"`
}

// DoctorOptions supplies runtime paths/context (injectable for deterministic unit tests).
type DoctorOptions struct {
	Backend            string
	RoutingEnabled     bool
	SysModuleDir       string // defaults to /sys/module
	ProcModules        string // defaults to /proc/modules
	RPFilterPath       string // defaults to /proc/sys/net/ipv4/conf/all/rp_filter
	FirewallConfigPath string // defaults to /etc/config/firewall
	FW4ForwardRules    string // optional injected `nft list chain inet fw4 forward` output for tests
	Mwan3ConfigPath    string // defaults to /etc/config/mwan3
	ProcVersionPath    string // defaults to /proc/version
}

// Mwan3NFQueueRisk summarizes Linux kernel + mwan3 multi-WAN compatibility risk for inline NFQUEUE.
type Mwan3NFQueueRisk struct {
	MultiWAN       bool
	EnabledIfaces  int
	NonStickyRules int
	KernelRelease  string
	RiskyKernel    bool // Linux 6.18.x / 6.19.x affected by nf_nat_oif_changed / CVE-2026-43084
}

// DetectMwan3NFQueueRisk inspects OpenWrt mwan3 configuration and Linux kernel version
// to detect combinations vulnerable to inline PREROUTING NFQUEUE conntrack/NAT crashes.
func DetectMwan3NFQueueRisk(mwan3ConfigPath, procVersionPath string) Mwan3NFQueueRisk {
	if mwan3ConfigPath == "" {
		mwan3ConfigPath = "/etc/config/mwan3"
	}
	if procVersionPath == "" {
		procVersionPath = "/proc/version"
	}
	var risk Mwan3NFQueueRisk
	rawMwan3, err := os.ReadFile(mwan3ConfigPath)
	if err != nil {
		return risk
	}
	risk.EnabledIfaces, risk.NonStickyRules = detectMwan3State(string(rawMwan3))
	risk.MultiWAN = risk.EnabledIfaces >= 2
	if rawVer, vErr := os.ReadFile(procVersionPath); vErr == nil {
		risk.KernelRelease = extractKernelRelease(string(rawVer))
		risk.RiskyKernel = isRiskyMwan3NFQueueKernel(risk.KernelRelease)
	}
	return risk
}

// RunDoctor performs safe, strictly read-only environment checks on router kernel
// modules, Netfilter tools, flow offloading, and multi-WAN rp_filter readiness.
func RunDoctor(opts DoctorOptions) DoctorReport {
	if opts.SysModuleDir == "" {
		opts.SysModuleDir = "/sys/module"
	}
	if opts.ProcModules == "" {
		opts.ProcModules = "/proc/modules"
	}
	if opts.RPFilterPath == "" {
		opts.RPFilterPath = "/proc/sys/net/ipv4/conf/all/rp_filter"
	}
	if opts.FirewallConfigPath == "" {
		opts.FirewallConfigPath = "/etc/config/firewall"
	}
	if opts.Mwan3ConfigPath == "" {
		opts.Mwan3ConfigPath = "/etc/config/mwan3"
	}
	if opts.ProcVersionPath == "" {
		opts.ProcVersionPath = "/proc/version"
	}

	rep := DoctorReport{
		Healthy: true,
		OS:      runtime.GOOS,
		Arch:    runtime.GOARCH,
		Backend: opts.Backend,
		Checks:  make([]DiagnosticCheck, 0, 8),
	}

	if runtime.GOOS != "linux" && opts.SysModuleDir == "/sys/module" {
		rep.Checks = append(rep.Checks, DiagnosticCheck{
			Name:   "platform",
			Status: StatusWarn,
			Detail: "non-Linux host (" + runtime.GOOS + "): kernel Netfilter module checks skipped",
		})
		return rep
	}

	loadedMods := readProcModules(opts.ProcModules)
	hasMod := func(name string) bool {
		if _, ok := loadedMods[name]; ok {
			return true
		}
		if st, err := os.Stat(filepath.Join(opts.SysModuleDir, name)); err == nil && st.IsDir() {
			return true
		}
		return false
	}

	isAFPacket := strings.HasPrefix(opts.Backend, "afpacket")
	if isAFPacket {
		rep.Checks = append(rep.Checks, DiagnosticCheck{
			Name:   "capture_backend",
			Status: StatusOK,
			Detail: opts.Backend + " (zero-kmod fallback active: full DPI + nftables block/PBR; install kmod-nfnetlink-queue + kmod-nft-queue for inline NFQUEUE/DNS rewrite)",
		})
	}

	// 1. NFQUEUE kernel support
	if hasMod("nfnetlink_queue") {
		rep.Checks = append(rep.Checks, DiagnosticCheck{
			Name:   "kmod_nfnetlink_queue",
			Status: StatusOK,
			Detail: "nfnetlink_queue module is loaded",
		})
	} else if isAFPacket {
		rep.Checks = append(rep.Checks, DiagnosticCheck{
			Name:   "kmod_nfnetlink_queue",
			Status: StatusWarn,
			Detail: "nfnetlink_queue absent (running via zero-kmod AF_PACKET fallback; bake kmod-nfnetlink-queue into custom firmware to enable inline NFQUEUE)",
		})
	} else {
		rep.Healthy = false
		rep.Checks = append(rep.Checks, DiagnosticCheck{
			Name:   "kmod_nfnetlink_queue",
			Status: StatusError,
			Detail: "missing nfnetlink_queue (install kmod-nfnetlink-queue and run modprobe nfnetlink_queue)",
		})
	}

	// 2. Firewall hook module (nft_queue for fw4 OR xt_NFQUEUE for fw3)
	hasNFTQ := hasMod("nft_queue")
	hasXTQ := hasMod("xt_NFQUEUE")
	switch {
	case hasNFTQ || hasXTQ:
		detail := ""
		if hasNFTQ {
			detail = "nft_queue active (fw4)"
		}
		if hasXTQ {
			if detail != "" {
				detail += ", "
			}
			detail += "xt_NFQUEUE active (fw3)"
		}
		rep.Checks = append(rep.Checks, DiagnosticCheck{
			Name:   "kmod_queue_hook",
			Status: StatusOK,
			Detail: detail,
		})
	case isAFPacket:
		rep.Checks = append(rep.Checks, DiagnosticCheck{
			Name:   "kmod_queue_hook",
			Status: StatusWarn,
			Detail: "nft_queue/xt_NFQUEUE absent (enforcing blocks via stock nftables sets instead)",
		})
	default:
		rep.Healthy = false
		rep.Checks = append(rep.Checks, DiagnosticCheck{
			Name:   "kmod_queue_hook",
			Status: StatusError,
			Detail: "neither nft_queue (fw4) nor xt_NFQUEUE (fw3) is loaded",
		})
	}

	// 3. Conntrack netlink module (for fast-path ct mark offload)
	if hasMod("nf_conntrack_netlink") {
		rep.Checks = append(rep.Checks, DiagnosticCheck{
			Name:   "kmod_conntrack_netlink",
			Status: StatusOK,
			Detail: "nf_conntrack_netlink is loaded",
		})
	} else {
		rep.Checks = append(rep.Checks, DiagnosticCheck{
			Name:   "kmod_conntrack_netlink",
			Status: StatusWarn,
			Detail: "nf_conntrack_netlink not detected; fast-path ct mark offload may degrade",
		})
	}

	// 4. Firewall CLI tooling
	_, errNFT := exec.LookPath("nft")
	_, errIPT := exec.LookPath("iptables")
	if errNFT == nil || errIPT == nil {
		var found []string
		if errNFT == nil {
			found = append(found, "nft")
		}
		if errIPT == nil {
			found = append(found, "iptables")
		}
		rep.Checks = append(rep.Checks, DiagnosticCheck{
			Name:   "firewall_cli",
			Status: StatusOK,
			Detail: "available: " + strings.Join(found, ", "),
		})
	} else {
		rep.Healthy = false
		rep.Checks = append(rep.Checks, DiagnosticCheck{
			Name:   "firewall_cli",
			Status: StatusError,
			Detail: "neither nft nor iptables found in PATH",
		})
	}

	// 5. iproute2 (`ip` full) for multi-WAN policy routing
	if opts.RoutingEnabled {
		if ipBin, err := exec.LookPath("ip"); err == nil {
			if ipSupportsSuppressPrefixlen(ipBin) {
				rep.Checks = append(rep.Checks, DiagnosticCheck{
					Name:   "iproute2",
					Status: StatusOK,
					Detail: "ip-full available with suppress_prefixlength support for multi-WAN policy tables",
				})
			} else {
				rep.Checks = append(rep.Checks, DiagnosticCheck{
					Name:   "iproute2",
					Status: StatusWarn,
					Detail: "ip binary lacks suppress_prefixlength (likely BusyBox ip); install ip-full for complete multi-WAN LAN bypass rules",
				})
			}
		} else {
			rep.Healthy = false
			rep.Checks = append(rep.Checks, DiagnosticCheck{
				Name:   "iproute2",
				Status: StatusError,
				Detail: "missing ip command (install ip-full)",
			})
		}

		// 6. rp_filter check (strict mode = 1 drops asymmetric multi-WAN return packets;
		// Linux evaluates max(conf.all.rp_filter, conf.<iface>.rp_filter)).
		if raw, err := os.ReadFile(opts.RPFilterPath); err == nil {
			val := strings.TrimSpace(string(raw))
			var strictIfaces []string
			if opts.RPFilterPath == "/proc/sys/net/ipv4/conf/all/rp_filter" {
				if entries, dErr := os.ReadDir("/proc/sys/net/ipv4/conf"); dErr == nil {
					for _, ent := range entries {
						name := ent.Name()
						if name == "all" || name == "default" || name == "lo" {
							continue
						}
						if b, rErr := os.ReadFile(filepath.Join("/proc/sys/net/ipv4/conf", name, "rp_filter")); rErr == nil {
							if strings.TrimSpace(string(b)) == "1" {
								strictIfaces = append(strictIfaces, name)
							}
						}
					}
				}
			}
			if val == "1" || len(strictIfaces) > 0 {
				detail := "net.ipv4.conf.all.rp_filter=" + val
				if len(strictIfaces) > 0 {
					detail += " (strict rp_filter=1 on: " + strings.Join(strictIfaces, ", ") + ")"
				}
				detail += "; set loose_rp_filter=true or rp_filter=2 for multi-WAN PBR"
				rep.Checks = append(rep.Checks, DiagnosticCheck{
					Name:   "rp_filter",
					Status: StatusWarn,
					Detail: detail,
				})
			} else {
				rep.Checks = append(rep.Checks, DiagnosticCheck{
					Name:   "rp_filter",
					Status: StatusOK,
					Detail: "net.ipv4.conf.all.rp_filter=" + val + " (multi-WAN compatible)",
				})
			}
		}
	}

	// 7. OpenWrt Flow Offloading / HWNAT check (can bypass multi-turn DPI analyzers unless
	//    software flowtable `flow add @ft` is gated by OpenGFW's ct mark in inet fw4 forward).
	if rawFW, err := os.ReadFile(opts.FirewallConfigPath); err == nil {
		swOffload, hwOffload := detectFlowOffload(string(rawFW))
		if hwOffload {
			rep.Checks = append(rep.Checks, DiagnosticCheck{
				Name:   "flow_offload",
				Status: StatusWarn,
				Detail: "hardware flow_offloading_hw enabled in firewall config; offloaded flows bypass CPU/Netfilter multi-turn DPI (Trojan/AnyTLS/Mieru)",
			})
		} else if swOffload {
			fw4Rules := opts.FW4ForwardRules
			if fw4Rules == "" && opts.FirewallConfigPath == "/etc/config/firewall" {
				fw4Rules = readFW4ForwardChain()
			}
			if detectFW4FlowOffloadGated(fw4Rules) {
				rep.Checks = append(rep.Checks, DiagnosticCheck{
					Name:   "flow_offload",
					Status: StatusOK,
					Detail: "software flow_offloading enabled and safely gated by OpenGFW ct mark in inet fw4 forward (only OpenGFW-allowed flows are offloaded)",
				})
			} else {
				rep.Checks = append(rep.Checks, DiagnosticCheck{
					Name:   "flow_offload",
					Status: StatusWarn,
					Detail: "software flow_offloading enabled in firewall config without OpenGFW ct mark gating in inet fw4 forward; established packets may bypass multi-turn DPI (Trojan/AnyTLS/Mieru)",
				})
			}
		} else {
			rep.Checks = append(rep.Checks, DiagnosticCheck{
				Name:   "flow_offload",
				Status: StatusOK,
				Detail: "flow offloading disabled (full multi-turn DPI visibility)",
			})
		}
	}

	// 8. mwan3 multi-WAN + inline NFQUEUE kernel compatibility check.
	// Holding unconfirmed ct entries in PREROUTING NFQUEUE amplifies conntrack clashes under
	// multi-WAN masquerade; on Linux 6.18/6.19 kernels, nf_nat_oif_changed() on an unconfirmed ct
	// (and concurrent nfqnl_recv_verdict CVE-2026-43084) can trigger kernel panics.
	mwanRisk := DetectMwan3NFQueueRisk(opts.Mwan3ConfigPath, opts.ProcVersionPath)
	if mwanRisk.MultiWAN {
		if isAFPacket {
			detail := "mwan3 multi-WAN detected; AF_PACKET mode avoids NFQUEUE inline reinjection and conntrack clash amplification"
			if mwanRisk.RiskyKernel {
				detail += " (safe protection active on Linux " + mwanRisk.KernelRelease + ")"
			}
			rep.Checks = append(rep.Checks, DiagnosticCheck{
				Name:   "mwan3_nfqueue_compat",
				Status: StatusOK,
				Detail: detail,
			})
		} else {
			detail := "mwan3 multi-WAN detected alongside inline NFQUEUE (PREROUTING queueing amplifies unconfirmed conntrack clashes under masquerade"
			if mwanRisk.KernelRelease != "" {
				detail += "; kernel " + mwanRisk.KernelRelease
			}
			if mwanRisk.NonStickyRules > 0 {
				detail += "; non-sticky rules (sticky=0) detected"
			}
			detail += "); enable mwan3 sticky=1 or set capture_mode='afpacket' on Linux 6.18/6.19 kernels to avoid upstream nf_nat_oif_changed / CVE-2026-43084 crashes"
			rep.Checks = append(rep.Checks, DiagnosticCheck{
				Name:   "mwan3_nfqueue_compat",
				Status: StatusWarn,
				Detail: detail,
			})
		}
	}

	return rep
}

func ipSupportsSuppressPrefixlen(ipBin string) bool {
	cctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(cctx, ipBin, "rule", "help").CombinedOutput()
	return strings.Contains(string(out), "suppress_prefixlength")
}

func detectMwan3State(uciText string) (enabledIfaces int, nonStickyRules int) {
	sectionType := ""
	ifaceEnabled := false
	ruleStickyOne := false
	ruleHasPolicy := false
	ruleExplicitNonSticky := false
	flush := func() {
		if sectionType == "interface" && ifaceEnabled {
			enabledIfaces++
		}
		// In OpenWrt mwan3, omitted `option sticky` defaults to 0 (non-sticky).
		if sectionType == "rule" && (ruleExplicitNonSticky || (ruleHasPolicy && !ruleStickyOne)) {
			nonStickyRules++
		}
		ifaceEnabled = false
		ruleStickyOne = false
		ruleHasPolicy = false
		ruleExplicitNonSticky = false
	}
	for _, line := range strings.Split(uciText, "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		fields := strings.Fields(s)
		if len(fields) >= 2 && fields[0] == "config" {
			flush()
			sectionType = strings.Trim(fields[1], "'\"")
			continue
		}
		if len(fields) >= 3 && fields[0] == "option" {
			key := strings.Trim(fields[1], "'\"")
			val := strings.Trim(fields[2], "'\"")
			if sectionType == "interface" && key == "enabled" && val == "1" {
				ifaceEnabled = true
			}
			if sectionType == "rule" {
				if key == "use_policy" && val != "" && val != "default" && val != "unreachable" && val != "blackhole" {
					ruleHasPolicy = true
				}
				if key == "sticky" {
					if val == "1" {
						ruleStickyOne = true
					} else {
						ruleExplicitNonSticky = true
					}
				}
			}
		}
	}
	flush()
	return enabledIfaces, nonStickyRules
}

func extractKernelRelease(procVersion string) string {
	fields := strings.Fields(procVersion)
	if len(fields) >= 3 && fields[0] == "Linux" && fields[1] == "version" {
		return fields[2]
	}
	return ""
}

func isRiskyMwan3NFQueueKernel(kver string) bool {
	if kver == "" {
		return false
	}
	base, _, _ := strings.Cut(kver, "-")
	parts := strings.Split(base, ".")
	if len(parts) < 2 {
		return false
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return false
	}
	return major == 6 && (minor == 18 || minor == 19)
}

func readFW4ForwardChain() string {
	nftBin, err := exec.LookPath("nft")
	if err != nil {
		return ""
	}
	cctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, nftBin, "list", "chain", "inet", "fw4", "forward").CombinedOutput()
	if err != nil {
		return ""
	}
	return string(out)
}

// detectFW4FlowOffloadGated reports whether every `flow add @...` rule in `inet fw4 forward`
// is gated by a `ct mark` predicate (e.g. OpenGFW's fw4 flow-gate include).
func detectFW4FlowOffloadGated(nftRules string) bool {
	if strings.TrimSpace(nftRules) == "" {
		return false
	}
	gated := 0
	ungated := 0
	for _, raw := range strings.Split(nftRules, "\n") {
		line := strings.TrimSpace(raw)
		if !strings.Contains(line, "flow add @") {
			continue
		}
		if strings.Contains(line, "ct mark") {
			gated++
		} else {
			ungated++
		}
	}
	return gated > 0 && ungated == 0
}

func detectFlowOffload(uciText string) (sw, hw bool) {
	for _, line := range strings.Split(uciText, "\n") {
		s := strings.TrimSpace(line)
		if strings.HasPrefix(s, "#") {
			continue
		}
		fields := strings.Fields(s)
		if len(fields) >= 3 && fields[0] == "option" {
			key := strings.Trim(fields[1], "'\"")
			val := strings.Trim(fields[2], "'\"")
			if key == "flow_offloading" && val == "1" {
				sw = true
			}
			if key == "flow_offloading_hw" && val == "1" {
				hw = true
			}
		}
	}
	return sw, hw
}

func readProcModules(path string) map[string]struct{} {
	out := make(map[string]struct{}, 64)
	raw, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 {
			out[fields[0]] = struct{}{}
		}
	}
	return out
}
