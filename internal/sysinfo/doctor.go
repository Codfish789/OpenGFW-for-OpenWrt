// SPDX-License-Identifier: GPL-3.0-or-later

package sysinfo

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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
	Mwan3ConfigPath    string // defaults to /etc/config/mwan3
	ProcVersionPath    string // defaults to /proc/version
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

	// 7. OpenWrt Flow Offloading / HWNAT check (can bypass multi-turn DPI analyzers).
	if rawFW, err := os.ReadFile(opts.FirewallConfigPath); err == nil {
		swOffload, hwOffload := detectFlowOffload(string(rawFW))
		if hwOffload || swOffload {
			mode := "software flow_offloading"
			if hwOffload {
				mode = "hardware flow_offloading_hw"
			}
			rep.Checks = append(rep.Checks, DiagnosticCheck{
				Name:   "flow_offload",
				Status: StatusWarn,
				Detail: mode + " enabled in firewall config; established packets may bypass multi-turn DPI (Trojan/AnyTLS/Mieru)",
			})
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
	// multi-WAN masquerade; on Linux 6.18+ kernels, nf_nat_oif_changed() on an unconfirmed ct
	// (and concurrent nfqnl_recv_verdict CVE-2026-43084) can trigger kernel panics.
	if rawMwan3, err := os.ReadFile(opts.Mwan3ConfigPath); err == nil {
		enabledIfaces, nonStickyRules := detectMwan3State(string(rawMwan3))
		if enabledIfaces >= 2 {
			kver := ""
			if rawVer, vErr := os.ReadFile(opts.ProcVersionPath); vErr == nil {
				kver = extractKernelRelease(string(rawVer))
			}
			if isAFPacket {
				rep.Checks = append(rep.Checks, DiagnosticCheck{
					Name:   "mwan3_nfqueue_compat",
					Status: StatusOK,
					Detail: "mwan3 multi-WAN detected; AF_PACKET mode avoids NFQUEUE inline reinjection and conntrack clash amplification",
				})
			} else {
				detail := "mwan3 multi-WAN detected alongside inline NFQUEUE (PREROUTING queueing amplifies unconfirmed conntrack clashes under masquerade"
				if kver != "" {
					detail += "; kernel " + kver
				}
				if nonStickyRules > 0 {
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
