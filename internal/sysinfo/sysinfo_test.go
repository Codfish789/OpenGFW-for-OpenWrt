// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package sysinfo

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDiscoverLANClientsMergesDHCPAndARP(t *testing.T) {
	dir := t.TempDir()
	dhcp := filepath.Join(dir, "dhcp.leases")
	arp := filepath.Join(dir, "arp")

	dhcpData := "1730000000 aa:bb:cc:dd:ee:01 192.168.1.101 laptop-pro 01:aa:bb\n" +
		"1730000000 aa:bb:cc:dd:ee:02 192.168.1.102 * *\n"
	arpData := "IP address       HW type     Flags       HW address            Mask     Device\n" +
		"192.168.1.101    0x1         0x2         aa:bb:cc:dd:ee:01     *        br-lan\n" +
		"192.168.1.150    0x1         0x2         11:22:33:44:55:66     *        br-lan\n" +
		"60.17.248.1      0x1         0x2         de:ad:be:ef:00:01     *        wan\n" +
		"192.168.100.1    0x1         0x2         de:ad:be:ef:00:02     *        eth0\n" +
		"192.168.1.199    0x1         0x0         00:00:00:00:00:00     *        br-lan\n"

	if err := os.WriteFile(dhcp, []byte(dhcpData), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(arp, []byte(arpData), 0o600); err != nil {
		t.Fatal(err)
	}

	// Default discovery excludes WAN ISP gateway (60.17.248.1 on wan) automatically.
	defaultClients := DiscoverLANClients([]string{dhcp}, arp)
	for _, c := range defaultClients {
		if c.IP == "60.17.248.1" {
			t.Fatalf("WAN ISP gateway 60.17.248.1 must never appear in LAN clients: %+v", defaultClients)
		}
	}

	// Explicit lan_interfaces=["br-lan"] keeps strictly br-lan + DHCP leases (excludes eth0 & wan).
	clients := DiscoverLANClientsForInterfaces([]string{dhcp}, arp, []string{"br-lan"})
	if len(clients) != 3 {
		t.Fatalf("expected 3 merged br-lan clients, got %+v", clients)
	}
	// Online entries sort before offline entries.
	if clients[0].IP != "192.168.1.101" || clients[0].Hostname != "laptop-pro" || !clients[0].Online || clients[0].Interface != "br-lan" {
		t.Fatalf("unexpected merged client[0]: %+v", clients[0])
	}
	if clients[1].IP != "192.168.1.150" || !clients[1].Online {
		t.Fatalf("unexpected ARP-only online client[1]: %+v", clients[1])
	}
	if clients[2].IP != "192.168.1.102" || clients[2].Online {
		t.Fatalf("unexpected DHCP-only offline client[2]: %+v", clients[2])
	}
}

func TestRunDoctorWithMockProcAndSys(t *testing.T) {
	dir := t.TempDir()
	sysMod := filepath.Join(dir, "sysmod")
	_ = os.MkdirAll(filepath.Join(sysMod, "nfnetlink_queue"), 0o755)
	_ = os.MkdirAll(filepath.Join(sysMod, "nft_queue"), 0o755)

	procMod := filepath.Join(dir, "modules")
	_ = os.WriteFile(procMod, []byte("nf_conntrack_netlink 45056 1 - Live 0x0\n"), 0o600)

	rpFilter := filepath.Join(dir, "rp_filter")
	_ = os.WriteFile(rpFilter, []byte("1\n"), 0o600)

	rep := RunDoctor(DoctorOptions{
		Backend:        "nftables",
		RoutingEnabled: true,
		SysModuleDir:   sysMod,
		ProcModules:    procMod,
		RPFilterPath:   rpFilter,
	})
	foundModOK := false
	foundRPWarn := false
	for _, c := range rep.Checks {
		if c.Name == "kmod_nfnetlink_queue" && c.Status == StatusOK {
			foundModOK = true
		}
		if c.Name == "rp_filter" && c.Status == StatusWarn {
			foundRPWarn = true
		}
	}
	if !foundModOK || !foundRPWarn {
		t.Fatalf("expected kmod_nfnetlink_queue=ok and rp_filter=warn, got %+v", rep.Checks)
	}

	// Zero-kmod AF_PACKET fallback must report warning (not unhealthy error) when queue kmods are absent.
	emptyMod := filepath.Join(dir, "empty_sysmod")
	_ = os.MkdirAll(emptyMod, 0o755)
	emptyProc := filepath.Join(dir, "empty_modules")
	_ = os.WriteFile(emptyProc, []byte("nf_tables 100 1 - Live 0x0\n"), 0o600)
	fwCfg := filepath.Join(dir, "firewall")
	_ = os.WriteFile(fwCfg, []byte("config defaults\n\toption flow_offloading '1'\n\toption flow_offloading_hw '1'\n"), 0o600)
	fbRep := RunDoctor(DoctorOptions{
		Backend:            "afpacket(br-lan)+nftables(fw4)",
		RoutingEnabled:     false,
		SysModuleDir:       emptyMod,
		ProcModules:        emptyProc,
		RPFilterPath:       rpFilter,
		FirewallConfigPath: fwCfg,
	})
	foundFallbackOK := false
	foundNFQWarn := false
	foundOffloadWarn := false
	for _, c := range fbRep.Checks {
		if c.Name == "capture_backend" && c.Status == StatusOK {
			foundFallbackOK = true
		}
		if c.Name == "kmod_nfnetlink_queue" && c.Status == StatusWarn {
			foundNFQWarn = true
		}
		if c.Name == "flow_offload" && c.Status == StatusWarn {
			foundOffloadWarn = true
		}
	}
	if !foundFallbackOK || !foundNFQWarn || !foundOffloadWarn {
		t.Fatalf("expected afpacket fallback & flow_offload doctor checks, got %+v", fbRep.Checks)
	}

	// mwan3 multi-WAN + NFQUEUE must emit a clear kernel safety warning; AF_PACKET must report OK.
	mwan3Cfg := filepath.Join(dir, "mwan3")
	_ = os.WriteFile(mwan3Cfg, []byte(
		"config interface 'wan'\n\toption enabled '1'\n"+
			"config interface 'wan2'\n\toption enabled '1'\n"+
			"config rule 'default_rule_v4'\n\toption sticky '0'\n",
	), 0o600)
	procVer := filepath.Join(dir, "version")
	_ = os.WriteFile(procVer, []byte("Linux version 6.18.66 (builder@openwrt) #0 SMP\n"), 0o600)

	nfqMwanRep := RunDoctor(DoctorOptions{
		Backend:         "nfqueue+nftables(fw4)",
		SysModuleDir:    sysMod,
		ProcModules:     procMod,
		RPFilterPath:    rpFilter,
		Mwan3ConfigPath: mwan3Cfg,
		ProcVersionPath: procVer,
	})
	afMwanRep := RunDoctor(DoctorOptions{
		Backend:         "afpacket(br-lan)+nftables(fw4)",
		SysModuleDir:    sysMod,
		ProcModules:     procMod,
		RPFilterPath:    rpFilter,
		Mwan3ConfigPath: mwan3Cfg,
		ProcVersionPath: procVer,
	})
	foundMwanWarn := false
	for _, c := range nfqMwanRep.Checks {
		if c.Name == "mwan3_nfqueue_compat" && c.Status == StatusWarn {
			foundMwanWarn = true
		}
	}
	foundMwanOK := false
	for _, c := range afMwanRep.Checks {
		if c.Name == "mwan3_nfqueue_compat" && c.Status == StatusOK {
			foundMwanOK = true
		}
	}
	if !foundMwanWarn || !foundMwanOK {
		t.Fatalf("expected mwan3_nfqueue_compat warn on NFQUEUE (%v) and ok on AF_PACKET (%v)", foundMwanWarn, foundMwanOK)
	}

	// DetectMwan3NFQueueRisk must flag Linux 6.18/6.19 + multi-WAN mwan3 as risky and Linux 6.6 as safe.
	risk618 := DetectMwan3NFQueueRisk(mwan3Cfg, procVer)
	if !risk618.MultiWAN || !risk618.RiskyKernel || risk618.KernelRelease != "6.18.66" {
		t.Fatalf("expected Linux 6.18.66 + mwan3 to report MultiWAN+RiskyKernel, got %+v", risk618)
	}
	procVer66 := filepath.Join(dir, "version_66")
	_ = os.WriteFile(procVer66, []byte("Linux version 6.6.73 (builder@openwrt) #0 SMP\n"), 0o600)
	risk66 := DetectMwan3NFQueueRisk(mwan3Cfg, procVer66)
	if !risk66.MultiWAN || risk66.RiskyKernel {
		t.Fatalf("expected Linux 6.6.73 + mwan3 to report RiskyKernel=false, got %+v", risk66)
	}

	// Software flow_offloading gated by OpenGFW ct mark in inet fw4 forward must report OK (not warn).
	swFwCfg := filepath.Join(dir, "firewall_sw")
	_ = os.WriteFile(swFwCfg, []byte("config defaults\n\toption flow_offloading '1'\n"), 0o600)
	gatedRep := RunDoctor(DoctorOptions{
		Backend:            "nfqueue+nftables(fw4)",
		SysModuleDir:       sysMod,
		ProcModules:        procMod,
		RPFilterPath:       rpFilter,
		FirewallConfigPath: swFwCfg,
		FW4ForwardRules:    "table inet fw4 {\n  chain forward {\n    meta l4proto { tcp, udp } ct mark & 0x00ff0000 == 0x00010000 flow add @ft comment \"!opengfw: Offload only OpenGFW-allowed flows\"\n  }\n}\n",
	})
	ungatedRep := RunDoctor(DoctorOptions{
		Backend:            "nfqueue+nftables(fw4)",
		SysModuleDir:       sysMod,
		ProcModules:        procMod,
		RPFilterPath:       rpFilter,
		FirewallConfigPath: swFwCfg,
		FW4ForwardRules:    "table inet fw4 {\n  chain forward {\n    meta l4proto { tcp, udp } flow add @ft comment \"!fw4: Handle flow offloading\"\n  }\n}\n",
	})
	foundGatedOK := false
	for _, c := range gatedRep.Checks {
		if c.Name == "flow_offload" && c.Status == StatusOK {
			foundGatedOK = true
		}
	}
	foundUngatedWarn := false
	for _, c := range ungatedRep.Checks {
		if c.Name == "flow_offload" && c.Status == StatusWarn {
			foundUngatedWarn = true
		}
	}
	if !foundGatedOK || !foundUngatedWarn {
		t.Fatalf("expected gated flow_offload=ok (%v) and ungated flow_offload=warn (%v)", foundGatedOK, foundUngatedWarn)
	}
}
