// SPDX-License-Identifier: GPL-3.0-or-later

package sysinfo

import (
	"bufio"
	"net"
	"os"
	"sort"
	"strings"
)

// LANClient represents a discovered local network host from DHCP leases and/or ARP table.
type LANClient struct {
	IP        string `json:"ip"`
	MAC       string `json:"mac,omitempty"`
	Hostname  string `json:"hostname,omitempty"`
	Interface string `json:"interface,omitempty"`
	Online    bool   `json:"online"`
}

const maxDiscoveredClients = 1024

// DefaultDHCPPaths lists standard OpenWrt / iStoreOS / ImmortalWrt / LEDE dnsmasq lease locations.
var DefaultDHCPPaths = []string{
	"/tmp/dhcp.leases",
	"/var/dhcp.leases",
}

// DiscoverLANClients merges OpenWrt DHCP leases and Linux /proc/net/arp neighbor entries
// into a bounded, sorted slice of LAN devices for 1-click LuCI policy selection.
func DiscoverLANClients(dhcpPaths []string, arpPath string) []LANClient {
	if len(dhcpPaths) == 0 {
		dhcpPaths = DefaultDHCPPaths
	}
	if arpPath == "" {
		arpPath = "/proc/net/arp"
	}

	byIP := make(map[string]*LANClient, 32)

	for _, path := range dhcpPaths {
		parseDHCPLeasesFile(path, byIP)
	}
	parseARPTableFile(arpPath, byIP)

	out := make([]LANClient, 0, len(byIP))
	for _, c := range byIP {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Online != out[j].Online {
			return out[i].Online
		}
		return out[i].IP < out[j].IP
	})
	if len(out) > maxDiscoveredClients {
		out = out[:maxDiscoveredClients]
	}
	return out
}

func sanitizeHostname(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "*" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw) && b.Len() < 63; i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func parseDHCPLeasesFile(path string, dst map[string]*LANClient) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		// dnsmasq format: <expiry> <mac> <ip> <hostname> [client-id]
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		mac := strings.ToLower(strings.TrimSpace(fields[1]))
		ip := net.ParseIP(strings.TrimSpace(fields[2]))
		if ip == nil {
			continue
		}
		ipStr := ip.String()
		host := sanitizeHostname(fields[3])
		c, ok := dst[ipStr]
		if !ok {
			if len(dst) >= maxDiscoveredClients {
				continue
			}
			c = &LANClient{IP: ipStr}
			dst[ipStr] = c
		}
		if c.MAC == "" && mac != "" {
			c.MAC = mac
		}
		if c.Hostname == "" && host != "" {
			c.Hostname = host
		}
	}
}

func parseARPTableFile(path string, dst map[string]*LANClient) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if first {
			first = false
			if strings.HasPrefix(line, "IP ") {
				continue
			}
		}
		// /proc/net/arp format: IP HWtype Flags HWaddress Mask Device
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		ip := net.ParseIP(fields[0])
		if ip == nil {
			continue
		}
		flags := fields[2]
		mac := strings.ToLower(fields[3])
		iface := fields[5]
		if mac == "00:00:00:00:00:00" {
			continue
		}
		online := flags != "0x0"
		ipStr := ip.String()
		c, ok := dst[ipStr]
		if !ok {
			if len(dst) >= maxDiscoveredClients {
				continue
			}
			c = &LANClient{IP: ipStr}
			dst[ipStr] = c
		}
		if c.MAC == "" {
			c.MAC = mac
		}
		if c.Interface == "" {
			c.Interface = iface
		}
		if online {
			c.Online = true
		}
	}
}
