// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package sysinfo

import (
	"bufio"
	"context"
	"net"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"time"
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
	return DiscoverLANClientsForInterfaces(dhcpPaths, arpPath, nil)
}

// DiscoverLANClientsForInterfaces merges OpenWrt DHCP leases and Linux /proc/net/arp neighbor
// entries filtered to configured LAN interfaces (excluding WAN ISP gateways such as wan/pppoe-*).
func DiscoverLANClientsForInterfaces(dhcpPaths []string, arpPath string, lanInterfaces []string) []LANClient {
	if len(dhcpPaths) == 0 {
		dhcpPaths = DefaultDHCPPaths
	}
	if arpPath == "" {
		arpPath = "/proc/net/arp"
	}

	allowedIfaces := make(map[string]struct{}, len(lanInterfaces))
	for _, raw := range lanInterfaces {
		if iface := strings.ToLower(strings.TrimSpace(raw)); iface != "" {
			allowedIfaces[iface] = struct{}{}
		}
	}

	byIP := make(map[string]*LANClient, 32)

	for _, path := range dhcpPaths {
		parseDHCPLeasesFile(path, byIP)
	}
	parseARPTableFile(arpPath, byIP, allowedIfaces)
	if arpPath == "/proc/net/arp" {
		parseOdhcpdHostsFile("/tmp/hosts/odhcpd", byIP)
		if runtime.GOOS == "linux" {
			parseIPv6Neighbors(byIP, allowedIfaces)
		}
	}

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

func isLikelyWANInterface(iface string) bool {
	low := strings.ToLower(strings.TrimSpace(iface))
	if low == "" {
		return false
	}
	if low == "wan" || low == "wan6" || low == "wan2" || low == "wan2_6" {
		return true
	}
	for _, prefix := range []string{"wan", "pppoe-", "wwan", "usb", "lte", "modem", "tun", "wg"} {
		if strings.HasPrefix(low, prefix) {
			return true
		}
	}
	return false
}

func isPrivateOrLANIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	return ip.IsPrivate() || ip.IsLinkLocalUnicast()
}

func parseARPTableFile(path string, dst map[string]*LANClient, allowedIfaces map[string]struct{}) {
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
		ipStr := ip.String()
		_, fromDHCP := dst[ipStr]
		if len(allowedIfaces) > 0 {
			if _, ok := allowedIfaces[strings.ToLower(iface)]; !ok {
				continue
			}
		} else {
			if isLikelyWANInterface(iface) || (!fromDHCP && !isPrivateOrLANIP(ip)) {
				continue
			}
		}
		online := flags != "0x0"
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

// parseOdhcpdHostsFile reads OpenWrt odhcpd IPv6 lease hosts entries ("<ip6> <hostname>")
// to enrich dual-stack LAN clients with hostnames.
func parseOdhcpdHostsFile(path string, dst map[string]*LANClient) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ip := net.ParseIP(fields[0])
		if ip == nil || ip.To4() != nil || ip.IsLoopback() || ip.IsMulticast() {
			continue
		}
		host := sanitizeHostname(fields[1])
		ipStr := ip.String()
		c, ok := dst[ipStr]
		if !ok {
			if len(dst) >= maxDiscoveredClients {
				continue
			}
			c = &LANClient{IP: ipStr}
			dst[ipStr] = c
		}
		if c.Hostname == "" && host != "" {
			c.Hostname = host
		}
	}
}

// parseIPv6Neighbors supplements /proc/net/arp with active Linux IPv6 NDP neighbors
// filtered to LAN interfaces so dual-stack hosts appear in `ctl clients`.
func parseIPv6Neighbors(dst map[string]*LANClient, allowedIfaces map[string]struct{}) {
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ip", "-6", "neigh", "show").Output()
	if err != nil {
		return
	}
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		// Format: <ip6> dev <iface> [lladdr <mac>] [router] <STATE>
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		ip := net.ParseIP(fields[0])
		if ip == nil || ip.To4() != nil || ip.IsLoopback() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
			continue
		}
		var iface, mac string
		for i := 1; i < len(fields)-1; i++ {
			switch fields[i] {
			case "dev":
				iface = fields[i+1]
			case "lladdr":
				mac = strings.ToLower(fields[i+1])
			}
		}
		if iface == "" || mac == "" || mac == "00:00:00:00:00:00" {
			continue
		}
		if len(allowedIfaces) > 0 {
			if _, ok := allowedIfaces[strings.ToLower(iface)]; !ok {
				continue
			}
		} else if isLikelyWANInterface(iface) {
			continue
		}
		state := strings.ToUpper(fields[len(fields)-1])
		if state == "FAILED" || state == "INCOMPLETE" {
			continue
		}
		online := state == "REACHABLE" || state == "DELAY" || state == "PROBE" || state == "PERMANENT"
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
