// SPDX-License-Identifier: GPL-3.0-or-later

package intel

import (
	"net"
	"time"
)

// SNIConsistency classifies how well a TLS/QUIC SNI matches the destination IP.
type SNIConsistency string

const (
	SNIConsistent SNIConsistency = "consistent" // Destination IP matches observed DNS or verified IP/CDN
	SNIMismatch   SNIConsistency = "mismatch"   // SNI belongs elsewhere; strong REALITY / spoofing signal
	SNIBareIP     SNIConsistency = "bare_ip"    // Client connected without any DNS record for dstIP
	SNIUnknown    SNIConsistency = "unknown"    // Insufficient evidence (e.g. verification timed out)
)

// Hub provides thread-safe cross-layer network intelligence shared across
// analyzers and workers (DNS snooping cache, SNI-IP consistency verifier,
// and UDP port-hopping detector).
type Hub interface {
	// RecordDNS records a forward DNS resolution (domain -> IPs) with TTL.
	RecordDNS(domain string, ips []net.IP, ttl time.Duration)

	// LookupIPDomains returns all non-expired domains recently resolved to ip.
	LookupIPDomains(ip net.IP) []string

	// MatchesDNS reports whether domain (or a wildcard parent) was recently resolved to ip.
	MatchesDNS(domain string, ip net.IP) bool

	// HasAnyDNSRecord reports whether ip appeared in any recent DNS response.
	HasAnyDNSRecord(ip net.IP) bool

	// VerifySNIConsistency correlates a TLS/QUIC SNI against the observed DNS cache,
	// shared CDN prefixes, and optional protected upstream verification.
	VerifySNIConsistency(sni string, dstIP net.IP) (SNIConsistency, string)

	// RecordUDPPort tracks destination UDP ports contacted by srcIP -> dstIP
	// within a sliding time window to detect port-hopping tunnels (e.g., Hysteria 2).
	RecordUDPPort(srcIP, dstIP net.IP, dstPort uint16, now time.Time) (distinctPorts int, hopping bool)

	// IsKnownCDN reports whether ip falls inside configured shared CDN ranges.
	IsKnownCDN(ip net.IP) bool

	// IsPrivateOrLocal reports whether ip is loopback, private, link-local, or multicast.
	IsPrivateOrLocal(ip net.IP) bool

	// InWarmup reports whether the daemon is still inside its startup DNS cache warmup window.
	InWarmup() bool

	// DNSCacheSize returns the current number of cached IP entries for observability.
	DNSCacheSize() int

	// IPInList reports whether ip matches a named offline IP/CIDR list.
	IPInList(ip net.IP, listName string) bool

	// DomainInList reports whether domain matches a named offline domain suffix list.
	DomainInList(domain, listName string) bool
}
