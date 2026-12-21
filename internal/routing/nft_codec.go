// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package routing

import (
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

// EncodeNFTSetKey encodes a validated route key into the exact binary byte
// layout expected by Linux nf_tables Netlink set elements (each concatenated
// field padded to a 4-byte register boundary per kernel nft_set_elem rules):
//   - dst_ip:       4B (IPv4) | 16B (IPv6)
//   - dst_endpoint: 4B IPv4 + 2B BE port + 2B zero pad (8B) | 16B IPv6 + 2B BE port + 2B pad (20B)
//   - src_dst_ip:   4B src + 4B dst (8B) | 16B src + 16B dst (32B)
func EncodeNFTSetKey(gran protocol.RouteGranularity, key string) (encoded []byte, isIPv6 bool, err error) {
	switch gran {
	case protocol.GranularityDstEndpoint:
		host, portStr, splitErr := net.SplitHostPort(key)
		if splitErr != nil {
			return nil, false, fmt.Errorf("invalid dst_endpoint key %q: %w", key, splitErr)
		}
		ip := net.ParseIP(host)
		port, pErr := strconv.Atoi(portStr)
		if ip == nil || pErr != nil || port < 1 || port > 65535 {
			return nil, false, fmt.Errorf("invalid dst_endpoint key %q", key)
		}
		if v4 := ip.To4(); v4 != nil {
			out := make([]byte, 8)
			copy(out[0:4], v4)
			binary.BigEndian.PutUint16(out[4:6], uint16(port))
			return out, false, nil
		}
		v6 := ip.To16()
		out := make([]byte, 20)
		copy(out[0:16], v6)
		binary.BigEndian.PutUint16(out[16:18], uint16(port))
		return out, true, nil

	case protocol.GranularitySrcDstIP:
		srcStr, dstStr, ok := strings.Cut(key, ",")
		if !ok {
			return nil, false, fmt.Errorf("invalid src_dst_ip key %q", key)
		}
		srcIP := net.ParseIP(strings.TrimSpace(srcStr))
		dstIP := net.ParseIP(strings.TrimSpace(dstStr))
		if srcIP == nil || dstIP == nil {
			return nil, false, fmt.Errorf("invalid IP in src_dst_ip key %q", key)
		}
		src4, dst4 := srcIP.To4(), dstIP.To4()
		if (src4 == nil) != (dst4 == nil) {
			return nil, false, fmt.Errorf("mismatched IP families in src_dst_ip key %q", key)
		}
		if src4 != nil {
			out := make([]byte, 8)
			copy(out[0:4], src4)
			copy(out[4:8], dst4)
			return out, false, nil
		}
		out := make([]byte, 32)
		copy(out[0:16], srcIP.To16())
		copy(out[16:32], dstIP.To16())
		return out, true, nil

	default:
		ip := net.ParseIP(strings.TrimSpace(key))
		if ip == nil {
			return nil, false, fmt.Errorf("invalid IP key %q", key)
		}
		if v4 := ip.To4(); v4 != nil {
			out := make([]byte, 4)
			copy(out, v4)
			return out, false, nil
		}
		out := make([]byte, 16)
		copy(out, ip.To16())
		return out, true, nil
	}
}
