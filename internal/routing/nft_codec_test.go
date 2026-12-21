// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package routing

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"

	"github.com/Codfish789/OpenGFW-for-OpenWrt/pkg/protocol"
)

func TestEncodeNFTSetKeyRegisterAlignment(t *testing.T) {
	// 1. dst_ip IPv4 (4 bytes)
	k, v6, err := EncodeNFTSetKey(protocol.GranularityDstIP, "198.51.100.7")
	if err != nil || v6 || len(k) != 4 || !bytes.Equal(k, net.ParseIP("198.51.100.7").To4()) {
		t.Fatalf("dst_ip v4 mismatch: len=%d v6=%v err=%v", len(k), v6, err)
	}

	// 2. dst_ip IPv6 (16 bytes)
	k, v6, err = EncodeNFTSetKey(protocol.GranularityDstIP, "2001:db8::1")
	if err != nil || !v6 || len(k) != 16 {
		t.Fatalf("dst_ip v6 mismatch: len=%d v6=%v err=%v", len(k), v6, err)
	}

	// 3. dst_endpoint IPv4 (4B IP + 2B BE port + 2B zero pad = 8B)
	k, v6, err = EncodeNFTSetKey(protocol.GranularityDstEndpoint, "198.51.100.7:8443")
	if err != nil || v6 || len(k) != 8 || binary.BigEndian.Uint16(k[4:6]) != 8443 || k[6] != 0 || k[7] != 0 {
		t.Fatalf("dst_endpoint v4 mismatch: %x err=%v", k, err)
	}

	// 4. dst_endpoint IPv6 (16B IP + 2B BE port + 2B zero pad = 20B)
	k, v6, err = EncodeNFTSetKey(protocol.GranularityDstEndpoint, "[2001:db8::1]:443")
	if err != nil || !v6 || len(k) != 20 || binary.BigEndian.Uint16(k[16:18]) != 443 || k[18] != 0 || k[19] != 0 {
		t.Fatalf("dst_endpoint v6 mismatch: len=%d err=%v", len(k), err)
	}

	// 5. src_dst_ip IPv4 (8B) & IPv6 (32B)
	k, v6, err = EncodeNFTSetKey(protocol.GranularitySrcDstIP, "192.168.1.5,198.51.100.7")
	if err != nil || v6 || len(k) != 8 {
		t.Fatalf("src_dst_ip v4 mismatch: len=%d err=%v", len(k), err)
	}
	k, v6, err = EncodeNFTSetKey(protocol.GranularitySrcDstIP, "fd00::1,2001:db8::1")
	if err != nil || !v6 || len(k) != 32 {
		t.Fatalf("src_dst_ip v6 mismatch: len=%d err=%v", len(k), err)
	}

	// 6. Malicious / mismatched family keys rejected cleanly.
	for _, bad := range []struct {
		g protocol.RouteGranularity
		k string
	}{
		{protocol.GranularityDstIP, "1.1.1.1; flush ruleset"},
		{protocol.GranularityDstEndpoint, "1.1.1.1:99999"},
		{protocol.GranularitySrcDstIP, "192.168.1.1,2001:db8::1"},
	} {
		if _, _, err := EncodeNFTSetKey(bad.g, bad.k); err == nil {
			t.Fatalf("expected error for malformed key %q (%s)", bad.k, bad.g)
		}
	}
}
