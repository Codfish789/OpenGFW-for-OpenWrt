// SPDX-License-Identifier: GPL-3.0-or-later

package dataplane

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
)

func TestEncodeNFTKeysAndBlockEnforcerScript(t *testing.T) {
	v4Cli := net.ParseIP("192.168.1.50")
	v4Rem := net.ParseIP("198.51.100.77")
	v6Cli := net.ParseIP("fd00::50")
	v6Rem := net.ParseIP("2001:db8::77")

	if k, isV6 := EncodeNFTIPKey(v4Rem); isV6 || len(k) != 4 {
		t.Fatalf("unexpected v4 IP key: len=%d isV6=%v", len(k), isV6)
	}
	if k, isV6 := EncodeNFTIPKey(v6Rem); !isV6 || len(k) != 16 {
		t.Fatalf("unexpected v6 IP key: len=%d isV6=%v", len(k), isV6)
	}
	if pk, isV6, ok := EncodeNFTPairKey(v4Cli, v4Rem); !ok || isV6 || len(pk) != 8 {
		t.Fatalf("unexpected v4 pair key: len=%d isV6=%v ok=%v", len(pk), isV6, ok)
	}
	if pk, isV6, ok := EncodeNFTPairKey(v6Cli, v6Rem); !ok || !isV6 || len(pk) != 32 {
		t.Fatalf("unexpected v6 pair key: len=%d isV6=%v ok=%v", len(pk), isV6, ok)
	}
	if _, _, ok := EncodeNFTPairKey(v4Cli, v6Rem); ok {
		t.Fatalf("mismatched v4/v6 pair must be rejected")
	}

	rk4, isV6, ok := EncodeNFTRerouteTupleKey(v4Cli, v4Rem, 54321, 443)
	if !ok || isV6 || len(rk4) != 16 {
		t.Fatalf("unexpected v4 reroute 4-tuple key: len=%d isV6=%v ok=%v", len(rk4), isV6, ok)
	}
	if binary.BigEndian.Uint16(rk4[8:10]) != 54321 || binary.BigEndian.Uint16(rk4[12:14]) != 443 {
		t.Fatalf("unexpected v4 reroute ports: %x", rk4)
	}

	rk6, isV6, ok := EncodeNFTRerouteTupleKey(v6Cli, v6Rem, 54321, 443)
	if !ok || !isV6 || len(rk6) != 40 {
		t.Fatalf("unexpected v6 reroute 4-tuple key: len=%d isV6=%v ok=%v", len(rk6), isV6, ok)
	}
	if binary.BigEndian.Uint16(rk6[32:34]) != 54321 || binary.BigEndian.Uint16(rk6[36:38]) != 443 {
		t.Fatalf("unexpected v6 reroute ports: %x", rk6)
	}

	script := BuildNFTBlockEnforcerScript(true)
	for _, want := range []string{"set blocked_v4", "set blocked_pair_v4", "set reroute_rst_v4", "set reroute_rst_v6", "@reroute_rst_v4 counter reject with tcp reset"} {
		if !strings.Contains(script, want) {
			t.Fatalf("expected %q in BuildNFTBlockEnforcerScript output:\n%s", want, script)
		}
	}
}
