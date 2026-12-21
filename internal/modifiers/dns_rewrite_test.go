// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package modifiers

import (
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func TestDNSRewriteAndMalformedSafety(t *testing.T) {
	mod := &DNSRewriteModifier{}
	inst, err := mod.Compile(map[string]any{"a": "127.0.0.1", "aaaa": "::1", "ttl": 30})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	q := layers.DNS{
		ID: 0x2222, QR: false, OpCode: layers.DNSOpCodeQuery,
		Questions: []layers.DNSQuestion{{Name: []byte("ads.example"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}},
	}
	sb := gopacket.NewSerializeBuffer()
	_ = q.SerializeTo(sb, gopacket.SerializeOptions{FixLengths: true})

	out, err := inst.Rewrite(sb.Bytes())
	if err != nil {
		t.Fatalf("Rewrite failed: %v", err)
	}
	var resp layers.DNS
	if err := resp.DecodeFromBytes(out, gopacket.NilDecodeFeedback); err != nil {
		t.Fatalf("Decode rewritten DNS failed: %v", err)
	}
	if !resp.QR || len(resp.Answers) != 1 || resp.Answers[0].IP.String() != "127.0.0.1" {
		t.Fatalf("unexpected rewritten DNS response: %+v", resp.Answers)
	}

	// Malformed short / garbage payloads must return an error and NEVER panic.
	if _, err := inst.Rewrite([]byte{0x01, 0x02}); err == nil {
		t.Fatalf("expected error for truncated payload")
	}
	bad := make([]byte, 148)
	bad[0] = 1
	_, _ = inst.Rewrite(bad)
}
