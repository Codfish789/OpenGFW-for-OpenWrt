// SPDX-License-Identifier: GPL-3.0-or-later

package dataplane

import (
	"encoding/binary"
	"testing"

	"github.com/mdlayher/netlink"
)

func TestExtractConntrackMetaAndLosslessMarkMerge(t *testing.T) {
	idBuf := make([]byte, 4)
	markBuf := make([]byte, 4)
	binary.BigEndian.PutUint32(idBuf, 0x12345678)
	binary.BigEndian.PutUint32(markBuf, 0x00003F00) // Simulated OpenWrt mwan3 mark in lower bits

	raw, err := netlink.MarshalAttributes([]netlink.Attribute{
		{Type: ctaID, Data: idBuf},
		{Type: ctaMark, Data: markBuf},
	})
	if err != nil {
		t.Fatalf("MarshalAttributes failed: %v", err)
	}

	meta := ExtractConntrackMeta(raw)
	if meta.ID != 0x12345678 || meta.Mark != 0x00003F00 {
		t.Fatalf("unexpected ConntrackMeta: %+v", meta)
	}

	// Merging OpenGFW's route mark (0x00030000) within mask 0x00FF0000 MUST preserve mwan3's 0x00003F00!
	merged := MergeConntrackMark(meta.Mark, 0x00030000, 0x00FF0000)
	if merged != 0x00033F00 {
		t.Fatalf("expected lossless merged mark 0x00033f00, got 0x%08x", merged)
	}

	// Switching from AcceptMark to DropMark still preserves external bits.
	merged2 := MergeConntrackMark(merged, 0x00020000, 0x00FF0000)
	if merged2 != 0x00023F00 {
		t.Fatalf("expected 0x00023f00, got 0x%08x", merged2)
	}
}
