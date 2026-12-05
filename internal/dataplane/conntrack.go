// SPDX-License-Identifier: GPL-3.0-or-later

package dataplane

import (
	"encoding/binary"

	"github.com/mdlayher/netlink"
)

const (
	ctaMark = 8  // Linux nfnetlink_conntrack CTA_MARK
	ctaID   = 12 // Linux nfnetlink_conntrack CTA_ID
)

// ConntrackMeta holds metadata decoded from NFQA_CT netlink attributes.
type ConntrackMeta struct {
	ID   uint32
	Mark uint32
}

// ExtractConntrackMeta decodes both CTA_ID and CTA_MARK from raw NFQUEUE
// conntrack attributes without allocating extra buffers.
func ExtractConntrackMeta(ct []byte) ConntrackMeta {
	if len(ct) == 0 {
		return ConntrackMeta{}
	}
	attrs, err := netlink.UnmarshalAttributes(ct)
	if err != nil {
		return ConntrackMeta{}
	}
	var meta ConntrackMeta
	for _, a := range attrs {
		if len(a.Data) != 4 {
			continue
		}
		switch a.Type {
		case ctaID:
			meta.ID = binary.BigEndian.Uint32(a.Data)
		case ctaMark:
			meta.Mark = binary.BigEndian.Uint32(a.Data)
		}
	}
	return meta
}

// MergeConntrackMark updates only the bits inside mask while preserving all
// external bits (e.g., OpenWrt mwan3, pbr, QoS, or WireGuard marks).
func MergeConntrackMark(origMark, newMark, mask uint32) uint32 {
	if mask == 0 {
		return newMark
	}
	return (origMark & ^mask) | (newMark & mask)
}
