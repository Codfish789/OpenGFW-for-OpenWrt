// SPDX-License-Identifier: LicenseRef-MITNC-1.0

package dataplane

import (
	"encoding/binary"
	"math/bits"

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

// NFQCommitBit selects the highest spare bit inside mask (not used by
// acceptMark or dropMark) as a transient skb->mark signal from userspace
// NFQUEUE verdicts to kernel post-queue chains (nftables / iptables).
// This lets the kernel atomically read-modify-write ct->mark using bitmasking
// instead of writing a full 32-bit CTA_MARK snapshot from userspace, completely
// eliminating RMW races that could clobber third-party marks (e.g., mwan3).
// Returns 0 if no spare bit is available inside mask.
func NFQCommitBit(mask, acceptMark, dropMark uint32) uint32 {
	avail := mask &^ (acceptMark | dropMark)
	if avail == 0 {
		return 0
	}
	return uint32(1) << (bits.Len32(avail) - 1)
}
