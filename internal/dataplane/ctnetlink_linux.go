// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//go:build linux

package dataplane

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// Linux UAPI <linux/netfilter/nfnetlink.h> and <linux/netfilter/nfnetlink_conntrack.h> constants.
const (
	nfnlSubsysCTNetlink = 1
	ipctnlMsgCTNew      = 0
	ipctnlMsgCTGet      = 1

	ctnlCTATupleOrig  = 1
	ctnlCTATupleReply = 2
	ctnlCTATupleIP    = 1
	ctnlCTAIPv4Src    = 1
	ctnlCTAIPv4Dst    = 2
	ctnlCTAIPv6Src    = 3
	ctnlCTAIPv6Dst    = 4
	ctnlCTAMark       = 8
	ctnlCTAZone       = 18
	ctnlCTAMarkMask   = 21

	ctnlNLAFNested = 0x8000
)

type ctEntryToClear struct {
	tupleOrig []byte
	hasZone   bool
	zoneBytes []byte
}

// ClearConntrackMarkBits clears all bits covered by mask across every active Linux
// IPv4 and IPv6 conntrack entry via NFNL_SUBSYS_CTNETLINK without invoking external
// CLI binaries (which are absent on minimal OpenWrt images) and without disturbing
// mark bits outside mask.
func ClearConntrackMarkBits(mask uint32) (int, error) {
	if mask == 0 {
		return 0, nil
	}
	conn, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return 0, fmt.Errorf("dial ctnetlink: %w", err)
	}
	defer conn.Close()

	cleared := 0
	var errs []string
	for _, fam := range []uint8{unix.AF_INET, unix.AF_INET6} {
		n, fErr := clearConntrackFamily(conn, fam, mask)
		cleared += n
		if fErr != nil {
			// IPv6 conntrack module may be absent on IPv4-only routers.
			if fam == unix.AF_INET6 && (errors.Is(fErr, unix.EAFNOSUPPORT) || errors.Is(fErr, unix.ENOENT)) {
				continue
			}
			errs = append(errs, fmt.Sprintf("af=%d: %v", fam, fErr))
		}
	}
	if len(errs) > 0 {
		return cleared, errors.New(strings.Join(errs, "; "))
	}
	return cleared, nil
}

// ClearConntrackMarkForIP clears mask bits on active conntrack entries matching ip
// (in either original or reply tuple) so manual unblocks or TTL expirations in NFQUEUE
// mode immediately release active retrying UDP/WireGuard flows stamped with DropMark.
func ClearConntrackMarkForIP(ip net.IP, mask uint32) (int, error) {
	if ip == nil || mask == 0 {
		return 0, nil
	}
	var family uint8
	var targetBytes []byte
	if v4 := ip.To4(); v4 != nil {
		family = unix.AF_INET
		targetBytes = v4
	} else if v6 := ip.To16(); v6 != nil {
		family = unix.AF_INET6
		targetBytes = v6
	} else {
		return 0, nil
	}
	conn, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return 0, fmt.Errorf("dial ctnetlink: %w", err)
	}
	defer conn.Close()
	return clearConntrackFamilyFiltered(conn, family, mask, targetBytes)
}

func tupleContainsIP(tupleBytes, targetIP []byte) bool {
	ad, err := netlink.NewAttributeDecoder(tupleBytes)
	if err != nil {
		return false
	}
	for ad.Next() {
		if ad.Type() != ctnlCTATupleIP {
			continue
		}
		ipAD, err := netlink.NewAttributeDecoder(ad.Bytes())
		if err != nil {
			continue
		}
		for ipAD.Next() {
			switch ipAD.Type() {
			case ctnlCTAIPv4Src, ctnlCTAIPv4Dst, ctnlCTAIPv6Src, ctnlCTAIPv6Dst:
				if bytes.Equal(ipAD.Bytes(), targetIP) {
					return true
				}
			}
		}
		if ipAD.Err() != nil {
			continue
		}
	}
	if ad.Err() != nil {
		return false
	}
	return false
}

func clearConntrackFamily(conn *netlink.Conn, family uint8, mask uint32) (int, error) {
	return clearConntrackFamilyFiltered(conn, family, mask, nil)
}

func clearConntrackFamilyFiltered(conn *netlink.Conn, family uint8, mask uint32, filterIP []byte) (int, error) {
	dumpReq := netlink.Message{
		Header: netlink.Header{
			Type:  netlink.HeaderType((nfnlSubsysCTNetlink << 8) | ipctnlMsgCTGet),
			Flags: netlink.Request | netlink.Dump,
		},
		Data: []byte{family, 0, 0, 0}, // nfgenmsg: family, NFNETLINK_V0, res_id=0
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	msgs, err := conn.Execute(dumpReq)
	if err != nil {
		return 0, err
	}

	var targets []ctEntryToClear
	for _, m := range msgs {
		if len(m.Data) <= 4 {
			continue
		}
		ad, err := netlink.NewAttributeDecoder(m.Data[4:])
		if err != nil {
			continue
		}
		var (
			ctMark     uint32
			tupleOrig  []byte
			tupleReply []byte
			zoneBytes  []byte
			hasZone    bool
		)
		for ad.Next() {
			switch ad.Type() {
			case ctnlCTATupleOrig:
				b := ad.Bytes()
				tupleOrig = append([]byte(nil), b...)
			case ctnlCTATupleReply:
				b := ad.Bytes()
				tupleReply = append([]byte(nil), b...)
			case ctnlCTAMark:
				if b := ad.Bytes(); len(b) == 4 {
					ctMark = binary.BigEndian.Uint32(b)
				}
			case ctnlCTAZone:
				b := ad.Bytes()
				zoneBytes = append([]byte(nil), b...)
				hasZone = true
			}
		}
		if ad.Err() != nil {
			continue
		}
		if (ctMark&mask) == 0 || len(tupleOrig) == 0 {
			continue
		}
		if len(filterIP) > 0 && !tupleContainsIP(tupleOrig, filterIP) && !tupleContainsIP(tupleReply, filterIP) {
			continue
		}
		targets = append(targets, ctEntryToClear{
			tupleOrig: tupleOrig,
			hasZone:   hasZone,
			zoneBytes: zoneBytes,
		})
	}

	cleared := 0
	var firstErr error
	overallDeadline := time.Now().Add(15 * time.Second)
	for _, t := range targets {
		if time.Now().After(overallDeadline) {
			if firstErr == nil {
				firstErr = fmt.Errorf("ctnetlink mark clear exceeded overall budget after %d/%d entries", cleared, len(targets))
			}
			break
		}
		ae := netlink.NewAttributeEncoder()
		ae.Bytes(ctnlCTATupleOrig|ctnlNLAFNested, t.tupleOrig)
		if t.hasZone {
			ae.Bytes(ctnlCTAZone, t.zoneBytes)
		}
		var zeroBuf [4]byte
		var maskBuf [4]byte
		binary.BigEndian.PutUint32(maskBuf[:], mask)
		ae.Bytes(ctnlCTAMark, zeroBuf[:])
		ae.Bytes(ctnlCTAMarkMask, maskBuf[:])
		attrs, err := ae.Encode()
		if err != nil {
			continue
		}
		payload := make([]byte, 4+len(attrs))
		payload[0] = family
		copy(payload[4:], attrs)
		upd := netlink.Message{
			Header: netlink.Header{
				Type:  netlink.HeaderType((nfnlSubsysCTNetlink << 8) | ipctnlMsgCTNew),
				Flags: netlink.Request | netlink.Acknowledge,
			},
			Data: payload,
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Execute(upd); err != nil {
			// Flow may have expired between dump and update.
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			// Continue clearing remaining conntrack entries instead of stranding DropMark flows.
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		cleared++
	}
	return cleared, firstErr
}
