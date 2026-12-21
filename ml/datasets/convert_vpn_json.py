#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-MITNC-1.0
"""Converts Zenodo EncryptedVPN (7301756) JSON packet-burst captures (WireGuard, OpenVPN, SSTP)
into CESNET-compatible PPI CSV.gz files for zero-skew extraction by Go `ogml-extract`.
"""

from __future__ import annotations

import csv
import datetime as dt
import gzip
import json
from pathlib import Path
from typing import Dict, List, Tuple


def parse_ts_ms(s: str) -> float:
    try:
        t = dt.datetime.strptime(s, "%Y-%m-%d %H:%M:%S.%f")
        return t.timestamp() * 1000.0
    except Exception:
        return 0.0


def convert_dir(raw_dir: Path, out_dir: Path, pkts_per_slice: int = 36, max_slices_per_file: int = 600) -> Dict[str, Tuple[Path, str]]:
    out_dir.mkdir(parents=True, exist_ok=True)
    grouped: Dict[str, List[Tuple[str, str, str, int, int, List[List[float]]]]] = {}
    raw_flow_counts: Dict[str, int] = {}

    for jf in sorted(raw_dir.glob("*.json")):
        low = jf.name.lower()
        if "wireguard" in low:
            fam = "vpn_wireguard"
        elif "openvpn" in low:
            fam = "vpn_openvpn"
        elif "sstp" in low or "pptp" in low:
            fam = "vpn_ssl"
        else:
            continue

        app_tag = jf.stem.split("__")[-1]
        try:
            flows = json.loads(jf.read_text(encoding="utf-8"))
        except Exception:
            continue

        slices = 0
        for fi, flow in enumerate(flows):
            if slices >= max_slices_per_file:
                break
            proto_num = 17 if str(flow.get("ip_proto", "")).lower() == "udp" else 6
            dst_port = int(flow.get("port_dst") or (51820 if fam == "vpn_wireguard" else 1194))
            xpkts = flow.get("x_packets") or []
            if len(xpkts) < 6:
                continue

            orig_flow_id = f"zenodo_{jf.stem}_raw{fi}"
            emitted_for_flow = False
            for start in range(0, len(xpkts) - 5, pkts_per_slice):
                if slices >= max_slices_per_file:
                    break
                chunk = xpkts[start : start + pkts_per_slice]
                iats: List[float] = []
                dirs: List[int] = []
                sizes: List[int] = []
                flow_src_ip = str(flow.get("ip_src") or "")
                inferred_dir_count = 0
                prev_ms = parse_ts_ms(str(chunk[0].get("timestamp_start", "")))
                for idx, pkt in enumerate(chunk):
                    cur_ms = parse_ts_ms(str(pkt.get("timestamp_start", "")))
                    iat = max(0.0, min(5000.0, cur_ms - prev_ms)) if prev_ms > 0 and cur_ms > 0 else 12.0
                    prev_ms = cur_ms if cur_ms > 0 else prev_ms
                    total_b = int(pkt.get("bytes") or 128)
                    n_p = max(1, int(pkt.get("packets") or 1))
                    avg_sz = max(32, min(1440, total_b // n_p))
                    # Prefer authentic direction metadata when present in the JSON burst record;
                    # only fall back to neutral alternating bursts if the source lacks direction.
                    raw_dir = pkt.get("direction", pkt.get("dir"))
                    if raw_dir in (1, "1", "c2s", "out", "outbound", "forward", True):
                        d = 1
                    elif raw_dir in (-1, "-1", 0, "0", "s2c", "in", "inbound", "backward", False):
                        d = -1
                    elif flow_src_ip and pkt.get("ip_src"):
                        d = 1 if str(pkt.get("ip_src")) == flow_src_ip else -1
                    else:
                        inferred_dir_count += 1
                        d = 1 if (idx % 2 == 0) else -1
                    iats.append(round(iat, 2))
                    dirs.append(d)
                    sizes.append(avg_sz)
                if inferred_dir_count == len(chunk) and slices == 0:
                    print(
                        f"[convert_vpn_json] note: {jf.name} lacks per-burst direction metadata; "
                        "using neutral alternating direction (burst-approximated PPI)",
                        flush=True,
                    )
                grouped.setdefault(fam, []).append((
                    f"{fam}_{app_tag}_{fi}_{start}",
                    orig_flow_id,
                    f"{fam}_{app_tag}",
                    proto_num,
                    dst_port,
                    [iats, dirs, sizes],
                ))
                slices += 1
                emitted_for_flow = True
            if emitted_for_flow:
                raw_flow_counts[fam] = raw_flow_counts.get(fam, 0) + 1

    outputs: Dict[str, Tuple[Path, str]] = {}
    for fam, rows in grouped.items():
        out_csv = out_dir / f"zenodo_{fam}.csv.gz"
        with gzip.open(out_csv, "wt", encoding="utf-8", newline="") as f:
            w = csv.writer(f)
            w.writerow(["ID", "ORIG_FLOW_ID", "PROTOCOL", "DST_PORT", "APP", "CATEGORY", "PPI"])
            for rid, orig_fid, app, pnum, dport, ppi in rows:
                w.writerow([rid, orig_fid, pnum, dport, app, "VPN", json.dumps(ppi)])
        outputs[fam] = (out_csv, str(len(rows)))
        print(
            f"[convert_vpn_json] {fam}: raw_flows={raw_flow_counts.get(fam, 0)} "
            f"slices={len(rows)} -> {out_csv}",
            flush=True,
        )
    return outputs


if __name__ == "__main__":
    convert_dir(Path("ml/datasets/raw/zenodo-vpnbench"), Path("ml/datasets/raw/zenodo-vpn-csv"))
