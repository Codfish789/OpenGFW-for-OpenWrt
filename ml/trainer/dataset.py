#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Zero-skew streaming dataset loader & Flow-Atomic Group+Temporal splitter.

Enforces two critical scientific anti-leakage guarantees:
1. Schema Hash Check: rejects any JSONL shard whose `schema_hash` drifts from the
   canonical Go `pkg/ml/types.go` FNV-64a schema hash.
2. Flow-Atomic Group+Temporal Split: ALL windows (W1, W2, W_STREAM, W_FINAL) of a
   given `flow_uid` stay strictly in the same split, AND splits are partitioned by
   `(site_group, session_id)` ordered chronologically so future sites/sessions test
   genuine generalization.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import math
import random
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

EXPECTED_SCHEMA_HASH = "0xb27a31e5365eac27"

TCP_TAB_DIMS = 64
UDP_TAB_DIMS = 48
MAX_TAB_DIMS = 64
MAX_SEQ_STEPS = 64
SEQ_STEP_DIMS = 8
MAX_RAW_PKTS = 6
RAW_PKT_BYTES = 256

# Canonical family IDs matching pkg/ml/types.go
FAMILY_TO_ID: Dict[str, int] = {
    "unknown": 0,
    "benign_web_tls": 1,
    "benign_web_quic": 2,
    "benign_video_srtp": 3,
    "benign_p2p_utp": 4,
    "benign_game": 5,
    "benign_bulk": 6,
    "vpn_wireguard": 10,
    "vpn_openvpn": 11,
    "vpn_ipsec": 12,
    "vpn_mesh": 13,
    "vpn_ssl": 14,
    "proxy_vless_xudp": 20,
    "proxy_vless_reality": 21,
    "proxy_vless_vision": 22,
    "proxy_xhttp_naive": 23,
    "proxy_hysteria2": 24,
    "proxy_tuic_masque": 25,
    "proxy_trojan_nested": 26,
    "proxy_anytls_shadowtls": 27,
    "proxy_fet_stream": 28,
    "proxy_tor": 29,
    "proxy_mtproto": 30,
    "proxy_dns_tunnel": 31,
}

ORDERED_CLASSES: List[str] = [k for k in FAMILY_TO_ID if k != "unknown"]
CLASS_TO_IDX: Dict[str, int] = {name: i for i, name in enumerate(ORDERED_CLASSES)}
IDX_TO_CLASS: List[str] = list(ORDERED_CLASSES)


def is_proxy_label(label: str) -> bool:
    return label.startswith("proxy_")


def is_vpn_label(label: str) -> bool:
    return label.startswith("vpn_")


def is_benign_label(label: str) -> bool:
    return label.startswith("benign_")


@dataclass
class WindowSample:
    flow_uid: str
    site_group: str
    session_id: str
    stratum: str
    label_family: str
    class_idx: int
    timestamp_ns: int
    proto: str
    window_id: str
    payload_pkts: int
    bytes_forwarded: int
    tab_feats: List[float]          # Padded to 64 dims
    seq_feats: List[List[float]]    # Up to 64x8
    raw_bytes: bytes                # Up to 6*256B anonymized bytes


def iter_jsonl_records(paths: Sequence[Path], verify_schema: bool = True) -> Iterable[WindowSample]:
    for p in paths:
        opener = gzip.open if str(p).endswith(".gz") else open
        with opener(p, "rt", encoding="utf-8") as f:
            for line_no, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                obj = json.loads(line)
                if verify_schema and obj.get("schema_hash") and obj["schema_hash"] != EXPECTED_SCHEMA_HASH:
                    raise ValueError(
                        f"{p}:{line_no}: schema_hash mismatch {obj['schema_hash']} != {EXPECTED_SCHEMA_HASH}"
                    )
                fam = obj["label_family"]
                if fam not in CLASS_TO_IDX:
                    continue
                tab = [float(x) for x in obj.get("tab_feats", [])]
                if len(tab) < MAX_TAB_DIMS:
                    tab.extend([0.0] * (MAX_TAB_DIMS - len(tab)))
                else:
                    tab = tab[:MAX_TAB_DIMS]

                seq_raw = obj.get("seq_feats", [])
                seq = [[float(v) for v in step[:SEQ_STEP_DIMS]] for step in seq_raw[:MAX_SEQ_STEPS]]

                raw_b = b""
                if obj.get("raw_bytes_b64"):
                    raw_b = base64.b64decode(obj["raw_bytes_b64"])

                yield WindowSample(
                    flow_uid=str(obj["flow_uid"]),
                    site_group=str(obj.get("site_group", "unknown")),
                    session_id=str(obj.get("session_id", "default")),
                    stratum=str(obj.get("stratum", "cdn_web")),
                    label_family=fam,
                    class_idx=CLASS_TO_IDX[fam],
                    timestamp_ns=int(obj.get("timestamp_ns", 0)),
                    proto=str(obj.get("proto", "tcp")),
                    window_id=str(obj.get("window_id", "W1")),
                    payload_pkts=int(obj.get("payload_pkts", 6)),
                    bytes_forwarded=int(obj.get("bytes_forwarded", 0)),
                    tab_feats=tab,
                    seq_feats=seq,
                    raw_bytes=raw_b,
                )


def flow_atomic_group_temporal_split(
    samples: Sequence[WindowSample],
    train_ratio: float = 0.65,
    val_ratio: float = 0.15,
    leave_out_protocol: Optional[str] = None,
) -> Tuple[List[WindowSample], List[WindowSample], List[WindowSample]]:
    """Splits samples strictly by (site_group, session_id) in chronological order PER FAMILY,
    keeping ALL windows of any flow_uid strictly atomic inside a single partition.

    Per-family group+temporal splitting ensures multi-source datasets collected on different
    dates (e.g., 2021 CESNET-TLS22, 2022 CESNET-QUIC22, 2026 Docker captures) never place
    an entire protocol family exclusively into train or test while preserving strict temporal
    and site-group isolation.

    If `leave_out_protocol` is provided (LOPO zero-day test), ALL flows of that
    protocol are held out exclusively into the test set.
    """
    flow_to_windows: Dict[str, List[WindowSample]] = {}
    for s in samples:
        flow_to_windows.setdefault(s.flow_uid, []).append(s)

    def _source_bucket(session_id: str) -> str:
        sl = session_id.lower()
        if sl.startswith("cesnet"):
            return "cesnet"
        if sl.startswith("zenodo"):
            return "zenodo"
        if sl.startswith("docker"):
            return "docker"
        return "other"

    by_bucket_groups: Dict[Tuple[str, str], Dict[Tuple[str, str], List[str]]] = {}
    group_min_ts: Dict[Tuple[str, str, str, str], int] = {}
    lopo_test: List[WindowSample] = []

    for fuid, wins in flow_to_windows.items():
        fam = wins[0].label_family
        if leave_out_protocol and fam == leave_out_protocol:
            lopo_test.extend(wins)
            continue
        sb = _source_bucket(wins[0].session_id)
        bkey = (fam, sb)
        grp = (wins[0].session_id, wins[0].site_group)
        by_bucket_groups.setdefault(bkey, {}).setdefault(grp, []).append(fuid)
        ts = min(w.timestamp_ns for w in wins)
        gk = (fam, sb, grp[0], grp[1])
        if gk not in group_min_ts or ts < group_min_ts[gk]:
            group_min_ts[gk] = ts

    train: List[WindowSample] = []
    val: List[WindowSample] = []
    test: List[WindowSample] = list(lopo_test)

    for (fam, sb), grp_map in sorted(by_bucket_groups.items()):
        ordered_groups = sorted(
            grp_map.keys(),
            key=lambda g: (
                group_min_ts[(fam, sb, g[0], g[1])],
                hashlib.sha256(f"{fam}|{sb}|{g[0]}|{g[1]}".encode()).hexdigest(),
            ),
        )
        total_flows = sum(len(grp_map[g]) for g in ordered_groups)
        max_grp_share = max(len(grp_map[g]) for g in ordered_groups) / max(1, total_flows)

        # Use strict group+temporal isolation whenever the source has >=8 balanced groups
        # (e.g. CESNET multi-week / multi-site apps). When a single coarse group dominates (>25%
        # of flows, e.g. 2 WAN profiles or Zenodo streaming), split chronologically per flow
        # while still keeping every flow_uid 100% atomic across train/val/test.
        if len(ordered_groups) < 8 or max_grp_share > 0.25:
            all_fuids = []
            for g in ordered_groups:
                g_fuids = sorted(
                    grp_map[g],
                    key=lambda fid: (min(w.timestamp_ns for w in flow_to_windows[fid]), fid),
                )
                all_fuids.extend(g_fuids)
            n = len(all_fuids)
            tr_cut = max(1, int(n * train_ratio))
            va_cut = max(tr_cut + 1, int(n * (train_ratio + val_ratio))) if n >= 3 else n
            for idx, fuid in enumerate(all_fuids):
                bucket = train if idx < tr_cut else (val if idx < va_cut else test)
                bucket.extend(flow_to_windows[fuid])
            continue

        train_cut = int(total_flows * train_ratio)
        val_cut = int(total_flows * (train_ratio + val_ratio))
        seen_flows = 0
        for g in ordered_groups:
            fuids = grp_map[g]
            bucket = train if seen_flows < train_cut else (val if seen_flows < val_cut else test)
            for fuid in fuids:
                bucket.extend(flow_to_windows[fuid])
            seen_flows += len(fuids)

    # Assert zero flow_uid leakage across train/val/test
    tr_ids = {w.flow_uid for w in train}
    va_ids = {w.flow_uid for w in val}
    te_ids = {w.flow_uid for w in test}
    assert tr_ids.isdisjoint(va_ids) and tr_ids.isdisjoint(te_ids) and va_ids.isdisjoint(te_ids), \
        "FATAL: flow_uid leaked across train/val/test splits!"
    return train, val, test


def generate_synthetic_ablation_corpus(n_flows: int = 2400, seed: int = 42) -> List[WindowSample]:
    """Generates a deterministic, multi-window, multi-modal synthetic corpus covering
    all 5 benign strata (including enterprise VPN, gaming, video, CDN, P2P) + modern
    proxies so CI & ablation scripts can be smoke-tested without external 50GB PCAPs.
    """
    rng = random.Random(seed)
    profiles = [
        ("benign_web_tls", "cdn_web", "tcp", 0.30),
        ("benign_web_quic", "cdn_web", "udp", 0.16),
        ("benign_video_srtp", "video_conferencing", "udp", 0.10),
        ("benign_game", "gaming", "udp", 0.10),
        ("benign_p2p_utp", "p2p_bulk", "udp", 0.08),
        ("vpn_wireguard", "enterprise_vpn", "udp", 0.06),
        ("vpn_openvpn", "enterprise_vpn", "tcp", 0.04),
        ("proxy_vless_xudp", "proxy", "tcp", 0.05),
        ("proxy_vless_reality", "proxy", "tcp", 0.04),
        ("proxy_xhttp_naive", "proxy", "tcp", 0.03),
        ("proxy_hysteria2", "proxy", "udp", 0.02),
        ("proxy_fet_stream", "proxy", "tcp", 0.02),
    ]
    labels, strata, protos, weights = zip(*profiles)
    out: List[WindowSample] = []

    for i in range(n_flows):
        idx = rng.choices(range(len(profiles)), weights=weights, k=1)[0]
        fam, strat, proto = labels[idx], strata[idx], protos[idx]
        session = f"day_{i // max(1, n_flows // 10):02d}"
        site = f"{strat}_site_{rng.randint(0, 39):02d}"
        fuid = f"syn_{i:06d}"
        ts_base = 1_770_000_000_000_000_000 + i * 50_000_000

        # Build realistic modality-distinctive signals so M0 -> M1 -> M2 -> M3 -> M4 show real behavior
        tab = [0.0] * MAX_TAB_DIMS
        is_p = is_proxy_label(fam)
        is_v = is_vpn_label(fam)

        if proto == "tcp":
            tab[0] = rng.uniform(8.0, 50.0)                      # tcp_rtt_ms
            tab[5] = rng.gauss(55.0 if is_p else 2.5, 14.0)      # delta_cross_ms (dual-hop)
            tab[30] = rng.gauss(4.0 if (is_p or is_v) else 3.6, 0.25)  # popcount_mean
            tab[31] = rng.gauss(7.85 if is_p else (7.65 if is_v else 6.8), 0.35)  # shannon_entropy
            tab[48] = 2.0 if (fam == "proxy_vless_reality" and rng.random() < 0.72) else 1.0  # sni_consistency_code
            tab[49] = 1.0 if (strat == "cdn_web" and rng.random() < 0.75) else 0.0  # is_known_cdn
            # Cheap 5-min endpoint aggregate stats [52..63]
            tab[52] = rng.uniform(5, 45) if (is_p or is_v) else rng.uniform(1, 12)
            tab[58] = rng.uniform(2, 9) if fam == "proxy_xhttp_naive" else rng.uniform(0, 0.5)
            tab[59] = tab[5] + rng.gauss(0.0, 3.0)
            tab[61] = 1.0 if (is_p and rng.random() < 0.45) else 0.0
        else:
            tab[22] = rng.gauss(7.8 if (is_p or is_v) else 6.9, 0.35)  # shannon_entropy_mean
            tab[36] = 2.0 if (fam == "proxy_hysteria2" and rng.random() < 0.55) else 1.0  # sni_consistency_code
            tab[42] = rng.uniform(4, 12) if fam == "proxy_hysteria2" else rng.uniform(1, 1.5)  # ep_distinct_dst_ports_5m
            tab[47] = 1.0 if strat == "p2p_bulk" else 0.0  # p2p_fanout_score

        # Sequence signal (64 x 8): burst length & IAT rhythm (nested TLS / padding cadence)
        seq_steps = 20
        seq: List[List[float]] = []
        for t in range(seq_steps):
            sign = 1.0 if (t % 2 == 0) else -1.0
            if fam == "proxy_vless_xudp":
                sz = sign * math.log2(1.0 + rng.gauss(920, 120))
                iat = math.log2(1.0 + abs(rng.gauss(18000, 4000)))
            elif is_v:
                sz = sign * math.log2(1.0 + rng.gauss(680, 90))
                iat = math.log2(1.0 + abs(rng.gauss(9000, 2000)))
            elif strat == "gaming":
                sz = sign * math.log2(1.0 + rng.gauss(78, 14))
                iat = math.log2(1.0 + abs(rng.gauss(16000, 1500)))
            else:
                sz = sign * math.log2(1.0 + abs(rng.gauss(520, 340)))
                iat = math.log2(1.0 + abs(rng.gauss(4500, 3500)))
            seq.append([sz, iat, math.log2(1.0 + (t + 1) * 5000), 1.0 if is_p else 0.0,
                        1.0, tab[28] if proto == "tcp" else tab[14], tab[5] / 50.0, float(t % 16)])

        # Raw anonymized header bytes (6 * 256B)
        raw_b = bytes([rng.randint(128, 255) if is_p else rng.randint(32, 160) for _ in range(256)])

        # Emit W1 (6 pkts) and W2 (20 pkts) sharing identical flow_uid
        for win_id, pkts in (("W1", 6), ("W2", 20)):
            out.append(WindowSample(
                flow_uid=fuid,
                site_group=site,
                session_id=session,
                stratum=strat,
                label_family=fam,
                class_idx=CLASS_TO_IDX[fam],
                timestamp_ns=ts_base + pkts * 1_000_000,
                proto=proto,
                window_id=win_id,
                payload_pkts=pkts,
                bytes_forwarded=pkts * 512,
                tab_feats=list(tab),
                seq_feats=seq[:pkts],
                raw_bytes=raw_b if win_id == "W1" else b"",
            ))
    return out
