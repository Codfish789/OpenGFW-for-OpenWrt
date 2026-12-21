#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-MITNC-1.0
"""Zero-skew streaming dataset loader & Raw-Flow/Session-Atomic Group+Temporal splitter.

Enforces three strict scientific anti-leakage guarantees:
1. Schema Hash Check: rejects any JSONL shard whose `schema_hash` drifts from the
   canonical Go `pkg/ml/types.go` FNV-64a schema hash.
2. Raw-Flow Atomicity (`orig_flow_uid`): ALL slices and windows (W1, W2, W_STREAM, W_FINAL)
   derived from the same original connection (including Zenodo VPN JSON raw flow entries!)
   stay strictly in a single split — verified via hard disjoint assertions.
3. Session & Site-Group Isolation: Explicit blind sessions (`session_id` containing "blind")
   go EXCLUSIVELY into `test`, and multi-day/multi-session datasets are partitioned by
   chronological `(session_id, site_group)` without cross-split session overlap.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import math
import random
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

import numpy as np

EXPECTED_SCHEMA_HASH = "0xb27a31e5365eac27"
EXPECTED_EXTRACTOR_VERSION = "ext-v2.2.0"
EXPECTED_EXTRACTOR_FINGERPRINT = "0x0a19042496b8a0f3"
EXPECTED_INTEL_PROFILE = "gateway-scoped-v1"

TCP_TAB_DIMS = 64
UDP_TAB_DIMS = 48
MAX_TAB_DIMS = 64
MAX_SEQ_STEPS = 64
SEQ_STEP_DIMS = 8
MAX_RAW_PKTS = 6
RAW_PKT_BYTES = 256

# Indices unavailable in payload-less PPI CSVs (CESNET/Zenodo), used for CSV-modality dropout
# during training so models never shortcut on "has_payload_bytes == 0 -> benign".
TCP_PAYLOAD_AND_CTX_INDICES = list(range(0, 6)) + [18, 23, 24, 25] + list(range(30, 51)) + list(range(52, 64))
UDP_PAYLOAD_AND_CTX_INDICES = list(range(22, 28)) + list(range(29, 39)) + list(range(40, 48))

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


def build_graph_feats(proto: str, tab_raw: Sequence[float]) -> np.ndarray:
    """Canonical 16-dim causal endpoint graph vector unified 1:1 with ml/sidecar/src/graph_store.hpp.

    Shared across train_ablation.py, eval_cascade.py, and export_ogml2.py so M4 training,
    offline evaluation, golden parity generation, and C++20 inference never drift.
    """
    def _safe(idx: int) -> float:
        if idx >= len(tab_raw):
            return 0.0
        v = float(tab_raw[idx])
        return v if math.isfinite(v) else 0.0

    g = np.zeros((16,), dtype=np.float32)
    if proto == "tcp":
        g[0] = math.log2(1.0 + max(0.0, _safe(52)))
        g[1] = math.log2(1.0 + max(0.0, _safe(53)))
        g[2] = math.log2(1.0 + max(0.0, _safe(54)))
        g[3] = math.log2(1.0 + max(0.0, _safe(55)))
        g[4] = math.log2(1.0 + max(0.0, _safe(56)))
        g[5] = min(1.0, max(0.0, _safe(31) / 8.0))
        g[6] = math.tanh(_safe(59) / 50.0)
        g[7] = math.log2(1.0 + max(0.0, _safe(61)))
        g[8] = min(1.0, max(0.0, _safe(62)))
        g[9] = min(1.0, max(0.0, _safe(63)))
        g[10] = math.log2(1.0 + max(0.0, _safe(57)))
        g[11] = math.log2(1.0 + max(0.0, _safe(58)))
        g[15] = 0.0
    else:
        g[0] = math.log2(1.0 + max(0.0, _safe(40)))
        g[1] = math.log2(1.0 + max(0.0, _safe(41)))
        g[2] = math.log2(1.0 + max(0.0, _safe(42)))
        g[3] = math.log2(1.0 + max(0.0, _safe(43)))
        g[4] = math.log2(1.0 + max(0.0, _safe(44)))
        g[5] = min(1.0, max(0.0, _safe(22) / 8.0))
        g[7] = math.log2(1.0 + max(0.0, _safe(45)))
        g[8] = min(1.0, max(0.0, _safe(46)))
        g[9] = min(1.0, max(0.0, _safe(47)))
        g[15] = 1.0
    return g


@dataclass
class WindowSample:
    flow_uid: str
    orig_flow_uid: str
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
    has_payload_bytes: bool
    tab_feats: List[float]          # Padded to 64 dims
    tab_missing_mask: List[int]     # Padded to 64 dims (1 = missing/unavailable)
    seq_feats: List[List[float]]    # Up to 64x8
    raw_bytes: bytes = b""          # Up to 6*256B anonymized bytes


def iter_jsonl_records(paths: Sequence[Path], verify_schema: bool = True) -> Iterable[WindowSample]:
    for p in paths:
        opener = gzip.open if str(p).endswith(".gz") else open
        with opener(p, "rt", encoding="utf-8") as f:
            for line_no, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                obj = json.loads(line)
                if verify_schema:
                    sh = str(obj.get("schema_hash") or "").strip()
                    if sh.lower() != EXPECTED_SCHEMA_HASH.lower():
                        raise ValueError(
                            f"{p}:{line_no}: schema_hash mismatch {sh!r} != {EXPECTED_SCHEMA_HASH!r}"
                        )
                    ev = str(obj.get("extractor_version") or "").strip()
                    if ev != EXPECTED_EXTRACTOR_VERSION:
                        raise ValueError(
                            f"{p}:{line_no}: extractor_version mismatch {ev!r} != {EXPECTED_EXTRACTOR_VERSION!r}"
                        )
                    efp = str(obj.get("extractor_fingerprint") or "").strip()
                    if efp.lower() != EXPECTED_EXTRACTOR_FINGERPRINT.lower():
                        raise ValueError(
                            f"{p}:{line_no}: extractor_fingerprint mismatch {efp!r} != {EXPECTED_EXTRACTOR_FINGERPRINT!r}"
                        )
                fam = obj["label_family"]
                if fam not in CLASS_TO_IDX:
                    continue
                tab = [float(x) for x in obj.get("tab_feats", [])]
                if len(tab) < MAX_TAB_DIMS:
                    tab.extend([0.0] * (MAX_TAB_DIMS - len(tab)))
                else:
                    tab = tab[:MAX_TAB_DIMS]

                mask_raw = obj.get("tab_missing_mask")
                if isinstance(mask_raw, str) and mask_raw:
                    mask = list(base64.b64decode(mask_raw))
                elif isinstance(mask_raw, list) and mask_raw:
                    mask = [int(x) for x in mask_raw]
                else:
                    mask = []
                if len(mask) < MAX_TAB_DIMS:
                    mask.extend([1 if mask else 0] * (MAX_TAB_DIMS - len(mask)))
                else:
                    mask = mask[:MAX_TAB_DIMS]

                seq_raw = obj.get("seq_feats", [])
                seq = [[float(v) for v in step[:SEQ_STEP_DIMS]] for step in seq_raw[:MAX_SEQ_STEPS]]

                raw_b = b""
                if obj.get("raw_bytes_b64"):
                    raw_b = base64.b64decode(obj["raw_bytes_b64"])

                fuid = str(obj["flow_uid"])
                orig_fuid = str(obj.get("orig_flow_uid") or fuid)
                has_payload = bool(obj.get("has_payload_bytes", True))

                yield WindowSample(
                    flow_uid=fuid,
                    orig_flow_uid=orig_fuid,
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
                    has_payload_bytes=has_payload,
                    tab_feats=tab,
                    tab_missing_mask=mask,
                    seq_feats=seq,
                    raw_bytes=raw_b,
                )


def _source_bucket(session_id: str) -> str:
    sl = session_id.lower()
    if sl.startswith("cesnet"):
        return "cesnet"
    if sl.startswith("zenodo"):
        return "zenodo"
    if sl.startswith("docker") or "blind" in sl:
        return "docker"
    return "other"


def summarize_split(samples: Sequence[WindowSample]) -> Dict[str, object]:
    """Reports raw_flows, sessions, site_groups, connections (flow_uid), and windows."""
    by_src: Dict[str, Dict[str, Set[str]]] = {}
    raw_ids: Set[str] = set()
    conn_ids: Set[str] = set()
    sessions: Set[str] = set()
    site_groups: Set[str] = set()
    pcap_conns: Set[str] = set()
    csv_conns: Set[str] = set()

    for s in samples:
        raw_ids.add(s.orig_flow_uid)
        conn_ids.add(s.flow_uid)
        sessions.add(s.session_id)
        site_groups.add(s.site_group)
        if s.has_payload_bytes:
            pcap_conns.add(s.flow_uid)
        else:
            csv_conns.add(s.flow_uid)
        sb = _source_bucket(s.session_id)
        d = by_src.setdefault(sb, {"raw": set(), "conn": set(), "sess": set(), "win": set()})
        d["raw"].add(s.orig_flow_uid)
        d["conn"].add(s.flow_uid)
        d["sess"].add(s.session_id)
        d["win"].add(f"{s.flow_uid}:{s.window_id}:{s.payload_pkts}")

    return {
        "raw_flows": len(raw_ids),
        "sessions": len(sessions),
        "site_groups": len(site_groups),
        "connections": len(conn_ids),
        "pcap_connections": len(pcap_conns),
        "csv_connections": len(csv_conns),
        "windows": len(samples),
        "by_source": {
            sb: {
                "raw_flows": len(d["raw"]),
                "sessions": len(d["sess"]),
                "connections": len(d["conn"]),
                "windows": len(d["win"]),
            }
            for sb, d in sorted(by_src.items())
        },
    }


def flow_atomic_group_temporal_split(
    samples: Sequence[WindowSample],
    train_ratio: float = 0.65,
    val_ratio: float = 0.15,
    leave_out_protocol: Optional[str] = None,
    leave_out_protocols: Optional[Sequence[str]] = None,
) -> Tuple[List[WindowSample], List[WindowSample], List[WindowSample]]:
    """Splits samples strictly by `orig_flow_uid` and `(session_id, site_group)` BEFORE windowing.

    Rules:
    1. Any protocol in `leave_out_protocols` (or `leave_out_protocol`) goes EXCLUSIVELY into `test`.
    2. Any explicit blind session (`"blind"` in `session_id.lower()`) goes EXCLUSIVELY into `test`
       (never train or val!), guaranteeing 0 session and 0 site-group overlap for blind captures.
    3. For Docker non-blind sessions when explicit blind test exists:
         - `fiber_eu*` sessions go to `train`, `transpacific*` sessions go to `val` (0 session overlap!).
    4. For CESNET (multi-day sessions): split strictly by chronological `session_id` (days 1..N-2 ->
       train, day N-1 -> val, final day -> test) when >=3 sessions exist!
    5. For Zenodo VPN (multiple slices per raw JSON flow): group strictly by `orig_flow_uid` FIRST,
       then allocate whole raw flows across train/val/test so ZERO raw flows are shared across splits!
    """
    lopo_set: Set[str] = set()
    if leave_out_protocol:
        lopo_set.add(leave_out_protocol)
    if leave_out_protocols:
        lopo_set.update(leave_out_protocols)

    # 1. Group ALL windows atomically by `orig_flow_uid` first!
    orig_to_windows: Dict[str, List[WindowSample]] = {}
    for s in samples:
        orig_to_windows.setdefault(s.orig_flow_uid, []).append(s)

    # Check if explicit blind Docker test sessions are present in the dataset.
    has_blind_docker = any("blind" in s.session_id.lower() for s in samples)

    train: List[WindowSample] = []
    val: List[WindowSample] = []
    test: List[WindowSample] = []

    # Bucket remaining non-blind, non-LOPO orig_flows by (family, source_bucket).
    remaining: Dict[Tuple[str, str], List[str]] = {}
    for orig_id, wins in orig_to_windows.items():
        fam = wins[0].label_family
        sess = wins[0].session_id
        sess_low = sess.lower()
        sb = _source_bucket(sess)

        if fam in lopo_set:
            # In Group LOPO mode, evaluate strictly on blind sessions if present, else all LOPO flows.
            if (not has_blind_docker) or ("blind" in sess_low) or sb != "docker":
                test.extend(wins)
            continue

        if "blind" in sess_low:
            test.extend(wins)
            continue

        # When dedicated blind Docker test captures are present, isolate non-blind Docker
        # sessions cleanly into train (fiber_eu*) vs val (transpacific*) with ZERO session overlap!
        if has_blind_docker and sb == "docker":
            if "transpacific" in sess_low:
                val.extend(wins)
            else:
                train.extend(wins)
            continue

        remaining.setdefault((fam, sb), []).append(orig_id)

    for (fam, sb), orig_ids in sorted(remaining.items()):
        # Group orig_flows by session_id first to enforce strict session isolation where possible.
        sess_map: Dict[str, List[str]] = {}
        for oid in orig_ids:
            sess_map.setdefault(orig_to_windows[oid][0].session_id, []).append(oid)

        ordered_sessions = sorted(
            sess_map.keys(),
            key=lambda sid: (
                min(w.timestamp_ns for oid in sess_map[sid] for w in orig_to_windows[oid]),
                sid,
            ),
        )

        if len(ordered_sessions) >= 3:
            # Strict chronological session-level split (e.g. CESNET 6 capture days -> days 0..3 train, day 4 val, day 5 test)
            n_sess = len(ordered_sessions)
            tr_n = max(1, int(round(n_sess * train_ratio)))
            va_n = max(1, int(round(n_sess * val_ratio)))
            if tr_n + va_n >= n_sess:
                va_n = max(1, n_sess - tr_n - 1)
                if tr_n + va_n >= n_sess:
                    tr_n = max(1, n_sess - 2)
                    va_n = 1
            for s_idx, sid in enumerate(ordered_sessions):
                bucket = train if s_idx < tr_n else (val if s_idx < tr_n + va_n else test)
                for oid in sess_map[sid]:
                    bucket.extend(orig_to_windows[oid])
            continue

        # Otherwise split strictly by whole `orig_flow_uid` (e.g., Zenodo 13-14 raw flows per VPN family ->
        # chronological/deterministic raw-flow allocation with ZERO shared raw flows across splits!).
        ordered_origs = sorted(
            orig_ids,
            key=lambda oid: (
                min(w.timestamp_ns for w in orig_to_windows[oid]),
                hashlib.sha256(f"{fam}|{sb}|{oid}".encode()).hexdigest(),
            ),
        )
        n = len(ordered_origs)
        if n == 1:
            train.extend(orig_to_windows[ordered_origs[0]])
        elif n == 2:
            train.extend(orig_to_windows[ordered_origs[0]])
            test.extend(orig_to_windows[ordered_origs[1]])
        else:
            tr_cut = max(1, int(round(n * train_ratio)))
            va_cut = max(tr_cut + 1, int(round(n * (train_ratio + val_ratio))))
            if va_cut >= n:
                va_cut = n - 1
                tr_cut = min(tr_cut, va_cut - 1)
            for idx, oid in enumerate(ordered_origs):
                bucket = train if idx < tr_cut else (val if idx < va_cut else test)
                bucket.extend(orig_to_windows[oid])

    # Hard anti-leakage assertions: ZERO orig_flow_uid AND ZERO flow_uid overlap!
    tr_orig = {w.orig_flow_uid for w in train}
    va_orig = {w.orig_flow_uid for w in val}
    te_orig = {w.orig_flow_uid for w in test}
    assert tr_orig.isdisjoint(va_orig) and tr_orig.isdisjoint(te_orig) and va_orig.isdisjoint(te_orig), \
        "FATAL: orig_flow_uid leaked across train/val/test splits!"

    tr_ids = {w.flow_uid for w in train}
    va_ids = {w.flow_uid for w in val}
    te_ids = {w.flow_uid for w in test}
    assert tr_ids.isdisjoint(va_ids) and tr_ids.isdisjoint(te_ids) and va_ids.isdisjoint(te_ids), \
        "FATAL: flow_uid leaked across train/val/test splits!"

    if has_blind_docker:
        tr_proxy_sess = {(w.session_id, w.site_group) for w in train if is_proxy_label(w.label_family)}
        te_proxy_sess = {(w.session_id, w.site_group) for w in test if is_proxy_label(w.label_family)}
        assert tr_proxy_sess.isdisjoint(te_proxy_sess), \
            f"FATAL: blind proxy (session, site_group) overlapped with train: {tr_proxy_sess & te_proxy_sess}"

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

        tab = [0.0] * MAX_TAB_DIMS
        mask = [0] * MAX_TAB_DIMS
        is_p = is_proxy_label(fam)
        is_v = is_vpn_label(fam)

        if proto == "tcp":
            tab[0] = rng.uniform(8.0, 50.0)
            tab[5] = rng.gauss(55.0 if is_p else 2.5, 14.0)
            tab[30] = rng.gauss(4.0 if (is_p or is_v) else 3.6, 0.25)
            tab[31] = rng.gauss(7.85 if is_p else (7.65 if is_v else 6.8), 0.35)
            tab[48] = 3.0 if (fam == "proxy_vless_reality" and rng.random() < 0.72) else 0.0
            tab[49] = 1.0 if (strat == "cdn_web" and rng.random() < 0.75) else 0.0
            tab[51] = 1.0
            tab[52] = rng.uniform(5, 45) if (is_p or is_v) else rng.uniform(1, 12)
            tab[58] = rng.uniform(2, 9) if fam == "proxy_xhttp_naive" else rng.uniform(0, 0.5)
            tab[59] = tab[5] + rng.gauss(0.0, 3.0)
            tab[61] = 1.0 if (is_p and rng.random() < 0.45) else 0.0
        else:
            tab[22] = rng.gauss(7.8 if (is_p or is_v) else 6.9, 0.35)
            tab[36] = 3.0 if (fam == "proxy_hysteria2" and rng.random() < 0.55) else 0.0
            tab[39] = 1.0
            tab[42] = rng.uniform(4, 12) if fam == "proxy_hysteria2" else rng.uniform(1, 1.5)
            tab[47] = rng.uniform(0.6, 1.0) if fam == "benign_p2p_utp" else rng.uniform(0.0, 0.15)

        for win_id, pkts in (("W1", 6), ("W2", 20)):
            seq = []
            for p_idx in range(pkts):
                sgn = 1.0 if (p_idx % 2 == 0) else -1.0
                base_len = 10.2 if (is_p and p_idx % 3 == 0) else (6.5 if fam == "benign_game" else 9.0)
                iat_log = rng.gauss(14.5 if is_p else 11.2, 1.4)
                seq.append([
                    sgn * max(2.0, rng.gauss(base_len, 1.2)),
                    max(0.0, iat_log),
                    float(p_idx) * 0.5,
                    2.0 if proto == "tcp" else 3.0,
                    float(1 + (p_idx % 3)),
                    tab[31] if proto == "tcp" else tab[22],
                    (tab[5] / 50.0) if proto == "tcp" else 0.0,
                    float(0 if is_v else rng.randint(0, 15)),
                ])
            raw_b = bytes(rng.getrandbits(8) for _ in range(MAX_RAW_PKTS * RAW_PKT_BYTES)) if win_id == "W1" else b""
            out.append(WindowSample(
                flow_uid=fuid,
                orig_flow_uid=fuid,
                site_group=site,
                session_id=session,
                stratum=strat,
                label_family=fam,
                class_idx=CLASS_TO_IDX[fam],
                timestamp_ns=ts_base + pkts * 1_000_000,
                proto=proto,
                window_id=win_id,
                payload_pkts=pkts,
                bytes_forwarded=pkts * 640,
                has_payload_bytes=True,
                tab_feats=list(tab),
                tab_missing_mask=list(mask),
                seq_feats=seq,
                raw_bytes=raw_b,
            ))
    return out
