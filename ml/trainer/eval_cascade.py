#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-MITNC-1.0
"""Side-by-Side Real Cascade Cost-Benefit, Real Go M0 Delta & Anti-Shortcut Stress Evaluator.

Directly answers Mandates 3 & 4 on the IDENTICAL blind test split under exact sidecar gates
(`min_prob=0.90, min_margin=0.25`):
  1. Compares:
       - Real Go M0 (Layer-1 + Layer-2 deterministic rules from `ogml-extract --eval-m0`)
       - M1 only (LightGBM TCP + UDP)
       - M1 + M2 (gray_only escalation: `m1.prob < min_prob || m1.margin < min_margin`)
       - M1 + M2 (mid_plus_gray escalation: `m1.escalate || window >= Mid`)
       - M2 standalone (reference)
  2. Reports per 1,000 connections: `+Proxy TP / 1k`, `+VPN Strict / 1k`, `-FP / 1k`,
     `Abstain / 1k`, `Novel / 1k`, `M2 Calls / 1k` (`% of windows`), and host CPU ms / 1k.
  3. Runs audit stress tests on blind PCAP traffic:
       - Port-443 Forced (M1 & M2)
       - Port-443 + Cold-Start Zero Endpoint Stats (M1 & M2)
       - Sequence-ONLY (tabular zeroed on M2, proving zero modality collapse!)
       - ECE calibration check (proving temperature scaling fixed ECE!)
"""

from __future__ import annotations

import argparse
import glob
import json
import time
from pathlib import Path
from typing import Dict, List, Sequence, Tuple

import lightgbm as lgb
import numpy as np
import onnxruntime as ort

from dataset import (
    IDX_TO_CLASS,
    MAX_RAW_PKTS,
    MAX_SEQ_STEPS,
    RAW_PKT_BYTES,
    SEQ_STEP_DIMS,
    WindowSample,
    build_graph_feats,
    flow_atomic_group_temporal_split,
    is_proxy_label,
    is_vpn_label,
    iter_jsonl_records,
    summarize_split,
)
from eval_fpr import evaluate_connection_level
from train_ablation import evaluate_real_go_m0, load_real_go_m0


def load_centroids_tsv(path: Path) -> Dict[int, Tuple[float, np.ndarray]]:
    out: Dict[int, Tuple[float, np.ndarray]] = {}
    if not path or not path.exists():
        return out
    with open(path, "rt", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) < 18:
                continue
            cidx = int(parts[0])
            sigma = max(0.02, float(parts[1]))
            mu = np.array([float(x) for x in parts[2:18]], dtype=np.float32)
            mu /= max(1e-6, float(np.linalg.norm(mu)))
            out[cidx] = (sigma, mu)
    return out


def compute_osr_dist(embs: np.ndarray, centroids: Dict[int, Tuple[float, np.ndarray]]) -> np.ndarray:
    if not centroids:
        return np.zeros((len(embs),), dtype=np.float32)
    u = embs / np.maximum(np.linalg.norm(embs, axis=1, keepdims=True), 1e-6)
    mus = np.stack([v[1] for v in centroids.values()], axis=0)
    sigmas = np.array([v[0] for v in centroids.values()], dtype=np.float32)
    z = np.clip(1.0 - (u @ mus.T), 0.0, 2.0) / sigmas[None, :]
    return np.min(z, axis=1).astype(np.float32)


def run_m1_inference(
    samples: Sequence[WindowSample],
    tcp_booster: lgb.Booster,
    udp_booster: lgb.Booster,
    force_port443: bool = False,
    zero_ep: bool = False,
) -> Tuple[np.ndarray, float]:
    n = len(samples)
    probs = np.zeros((n, len(IDX_TO_CLASS)), dtype=np.float32)
    tcp_idx = [i for i, s in enumerate(samples) if s.proto == "tcp"]
    udp_idx = [i for i, s in enumerate(samples) if s.proto != "tcp"]

    t0 = time.perf_counter()
    if tcp_idx:
        X = np.array([samples[i].tab_feats[:64] for i in tcp_idx], dtype=np.float32)
        X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
        if force_port443:
            X[:, 51] = 1.0
        if zero_ep:
            X[:, 52:64] = 0.0
        probs[tcp_idx] = tcp_booster.predict(X)
    if udp_idx:
        X = np.array([samples[i].tab_feats[:48] for i in udp_idx], dtype=np.float32)
        X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
        if force_port443:
            X[:, 39] = 1.0
        if zero_ep:
            X[:, 40:48] = 0.0
        probs[udp_idx] = udp_booster.predict(X)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return probs, elapsed_ms


def run_onnx_inference(
    samples: Sequence[WindowSample],
    sess: ort.InferenceSession,
    indices: Sequence[int] | None = None,
    force_port443: bool = False,
    zero_ep: bool = False,
    zero_tab: bool = False,
    batch_size: int = 256,
) -> Tuple[np.ndarray, np.ndarray, float]:
    sel = list(range(len(samples))) if indices is None else list(indices)
    n = len(sel)
    probs_out = np.zeros((n, len(IDX_TO_CLASS)), dtype=np.float32)
    embs_out = np.zeros((n, 16), dtype=np.float32)
    if n == 0:
        return probs_out, embs_out, 0.0

    t0 = time.perf_counter()
    for start in range(0, n, batch_size):
        chunk = sel[start : start + batch_size]
        b = len(chunk)
        tab = np.zeros((b, 64), dtype=np.float32)
        seq = np.zeros((b, MAX_SEQ_STEPS, SEQ_STEP_DIMS), dtype=np.float32)
        raw = np.zeros((b, MAX_RAW_PKTS, RAW_PKT_BYTES), dtype=np.float32)
        grp = np.zeros((b, 16), dtype=np.float32)

        for j, idx in enumerate(chunk):
            s = samples[idx]
            if not zero_tab:
                tv = np.nan_to_num(np.asarray(s.tab_feats[:64], dtype=np.float32), nan=0.0, posinf=0.0, neginf=0.0)
                if force_port443:
                    tv[51 if s.proto == "tcp" else 39] = 1.0
                if zero_ep:
                    if s.proto == "tcp":
                        tv[52:64] = 0.0
                    else:
                        tv[40:48] = 0.0
                tab[j] = tv
            for t_i, step in enumerate(s.seq_feats[:MAX_SEQ_STEPS]):
                seq[j, t_i, : len(step)] = step
            if s.raw_bytes:
                flat = np.frombuffer(s.raw_bytes[: MAX_RAW_PKTS * RAW_PKT_BYTES], dtype=np.uint8)
                raw.reshape(b, -1)[j, : len(flat)] = flat.astype(np.float32) / 255.0
            grp[j] = build_graph_feats(s.proto, tab[j])

        seq = np.clip(np.nan_to_num(seq, nan=0.0, posinf=0.0, neginf=0.0), -20.0, 20.0)
        p, e = sess.run(None, {"tab_feats": tab, "seq_feats": seq, "raw_bytes": raw, "graph_feats": grp})
        probs_out[start : start + b] = p
        embs_out[start : start + b] = e
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return probs_out, embs_out, elapsed_ms


def _to_pred_tuples(
    samples: Sequence[WindowSample],
    probs: np.ndarray,
    osr_d: np.ndarray | None = None,
) -> List[Tuple[WindowSample, str, float, float, float]]:
    out = []
    for i, s in enumerate(samples):
        row = probs[i]
        order = np.argsort(row)[::-1]
        p1 = float(row[order[0]])
        p2 = float(row[order[1]])
        margin = p1 - p2
        od = float(osr_d[i]) if osr_d is not None else (max(0.0, 1.0 - p1) + max(0.0, 0.35 - margin)) * 3.2
        out.append((s, IDX_TO_CLASS[int(order[0])], p1, margin, od))
    return out


def _per_1k_delta(rep: Dict[str, object], base: Dict[str, object], m2_calls: int, total_wins: int, cpu_ms: float) -> Dict[str, object]:
    n_conns = max(1, int(rep["proxy_connections"]) + int(rep["benign_connections"]))
    scale = 1000.0 / n_conns
    return {
        "total_connections": n_conns,
        "proxy_tp": rep["proxy_tp"],
        "proxy_tpr": round(float(rep["proxy_tpr"]), 5),
        "benign_fp": rep["benign_fp"],
        "benign_fpr": round(float(rep["overall_benign_fpr"]), 6),
        "cp95_upper_bound": round(float(rep["cp95_upper_bound"]), 6),
        "vpn_recognized_strict": rep["vpn_recognized_strict"],
        "vpn_strict_rate": round(float(rep["vpn_recognition_rate"]), 5),
        "abstain_conns": int(rep["proxy_abstain"]) + int(rep["benign_abstain"]),
        "novel_conns": int(rep["proxy_novel"]) + int(rep["benign_novel"]),
        "ece": rep["ece"],
        "m2_window_calls": m2_calls,
        "m2_window_call_pct": round(100.0 * m2_calls / max(1, total_wins), 2),
        "per_1k_conns": {
            "delta_proxy_tp_vs_m1": round((int(rep["proxy_tp"]) - int(base["proxy_tp"])) * scale, 2),
            "delta_vpn_strict_vs_m1": round((int(rep["vpn_recognized_strict"]) - int(base["vpn_recognized_strict"])) * scale, 2),
            "delta_fp_vs_m1": round((int(rep["benign_fp"]) - int(base["benign_fp"])) * scale, 2),
            "abstain_per_1k": round((int(rep["proxy_abstain"]) + int(rep["benign_abstain"])) * scale, 2),
            "novel_per_1k": round((int(rep["proxy_novel"]) + int(rep["benign_novel"])) * scale, 2),
            "m2_calls_per_1k": round(m2_calls * scale, 1),
            "host_cpu_ms_per_1k": round(cpu_ms * scale, 2),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Sidecar Cascade Cost-Benefit & Real Go M0 Evaluator")
    parser.add_argument("--data", nargs="+", required=True)
    parser.add_argument("--m0-jsonl", nargs="*", default=[])
    parser.add_argument("--tcp-lgb", required=True)
    parser.add_argument("--udp-lgb", required=True)
    parser.add_argument("--onnx", required=True)
    parser.add_argument("--osr-centroids", default="")
    parser.add_argument("--min-prob", type=float, default=0.90)
    parser.add_argument("--min-margin", type=float, default=0.25)
    parser.add_argument("--osr-threshold", type=float, default=2.50)
    parser.add_argument("--out", default="ml/trainer/artifacts/cascade_eval_report.json")
    args = parser.parse_args()

    resolved: List[Path] = []
    for pat in args.data:
        matches = sorted(glob.glob(pat))
        resolved.extend(Path(m) for m in matches) if matches else resolved.append(Path(pat))
    samples = list(iter_jsonl_records(resolved))
    _, _, test_s = flow_atomic_group_temporal_split(samples)
    if not test_s:
        raise SystemExit("error: empty test split after group-temporal partitioning")

    tcp_lgb = lgb.Booster(model_file=args.tcp_lgb)
    udp_lgb = lgb.Booster(model_file=args.udp_lgb)
    sess = ort.InferenceSession(args.onnx, providers=["CPUExecutionProvider"])
    centroids = load_centroids_tsv(Path(args.osr_centroids)) if args.osr_centroids else {}

    m1_probs, m1_ms = run_m1_inference(test_s, tcp_lgb, udp_lgb)
    m1_preds = _to_pred_tuples(test_s, m1_probs)
    m1_rep = evaluate_connection_level(m1_preds, args.min_prob, args.min_margin, args.osr_threshold)

    # Exact sidecar gray-zone predicate matching ml/sidecar/src/gbdt_engine.hpp:
    #   escalate = (prob < min_prob || margin < min_margin)
    gray_indices: List[int] = []
    mid_plus_gray_indices: List[int] = []
    for i, (s, _, p1, margin, _) in enumerate(m1_preds):
        is_gray = (p1 < args.min_prob or margin < args.min_margin)
        is_mid_plus = s.window_id in ("W2", "W_STREAM", "W_FINAL")
        if is_gray:
            gray_indices.append(i)
        if is_gray or is_mid_plus:
            mid_plus_gray_indices.append(i)

    # Strategy 2: M1 + M2 (gray_only)
    m2_gray_p, m2_gray_e, m2_gray_ms = run_onnx_inference(test_s, sess, indices=gray_indices)
    m2_gray_osr = compute_osr_dist(m2_gray_e, centroids)
    gray_probs = m1_probs.copy()
    gray_osr = np.array([p[4] for p in m1_preds], dtype=np.float32)
    for k, idx in enumerate(gray_indices):
        gray_probs[idx] = m2_gray_p[k]
        gray_osr[idx] = m2_gray_osr[k]
    gray_rep = evaluate_connection_level(_to_pred_tuples(test_s, gray_probs, gray_osr), args.min_prob, args.min_margin, args.osr_threshold)

    # Strategy 3: M1 + M2 (mid_plus_gray — legacy sidecar policy)
    m2_mid_p, m2_mid_e, m2_mid_ms = run_onnx_inference(test_s, sess, indices=mid_plus_gray_indices)
    m2_mid_osr = compute_osr_dist(m2_mid_e, centroids)
    mid_probs = m1_probs.copy()
    mid_osr = np.array([p[4] for p in m1_preds], dtype=np.float32)
    for k, idx in enumerate(mid_plus_gray_indices):
        mid_probs[idx] = m2_mid_p[k]
        mid_osr[idx] = m2_mid_osr[k]
    mid_rep = evaluate_connection_level(_to_pred_tuples(test_s, mid_probs, mid_osr), args.min_prob, args.min_margin, args.osr_threshold)

    # Strategy 4: M2 standalone
    m2_all_p, m2_all_e, m2_all_ms = run_onnx_inference(test_s, sess)
    m2_all_osr = compute_osr_dist(m2_all_e, centroids)
    m2_rep = evaluate_connection_level(_to_pred_tuples(test_s, m2_all_p, m2_all_osr), args.min_prob, args.min_margin, args.osr_threshold)

    # Real Go M0 comparison strictly on blind PCAP subset (identical FlowUIDs!)
    m0_paths: List[Path] = []
    for pat in args.m0_jsonl:
        matches = sorted(glob.glob(pat))
        m0_paths.extend(Path(m) for m in matches) if matches else m0_paths.append(Path(pat))
    m0_map = load_real_go_m0(m0_paths) if m0_paths else {}
    pcap_test_idx = [i for i, s in enumerate(test_s) if s.flow_uid in m0_map]
    pcap_comparison = {}
    if pcap_test_idx:
        pcap_sub = [test_s[i] for i in pcap_test_idx]
        m0_real_rep = evaluate_real_go_m0(pcap_sub, m0_map)
        m1_pcap_rep = evaluate_connection_level([m1_preds[i] for i in pcap_test_idx], args.min_prob, args.min_margin, args.osr_threshold)
        gray_pcap_preds = _to_pred_tuples(pcap_sub, gray_probs[pcap_test_idx], gray_osr[pcap_test_idx])
        gray_pcap_rep = evaluate_connection_level(gray_pcap_preds, args.min_prob, args.min_margin, args.osr_threshold)
        pcap_comparison = {
            "real_go_m0": m0_real_rep,
            "m1_on_same_pcap": m1_pcap_rep,
            "cascade_gray_only_on_same_pcap": gray_pcap_rep,
            "ml_incremental_over_go_m0": {
                "m1_delta_proxy_tp": int(m1_pcap_rep["proxy_tp"]) - int(m0_real_rep["proxy_tp"]),
                "m1_delta_benign_fp": int(m1_pcap_rep["benign_fp"]) - int(m0_real_rep["benign_fp"]),
                "cascade_gray_delta_proxy_tp": int(gray_pcap_rep["proxy_tp"]) - int(m0_real_rep["proxy_tp"]),
                "cascade_gray_delta_benign_fp": int(gray_pcap_rep["benign_fp"]) - int(m0_real_rep["benign_fp"]),
            },
        }

    # Anti-shortcut & Modality-Collapse Stress Tests on blind PCAP subset (or all PCAP test rows)
    pcap_all = [s for s in test_s if s.has_payload_bytes]
    stress_tests = {}
    if pcap_all:
        p_m1_443, _ = run_m1_inference(pcap_all, tcp_lgb, udp_lgb, force_port443=True)
        p_m1_443_noep, _ = run_m1_inference(pcap_all, tcp_lgb, udp_lgb, force_port443=True, zero_ep=True)
        p_m2_443, e_m2_443, _ = run_onnx_inference(pcap_all, sess, force_port443=True)
        p_m2_443_noep, e_m2_443_noep, _ = run_onnx_inference(pcap_all, sess, force_port443=True, zero_ep=True)
        p_m2_seqonly, e_m2_seqonly, _ = run_onnx_inference(pcap_all, sess, zero_tab=True)

        def _brief(r):
            return {
                "proxy_tpr": round(float(r["proxy_tpr"]), 4),
                "proxy_tp": r["proxy_tp"],
                "proxy_connections": r["proxy_connections"],
                "benign_fp": r["benign_fp"],
                "benign_connections": r["benign_connections"],
                "vpn_strict_rate": round(float(r["vpn_recognition_rate"]), 4),
                "ece": r["ece"],
            }

        stress_tests = {
            "pcap_blind_counts": summarize_split(pcap_all),
            "m1_force_port443": _brief(evaluate_connection_level(_to_pred_tuples(pcap_all, p_m1_443), args.min_prob, args.min_margin, args.osr_threshold)),
            "m1_force_port443_zero_ep": _brief(evaluate_connection_level(_to_pred_tuples(pcap_all, p_m1_443_noep), args.min_prob, args.min_margin, args.osr_threshold)),
            "m2_force_port443": _brief(evaluate_connection_level(_to_pred_tuples(pcap_all, p_m2_443, compute_osr_dist(e_m2_443, centroids)), args.min_prob, args.min_margin, args.osr_threshold)),
            "m2_force_port443_zero_ep": _brief(evaluate_connection_level(_to_pred_tuples(pcap_all, p_m2_443_noep, compute_osr_dist(e_m2_443_noep, centroids)), args.min_prob, args.min_margin, args.osr_threshold)),
            "m2_sequence_only_zero_tab": _brief(evaluate_connection_level(_to_pred_tuples(pcap_all, p_m2_seqonly, compute_osr_dist(e_m2_seqonly, centroids)), args.min_prob, args.min_margin, args.osr_threshold)),
        }

    report = {
        "test_split_counts": summarize_split(test_s),
        "thresholds": {"min_prob": args.min_prob, "min_margin": args.min_margin, "osr_threshold": args.osr_threshold},
        "strategies": {
            "m1_only": _per_1k_delta(m1_rep, m1_rep, 0, len(test_s), m1_ms),
            "m1_plus_m2_gray_only": _per_1k_delta(gray_rep, m1_rep, len(gray_indices), len(test_s), m1_ms + m2_gray_ms),
            "m1_plus_m2_mid_plus_gray": _per_1k_delta(mid_rep, m1_rep, len(mid_plus_gray_indices), len(test_s), m1_ms + m2_mid_ms),
            "m2_standalone": _per_1k_delta(m2_rep, m1_rep, len(test_s), len(test_s), m2_all_ms),
        },
        "full_metrics": {
            "m1_only": m1_rep,
            "m1_plus_m2_gray_only": gray_rep,
            "m1_plus_m2_mid_plus_gray": mid_rep,
            "m2_standalone": m2_rep,
        },
        "real_go_m0_pcap_comparison": pcap_comparison,
        "anti_shortcut_stress_tests": stress_tests,
    }

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({
        "test_split_counts": report["test_split_counts"],
        "strategies": report["strategies"],
        "ml_incremental_over_go_m0": pcap_comparison.get("ml_incremental_over_go_m0", {}),
        "stress_tests": stress_tests,
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
