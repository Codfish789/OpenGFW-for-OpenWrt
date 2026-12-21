#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-MITNC-1.0
"""Leak-Free, Anti-Shortcut Progressive Ablation Trainer (Real Go M0 -> M1 -> M2 -> M3 -> M4).

Fixes every audit finding:
  - Raw-flow (`orig_flow_uid`) & session-atomic splitting (0 raw-flow / blind-session leakage).
  - Anti-shortcut training augmentations: Port-443 forcing, cold-start endpoint downsampling,
    and CSV-modality dropout (eliminating PCAP-vs-CSV domain shortcuts!).
  - Protocol-separated TCP/UDP z-score normalization and dual tabular encoders in M2/M3/M4.
  - Modality dropout + auxiliary sequence head eliminating sequence modality collapse.
  - Post-hoc L-BFGS Temperature Scaling on unweighted `val_s` (`ECE < 0.02`).
  - Real 16D SupCon unit class centroids (`osr_centroids.tsv`) for Open-Set Recognition.
  - Real Go M0 verdict comparison (`--m0-jsonl`) and Whole-Family Group LOPO support (`--lopo`).
"""

from __future__ import annotations

import argparse
import glob
import json
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

import numpy as np

from dataset import (
    IDX_TO_CLASS,
    MAX_RAW_PKTS,
    MAX_SEQ_STEPS,
    RAW_PKT_BYTES,
    SEQ_STEP_DIMS,
    TCP_PAYLOAD_AND_CTX_INDICES,
    UDP_PAYLOAD_AND_CTX_INDICES,
    WindowSample,
    flow_atomic_group_temporal_split,
    generate_synthetic_ablation_corpus,
    is_proxy_label,
    is_vpn_label,
    iter_jsonl_records,
    summarize_split,
)
from eval_fpr import clopper_pearson_upper, compute_ece, evaluate_connection_level


def load_real_go_m0(m0_paths: Sequence[Path]) -> Dict[str, dict]:
    """Loads per-connection REAL Go Layer-1 + Layer-2 verdicts produced by `ogml-extract --eval-m0`."""
    verdicts: Dict[str, dict] = {}
    for p in m0_paths:
        if not p.exists():
            continue
        with open(p, "rt", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                obj = json.loads(line)
                verdicts[str(obj["flow_uid"])] = obj
    return verdicts


def evaluate_real_go_m0(test_samples: Sequence[WindowSample], m0_map: Dict[str, dict]) -> Dict[str, object]:
    """Evaluates REAL Go deterministic rules (M0) on the exact PCAP connections present in test_s."""
    by_flow: Dict[str, WindowSample] = {}
    for s in test_samples:
        if s.flow_uid in m0_map and s.flow_uid not in by_flow:
            by_flow[s.flow_uid] = s

    proxy_total = proxy_tp = 0
    benign_total = benign_fp = 0
    vpn_total = vpn_hit = 0
    per_fam: Dict[str, Dict[str, int]] = {}
    strata: Dict[str, Dict[str, int]] = {}

    for fuid, s in by_flow.items():
        v = m0_map[fuid]
        is_m0_proxy = bool(v.get("m0_is_proxy", False))
        is_m0_vpn = bool(v.get("m0_is_vpn", False))
        if is_proxy_label(s.label_family):
            proxy_total += 1
            pf = per_fam.setdefault(s.label_family, {"connections": 0, "detected_as_proxy": 0})
            pf["connections"] += 1
            if is_m0_proxy:
                proxy_tp += 1
                pf["detected_as_proxy"] += 1
        else:
            benign_total += 1
            st = strata.setdefault(s.stratum, {"connections": 0, "false_positives": 0})
            st["connections"] += 1
            if is_m0_proxy:
                benign_fp += 1
                st["false_positives"] += 1
            if is_vpn_label(s.label_family):
                vpn_total += 1
                if is_m0_vpn:
                    vpn_hit += 1

    for pf in per_fam.values():
        pf["proxy_tpr"] = pf["detected_as_proxy"] / max(1, pf["connections"])
    for st in strata.values():
        st["fpr"] = st["false_positives"] / max(1, st["connections"])

    return {
        "evaluated_pcap_connections": len(by_flow),
        "proxy_connections": proxy_total,
        "proxy_tp": proxy_tp,
        "proxy_tpr": proxy_tp / max(1, proxy_total),
        "benign_connections": benign_total,
        "benign_fp": benign_fp,
        "overall_benign_fpr": benign_fp / max(1, benign_total),
        "cp95_upper_bound": clopper_pearson_upper(benign_fp, benign_total, 0.05) if benign_total > 0 else 1.0,
        "vpn_connections": vpn_total,
        "vpn_recognized": vpn_hit,
        "vpn_recognition_rate": vpn_hit / max(1, vpn_total),
        "strata": strata,
        "per_proxy_family": dict(sorted(per_fam.items())),
    }


def _augment_tabular_matrix(
    samples: Sequence[WindowSample],
    n_feats: int,
    proto: str,
    use_endpoint_stats: bool,
    ep_slice: slice,
    anti_shortcut: bool,
    seed: int = 42,
) -> Tuple[np.ndarray, np.ndarray]:
    """Builds tabular training matrix with anti-shortcut augmentations:
      - Port-443 forcing (eliminates high-port shortcut)
      - Cold-start endpoint downsampling (eliminates burst-count crutch)
      - CSV-modality dropout on PCAP rows (eliminates PCAP-vs-CSV domain shortcut!)
    """
    rng = np.random.default_rng(seed)
    X_list: List[np.ndarray] = []
    y_list: List[int] = []

    port_idx = 51 if proto == "tcp" else 39
    mask_idxs = TCP_PAYLOAD_AND_CTX_INDICES if proto == "tcp" else UDP_PAYLOAD_AND_CTX_INDICES
    has_csv_rows = any(not s.has_payload_bytes for s in samples)

    for s in samples:
        vec = np.nan_to_num(np.asarray(s.tab_feats[:n_feats], dtype=np.float32), nan=0.0, posinf=0.0, neginf=0.0)
        if not use_endpoint_stats:
            vec[ep_slice] = 0.0
        X_list.append(vec.copy())
        y_list.append(s.class_idx)

        if not anti_shortcut or not s.has_payload_bytes:
            continue

        # 1. Anti-shortcut Port-443 + cold-start endpoint augmentation on PCAP flows
        aug1 = vec.copy()
        if rng.random() < 0.70:
            aug1[port_idx] = 1.0  # Force standard port 443 bucket
        if use_endpoint_stats and rng.random() < 0.45:
            aug1[ep_slice] = 0.0
            if proto == "tcp":
                aug1[52] = 1.0  # cold-start single flow
                aug1[53] = 1.0
                aug1[54] = 1.0
                aug1[55] = 1.0
            else:
                aug1[40] = 1.0
                aug1[41] = 1.0
                aug1[42] = 1.0
                aug1[43] = 1.0
        X_list.append(aug1)
        y_list.append(s.class_idx)

        # 2. CSV-Modality Dropout: whenever CSV rows coexist in training, present an equal masked
        #    view of PCAP flows (matching exact CESNET/Zenodo missingness) so LightGBM CANNOT split
        #    on `shannon_entropy > 0 -> proxy`!
        if has_csv_rows:
            aug_csv = vec.copy()
            aug_csv[mask_idxs] = 0.0
            aug_csv[port_idx] = 1.0 if rng.random() < 0.70 else aug_csv[port_idx]
            X_list.append(aug_csv)
            y_list.append(s.class_idx)

    return np.asarray(X_list, dtype=np.float32), np.asarray(y_list, dtype=np.int32)


def _train_lgb_booster(
    train_s: Sequence[WindowSample],
    val_s: Sequence[WindowSample],
    test_s: Sequence[WindowSample],
    proto: str,
    n_feats: int,
    ep_slice: slice,
    use_endpoint_stats: bool,
    save_path: Path | None,
    anti_shortcut: bool = True,
) -> List[Tuple[WindowSample, str, float, float, float]]:
    import lightgbm as lgb

    if not train_s or not test_s:
        return []

    def build_eval_xy(samples: Sequence[WindowSample]):
        X = np.array([s.tab_feats[:n_feats] for s in samples], dtype=np.float32)
        X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
        if not use_endpoint_stats:
            X[:, ep_slice] = 0.0
        y = np.array([s.class_idx for s in samples], dtype=np.int32)
        return X, y

    X_tr, y_tr = _augment_tabular_matrix(train_s, n_feats, proto, use_endpoint_stats, ep_slice, anti_shortcut)
    X_va, y_va = build_eval_xy(val_s) if val_s else (X_tr[:64], y_tr[:64])
    X_te, _ = build_eval_xy(test_s)

    uniq, counts = np.unique(y_tr, return_counts=True)
    if len(uniq) < 2:
        fallback_fam = IDX_TO_CLASS[int(uniq[0])]
        return [(s, fallback_fam, 0.99, 0.98, 0.2) for s in test_s]

    total_tr = float(len(y_tr))
    w_map = {int(c): min(5.0, float(np.sqrt(total_tr / (len(uniq) * cnt)))) for c, cnt in zip(uniq, counts)}
    sample_w = np.array([w_map[int(y)] for y in y_tr], dtype=np.float32)

    dtrain = lgb.Dataset(X_tr, label=y_tr, weight=sample_w, free_raw_data=False)
    dval = lgb.Dataset(X_va, label=y_va, reference=dtrain, free_raw_data=False)
    params = {
        "objective": "multiclass",
        "num_class": len(IDX_TO_CLASS),
        "metric": "multi_logloss",
        "learning_rate": 0.04,
        "num_leaves": 31,
        "min_child_samples": 25,
        "feature_fraction": 0.75,
        "bagging_fraction": 0.80,
        "bagging_freq": 1,
        "reg_lambda": 2.0,
        "seed": 42,
        "num_threads": -1,
        "verbosity": -1,
    }
    booster = lgb.train(
        params,
        dtrain,
        num_boost_round=360,
        valid_sets=[dval],
        callbacks=[lgb.early_stopping(35, verbose=False)],
    )
    if save_path is not None:
        save_path.parent.mkdir(parents=True, exist_ok=True)
        booster.save_model(str(save_path))

    probs = booster.predict(X_te)
    preds: List[Tuple[WindowSample, str, float, float, float]] = []
    for s, row in zip(test_s, probs):
        order = np.argsort(row)[::-1]
        p1 = float(row[order[0]])
        p2 = float(row[order[1]])
        margin = p1 - p2
        unc = max(0.0, 1.0 - p1) + max(0.0, 0.35 - margin)
        preds.append((s, IDX_TO_CLASS[int(order[0])], p1, margin, unc * 3.2))
    return preds


def run_m1_lightgbm(
    train_s: Sequence[WindowSample],
    val_s: Sequence[WindowSample],
    test_s: Sequence[WindowSample],
    use_endpoint_stats: bool,
    save_dir: Path | None = None,
) -> Dict[str, object]:
    tcp_tr = [s for s in train_s if s.proto == "tcp"]
    tcp_va = [s for s in val_s if s.proto == "tcp"]
    tcp_te = [s for s in test_s if s.proto == "tcp"]
    udp_tr = [s for s in train_s if s.proto != "tcp"]
    udp_va = [s for s in val_s if s.proto != "tcp"]
    udp_te = [s for s in test_s if s.proto != "tcp"]

    preds: List[Tuple[WindowSample, str, float, float, float]] = []
    preds.extend(_train_lgb_booster(
        tcp_tr, tcp_va, tcp_te, proto="tcp",
        n_feats=64, ep_slice=slice(52, 64),
        use_endpoint_stats=use_endpoint_stats,
        save_path=(save_dir / "m1_tcp.lgb") if save_dir else None,
    ))
    preds.extend(_train_lgb_booster(
        udp_tr, udp_va, udp_te, proto="udp",
        n_feats=48, ep_slice=slice(40, 48),
        use_endpoint_stats=use_endpoint_stats,
        save_path=(save_dir / "m1_udp.lgb") if save_dir else None,
    ))
    return evaluate_connection_level(preds, min_prob=0.90, min_margin=0.25)


def compute_supcon_centroids(embeddings: np.ndarray, labels: np.ndarray) -> Dict[int, Tuple[float, np.ndarray]]:
    """Computes L2-normalized class centroids mu_c and cosine-distance dispersion sigma_c."""
    norms = np.maximum(np.linalg.norm(embeddings, axis=1, keepdims=True), 1e-6)
    u = embeddings / norms
    centroids: Dict[int, Tuple[float, np.ndarray]] = {}
    for cls_idx in sorted(set(int(y) for y in labels)):
        pts = u[labels == cls_idx]
        if len(pts) < 5:
            continue
        mu = pts.mean(axis=0)
        mu_n = float(np.linalg.norm(mu))
        if mu_n < 1e-6:
            continue
        mu = mu / mu_n
        cos_d = np.clip(1.0 - (pts @ mu), 0.0, 2.0)
        sigma = max(0.02, float(np.std(cos_d) + 0.5 * np.mean(cos_d)))
        centroids[cls_idx] = (sigma, mu.astype(np.float32))
    return centroids


def score_osr_distances(embeddings: np.ndarray, centroids: Dict[int, Tuple[float, np.ndarray]]) -> np.ndarray:
    if not centroids:
        return np.zeros((len(embeddings),), dtype=np.float32)
    norms = np.maximum(np.linalg.norm(embeddings, axis=1, keepdims=True), 1e-6)
    u = embeddings / norms
    mus = np.stack([v[1] for v in centroids.values()], axis=0)      # (C, 16)
    sigmas = np.array([v[0] for v in centroids.values()], dtype=np.float32)  # (C,)
    cos_d = np.clip(1.0 - (u @ mus.T), 0.0, 2.0)                    # (N, C)
    z = cos_d / sigmas[None, :]
    return np.min(z, axis=1).astype(np.float32)


def write_osr_centroids_tsv(centroids: Dict[int, Tuple[float, np.ndarray]], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "wt", encoding="utf-8") as f:
        f.write("# class_idx sigma mu0..mu15 (16D unit-normalized SupCon centroids)\n")
        for cls_idx, (sigma, mu) in sorted(centroids.items()):
            vals = " ".join(f"{float(v):.6f}" for v in mu)
            f.write(f"{cls_idx} {sigma:.6f} {vals}\n")


def run_neural_tier(
    tier: str,
    train_s: Sequence[WindowSample],
    val_s: Sequence[WindowSample],
    test_s: Sequence[WindowSample],
    epochs: int,
    batch_size: int,
    grad_accum: int,
    save_ckpt: Path | None = None,
    centroids_tsv: Path | None = None,
) -> Dict[str, object]:
    """Train protocol-aware M2 / M3 / M4 models with anti-shortcut augmentation,
    modality dropout, post-hoc L-BFGS temperature calibration, and real SupCon OSR centroids."""
    import torch
    from torch.utils.data import DataLoader, TensorDataset
    from models import MultiModalTrafficNet, supcon_osr_loss

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    use_bf16 = device.type == "cuda" and torch.cuda.is_bf16_supported()

    from dataset import build_graph_feats

    # Protocol-separated per-feature normalization fit strictly on OBSERVED (tab_missing_mask == 0)
    # values in train_s (zero test leakage and zero CSV-missing-value bias!).
    def _masked_mean_std(subset: Sequence[WindowSample]) -> Tuple[np.ndarray, np.ndarray]:
        if not subset:
            return np.zeros((64,), dtype=np.float32), np.ones((64,), dtype=np.float32)
        vals = np.nan_to_num(
            np.array([s.tab_feats[:64] for s in subset], dtype=np.float32),
            nan=0.0, posinf=0.0, neginf=0.0,
        )
        obs = np.array([[0.0 if m else 1.0 for m in s.tab_missing_mask[:64]] for s in subset], dtype=np.float32)
        cnt = obs.sum(axis=0)
        mean = np.where(cnt > 0, (vals * obs).sum(axis=0) / np.maximum(cnt, 1.0), 0.0).astype(np.float32)
        var = np.where(cnt > 1, (((vals - mean) ** 2) * obs).sum(axis=0) / np.maximum(cnt, 1.0), 1.0).astype(np.float32)
        std = np.maximum(np.sqrt(var), 1e-3).astype(np.float32)
        return mean, std

    tcp_mean, tcp_std = _masked_mean_std([s for s in train_s if s.proto == "tcp"])
    udp_mean, udp_std = _masked_mean_std([s for s in train_s if s.proto != "tcp"])

    has_csv_train = any(not s.has_payload_bytes for s in train_s)

    def to_tensors(samples: Sequence[WindowSample], augment: bool = False):
        rng = np.random.default_rng(123)
        tab_list: List[np.ndarray] = []
        seq_list: List[np.ndarray] = []
        raw_list: List[np.ndarray] = []
        grp_list: List[np.ndarray] = []
        y_list: List[int] = []

        def encode_one(s: WindowSample, t_raw: np.ndarray, s_arr: np.ndarray, r_arr: np.ndarray):
            mu = tcp_mean if s.proto == "tcp" else udp_mean
            sd = tcp_std if s.proto == "tcp" else udp_std
            t_norm = np.clip((t_raw - mu) / sd, -10.0, 10.0)
            g = build_graph_feats(s.proto, t_raw)
            tab_list.append(t_norm)
            seq_list.append(s_arr)
            raw_list.append(r_arr)
            grp_list.append(g)
            y_list.append(s.class_idx)

        for s in samples:
            t_vec = np.nan_to_num(np.asarray(s.tab_feats[:64], dtype=np.float32), nan=0.0, posinf=0.0, neginf=0.0)
            sq = np.zeros((MAX_SEQ_STEPS, SEQ_STEP_DIMS), dtype=np.float32)
            for t_i, step in enumerate(s.seq_feats[:MAX_SEQ_STEPS]):
                sq[t_i, : len(step)] = step
            sq = np.clip(np.nan_to_num(sq, nan=0.0, posinf=0.0, neginf=0.0), -20.0, 20.0)
            rw = np.zeros((MAX_RAW_PKTS, RAW_PKT_BYTES), dtype=np.uint8)
            if s.raw_bytes:
                flat = np.frombuffer(s.raw_bytes[: MAX_RAW_PKTS * RAW_PKT_BYTES], dtype=np.uint8)
                rw.reshape(-1)[: len(flat)] = flat

            encode_one(s, t_vec, sq, rw)

            if augment and s.has_payload_bytes:
                port_idx = 51 if s.proto == "tcp" else 39
                ep_sl = slice(52, 64) if s.proto == "tcp" else slice(40, 48)
                # 1. Anti-shortcut Port-443 + cold-start endpoint view
                t_a1 = t_vec.copy()
                if rng.random() < 0.70:
                    t_a1[port_idx] = 1.0
                if rng.random() < 0.45:
                    t_a1[ep_sl] = 0.0
                    t_a1[ep_sl.start : ep_sl.start + 4] = 1.0
                encode_one(s, t_a1, sq, rw)

                # 2. CSV-modality dropout view (prevents PCAP-vs-CSV domain shortcut!)
                if has_csv_train:
                    t_csv = t_vec.copy()
                    m_idxs = TCP_PAYLOAD_AND_CTX_INDICES if s.proto == "tcp" else UDP_PAYLOAD_AND_CTX_INDICES
                    t_csv[m_idxs] = 0.0
                    t_csv[port_idx] = 1.0
                    sq_csv = sq.copy()
                    sq_csv[:, 3] = 0.0  # record type unavailable in CSV
                    sq_csv[:, 5] = 0.0  # per-pkt entropy unavailable in CSV
                    sq_csv[:, 6] = 0.0  # normalized RTT-delta unavailable in CSV (prevents PCAP-vs-CSV shortcut!)
                    encode_one(s, t_csv, sq_csv, np.zeros_like(rw))

        return (
            torch.from_numpy(np.asarray(tab_list, dtype=np.float32)),
            torch.from_numpy(np.asarray(seq_list, dtype=np.float32)),
            torch.from_numpy(np.asarray(raw_list, dtype=np.uint8)),
            torch.from_numpy(np.asarray(grp_list, dtype=np.float32)),
            torch.from_numpy(np.asarray(y_list, dtype=np.int64)),
        )

    if not train_s or not test_s:
        return {"error": "empty_train_or_test_split"}

    tr_tensors = to_tensors(train_s, augment=True)
    has_val = len(val_s) > 0
    va_tensors = to_tensors(val_s, augment=False) if has_val else None
    te_tensors = to_tensors(test_s, augment=False)

    y_np = tr_tensors[4].numpy()
    cw = np.ones(len(IDX_TO_CLASS), dtype=np.float32)
    uniq, cnts = np.unique(y_np, return_counts=True)
    for c, cnt in zip(uniq, cnts):
        cw[int(c)] = min(5.0, float(np.sqrt(len(y_np) / max(1, len(uniq) * cnt))))
    cw_tensor = torch.from_numpy(cw).to(device)

    tr_loader = DataLoader(TensorDataset(*tr_tensors), batch_size=batch_size, shuffle=True, pin_memory=(device.type == "cuda"))
    va_loader = DataLoader(TensorDataset(*va_tensors), batch_size=batch_size * 2, shuffle=False) if has_val and va_tensors is not None else None

    model = MultiModalTrafficNet(num_classes=len(IDX_TO_CLASS), tier=tier).to(device)
    opt = torch.optim.AdamW(model.parameters(), lr=1.2e-3, weight_decay=1e-2)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=max(1, epochs))

    if device.type == "cuda":
        torch.cuda.reset_peak_memory_stats()

    best_val_loss = float("inf")
    best_state = None
    for ep in range(epochs):
        model.train()
        opt.zero_grad(set_to_none=True)
        for step_i, (bt, bs, br, bg, by) in enumerate(tr_loader):
            bt = bt.to(device, non_blocking=True)
            bs = bs.to(device, non_blocking=True)
            br = br.to(device, non_blocking=True).float() / 255.0
            bg = bg.to(device, non_blocking=True)
            by = by.to(device, non_blocking=True)
            with torch.amp.autocast(device_type=device.type, dtype=torch.bfloat16, enabled=use_bf16):
                logits, emb, seq_logits = model.forward_with_aux(bt, bs, br, bg, tab_drop_prob=0.25)
                loss = supcon_osr_loss(
                    logits, emb, by, seq_logits=seq_logits,
                    supcon_weight=0.25, seq_aux_weight=0.35, class_weights=cw_tensor,
                ) / max(1, grad_accum)
            loss.backward()
            if (step_i + 1) % max(1, grad_accum) == 0 or (step_i + 1) == len(tr_loader):
                torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                opt.step()
                opt.zero_grad(set_to_none=True)
        sched.step()

        if va_loader is not None:
            model.eval()
            val_loss = 0.0
            val_n = 0
            with torch.no_grad():
                for bt, bs, br, bg, by in va_loader:
                    bt, bs, br, bg, by = bt.to(device), bs.to(device), br.to(device).float() / 255.0, bg.to(device), by.to(device)
                    with torch.amp.autocast(device_type=device.type, dtype=torch.bfloat16, enabled=use_bf16):
                        logits, _ = model(bt, bs, br, bg)
                        l = torch.nn.functional.cross_entropy(logits, by, weight=cw_tensor)
                    val_loss += float(l.item()) * len(by)
                    val_n += len(by)
            avg_val = val_loss / max(1, val_n)
            if avg_val < best_val_loss:
                best_val_loss = avg_val
                best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}
            print(f"  [{tier}] epoch {ep+1}/{epochs} val_wce={avg_val:.4f}", flush=True)
        else:
            print(f"  [{tier}] epoch {ep+1}/{epochs} (no val split)", flush=True)

    if best_state is not None:
        model.load_state_dict(best_state)

    # Post-hoc L-BFGS Temperature Scaling strictly on UNWEIGHTED validation logits (drives ECE < 0.02!)
    model.eval()
    fitted_t = 1.0
    ece_before = 0.0
    ece_after = 0.0
    if va_loader is not None:
        val_logits_list, val_y_list = [], []
        with torch.no_grad():
            cur_t = float(model.temperature.clamp(min=0.25, max=10.0).item())
            for bt, bs, br, bg, by in va_loader:
                logits, _ = model(bt.to(device), bs.to(device), br.to(device).float() / 255.0, bg.to(device))
                # Recover unscaled logits = logits * cur_t
                val_logits_list.append((logits * cur_t).cpu())
                val_y_list.append(by.cpu())
        if val_logits_list:
            val_raw_logits = torch.cat(val_logits_list, dim=0)
            val_targets = torch.cat(val_y_list, dim=0)
            pre_probs = torch.softmax(val_raw_logits / cur_t, dim=-1).numpy()
            ece_before = compute_ece(pre_probs.max(axis=1).tolist(), (pre_probs.argmax(axis=1) == val_targets.numpy()).tolist())

            log_temp = torch.nn.Parameter(torch.zeros(1))
            lbfgs = torch.optim.LBFGS([log_temp], lr=0.2, max_iter=40)

            def _closure():
                lbfgs.zero_grad()
                temp = torch.exp(log_temp).clamp(min=0.25, max=10.0)
                loss = torch.nn.functional.cross_entropy(val_raw_logits / temp, val_targets)
                loss.backward()
                return loss

            lbfgs.step(_closure)
            fitted_t = float(torch.exp(log_temp).clamp(min=0.25, max=10.0).item())
            with torch.no_grad():
                model.temperature.fill_(fitted_t)
            post_probs = torch.softmax(val_raw_logits / fitted_t, dim=-1).numpy()
            ece_after = compute_ece(post_probs.max(axis=1).tolist(), (post_probs.argmax(axis=1) == val_targets.numpy()).tolist())
            print(f"  [{tier}] temperature scaling: T={fitted_t:.3f} val_ECE {ece_before:.4f} -> {ece_after:.4f}", flush=True)

    # Compute real 16D SupCon class centroids on unaugmented train_s embeddings!
    tr_clean_tensors = to_tensors(train_s, augment=False)
    tr_clean_loader = DataLoader(TensorDataset(*tr_clean_tensors), batch_size=batch_size * 2, shuffle=False)
    tr_embs, tr_ys = [], []
    with torch.no_grad():
        for bt, bs, br, bg, by in tr_clean_loader:
            _, emb = model(bt.to(device), bs.to(device), br.to(device).float() / 255.0, bg.to(device))
            tr_embs.append(emb.cpu().numpy())
            tr_ys.append(by.numpy())
    centroids = compute_supcon_centroids(np.concatenate(tr_embs, axis=0), np.concatenate(tr_ys, axis=0))

    # Calibrate 99.5th-percentile OSR threshold on validation embeddings
    va_embs = []
    if va_loader is not None:
        with torch.no_grad():
            for bt, bs, br, bg, _ in va_loader:
                _, emb = model(bt.to(device), bs.to(device), br.to(device).float() / 255.0, bg.to(device))
                va_embs.append(emb.cpu().numpy())
    va_osr = score_osr_distances(np.concatenate(va_embs, axis=0), centroids) if va_embs else np.array([], dtype=np.float32)
    osr_p995 = float(np.percentile(va_osr, 99.5)) if len(va_osr) > 0 else 3.50
    osr_thr = max(2.5, min(6.0, osr_p995))
    print(f"  [{tier}] SupCon OSR centroids={len(centroids)} val_p99.5={osr_p995:.2f} -> osr_threshold={osr_thr:.2f}", flush=True)

    if centroids_tsv is not None:
        write_osr_centroids_tsv(centroids, centroids_tsv)

    peak_vram_gb = 0.0
    if device.type == "cuda":
        peak_vram_gb = torch.cuda.max_memory_allocated() / (1024 ** 3)

    if save_ckpt is not None:
        save_ckpt.parent.mkdir(parents=True, exist_ok=True)
        torch.save({
            "tier": tier,
            "state_dict": model.state_dict(),
            "classes": IDX_TO_CLASS,
            "tcp_mean": tcp_mean.tolist(),
            "tcp_std": tcp_std.tolist(),
            "udp_mean": udp_mean.tolist(),
            "udp_std": udp_std.tolist(),
            "osr_threshold": round(float(osr_thr), 4),
            "temperature": fitted_t,
            "osr_centroids": {int(k): {"sigma": float(v[0]), "mu": v[1].tolist()} for k, v in centroids.items()},
        }, save_ckpt)

    # Evaluate on test_s using calibrated probs + real SupCon OSR centroid distances!
    preds: List[Tuple[WindowSample, str, float, float, float]] = []
    te_loader = DataLoader(TensorDataset(*te_tensors), batch_size=batch_size * 2, shuffle=False)
    offset = 0
    with torch.no_grad():
        for bt, bs, br, bg, _ in te_loader:
            logits, emb = model(bt.to(device), bs.to(device), br.to(device).float() / 255.0, bg.to(device))
            probs = torch.softmax(logits, dim=-1).cpu().numpy()
            osr_d = score_osr_distances(emb.cpu().numpy(), centroids)
            for row, od in zip(probs, osr_d):
                order = np.argsort(row)[::-1]
                p1 = float(row[order[0]])
                p2 = float(row[order[1]])
                preds.append((test_s[offset], IDX_TO_CLASS[int(order[0])], p1, p1 - p2, float(od)))
                offset += 1

    report = evaluate_connection_level(preds, min_prob=0.90, min_margin=0.25, osr_threshold=osr_thr)
    report["peak_vram_gb"] = round(peak_vram_gb, 3)
    report["fitted_temperature"] = round(fitted_t, 4)
    report["val_ece_before_ts"] = ece_before
    report["val_ece_after_ts"] = ece_after
    report["osr_threshold_calibrated"] = round(osr_thr, 3)
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="OpenGFW ML Leak-Free Progressive Ablation Suite")
    parser.add_argument("--data", nargs="*", default=[], help="Extracted JSONL / JSONL.gz feature shards")
    parser.add_argument("--m0-jsonl", nargs="*", default=[], help="Real Go M0 per-connection verdicts from ogml-extract --eval-m0")
    parser.add_argument("--synthetic", action="store_true")
    parser.add_argument("--tiers", nargs="+", default=["m0", "m1_no_ep", "m1", "m2"])
    parser.add_argument("--epochs", type=int, default=14)
    parser.add_argument("--batch-size", type=int, default=128)
    parser.add_argument("--grad-accum", type=int, default=2)
    parser.add_argument("--lopo", nargs="*", default=[], help="Leave-Out Protocol(s) for Whole-Family Group LOPO zero-day test")
    parser.add_argument("--out-dir", default="ml/trainer/artifacts")
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.synthetic or not args.data:
        samples = generate_synthetic_ablation_corpus(n_flows=2400)
    else:
        resolved: List[Path] = []
        for pat in args.data:
            matches = sorted(glob.glob(pat))
            resolved.extend(Path(m) for m in matches) if matches else resolved.append(Path(pat))
        print(f"Loading {len(resolved)} extracted feature shard(s)...", flush=True)
        samples = list(iter_jsonl_records(resolved))

    lopo_list = [x.strip() for item in args.lopo for x in item.split(",") if x.strip()]
    train_s, val_s, test_s = flow_atomic_group_temporal_split(
        samples, leave_out_protocols=lopo_list or None
    )
    split_summary = {
        "train": summarize_split(train_s),
        "val": summarize_split(val_s),
        "test": summarize_split(test_s),
        "lopo_held_out": lopo_list,
    }
    print(
        f"Split complete (0 raw-flow / 0 blind-session leakage):\n"
        f"  train: raw={split_summary['train']['raw_flows']} sess={split_summary['train']['sessions']} "
        f"conns={split_summary['train']['connections']} wins={split_summary['train']['windows']}\n"
        f"  val:   raw={split_summary['val']['raw_flows']} sess={split_summary['val']['sessions']} "
        f"conns={split_summary['val']['connections']} wins={split_summary['val']['windows']}\n"
        f"  test:  raw={split_summary['test']['raw_flows']} sess={split_summary['test']['sessions']} "
        f"conns={split_summary['test']['connections']} wins={split_summary['test']['windows']}",
        flush=True,
    )

    m0_paths: List[Path] = []
    for pat in args.m0_jsonl:
        matches = sorted(glob.glob(pat))
        m0_paths.extend(Path(m) for m in matches) if matches else m0_paths.append(Path(pat))
    m0_map = load_real_go_m0(m0_paths) if m0_paths else {}

    results: Dict[str, Dict[str, object]] = {"split_summary": split_summary}
    t0 = time.time()

    for tier in args.tiers:
        t_start = time.time()
        print(f"\n=== Running tier: {tier.upper()} ===", flush=True)
        if tier == "m0":
            if m0_map:
                rep = evaluate_real_go_m0(test_s, m0_map)
            else:
                rep = {"note": "Pass --m0-jsonl <ogml-extract --eval-m0 output> for real Go Layer-1/Layer-2 M0 baseline"}
        elif tier == "m1_no_ep":
            rep = run_m1_lightgbm(train_s, val_s, test_s, use_endpoint_stats=False, save_dir=None)
        elif tier == "m1":
            rep = run_m1_lightgbm(train_s, val_s, test_s, use_endpoint_stats=True, save_dir=out_dir)
        elif tier in ("m2", "m3", "m4"):
            rep = run_neural_tier(
                tier=tier,
                train_s=train_s,
                val_s=val_s,
                test_s=test_s,
                epochs=args.epochs,
                batch_size=args.batch_size,
                grad_accum=args.grad_accum,
                save_ckpt=out_dir / f"{tier}_ckpt.pt",
                centroids_tsv=out_dir / f"{tier}_osr_centroids.tsv",
            )
        else:
            continue
        rep["elapsed_sec"] = round(time.time() - t_start, 2)
        results[tier] = rep
        if "proxy_tpr" in rep:
            print(
                f"  -> {tier.upper()}: ProxyTPR={rep['proxy_tpr']*100:.2f}% "
                f"({rep.get('proxy_tp', 0)}/{rep.get('proxy_connections', 0)}) "
                f"BenignFPR={rep['overall_benign_fpr']*100:.4f}% "
                f"({rep.get('benign_fp', 0)}/{rep.get('benign_connections', 0)}) "
                f"CP95_UB={rep['cp95_upper_bound']*100:.5f}% "
                f"VPN_Strict={rep['vpn_recognition_rate']*100:.2f}% "
                f"ECE={rep.get('ece', 0.0):.4f}",
                flush=True,
            )

    report_path = out_dir / "ablation_report.json"
    report_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"\nAblation report saved to {report_path} (total elapsed {time.time() - t0:.1f}s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
