#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Progressive Ablation Trainer (M0 -> M1 -> M2 -> M3 -> M4) for RTX 4070m (8 GB VRAM, BF16).

Evaluates every modality increment strictly on the IDENTICAL held-out Flow-Atomic
Group+Temporal test split:
  - M0: Existing deterministic rules baseline
  - M1-no-ep: LightGBM on flow features WITHOUT 5-min endpoint stats
  - M1: LightGBM + 12 cheap 5-min endpoint aggregate stats (mandatory baseline vs M4 GNN!)
  - M2: + 64-step length/IAT/RTT sequence encoder
  - M3: + 6x256B raw-byte NetMamba-S encoder
  - M4: + Endpoint Flow-GAT (only recommended for IPQ9570 if it significantly beats M1/M3!)
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Dict, List, Sequence, Tuple

from dataset import (
    IDX_TO_CLASS,
    MAX_RAW_PKTS,
    MAX_SEQ_STEPS,
    RAW_PKT_BYTES,
    SEQ_STEP_DIMS,
    WindowSample,
    flow_atomic_group_temporal_split,
    generate_synthetic_ablation_corpus,
    is_proxy_label,
    iter_jsonl_records,
)
from eval_fpr import evaluate_connection_level


def evaluate_m0_rules(test_samples: Sequence[WindowSample]) -> Dict[str, object]:
    """M0 baseline: existing deterministic rule signals encoded in tabular features."""
    preds: List[Tuple[WindowSample, str, float]] = []
    for s in test_samples:
        if s.proto == "tcp":
            hit = (1.5 <= s.tab_feats[48] <= 2.5) or (s.tab_feats[61] > 0.5)
        else:
            hit = (1.5 <= s.tab_feats[36] <= 2.5) or (s.tab_feats[42] >= 4.0)
        if hit:
            preds.append((s, "proxy_fet_stream", 0.95))
        else:
            preds.append((s, "benign_web_tls", 0.90))
    return evaluate_connection_level(preds, min_prob=0.90)


def run_m1_lightgbm(
    train_s: Sequence[WindowSample],
    val_s: Sequence[WindowSample],
    test_s: Sequence[WindowSample],
    use_endpoint_stats: bool,
    save_path: Path | None = None,
) -> Dict[str, object]:
    """Train M1 LightGBM (either with or without the 12 cheap 5-min endpoint stats)."""
    import lightgbm as lgb
    import numpy as np

    def build_xy(samples: Sequence[WindowSample]):
        X = np.array([s.tab_feats for s in samples], dtype=np.float32)
        if not use_endpoint_stats:
            # Zero out the 12 cheap 5-min endpoint stats [52..63] for TCP / [40..47] for UDP
            X[:, 52:64] = 0.0
        y = np.array([s.class_idx for s in samples], dtype=np.int32)
        return X, y

    X_tr, y_tr = build_xy(train_s)
    X_va, y_va = build_xy(val_s)
    X_te, _ = build_xy(test_s)

    n_classes = len(IDX_TO_CLASS)
    model = lgb.LGBMClassifier(
        objective="multiclass",
        num_class=n_classes,
        n_estimators=240,
        learning_rate=0.05,
        num_leaves=31,
        subsample_for_bin=50000,
        colsample_bytree=0.8,
        subsample=0.8,
        random_state=42,
        n_jobs=-1,
        verbose=-1,
    )
    model.fit(
        X_tr, y_tr,
        eval_set=[(X_va, y_va)],
        callbacks=[lgb.early_stopping(25, verbose=False)],
    )
    if save_path is not None:
        save_path.parent.mkdir(parents=True, exist_ok=True)
        model.booster_.save_model(str(save_path))

    probs = model.predict_proba(X_te)
    preds = []
    for s, row in zip(test_s, probs):
        best_i = int(np.argmax(row))
        preds.append((s, IDX_TO_CLASS[best_i], float(row[best_i])))
    return evaluate_connection_level(preds, min_prob=0.90)


def run_neural_tier(
    tier: str,
    train_s: Sequence[WindowSample],
    val_s: Sequence[WindowSample],
    test_s: Sequence[WindowSample],
    epochs: int,
    batch_size: int,
    grad_accum: int,
    save_ckpt: Path | None = None,
) -> Dict[str, object]:
    """Train M2 / M3 / M4 on RTX 4070m (8 GB GDDR6 VRAM, BF16 autocast, <6.8 GB peak VRAM)."""
    import numpy as np
    import torch
    from torch.utils.data import DataLoader, TensorDataset
    from models import MultiModalTrafficNet, supcon_osr_loss

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    use_bf16 = device.type == "cuda" and torch.cuda.is_bf16_supported()

    def to_tensors(samples: Sequence[WindowSample]):
        n = len(samples)
        tab = np.zeros((n, 64), dtype=np.float32)
        seq = np.zeros((n, MAX_SEQ_STEPS, SEQ_STEP_DIMS), dtype=np.float32)
        raw = np.zeros((n, MAX_RAW_PKTS, RAW_PKT_BYTES), dtype=np.float32)
        grp = np.zeros((n, 16), dtype=np.float32)
        y = np.zeros((n,), dtype=np.int64)
        for i, s in enumerate(samples):
            tab[i] = s.tab_feats[:64]
            for t_i, step in enumerate(s.seq_feats[:MAX_SEQ_STEPS]):
                seq[i, t_i, : len(step)] = step
            if s.raw_bytes:
                flat = np.frombuffer(s.raw_bytes[: MAX_RAW_PKTS * RAW_PKT_BYTES], dtype=np.uint8)
                raw.reshape(n, -1)[i, : len(flat)] = flat.astype(np.float32) / 255.0
            # Endpoint graph features derived from 5-min neighborhood slice [52..63]
            grp[i, :12] = tab[i, 52:64]
            y[i] = s.class_idx
        return (
            torch.from_numpy(tab),
            torch.from_numpy(seq),
            torch.from_numpy(raw),
            torch.from_numpy(grp),
            torch.from_numpy(y),
        )

    tr_loader = DataLoader(TensorDataset(*to_tensors(train_s)), batch_size=batch_size, shuffle=True)
    te_tensors = to_tensors(test_s)

    model = MultiModalTrafficNet(num_classes=len(IDX_TO_CLASS), tier=tier).to(device)
    opt = torch.optim.AdamW(model.parameters(), lr=2e-3, weight_decay=1e-2)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=max(1, epochs))

    if device.type == "cuda":
        torch.cuda.reset_peak_memory_stats()

    model.train()
    for _ in range(epochs):
        opt.zero_grad(set_to_none=True)
        for step_i, (bt, bs, br, bg, by) in enumerate(tr_loader):
            bt, bs, br, bg, by = bt.to(device), bs.to(device), br.to(device), bg.to(device), by.to(device)
            with torch.amp.autocast(device_type=device.type, dtype=torch.bfloat16, enabled=use_bf16):
                logits, emb = model(bt, bs, br, bg)
                loss = supcon_osr_loss(logits, emb, by) / max(1, grad_accum)
            loss.backward()
            if (step_i + 1) % max(1, grad_accum) == 0 or (step_i + 1) == len(tr_loader):
                torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                opt.step()
                opt.zero_grad(set_to_none=True)
        sched.step()

    peak_vram_gb = 0.0
    if device.type == "cuda":
        peak_vram_gb = torch.cuda.max_memory_allocated() / (1024 ** 3)
        if peak_vram_gb > 6.8:
            print(f"[warn] {tier} peak VRAM {peak_vram_gb:.2f} GB exceeded 6.8 GB RTX 4070m budget!", file=sys.stderr)

    if save_ckpt is not None:
        save_ckpt.parent.mkdir(parents=True, exist_ok=True)
        torch.save({"tier": tier, "state_dict": model.state_dict(), "classes": IDX_TO_CLASS}, save_ckpt)

    model.eval()
    preds: List[Tuple[WindowSample, str, float]] = []
    with torch.no_grad():
        te_loader = DataLoader(TensorDataset(*te_tensors), batch_size=batch_size, shuffle=False)
        offset = 0
        for bt, bs, br, bg, _ in te_loader:
            logits, _ = model(bt.to(device), bs.to(device), br.to(device), bg.to(device))
            probs = torch.softmax(logits, dim=-1).cpu().numpy()
            for row in probs:
                best_i = int(row.argmax())
                preds.append((test_s[offset], IDX_TO_CLASS[best_i], float(row[best_i])))
                offset += 1

    report = evaluate_connection_level(preds, min_prob=0.90)
    report["peak_vram_gb"] = round(peak_vram_gb, 3)
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="OpenGFW ML Progressive Ablation Suite (M0 -> M4)")
    parser.add_argument("--data", nargs="*", default=[], help="Extracted JSONL / JSONL.gz feature shards")
    parser.add_argument("--synthetic", action="store_true", help="Run smoke ablation on synthetic multi-modal corpus")
    parser.add_argument("--tiers", nargs="+", default=["m0", "m1_no_ep", "m1", "m2", "m3", "m4"])
    parser.add_argument("--epochs", type=int, default=8)
    parser.add_argument("--batch-size", type=int, default=64)
    parser.add_argument("--grad-accum", type=int, default=4, help="Gradient accumulation steps for 8GB VRAM budget")
    parser.add_argument("--lopo", default="", help="Optional Leave-One-Protocol-Out zero-day target family")
    parser.add_argument("--out-dir", default="ml/trainer/artifacts")
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.synthetic or not args.data:
        samples = generate_synthetic_ablation_corpus(n_flows=2400)
    else:
        samples = list(iter_jsonl_records([Path(p) for p in args.data]))

    train_s, val_s, test_s = flow_atomic_group_temporal_split(
        samples, leave_out_protocol=args.lopo or None
    )
    print(f"Split complete (flow-atomic): train={len(train_s)} val={len(val_s)} test={len(test_s)} windows")

    results: Dict[str, Dict[str, object]] = {}
    t0 = time.time()
    for tier in args.tiers:
        if tier == "m0":
            results[tier] = evaluate_m0_rules(test_s)
        elif tier == "m1_no_ep":
            results[tier] = run_m1_lightgbm(train_s, val_s, test_s, use_endpoint_stats=False)
        elif tier == "m1":
            results[tier] = run_m1_lightgbm(train_s, val_s, test_s, use_endpoint_stats=True,
                                            save_path=out_dir / "m1_all.lgb")
        elif tier in ("m2", "m3", "m4"):
            results[tier] = run_neural_tier(
                tier, train_s, val_s, test_s,
                epochs=args.epochs, batch_size=args.batch_size, grad_accum=args.grad_accum,
                save_ckpt=out_dir / f"{tier}.pt",
            )

    report_path = out_dir / "ablation_report.json"
    report_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"\nProgressive Ablation Report ({time.time() - t0:.1f}s) -> {report_path}")
    print(f"{'Tier':<10} {'ProxyTPR':>10} {'ConnFPR':>10} {'CP95Upper':>12} {'VPN_FPR':>10} {'PowerGate':>10}")
    print("-" * 68)
    for tier, r in results.items():
        vpn_fpr = r.get("strata", {}).get("enterprise_vpn", {}).get("fpr", 0.0)
        print(
            f"{tier:<10} {r['proxy_tpr']*100:>9.2f}% {r['overall_benign_fpr']*100:>9.4f}% "
            f"{r['cp95_upper_bound']*100:>11.4f}% {vpn_fpr*100:>9.4f}% "
            f"{'PASS' if r['statistical_power_ok'] else 'NEED_15K':>10}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
