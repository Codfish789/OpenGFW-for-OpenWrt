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


def _train_lgb_booster(
    train_s: Sequence[WindowSample],
    val_s: Sequence[WindowSample],
    test_s: Sequence[WindowSample],
    n_feats: int,
    ep_slice: slice,
    use_endpoint_stats: bool,
    save_path: Path | None,
) -> List[Tuple[WindowSample, str, float]]:
    import lightgbm as lgb
    import numpy as np

    if not train_s or not test_s:
        return []

    def build_xy(samples: Sequence[WindowSample]):
        X = np.array([s.tab_feats[:n_feats] for s in samples], dtype=np.float32)
        X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
        if not use_endpoint_stats:
            X[:, ep_slice] = 0.0
        y = np.array([s.class_idx for s in samples], dtype=np.int32)
        return X, y

    X_tr, y_tr = build_xy(train_s)
    X_va, y_va = build_xy(val_s) if val_s else (X_tr[:64], y_tr[:64])
    X_te, _ = build_xy(test_s)

    uniq, counts = np.unique(y_tr, return_counts=True)
    if len(uniq) < 2:
        fallback_fam = IDX_TO_CLASS[int(uniq[0])]
        return [(s, fallback_fam, 0.99) for s in test_s]

    # Mild sqrt-inverse class weighting balances minority proxy recall without inflating benign FPR.
    total_tr = float(len(y_tr))
    w_map = {int(c): min(6.0, float(np.sqrt(total_tr / (len(uniq) * cnt)))) for c, cnt in zip(uniq, counts)}
    sample_w = np.array([w_map[int(y)] for y in y_tr], dtype=np.float32)

    dtrain = lgb.Dataset(X_tr, label=y_tr, weight=sample_w, free_raw_data=False)
    dval = lgb.Dataset(X_va, label=y_va, reference=dtrain, free_raw_data=False)
    params = {
        "objective": "multiclass",
        "num_class": len(IDX_TO_CLASS),
        "metric": "multi_logloss",
        "learning_rate": 0.05,
        "num_leaves": 31,
        "min_child_samples": 20,
        "feature_fraction": 0.8,
        "bagging_fraction": 0.8,
        "bagging_freq": 1,
        "seed": 42,
        "num_threads": -1,
        "verbosity": -1,
    }
    booster = lgb.train(
        params,
        dtrain,
        num_boost_round=320,
        valid_sets=[dval],
        callbacks=[lgb.early_stopping(30, verbose=False)],
    )
    if save_path is not None:
        save_path.parent.mkdir(parents=True, exist_ok=True)
        booster.save_model(str(save_path))

    probs = booster.predict(X_te)
    preds: List[Tuple[WindowSample, str, float]] = []
    for s, row in zip(test_s, probs):
        best_i = int(np.argmax(row))
        preds.append((s, IDX_TO_CLASS[best_i], float(row[best_i])))
    return preds


def run_m1_lightgbm(
    train_s: Sequence[WindowSample],
    val_s: Sequence[WindowSample],
    test_s: Sequence[WindowSample],
    use_endpoint_stats: bool,
    save_dir: Path | None = None,
) -> Dict[str, object]:
    """Train protocol-aligned M1 LightGBM boosters (64-dim TCP + 48-dim UDP, 23 canonical classes).

    Matches C++20 `opengfw-ml` GBDTEngine (`--tcp-lgb` + `--udp-lgb`) 1:1.
    """
    tcp_tr = [s for s in train_s if s.proto == "tcp"]
    tcp_va = [s for s in val_s if s.proto == "tcp"]
    tcp_te = [s for s in test_s if s.proto == "tcp"]
    udp_tr = [s for s in train_s if s.proto != "tcp"]
    udp_va = [s for s in val_s if s.proto != "tcp"]
    udp_te = [s for s in test_s if s.proto != "tcp"]

    preds: List[Tuple[WindowSample, str, float]] = []
    preds.extend(_train_lgb_booster(
        tcp_tr, tcp_va, tcp_te,
        n_feats=64, ep_slice=slice(52, 64),
        use_endpoint_stats=use_endpoint_stats,
        save_path=(save_dir / "m1_tcp.lgb") if save_dir else None,
    ))
    preds.extend(_train_lgb_booster(
        udp_tr, udp_va, udp_te,
        n_feats=48, ep_slice=slice(40, 48),
        use_endpoint_stats=use_endpoint_stats,
        save_path=(save_dir / "m1_udp.lgb") if save_dir else None,
    ))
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

    # Pre-fit robust per-feature normalization strictly on train_s (zero test leakage!).
    tr_tab_raw = np.array([s.tab_feats[:64] for s in train_s], dtype=np.float32)
    tr_tab_raw = np.nan_to_num(tr_tab_raw, nan=0.0, posinf=0.0, neginf=0.0)
    tab_mean = tr_tab_raw.mean(axis=0)
    tab_std = np.maximum(tr_tab_raw.std(axis=0), 1e-3)

    def to_tensors(samples: Sequence[WindowSample]):
        n = len(samples)
        tab = np.zeros((n, 64), dtype=np.float32)
        seq = np.zeros((n, MAX_SEQ_STEPS, SEQ_STEP_DIMS), dtype=np.float32)
        raw = np.zeros((n, MAX_RAW_PKTS, RAW_PKT_BYTES), dtype=np.uint8)
        grp = np.zeros((n, 16), dtype=np.float32)
        y = np.zeros((n,), dtype=np.int64)
        for i, s in enumerate(samples):
            t_vec = np.nan_to_num(np.asarray(s.tab_feats[:64], dtype=np.float32), nan=0.0, posinf=0.0, neginf=0.0)
            tab[i] = np.clip((t_vec - tab_mean) / tab_std, -10.0, 10.0)
            for t_i, step in enumerate(s.seq_feats[:MAX_SEQ_STEPS]):
                seq[i, t_i, : len(step)] = step
            if s.raw_bytes:
                flat = np.frombuffer(s.raw_bytes[: MAX_RAW_PKTS * RAW_PKT_BYTES], dtype=np.uint8)
                raw.reshape(n, -1)[i, : len(flat)] = flat
            if s.proto == "tcp":
                grp[i, :12] = tab[i, 52:64]
            else:
                grp[i, :8] = tab[i, 40:48]
            y[i] = s.class_idx
        seq = np.clip(np.nan_to_num(seq, nan=0.0, posinf=0.0, neginf=0.0), -20.0, 20.0)
        return (
            torch.from_numpy(tab),
            torch.from_numpy(seq),
            torch.from_numpy(raw),
            torch.from_numpy(grp),
            torch.from_numpy(y),
        )

    tr_tensors = to_tensors(train_s)
    va_tensors = to_tensors(val_s)
    te_tensors = to_tensors(test_s)

    # Mild sqrt-inverse class weights for balanced minority proxy recall without inflating benign FPR.
    y_np = tr_tensors[4].numpy()
    cw = np.ones(len(IDX_TO_CLASS), dtype=np.float32)
    uniq, cnts = np.unique(y_np, return_counts=True)
    for c, cnt in zip(uniq, cnts):
        cw[int(c)] = min(6.0, float(np.sqrt(len(y_np) / (len(uniq) * cnt))))
    cw_tensor = torch.from_numpy(cw).to(device)

    tr_loader = DataLoader(TensorDataset(*tr_tensors), batch_size=batch_size, shuffle=True, pin_memory=(device.type == "cuda"))
    va_loader = DataLoader(TensorDataset(*va_tensors), batch_size=batch_size * 2, shuffle=False)

    model = MultiModalTrafficNet(num_classes=len(IDX_TO_CLASS), tier=tier).to(device)
    opt = torch.optim.AdamW(model.parameters(), lr=1.0e-3, weight_decay=1e-2)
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
                logits, emb = model(bt, bs, br, bg)
                loss = supcon_osr_loss(logits, emb, by, class_weights=cw_tensor) / max(1, grad_accum)
            loss.backward()
            if (step_i + 1) % max(1, grad_accum) == 0 or (step_i + 1) == len(tr_loader):
                torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                opt.step()
                opt.zero_grad(set_to_none=True)
        sched.step()

        model.eval()
        val_loss = 0.0
        val_n = 0
        with torch.no_grad():
            for bt, bs, br, bg, by in va_loader:
                bt = bt.to(device)
                bs = bs.to(device)
                br = br.to(device).float() / 255.0
                bg = bg.to(device)
                by = by.to(device)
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

    if best_state is not None:
        model.load_state_dict(best_state)

    peak_vram_gb = 0.0
    if device.type == "cuda":
        peak_vram_gb = torch.cuda.max_memory_allocated() / (1024 ** 3)
        if peak_vram_gb > 6.8:
            print(f"[warn] {tier} peak VRAM {peak_vram_gb:.2f} GB exceeded 6.8 GB RTX 4070m budget!", file=sys.stderr)

    if save_ckpt is not None:
        save_ckpt.parent.mkdir(parents=True, exist_ok=True)
        torch.save({
            "tier": tier,
            "state_dict": model.state_dict(),
            "classes": IDX_TO_CLASS,
            "tab_mean": tab_mean.tolist(),
            "tab_std": tab_std.tolist(),
        }, save_ckpt)

    model.eval()
    preds: List[Tuple[WindowSample, str, float]] = []
    with torch.no_grad():
        te_loader = DataLoader(TensorDataset(*te_tensors), batch_size=batch_size * 2, shuffle=False)
        offset = 0
        for bt, bs, br, bg, _ in te_loader:
            logits, _ = model(bt.to(device), bs.to(device), br.to(device).float() / 255.0, bg.to(device))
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
        import glob
        resolved: List[Path] = []
        for pat in args.data:
            matches = sorted(glob.glob(pat))
            if matches:
                resolved.extend(Path(m) for m in matches)
            else:
                resolved.append(Path(pat))
        print(f"Loading {len(resolved)} extracted feature shard(s)...", flush=True)
        samples = list(iter_jsonl_records(resolved))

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
                                            save_dir=out_dir)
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
