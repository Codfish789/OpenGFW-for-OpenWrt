#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-MITNC-1.0
"""Rigorous Connection-Level Stratified FPR, ECE & Clopper-Pearson 95% Upper Bound Evaluator.

Enforces EXACT sidecar parity (`min_prob=0.90, min_margin=0.25`) across ALL families
(proxies AND enterprise VPNs alike — eliminating offline vs sidecar threshold skew):
1. Connection-level aggregation: if ANY window (W1/W2/W_STREAM/W_FINAL) of a benign
   connection triggers a classified `proxy_*` prediction (`prob >= min_prob` AND `margin >= min_margin`),
   the ENTIRE connection counts as a False Positive.
2. Explicit 5-stratum breakdown: enterprise_vpn, gaming, video_conferencing, cdn_web, p2p_bulk.
3. Exact one-sided 95% Clopper-Pearson upper confidence bound (`FPR_upper_95`).
4. Separate accounting for `raw_flows`, `sessions`, `connections`, `windows`, `abstain`, and `novel`.
"""

from __future__ import annotations

import argparse
import json
import math
from typing import Dict, List, Sequence, Tuple

from dataset import WindowSample, generate_synthetic_ablation_corpus, is_proxy_label, summarize_split

REQUIRED_MIN_BENIGN_FLOWS = 15_000
TARGET_FPR_UPPER = 0.0002  # 0.02%
REQUIRED_STRATA = ("enterprise_vpn", "gaming", "video_conferencing", "cdn_web", "p2p_bulk")


def _regularized_incomplete_beta(a: float, b: float, x: float) -> float:
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    bt = math.exp(
        math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b) + a * math.log(x) + b * math.log(1.0 - x)
    )
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def _betacf(a: float, b: float, x: float) -> float:
    eps = 1e-12
    fpmin = 1e-30
    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < fpmin:
        d = fpmin
    d = 1.0 / d
    h = d
    for m in range(1, 200):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < eps:
            break
    return h


def clopper_pearson_upper(k: int, n: int, alpha: float = 0.05) -> float:
    if n <= 0:
        return 1.0
    if k >= n:
        return 1.0
    if k == 0:
        return 1.0 - (alpha ** (1.0 / n))
    try:
        from scipy.stats import beta as scipy_beta
        return float(scipy_beta.ppf(1.0 - alpha, k + 1, n - k))
    except ImportError:
        lo, hi = k / n, 1.0
        target = 1.0 - alpha
        for _ in range(70):
            mid = 0.5 * (lo + hi)
            if _regularized_incomplete_beta(k + 1.0, float(n - k), mid) < target:
                lo = mid
            else:
                hi = mid
        return hi


def compute_ece(confidences: Sequence[float], correct: Sequence[bool], n_bins: int = 15) -> float:
    """15-bin Expected Calibration Error (ECE)."""
    n = len(confidences)
    if n == 0:
        return 0.0
    ece = 0.0
    for b in range(n_bins):
        lo = b / n_bins
        hi = (b + 1) / n_bins
        idxs = [i for i, c in enumerate(confidences) if (c >= lo if b == 0 else c > lo) and c <= hi]
        if not idxs:
            continue
        acc = sum(1 for i in idxs if correct[i]) / len(idxs)
        conf = sum(confidences[i] for i in idxs) / len(idxs)
        ece += (len(idxs) / n) * abs(acc - conf)
    return round(ece, 6)


def _unpack_pred(item: Tuple) -> Tuple[WindowSample, str, float, float, float]:
    """Accepts 3-tuple (s, fam, prob), 4-tuple (+margin), or 5-tuple (+margin, osr_dist)."""
    if len(item) == 3:
        s, fam, prob = item
        margin = max(0.0, 2.0 * prob - 1.0)
        return s, fam, float(prob), float(margin), 0.0
    if len(item) == 4:
        s, fam, prob, margin = item
        return s, fam, float(prob), float(margin), 0.0
    s, fam, prob, margin, osr_d = item[:5]
    return s, fam, float(prob), float(margin), float(osr_d)


def evaluate_connection_level(
    predictions: Sequence[Tuple],
    min_prob: float = 0.90,
    min_margin: float = 0.25,
    osr_threshold: float = 3.50,
) -> Dict[str, object]:
    """Aggregates window predictions to connection-level TPR, stratified FPR, VPN recognition,
    abstain/novel counts, and ECE under exact sidecar thresholds."""
    unpacked = [_unpack_pred(it) for it in predictions]
    by_flow: Dict[str, List[Tuple[WindowSample, str, float, float, float]]] = {}
    confs: List[float] = []
    corrs: List[bool] = []
    for rec in unpacked:
        s, pfam, prob, _, _ = rec
        by_flow.setdefault(s.flow_uid, []).append(rec)
        confs.append(prob)
        corrs.append(pfam == s.label_family)

    proxy_total = 0
    proxy_tp = 0
    proxy_novel = 0
    proxy_abstain = 0
    benign_total = 0
    benign_fp = 0
    benign_novel = 0
    benign_abstain = 0

    strata_stats: Dict[str, Dict[str, int]] = {
        st: {"n": 0, "fp": 0} for st in REQUIRED_STRATA
    }
    proxy_family_stats: Dict[str, Dict[str, int]] = {}
    vpn_total = 0
    vpn_recognized_strict = 0
    vpn_recognized_raw = 0

    for _, items in by_flow.items():
        truth = items[0][0].label_family
        stratum = items[0][0].stratum

        def is_classified(prob: float, margin: float) -> bool:
            return prob >= min_prob and margin >= min_margin

        any_proxy_flag = any(
            is_proxy_label(pfam) and is_classified(prob, margin)
            for _, pfam, prob, margin, _ in items
        )
        any_novel = any(
            (osr_d > osr_threshold) and (prob < min_prob)
            for _, _, prob, _, osr_d in items
        )
        any_classified = any(
            is_classified(prob, margin)
            for _, _, prob, margin, _ in items
        )

        if is_proxy_label(truth):
            proxy_total += 1
            pf = proxy_family_stats.setdefault(
                truth, {"n": 0, "tp": 0, "exact_family": 0, "novel": 0, "abstain": 0}
            )
            pf["n"] += 1
            if any_proxy_flag:
                proxy_tp += 1
                pf["tp"] += 1
            elif any_novel:
                proxy_novel += 1
                pf["novel"] += 1
            elif not any_classified:
                proxy_abstain += 1
                pf["abstain"] += 1
            if any(pfam == truth and is_classified(prob, margin) for _, pfam, prob, margin, _ in items):
                pf["exact_family"] += 1
        else:
            benign_total += 1
            if any_proxy_flag:
                benign_fp += 1
            elif any_novel:
                benign_novel += 1
            elif not any_classified:
                benign_abstain += 1

            if truth.startswith("vpn_"):
                vpn_total += 1
                if any(pfam.startswith("vpn_") and is_classified(prob, margin) for _, pfam, prob, margin, _ in items):
                    vpn_recognized_strict += 1
                if any(pfam.startswith("vpn_") and prob >= 0.50 for _, pfam, prob, _, _ in items):
                    vpn_recognized_raw += 1
            st_bucket = strata_stats.setdefault(stratum, {"n": 0, "fp": 0})
            st_bucket["n"] += 1
            if any_proxy_flag:
                st_bucket["fp"] += 1

    cp95 = clopper_pearson_upper(benign_fp, benign_total, alpha=0.05)
    strata_report = {}
    for st, vals in strata_stats.items():
        n_st, fp_st = vals["n"], vals["fp"]
        strata_report[st] = {
            "connections": n_st,
            "false_positives": fp_st,
            "fpr": (fp_st / n_st) if n_st > 0 else 0.0,
            "cp95_upper_bound": clopper_pearson_upper(fp_st, n_st, alpha=0.05) if n_st > 0 else 1.0,
        }
    proxy_family_report = {
        fam: {
            "connections": v["n"],
            "detected_as_proxy": v["tp"],
            "proxy_tpr": (v["tp"] / v["n"]) if v["n"] > 0 else 0.0,
            "exact_family_tpr": (v["exact_family"] / v["n"]) if v["n"] > 0 else 0.0,
            "novel_routed": v["novel"],
            "novel_rate": (v["novel"] / v["n"]) if v["n"] > 0 else 0.0,
            "abstained": v["abstain"],
        }
        for fam, v in sorted(proxy_family_stats.items())
    }

    split_counts = summarize_split([r[0] for r in unpacked])
    return {
        "counts": split_counts,
        "thresholds": {"min_prob": min_prob, "min_margin": min_margin, "osr_threshold": osr_threshold},
        "proxy_connections": proxy_total,
        "proxy_tp": proxy_tp,
        "proxy_tpr": (proxy_tp / proxy_total) if proxy_total > 0 else 0.0,
        "proxy_novel": proxy_novel,
        "proxy_abstain": proxy_abstain,
        "benign_connections": benign_total,
        "benign_fp": benign_fp,
        "benign_novel": benign_novel,
        "benign_abstain": benign_abstain,
        "overall_benign_fpr": (benign_fp / benign_total) if benign_total > 0 else 0.0,
        "cp95_upper_bound": cp95,
        "target_fpr_upper": TARGET_FPR_UPPER,
        "statistical_power_ok": benign_total >= REQUIRED_MIN_BENIGN_FLOWS and cp95 < TARGET_FPR_UPPER,
        "vpn_connections": vpn_total,
        "vpn_recognized_strict": vpn_recognized_strict,
        "vpn_recognition_rate": (vpn_recognized_strict / vpn_total) if vpn_total > 0 else 0.0,
        "vpn_recognition_rate_raw_050": (vpn_recognized_raw / vpn_total) if vpn_total > 0 else 0.0,
        "ece": compute_ece(confs, corrs),
        "strata": strata_report,
        "per_proxy_family": proxy_family_report,
    }


def run_self_test() -> int:
    ub_15k = clopper_pearson_upper(0, 15_000, alpha=0.05)
    assert ub_15k < TARGET_FPR_UPPER
    ub_10k = clopper_pearson_upper(0, 10_000, alpha=0.05)
    assert ub_10k > TARGET_FPR_UPPER
    ub_k1 = clopper_pearson_upper(1, 10_000, alpha=0.05)
    assert 0.00046 < ub_k1 < 0.00049

    samples = generate_synthetic_ablation_corpus(n_flows=500, seed=7)
    preds = []
    injected_fp_flow = None
    for s in samples:
        if not is_proxy_label(s.label_family) and injected_fp_flow is None and s.window_id == "W2":
            preds.append((s, "proxy_vless_xudp", 0.97, 0.94, 0.5))
            injected_fp_flow = s.flow_uid
        else:
            preds.append((s, s.label_family, 0.98, 0.96, 0.4))

    rep = evaluate_connection_level(preds, min_prob=0.90, min_margin=0.25)
    assert rep["benign_fp"] == 1
    assert rep["proxy_tpr"] == 1.0
    assert rep["strata"]["enterprise_vpn"]["false_positives"] == 0
    assert rep["statistical_power_ok"] is False

    print(
        f"eval_fpr self-test PASSED: CP95(0/15000)={ub_15k*100:.5f}% (<0.02%), "
        f"conn_fp_check=1, vpn_strict={rep['vpn_recognition_rate']*100:.1f}%"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="OpenGFW ML Stratified Connection-Level FPR Verifier")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--k", type=int, default=-1)
    parser.add_argument("--n", type=int, default=15_000)
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()
    if args.k >= 0:
        ub = clopper_pearson_upper(args.k, args.n, alpha=0.05)
        print(json.dumps({
            "k": args.k,
            "n": args.n,
            "observed_fpr": args.k / max(1, args.n),
            "cp95_upper_bound": ub,
            "passes_0_02_pct_gate": args.n >= REQUIRED_MIN_BENIGN_FLOWS and ub < TARGET_FPR_UPPER,
        }, indent=2))
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
