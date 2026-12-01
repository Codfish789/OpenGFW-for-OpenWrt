#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Rigorous Connection-Level Stratified FPR & Clopper-Pearson 95% Upper Bound Evaluator.

Implements all mandatory statistical acceptance gates from the engineering review:
1. Connection-level aggregation: if ANY window (W1/W2/W_STREAM/W_FINAL) of a benign
   connection triggers a proxy_* prediction, the ENTIRE connection counts as a False Positive.
2. Explicit 5-stratum breakdown: enterprise_vpn, gaming, video_conferencing, cdn_web, p2p_bulk.
   Enterprise VPN recognized as `vpn_*` is NOT counted as a circumvention proxy false positive!
3. Exact one-sided 95% Clopper-Pearson upper confidence bound (FPR_upper_95):
   For FPR < 0.02% even at k=0 observed FPs, requires N >= 15,000 independent benign connections
   (1 - 0.05^(1/15000) = 0.01997% < 0.02%).
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from typing import Dict, List, Sequence, Tuple

from dataset import WindowSample, generate_synthetic_ablation_corpus, is_proxy_label

REQUIRED_MIN_BENIGN_FLOWS = 15_000
TARGET_FPR_UPPER = 0.0002  # 0.02%
REQUIRED_STRATA = ("enterprise_vpn", "gaming", "video_conferencing", "cdn_web", "p2p_bulk")


def _regularized_incomplete_beta(a: float, b: float, x: float) -> float:
    """Continued-fraction evaluation of I_x(a, b) (Lentz's method) for pure-Python fallback."""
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
    """Exact one-sided (1 - alpha) Clopper-Pearson upper confidence bound for k/n."""
    if n <= 0:
        return 1.0
    if k >= n:
        return 1.0
    if k == 0:
        # Exact closed form for k=0: 1 - alpha^(1/n)
        return 1.0 - (alpha ** (1.0 / n))
    try:
        from scipy.stats import beta as scipy_beta
        return float(scipy_beta.ppf(1.0 - alpha, k + 1, n - k))
    except ImportError:
        # Exact bisection on regularized incomplete beta I_p(k+1, n-k) = 1 - alpha
        lo, hi = k / n, 1.0
        target = 1.0 - alpha
        for _ in range(70):
            mid = 0.5 * (lo + hi)
            if _regularized_incomplete_beta(k + 1.0, float(n - k), mid) < target:
                lo = mid
            else:
                hi = mid
        return hi


def evaluate_connection_level(
    predictions: Sequence[Tuple[WindowSample, str, float]],
    min_prob: float = 0.90,
) -> Dict[str, object]:
    """Aggregates window predictions to connection-level TPR & stratified FPR."""
    by_flow: Dict[str, List[Tuple[WindowSample, str, float]]] = {}
    for item in predictions:
        by_flow.setdefault(item[0].flow_uid, []).append(item)

    proxy_total = 0
    proxy_tp = 0
    benign_total = 0
    benign_fp = 0

    strata_stats: Dict[str, Dict[str, int]] = {
        st: {"n": 0, "fp": 0} for st in REQUIRED_STRATA
    }
    proxy_family_stats: Dict[str, Dict[str, int]] = {}
    vpn_total = 0
    vpn_recognized_as_vpn = 0

    for _, items in by_flow.items():
        truth = items[0][0].label_family
        stratum = items[0][0].stratum
        # Strictest connection-level rule: ANY window firing proxy_* >= min_prob triggers proxy flag!
        any_proxy_flag = any(is_proxy_label(pred_fam) and prob >= min_prob for _, pred_fam, prob in items)

        if is_proxy_label(truth):
            proxy_total += 1
            pf = proxy_family_stats.setdefault(truth, {"n": 0, "tp": 0, "exact_family": 0})
            pf["n"] += 1
            if any_proxy_flag:
                proxy_tp += 1
                pf["tp"] += 1
            if any(pred_fam == truth and prob >= min_prob for _, pred_fam, prob in items):
                pf["exact_family"] += 1
        else:
            benign_total += 1
            if any_proxy_flag:
                benign_fp += 1
            if truth.startswith("vpn_"):
                vpn_total += 1
                if any(pred_fam.startswith("vpn_") and prob >= 0.50 for _, pred_fam, prob in items):
                    vpn_recognized_as_vpn += 1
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
        }
        for fam, v in sorted(proxy_family_stats.items())
    }

    return {
        "proxy_connections": proxy_total,
        "proxy_tp": proxy_tp,
        "proxy_tpr": (proxy_tp / proxy_total) if proxy_total > 0 else 0.0,
        "benign_connections": benign_total,
        "benign_fp": benign_fp,
        "overall_benign_fpr": (benign_fp / benign_total) if benign_total > 0 else 0.0,
        "cp95_upper_bound": cp95,
        "target_fpr_upper": TARGET_FPR_UPPER,
        "statistical_power_ok": benign_total >= REQUIRED_MIN_BENIGN_FLOWS and cp95 < TARGET_FPR_UPPER,
        "vpn_recognition_rate": (vpn_recognized_as_vpn / vpn_total) if vpn_total > 0 else 0.0,
        "strata": strata_report,
        "per_proxy_family": proxy_family_report,
    }


def run_self_test() -> int:
    # 1. Verify exact Clopper-Pearson 95% upper bound math at N=15,000, k=0
    ub_15k = clopper_pearson_upper(0, 15_000, alpha=0.05)
    assert ub_15k < TARGET_FPR_UPPER, f"Expected ub_15k < 0.0002, got {ub_15k}"
    ub_10k = clopper_pearson_upper(0, 10_000, alpha=0.05)
    assert ub_10k > TARGET_FPR_UPPER, f"Expected N=10,000 insufficient (<0.02%), got {ub_10k}"
    # 2. Verify k>0 bisection matches analytical sanity (k=1, n=10000 -> ~0.000474)
    ub_k1 = clopper_pearson_upper(1, 10_000, alpha=0.05)
    assert 0.00046 < ub_k1 < 0.00049, f"Unexpected ub(1, 10000)={ub_k1}"

    # 3. Verify connection-level aggregation catches single-window FP AND allows enterprise VPN recognition
    samples = generate_synthetic_ablation_corpus(n_flows=500, seed=7)
    preds = []
    injected_fp_flow = None
    for s in samples:
        if not is_proxy_label(s.label_family) and injected_fp_flow is None and s.window_id == "W2":
            # False positive ONLY on W2 of one benign connection -> entire connection MUST count as FP!
            preds.append((s, "proxy_vless_xudp", 0.97))
            injected_fp_flow = s.flow_uid
        else:
            # Perfect recognition: enterprise VPN predicted as vpn_wireguard/vpn_openvpn -> 0 FP!
            preds.append((s, s.label_family, 0.98))

    rep = evaluate_connection_level(preds, min_prob=0.90)
    assert rep["benign_fp"] == 1, f"Expected exactly 1 connection-level FP, got {rep['benign_fp']}"
    assert rep["proxy_tpr"] == 1.0, f"Expected 100% proxy TPR, got {rep['proxy_tpr']}"
    assert rep["strata"]["enterprise_vpn"]["false_positives"] == 0, "Enterprise VPN must not be counted as proxy FP!"
    assert rep["statistical_power_ok"] is False, "500-flow test must NOT pass 15,000-flow power gate!"

    print(
        f"eval_fpr self-test PASSED: CP95(0/15000)={ub_15k*100:.5f}% (<0.02%), "
        f"CP95(0/10000)={ub_10k*100:.5f}% (>0.02%), CP95(1/10000)={ub_k1*100:.5f}%, "
        f"conn_fp_check=1, vpn_fp=0"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="OpenGFW ML Stratified Connection-Level FPR Verifier")
    parser.add_argument("--self-test", action="store_true", help="Run built-in statistical math & aggregation tests")
    parser.add_argument("--k", type=int, default=-1, help="Observed benign false positives for quick CP95 calculation")
    parser.add_argument("--n", type=int, default=15_000, help="Independent benign connections for quick CP95 calculation")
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
