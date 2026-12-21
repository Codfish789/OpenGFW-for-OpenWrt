#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-MITNC-1.0
"""Exports trained checkpoints to ARM64 ONNX INT8 + signed .ogml2 bundle.

Fixes Mandate 5:
  - Writes tier-specific ONNX filenames (`<tier>.onnx` / `<tier>_int8.onnx`) so dev runs NEVER
    overwrite `multimodal_int8.onnx` with an unchosen tier (e.g. M4)!
  - Embeds protocol-separated TCP/UDP normalization inside ONNXExportWrapper matching C++ ABI.
  - Packs `osr_centroids.tsv` (real 16D SupCon centroids) AND `golden_parity.tsv` (fixed-vector
    verification suite for target IPQ9570 hardware!) right inside the Ed25519-signed `.ogml2` bundle.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import tarfile
from pathlib import Path
from typing import Dict, List, Tuple

import numpy as np

from dataset import (
    EXPECTED_EXTRACTOR_FINGERPRINT,
    EXPECTED_EXTRACTOR_VERSION,
    EXPECTED_INTEL_PROFILE,
    EXPECTED_SCHEMA_HASH,
    FAMILY_TO_ID,
    IDX_TO_CLASS,
    MAX_RAW_PKTS,
    MAX_SEQ_STEPS,
    RAW_PKT_BYTES,
    SEQ_STEP_DIMS,
    build_graph_feats,
    iter_jsonl_records,
)


def export_onnx_and_quantize(
    ckpt_path: Path,
    onnx_out: Path,
    quantize_int8: bool,
) -> Tuple[Path, Dict[str, object], object]:
    import time
    import onnxruntime as ort
    import torch
    import torch.nn as nn
    from models import MultiModalTrafficNet

    payload = torch.load(ckpt_path, map_location="cpu", weights_only=True)
    tier = payload["tier"]
    base_model = MultiModalTrafficNet(num_classes=len(IDX_TO_CLASS), tier=tier)
    base_model.load_state_dict(payload["state_dict"])
    base_model.eval()

    tcp_mean = torch.tensor(payload.get("tcp_mean", [0.0] * 64), dtype=torch.float32)
    tcp_std = torch.tensor(payload.get("tcp_std", [1.0] * 64), dtype=torch.float32)
    udp_mean = torch.tensor(payload.get("udp_mean", [0.0] * 64), dtype=torch.float32)
    udp_std = torch.tensor(payload.get("udp_std", [1.0] * 64), dtype=torch.float32)

    class ONNXExportWrapper(nn.Module):
        """Embeds protocol-aware raw tab normalization + softmax inside ONNX."""

        def __init__(self, inner: nn.Module, t_mu, t_sd, u_mu, u_sd):
            super().__init__()
            self.inner = inner
            self.register_buffer("tcp_mean", t_mu.view(1, 64))
            self.register_buffer("tcp_std", t_sd.clamp(min=1e-3).view(1, 64))
            self.register_buffer("udp_mean", u_mu.view(1, 64))
            self.register_buffer("udp_std", u_sd.clamp(min=1e-3).view(1, 64))

        def forward(
            self,
            tab_feats: torch.Tensor,
            seq_feats: torch.Tensor,
            raw_bytes: torch.Tensor,
            graph_feats: torch.Tensor,
        ):
            is_udp = graph_feats[:, 15:16].clamp(0.0, 1.0)
            mu = (1.0 - is_udp) * self.tcp_mean + is_udp * self.udp_mean
            sd = (1.0 - is_udp) * self.tcp_std + is_udp * self.udp_std
            tab_norm = torch.clamp((tab_feats - mu) / sd, -10.0, 10.0)
            seq_clamped = torch.clamp(seq_feats, -20.0, 20.0)
            logits, emb = self.inner(tab_norm, seq_clamped, raw_bytes, graph_feats)
            zero_anchor = (raw_bytes.sum() + graph_feats.sum()) * 0.0
            probs = torch.softmax(logits + zero_anchor, dim=-1)
            return probs, emb

    wrapper = ONNXExportWrapper(base_model, tcp_mean, tcp_std, udp_mean, udp_std)
    wrapper.eval()

    dummy_tab = torch.zeros(1, 64, dtype=torch.float32)
    dummy_seq = torch.zeros(1, MAX_SEQ_STEPS, SEQ_STEP_DIMS, dtype=torch.float32)
    dummy_raw = torch.zeros(1, MAX_RAW_PKTS, RAW_PKT_BYTES, dtype=torch.float32)
    dummy_grp = torch.zeros(1, 16, dtype=torch.float32)

    onnx_out.parent.mkdir(parents=True, exist_ok=True)
    import inspect
    export_kwargs: Dict[str, object] = {
        "input_names": ["tab_feats", "seq_feats", "raw_bytes", "graph_feats"],
        "output_names": ["probs", "embedding"],
        "dynamic_axes": {
            "tab_feats": {0: "batch"},
            "seq_feats": {0: "batch"},
            "raw_bytes": {0: "batch"},
            "graph_feats": {0: "batch"},
            "probs": {0: "batch"},
            "embedding": {0: "batch"},
        },
        "opset_version": 17,
    }
    if "dynamo" in inspect.signature(torch.onnx.export).parameters:
        export_kwargs["dynamo"] = False
    torch.onnx.export(
        wrapper,
        (dummy_tab, dummy_seq, dummy_raw, dummy_grp),
        str(onnx_out),
        **export_kwargs,
    )

    final_onnx = onnx_out
    if quantize_int8:
        try:
            from onnxruntime.quantization import QuantType, quantize_dynamic
            int8_path = onnx_out.with_name(onnx_out.stem + "_int8.onnx")
            quantize_dynamic(str(onnx_out), str(int8_path), weight_type=QuantType.QInt8)
            final_onnx = int8_path
        except Exception as exc:
            print(f"[warn] INT8 quantization skipped ({exc}); using FP32 ONNX: {onnx_out}")

    parity: Dict[str, object] = {"tier": tier, "fp32_size_kb": round(onnx_out.stat().st_size / 1024.0, 1)}
    if final_onnx != onnx_out:
        parity["int8_size_kb"] = round(final_onnx.stat().st_size / 1024.0, 1)
    try:
        rng = np.random.default_rng(42)
        p_tab = rng.normal(0.0, 1.0, size=(8, 64)).astype(np.float32)
        p_seq = rng.normal(0.0, 0.5, size=(8, MAX_SEQ_STEPS, SEQ_STEP_DIMS)).astype(np.float32)
        p_raw = rng.uniform(0.0, 1.0, size=(8, MAX_RAW_PKTS, RAW_PKT_BYTES)).astype(np.float32)
        p_grp = np.zeros((8, 16), dtype=np.float32)
        p_grp[4:, 15] = 1.0  # half TCP, half UDP

        with torch.no_grad():
            pt_probs, pt_emb = wrapper(
                torch.from_numpy(p_tab), torch.from_numpy(p_seq),
                torch.from_numpy(p_raw), torch.from_numpy(p_grp),
            )
            pt_probs_np = pt_probs.numpy()
            pt_emb_np = pt_emb.numpy()

        sess_fp32 = ort.InferenceSession(str(onnx_out), providers=["CPUExecutionProvider"])
        ort_fp32_probs, _ = sess_fp32.run(
            None, {"tab_feats": p_tab, "seq_feats": p_seq, "raw_bytes": p_raw, "graph_feats": p_grp}
        )
        parity["fp32_max_abs_diff"] = float(np.max(np.abs(pt_probs_np - ort_fp32_probs)))

        sess_final = ort.InferenceSession(str(final_onnx), providers=["CPUExecutionProvider"])
        ort_final_probs, ort_final_emb = sess_final.run(
            None, {"tab_feats": p_tab, "seq_feats": p_seq, "raw_bytes": p_raw, "graph_feats": p_grp}
        )
        parity["final_max_abs_diff"] = float(np.max(np.abs(pt_probs_np - ort_final_probs)))
        parity["final_emb_max_abs_diff"] = float(np.max(np.abs(pt_emb_np - ort_final_emb)))
        parity["top1_agreement"] = float(np.mean(pt_probs_np.argmax(axis=1) == ort_final_probs.argmax(axis=1)))

        s_feed = {"tab_feats": p_tab[:1], "seq_feats": p_seq[:1], "raw_bytes": p_raw[:1], "graph_feats": p_grp[:1]}
        t0 = time.perf_counter()
        for _ in range(100):
            sess_final.run(None, s_feed)
        parity["cpu_single_flow_ms"] = round((time.perf_counter() - t0) * 10.0, 3)
    except Exception as exc:
        parity["verify_error"] = str(exc)

    return final_onnx, parity, payload


def generate_golden_parity_tsv(
    out_path: Path,
    tcp_lgb_path: Path | None,
    udp_lgb_path: Path | None,
    onnx_path: Path | None,
    sample_shards: List[Path],
    min_prob: float = 0.90,
    min_margin: float = 0.25,
) -> Path:
    """Writes deterministic fixed-vector test cases for `opengfw-ml --verify-golden` on IPQ9570."""
    import lightgbm as lgb
    import onnxruntime as ort

    tcp_b = lgb.Booster(model_file=str(tcp_lgb_path)) if tcp_lgb_path and tcp_lgb_path.exists() else None
    udp_b = lgb.Booster(model_file=str(udp_lgb_path)) if udp_lgb_path and udp_lgb_path.exists() else None
    sess = ort.InferenceSession(str(onnx_path), providers=["CPUExecutionProvider"]) if onnx_path and onnx_path.exists() else None

    chosen = []
    seen_fams = set()
    gray_chosen = []
    if sample_shards:
        for s in iter_jsonl_records(sample_shards):
            if not s.has_payload_bytes:
                continue
            key = (s.proto, s.label_family)
            if key not in seen_fams and len(chosen) < 10:
                seen_fams.add(key)
                chosen.append(s)
            elif sess is not None and len(gray_chosen) < 4:
                proto_num = 6 if s.proto == "tcp" else 17
                tab_v = np.nan_to_num(np.asarray(s.tab_feats[:64], dtype=np.float32), nan=0.0, posinf=0.0, neginf=0.0)
                p_m1 = None
                if proto_num == 6 and tcp_b is not None:
                    p_m1 = tcp_b.predict(tab_v[:64].reshape(1, -1))[0]
                elif proto_num == 17 and udp_b is not None:
                    p_m1 = udp_b.predict(tab_v[:48].reshape(1, -1))[0]
                if p_m1 is not None:
                    order = np.argsort(p_m1)[::-1]
                    p1, p2 = float(p_m1[order[0]]), float(p_m1[order[1]])
                    if p1 < min_prob or (p1 - p2) < min_margin:
                        gray_chosen.append(s)
            if len(chosen) >= 10 and (sess is None or len(gray_chosen) >= 4):
                break
    chosen.extend(gray_chosen)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "wt", encoding="utf-8") as f:
        f.write("# name proto window_id expected_family_id expected_prob prob_tol seq_len tab[64] seq[64*8]\n")
        for idx, s in enumerate(chosen):
            proto_num = 6 if s.proto == "tcp" else 17
            win_id = {"W1": 1, "W2": 2, "W_STREAM": 3, "W_FINAL": 4}.get(s.window_id, 1)
            tab = np.nan_to_num(np.asarray(s.tab_feats[:64], dtype=np.float32), nan=0.0, posinf=0.0, neginf=0.0)
            seq = np.zeros((MAX_SEQ_STEPS, SEQ_STEP_DIMS), dtype=np.float32)
            for t_i, step in enumerate(s.seq_feats[:MAX_SEQ_STEPS]):
                seq[t_i, : len(step)] = step
            seq = np.clip(np.nan_to_num(seq, nan=0.0, posinf=0.0, neginf=0.0), -20.0, 20.0)

            # Mirror exact sidecar gray_only cascade: M1 first, escalate to ONNX only if gray zone!
            probs = None
            if proto_num == 6 and tcp_b is not None:
                probs = tcp_b.predict(tab[:64].reshape(1, -1))[0]
            elif proto_num == 17 and udp_b is not None:
                probs = udp_b.predict(tab[:48].reshape(1, -1))[0]

            if probs is not None:
                order = np.argsort(probs)[::-1]
                p1, p2 = float(probs[order[0]]), float(probs[order[1]])
                is_gray = (p1 < min_prob or (p1 - p2) < min_margin)
                if is_gray and sess is not None:
                    grp = build_graph_feats(s.proto, tab).reshape(1, 16)
                    raw = np.zeros((1, MAX_RAW_PKTS, RAW_PKT_BYTES), dtype=np.float32)
                    probs = sess.run(None, {
                        "tab_feats": tab.reshape(1, 64),
                        "seq_feats": seq.reshape(1, MAX_SEQ_STEPS, SEQ_STEP_DIMS),
                        "raw_bytes": raw,
                        "graph_feats": grp,
                    })[0][0]
            elif sess is not None:
                grp = build_graph_feats(s.proto, tab).reshape(1, 16)
                raw = np.zeros((1, MAX_RAW_PKTS, RAW_PKT_BYTES), dtype=np.float32)
                probs = sess.run(None, {
                    "tab_feats": tab.reshape(1, 64),
                    "seq_feats": seq.reshape(1, MAX_SEQ_STEPS, SEQ_STEP_DIMS),
                    "raw_bytes": raw,
                    "graph_feats": grp,
                })[0][0]
            else:
                continue

            best_i = int(np.argmax(probs))
            fam_id = FAMILY_TO_ID[IDX_TO_CLASS[best_i]]
            exp_p = float(probs[best_i])
            tab_str = " ".join(f"{float(v):.6f}" for v in tab)
            seq_str = " ".join(f"{float(v):.6f}" for v in seq.reshape(-1))
            f.write(f"vec{idx:02d}_{s.label_family} {proto_num} {win_id} {fam_id} {exp_p:.6f} 0.05 {len(s.seq_feats)} {tab_str} {seq_str}\n")
    return out_path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sign_manifest(manifest_bytes: bytes, ed25519_key_path: Path | None) -> Dict[str, str]:
    sig_info = {"sha256": sha256_bytes(manifest_bytes)}
    if ed25519_key_path is not None:
        if not ed25519_key_path.exists():
            raise SystemExit(f"error: --ed25519-key not found: {ed25519_key_path}")
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
        priv = load_pem_private_key(ed25519_key_path.read_bytes(), password=None)
        sig = priv.sign(manifest_bytes)
        sig_info["ed25519_sig_hex"] = sig.hex()
    return sig_info


def main() -> int:
    parser = argparse.ArgumentParser(description="Export OpenGFW .ogml2 Signed Model Bundle")
    parser.add_argument("--lgb", default="")
    parser.add_argument("--tcp-lgb", default="")
    parser.add_argument("--udp-lgb", default="")
    parser.add_argument("--ckpt", default="")
    parser.add_argument("--osr-centroids", default="")
    parser.add_argument("--golden-data", nargs="*", default=[], help="Optional extracted JSONL shards for golden_parity.tsv")
    parser.add_argument("--version", default="v2.1.0")
    parser.add_argument("--ed25519-key", default="")
    parser.add_argument("--quantize-int8", action="store_true")
    parser.add_argument("--out", default="ml/trainer/artifacts/opengfw_model.ogml2")
    args = parser.parse_args()

    out_bundle = Path(args.out)
    out_bundle.parent.mkdir(parents=True, exist_ok=True)
    artifacts: Dict[str, Path] = {}
    parity_info: Dict[str, object] = {}
    onnx_file: Path | None = None
    active_tier = "M1"
    calibrated_osr_thr = 2.50

    if args.lgb:
        raise SystemExit(
            "error: legacy --lgb (single m1_gbdt.lgb) is unsupported because TCP uses 64 dims and UDP uses 48 dims; "
            "pass both --tcp-lgb and --udp-lgb instead."
        )
    if args.tcp_lgb:
        p = Path(args.tcp_lgb)
        if not p.exists():
            raise SystemExit(f"error: --tcp-lgb not found: {p}")
        artifacts["m1_tcp.lgb"] = p
    if args.udp_lgb:
        p = Path(args.udp_lgb)
        if not p.exists():
            raise SystemExit(f"error: --udp-lgb not found: {p}")
        artifacts["m1_udp.lgb"] = p
    if args.ckpt:
        p = Path(args.ckpt)
        if not p.exists():
            raise SystemExit(f"error: --ckpt not found: {p}")
        import torch
        ckpt_meta = torch.load(args.ckpt, map_location="cpu", weights_only=True)
        tier_name = str(ckpt_meta.get("tier", "m2")).lower()
        active_tier = tier_name.upper()
        if "osr_threshold" in ckpt_meta:
            calibrated_osr_thr = float(ckpt_meta["osr_threshold"])
        # Tier-specific output filename prevents M3/M4 experiments from overwriting M2 on disk!
        tier_onnx_path = out_bundle.parent / f"{tier_name}.onnx"
        onnx_file, parity_info, _ = export_onnx_and_quantize(
            p, tier_onnx_path, args.quantize_int8
        )
        # Inside the signed .ogml2 archive, always archive the chosen ONNX under canonical name!
        arc_onnx_name = "multimodal_int8.onnx" if onnx_file.name.endswith("_int8.onnx") else "multimodal.onnx"
        artifacts[arc_onnx_name] = onnx_file

    if args.osr_centroids:
        p = Path(args.osr_centroids)
        if not p.exists():
            raise SystemExit(f"error: --osr-centroids not found: {p}")
        artifacts["osr_centroids.tsv"] = p

    if args.golden_data:
        import glob
        shards: List[Path] = []
        for pat in args.golden_data:
            matches = sorted(glob.glob(pat))
            shards.extend(Path(m) for m in matches) if matches else shards.append(Path(pat))
        golden_path = generate_golden_parity_tsv(
            out_bundle.parent / f"{active_tier.lower()}_golden_parity.tsv",
            Path(args.tcp_lgb) if args.tcp_lgb else None,
            Path(args.udp_lgb) if args.udp_lgb else None,
            onnx_file,
            shards,
        )
        artifacts["golden_parity.tsv"] = golden_path

    manifest = {
        "format": "ogml2",
        "version": args.version,
        "active_tier": active_tier,
        "escalate_policy": "gray_only",
        "schema_hash": EXPECTED_SCHEMA_HASH,
        "extractor_version": EXPECTED_EXTRACTOR_VERSION,
        "extractor_fingerprint": EXPECTED_EXTRACTOR_FINGERPRINT,
        "intel_profile": EXPECTED_INTEL_PROFILE,
        "osr_threshold": round(calibrated_osr_thr, 4),
        "target_hardware": "IPQ9570_ARMv8.0-A_NEON_2GB",
        "classes": IDX_TO_CLASS,
        "parity": parity_info,
        "files": {name: sha256_bytes(p.read_bytes()) for name, p in artifacts.items()},
    }
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
    sig_info = sign_manifest(manifest_bytes, Path(args.ed25519_key) if args.ed25519_key else None)

    manifest_file = out_bundle.parent / f"{out_bundle.stem}_manifest.json"
    sig_file = out_bundle.parent / f"{out_bundle.stem}_manifest.sig.json"
    manifest_file.write_bytes(manifest_bytes)
    sig_file.write_text(json.dumps(sig_info, indent=2), encoding="utf-8")

    with tarfile.open(out_bundle, "w:gz") as tar:
        tar.add(manifest_file, arcname="manifest.json")
        tar.add(sig_file, arcname="manifest.sig.json")
        for arcname, p in artifacts.items():
            tar.add(p, arcname=arcname)

    sig_label = "signed" if "ed25519_sig_hex" in sig_info else "UNSIGNED"
    print(
        f"Exported {sig_label} .ogml2 bundle: {out_bundle} "
        f"(tier={active_tier} schema={EXPECTED_SCHEMA_HASH} files={list(artifacts.keys())})"
    )
    if parity_info:
        print("ONNX parity & CPU latency:", json.dumps(parity_info, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
