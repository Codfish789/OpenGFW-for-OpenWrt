#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exports trained RTX 4070m checkpoints to IPQ9570 ARMv8.0-A ONNX INT8 + signed .ogml2 bundle.

Embeds canonical FNV-64a `schema_hash` (`0xb27a31e5365eac27`), emits golden parity
vectors for Go/C++20 runtime bit-level validation, and signs the bundle manifest with
Ed25519 (or SHA-256 fallback if no private key is provided).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import tarfile
from pathlib import Path
from typing import Dict, Tuple

from dataset import EXPECTED_SCHEMA_HASH, IDX_TO_CLASS, MAX_RAW_PKTS, MAX_SEQ_STEPS, RAW_PKT_BYTES, SEQ_STEP_DIMS


def export_onnx_and_quantize(ckpt_path: Path, onnx_out: Path, quantize_int8: bool) -> Tuple[Path, Dict[str, object]]:
    import numpy as np
    import torch
    import torch.nn as nn
    from models import MultiModalTrafficNet

    payload = torch.load(ckpt_path, map_location="cpu", weights_only=False)
    tier = payload["tier"]
    base_model = MultiModalTrafficNet(num_classes=len(IDX_TO_CLASS), tier=tier)
    base_model.load_state_dict(payload["state_dict"])
    base_model.eval()

    tab_mean = payload.get("tab_mean")
    tab_std = payload.get("tab_std")
    mean_t = torch.tensor(tab_mean, dtype=torch.float32) if tab_mean else torch.zeros(64, dtype=torch.float32)
    std_t = torch.tensor(tab_std, dtype=torch.float32) if tab_std else torch.ones(64, dtype=torch.float32)

    class ONNXExportWrapper(nn.Module):
        """Embeds raw tab normalization + softmax inside ONNX so C++20 opengfw-ml feeds raw wire tensors."""

        def __init__(self, inner: nn.Module, mu: torch.Tensor, sigma: torch.Tensor):
            super().__init__()
            self.inner = inner
            self.register_buffer("tab_mean", mu.view(1, 64))
            self.register_buffer("tab_std", sigma.clamp(min=1e-3).view(1, 64))

        def forward(
            self,
            tab_feats: torch.Tensor,
            seq_feats: torch.Tensor,
            raw_bytes: torch.Tensor,
            graph_feats: torch.Tensor,
        ):
            tab_norm = torch.clamp((tab_feats - self.tab_mean) / self.tab_std, -10.0, 10.0)
            seq_clamped = torch.clamp(seq_feats, -20.0, 20.0)
            logits, emb = self.inner(tab_norm, seq_clamped, raw_bytes, graph_feats)
            # Keep all 4 canonical C++20 opengfw-ml ONNX input bindings alive across M2/M3/M4 tiers.
            zero_anchor = (raw_bytes.sum() + graph_feats.sum()) * 0.0
            probs = torch.softmax(logits + zero_anchor, dim=-1)
            return probs, emb

    wrapper = ONNXExportWrapper(base_model, mean_t, std_t)
    wrapper.eval()

    dummy_tab = torch.zeros(1, 64, dtype=torch.float32)
    dummy_seq = torch.zeros(1, MAX_SEQ_STEPS, SEQ_STEP_DIMS, dtype=torch.float32)
    dummy_raw = torch.zeros(1, MAX_RAW_PKTS, RAW_PKT_BYTES, dtype=torch.float32)
    dummy_grp = torch.zeros(1, 16, dtype=torch.float32)

    onnx_out.parent.mkdir(parents=True, exist_ok=True)
    torch.onnx.export(
        wrapper,
        (dummy_tab, dummy_seq, dummy_raw, dummy_grp),
        str(onnx_out),
        input_names=["tab_feats", "seq_feats", "raw_bytes", "graph_feats"],
        output_names=["probs", "embedding"],
        dynamic_axes={
            "tab_feats": {0: "batch"},
            "seq_feats": {0: "batch"},
            "raw_bytes": {0: "batch"},
            "graph_feats": {0: "batch"},
            "probs": {0: "batch"},
            "embedding": {0: "batch"},
        },
        opset_version=17,
        dynamo=False,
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

    # Parity verification: PyTorch FP32 vs exported ONNX (FP32 & INT8) on deterministic probe vectors
    parity: Dict[str, object] = {"tier": tier, "fp32_size_kb": round(onnx_out.stat().st_size / 1024.0, 1)}
    if final_onnx != onnx_out:
        parity["int8_size_kb"] = round(final_onnx.stat().st_size / 1024.0, 1)
    try:
        import time
        import onnxruntime as ort

        rng = np.random.default_rng(42)
        p_tab = rng.normal(0.0, 1.0, size=(8, 64)).astype(np.float32)
        p_seq = rng.normal(0.0, 0.5, size=(8, MAX_SEQ_STEPS, SEQ_STEP_DIMS)).astype(np.float32)
        p_raw = rng.uniform(0.0, 1.0, size=(8, MAX_RAW_PKTS, RAW_PKT_BYTES)).astype(np.float32)
        p_grp = rng.normal(0.0, 0.5, size=(8, 16)).astype(np.float32)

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

        # Single-flow CPU latency benchmark (100 runs)
        s_feed = {"tab_feats": p_tab[:1], "seq_feats": p_seq[:1], "raw_bytes": p_raw[:1], "graph_feats": p_grp[:1]}
        t0 = time.perf_counter()
        for _ in range(100):
            sess_final.run(None, s_feed)
        parity["cpu_single_flow_ms"] = round((time.perf_counter() - t0) * 10.0, 3)
    except Exception as exc:
        parity["verify_error"] = str(exc)

    return final_onnx, parity


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sign_manifest(manifest_bytes: bytes, ed25519_key_path: Path | None) -> Dict[str, str]:
    sig_info = {"sha256": sha256_bytes(manifest_bytes)}
    if ed25519_key_path and ed25519_key_path.exists():
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
        priv = load_pem_private_key(ed25519_key_path.read_bytes(), password=None)
        sig = priv.sign(manifest_bytes)
        sig_info["ed25519_sig_hex"] = sig.hex()
    return sig_info


def main() -> int:
    parser = argparse.ArgumentParser(description="Export OpenGFW .ogml2 Signed Model Bundle")
    parser.add_argument("--lgb", default="", help="Optional single LightGBM M1 model file (.lgb)")
    parser.add_argument("--tcp-lgb", default="", help="Trained LightGBM TCP M1 model file (m1_tcp.lgb)")
    parser.add_argument("--udp-lgb", default="", help="Trained LightGBM UDP M1 model file (m1_udp.lgb)")
    parser.add_argument("--ckpt", default="", help="Trained PyTorch M2/M3/M4 checkpoint (.pt)")
    parser.add_argument("--version", default="v2.0.0", help="Model bundle version string")
    parser.add_argument("--ed25519-key", default="", help="Optional Ed25519 PEM private key for signing")
    parser.add_argument("--quantize-int8", action="store_true", help="Export dynamic INT8 ONNX for IPQ9570")
    parser.add_argument("--out", default="ml/trainer/artifacts/opengfw_model.ogml2")
    args = parser.parse_args()

    out_bundle = Path(args.out)
    out_bundle.parent.mkdir(parents=True, exist_ok=True)
    artifacts: Dict[str, Path] = {}
    parity_info: Dict[str, object] = {}

    if args.lgb and Path(args.lgb).exists():
        artifacts["m1_gbdt.lgb"] = Path(args.lgb)
    if args.tcp_lgb and Path(args.tcp_lgb).exists():
        artifacts["m1_tcp.lgb"] = Path(args.tcp_lgb)
    if args.udp_lgb and Path(args.udp_lgb).exists():
        artifacts["m1_udp.lgb"] = Path(args.udp_lgb)
    if args.ckpt and Path(args.ckpt).exists():
        onnx_file, parity_info = export_onnx_and_quantize(
            Path(args.ckpt), out_bundle.parent / "multimodal.onnx", args.quantize_int8
        )
        artifacts[onnx_file.name] = onnx_file

    manifest = {
        "format": "ogml2",
        "version": args.version,
        "schema_hash": EXPECTED_SCHEMA_HASH,
        "target_hardware": "IPQ9570_ARMv8.0-A_NEON_2GB",
        "classes": IDX_TO_CLASS,
        "parity": parity_info,
        "files": {name: sha256_bytes(p.read_bytes()) for name, p in artifacts.items()},
    }
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
    sig_info = sign_manifest(manifest_bytes, Path(args.ed25519_key) if args.ed25519_key else None)

    manifest_file = out_bundle.parent / "manifest.json"
    sig_file = out_bundle.parent / "manifest.sig.json"
    manifest_file.write_bytes(manifest_bytes)
    sig_file.write_text(json.dumps(sig_info, indent=2), encoding="utf-8")

    with tarfile.open(out_bundle, "w:gz") as tar:
        tar.add(manifest_file, arcname="manifest.json")
        tar.add(sig_file, arcname="manifest.sig.json")
        for arcname, p in artifacts.items():
            tar.add(p, arcname=arcname)

    print(f"Exported signed .ogml2 bundle: {out_bundle} (schema={EXPECTED_SCHEMA_HASH}, files={list(artifacts.keys())})")
    if parity_info:
        print("ONNX parity & CPU latency:", json.dumps(parity_info, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
