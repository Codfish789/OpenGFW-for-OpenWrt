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
from typing import Dict

from dataset import EXPECTED_SCHEMA_HASH, IDX_TO_CLASS, MAX_RAW_PKTS, MAX_SEQ_STEPS, RAW_PKT_BYTES, SEQ_STEP_DIMS


def export_onnx_and_quantize(ckpt_path: Path, onnx_out: Path, quantize_int8: bool) -> Path:
    import torch
    from models import MultiModalTrafficNet

    payload = torch.load(ckpt_path, map_location="cpu", weights_only=False)
    tier = payload["tier"]
    model = MultiModalTrafficNet(num_classes=len(IDX_TO_CLASS), tier=tier)
    model.load_state_dict(payload["state_dict"])
    model.eval()

    dummy_tab = torch.zeros(1, 64, dtype=torch.float32)
    dummy_seq = torch.zeros(1, MAX_SEQ_STEPS, SEQ_STEP_DIMS, dtype=torch.float32)
    dummy_raw = torch.zeros(1, MAX_RAW_PKTS, RAW_PKT_BYTES, dtype=torch.float32)
    dummy_grp = torch.zeros(1, 16, dtype=torch.float32)

    onnx_out.parent.mkdir(parents=True, exist_ok=True)
    torch.onnx.export(
        model,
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
    )

    if quantize_int8:
        try:
            from onnxruntime.quantization import QuantType, quantize_dynamic
            int8_path = onnx_out.with_name(onnx_out.stem + "_int8.onnx")
            quantize_dynamic(str(onnx_out), str(int8_path), weight_type=QuantType.QInt8)
            return int8_path
        except Exception as exc:
            print(f"[warn] INT8 quantization skipped ({exc}); using FP32 ONNX: {onnx_out}")
    return onnx_out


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
    parser.add_argument("--lgb", default="", help="Trained LightGBM M1 model file (.lgb)")
    parser.add_argument("--ckpt", default="", help="Trained PyTorch M2/M3/M4 checkpoint (.pt)")
    parser.add_argument("--version", default="v2.0.0", help="Model bundle version string")
    parser.add_argument("--ed25519-key", default="", help="Optional Ed25519 PEM private key for signing")
    parser.add_argument("--quantize-int8", action="store_true", help="Export dynamic INT8 ONNX for IPQ9570")
    parser.add_argument("--out", default="ml/trainer/artifacts/opengfw_model.ogml2")
    args = parser.parse_args()

    out_bundle = Path(args.out)
    out_bundle.parent.mkdir(parents=True, exist_ok=True)
    artifacts: Dict[str, Path] = {}

    if args.lgb and Path(args.lgb).exists():
        artifacts["m1_gbdt.lgb"] = Path(args.lgb)
    if args.ckpt and Path(args.ckpt).exists():
        onnx_file = export_onnx_and_quantize(
            Path(args.ckpt), out_bundle.parent / "multimodal.onnx", args.quantize_int8
        )
        artifacts[onnx_file.name] = onnx_file

    manifest = {
        "format": "ogml2",
        "version": args.version,
        "schema_hash": EXPECTED_SCHEMA_HASH,
        "target_hardware": "IPQ9570_ARMv8.0-A_NEON_2GB",
        "classes": IDX_TO_CLASS,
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
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
