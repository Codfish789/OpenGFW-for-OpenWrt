#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-MITNC-1.0
"""Public encrypted traffic dataset registry & downloader for OpenGFW ML.

Supports large-scale, real-world benign and VPN/proxy academic corpora required to pass
the N >= 15,000 independent benign-connection statistical power gate (FPR < 0.02% at
95% one-sided Clopper-Pearson upper confidence bound).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List


@dataclass(frozen=True)
class DatasetSpec:
    id: str
    name: str
    stratum: str
    default_label: str
    format: str
    approx_flows: str
    url: str
    doi: str
    license: str
    notes: str


REGISTRY: Dict[str, DatasetSpec] = {
    "cesnet-tls22": DatasetSpec(
        id="cesnet-tls22",
        name="CESNET-TLS22",
        stratum="cdn_web",
        default_label="benign_web_tls",
        format="cesnet_csv",
        approx_flows="141M TLS flows (191 web/app services)",
        url="https://zenodo.org/records/7730770",
        doi="10.5281/zenodo.7730770",
        license="CC-BY-4.0",
        notes="Primary high-volume benign HTTPS/CDN corpus; convert via ogml-extract --cesnet-csv or cesnet-datazoo.",
    ),
    "cesnet-quic22": DatasetSpec(
        id="cesnet-quic22",
        name="CESNET-QUIC22",
        stratum="cdn_web",
        default_label="benign_web_quic",
        format="cesnet_csv",
        approx_flows="153M QUIC/HTTP3 flows (102 services)",
        url="https://zenodo.org/records/7409923",
        doi="10.5281/zenodo.7409923",
        license="CC-BY-4.0",
        notes="Large-scale benign QUIC/HTTP3 corpus to guard against Hysteria2/TUIC false positives.",
    ),
    "cesnet-tls-year22": DatasetSpec(
        id="cesnet-tls-year22",
        name="CESNET-TLS-Year22",
        stratum="cdn_web",
        default_label="benign_web_tls",
        format="cesnet_csv",
        approx_flows="52-week longitudinal TLS drift corpus",
        url="https://zenodo.org/records/10608607",
        doi="10.5281/zenodo.10608607",
        license="CC-BY-4.0",
        notes="Mandatory temporal generalization & concept-drift validation across seasons.",
    ),
    "cstnet-tls13": DatasetSpec(
        id="cstnet-tls13",
        name="CSTNET-TLS 1.3",
        stratum="cdn_web",
        default_label="benign_web_tls",
        format="pcap",
        approx_flows="120+ TLS 1.3 applications (raw PCAPs)",
        url="https://github.com/linwhitehat/ET-BERT",
        doi="10.1145/3485447.3512217",
        license="Academic Research",
        notes="Full-packet TLS 1.3 PCAPs for M3 raw-byte NetMamba-S training & ablation.",
    ),
    "mit-vnat": DatasetSpec(
        id="mit-vnat",
        name="MIT Lincoln Lab VNAT",
        stratum="video_conferencing",
        default_label="benign_video_srtp",
        format="pcap",
        approx_flows="165+ raw PCAPs (VoIP, Video, Chat, C2, VPN)",
        url="https://www.ll.mit.edu/r-d/datasets/vpn-nonvpn-network-application-traffic-dataset-vnat",
        doi="10.48550/arXiv.2102.07894",
        license="MIT-LL Open Research",
        notes="Real-world video/VoIP/VPN PCAPs for stratified video_conferencing & enterprise_vpn checks.",
    ),
    "zenodo-vpnbench": DatasetSpec(
        id="zenodo-vpnbench",
        name="Zenodo Encrypted VPN & Proxy Corpus (WireGuard/OpenVPN/V2Ray/SS)",
        stratum="enterprise_vpn",
        default_label="vpn_wireguard",
        format="pcap",
        approx_flows="50K+ labeled VPN & proxy PCAP flows",
        url="https://zenodo.org/records/7301756",
        doi="10.5281/zenodo.7301756",
        license="CC-BY-4.0",
        notes="Enterprise VPN vs proxy separation benchmark (WireGuard/OpenVPN/IPsec vs Shadowsocks/V2Ray).",
    ),
    "unb-iscx-vpn": DatasetSpec(
        id="unb-iscx-vpn",
        name="UNB CIC ISCX-VPN-NonVPN & Tor-NonTor",
        stratum="p2p_bulk",
        default_label="benign_p2p_utp",
        format="pcap",
        approx_flows="28 GB raw PCAPs (P2P, VoIP, Video, Tor, VPN)",
        url="https://www.unb.ca/cic/datasets/vpn.html",
        doi="10.5220/0005740704070414",
        license="UNB CIC Research",
        notes="P2P/BitTorrent, VoIP, Tor, and OpenVPN negative & positive baselines.",
    ),
    "nprint-snowflake": DatasetSpec(
        id="nprint-snowflake",
        name="nPrint WebRTC / Tor Snowflake Corpus",
        stratum="video_conferencing",
        default_label="proxy_tor",
        format="pcap",
        approx_flows="WebRTC conferencing vs Snowflake pluggable transport PCAPs",
        url="https://nprint.github.io/nprint/datasets/index.html",
        doi="10.1145/3460120.3484758",
        license="Apache-2.0",
        notes="Hard-negative WebRTC/SRTP vs Snowflake obfuscation discrimination.",
    ),
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch_zenodo_files(record_url: str) -> List[Dict[str, str]]:
    """Query Zenodo REST API for direct file download links without scraping HTML."""
    rec_id = record_url.rstrip("/").split("/")[-1]
    api_url = f"https://zenodo.org/api/records/{rec_id}"
    req = urllib.request.Request(api_url, headers={"User-Agent": "OpenGFW-ML-Downloader/2.0"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    files = []
    for entry in data.get("files", []):
        link = entry.get("links", {}).get("self", "")
        if link:
            files.append({
                "key": entry.get("key", "file.bin"),
                "url": link,
                "size": str(entry.get("size", 0)),
                "checksum": entry.get("checksum", ""),
            })
    return files


def safe_download_target(base_dir: Path, remote_key: str) -> Path:
    """Reject path traversal or directory components in remote Zenodo file keys."""
    if not remote_key or "\x00" in remote_key or "/" in remote_key or "\\" in remote_key or ".." in remote_key:
        raise ValueError(f"unsafe remote file key rejected: {remote_key!r}")
    name = os.path.basename(remote_key)
    if not name or name in (".", "..") or not re.fullmatch(r"[A-Za-z0-9._-]+", name):
        raise ValueError(f"invalid remote file key rejected: {remote_key!r}")
    base_resolved = base_dir.resolve()
    dst = (base_resolved / name).resolve()
    if dst.parent != base_resolved:
        raise ValueError(f"resolved download target escapes dataset directory: {dst}")
    return dst


def download_file(url: str, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": "OpenGFW-ML-Downloader/2.0"})
    with urllib.request.urlopen(req, timeout=60) as resp, dst.open("wb") as out:
        while True:
            buf = resp.read(1 << 18)
            if not buf:
                break
            out.write(buf)


def main() -> int:
    parser = argparse.ArgumentParser(description="OpenGFW ML Public Dataset Registry & Downloader")
    parser.add_argument("--list", action="store_true", help="List all supported public datasets")
    parser.add_argument("--dataset", default="", help="Dataset ID to fetch (or 'all')")
    parser.add_argument("--out-dir", default="ml/datasets/raw", help="Target directory for raw archives")
    parser.add_argument("--max-files", type=int, default=2, help="Max Zenodo archive files per dataset")
    parser.add_argument("--dry-run", action="store_true", help="Write manifest & inspect links without downloading")
    args = parser.parse_args()

    if args.list or not args.dataset:
        print(f"{'ID':<20} {'Stratum':<20} {'Format':<12} {'DOI':<26} Name")
        print("-" * 105)
        for spec in REGISTRY.values():
            print(f"{spec.id:<20} {spec.stratum:<20} {spec.format:<12} {spec.doi:<26} {spec.name}")
        return 0

    targets = list(REGISTRY.values()) if args.dataset == "all" else []
    if not targets:
        if args.dataset not in REGISTRY:
            print(f"error: unknown dataset '{args.dataset}'. Run --list to view valid IDs.", file=sys.stderr)
            return 2
        targets = [REGISTRY[args.dataset]]

    out_root = Path(args.out_dir)
    out_root.mkdir(parents=True, exist_ok=True)
    manifest_entries = []

    for spec in targets:
        ds_dir = out_root / spec.id
        ds_dir.mkdir(parents=True, exist_ok=True)
        entry = asdict(spec)
        entry["local_files"] = []

        if "zenodo.org/records/" in spec.url:
            if args.dry_run:
                print(f"[dry-run] {spec.id}: Zenodo DOI {spec.doi} -> {ds_dir}")
            else:
                try:
                    files = fetch_zenodo_files(spec.url)[: max(1, args.max_files)]
                    for fmeta in files:
                        dst = safe_download_target(ds_dir, fmeta["key"])
                        if not dst.exists():
                            print(f"[download] {spec.id}/{fmeta['key']} ({fmeta['size']} bytes)...")
                            download_file(fmeta["url"], dst)
                        entry["local_files"].append({"path": str(dst), "sha256": sha256_file(dst)})
                except Exception as exc:
                    print(f"[warn] {spec.id}: automatic Zenodo download failed ({exc}); fetch manually from {spec.url}", file=sys.stderr)
        else:
            print(f"[manual] {spec.id}: download raw files from {spec.url} (DOI: {spec.doi}) into {ds_dir}")

        manifest_entries.append(entry)

    manifest_path = out_root / "manifest.json"
    manifest_path.write_text(json.dumps({"datasets": manifest_entries}, indent=2), encoding="utf-8")
    print(f"Wrote dataset manifest: {manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
