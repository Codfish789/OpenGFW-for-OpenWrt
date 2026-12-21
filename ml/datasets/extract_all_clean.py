#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-MITNC-1.0
"""Reproducible, strictly label-blind extraction orchestrator for OpenGFW ML v2.

Runs Go `ml/ogml-extract.exe` (zero-fabrication, label-invariant, ORIG_FLOW_ID preserving)
across:
  1. CESNET-TLS22 (6 chronological days -> session=cesnet_tls_<YYYYMMDD>)
  2. CESNET-QUIC22 (6 chronological days -> session=cesnet_quic_<YYYYMMDD>)
  3. Zenodo EncryptedVPN (41 raw flows with ORIG_FLOW_ID preserved -> session=zenodo_<fam>)
  4. 4-container Docker dual-hop PCAPs (train fiber_eu/fiber_eu_p443, val transpacific,
     and strict blind port-443 blind_wan_p443)
  5. REAL Go M0 Layer-1 + Layer-2 rule verdicts (`--eval-m0`) on all blind PCAPs!
"""

from __future__ import annotations

import argparse
import concurrent.futures
import re
import subprocess
import sys
from pathlib import Path
from typing import List, Tuple

ROOT = Path(__file__).resolve().parents[2]
EXTRACT_BIN = ROOT / "ml" / ("ogml-extract.exe" if sys.platform == "win32" else "ogml-extract")
RAW_DIR = ROOT / "ml" / "datasets" / "raw"
PCAPS_DIR = ROOT / "ml" / "capture" / "pcaps"
OUT_DIR = ROOT / "ml" / "datasets" / "extracted_v2"


def run_cmd(cmd: List[str]) -> Tuple[int, str]:
    p = subprocess.run(cmd, capture_output=True, text=True)
    msg = (p.stderr or p.stdout or "").strip()
    return p.returncode, msg


def extract_public_datasets(cesnet_max_per_day: int = 10000) -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    jobs: List[Tuple[str, List[str]]] = []

    # 1. CESNET-TLS22 (6 chronological days)
    for csv_f in sorted((RAW_DIR / "cesnet-tls22").glob("*flows-*.csv.gz")):
        m = re.search(r"flows-(\d{8})", csv_f.name)
        day = m.group(1) if m else csv_f.stem
        out = OUT_DIR / f"cesnet_tls_{day}.jsonl.gz"
        jobs.append((out.name, [
            str(EXTRACT_BIN),
            "--cesnet-csv", str(csv_f),
            "--label", "benign_web_tls",
            "--session", f"cesnet_tls_{day}",
            "--max-flows", str(cesnet_max_per_day),
            "--include-raw=false",
            "--out", str(out),
        ]))

    # 2. CESNET-QUIC22 (6 chronological days)
    for csv_f in sorted((RAW_DIR / "cesnet-quic22").glob("*flows-*.csv.gz")):
        m = re.search(r"flows-(\d{8})", csv_f.name)
        day = m.group(1) if m else csv_f.stem
        out = OUT_DIR / f"cesnet_quic_{day}.jsonl.gz"
        jobs.append((out.name, [
            str(EXTRACT_BIN),
            "--cesnet-csv", str(csv_f),
            "--label", "benign_web_quic",
            "--session", f"cesnet_quic_{day}",
            "--max-flows", str(cesnet_max_per_day),
            "--include-raw=false",
            "--out", str(out),
        ]))

    # 3. Zenodo EncryptedVPN (preserving ORIG_FLOW_ID across all 41 raw flows!)
    for fam in ("vpn_wireguard", "vpn_openvpn", "vpn_ssl"):
        csv_f = RAW_DIR / "zenodo-vpn-csv" / f"zenodo_{fam}.csv.gz"
        if not csv_f.exists():
            continue
        out = OUT_DIR / f"zenodo_{fam}.jsonl.gz"
        jobs.append((out.name, [
            str(EXTRACT_BIN),
            "--cesnet-csv", str(csv_f),
            "--label", fam,
            "--stratum", "enterprise_vpn",
            "--session", f"zenodo_{fam}",
            "--include-raw=false",
            "--out", str(out),
        ]))

    print(f"[extract_public] Launching {len(jobs)} parallel label-blind Go extractions...", flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        futs = {ex.submit(run_cmd, cmd): name for name, cmd in jobs}
        for fut in concurrent.futures.as_completed(futs):
            name = futs[fut]
            rc, msg = fut.result()
            if rc != 0:
                print(f"  [ERR] {name}: rc={rc} {msg}", file=sys.stderr, flush=True)
            else:
                print(f"  [OK] {name}: {msg}", flush=True)


def extract_docker_pcaps() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    jobs: List[Tuple[str, List[str]]] = []
    m0_blind_files: List[Tuple[str, Path]] = []

    for scen_dir in sorted(PCAPS_DIR.iterdir()):
        if not scen_dir.is_dir():
            continue
        fam = scen_dir.name
        for pcap in sorted(scen_dir.glob("*.pcap")):
            if pcap.stat().st_size < 1024:
                continue
            prof = pcap.stem  # e.g. fiber_eu, fiber_eu_p443, fiber_eu_p443_mux, transpacific, blind_wan_p443, blind_wan_p443_mux
            sess_base = prof.replace("_mux", "")
            session_id = f"docker_{sess_base}"
            out = OUT_DIR / f"docker_{fam}_{prof}.jsonl.gz"
            jobs.append((out.name, [
                str(EXTRACT_BIN),
                "--pcap", str(pcap),
                "--label", fam,
                "--session", session_id,
                "--include-raw=true",
                "--out", str(out),
            ]))
            if "blind" in prof.lower():
                m0_blind_files.append((fam, pcap))

    print(f"[extract_docker] Extracting {len(jobs)} PCAPs via label-blind Go ogml-extract...", flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        futs = {ex.submit(run_cmd, cmd): name for name, cmd in jobs}
        for fut in concurrent.futures.as_completed(futs):
            name = futs[fut]
            rc, msg = fut.result()
            if rc != 0:
                print(f"  [ERR] {name}: rc={rc} {msg}", file=sys.stderr, flush=True)
            else:
                print(f"  [OK] {name}: {msg}", flush=True)

    # Evaluate REAL Go Layer-1 + Layer-2 deterministic rules (M0) on ALL blind PCAPs!
    m0_out = OUT_DIR / "m0_blind_verdicts.jsonl"
    m0_lines: List[str] = []
    print(f"[eval_real_m0] Running REAL Go Layer-1/Layer-2 engine on {len(m0_blind_files)} blind PCAPs...", flush=True)
    for fam, pcap in m0_blind_files:
        sess_base = pcap.stem.replace("_mux", "")
        p = subprocess.run([
            str(EXTRACT_BIN),
            "--pcap", str(pcap),
            "--label", fam,
            "--session", f"docker_{sess_base}",
            "--eval-m0",
            "--out", "-",
        ], capture_output=True, text=True)
        if p.returncode == 0 and p.stdout.strip():
            lines = [ln for ln in p.stdout.splitlines() if ln.strip()]
            m0_lines.extend(lines)
            print(f"  [M0] {fam}/{pcap.name}: {len(lines)} connections", flush=True)
        else:
            print(f"  [M0-ERR] {fam}/{pcap.name}: {p.stderr.strip()}", file=sys.stderr, flush=True)
    m0_out.write_text("\n".join(m0_lines) + ("\n" if m0_lines else ""), encoding="utf-8")
    print(f"[eval_real_m0] Saved {len(m0_lines)} real Go M0 per-connection verdicts -> {m0_out}", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--public-only", action="store_true")
    ap.add_argument("--docker-only", action="store_true")
    ap.add_argument("--cesnet-max-per-day", type=int, default=10000)
    args = ap.parse_args()

    if not args.docker_only:
        extract_public_datasets(args.cesnet_max_per_day)
    if not args.public_only:
        extract_docker_pcaps()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
