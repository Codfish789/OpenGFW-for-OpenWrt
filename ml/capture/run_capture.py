#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-MITNC-1.0
"""Automated dual-hop tc-netem capture orchestrator -> ogml-extract JSONL shards.

Sweeps realistic WAN network profiles (fiber, transoceanic, lossy LTE) across
modern proxy protocols and hard-negative benign workloads, then invokes the exact
Go `ogml-extract` binary so captured features have ZERO training/serving skew.
"""

from __future__ import annotations

import argparse
import datetime as dt
import subprocess
import sys
from pathlib import Path
from typing import List, Tuple

NETEM_PROFILES: List[Tuple[str, str]] = [
    ("fiber_eu", "delay 35ms 6ms distribution normal loss 0.1%"),
    ("transpacific", "delay 145ms 22ms distribution normal loss 0.8%"),
    ("mobile_lte", "delay 65ms 28ms distribution normal loss 1.5%"),
]

PROTOCOL_SCENARIOS: List[Tuple[str, str, str]] = [
    # (scenario_name, canonical ProtocolFamily label, stratum)
    ("vless_xudp", "proxy_vless_xudp", "proxy"),
    ("vless_reality", "proxy_vless_reality", "proxy"),
    ("vless_vision", "proxy_vless_vision", "proxy"),
    ("xhttp_split", "proxy_xhttp_naive", "proxy"),
    ("hysteria2_hop", "proxy_hysteria2", "proxy"),
    ("tuic_v5", "proxy_tuic_masque", "proxy"),
    ("anytls_pad", "proxy_anytls_shadowtls", "proxy"),
    ("ss2022_fet", "proxy_fet_stream", "proxy"),
    ("wireguard_corp", "vpn_wireguard", "enterprise_vpn"),
    ("openvpn_corp", "vpn_openvpn", "enterprise_vpn"),
    ("webrtc_conf", "benign_video_srtp", "video_conferencing"),
    ("game_udp_ticks", "benign_game", "gaming"),
    ("cdn_https_h3", "benign_web_quic", "cdn_web"),
]


def run_cmd(cmd: List[str], dry_run: bool) -> None:
    print("+", " ".join(cmd))
    if not dry_run:
        subprocess.run(cmd, check=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="OpenGFW ML Dual-Hop Capture & Feature Extraction Orchestrator")
    parser.add_argument("--pcap-dir", default="ml/capture/pcaps", help="Directory containing captured PCAP files")
    parser.add_argument("--out-dir", default="ml/datasets/extracted", help="Directory for extracted JSONL.gz shards")
    parser.add_argument("--ogml-extract", default="ogml-extract", help="Path to compiled ogml-extract Go binary")
    parser.add_argument("--session", default=dt.datetime.now(dt.timezone.utc).strftime("cap_%Y%m%d_%H%M"),
                        help="Session ID recorded into shards for Group+Temporal split")
    parser.add_argument("--apply-netem", action="store_true",
                        help="Apply tc-netem profile to ogml-router-tap container before extraction")
    parser.add_argument("--profile", default="transpacific", choices=[p[0] for p in NETEM_PROFILES])
    parser.add_argument("--dry-run", action="store_true", help="Print commands without executing")
    args = parser.parse_args()

    pcap_root = Path(args.pcap_dir)
    out_root = Path(args.out_dir)
    out_root.mkdir(parents=True, exist_ok=True)

    if args.apply_netem:
        netem_spec = dict(NETEM_PROFILES)[args.profile]
        run_cmd([
            "docker", "exec", "ogml-router-tap",
            "sh", "-c", f"tc qdisc replace dev eth1 root netem {netem_spec}",
        ], args.dry_run)

    extracted = 0
    for scen, label, stratum in PROTOCOL_SCENARIOS:
        scen_dir = pcap_root / scen
        if not scen_dir.exists() and not args.dry_run:
            continue
        out_shard = out_root / f"{args.session}_{scen}.jsonl.gz"
        run_cmd([
            args.ogml_extract,
            "--pcap", str(scen_dir),
            "--out", str(out_shard),
            "--label", label,
            "--stratum", stratum,
            "--session", f"{args.session}_{args.profile}",
            "--include-raw=true",
        ], args.dry_run)
        extracted += 1

    print(f"Capture extraction pipeline finished: scenarios_processed={extracted}, session={args.session}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
