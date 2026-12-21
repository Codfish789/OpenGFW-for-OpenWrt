#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-MITNC-1.0
"""Fast HTTP-Range shard streamer for Zenodo public encrypted traffic datasets.

Reads ONLY the remote ZIP Central Directory via HTTP Range requests and streams
bounded multi-day CSV.gz / PCAP slices across multiple distinct weeks/days from:
  - CESNET-TLS22  (Zenodo 10610895 — real ISP backbone TLS/HTTPS flows)
  - CESNET-QUIC22 (Zenodo 10728760 — real ISP backbone QUIC/HTTP3 flows)
  - EncryptedVPN  (Zenodo 7301756  — real WireGuard / OpenVPN / non-VPN traffic)
"""

from __future__ import annotations

import argparse
import gzip
import io
import json
import os
import re
import sys
import time
import urllib.request
import zipfile
import zlib
from pathlib import Path
from typing import List, Tuple


class HTTPRangeReader(io.RawIOBase):
    def __init__(self, url: str, timeout: int = 60):
        self.url = url
        self.timeout = timeout
        for attempt in range(4):
            try:
                req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "OpenGFW-ML/2.0"})
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    self.url = r.geturl()
                    self.size = int(r.headers["Content-Length"])
                    break
            except Exception:
                if attempt == 3:
                    raise
                time.sleep(2 * (attempt + 1))
        self.pos = 0

    def seekable(self) -> bool:
        return True

    def readable(self) -> bool:
        return True

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_SET:
            self.pos = offset
        elif whence == io.SEEK_CUR:
            self.pos += offset
        elif whence == io.SEEK_END:
            self.pos = self.size + offset
        return self.pos

    def tell(self) -> int:
        return self.pos

    def readinto(self, b: bytearray | memoryview) -> int:
        data = self.read(len(b))
        n = len(data)
        b[:n] = data
        return n

    def read(self, n: int = -1) -> bytes:
        if n == 0 or self.pos >= self.size:
            return b""
        end = self.size - 1 if n < 0 else min(self.size - 1, self.pos + n - 1)
        for attempt in range(4):
            try:
                req = urllib.request.Request(
                    self.url,
                    headers={"User-Agent": "OpenGFW-ML/2.0", "Range": f"bytes={self.pos}-{end}"},
                )
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    data = r.read()
                self.pos += len(data)
                return data
            except Exception:
                if attempt == 3:
                    raise
                time.sleep(2 * (attempt + 1))
        return b""


def stream_zip_csv_gz_prefix(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    out_csv_gz: Path,
    max_compressed_bytes: int,
    max_rows: int,
) -> int:
    """Streams only the first `max_compressed_bytes` of a .csv.gz entry inside a remote
    ZIP archive, decompresses complete CSV lines cleanly, and writes a valid local .csv.gz!
    """
    out_csv_gz.parent.mkdir(parents=True, exist_ok=True)
    decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
    rows_written = 0
    buf = b""
    bytes_read = 0

    with zf.open(info, "r") as zstream, gzip.open(out_csv_gz, "wb") as out:
        while bytes_read < max_compressed_bytes and rows_written < max_rows:
            chunk = zstream.read(min(262144, max_compressed_bytes - bytes_read))
            if not chunk:
                break
            bytes_read += len(chunk)
            try:
                text_chunk = decomp.decompress(chunk)
            except zlib.error:
                break
            if not text_chunk:
                continue
            buf += text_chunk
            lines = buf.split(b"\n")
            buf = lines[-1]
            for line in lines[:-1]:
                if not line:
                    continue
                out.write(line + b"\n")
                rows_written += 1
                if rows_written >= max_rows:
                    break
    return max(0, rows_written - 1)


def _safe_child_path(base_dir: Path, raw_name: str, flatten_sep: str = "__") -> Path:
    """Sanitize a remote Zenodo key or ZIP entry name so it can never escape base_dir."""
    cleaned = raw_name.replace("\\", "/").lstrip("/")
    if not cleaned or "\x00" in cleaned:
        raise ValueError(f"unsafe remote filename: {raw_name!r}")
    parts = [p for p in cleaned.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        raise ValueError(f"path traversal rejected in remote filename: {raw_name!r}")
    safe_name = flatten_sep.join(parts)
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", safe_name)
    if not safe_name or safe_name in (".", ".."):
        raise ValueError(f"empty sanitized filename for: {raw_name!r}")
    base_resolved = base_dir.resolve()
    dst = (base_resolved / safe_name).resolve()
    if dst.parent != base_resolved:
        raise ValueError(f"resolved path escapes output directory: {dst}")
    return dst


def fetch_cesnet_dataset(
    name: str,
    record_id: int,
    out_dir: Path,
    num_days: int,
    rows_per_day: int,
    max_mb_per_day: float,
) -> Tuple[int, List[str]]:
    print(f"[{name}] Fetching Zenodo record {record_id} metadata...", flush=True)
    api_url = f"https://zenodo.org/api/records/{record_id}"
    req = urllib.request.Request(api_url, headers={"User-Agent": "OpenGFW-ML/2.0"})
    with urllib.request.urlopen(req, timeout=45) as r:
        meta = json.loads(r.read())

    out_dir.mkdir(parents=True, exist_ok=True)
    zip_url = ""
    for f in meta.get("files", []):
        if f["key"].endswith(".zip"):
            zip_url = f["links"]["self"]
        elif f["key"].endswith(".csv"):
            smap = _safe_child_path(out_dir, os.path.basename(f["key"]))
            if not smap.exists():
                req_s = urllib.request.Request(f["links"]["self"], headers={"User-Agent": "OpenGFW-ML/2.0"})
                with urllib.request.urlopen(req_s, timeout=45) as rs:
                    smap.write_bytes(rs.read())
                print(f"[{name}] Saved {smap.name}", flush=True)

    if not zip_url:
        raise RuntimeError(f"No .zip found in Zenodo record {record_id}")

    rr = io.BufferedReader(HTTPRangeReader(zip_url, timeout=60), buffer_size=524288)
    with zipfile.ZipFile(rr) as zf:
        csv_entries = [
            info for info in zf.infolist()
            if info.filename.endswith(".csv.gz") and "flows-" in info.filename
        ]
        csv_entries.sort(key=lambda x: x.filename)
        if not csv_entries:
            raise RuntimeError(f"No flows-*.csv.gz found inside {name}")

        # Evenly sample across the full chronological range (multi-week generalization!).
        if len(csv_entries) <= num_days:
            picked = csv_entries
        else:
            step = (len(csv_entries) - 1) / max(1, num_days - 1)
            picked = [csv_entries[round(i * step)] for i in range(num_days)]

        total_rows = 0
        saved_files: List[str] = []
        for info in picked:
            tag = info.filename.removesuffix(".csv.gz")
            dst = _safe_child_path(out_dir, f"{tag}.csv.gz", flatten_sep="_")
            if dst.exists() and dst.stat().st_size > 1024:
                print(f"[{name}] Reusing cached {dst.name}", flush=True)
                saved_files.append(str(dst))
                continue
            print(f"[{name}] Range-streaming {info.filename} (cap {max_mb_per_day:.1f} MB / {rows_per_day} rows)...", flush=True)
            n = stream_zip_csv_gz_prefix(
                zf, info, dst,
                max_compressed_bytes=int(max_mb_per_day * 1024 * 1024),
                max_rows=rows_per_day + 1,
            )
            print(f"[{name}] -> {dst.name}: {n} real flows ({dst.stat().st_size/1024:.0f} KB)", flush=True)
            total_rows += n
            saved_files.append(str(dst))
        return total_rows, saved_files


def fetch_encrypted_vpn_sample(out_dir: Path, max_files: int = 12, max_file_mb: float = 25.0) -> List[str]:
    print("[EncryptedVPN] Fetching Zenodo record 7301756 metadata...", flush=True)
    req = urllib.request.Request("https://zenodo.org/api/records/7301756", headers={"User-Agent": "OpenGFW-ML/2.0"})
    with urllib.request.urlopen(req, timeout=60) as r:
        meta = json.loads(r.read())
    zip_url = ""
    for f in meta.get("files", []):
        if f["key"].endswith(".zip"):
            zip_url = f["links"]["self"]
            break
    if not zip_url:
        return []
    out_dir.mkdir(parents=True, exist_ok=True)
    rr = io.BufferedReader(HTTPRangeReader(zip_url, timeout=90), buffer_size=524288)
    saved: List[str] = []
    with zipfile.ZipFile(rr) as zf:
        infos = [x for x in zf.infolist() if not x.is_dir()]
        print(f"[EncryptedVPN] ZIP has {len(infos)} files; sample={[x.filename for x in infos[:15]]}", flush=True)
        # Prefer diverse WireGuard / OpenVPN / NonVPN PCAP or CSV entries within size cap.
        picked = []
        for kw in ("wireguard", "openvpn", "vpn", "nonvpn", "benign", "pcap", "csv"):
            for info in infos:
                low = info.filename.lower()
                if kw in low and info not in picked and info.compress_size <= max_file_mb * 1024 * 1024:
                    picked.append(info)
                    if len(picked) >= max_files:
                        break
            if len(picked) >= max_files:
                break
        for info in picked:
            dst = _safe_child_path(out_dir, info.filename, flatten_sep="__")
            if not dst.exists():
                print(f"[EncryptedVPN] Extracting {info.filename} ({info.compress_size/1048576:.2f} MB)...", flush=True)
                with zf.open(info, "r") as src, dst.open("wb") as out:
                    while True:
                        b = src.read(262144)
                        if not b:
                            break
                        out.write(b)
            saved.append(str(dst))
    return saved


def main() -> int:
    parser = argparse.ArgumentParser(description="HTTP-Range Real Public Dataset Shard Fetcher")
    parser.add_argument("--out-root", default="ml/datasets/raw")
    parser.add_argument("--days", type=int, default=6, help="Distinct chronological days per CESNET dataset")
    parser.add_argument("--rows-per-day", type=int, default=8000, help="Real flows per day per CESNET dataset")
    parser.add_argument("--max-mb-per-day", type=float, default=3.5)
    parser.add_argument("--skip-vpn", action="store_true")
    args = parser.parse_args()

    root = Path(args.out_root)
    summary = {}
    for name, rid in (("cesnet-tls22", 10610895), ("cesnet-quic22", 10728760)):
        try:
            n, files = fetch_cesnet_dataset(name, rid, root / name, args.days, args.rows_per_day, args.max_mb_per_day)
            summary[name] = {"rows": n, "files": files}
        except Exception as exc:
            import traceback
            print(f"[warn] {name} failed: {type(exc).__name__}: {exc}", file=sys.stderr)
            traceback.print_exc()

    if not args.skip_vpn:
        try:
            vfiles = fetch_encrypted_vpn_sample(root / "zenodo-vpnbench")
            summary["zenodo-vpnbench"] = {"files": vfiles}
        except Exception as exc:
            print(f"[warn] zenodo-vpnbench failed: {exc}", file=sys.stderr)

    (root / "fetched_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"Public shard fetch complete -> {root / 'fetched_summary.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
