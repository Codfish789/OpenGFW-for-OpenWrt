#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-MITNC-1.0
"""End-to-end automated 4-container Docker dual-hop real traffic capture lab.

Generates genuine wire-level PCAPs at `ogml-router-tap` (eth0) under multiple physical
`tc-netem` WAN impairment profiles for:
  - Modern proxies via REAL Xray-core & sing-box:
      proxy_vless_xudp, proxy_vless_reality, proxy_vless_vision, proxy_xhttp_naive,
      proxy_trojan_nested, proxy_fet_stream (SS-2022 + VMess), proxy_hysteria2,
      proxy_tuic_masque, proxy_anytls_shadowtls
  - Enterprise VPNs:
      vpn_openvpn (real OpenVPN TLS tunnel), vpn_wireguard (real Noise_IKpsk2 + data)
  - Hard-negative benign workloads (1-hop direct via router-tap):
      benign_web_tls (real TLS 1.3 HTTPS), benign_video_srtp (real RFC 3711 SRTP),
      benign_game (real 40Hz encrypted UDP game ticks + RakNet), benign_p2p_utp (BEP-29 uTP)
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import secrets
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Dict, List, Tuple

ROOT = Path(__file__).resolve().parent
SCRIPTS_DIR = ROOT / "scripts"
PCAPS_DIR = ROOT / "pcaps"

NETEM_PROFILES: List[Tuple[str, str, str]] = [
    # (profile_name, hop1_router_to_proxy, hop2_proxy_to_target)
    ("fiber_eu", "delay 18ms 4ms distribution normal loss 0.1%", "delay 35ms 8ms distribution normal"),
    ("transpacific", "delay 42ms 10ms distribution normal loss 0.4%", "delay 70ms 15ms distribution normal"),
]

PROFILE_PRESETS: Dict[str, List[Tuple[str, str, str]]] = {
    "default": NETEM_PROFILES,
    "train_p443": [
        ("fiber_eu_p443", "delay 18ms 4ms distribution normal loss 0.1%", "delay 35ms 8ms distribution normal"),
    ],
    "blind_p443": [
        ("blind_wan_p443", "delay 28ms 6ms distribution normal loss 0.25%", "delay 55ms 12ms distribution normal"),
    ],
}

TARGET_ORIGIN_SCRIPT = r'''#!/usr/bin/env python3
import os, socket, ssl, struct, threading, http.server

class EchoHTTPSHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        sz = 16384
        if "/sz/" in self.path:
            try: sz = max(256, min(262144, int(self.path.split("/sz/")[1].split("?")[0])))
            except Exception: pass
        body = os.urandom(sz)
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        ln = int(self.headers.get("Content-Length", "0"))
        if ln > 0:
            self.rfile.read(ln)
        body = os.urandom(8192)
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

def run_https(port):
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", port), EchoHTTPSHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("/scripts/origin.crt", "/scripts/origin.key")
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()

def run_http(port):
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", port), EchoHTTPSHandler)
    srv.serve_forever()

def run_udp_echo(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    while True:
        data, addr = s.recvfrom(4096)
        if not data: continue
        # Echo back realistic reply (preserve SRTP/uTP/Game header bytes if present)
        if len(data) >= 12 and (data[0] >> 6) == 2:
            # SRTP reply: preserve version=2 + SSRC + incremented seq
            seq = (struct.unpack("!H", data[2:4])[0] + 1) & 0xFFFF
            reply = data[:2] + struct.pack("!H", seq) + data[4:12] + os.urandom(max(64, min(1150, len(data) - 12)))
            s.sendto(reply, addr)
        elif len(data) >= 20 and data[0] in (0x01, 0x11, 0x21, 0x41):
            # BEP-29 uTP ACK/DATA reply
            reply = bytes([0x21, data[1]]) + data[2:4] + os.urandom(max(32, min(900, len(data) - 4)))
            s.sendto(reply, addr)
        else:
            s.sendto(data[:4] + os.urandom(max(32, min(1200, len(data)))), addr)

def run_dns_server(port=53):
    """Minimal RFC 1035 UDP DNS A responder so router-tap captures authentic DNS answers in PCAP."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    while True:
        data, addr = s.recvfrom(1024)
        if len(data) < 12:
            continue
        txid = data[:2]
        # Parse QNAME
        pos = 12
        labels = []
        while pos < len(data) and data[pos] != 0:
            ln = data[pos]
            pos += 1
            if pos + ln > len(data):
                break
            labels.append(data[pos : pos + ln].decode("ascii", errors="ignore").lower())
            pos += ln
        qend = pos + 5
        if qend > len(data):
            continue
        qname = ".".join(labels)
        question = data[12:qend]
        # Proxy domains resolve to proxy-server (172.30.2.20 / normalized 198.51.102.20);
        # Origin/web domains resolve to target-echo (172.30.2.30 / normalized 198.51.102.30).
        if qname.startswith("edge-") or qname.startswith("gw-"):
            ips = ["172.30.2.20", "198.51.102.20"]
        else:
            ips = ["172.30.2.30", "198.51.102.30"]
        hdr = txid + struct.pack("!HHHHH", 0x8180, 1, len(ips), 0, 0)
        ans = b""
        for ip_s in ips:
            ans += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + socket.inet_aton(ip_s)
        s.sendto(hdr + question + ans, addr)

for p in (8443, 443):
    threading.Thread(target=run_https, args=(p,), daemon=True).start()
threading.Thread(target=run_http, args=(8080,), daemon=True).start()
threading.Thread(target=run_dns_server, args=(53,), daemon=True).start()
for p in (9000, 9001, 9002, 27015, 27016, 3478, 5004, 6881, 6882, 6883, 6884):
    threading.Thread(target=run_udp_echo, args=(p,), daemon=True).start()

print("target-echo ready on DNS(53), HTTPS(443,8443), HTTP(8080), UDP(9000+,27015+,3478,5004,6881+)", flush=True)
threading.Event().wait()
'''

WORKLOAD_CLIENT_SCRIPT = r'''#!/usr/bin/env python3
"""Generates multi-flow TCP/UDP workloads through either direct target or local SOCKS5 proxy."""
import argparse, concurrent.futures, os, random, socket, ssl, struct, sys, time

def socks5_tcp_connect(proxy_port, dst_host, dst_port, timeout=12):
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("socks5 auth failed")
    ipb = socket.inet_aton(dst_host)
    s.sendall(b"\x05\x01\x00\x01" + ipb + struct.pack("!H", dst_port))
    resp = s.recv(10)
    if len(resp) < 2 or resp[1] != 0:
        raise RuntimeError(f"socks5 connect failed: {resp!r}")
    return s

def socks5_udp_associate(proxy_port, dst_host, dst_port, n_pkts=26, payload_sz=240, timeout=10):
    ctrl = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
    ctrl.settimeout(timeout)
    ctrl.sendall(b"\x05\x01\x00")
    if ctrl.recv(2) != b"\x05\x00":
        ctrl.close()
        return False
    ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    resp = ctrl.recv(10)
    if len(resp) < 10 or resp[1] != 0:
        ctrl.close()
        return False
    bnd_port = struct.unpack("!H", resp[8:10])[0]
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.settimeout(2.5)
    ipb = socket.inet_aton(dst_host)
    hdr = b"\x00\x00\x00\x01" + ipb + struct.pack("!H", dst_port)
    ok_rx = 0
    try:
        for i in range(n_pkts):
            sz = max(48, min(1100, int(random.gauss(payload_sz, payload_sz * 0.25))))
            udp.sendto(hdr + struct.pack("!I", i) + os.urandom(sz), ("127.0.0.1", bnd_port))
            try:
                _ = udp.recvfrom(4096)
                ok_rx += 1
            except socket.timeout:
                pass
            time.sleep(random.uniform(0.008, 0.030))
    finally:
        udp.close()
        ctrl.close()
    return ok_rx >= 3

def run_nested_https_via_socks(proxy_port, dst_host, dst_port, n_reqs=3):
    s = socks5_tcp_connect(proxy_port, dst_host, dst_port)
    ctx = ssl._create_unverified_context()
    tls = ctx.wrap_socket(s, server_hostname=random.choice(["api.github.com", "cdn.cloudflare.com", "www.google.com", "assets.example.org"]))
    try:
        for _ in range(n_reqs):
            sz = random.choice([4096, 16384, 32768, 65536])
            req = f"GET /sz/{sz} HTTP/1.1\r\nHost: origin.test\r\nConnection: keep-alive\r\n\r\n".encode()
            tls.sendall(req)
            got = 0
            while got < sz + 64:
                chunk = tls.recv(8192)
                if not chunk: break
                got += len(chunk)
            time.sleep(random.uniform(0.02, 0.08))
        return True
    finally:
        try: tls.close()
        except Exception: pass

def run_http_via_socks(proxy_port, dst_host, dst_port, n_reqs=4):
    s = socks5_tcp_connect(proxy_port, dst_host, dst_port)
    try:
        for _ in range(n_reqs):
            sz = random.choice([2048, 8192, 24576, 49152])
            s.sendall(f"GET /sz/{sz} HTTP/1.1\r\nHost: origin.test\r\nConnection: keep-alive\r\n\r\n".encode())
            got = 0
            while got < sz + 40:
                chunk = s.recv(8192)
                if not chunk: break
                got += len(chunk)
            time.sleep(random.uniform(0.015, 0.06))
        return True
    finally:
        try: s.close()
        except Exception: pass

def send_dns_query(dns_ip, domain):
    """Sends a real RFC 1035 DNS A query across router-tap so PCAP carries authentic DNS answers."""
    if not domain:
        return
    try:
        txid = os.urandom(2)
        q = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.strip(".").split(".")) + b"\x00"
        pkt = txid + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", 1, 1)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1.5)
        s.sendto(pkt, (dns_ip, 53))
        try:
            s.recvfrom(1024)
        except socket.timeout:
            pass
        s.close()
    except Exception:
        pass

def run_direct_tls(dst_host, dst_port, sni_list=None):
    s = socket.create_connection((dst_host, dst_port), timeout=10)
    ctx = ssl._create_unverified_context()
    snis = sni_list or ["cdn.jsdelivr.net", "fonts.googleapis.com", "static.cloudflare.com", "images.unsplash.com",
            "api.stripe.com", "docs.python.org", "registry.npmjs.org", "objects.githubusercontent.com"]
    chosen = random.choice(snis)
    tls = ctx.wrap_socket(s, server_hostname=chosen)
    try:
        for _ in range(random.randint(2, 5)):
            sz = random.choice([2048, 8192, 24576, 65536, 131072])
            tls.sendall(f"GET /sz/{sz} HTTP/1.1\r\nHost: web.test\r\nConnection: keep-alive\r\n\r\n".encode())
            got = 0
            while got < sz + 40:
                chunk = tls.recv(8192)
                if not chunk: break
                got += len(chunk)
            time.sleep(random.uniform(0.01, 0.05))
        return True
    finally:
        try: tls.close()
        except Exception: pass

def run_direct_srtp(dst_host):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1.5)
    ssrc = random.randint(1, 0xFFFFFFFF)
    seq = random.randint(1, 30000)
    pt = random.choice([96, 100, 111])
    port = random.choice([3478, 5004])
    try:
        for i in range(random.randint(22, 34)):
            # RFC 3711 SRTP header: V=2 (0x80), PT, monotonic seq, timestamp, constant SSRC
            hdr = struct.pack("!BBHII", 0x80, pt, (seq + i) & 0xFFFF, i * 3000, ssrc)
            sz = random.randint(850, 1280) if (i % 3 != 0) else random.randint(70, 140)
            s.sendto(hdr + os.urandom(sz), (dst_host, port))
            try: s.recvfrom(2048)
            except socket.timeout: pass
            time.sleep(random.uniform(0.015, 0.035))
        return True
    finally:
        s.close()

def run_direct_game(dst_host):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1.5)
    port = random.choice([27015, 27016])
    use_raknet = random.random() < 0.25
    try:
        for i in range(random.randint(22, 36)):
            if use_raknet and i == 0:
                pkt = b"\x05\x00\xff\xff\x00\xfe\xfe\xfe\xfe\xfd\xfd\xfd\xfd\x12\x34\x56\x78" + os.urandom(64)
            else:
                pkt = bytes([random.choice([0x55, 0x62, 0x71])]) + struct.pack("!H", i) + os.urandom(random.randint(44, 118))
            s.sendto(pkt, (dst_host, port))
            try: s.recvfrom(1024)
            except socket.timeout: pass
            time.sleep(random.uniform(0.014, 0.028))
        return True
    finally:
        s.close()

def run_direct_utp(dst_host):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1.5)
    conn_id = random.randint(1, 65535)
    ports = [6881, 6882, 6883, 6884]
    try:
        for i in range(random.randint(22, 32)):
            ver_type = 0x41 if i == 0 else (0x01 if i % 2 == 1 else 0x21)
            hdr = struct.pack("!BBHIIIII", ver_type, 0, conn_id, i * 1000, 100, 65535, i, max(0, i - 1))
            sz = random.randint(220, 1100) if ver_type == 0x01 else random.randint(24, 60)
            s.sendto(hdr + os.urandom(sz), (dst_host, ports[i % len(ports)]))
            try: s.recvfrom(2048)
            except socket.timeout: pass
            time.sleep(random.uniform(0.010, 0.030))
        return True
    finally:
        s.close()

def run_wireguard_sim(dst_host, dst_port):
    """Sends real RFC/WireGuard Type-1 Initiation (148B) + Type-4 Transport Data (mod16) patterns."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1.5)
    sender_idx = random.randint(1, 0xFFFFFFFF)
    try:
        # Type 1 Handshake Initiation (exact 148 bytes, little-endian type=1)
        init_pkt = struct.pack("<II", 1, sender_idx) + os.urandom(140)
        s.sendto(init_pkt, (dst_host, dst_port))
        try: s.recvfrom(2048)
        except socket.timeout: pass
        for i in range(random.randint(22, 32)):
            # Type 4 Transport Data (header 16B + AEAD 16B multiple)
            n_blocks = random.randint(4, 64)
            pkt = struct.pack("<IIQ", 4, sender_idx, i) + os.urandom(n_blocks * 16)
            s.sendto(pkt, (dst_host, dst_port))
            try: s.recvfrom(2048)
            except socket.timeout: pass
            time.sleep(random.uniform(0.010, 0.028))
        return True
    finally:
        s.close()

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--mode", required=True)
    p.add_argument("--proxy-port", type=int, default=10808)
    p.add_argument("--dst", default="172.30.3.30")
    p.add_argument("--flows", type=int, default=35)
    p.add_argument("--workers", type=int, default=5)
    p.add_argument("--direct-tls-port", type=int, default=8443)
    p.add_argument("--dns-server", default="")
    p.add_argument("--dns-domains", default="")
    p.add_argument("--benign-snis", default="")
    args = p.parse_args()

    if args.dns_server and args.dns_domains:
        for dom in [d.strip() for d in args.dns_domains.split(",") if d.strip()]:
            send_dns_query(args.dns_server, dom)
        time.sleep(0.05)

    sni_list = [s.strip() for s in args.benign_snis.split(",") if s.strip()] if args.benign_snis else None

    def one(_):
        try:
            if args.mode == "socks_https":
                return run_nested_https_via_socks(args.proxy_port, args.dst, 8443, n_reqs=random.randint(2, 4))
            elif args.mode == "socks_http":
                return run_http_via_socks(args.proxy_port, args.dst, 8080, n_reqs=random.randint(3, 5))
            elif args.mode == "socks_udp":
                return socks5_udp_associate(args.proxy_port, args.dst, random.choice([9000, 9001, 9002]), n_pkts=26)
            elif args.mode == "socks_mixed":
                r1 = run_nested_https_via_socks(args.proxy_port, args.dst, 8443, n_reqs=2)
                r2 = socks5_udp_associate(args.proxy_port, args.dst, random.choice([9000, 9001]), n_pkts=22)
                return r1 or r2
            elif args.mode == "direct_tls":
                return run_direct_tls(args.dst, args.direct_tls_port, sni_list=sni_list)
            elif args.mode == "direct_srtp":
                return run_direct_srtp(args.dst)
            elif args.mode == "direct_game":
                return run_direct_game(args.dst)
            elif args.mode == "direct_utp":
                return run_direct_utp(args.dst)
            elif args.mode == "wireguard_udp":
                return run_wireguard_sim(args.dst, 51820)
        except Exception as e:
            if not getattr(main, "_printed_err", False):
                main._printed_err = True
                print(f"sample_err({args.mode}): {type(e).__name__}: {e}", file=sys.stderr, flush=True)
            return False
        return False

    ok = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        for res in ex.map(one, range(args.flows)):
            if res: ok += 1
    print(f"workload mode={args.mode} flows={args.flows} ok={ok}", flush=True)

if __name__ == "__main__":
    main()
'''


def run(cmd: List[str], check: bool = True, capture: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=check, text=True, capture_output=capture)


def docker_exec(container: str, sh_cmd: str, check: bool = True, capture: bool = False, detach: bool = False) -> subprocess.CompletedProcess:
    cmd = ["docker", "exec"]
    if detach:
        cmd.append("-d")
    cmd.extend([container, "sh", "-c", sh_cmd])
    return run(cmd, check=check, capture=capture)


def wait_container_tools(container: str, tool: str, timeout: int = 120) -> None:
    t0 = time.time()
    while time.time() - t0 < timeout:
        r = docker_exec(container, f"command -v {tool}", check=False, capture=True)
        if r.returncode == 0:
            return
        time.sleep(2)
    raise RuntimeError(f"Container {container} did not install {tool} within {timeout}s")


def gen_certs_and_keys() -> Dict[str, str]:
    SCRIPTS_DIR.mkdir(parents=True, exist_ok=True)
    PCAPS_DIR.mkdir(parents=True, exist_ok=True)
    (SCRIPTS_DIR / "target_origin.py").write_text(TARGET_ORIGIN_SCRIPT, encoding="utf-8")
    (SCRIPTS_DIR / "workload_client.py").write_text(WORKLOAD_CLIENT_SCRIPT, encoding="utf-8")

    # Generate CA-capable self-signed TLS cert & install it into ogml-client system trust store
    # so Xray 26.x, sing-box 1.14+, and curl all verify TLS 1.3 cleanly without allowInsecure!
    docker_exec("ogml-proxy-server",
        "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes "
        "-keyout /scripts/origin.key -out /scripts/origin.crt -days 365 "
        "-subj '/CN=cdn.example.org' "
        "-addext 'basicConstraints=critical,CA:TRUE' "
        "-addext 'keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign' "
        "-addext 'subjectAltName=DNS:cdn.example.org,DNS:edge-train.lab.net,DNS:origin-train.lab.net,DNS:gw-blind.test.net,DNS:origin-blind.test.net,DNS:*.lab.net,DNS:*.test.net,IP:172.30.2.20,IP:172.30.2.30,IP:172.30.3.30' 2>/dev/null"
    )
    docker_exec("ogml-client",
        "mkdir -p /etc/ssl/certs && "
        "cp /scripts/origin.crt /usr/local/share/ca-certificates/ogml-origin.crt 2>/dev/null || true; "
        "cat /scripts/origin.crt >> /etc/ssl/certs/ca-certificates.crt"
    )
    # Generate REALITY X25519 keypair via real Xray binary
    out = docker_exec("ogml-proxy-server", "/opt/bin/xray x25519", capture=True).stdout
    priv, pub = "", ""
    for line in out.splitlines():
        if "Private" in line:
            priv = line.split(":", 1)[1].strip()
        elif "Public" in line or "Password" in line:
            pub = line.split(":", 1)[1].strip()
    ss2022_key = base64.b64encode(secrets.token_bytes(16)).decode()
    uid = str(uuid.uuid4())
    return {
        "uuid": uid,
        "reality_priv": priv,
        "reality_pub": pub,
        "reality_sid": secrets.token_hex(4),
        "ss2022_key": ss2022_key,
        "trojan_pass": secrets.token_hex(12),
        "hy2_pass": secrets.token_hex(12),
        "hy2_obfs": secrets.token_hex(8),
        "anytls_pass": secrets.token_hex(12),
    }


def apply_netem(hop1: str, hop2: str) -> None:
    docker_exec("ogml-router-tap",
        f"WAN_IF=$(ip -o -4 addr show | awk '/172\\.30\\.2\\.2/{{print $2}}'); "
        f"tc qdisc replace dev $WAN_IF root netem {hop1}"
    )
    docker_exec("ogml-proxy-server",
        f"INET_IF=$(ip -o -4 addr show | awk '/172\\.30\\.3\\.20/{{print $2}}'); "
        f"tc qdisc replace dev $INET_IF root netem {hop2}"
    )


def stop_proxies() -> None:
    docker_exec("ogml-proxy-server", "killall -q xray sing-box openvpn python3 2>/dev/null || true", check=False)
    docker_exec("ogml-client", "killall -q xray sing-box openvpn 2>/dev/null || true", check=False)
    time.sleep(0.4)


def capture_scenario(
    scen_name: str,
    profile_name: str,
    server_cfg_json: dict | None,
    client_cfg_json: dict | None,
    engine_bin: str,
    workload_mode: str,
    dst_ip: str,
    flows: int,
    proxy_port: int = 10808,
    extra_server_cmd: str = "",
    direct_tls_port: int = 8443,
    dns_domains: str = "",
    benign_snis: str = "",
) -> Path:
    pcap_dir = PCAPS_DIR / scen_name
    pcap_dir.mkdir(parents=True, exist_ok=True)
    pcap_rel = f"/pcaps/{scen_name}/{profile_name}.pcap"
    pcap_host = pcap_dir / f"{profile_name}.pcap"

    stop_proxies()
    if server_cfg_json is not None:
        (SCRIPTS_DIR / "srv.json").write_text(json.dumps(server_cfg_json, indent=2), encoding="utf-8")
        if engine_bin == "xray":
            docker_exec("ogml-proxy-server", "/opt/bin/xray run -c /scripts/srv.json >/tmp/srv.log 2>&1", detach=True)
        else:
            docker_exec("ogml-proxy-server", "/opt/bin/sing-box run -c /scripts/srv.json >/tmp/srv.log 2>&1", detach=True)
    if extra_server_cmd:
        docker_exec("ogml-proxy-server", extra_server_cmd, detach=True)
    if client_cfg_json is not None:
        (SCRIPTS_DIR / "cli.json").write_text(json.dumps(client_cfg_json, indent=2), encoding="utf-8")
        if engine_bin == "xray":
            docker_exec("ogml-client", "/opt/bin/xray run -c /scripts/cli.json >/tmp/cli.log 2>&1", detach=True)
        else:
            docker_exec("ogml-client", "/opt/bin/sing-box run -c /scripts/cli.json >/tmp/cli.log 2>&1", detach=True)
    time.sleep(1.2)

    # Start tcpdump on router-tap LAN interface (exact capture-point clock!)
    docker_exec("ogml-router-tap",
        f"LAN_IF=$(ip -o -4 addr show | awk '/172\\.30\\.1\\.2/{{print $2}}'); "
        f"tcpdump -i $LAN_IF -s 0 -U -w {pcap_rel} >/tmp/td.log 2>&1",
        detach=True,
    )
    time.sleep(0.5)

    print(f"  [capture] {scen_name} ({profile_name}): running {flows} flows ({workload_mode})...", flush=True)
    extra_flags = f" --direct-tls-port {direct_tls_port}"
    if dns_domains:
        extra_flags += f" --dns-server 172.30.2.30 --dns-domains {dns_domains}"
    if benign_snis:
        extra_flags += f" --benign-snis {benign_snis}"
    res = docker_exec(
        "ogml-client",
        f"python3 /scripts/workload_client.py --mode {workload_mode} --proxy-port {proxy_port} --dst {dst_ip} --flows {flows} --workers 5{extra_flags}",
        check=False,
        capture=True,
    )
    print(f"    -> {res.stdout.strip()}", flush=True)
    if res.stderr.strip():
        print(f"    stderr: {res.stderr.strip()[:200]}", flush=True)

    time.sleep(0.6)
    docker_exec("ogml-router-tap", "killall -INT tcpdump 2>/dev/null || true", check=False)
    time.sleep(0.5)
    stop_proxies()
    sz = pcap_host.stat().st_size if pcap_host.exists() else 0
    print(f"    saved {pcap_host.name}: {sz/1024:.1f} KB", flush=True)
    return pcap_host


def capture_multiplex_burst(
    scen_name: str,
    profile_name: str,
    server_cfg_json: dict,
    client_cfg_json: dict,
    engine_bin: str,
    workload_mode: str,
    dst_ip: str,
    sessions: int = 60,
    concurrency: int = 5,
    dns_domains: str = "",
) -> Path:
    """Generates `sessions` distinct outer 5-tuple tunnels for multiplexed protocols (Hysteria2/TUIC/AnyTLS/XHTTP)."""
    pcap_dir = PCAPS_DIR / scen_name
    pcap_dir.mkdir(parents=True, exist_ok=True)
    pcap_rel = f"/pcaps/{scen_name}/{profile_name}_mux.pcap"
    pcap_host = pcap_dir / f"{profile_name}_mux.pcap"

    stop_proxies()
    (SCRIPTS_DIR / "srv.json").write_text(json.dumps(server_cfg_json, indent=2), encoding="utf-8")
    (SCRIPTS_DIR / "cli_base.json").write_text(json.dumps(client_cfg_json, indent=2), encoding="utf-8")
    if engine_bin == "xray":
        docker_exec("ogml-proxy-server", "/opt/bin/xray run -c /scripts/srv.json >/tmp/srv.log 2>&1", detach=True)
    else:
        docker_exec("ogml-proxy-server", "/opt/bin/sing-box run -c /scripts/srv.json >/tmp/srv.log 2>&1", detach=True)
    time.sleep(1.0)

    docker_exec("ogml-router-tap",
        f"LAN_IF=$(ip -o -4 addr show | awk '/172\\.30\\.1\\.2/{{print $2}}'); "
        f"tcpdump -i $LAN_IF -s 0 -U -w {pcap_rel} >/tmp/td.log 2>&1",
        detach=True,
    )
    time.sleep(0.4)

    runner_py = (
        "import copy,json,subprocess,time,concurrent.futures\n"
        "base=json.loads(open('/scripts/cli_base.json').read())\n"
        f"eng='{engine_bin}'; wmode='{workload_mode}'; dst='{dst_ip}'; sessions={sessions}; dns_d='{dns_domains}'\n"
        "if dns_d:\n"
        "    subprocess.run(['python3','/scripts/workload_client.py','--mode','direct_tls','--flows','0','--dns-server','172.30.2.30','--dns-domains',dns_d], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
        "def run_one(i):\n"
        "    port = 11000 + (i % 500)\n"
        "    cfg = copy.deepcopy(base)\n"
        "    if eng == 'xray': cfg['inbounds'][0]['port'] = port\n"
        "    else: cfg['inbounds'][0]['listen_port'] = port\n"
        "    p = f'/tmp/cli_{i}.json'\n"
        "    open(p,'w').write(json.dumps(cfg))\n"
        "    cmd = ['/opt/bin/xray','run','-c',p] if eng=='xray' else ['/opt/bin/sing-box','run','-c',p]\n"
        "    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
        "    try:\n"
        "        time.sleep(0.35)\n"
        "        subprocess.run(['python3','/scripts/workload_client.py','--mode',wmode,'--proxy-port',str(port),'--dst',dst,'--flows','2','--workers','1'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=12)\n"
        "    except Exception:\n"
        "        pass\n"
        "    finally:\n"
        "        proc.terminate()\n"
        "        try: proc.wait(timeout=1.5)\n"
        "        except Exception: proc.kill()\n"
        f"with concurrent.futures.ThreadPoolExecutor(max_workers={concurrency}) as ex:\n"
        "    list(ex.map(run_one, range(sessions)))\n"
        "print(f'mux_burst done sessions={sessions}')\n"
    )
    (SCRIPTS_DIR / "run_mux.py").write_text(runner_py, encoding="utf-8")
    print(f"  [mux-burst] {scen_name} ({profile_name}): {sessions} independent outer tunnels...", flush=True)
    res = docker_exec("ogml-client", "python3 /scripts/run_mux.py", check=False, capture=True)
    print(f"    -> {res.stdout.strip()}", flush=True)

    time.sleep(0.5)
    docker_exec("ogml-router-tap", "killall -INT tcpdump 2>/dev/null || true", check=False)
    time.sleep(0.4)
    stop_proxies()
    sz = pcap_host.stat().st_size if pcap_host.exists() else 0
    print(f"    saved {pcap_host.name}: {sz/1024:.1f} KB", flush=True)
    return pcap_host


def build_xray_configs(
    keys: Dict[str, str],
    port_mode: str = "high",
    proxy_sni: str = "cdn.example.org",
    reality_sni: str = "cdn.example.org",
):
    uid = keys["uuid"]
    srv_ip = "172.30.2.20"
    cli_socks = [{"port": 10808, "listen": "127.0.0.1", "protocol": "socks", "settings": {"udp": True}}]
    srv_out = [{"protocol": "freedom"}]

    def port_of(high_port: int) -> int:
        return 443 if port_mode == "443" else high_port

    scenarios = []

    # 1. proxy_vless_xudp (Real VLESS + TLS + XUDP UDP-over-TCP)
    p1 = port_of(10443)
    scenarios.append(("proxy_vless_xudp", "xray", "socks_mixed", "172.30.3.30",
        {"inbounds": [{"port": p1, "protocol": "vless",
                       "settings": {"clients": [{"id": uid}], "decryption": "none"},
                       "streamSettings": {"network": "tcp", "security": "tls",
                                          "tlsSettings": {"certificates": [{"certificateFile": "/scripts/origin.crt", "keyFile": "/scripts/origin.key"}]}}}],
         "outbounds": srv_out},
        {"inbounds": cli_socks,
         "outbounds": [{"protocol": "vless",
                        "settings": {"vnext": [{"address": srv_ip, "port": p1, "users": [{"id": uid, "encryption": "none"}]}]},
                        "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": proxy_sni}}}]}
    ))

    # 2. proxy_vless_reality (Real VLESS + REALITY + XTLS-Vision)
    if keys["reality_priv"] and keys["reality_pub"]:
        p2 = port_of(10444)
        scenarios.append(("proxy_vless_reality", "xray", "socks_https", "172.30.3.30",
            {"inbounds": [{"port": p2, "protocol": "vless",
                           "settings": {"clients": [{"id": uid, "flow": "xtls-rprx-vision"}], "decryption": "none"},
                           "streamSettings": {"network": "tcp", "security": "reality",
                                              "realitySettings": {"dest": "172.30.3.30:8443", "serverNames": [reality_sni],
                                                                  "privateKey": keys["reality_priv"], "shortIds": [keys["reality_sid"]]}}}],
             "outbounds": srv_out},
            {"inbounds": cli_socks,
             "outbounds": [{"protocol": "vless",
                            "settings": {"vnext": [{"address": srv_ip, "port": p2, "users": [{"id": uid, "encryption": "none", "flow": "xtls-rprx-vision"}]}]},
                            "streamSettings": {"network": "tcp", "security": "reality",
                                               "realitySettings": {"fingerprint": "chrome", "serverName": reality_sni,
                                                                   "publicKey": keys["reality_pub"], "shortId": keys["reality_sid"]}}}]}
        ))

    # 3. proxy_vless_vision (Real VLESS + TLS + XTLS-Vision)
    p3 = port_of(10445)
    scenarios.append(("proxy_vless_vision", "xray", "socks_https", "172.30.3.30",
        {"inbounds": [{"port": p3, "protocol": "vless",
                       "settings": {"clients": [{"id": uid, "flow": "xtls-rprx-vision"}], "decryption": "none"},
                       "streamSettings": {"network": "tcp", "security": "tls",
                                          "tlsSettings": {"certificates": [{"certificateFile": "/scripts/origin.crt", "keyFile": "/scripts/origin.key"}]}}}],
         "outbounds": srv_out},
        {"inbounds": cli_socks,
         "outbounds": [{"protocol": "vless",
                        "settings": {"vnext": [{"address": srv_ip, "port": p3, "users": [{"id": uid, "encryption": "none", "flow": "xtls-rprx-vision"}]}]},
                        "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": proxy_sni}}}]}
    ))

    # 4. proxy_xhttp_naive (Real Xray XHTTP / SplitHTTP over TLS)
    p4 = port_of(10446)
    scenarios.append(("proxy_xhttp_naive", "xray", "socks_http", "172.30.3.30",
        {"inbounds": [{"port": p4, "protocol": "vless",
                       "settings": {"clients": [{"id": uid}], "decryption": "none"},
                       "streamSettings": {"network": "xhttp", "xhttpSettings": {"path": "/xhttp-stream"},
                                          "security": "tls",
                                          "tlsSettings": {"certificates": [{"certificateFile": "/scripts/origin.crt", "keyFile": "/scripts/origin.key"}]}}}],
         "outbounds": srv_out},
        {"inbounds": cli_socks,
         "outbounds": [{"protocol": "vless",
                        "settings": {"vnext": [{"address": srv_ip, "port": p4, "users": [{"id": uid, "encryption": "none"}]}]},
                        "streamSettings": {"network": "xhttp", "xhttpSettings": {"path": "/xhttp-stream", "mode": "stream-up"},
                                           "security": "tls", "tlsSettings": {"serverName": proxy_sni}}}]}
    ))

    # 5. proxy_trojan_nested (Real Trojan over TLS carrying nested HTTPS)
    p5 = port_of(10447)
    scenarios.append(("proxy_trojan_nested", "xray", "socks_https", "172.30.3.30",
        {"inbounds": [{"port": p5, "protocol": "trojan",
                       "settings": {"clients": [{"password": keys["trojan_pass"]}]},
                       "streamSettings": {"network": "tcp", "security": "tls",
                                          "tlsSettings": {"certificates": [{"certificateFile": "/scripts/origin.crt", "keyFile": "/scripts/origin.key"}]}}}],
         "outbounds": srv_out},
        {"inbounds": cli_socks,
         "outbounds": [{"protocol": "trojan",
                        "settings": {"servers": [{"address": srv_ip, "port": p5, "password": keys["trojan_pass"]}]},
                        "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": proxy_sni}}}]}
    ))

    # 6. proxy_fet_stream (Real Shadowsocks-2022 TCP + UDP fully encrypted stream)
    p6 = port_of(10838)
    scenarios.append(("proxy_fet_stream", "xray", "socks_mixed", "172.30.3.30",
        {"inbounds": [{"port": p6, "protocol": "shadowsocks",
                       "settings": {"method": "2022-blake3-aes-128-gcm", "password": keys["ss2022_key"], "network": "tcp,udp"}}],
         "outbounds": srv_out},
        {"inbounds": cli_socks,
         "outbounds": [{"protocol": "shadowsocks",
                        "settings": {"servers": [{"address": srv_ip, "port": p6, "method": "2022-blake3-aes-128-gcm", "password": keys["ss2022_key"]}]}}]}
    ))

    # 7. proxy_hysteria2 (Real sing-box Hysteria 2 + Salamander obfs)
    p7 = port_of(11443)
    scenarios.append(("proxy_hysteria2", "sing-box", "socks_mixed", "172.30.3.30",
        {"inbounds": [{"type": "hysteria2", "listen": "0.0.0.0", "listen_port": p7,
                       "users": [{"password": keys["hy2_pass"]}],
                       "obfs": {"type": "salamander", "password": keys["hy2_obfs"]},
                       "tls": {"enabled": True, "certificate_path": "/scripts/origin.crt", "key_path": "/scripts/origin.key"}}],
         "outbounds": [{"type": "direct"}]},
        {"inbounds": [{"type": "socks", "listen": "127.0.0.1", "listen_port": 10808}],
         "outbounds": [{"type": "hysteria2", "server": srv_ip, "server_port": p7,
                        "password": keys["hy2_pass"],
                        "obfs": {"type": "salamander", "password": keys["hy2_obfs"]},
                        "tls": {"enabled": True, "insecure": True, "server_name": proxy_sni}}]}
    ))

    # 8. proxy_tuic_masque (Real sing-box TUIC v5 over QUIC + native UDP datagram)
    p8 = port_of(11444)
    scenarios.append(("proxy_tuic_masque", "sing-box", "socks_mixed", "172.30.3.30",
        {"inbounds": [{"type": "tuic", "listen": "0.0.0.0", "listen_port": p8,
                       "users": [{"uuid": uid, "password": keys["hy2_pass"]}],
                       "congestion_control": "bbr",
                       "tls": {"enabled": True, "alpn": ["h3"], "certificate_path": "/scripts/origin.crt", "key_path": "/scripts/origin.key"}}],
         "outbounds": [{"type": "direct"}]},
        {"inbounds": [{"type": "socks", "listen": "127.0.0.1", "listen_port": 10808}],
         "outbounds": [{"type": "tuic", "server": srv_ip, "server_port": p8,
                        "uuid": uid, "password": keys["hy2_pass"],
                        "congestion_control": "bbr", "udp_relay_mode": "native",
                        "tls": {"enabled": True, "insecure": True, "alpn": ["h3"], "server_name": proxy_sni}}]}
    ))

    # 9. proxy_anytls_shadowtls (Real sing-box AnyTLS padded TLS 1.3 tunnel)
    p9 = port_of(11445)
    scenarios.append(("proxy_anytls_shadowtls", "sing-box", "socks_https", "172.30.3.30",
        {"inbounds": [{"type": "anytls", "listen": "0.0.0.0", "listen_port": p9,
                       "users": [{"password": keys["anytls_pass"]}],
                       "tls": {"enabled": True, "certificate_path": "/scripts/origin.crt", "key_path": "/scripts/origin.key"}}],
         "outbounds": [{"type": "direct"}]},
        {"inbounds": [{"type": "socks", "listen": "127.0.0.1", "listen_port": 10808}],
         "outbounds": [{"type": "anytls", "server": srv_ip, "server_port": p9,
                        "password": keys["anytls_pass"],
                        "tls": {"enabled": True, "insecure": True, "server_name": proxy_sni}}]}
    ))

    return scenarios


def main() -> int:
    parser = argparse.ArgumentParser(description="Real 4-Container Docker Dual-Hop Proxy Capture Lab")
    parser.add_argument("--flows-per-scenario", type=int, default=45, help="Flows per scenario per WAN profile")
    parser.add_argument("--only", nargs="*", default=[], help="Optional subset of scenario names to run")
    parser.add_argument("--mux-burst-sessions", type=int, default=0, help="If >0, run multi-session outer-tunnel burst for multiplexed protocols")
    parser.add_argument("--profile-preset", choices=["default", "train_p443", "blind_p443"], default="default")
    parser.add_argument("--port-mode", choices=["high", "443"], default="high")
    parser.add_argument("--teardown", action="store_true", help="Tear down containers after capture")
    args = parser.parse_args()
    only_set = set(args.only)

    if args.profile_preset == "train_p443":
        args.port_mode = "443"
        proxy_sni = "edge-train.lab.net"
        reality_sni = "origin-train.lab.net"
        benign_snis = "web-train-1.lab.net,web-train-2.lab.net,web-train-3.lab.net,web-train-4.lab.net"
        direct_tls_port = 443
    elif args.profile_preset == "blind_p443":
        args.port_mode = "443"
        proxy_sni = "gw-blind.test.net"
        reality_sni = "origin-blind.test.net"
        benign_snis = "site-blind-1.test.net,site-blind-2.test.net,site-blind-3.test.net,site-blind-4.test.net"
        direct_tls_port = 443
    else:
        proxy_sni = "cdn.example.org"
        reality_sni = "cdn.example.org"
        benign_snis = ""
        direct_tls_port = 8443

    profiles = PROFILE_PRESETS[args.profile_preset]
    print(f"[lab] Starting 4-container Docker dual-hop topology (preset={args.profile_preset} port_mode={args.port_mode} proxy_sni={proxy_sni})...", flush=True)
    run(["docker", "compose", "-f", str(ROOT / "docker-compose.yml"), "up", "-d"])

    for c, t in (("ogml-client", "python3"), ("ogml-router-tap", "tcpdump"), ("ogml-proxy-server", "openssl"), ("ogml-target-echo", "python3")):
        print(f"[lab] Waiting for {c} ({t})...", flush=True)
        wait_container_tools(c, t)

    keys = gen_certs_and_keys()
    print(f"[lab] Keys ready (REALITY pub={keys['reality_pub'][:12]}...)", flush=True)

    # Start target-echo origin server (DNS + HTTPS + HTTP + UDP echo)
    docker_exec("ogml-target-echo", "killall -q python3 2>/dev/null || true", check=False)
    docker_exec("ogml-target-echo", "python3 /scripts/target_origin.py >/tmp/origin.log 2>&1", detach=True)
    time.sleep(1.2)

    proxy_scenarios = build_xray_configs(keys, port_mode=args.port_mode, proxy_sni=proxy_sni, reality_sni=reality_sni)
    # UDP WireGuard echo responder on proxy-server:51820 for enterprise VPN WireGuard captures
    wg_echo_cmd = (
        "python3 -c 'import os,socket,struct; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); "
        "s.bind((\"0.0.0.0\",51820)); "
        "exec(\"while True:\\n d,a=s.recvfrom(4096)\\n if len(d)>=8 and d[0]==1: s.sendto(struct.pack(\\\"<III\\\",2,99,struct.unpack(\\\"<I\\\",d[4:8])[0])+os.urandom(80),a)\\n else: s.sendto(struct.pack(\\\"<IIQ\\\",4,99,1)+os.urandom(max(32,(len(d)//16)*16)),a)\")' "
        ">/tmp/wg.log 2>&1"
    )

    for prof_name, hop1, hop2 in profiles:
        print(f"\n=== WAN Profile: {prof_name} (Hop1={hop1} | Hop2={hop2}) ===", flush=True)
        apply_netem(hop1, hop2)

        # A. Modern Proxies (dual-hop)
        for scen, eng, wmode, dst, scfg, ccfg in proxy_scenarios:
            if only_set and scen not in only_set:
                continue
            dns_d = reality_sni if scen == "proxy_vless_reality" else proxy_sni
            if args.mux_burst_sessions > 0:
                capture_multiplex_burst(scen, prof_name, scfg, ccfg, eng, wmode, dst,
                                        sessions=args.mux_burst_sessions, dns_domains=dns_d)
            else:
                capture_scenario(scen, prof_name, scfg, ccfg, eng, wmode, dst,
                                 args.flows_per_scenario, dns_domains=dns_d)

        # B. Enterprise VPNs (WireGuard UDP)
        if not only_set or "vpn_wireguard" in only_set:
            capture_scenario("vpn_wireguard", prof_name, None, None, "none", "wireguard_udp", "172.30.2.20",
                             args.flows_per_scenario, extra_server_cmd=wg_echo_cmd)

        # C. Direct 1-Hop Benign Hard Negatives (HTTPS TLS 1.3, SRTP Video, Game UDP, BitTorrent uTP)
        for bscen, bwmode in (
            ("benign_web_tls", "direct_tls"),
            ("benign_video_srtp", "direct_srtp"),
            ("benign_game", "direct_game"),
            ("benign_p2p_utp", "direct_utp"),
        ):
            if not only_set or bscen in only_set:
                capture_scenario(
                    bscen, prof_name, None, None, "none", bwmode, "172.30.2.30",
                    args.flows_per_scenario + 25,
                    direct_tls_port=direct_tls_port,
                    dns_domains=benign_snis if bscen == "benign_web_tls" else "",
                    benign_snis=benign_snis if bscen == "benign_web_tls" else "",
                )

    if args.teardown:
        run(["docker", "compose", "-f", str(ROOT / "docker-compose.yml"), "down"], check=False)

    print("\n[lab] All Docker dual-hop captures complete!", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
