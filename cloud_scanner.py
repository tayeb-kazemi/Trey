#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
================================================================================
Trey Cloud Engine — Automated 24/7 Xray Verification & Smart Profile Builder
Designed & Engineered by TAYEB
================================================================================
این اسکریپت به صورت خودکار داخل سرورهای GitHub Actions اجرا می‌شود:
1. هسته رسمی Xray لینوکس را دریافت و اجرا می‌کند.
2. هزاران سرور زنده را از ۱۲ منبع دریافت، پارس و با تونل واقعی Xray تست سرعت و پینگ می‌کند.
3. فایل‌های آنلاین سایت و اشتراک هوشمند موبایل (Hiddify / v2rayNG / V2Box) را تولید می‌کند.
"""

import base64
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import time
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone, timedelta
from urllib.parse import parse_qs, quote, unquote, urlencode, urlparse, urlunparse

APP_NAME = "Trey"
OUT_DIR = os.path.dirname(os.path.abspath(__file__))
GLOBAL_SSL_CTX = ssl.create_default_context()

ISP_PROFILES = {
    "tci": {
        "title": "مخابرات",
        "frag_length": "10-30",
        "frag_interval": "10-20",
        "frag_packets": "tlshello",
        "prefer_nets": {"xhttp": 16, "grpc": 10, "tcp": 12, "ws": 4},
        "prefer_ports": {443, 2053, 8443},
    },
    "mci": {
        "title": "همراه اول",
        "frag_length": "5-15",
        "frag_interval": "5-12",
        "frag_packets": "tlshello",
        "prefer_nets": {"tcp": 16, "xhttp": 14, "grpc": 12, "ws": 6},
        "prefer_ports": {443, 8443, 2053, 2083},
    },
    "irancell": {
        "title": "ایرانسل",
        "frag_length": "20-50",
        "frag_interval": "5-15",
        "frag_packets": "tlshello",
        "prefer_nets": {"xhttp": 15, "ws": 13, "tcp": 14, "grpc": 10},
        "prefer_ports": {443, 8443, 2053, 2083, 2087, 2096},
    },
}

DEFAULT_SOURCES = [
    ("ShatakVPN", "ConfigForge-V2Ray", "main", "configs/ir/light.txt"),
    ("ShatakVPN", "ConfigForge-V2Ray", "main", "configs/ir/vless.txt"),
    ("hamedcode", "port-based-v2ray-configs", "main", "sub/top100.txt"),
    ("hamedcode", "port-based-v2ray-configs", "main", "detailed/vless/443.txt"),
    ("hamedcode", "port-based-v2ray-configs", "main", "detailed/trojan/443.txt"),
    ("MatinGhanbari", "v2ray-configs", "main", "subscriptions/filtered/subs/vless.txt"),
    ("MatinGhanbari", "v2ray-configs", "main", "subscriptions/filtered/subs/trojan.txt"),
    ("Alirewa", "V2ray-Configs", "main", "sub1.txt"),
    ("Alirewa", "V2ray-Configs", "main", "sub2.txt"),
    ("F0rc3Run", "F0rc3Run", "main", "Best-Results/proxies.txt"),
    ("Epodonios", "v2ray-configs", "main", "Splitted-By-Protocol/vless.txt"),
    ("barry-far", "V2ray-Configs", "main", "Splitted-By-Protocol/vless.txt"),
]

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
PBK_RE = re.compile(r"^[A-Za-z0-9\-_+=]{40,}$")
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
QUIC_NETWORKS = {"quic", "kcp", "mkcp"}
ENTERPRISE_SNI_RE = re.compile(
    r"(microsoft|apple|yahoo|icloud|samsung|gstatic|google|mozilla|speedtest|"
    r"amd|nvidia|intel|oracle|aws|amazon|digicert|bing|github|debian|ubuntu|cloudflare)",
    re.I,
)
PRIVATE_IP_RE = re.compile(
    r"^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|0\.0\.0\.0|localhost|::1)"
)


def decode_b64(text):
    try:
        cleaned = re.sub(r"\s+", "", text.strip()).replace("-", "+").replace("_", "/")
        cleaned += "=" * (-len(cleaned) % 4)
        return base64.b64decode(cleaned).decode("utf-8", errors="ignore")
    except Exception:
        return ""


def encode_b64(text):
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def ensure_xray_binary():
    found = shutil.which("xray")
    if found:
        return found
    local_bin = os.path.join(tempfile.gettempdir(), "trey_xray", "xray")
    if os.path.isfile(local_bin):
        return local_bin

    os.makedirs(os.path.dirname(local_bin), exist_ok=True)
    zip_path = os.path.join(tempfile.gettempdir(), "xray_linux.zip")
    url = "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-64.zip"
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=45) as resp, open(zip_path, "wb") as f:
        shutil.copyfileobj(resp, f)
    with zipfile.ZipFile(zip_path, "r") as zf:
        zf.extractall(os.path.dirname(local_bin))
    os.chmod(local_bin, 0o755)
    return local_bin


def sanitize_alpn(network, raw_alpn):
    items = [x.strip().lower() for x in (raw_alpn or "").split(",") if x.strip()]
    items = [x for x in items if x != "h3" and not x.startswith("h3-") and x != "quic"]
    if network == "grpc":
        return ["h2"]
    if network in ("ws", "httpupgrade"):
        return ["http/1.1"]
    if network == "xhttp":
        return ["h2", "http/1.1"]
    return items if items else ["http/1.1"]


def normalize_fingerprint(fp):
    clean = (fp or "").strip().lower()
    return clean if clean in ("chrome", "firefox", "edge", "safari", "ios") else "chrome"


def sanitize_reality_sid(sid):
    s = (sid or "").strip()
    if not s:
        return ""
    if not HEX_RE.match(s) or len(s) > 16 or (len(s) % 2 != 0):
        return None
    return s


def score_anti_dpi_priority(cfg):
    score = 22
    label = cfg["protocol"].upper()
    if cfg["protocol"] == "vless" and cfg["security"] == "reality":
        score += 54
        if cfg["network"] == "xhttp":
            label = "Reality XHTTP"
        elif "vision" in cfg["flow"].lower() and cfg["network"] == "tcp":
            score += 10
            label = "Reality Vision"
        elif cfg["network"] == "grpc":
            label = "Reality gRPC"
        else:
            label = "Reality"
        if ENTERPRISE_SNI_RE.search(cfg["sni"]):
            score += 8
    elif cfg["network"] == "xhttp":
        score += 46
        label = "XHTTP TLS"
    elif cfg["protocol"] in ("vless", "trojan") and cfg["security"] == "tls":
        score += 34
        label = f"{cfg['protocol'].upper()} {cfg['network'].upper()}"
    elif cfg["protocol"] == "vmess":
        score += 22
        label = "VMess TLS"

    if cfg["port"] == 443:
        score += 10
    elif cfg["port"] in {8443, 2053, 2083, 2087, 2096}:
        score += 6
    return min(100, score), label


def parse_config_uri(uri):
    try:
        uri = uri.strip()
        if len(uri) < 20:
            return None

        if uri.startswith(("vless://", "trojan://")):
            proto = "vless" if uri.startswith("vless://") else "trojan"
            body = uri[len(proto) + 3:]
            if "#" in body:
                body, _ = body.split("#", 1)
            query_str = ""
            if "?" in body:
                body, query_str = body.split("?", 1)
            if "@" not in body:
                return None

            raw_user, host_port = body.rsplit("@", 1)
            user_id = unquote(raw_user).strip()
            parsed_hp = urlparse("http://" + host_port)
            address = (parsed_hp.hostname or "").strip().lower()
            port = int(parsed_hp.port or 443)

            if not address or len(address) < 4 or PRIVATE_IP_RE.match(address):
                return None
            if address.endswith(("t.me", "telegram.me", "example.com", "test.com", ".ir")):
                return None
            if proto == "vless" and not UUID_RE.match(user_id):
                return None
            if proto == "trojan" and len(user_id) < 4:
                return None
            if port < 1 or port > 65535:
                return None

            q = parse_qs(query_str, keep_blank_values=True)
            pbk = (q.get("pbk", [""])[0]).strip()
            sec = "reality" if pbk else (q.get("security", ["tls" if proto == "trojan" else "none"])[0]).lower().strip()
            net = (q.get("type") or q.get("net") or ["tcp"])[0].lower().strip()
            if net == "splithttp":
                net = "xhttp"
            if net == "raw":
                net = "tcp"
            if net in QUIC_NETWORKS or sec == "none":
                return None

            sni = (q.get("sni") or q.get("peer") or q.get("host") or [address])[0].strip()
            http_host = (q.get("host", [""])[0]).strip() or sni or address
            fp = normalize_fingerprint((q.get("fp", [""])[0]))
            sid_raw = (q.get("sid", [""])[0]).strip()
            spx = (q.get("spx", ["/"])[0]).strip() or "/"
            flow = (q.get("flow", [""])[0]).strip() if net == "tcp" else ""
            path = (q.get("path") or q.get("serviceName") or [""])[0]
            mode = (q.get("mode", [""])[0]).strip()
            extra_raw = (q.get("extra", [""])[0]).strip()
            alpn_raw = (q.get("alpn", [""])[0]).strip()
            encryption = (q.get("encryption", ["none"])[0]).strip() or "none"

            sid = ""
            if sec == "reality":
                if not PBK_RE.match(pbk) or "." not in sni:
                    return None
                sid = sanitize_reality_sid(sid_raw)
                if sid is None:
                    return None
            elif sec != "tls":
                return None

            extra_obj = None
            if extra_raw and net == "xhttp":
                try:
                    extra_obj = json.loads(unquote(extra_raw))
                except Exception:
                    extra_obj = None

            uid = f"{proto}|{address}|{port}|{user_id[:24]}|{net}|{sec}|{sni[:24]}"
            cfg = {
                "uid": uid, "protocol": proto, "address": address, "port": port, "id": user_id,
                "network": net, "security": sec, "sni": sni, "host": http_host, "fp": fp,
                "pbk": pbk, "sid": sid, "spx": spx, "flow": flow, "path": path, "mode": mode,
                "extra_raw": extra_raw if extra_obj is not None else "", "extra_obj": extra_obj,
                "alpn": sanitize_alpn(net, alpn_raw), "encryption": encryption, "aid": 0, "scy": "auto",
            }
            cfg["priority_score"], cfg["anti_dpi_label"] = score_anti_dpi_priority(cfg)
            return cfg

        elif uri.startswith("vmess://"):
            raw_json = decode_b64(uri[8:])
            if not raw_json:
                return None
            data = json.loads(raw_json)
            address = str(data.get("add", "")).strip().lower()
            user_id = str(data.get("id", "")).strip()
            if not address or len(address) < 4 or PRIVATE_IP_RE.match(address) or not UUID_RE.match(user_id):
                return None
            net = str(data.get("net", "tcp")).lower().strip()
            if net == "splithttp":
                net = "xhttp"
            if net == "raw":
                net = "tcp"
            if net in QUIC_NETWORKS or str(data.get("tls", "")).lower().strip() != "tls":
                return None
            port = int(data.get("port", 443))
            if port < 1 or port > 65535:
                return None
            http_host = str(data.get("host", "")).strip()
            sni = str(data.get("sni", "")).strip() or http_host or address
            fp = normalize_fingerprint(str(data.get("fp", "")))
            uid = f"vmess|{address}|{port}|{user_id[:24]}|{net}|tls|{sni[:24]}"
            cfg = {
                "uid": uid, "protocol": "vmess", "address": address, "port": port, "id": user_id,
                "network": net, "security": "tls", "sni": sni, "host": http_host or sni or address,
                "fp": fp, "pbk": "", "sid": "", "spx": "/", "flow": "", "path": str(data.get("path", "")).strip() or "/",
                "mode": "", "extra_raw": "", "extra_obj": None,
                "alpn": sanitize_alpn(net, str(data.get("alpn", ""))), "encryption": "none",
                "aid": int(data.get("aid", 0) or 0), "scy": str(data.get("scy", "auto") or "auto").strip(),
            }
            cfg["priority_score"], cfg["anti_dpi_label"] = score_anti_dpi_priority(cfg)
            return cfg
    except Exception:
        return None
    return None


def build_xray_test_config(parsed, local_port):
    net = parsed["network"] if parsed["network"] in ("tcp", "ws", "grpc", "xhttp", "httpupgrade") else "tcp"
    sec = parsed["security"]
    fp = normalize_fingerprint(parsed["fp"])

    stream = {"network": net, "security": sec, "sockopt": {"tcpNoDelay": True}}
    if sec == "reality":
        stream["realitySettings"] = {
            "serverName": parsed["sni"], "fingerprint": fp,
            "publicKey": parsed["pbk"], "shortId": parsed["sid"], "spiderX": parsed["spx"] or "/",
        }
    else:
        stream["tlsSettings"] = {"serverName": parsed["sni"], "fingerprint": fp, "alpn": parsed["alpn"]}

    if net == "ws":
        stream["wsSettings"] = {"path": parsed["path"] or "/", "headers": {"Host": parsed["host"]}}
    elif net == "grpc":
        grpc_obj = {"serviceName": (parsed["path"] or "").lstrip("/")}
        if parsed["mode"] == "multi":
            grpc_obj["multiMode"] = True
        stream["grpcSettings"] = grpc_obj
    elif net == "xhttp":
        xhttp_obj = {"path": parsed["path"] or "/", "host": parsed["host"]}
        if parsed["mode"]:
            xhttp_obj["mode"] = parsed["mode"]
        if parsed.get("extra_obj"):
            xhttp_obj["extra"] = parsed["extra_obj"]
        stream["xhttpSettings"] = xhttp_obj
    elif net == "httpupgrade":
        stream["httpupgradeSettings"] = {"path": parsed["path"] or "/", "host": parsed["host"]}

    proto = parsed["protocol"]
    if proto == "vless":
        user_obj = {"id": parsed["id"], "encryption": parsed["encryption"] or "none"}
        if parsed["flow"] and net == "tcp":
            user_obj["flow"] = parsed["flow"]
        outbound = {"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{"address": parsed["address"], "port": parsed["port"], "users": [user_obj]}]}, "streamSettings": stream}
    elif proto == "trojan":
        outbound = {"tag": "proxy", "protocol": "trojan", "settings": {"servers": [{"address": parsed["address"], "port": parsed["port"], "password": parsed["id"]}]}, "streamSettings": stream}
    else:
        outbound = {"tag": "proxy", "protocol": "vmess", "settings": {"vnext": [{"address": parsed["address"], "port": parsed["port"], "users": [{"id": parsed["id"], "alterId": parsed["aid"], "security": parsed["scy"]}]}]}, "streamSettings": stream}

    return {
        "log": {"loglevel": "error"},
        "inbounds": [{"tag": "socks-in", "listen": "127.0.0.1", "port": local_port, "protocol": "socks", "settings": {"auth": "noauth"}}],
        "outbounds": [outbound],
    }


def export_uri(parsed, display_name, for_ios=False, isp="tci"):
    prof = ISP_PROFILES.get(isp, ISP_PROFILES["tci"])
    fp = normalize_fingerprint(parsed["fp"])
    if parsed["protocol"] == "vmess":
        obj = {
            "v": "2", "ps": display_name, "add": parsed["address"], "port": str(parsed["port"]),
            "id": parsed["id"], "aid": str(parsed["aid"]), "scy": parsed["scy"], "net": parsed["network"],
            "type": "none", "host": parsed["host"], "path": parsed["path"] or "/", "tls": "tls",
            "sni": parsed["sni"], "alpn": ",".join(parsed["alpn"]), "fp": fp,
        }
        return "vmess://" + encode_b64(json.dumps(obj, ensure_ascii=False, separators=(",", ":")))

    proto = parsed["protocol"]
    q = {"type": parsed["network"], "security": parsed["security"]}
    if proto == "vless":
        q["encryption"] = parsed["encryption"] or "none"
        if parsed["flow"] and parsed["network"] == "tcp":
            q["flow"] = parsed["flow"]

    if parsed["network"] in ("ws", "xhttp", "httpupgrade"):
        q["path"] = parsed["path"] or "/"
        q["host"] = parsed["host"]
        if parsed["network"] == "xhttp":
            if parsed["mode"]:
                q["mode"] = parsed["mode"]
            if parsed.get("extra_raw"):
                q["extra"] = parsed["extra_raw"]
    elif parsed["network"] == "grpc":
        q["serviceName"] = (parsed["path"] or "").lstrip("/")
        if parsed["mode"] == "multi":
            q["mode"] = "multi"

    q["sni"] = parsed["sni"]
    q["fp"] = fp
    if parsed["security"] == "reality":
        q["pbk"] = parsed["pbk"]
        if parsed["sid"]:
            q["sid"] = parsed["sid"]
        q["spx"] = parsed["spx"] or "/"
    else:
        q["alpn"] = ",".join(parsed["alpn"])
        if not for_ios and parsed["network"] != "xhttp":
            q["fragment"] = f"{prof['frag_length']},{prof['frag_interval']},{prof['frag_packets']}"

    host_fmt = f"[{parsed['address']}]" if ":" in parsed["address"] else parsed["address"]
    netloc = f"{quote(parsed['id'], safe='')}@{host_fmt}:{parsed['port']}"
    return urlunparse((proto, netloc, "", "", urlencode(q), quote(display_name)))


def build_singbox_profile(servers, isp_key="tci"):
    prof = ISP_PROFILES.get(isp_key, ISP_PROFILES["tci"])
    # مرتب‌سازی اختصاصی بر اساس اولویت شبکه هر اپراتور ایران
    ordered = sorted(
        servers,
        key=lambda s: (-prof["prefer_nets"].get(s["parsed"]["network"], 0), s["rank_cost"])
    )

    outbounds = []
    tags = []
    for s in ordered:
        p = s["parsed"]
        if p["network"] == "xhttp":
            continue
        tag = s["name"]
        tls_obj = {
            "enabled": True,
            "server_name": p["sni"],
            "utls": {"enabled": True, "fingerprint": normalize_fingerprint(p["fp"])},
        }
        if p["security"] == "reality":
            tls_obj["reality"] = {"enabled": True, "public_key": p["pbk"], "short_id": p["sid"]}
        else:
            tls_obj["alpn"] = p["alpn"]

        node = {"tag": tag, "server": p["address"], "server_port": p["port"], "tls": tls_obj}
        if p["protocol"] == "vless":
            node["type"] = "vless"
            node["uuid"] = p["id"]
            if p["flow"] and p["network"] == "tcp":
                node["flow"] = p["flow"]
        elif p["protocol"] == "trojan":
            node["type"] = "trojan"
            node["password"] = p["id"]
        elif p["protocol"] == "vmess":
            node["type"] = "vmess"
            node["uuid"] = p["id"]
            node["security"] = p["scy"]
            node["alter_id"] = p["aid"]
        else:
            continue

        if p["network"] == "ws":
            node["transport"] = {"type": "ws", "path": p["path"] or "/", "headers": {"Host": p["host"]}}
        elif p["network"] == "grpc":
            node["transport"] = {"type": "grpc", "service_name": (p["path"] or "").lstrip("/")}
        elif p["network"] == "httpupgrade":
            node["transport"] = {"type": "httpupgrade", "path": p["path"] or "/", "host": p["host"]}

        outbounds.append(node)
        tags.append(tag)

    if not tags:
        return None

    return {
        "log": {"level": "warn"},
        "dns": {
            "servers": [
                {"tag": "remote-dns", "address": "https://1.1.1.1/dns-query", "detour": "⚡ اتصال خودکار Trey"},
                {"tag": "local-dns", "address": "8.8.8.8", "detour": "direct"},
            ],
            "rules": [{"domain_suffix": [".ir"], "server": "local-dns"}],
        },
        "inbounds": [
            {"type": "tun", "tag": "tun-in", "inet4_address": "172.19.0.1/30", "auto_route": True, "strict_route": True, "sniff": True}
        ],
        "outbounds": [
            {
                "type": "urltest",
                "tag": "⚡ اتصال خودکار Trey",
                "outbounds": tags,
                "url": "https://www.gstatic.com/generate_204",
                "interval": "2m",
                "tolerance": 50,
            },
            {
                "type": "selector",
                "tag": f"Trey ({prof['title']})",
                "outbounds": ["⚡ اتصال خودکار Trey"] + tags,
                "default": "⚡ اتصال خودکار Trey",
            },
        ] + outbounds + [
            {"type": "direct", "tag": "direct"},
            {"type": "block", "tag": "block"},
            {"type": "dns", "tag": "dns-out"},
        ],
        "route": {
            "auto_detect_interface": True,
            "final": f"Trey ({prof['title']})",
            "rules": [
                {"protocol": "dns", "outbound": "dns-out"},
                {"protocol": "quic", "outbound": "block"},
                {"domain_suffix": [".ir"], "outbound": "direct"},
                {"ip_is_private": True, "outbound": "direct"},
            ],
        },
    }


def get_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def fast_tcp_check(address, port, timeout=1.3):
    t0 = time.perf_counter()
    try:
        with socket.create_connection((address, port), timeout=timeout):
            return int((time.perf_counter() - t0) * 1000)
    except Exception:
        return None


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("EOF")
        buf.extend(chunk)
    return bytes(buf)


def socks5_https_probe(proxy_port, target_host, target_port, path, timeout=5.5, expect_status=204, min_body_bytes=0):
    sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
    try:
        sock.settimeout(timeout)
        sock.sendall(b"\x05\x01\x00")
        if recv_exact(sock, 2) != b"\x05\x00":
            return None
        host_bytes = target_host.encode("ascii")
        sock.sendall(b"\x05\x01\x00\x03" + bytes([len(host_bytes)]) + host_bytes + struct.pack("!H", target_port))
        hdr = recv_exact(sock, 4)
        if hdr[0] != 5 or hdr[1] != 0:
            return None
        atyp = hdr[3]
        if atyp == 1:
            recv_exact(sock, 6)
        elif atyp == 3:
            dlen = recv_exact(sock, 1)[0]
            recv_exact(sock, dlen + 2)
        elif atyp == 4:
            recv_exact(sock, 18)

        t_start = time.perf_counter()
        with GLOBAL_SSL_CTX.wrap_socket(sock, server_hostname=target_host) as tls_sock:
            tls_sock.settimeout(timeout)
            req = (
                f"GET {path} HTTP/1.1\r\nHost: {target_host}\r\n"
                f"User-Agent: Mozilla/5.0\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
            ).encode("ascii")
            tls_sock.sendall(req)

            raw_buf = bytearray()
            header_end = -1
            while header_end == -1 and len(raw_buf) < 8192:
                chunk = tls_sock.recv(4096)
                if not chunk:
                    break
                raw_buf.extend(chunk)
                header_end = raw_buf.find(b"\r\n\r\n")
            if header_end == -1:
                return None

            first_line = bytes(raw_buf[:raw_buf.find(b"\r\n")]).decode("latin1", errors="ignore")
            ttfb_ms = max(1, int((time.perf_counter() - t_start) * 1000))
            if f" {expect_status} " not in first_line and not first_line.endswith(f" {expect_status}"):
                return None
            if min_body_bytes <= 0:
                return {"ms": ttfb_ms, "kbps": 0.0}

            t_dl = time.perf_counter()
            body_received = len(raw_buf) - (header_end + 4)
            while body_received < min_body_bytes and (time.perf_counter() - t_dl) < 6.5:
                chunk = tls_sock.recv(16384)
                if not chunk:
                    break
                body_received += len(chunk)
            if body_received < min_body_bytes:
                return None
            kbps = round((body_received / 1024.0) / max(0.05, time.perf_counter() - t_dl), 1)
            return {"ms": ttfb_ms, "kbps": kbps}
    except Exception:
        return None
    finally:
        try:
            sock.close()
        except Exception:
            pass


def verify_with_xray(parsed, xray_bin):
    port = get_free_port()
    cfg = build_xray_test_config(parsed, port)
    fd, tmp_path = tempfile.mkstemp(prefix="trey_cloud_", suffix=".json")
    proc = None
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(cfg, f)
        proc = subprocess.Popen([xray_bin, "run", "-c", tmp_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        deadline = time.perf_counter() + 2.2
        ready = False
        while time.perf_counter() < deadline:
            if proc.poll() is not None:
                return None
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                    ready = True
                    break
            except OSError:
                time.sleep(0.04)
        if not ready:
            return None

        ping_res = socks5_https_probe(port, "www.gstatic.com", 443, "/generate_204", timeout=4.0, expect_status=204)
        if not ping_res or ping_res["ms"] > 1800:
            return None

        stream_res = socks5_https_probe(
            port, "cdn.jsdelivr.net", 443, "/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css",
            timeout=6.5, expect_status=200, min_body_bytes=160000
        )
        if not stream_res or stream_res["kbps"] < 120.0:
            return None

        rank_cost = ping_res["ms"] - min(600, int(stream_res["kbps"] * 0.4)) - int(parsed["priority_score"] * 2.5)
        return {
            "parsed": parsed,
            "avg_ms": ping_res["ms"],
            "speed_kbps": stream_res["kbps"],
            "rank_cost": rank_cost,
        }
    except Exception:
        return None
    finally:
        if proc:
            try:
                proc.terminate()
                proc.wait(timeout=1.0)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except Exception:
                pass


def fetch_source(repo_tuple):
    u, r, b, p = repo_tuple
    urls = [
        f"https://raw.githubusercontent.com/{u}/{r}/{b}/{p}",
        f"https://cdn.jsdelivr.net/gh/{u}/{r}@{b}/{p}",
    ]
    for url in urls:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                if resp.status == 200:
                    txt = resp.read().decode("utf-8", errors="ignore").strip()
                    if "://" not in txt and len(txt) > 20:
                        dec = decode_b64(txt)
                        if "://" in dec:
                            txt = dec
                    return [ln.strip() for ln in txt.splitlines() if ln.strip().startswith(("vless://", "trojan://", "vmess://"))]
        except Exception:
            continue
    return []


def main():
    print("[*] Starting Trey Cloud Engine...")
    xray_bin = ensure_xray_binary()
    print(f"[+] Xray Binary Ready: {xray_bin}")

    raw_uris = []
    with ThreadPoolExecutor(max_workers=6) as ex:
        for res in ex.map(fetch_source, DEFAULT_SOURCES):
            raw_uris.extend(res)

    unique_map = {}
    for uri in raw_uris:
        p = parse_config_uri(uri)
        if p and p["uid"] not in unique_map:
            unique_map[p["uid"]] = p

    candidates = sorted(unique_map.values(), key=lambda c: c["priority_score"], reverse=True)
    dedup = []
    ip_cnt = {}
    for c in candidates:
        if ip_cnt.get(c["address"], 0) < 3:
            dedup.append(c)
            ip_cnt[c["address"]] = ip_cnt.get(c["address"], 0) + 1
        if len(dedup) >= 650:
            break

    print(f"[*] Checking TCP reachability on {len(dedup)} candidates...")
    tcp_alive = []
    with ThreadPoolExecutor(max_workers=45) as ex:
        futs = {ex.submit(fast_tcp_check, c["address"], c["port"], 1.3): c for c in dedup}
        for fut in as_completed(futs):
            ms = fut.result()
            if ms is not None:
                c = futs[fut]
                c["tcp_ms"] = ms
                tcp_alive.append(c)

    tcp_alive.sort(key=lambda c: (-c["priority_score"], c["tcp_ms"]))
    xray_pool = tcp_alive[:220]
    print(f"[*] Verifying {len(xray_pool)} servers through real Xray tunnels...")

    verified = []
    with ThreadPoolExecutor(max_workers=14) as ex:
        futs = [ex.submit(verify_with_xray, c, xray_bin) for c in xray_pool]
        for fut in as_completed(futs):
            r = fut.result()
            if r:
                verified.append(r)

    verified.sort(key=lambda x: x["rank_cost"])
    top_servers = verified[:45]
    print(f"[+] Verified {len(top_servers)} high-speed Anti-DPI servers.")

    if not top_servers:
        print("[!] No verified servers found in this round; keeping previous files.")
        return

    tehran_tz = timezone(timedelta(hours=3, minutes=30))
    now_str = datetime.now(tehran_tz).strftime("%H:%M")

    numbered = []
    uris_win = []
    uris_ios = []
    web_dto = []

    for idx, item in enumerate(top_servers, start=1):
        name = f"{APP_NAME} {idx:02d}"
        u_win = export_uri(item["parsed"], name, for_ios=False, isp="tci")
        u_ios = export_uri(item["parsed"], name, for_ios=True, isp="tci")
        entry = dict(item, index=idx, name=name, uri_win=u_win, uri_ios=u_ios)
        numbered.append(entry)
        uris_win.append(u_win)
        uris_ios.append(u_ios)
        web_dto.append({
            "index": idx,
            "name": name,
            "protocol": item["parsed"]["protocol"],
            "network": item["parsed"]["network"],
            "security": item["parsed"]["security"],
            "address": item["parsed"]["address"],
            "port": item["parsed"]["port"],
            "anti_dpi_label": item["parsed"]["anti_dpi_label"],
            "avg_ms": item["avg_ms"],
            "speed_kbps": item["speed_kbps"],
            "uri_win": u_win,
            "uri_ios": u_ios,
        })

    with open(os.path.join(OUT_DIR, "servers.json"), "w", encoding="utf-8") as f:
        json.dump({"app": APP_NAME, "updated_at": now_str, "count": len(web_dto), "servers": web_dto}, f, ensure_ascii=False, indent=2)

    with open(os.path.join(OUT_DIR, "sub.txt"), "w", encoding="utf-8") as f:
        f.write(encode_b64("\n".join(uris_win)))

    with open(os.path.join(OUT_DIR, "sub_ios.txt"), "w", encoding="utf-8") as f:
        f.write(encode_b64("\n".join(uris_ios)))

    for isp_key in ("tci", "mci", "irancell"):
        smart_cfg = build_singbox_profile(numbered, isp_key=isp_key)
        if smart_cfg:
            with open(os.path.join(OUT_DIR, f"smart_{isp_key}.json"), "w", encoding="utf-8") as f:
                json.dump(smart_cfg, f, ensure_ascii=False, indent=2)

    print("[+] Cloud files generated: servers.json, sub.txt, sub_ios.txt, smart_tci.json, smart_mci.json, smart_irancell.json")


if __name__ == "__main__":
    main()