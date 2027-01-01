#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
================================================================================
Trey Cloud Engine v7.0 — Dual-Core (Xray + Sing-box) Multi-Protocol Verifier
Designed & Engineered by TAYEB
================================================================================
معماری نسل ۷:
1. تست واقعی دوهسته‌ای: Xray-core برای (VLESS Reality/PQ/XHTTP, Trojan, SS-2022/AEAD, VMess)
   + هسته Sing-box برای پروتکل‌های QUIC ضد فیلتر (Hysteria2 و TUIC v5).
2. دریافت از ۲۴ مخزن به‌روز جهانی و فیدهای تست‌شده برای شبکه ایران + پشتیبانی از پل‌های داخلی (.ir).
3. حفظ ۱۰۰٪ پارامترهای اصلی کانفیگ‌ها (بدون حذف packetEncoding، extra، mode یا خراب کردن لینک).
4. خروجی ۱۰۰٪ بومی Hiddify v6 (#profile-title، #fragment، #keep-top) + خروجی ایزوله V2Box آیفون.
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
import tarfile
import tempfile
import time
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone, timedelta
from urllib.parse import parse_qs, quote, unquote, urlparse

APP_NAME = "Trey"
OUT_DIR = os.path.dirname(os.path.abspath(__file__))
GLOBAL_SSL_CTX = ssl.create_default_context()

ISP_PROFILES = {
    "tci": {
        "title": "مخابرات",
        "frag": "10-30,10-20,tlshello",
        "prefer_families": {"reality": 20, "xhttp": 18, "quic": 14, "ss": 12, "tls": 10},
    },
    "mci": {
        "title": "همراه اول",
        "frag": "5-15,5-12,tlshello",
        "prefer_families": {"reality": 22, "xhttp": 18, "tls": 12, "ss": 12, "quic": 10},
    },
    "irancell": {
        "title": "ایرانسل",
        "frag": "20-50,5-15,tlshello",
        "prefer_families": {"reality": 20, "quic": 19, "xhttp": 18, "tls": 14, "ss": 12},
    },
}

SOURCES = [
    ("morpheusadam", "v2ray-config", "main", "subs/bundles/verified-iran.txt", 28),
    ("morpheusadam", "v2ray-config", "main", "subs/bundles/top.txt", 22),
    ("morpheusadam", "v2ray-config", "main", "subs/bundles/verified.txt", 20),
    ("morpheusadam", "v2ray-config", "main", "subs/bundles/reality.txt", 16),
    ("morpheusadam", "v2ray-config", "main", "subs/bundles/hysteria2.txt", 18),
    ("morpheusadam", "v2ray-config", "main", "subs/bundles/tuic.txt", 18),
    ("morpheusadam", "v2ray-config", "main", "subs/bundles/shadowsocks.txt", 14),
    ("ShatakVPN", "ConfigForge-V2Ray", "main", "configs/ir/vless.txt", 20),
    ("ShatakVPN", "ConfigForge-V2Ray", "main", "configs/ir/trojan.txt", 18),
    ("ShatakVPN", "ConfigForge-V2Ray", "main", "configs/ir/ss.txt", 15),
    ("ShatakVPN", "ConfigForge-V2Ray", "main", "configs/ir/vmess.txt", 12),
    ("barry-far", "V2ray-config", "main", "Sub1.txt", 16),
    ("barry-far", "V2ray-config", "main", "Sub2.txt", 15),
    ("barry-far", "V2ray-config", "main", "Splitted-By-Protocol/vless.txt", 14),
    ("barry-far", "V2ray-config", "main", "Splitted-By-Protocol/trojan.txt", 13),
    ("barry-far", "V2ray-config", "main", "Splitted-By-Protocol/ss.txt", 12),
    ("MatinGhanbari", "v2ray-configs", "main", "subscriptions/filtered/subs/vless.txt", 15),
    ("MatinGhanbari", "v2ray-configs", "main", "subscriptions/filtered/subs/trojan.txt", 14),
    ("MatinGhanbari", "v2ray-configs", "main", "subscriptions/filtered/subs/hysteria2.txt", 16),
    ("MatinGhanbari", "v2ray-configs", "main", "subscriptions/filtered/subs/tuic.txt", 16),
    ("MatinGhanbari", "v2ray-configs", "main", "subscriptions/filtered/subs/ss.txt", 12),
    ("ebrasha", "free-v2ray-public-list", "main", "V2Ray-Config-By-EbraSha-All-Type.txt", 15),
    ("Epodonios", "v2ray-configs", "main", "Splitted-By-Protocol/vless.txt", 12),
    ("hamedcode", "port-based-v2ray-configs", "main", "sub/top100.txt", 14),
]

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
PBK_RE = re.compile(r"^[A-Za-z0-9\-_+=]{38,}$")
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
ENTERPRISE_SNI_RE = re.compile(
    r"(microsoft|apple|yahoo|icloud|samsung|gstatic|google|mozilla|speedtest|"
    r"amd|nvidia|intel|oracle|aws|amazon|digicert|bing|github|debian|ubuntu|cloudflare)",
    re.I,
)
PRIVATE_IP_RE = re.compile(
    r"^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|0\.0\.0\.0|localhost|::1)"
)
VALID_SS_CIPHERS = {
    "aes-128-gcm": None,
    "aes-256-gcm": None,
    "chacha20-poly1305": None,
    "chacha20-ietf-poly1305": None,
    "xchacha20-poly1305": None,
    "xchacha20-ietf-poly1305": None,
    "2022-blake3-aes-128-gcm": 16,
    "2022-blake3-aes-256-gcm": 32,
    "2022-blake3-chacha20-poly1305": 32,
}


def decode_b64(text):
    try:
        cleaned = re.sub(r"\s+", "", (text or "").strip()).replace("-", "+").replace("_", "/")
        pad = len(cleaned) % 4
        if pad == 1:
            return ""
        if pad > 1:
            cleaned += "=" * (4 - pad)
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


def ensure_singbox_binary():
    found = shutil.which("sing-box")
    if found:
        return found
    target_dir = os.path.join(tempfile.gettempdir(), "trey_singbox")
    local_bin = os.path.join(target_dir, "sing-box")
    if os.path.isfile(local_bin):
        return local_bin

    try:
        os.makedirs(target_dir, exist_ok=True)
        api_url = "https://api.github.com/repos/SagerNet/sing-box/releases/latest"
        req = urllib.request.Request(api_url, headers={"User-Agent": "Trey-Cloud-Scanner"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            rel = json.loads(resp.read().decode("utf-8", errors="ignore"))

        dl_url = ""
        for asset in rel.get("assets", []):
            name = asset.get("name", "")
            if "linux-amd64.tar.gz" in name and "musl" not in name:
                dl_url = asset.get("browser_download_url", "")
                break
        if not dl_url:
            return None

        tar_path = os.path.join(tempfile.gettempdir(), "singbox_linux.tar.gz")
        req_dl = urllib.request.Request(dl_url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req_dl, timeout=45) as resp, open(tar_path, "wb") as f:
            shutil.copyfileobj(resp, f)

        with tarfile.open(tar_path, "r:gz") as tf:
            for member in tf.getmembers():
                if member.isfile() and os.path.basename(member.name) == "sing-box":
                    with tf.extractfile(member) as src, open(local_bin, "wb") as dst:
                        shutil.copyfileobj(src, dst)
                    os.chmod(local_bin, 0o755)
                    return local_bin
    except Exception as e:
        print(f"[!] Sing-box optional setup skipped: {e}")
    return None


def strip_fragment_from_uri(raw_base):
    if "?" not in raw_base:
        return raw_base
    pre, query = raw_base.split("?", 1)
    kept = [kv for kv in query.split("&") if not kv.lower().startswith("fragment=")]
    return f"{pre}?{'&'.join(kept)}" if kept else pre


def subnet_prefix(address):
    m = re.match(r"^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}$", address)
    return m.group(1) if m else address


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
    return clean if clean in ("chrome", "firefox", "edge", "safari", "ios", "random") else "chrome"


def sanitize_reality_sid(sid):
    s = (sid or "").strip()
    if not s:
        return ""
    if not HEX_RE.match(s) or len(s) > 16 or (len(s) % 2 != 0):
        return None
    return s


def parse_config_uri(uri, iran_bonus=0):
    try:
        line = uri.strip()
        if len(line) < 16 or line.startswith("#"):
            return None
        if line.startswith("hy2://"):
            line = "hysteria2://" + line[6:]

        # 1. Hysteria2 & TUIC v5 (Sing-box)
        if line.startswith(("hysteria2://", "tuic://")):
            proto = "tuic" if line.startswith("tuic://") else "hysteria2"
            raw_base = strip_fragment_from_uri(line.split("#", 1)[0].strip())
            body = raw_base[len(proto) + 3:]
            query_str = ""
            if "?" in body:
                body, query_str = body.split("?", 1)
            if "@" not in body:
                return None

            raw_creds, host_port = body.rsplit("@", 1)
            parsed_hp = urlparse("http://" + host_port.rstrip("/"))
            address = (parsed_hp.hostname or "").strip().lower()
            port = int(parsed_hp.port or 443)
            if not address or PRIVATE_IP_RE.match(address) or address.endswith(("t.me", "example.com")):
                return None
            if port < 1 or port > 65535:
                return None

            q = parse_qs(query_str, keep_blank_values=True)
            sni = (q.get("sni") or q.get("peer") or [address])[0].strip()
            insecure = (q.get("insecure") or q.get("allowInsecure") or ["0"])[0].strip() in ("1", "true")

            if proto == "hysteria2":
                auth_pass = unquote(raw_creds).strip()
                if not auth_pass:
                    return None
                obfs = (q.get("obfs", [""])[0]).strip().lower()
                obfs_pass = (q.get("obfs-password", [""])[0]).strip()
                label = "Hysteria2 Obfs" if obfs == "salamander" else "Hysteria2 QUIC"
                score = min(100, 62 + iran_bonus + (8 if obfs == "salamander" else 0))
                return {
                    "uid": f"hy2|{address}|{port}|{auth_pass[:16]}",
                    "engine": "singbox",
                    "family": "quic",
                    "protocol": "hysteria2",
                    "address": address,
                    "port": port,
                    "id": auth_pass,
                    "network": "quic",
                    "security": "tls",
                    "sni": sni,
                    "insecure": insecure,
                    "obfs": obfs,
                    "obfs_password": obfs_pass,
                    "is_ir_bridge": address.endswith(".ir"),
                    "ios_compatible": True,
                    "priority_score": score,
                    "anti_dpi_label": label,
                    "raw_base": raw_base,
                }
            else:
                creds_decoded = unquote(raw_creds)
                if ":" not in creds_decoded:
                    return None
                tuic_uuid, tuic_pass = creds_decoded.split(":", 1)
                if not UUID_RE.match(tuic_uuid.strip()):
                    return None
                cc = (q.get("congestion_control", ["bbr"])[0]).strip().lower() or "bbr"
                udp_mode = (q.get("udp_relay_mode", ["native"])[0]).strip().lower() or "native"
                if udp_mode not in ("native", "quic"):
                    udp_mode = "native"
                alpn = [x.strip() for x in (q.get("alpn", ["h3"])[0]).split(",") if x.strip()] or ["h3"]
                return {
                    "uid": f"tuic|{address}|{port}|{tuic_uuid[:16]}",
                    "engine": "singbox",
                    "family": "quic",
                    "protocol": "tuic",
                    "address": address,
                    "port": port,
                    "id": tuic_uuid.strip(),
                    "password": tuic_pass.strip(),
                    "congestion_control": cc if cc in ("bbr", "cubic", "new_reno") else "bbr",
                    "udp_relay_mode": udp_mode,
                    "alpn": alpn,
                    "network": "quic",
                    "security": "tls",
                    "sni": sni,
                    "insecure": insecure,
                    "is_ir_bridge": address.endswith(".ir"),
                    "ios_compatible": True,
                    "priority_score": min(100, 62 + iran_bonus),
                    "anti_dpi_label": "TUIC v5 BBR",
                    "raw_base": raw_base,
                }

        # 2. Shadowsocks AEAD & SS-2022 (Xray)
        if line.startswith("ss://"):
            no_hash = line.split("#", 1)[0].strip()
            if "plugin=" in no_hash.lower():
                return None
            body = no_hash[5:].split("?", 1)[0]
            if "@" in body:
                raw_user, host_port = body.rsplit("@", 1)
                user_info = unquote(raw_user)
                if ":" not in user_info:
                    user_info = decode_b64(user_info)
            else:
                dec = decode_b64(unquote(body))
                if "@" not in dec:
                    return None
                user_info, host_port = dec.rsplit("@", 1)

            if ":" not in user_info:
                return None
            method, password = user_info.split(":", 1)
            method = method.strip().lower()
            password = password.strip()
            if method not in VALID_SS_CIPHERS or len(password) < 4:
                return None

            req_key_len = VALID_SS_CIPHERS[method]
            if req_key_len is not None:
                try:
                    for part in password.split(":"):
                        padded = part + "=" * (-len(part) % 4)
                        if len(base64.b64decode(padded)) != req_key_len:
                            return None
                except Exception:
                    return None

            parsed_hp = urlparse("http://" + host_port.rstrip("/"))
            address = (parsed_hp.hostname or "").strip().lower()
            port = int(parsed_hp.port or 0)
            if not address or PRIVATE_IP_RE.match(address) or port < 1 or port > 65535:
                return None

            b64_userinfo = base64.urlsafe_b64encode(f"{method}:{password}".encode("utf-8")).decode("ascii").rstrip("=")
            host_fmt = f"[{address}]" if ":" in address else address
            clean_ss_base = f"ss://{b64_userinfo}@{host_fmt}:{port}"
            is_2022 = method.startswith("2022-")
            is_ir = address.endswith(".ir")

            return {
                "uid": f"ss|{address}|{port}|{method}",
                "engine": "xray",
                "family": "ss",
                "protocol": "ss",
                "address": address,
                "port": port,
                "id": password,
                "scy": method,
                "network": "tcp",
                "security": "aead",
                "is_ir_bridge": is_ir,
                "ios_compatible": True,
                "priority_score": min(100, (56 if is_2022 else 46) + iran_bonus + (20 if is_ir else 0)),
                "anti_dpi_label": "SS-2022 AEAD" if is_2022 else "Shadowsocks AEAD",
                "raw_base": clean_ss_base,
            }

        # 3. VLESS & Trojan
        if line.startswith(("vless://", "trojan://")):
            proto = "vless" if line.startswith("vless://") else "trojan"
            raw_base = strip_fragment_from_uri(line.split("#", 1)[0].strip())
            body = raw_base[len(proto) + 3:]
            query_str = ""
            if "?" in body:
                body, query_str = body.split("?", 1)
            if "@" not in body:
                return None

            raw_user, host_port = body.rsplit("@", 1)
            user_id = unquote(raw_user).strip()
            parsed_hp = urlparse("http://" + host_port.rstrip("/"))
            address = (parsed_hp.hostname or "").strip().lower()
            port = int(parsed_hp.port or 443)

            if not address or len(address) < 4 or PRIVATE_IP_RE.match(address):
                return None
            if address.endswith(("t.me", "telegram.me", "example.com", "test.com")):
                return None
            if proto == "vless" and not UUID_RE.match(user_id):
                return None
            if proto == "trojan" and len(user_id) < 4:
                return None
            if port < 1 or port > 65535:
                return None

            q = parse_qs(query_str, keep_blank_values=True)
            pbk = (q.get("pbk", [""])[0]).strip()
            encryption = (q.get("encryption", ["none"])[0]).strip() or "none"
            is_pq_enc = encryption != "none" and len(encryption) > 16
            sec_raw = (q.get("security", ["tls" if proto == "trojan" else "none"])[0]).lower().strip()
            sec = "reality" if pbk else ("tls" if is_pq_enc and sec_raw == "none" else sec_raw)

            net = (q.get("type") or q.get("net") or ["tcp"])[0].lower().strip()
            if net == "splithttp":
                net = "xhttp"
            if net == "raw":
                net = "tcp"
            if net in ("quic", "kcp", "mkcp") or sec not in ("reality", "tls"):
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
            insecure = (q.get("allowInsecure") or q.get("insecure") or ["0"])[0].strip() in ("1", "true")

            sid = ""
            if sec == "reality":
                if not PBK_RE.match(pbk) or "." not in sni:
                    return None
                sid = sanitize_reality_sid(sid_raw)
                if sid is None:
                    return None

            extra_obj = None
            if extra_raw and net == "xhttp":
                try:
                    extra_obj = json.loads(unquote(extra_raw))
                except Exception:
                    extra_obj = None

            is_ir = address.endswith(".ir")
            score = 32 + iran_bonus
            if is_ir:
                family = "xhttp" if net == "xhttp" else "tls"
                score += 28
                label = "پل ایران XHTTP" if net == "xhttp" else "پل مستقیم ایران"
            elif sec == "reality":
                family = "reality"
                score += 36
                label = "Reality XHTTP" if net == "xhttp" else ("Reality gRPC" if net == "grpc" else ("Reality Vision" if "vision" in flow.lower() else "VLESS Reality"))
                if ENTERPRISE_SNI_RE.search(sni):
                    score += 8
            elif net in ("xhttp", "httpupgrade"):
                family = "xhttp"
                score += 30
                label = "XHTTP PQ-Quantum" if is_pq_enc else f"{net.upper()} TLS"
            else:
                family = "tls"
                score += 16
                label = f"{proto.upper()} {net.upper()}"

            if port == 443:
                score += 6

            return {
                "uid": f"{proto}|{address}|{port}|{user_id[:16]}|{net}|{sec}",
                "engine": "xray",
                "family": family,
                "protocol": proto,
                "address": address,
                "port": port,
                "id": user_id,
                "network": net,
                "security": sec,
                "sni": sni,
                "host": http_host,
                "fp": fp,
                "pbk": pbk,
                "sid": sid,
                "spx": spx,
                "flow": flow,
                "path": path,
                "mode": mode,
                "extra_obj": extra_obj,
                "alpn": sanitize_alpn(net, alpn_raw),
                "encryption": encryption,
                "insecure": insecure,
                "is_ir_bridge": is_ir,
                "ios_compatible": not is_pq_enc,
                "priority_score": min(100, score),
                "anti_dpi_label": label,
                "raw_base": raw_base,
            }

        # 4. VMess TLS
        if line.startswith("vmess://"):
            raw_json = decode_b64(line[8:])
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
            if net in ("quic", "kcp", "mkcp") or str(data.get("tls", "")).lower().strip() != "tls":
                return None
            port = int(data.get("port", 443))
            if port < 1 or port > 65535:
                return None

            http_host = str(data.get("host", "")).strip()
            sni = str(data.get("sni", "")).strip() or http_host or address
            fp = normalize_fingerprint(str(data.get("fp", "")))
            is_ir = address.endswith(".ir")

            return {
                "uid": f"vmess|{address}|{port}|{user_id[:16]}|{net}",
                "engine": "xray",
                "family": "tls",
                "protocol": "vmess",
                "address": address,
                "port": port,
                "id": user_id,
                "network": net,
                "security": "tls",
                "sni": sni,
                "host": http_host or sni or address,
                "fp": fp,
                "path": str(data.get("path", "")).strip() or "/",
                "alpn": sanitize_alpn(net, str(data.get("alpn", ""))),
                "aid": int(data.get("aid", 0) or 0),
                "scy": str(data.get("scy", "auto") or "auto").strip(),
                "vmess_raw_obj": data,
                "is_ir_bridge": is_ir,
                "ios_compatible": True,
                "priority_score": min(100, 38 + iran_bonus + (20 if is_ir else 0)),
                "anti_dpi_label": "پل ایران VMess" if is_ir else f"VMess {net.upper()}",
                "raw_base": "",
            }
    except Exception:
        return None
    return None


def build_xray_test_config(parsed, local_port):
    if parsed["protocol"] == "ss":
        outbound = {
            "tag": "proxy",
            "protocol": "shadowsocks",
            "settings": {
                "servers": [{
                    "address": parsed["address"],
                    "port": parsed["port"],
                    "method": parsed["scy"],
                    "password": parsed["id"],
                }]
            },
        }
        return {
            "log": {"loglevel": "error"},
            "inbounds": [{"tag": "socks-in", "listen": "127.0.0.1", "port": local_port, "protocol": "socks", "settings": {"auth": "noauth"}}],
            "outbounds": [outbound],
        }

    net = parsed["network"] if parsed["network"] in ("tcp", "ws", "grpc", "xhttp", "httpupgrade") else "tcp"
    sec = parsed["security"]
    fp = normalize_fingerprint(parsed.get("fp", "chrome"))

    stream = {"network": net, "security": sec, "sockopt": {"tcpNoDelay": True}}
    if sec == "reality":
        stream["realitySettings"] = {
            "serverName": parsed["sni"], "fingerprint": fp,
            "publicKey": parsed["pbk"], "shortId": parsed["sid"], "spiderX": parsed["spx"] or "/",
        }
    else:
        stream["tlsSettings"] = {
            "serverName": parsed["sni"],
            "fingerprint": fp,
            "alpn": parsed["alpn"],
            "allowInsecure": bool(parsed.get("insecure", False)),
        }

    if net == "ws":
        stream["wsSettings"] = {"path": parsed["path"] or "/", "headers": {"Host": parsed["host"]}}
    elif net == "grpc":
        grpc_obj = {"serviceName": (parsed["path"] or "").lstrip("/")}
        if parsed.get("mode") == "multi":
            grpc_obj["multiMode"] = True
        stream["grpcSettings"] = grpc_obj
    elif net == "xhttp":
        xhttp_obj = {"path": parsed["path"] or "/", "host": parsed["host"]}
        if parsed.get("mode"):
            xhttp_obj["mode"] = parsed["mode"]
        if parsed.get("extra_obj"):
            xhttp_obj["extra"] = parsed["extra_obj"]
        stream["xhttpSettings"] = xhttp_obj
    elif net == "httpupgrade":
        stream["httpupgradeSettings"] = {"path": parsed["path"] or "/", "host": parsed["host"]}

    proto = parsed["protocol"]
    if proto == "vless":
        user_obj = {"id": parsed["id"], "encryption": parsed.get("encryption") or "none"}
        if parsed.get("flow") and net == "tcp":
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


def build_singbox_test_config(parsed, local_port):
    if parsed["protocol"] == "hysteria2":
        outbound = {
            "type": "hysteria2",
            "tag": "proxy",
            "server": parsed["address"],
            "server_port": parsed["port"],
            "password": parsed["id"],
            "tls": {
                "enabled": True,
                "server_name": parsed["sni"] or parsed["address"],
                "insecure": bool(parsed.get("insecure", False)),
                "alpn": ["h3"],
            },
        }
        if parsed.get("obfs") == "salamander" and parsed.get("obfs_password"):
            outbound["obfs"] = {"type": "salamander", "password": parsed["obfs_password"]}
    else:
        outbound = {
            "type": "tuic",
            "tag": "proxy",
            "server": parsed["address"],
            "server_port": parsed["port"],
            "uuid": parsed["id"],
            "password": parsed.get("password", ""),
            "congestion_control": parsed.get("congestion_control", "bbr"),
            "udp_relay_mode": parsed.get("udp_relay_mode", "native"),
            "tls": {
                "enabled": True,
                "server_name": parsed["sni"] or parsed["address"],
                "insecure": bool(parsed.get("insecure", False)),
                "alpn": parsed.get("alpn") or ["h3"],
            },
        }

    return {
        "log": {"level": "error"},
        "inbounds": [{"type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": local_port}],
        "outbounds": [outbound],
    }


def export_preserved_uris(parsed, display_name, isp="tci"):
    tag = quote(display_name)
    if parsed["protocol"] == "vmess":
        obj = dict(parsed.get("vmess_raw_obj") or {})
        obj["ps"] = display_name
        v_uri = "vmess://" + encode_b64(json.dumps(obj, ensure_ascii=False, separators=(",", ":")))
        return v_uri, v_uri, v_uri

    base = strip_fragment_from_uri(parsed["raw_base"])
    clean_uri = f"{base}#{tag}"

    win_uri = clean_uri
    if parsed["protocol"] in ("vless", "trojan") and parsed["security"] == "tls" and parsed["network"] != "xhttp":
        frag = ISP_PROFILES.get(isp, ISP_PROFILES["tci"])["frag"]
        sep = "&" if "?" in base else "?"
        win_uri = f"{base}{sep}fragment={frag}#{tag}"

    return clean_uri, win_uri, clean_uri


def build_hiddify_native_subscription(servers, isp_key="tci"):
    prof = ISP_PROFILES.get(isp_key, ISP_PROFILES["tci"])
    ordered = sorted(
        servers,
        key=lambda s: (-prof["prefer_families"].get(s["parsed"]["family"], 10), s["rank_cost"])
    )
    title_b64 = encode_b64(f"⚡ Trey ({prof['title']})")
    lines = [
        f"#profile-title: base64:{title_b64}",
        "#profile-update-interval: 1",
        "#keep-top: 10",
        "#connection-test-url: https://www.gstatic.com/generate_204",
        f"#fragment: {prof['frag']}",
    ]
    for s in ordered:
        lines.append(s["uri_hiddify"])
    return "\n".join(lines)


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


def verify_tunnel_candidate(parsed, xray_bin, singbox_bin):
    engine = parsed["engine"]
    if engine == "singbox":
        if not singbox_bin:
            return None
        port = get_free_port()
        cfg = build_singbox_test_config(parsed, port)
        cmd_tpl = lambda p: [singbox_bin, "run", "-c", p]
    else:
        port = get_free_port()
        cfg = build_xray_test_config(parsed, port)
        cmd_tpl = lambda p: [xray_bin, "run", "-c", p]

    fd, tmp_path = tempfile.mkstemp(prefix="trey_v7_", suffix=".json")
    proc = None
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(cfg, f)
        proc = subprocess.Popen(cmd_tpl(tmp_path), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        deadline = time.perf_counter() + 2.4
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

        ping_res = socks5_https_probe(port, "www.gstatic.com", 443, "/generate_204", timeout=4.2, expect_status=204)
        if not ping_res or ping_res["ms"] > 1750:
            return None

        yt_res = socks5_https_probe(port, "www.youtube.com", 443, "/generate_204", timeout=4.2, expect_status=204)
        if not yt_res:
            return None

        stream_res = socks5_https_probe(
            port, "cdn.jsdelivr.net", 443, "/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css",
            timeout=6.5, expect_status=200, min_body_bytes=155000
        )
        if not stream_res or stream_res["kbps"] < 125.0:
            return None

        rank_cost = ping_res["ms"] - min(650, int(stream_res["kbps"] * 0.42)) - int(parsed["priority_score"] * 3.0)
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


def fetch_source(src_tuple):
    u, r, b, p, iran_bonus = src_tuple
    urls = [
        f"https://raw.githubusercontent.com/{u}/{r}/{b}/{p}",
        f"https://fastly.jsdelivr.net/gh/{u}/{r}@{b}/{p}",
    ]
    prefixes = ("vless://", "trojan://", "vmess://", "ss://", "hysteria2://", "hy2://", "tuic://")
    for url in urls:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=11) as resp:
                if resp.status == 200:
                    txt = resp.read().decode("utf-8", errors="ignore").strip()
                    if "://" not in txt and len(txt) > 24:
                        dec = decode_b64(txt)
                        if "://" in dec:
                            txt = dec
                    lines = [ln.strip() for ln in txt.splitlines() if ln.strip().startswith(prefixes)]
                    if lines:
                        return [(ln, iran_bonus) for ln in lines]
        except Exception:
            continue
    return []


def select_balanced_top(verified_items, max_total=96):
    verified_items.sort(key=lambda x: x["rank_cost"])
    quotas = [
        ("reality", 34),
        ("xhttp", 22),
        ("quic", 18),
        ("ss", 12),
        ("tls", 14),
    ]
    picked = []
    seen = set()
    for fam, limit in quotas:
        cnt = 0
        for item in verified_items:
            uid = item["parsed"]["uid"]
            if uid not in seen and item["parsed"]["family"] == fam:
                picked.append(item)
                seen.add(uid)
                cnt += 1
                if cnt >= limit:
                    break

    for item in verified_items:
        if len(picked) >= max_total:
            break
        uid = item["parsed"]["uid"]
        if uid not in seen:
            picked.append(item)
            seen.add(uid)

    picked.sort(key=lambda x: x["rank_cost"])
    return picked[:max_total]


def main():
    print("[*] Starting Trey Cloud Engine v7.0 (Dual-Core Multi-Protocol)...")
    xray_bin = ensure_xray_binary()
    singbox_bin = ensure_singbox_binary()
    print(f"[+] Xray Ready: {xray_bin} | Sing-box Ready: {bool(singbox_bin)}")

    raw_pairs = []
    with ThreadPoolExecutor(max_workers=8) as ex:
        for res in ex.map(fetch_source, SOURCES):
            raw_pairs.extend(res)

    print(f"[*] Fetched {len(raw_pairs)} raw configurations from {len(SOURCES)} live feeds.")
    unique_map = {}
    for uri, bonus in raw_pairs:
        p = parse_config_uri(uri, iran_bonus=bonus)
        if p:
            prev = unique_map.get(p["uid"])
            if not prev or p["priority_score"] > prev["priority_score"]:
                unique_map[p["uid"]] = p

    all_candidates = sorted(unique_map.values(), key=lambda c: c["priority_score"], reverse=True)

    tcp_candidates = []
    quic_candidates = []
    subnet_cnt = {}
    for c in all_candidates:
        sk = subnet_prefix(c["address"])
        if subnet_cnt.get(sk, 0) >= 2:
            continue
        if c["engine"] == "singbox":
            if len(quic_candidates) < 85:
                quic_candidates.append(c)
                subnet_cnt[sk] = subnet_cnt.get(sk, 0) + 1
        else:
            if len(tcp_candidates) < 950:
                tcp_candidates.append(c)
                subnet_cnt[sk] = subnet_cnt.get(sk, 0) + 1

    print(f"[*] Fast TCP pre-check on {len(tcp_candidates)} TCP candidates...")
    tcp_alive = []
    with ThreadPoolExecutor(max_workers=50) as ex:
        futs = {ex.submit(fast_tcp_check, c["address"], c["port"], 1.3): c for c in tcp_candidates}
        for fut in as_completed(futs):
            ms = fut.result()
            if ms is not None:
                c = futs[fut]
                c["tcp_ms"] = ms
                tcp_alive.append(c)

    tcp_alive.sort(key=lambda c: (-c["priority_score"], c["tcp_ms"]))

    test_pool = []
    fam_pool_limits = {"reality": 120, "xhttp": 75, "ss": 50, "tls": 75}
    fam_counts = {}
    for c in tcp_alive:
        fam = c["family"]
        if fam_counts.get(fam, 0) < fam_pool_limits.get(fam, 60):
            test_pool.append(c)
            fam_counts[fam] = fam_counts.get(fam, 0) + 1
    if singbox_bin:
        test_pool.extend(quic_candidates[:75])

    print(f"[*] Running real 3-stage tunnel verification on {len(test_pool)} diverse candidates...")
    verified = []
    with ThreadPoolExecutor(max_workers=18) as ex:
        futs = [ex.submit(verify_tunnel_candidate, c, xray_bin, singbox_bin) for c in test_pool]
        for fut in as_completed(futs):
            r = fut.result()
            if r:
                verified.append(r)

    top_servers = select_balanced_top(verified, max_total=96)
    print(f"[+] Verified {len(top_servers)} multi-protocol high-speed servers!")

    if not top_servers:
        print("[!] No verified servers in this round; keeping existing outputs.")
        return

    tehran_tz = timezone(timedelta(hours=3, minutes=30))
    now_str = datetime.now(tehran_tz).strftime("%H:%M")
    now_ts = int(time.time())

    numbered = []
    uris_win = []
    uris_ios = []
    web_dto = []

    for idx, item in enumerate(top_servers, start=1):
        name = f"{APP_NAME} {idx:02d}"
        p = item["parsed"]
        u_hid, u_win, u_ios = export_preserved_uris(p, name, isp="tci")
        entry = dict(item, index=idx, name=name, uri_hiddify=u_hid, uri_win=u_win, uri_ios=u_ios)
        numbered.append(entry)
        uris_win.append(u_win)
        if p.get("ios_compatible", True):
            uris_ios.append(u_ios)

        web_dto.append({
            "index": idx,
            "name": name,
            "protocol": p["protocol"],
            "network": p["network"],
            "security": p["security"],
            "address": p["address"],
            "port": p["port"],
            "is_ir_bridge": bool(p.get("is_ir_bridge", False)),
            "ios_compatible": bool(p.get("ios_compatible", True)),
            "anti_dpi_label": p["anti_dpi_label"],
            "avg_ms": item["avg_ms"],
            "speed_kbps": item["speed_kbps"],
            "uri_hiddify": u_hid,
            "uri_win": u_win,
            "uri_ios": u_ios,
        })

    with open(os.path.join(OUT_DIR, ".nojekyll"), "w", encoding="utf-8") as f:
        f.write("")

    with open(os.path.join(OUT_DIR, "servers.json"), "w", encoding="utf-8") as f:
        json.dump({
            "app": APP_NAME,
            "version": "7.0",
            "updated_at": now_str,
            "updated_ts": now_ts,
            "total_scanned": len(raw_pairs),
            "count": len(web_dto),
            "servers": web_dto,
        }, f, ensure_ascii=False, indent=2)

    with open(os.path.join(OUT_DIR, "sub.txt"), "w", encoding="utf-8") as f:
        f.write(encode_b64("\n".join(uris_win)))

    with open(os.path.join(OUT_DIR, "sub_ios.txt"), "w", encoding="utf-8") as f:
        f.write(encode_b64("\n".join(uris_ios)))

    for isp_key in ("tci", "mci", "irancell"):
        hid_sub = build_hiddify_native_subscription(numbered, isp_key=isp_key)
        with open(os.path.join(OUT_DIR, f"sub_hiddify_{isp_key}.txt"), "w", encoding="utf-8") as f:
            f.write(hid_sub)

    print("[+] Generated: servers.json, sub.txt, sub_ios.txt, sub_hiddify_tci.txt, sub_hiddify_mci.txt, sub_hiddify_irancell.txt")


if __name__ == "__main__":
    main()
