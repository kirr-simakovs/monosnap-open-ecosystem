#!/usr/bin/env python3
# Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai). All Rights Reserved.
# Author: Kirr Simakovs (https://www.linkedin.com/in/kirr-simakovs-364a69190/ | https://github.com/kirr-simakovs | ai-lab@monosnap.ai)
"""
Zero-Secret Keychain-Backed MCP Stdio-to-Loopback Bridge v2.1 (Council 3/3 Hardened — Phase 109 Critique-to-CI).

Hardening Guarantees:
1. Zero-Redirect Loopback Pinning: _NoRedirectHandler + ProxyHandler({}), strictly 127.0.0.1:<port>/mcp.
2. Fast 0.35s TCP probe + Graceful Degraded Mode: `initialize`, `ping`, `tools/list` ALWAYS succeed even if
   Monosnap.app is closed (zero IDE startup URLError crashes).
3. Council P0 Fix — Dynamic `notifications/tools/list_changed`: advertises `capabilities.tools.listChanged: true`
   and emits `notifications/tools/list_changed` under a thread-safe stdout lock whenever mode flips offline <-> live.
4. Council P0/P1 Fix — Non-Blocking Keychain Cache: 1.5s hard timeout on `security`, in-memory TTL cache with
   immediate HTTP 401 invalidation (never stalls stdio loop).
5. Council P1 Fix — FD-Level Anti-TOCTOU & XML Breakout Escape: opens queue files via `os.O_RDONLY | os.O_NOFOLLOW`,
   verifies `os.fstat(fd)` regular file & `<= 1 MiB` on the open FD, escapes `</untrusted_captured_ocr>` breakout tags,
   and applies bounded EN/RU DLP redaction.
"""
from __future__ import annotations

import json
import os
import plistlib
import re
import socket
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

PORT = max(1024, min(65535, int(os.environ.get("MONOSNAP_MCP_PORT", "7777"))))
ENDPOINT = f"http://127.0.0.1:{PORT}/mcp"
MAX_QUEUE_BYTES = 1024 * 1024  # 1 MiB cap
KEYCHAIN_TIMEOUT_SEC = 1.5
KEYCHAIN_CACHE_TTL_SEC = 300.0

_STDOUT_LOCK = threading.Lock()
_LAST_LIVE_MODE: bool | None = None
_TOKEN_CACHE: dict[str, Any] = {"token": None, "fetched_at": 0.0, "status": "unchecked"}

# Bounded linear-time DLP patterns (no nested quantifiers -> zero ReDoS)
DLP_PATTERNS = [
    re.compile(r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|bearer|authorization|пароль|закрытый ключ|открытый ключ|одноразовый пароль)\s*[:=]\s*[^\s\r\n]{1,256}"),
    re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,128}|ghp_[A-Za-z0-9]{20,128}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,64}|xox[baprs]-[0-9A-Za-z-]{10,128})\b"),
    re.compile(r"\b(?:AAAAC3Nza[A-Za-z0-9+/=]{12,256}|b3BlbnNzaC1rZXktdjE[A-Za-z0-9+/=]{10,256}|MIIE[A-Za-z0-9+/=]{12,256})\b"),
    re.compile(r"(?i)\b(?:https?|ftp|postgres(?:ql)?|mysql|redis|mongodb)://[^/\s:@]{1,64}:[^/\s@]{1,128}@"),
    re.compile(r"\b\d{3}\s*[•·\-]\s*\d{3}\b"),
]

OFFLINE_TOOLS = [
    {
        "name": "monosnap_status",
        "description": "Check live Monosnap.app MCP loopback status on 127.0.0.1:7777, installed app version, Keychain auth status, and offline queue count.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "monosnap_list_offline_queue",
        "description": "List recent DLP-redacted Monosnap capture/feedback items stored in the local 0600 offline queue (works even when Monosnap.app is closed).",
        "inputSchema": {
            "type": "object",
            "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 10}},
            "additionalProperties": False,
        },
    },
    {
        "name": "monosnap_read_queue_item",
        "description": "Read a single local offline queue item by filename with O_NOFOLLOW anti-TOCTOU protection, EN/RU DLP redaction, and escaped OWASP LLM01 fencing.",
        "inputSchema": {
            "type": "object",
            "properties": {"filename": {"type": "string", "minLength": 1, "maxLength": 180}},
            "required": ["filename"],
            "additionalProperties": False,
        },
    },
]


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "Redirects forbidden on loopback MCP", headers, fp)


def redact_dlp(text: str) -> str:
    out = text
    for pat in DLP_PATTERNS:
        out = pat.sub("[REDACTED_SECRET]", out)
    return out


def escape_xml_fence(text: str) -> str:
    """Prevent prompt-injection tag breakout inside <untrusted_captured_ocr> fence."""
    return re.sub(r"(?i)</?untrusted_captured_ocr\b[^>]*>", "[ESCAPED_FENCE_TAG]", text)


def probe_loopback(timeout: float = 0.35) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return s.connect_ex(("127.0.0.1", PORT)) == 0
    except OSError:
        return False
    finally:
        s.close()


def invalidate_token_cache() -> None:
    _TOKEN_CACHE["token"] = None
    _TOKEN_CACHE["fetched_at"] = 0.0
    _TOKEN_CACHE["status"] = "invalidated"


def get_keychain_bearer(force_refresh: bool = False) -> tuple[str | None, str]:
    env_tok = os.environ.get("MONOSNAP_MCP_TOKEN", "").strip()
    if env_tok:
        return env_tok, "env"
    now = time.monotonic()
    if not force_refresh and _TOKEN_CACHE["fetched_at"] > 0 and (now - _TOKEN_CACHE["fetched_at"]) < KEYCHAIN_CACHE_TTL_SEC:
        return _TOKEN_CACHE["token"], str(_TOKEN_CACHE["status"])

    for svc, acct in [
        ("Monosnap MCP Loopback Token", "monosnap_mcp"),
        ("com.monosnap.monosnap.mcp", "bearer"),
        ("MSMCPBearerToken", "monosnap"),
    ]:
        try:
            r = subprocess.run(
                ["security", "find-generic-password", "-s", svc, "-a", acct, "-w"],
                capture_output=True, text=True, timeout=KEYCHAIN_TIMEOUT_SEC,
            )
            if r.returncode == 0 and r.stdout.strip():
                _TOKEN_CACHE.update({"token": r.stdout.strip(), "fetched_at": now, "status": "keychain_ok"})
                return r.stdout.strip(), "keychain_ok"
            r2 = subprocess.run(
                ["security", "find-generic-password", "-s", svc, "-w"],
                capture_output=True, text=True, timeout=KEYCHAIN_TIMEOUT_SEC,
            )
            if r2.returncode == 0 and r2.stdout.strip():
                _TOKEN_CACHE.update({"token": r2.stdout.strip(), "fetched_at": now, "status": "keychain_ok"})
                return r2.stdout.strip(), "keychain_ok"
        except subprocess.TimeoutExpired:
            _TOKEN_CACHE.update({"token": None, "fetched_at": now, "status": "keychain_timeout_locked"})
            return None, "keychain_timeout_locked"
        except Exception:
            continue
    _TOKEN_CACHE.update({"token": None, "fetched_at": now, "status": "keychain_missing"})
    return None, "keychain_missing"


def queue_dirs() -> list[Path]:
    home = Path.home()
    env_dir = os.environ.get("MONOSNAP_MCP_QUEUE_DIR", "").strip()
    candidates = ([Path(env_dir)] if env_dir else []) + [
        home / ".monosnap" / "mcp_queue",
        home / "Library/Containers/com.monosnap.monosnap/Data/.monosnap/mcp_queue",
        home / "Library/Application Support/Monosnap/mcp_queue",
    ]
    out: list[Path] = []
    for d in candidates:
        try:
            st = os.lstat(d)
            if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode):
                out.append(d)
        except OSError:
            continue
    return out


def safe_list_queue(limit: int = 10) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for qdir in queue_dirs():
        try:
            entries = list(qdir.iterdir())
        except OSError:
            continue
        meta = []
        for entry in entries:
            try:
                st = os.lstat(entry)
                if stat.S_ISREG(st.st_mode) and st.st_size <= MAX_QUEUE_BYTES:
                    meta.append((st.st_mtime, entry.name, str(qdir), st.st_size))
            except OSError:
                continue
        for mtime, name, dstr, sz in sorted(meta, reverse=True):
            items.append({"filename": name, "dir": dstr, "size_bytes": sz, "mtime": int(mtime)})
            if len(items) >= limit:
                return items
    return items


def safe_read_queue_item(filename: str) -> dict[str, Any]:
    if not filename or "/" in filename or "\\" in filename or ".." in filename or "\x00" in filename:
        return {"error": "Invalid filename (path traversal rejected)"}
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    for qdir in queue_dirs():
        target = qdir / filename
        fd = -1
        try:
            fd = os.open(str(target), flags)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return {"error": "Rejected non-regular file"}
            if st.st_size > MAX_QUEUE_BYTES:
                return {"error": f"File exceeds {MAX_QUEUE_BYTES} byte limit"}
            # Verify canonical path stays inside qdir
            if os.path.realpath(str(target)).startswith(os.path.realpath(str(qdir)) + os.sep) is False:
                return {"error": "Canonical path escapes queue directory"}
            raw_bytes = os.read(fd, MAX_QUEUE_BYTES + 1)
            if len(raw_bytes) > MAX_QUEUE_BYTES:
                return {"error": f"File grew past {MAX_QUEUE_BYTES} byte limit during read"}
            raw_txt = raw_bytes.decode("utf-8", errors="replace")
            safe_txt = escape_xml_fence(redact_dlp(raw_txt))
            return {
                "filename": filename,
                "size_bytes": len(raw_bytes),
                "fenced_content": f"<untrusted_captured_ocr>\n{safe_txt}\n</untrusted_captured_ocr>",
            }
        except FileNotFoundError:
            continue
        except OSError as e:
            return {"error": f"Blocked unsafe open/symlink ({e.strerror or type(e).__name__})"}
        finally:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
    return {"error": f"Queue item '{filename}' not found in local Monosnap queue directories"}


def installed_app_info() -> dict[str, Any]:
    plist_p = Path("/Applications/Monosnap.app/Contents/Info.plist")
    if not plist_p.exists():
        return {"installed": False}
    try:
        pl = plistlib.loads(plist_p.read_bytes())
        return {
            "installed": True,
            "version": pl.get("CFBundleShortVersionString"),
            "build": pl.get("CFBundleVersion"),
            "bundle_id": pl.get("CFBundleIdentifier"),
        }
    except Exception:
        return {"installed": True, "version": "unknown"}


def call_live_loopback(raw_line: str, token: str) -> tuple[bool, str | None, str, int]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())
    req = urllib.request.Request(
        ENDPOINT,
        data=raw_line.encode("utf-8"),
        headers={
            "Host": f"127.0.0.1:{PORT}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Authorization": f"Bearer {token}",
        },
        method="POST",
    )
    try:
        with opener.open(req, timeout=20) as resp:
            body = resp.read().decode("utf-8", errors="replace").strip()
            return True, (body if body else None), "ok", resp.status
    except urllib.error.HTTPError as e:
        return False, None, f"HTTP {e.code}", e.code
    except Exception as e:
        return False, None, type(e).__name__, 0


def jsonrpc_ok(req_id: Any, result: Any) -> str:
    return json.dumps({"jsonrpc": "2.0", "id": req_id, "result": result}, ensure_ascii=False)


def jsonrpc_err(req_id: Any, code: int, message: str) -> str:
    return json.dumps({"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}, ensure_ascii=False)


def emit_stdout_line(line: str) -> None:
    with _STDOUT_LOCK:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()


def maybe_notify_mode_change(is_live_now: bool) -> None:
    global _LAST_LIVE_MODE
    if _LAST_LIVE_MODE is not None and _LAST_LIVE_MODE != is_live_now:
        emit_stdout_line(json.dumps({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}))
    _LAST_LIVE_MODE = is_live_now


def handle_offline_fallback(msg: dict[str, Any], live_up: bool, kc_status: str, reason: str) -> str | None:
    req_id = msg.get("id")
    if req_id is None:
        return None
    method = str(msg.get("method") or "")
    params = msg.get("params") or {}

    if method == "initialize":
        proto = str(params.get("protocolVersion") or "2025-03-26")
        return jsonrpc_ok(req_id, {
            "protocolVersion": proto,
            "capabilities": {"tools": {"listChanged": True}},
            "serverInfo": {"name": "monosnap-mcp-bridge", "version": "2.1.0"},
            "instructions": (
                "Monosnap MCP Bridge v2.1 running in offline-safe mode because Monosnap.app loopback "
                f"127.0.0.1:{PORT} is not active ({reason}). Launch Monosnap.app and enable "
                "Settings -> AI -> Local MCP Server; bridge automatically emits notifications/tools/list_changed."
            ),
        })

    if method == "ping":
        return jsonrpc_ok(req_id, {})

    if method == "tools/list":
        return jsonrpc_ok(req_id, {"tools": OFFLINE_TOOLS})

    if method == "tools/call":
        tname = str(params.get("name") or "")
        args = params.get("arguments") or {}
        if tname == "monosnap_status":
            status = {
                "bridge_version": "2.1.0",
                "loopback_endpoint": ENDPOINT,
                "loopback_reachable": live_up,
                "keychain_status": kc_status,
                "list_changed_supported": True,
                "mode": "live" if (live_up and kc_status in ("env", "keychain_ok")) else "degraded_offline_safe",
                "reason": reason,
                "installed_app": installed_app_info(),
                "offline_queue_items": len(safe_list_queue(50)),
                "how_to_enable_live": "Launch /Applications/Monosnap.app -> Settings -> AI -> Enable Local MCP Server (127.0.0.1:7777).",
            }
            return jsonrpc_ok(req_id, {"content": [{"type": "text", "text": json.dumps(status, indent=2, ensure_ascii=False)}], "isError": False})
        if tname == "monosnap_list_offline_queue":
            lim = max(1, min(50, int(args.get("limit", 10))))
            data = {"items": safe_list_queue(lim), "loopback_reachable": live_up}
            return jsonrpc_ok(req_id, {"content": [{"type": "text", "text": json.dumps(data, indent=2, ensure_ascii=False)}], "isError": False})
        if tname == "monosnap_read_queue_item":
            data = safe_read_queue_item(str(args.get("filename") or ""))
            return jsonrpc_ok(req_id, {"content": [{"type": "text", "text": json.dumps(data, indent=2, ensure_ascii=False)}], "isError": "error" in data})
        return jsonrpc_ok(req_id, {
            "content": [{
                "type": "text",
                "text": (
                    f"Tool '{tname}' requires live Monosnap.app on 127.0.0.1:{PORT} ({reason}). "
                    "Open Monosnap.app -> Settings -> AI -> Local MCP Server, then retry."
                ),
            }],
            "isError": True,
        })

    return jsonrpc_err(req_id, -32601, f"Method '{method}' unavailable while Monosnap.app loopback 127.0.0.1:{PORT} is offline ({reason})")


def forward_jsonrpc(raw_line: str) -> str | None:
    try:
        msg = json.loads(raw_line)
    except Exception:
        return jsonrpc_err(None, -32700, "Parse error: invalid JSON frame")
    if not isinstance(msg, dict):
        return jsonrpc_err(None, -32600, "Invalid Request: expected JSON object")

    req_id = msg.get("id")
    live_up = probe_loopback()
    tok, kc_status = get_keychain_bearer() if live_up else (None, "skipped_port_closed")
    is_live_ready = bool(live_up and tok)
    maybe_notify_mode_change(is_live_ready)

    if req_id is None:
        if is_live_ready and tok:
            call_live_loopback(raw_line, tok)
        return None

    if is_live_ready and tok:
        ok, body, reason, code = call_live_loopback(raw_line, tok)
        if code == 401:
            invalidate_token_cache()
            tok2, kc_status = get_keychain_bearer(force_refresh=True)
            if tok2:
                ok, body, reason, code = call_live_loopback(raw_line, tok2)
        if ok and body:
            return body
        # Live-to-offline TOCTOU fallback (never crashes initialize/ping/tools/list!)
        maybe_notify_mode_change(False)
        return handle_offline_fallback(msg, live_up=False, kc_status=kc_status, reason=f"live_proxy_failed:{reason}")

    reason = "port_7777_closed_monosnap_app_not_running" if not live_up else f"keychain:{kc_status}"
    return handle_offline_fallback(msg, live_up=live_up, kc_status=kc_status, reason=reason)


def main() -> int:
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        resp = forward_jsonrpc(line)
        if resp:
            emit_stdout_line(resp)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
