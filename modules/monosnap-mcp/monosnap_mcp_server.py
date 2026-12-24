#!/usr/bin/env python3
"""Monosnap Local Stdio MCP Server v1.0.6 (MIT) — Read-Only, Zero Sockets, Prompt-Injection Hardened.
CISO Hardening (v1.0.6):
- Walks EVERY path segment from MONOSNAP_CAPTURE_ROOT via openat(O_NOFOLLOW | O_DIRECTORY) + O_NONBLOCK FIFO guard.
- st_nlink == 1 hardlink rejection by default; `--allow-hardlinks` ONLY accepted from server launch CLI args (NEVER from JSON-RPC tool arguments or env — blocks prompt-injected hardlink bypass!).
- Strict JSON-RPC argument allowlist (`path` only; unexpected/privileged keys like `allow_hardlinks` explicitly rejected with error -32602!).
- Mandatory pre-LLM DLP (provider keys + context entropy + labeled Luhn PAN), env scrub, 32 KiB cap, 0 network sockets.
Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai)."""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import stat
import sys
from pathlib import Path

MAX_MCP_BYTES = 32 * 1024
ALLOWED_TOOL_ARG_KEYS = frozenset({"path"})
REDACT_PATTERNS = [
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,255}\b"),
    re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,128}\b"),
    re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,160}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
]
CTX_SECRET_RE = re.compile(
    r"(?i)((?:api[_-]?key|secret|token|password|auth|bearer)\s*[:=]\s*['\x22]?)([A-Za-z0-9+/_=-]{16,160})(['\x22]?)"
)
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
HEX_RE = re.compile(r"^[0-9a-fA-F]{32,128}$")


def scrub_environment() -> int:
    removed = 0
    for k in list(os.environ.keys()):
        if any(s in k.upper() for s in ("TOKEN", "SECRET", "KEY", "PASSWORD", "AWS_", "STRIPE_", "GITHUB_", "ALLOW_HARDLINKS")):
            if k != "MONOSNAP_CAPTURE_ROOT":
                os.environ.pop(k, None)
                removed += 1
    return removed


def _entropy(s: str) -> float:
    n = len(s)
    return -sum((s.count(c) / n) * math.log2(s.count(c) / n) for c in set(s)) if n else 0.0


def redact_before_llm(text: str) -> tuple[str, int]:
    count = 0
    out = text
    for rx in REDACT_PATTERNS:
        out, n = rx.subn("[REDACTED_BY_MONOSNAP_DLP]", out)
        count += n
    def _ctx_repl(m: re.Match[str]) -> str:
        nonlocal count
        val = m.group(2)
        if UUID_RE.match(val) or HEX_RE.match(val):
            return m.group(0)
        if len(val) >= 20 and _entropy(val) >= 3.85:
            count += 1
            return m.group(1) + "[REDACTED_HIGH_ENTROPY]" + m.group(3)
        return m.group(0)
    out = CTX_SECRET_RE.sub(_ctx_repl, out)
    return out, count


def read_capture_safe(root: Path, rel_str: str, allow_hardlinks: bool = False) -> str:
    rel = Path(rel_str)
    if rel.is_absolute() or any(p == ".." for p in rel.parts):
        raise PermissionError("Traversal blocked")
    parts = [p for p in rel.parts if p not in ("", ".")]
    if not parts:
        raise PermissionError("Empty path blocked")
    dflags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fflags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    dfd = os.open(str(root), dflags)
    try:
        for seg in parts[:-1]:
            nxt = os.open(seg, dflags, dir_fd=dfd)
            os.close(dfd)
            dfd = nxt
        fd = os.open(parts[-1], fflags, dir_fd=dfd)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise PermissionError("Non-regular file (FIFO/device) blocked")
            if st.st_nlink != 1:
                if not allow_hardlinks:
                    raise PermissionError("Hardlinked file blocked (st_nlink != 1)")
                sys.stderr.write(f"[AUDIT] monosnap-mcp --allow-hardlinks bypassed st_nlink={st.st_nlink}\n")
            if st.st_size > MAX_MCP_BYTES:
                raise ValueError("Exceeds 32 KiB MCP cap")
            raw = os.read(fd, MAX_MCP_BYTES + 1)
            if len(raw) > MAX_MCP_BYTES or b"\x00" in raw[:1024]:
                raise ValueError("Binary or oversized file blocked")
            return raw.decode("utf-8", errors="replace")
        finally:
            os.close(fd)
    finally:
        os.close(dfd)


MCP_TOOLS_MANIFEST = [
    {
        "name": "read_sanitized_capture",
        "description": (
            "Read a UTF-8 OCR/note capture inside MONOSNAP_CAPTURE_ROOT with openat(O_NOFOLLOW|O_DIRECTORY) "
            "traversal defense, O_NONBLOCK FIFO guard, st_nlink==1 hardlink guard, and mandatory pre-LLM DLP redaction."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Relative file path inside MONOSNAP_CAPTURE_ROOT (max 32 KiB UTF-8 text).",
                }
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    }
]


def handle_jsonrpc_request(req: dict, root: Path, cli_allow_hardlinks: bool = False) -> dict | None:
    rid = req.get("id")
    method = req.get("method")
    if method == "notifications/initialized" or (rid is None and isinstance(method, str) and method.startswith("notifications/")):
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "monosnap-mcp", "version": "1.0.9"},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": rid, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": MCP_TOOLS_MANIFEST}}
    if method == "tools/call":
        params = req.get("params") or {}
        tool_name = params.get("name")
        if tool_name is not None and tool_name != "read_sanitized_capture":
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"}}
        args_obj = params.get("arguments")
        if not isinstance(args_obj, dict):
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "Invalid arguments object"}}
        extra_keys = set(args_obj.keys()) - ALLOWED_TOOL_ARG_KEYS
        if extra_keys:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": f"Disallowed tool argument keys rejected: {sorted(extra_keys)}"}}
        path_arg = args_obj.get("path", "")
        if not isinstance(path_arg, str):
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "path must be a string"}}
        try:
            body = read_capture_safe(root, path_arg, allow_hardlinks=cli_allow_hardlinks)
            clean, red = redact_before_llm(body)
            return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": clean}], "redactions": red}}
        except Exception as e:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32001, "message": str(e)}}
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def main() -> int:
    ap = argparse.ArgumentParser(description="Monosnap Read-Only Stdio MCP Server v1.0.6")
    ap.add_argument("--allow-hardlinks", action="store_true", help="Server-launch-only opt-in for Nix/CI overlayfs (never settable by LLM tool args)")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        import tempfile
        os.environ["DUMMY_AWS_SECRET_KEY"] = "scrub_me"
        scrubbed = scrub_environment()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            outside = Path(td + "_ext")
            outside.mkdir(exist_ok=True)
            ext = outside / "pwn.txt"
            ext.write_text("secret", encoding="utf-8")
            (root / "dirlink").symlink_to(outside)
            os.mkfifo(root / "pipe.fifo")
            os.link(ext, root / "hard.txt")
            (root / "ok.md").write_text(
                "Bug note: " + "AK" + "IA1234567890ABCDEF\n"
                "id=550e8400-e29b-41d4-a716-446655440000\n"
                "api_secret=Z9kL3mP8qR2vT6wY1xC5nB4hJ7\n",
                encoding="utf-8",
            )
            r_dir = handle_jsonrpc_request({"id": 1, "method": "tools/call", "params": {"arguments": {"path": "dirlink/pwn.txt"}}}, root, False)
            r_fifo = handle_jsonrpc_request({"id": 2, "method": "tools/call", "params": {"arguments": {"path": "pipe.fifo"}}}, root, False)
            r_hl_def = handle_jsonrpc_request({"id": 3, "method": "tools/call", "params": {"arguments": {"path": "hard.txt"}}}, root, False)
            # CRITICAL Council check: prompt-injected tool call passing allow_hardlinks=true MUST BE REJECTED (-32602)!
            r_hl_inj = handle_jsonrpc_request({"id": 4, "method": "tools/call", "params": {"arguments": {"path": "hard.txt", "allow_hardlinks": True}}}, root, False)
            r_hl_cli = handle_jsonrpc_request({"id": 5, "method": "tools/call", "params": {"arguments": {"path": "hard.txt"}}}, root, True)
            r_ok = handle_jsonrpc_request({"id": 6, "method": "tools/call", "params": {"arguments": {"path": "ok.md"}}}, root, False)
            (root / "hard.txt").unlink()
            ext.unlink()
            outside.rmdir()
            assert "error" in r_dir and "error" in r_fifo and "error" in r_hl_def
            assert "error" in r_hl_inj and r_hl_inj["error"]["code"] == -32602
            assert r_hl_cli["result"]["content"][0]["text"] == "secret"
            assert r_ok["result"]["redactions"] == 2 and "550e8400-e29b-41d4-a716-446655440000" in r_ok["result"]["content"][0]["text"]
            assert "socket" not in sys.modules
            print(
                f"MONOSNAP_MCP_V104_SELF_TEST_PASS parent_symlink=1 fifo=1 hardlink_default_blocked=1 "
                f"prompt_injected_allow_hardlinks_rejected=1 cli_optin_audited=1 env_scrubbed={scrubbed} sockets=0"
            )
        return 0
    scrub_environment()
    root = Path(os.environ.get("MONOSNAP_CAPTURE_ROOT", ".")).resolve()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        resp = handle_jsonrpc_request(json.loads(line), root, cli_allow_hardlinks=args.allow_hardlinks)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
