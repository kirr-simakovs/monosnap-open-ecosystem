#!/usr/bin/env python3
"""Monosnap Local Stdio MCP Server v1.0.3 (MIT) — Read-Only, Zero Sockets, Parent-Symlink + FIFO + Hardlink Guard.
CISO Hardening (v1.0.3):
- Walks EVERY path segment from MONOSNAP_CAPTURE_ROOT via openat(O_NOFOLLOW | O_DIRECTORY).
- O_NONBLOCK FIFO/device guard + st_nlink == 1 hardlink rejection by default (opt-in `--allow-hardlinks` for Nix/overlayfs).
- Scrubs sensitive inherited environment variables on startup; 32 KiB cap; mandatory pre-LLM DLP; 0 network sockets.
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
        if any(s in k.upper() for s in ("TOKEN", "SECRET", "KEY", "PASSWORD", "AWS_", "STRIPE_", "GITHUB_")):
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
            if not allow_hardlinks and st.st_nlink != 1:
                raise PermissionError("Hardlinked file blocked (st_nlink != 1; pass --allow-hardlinks to opt in)")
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


def main() -> int:
    ap = argparse.ArgumentParser(description="Monosnap Read-Only Stdio MCP Server v1.0.3")
    ap.add_argument("--allow-hardlinks", action="store_true", help="Opt-in to allow st_nlink > 1 (Nix/CI overlayfs)")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        import tempfile
        os.environ["DUMMY_AWS_SECRET_KEY"] = "should_be_scrubbed"
        scrubbed = scrub_environment()
        assert "DUMMY_AWS_SECRET_KEY" not in os.environ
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
            parent_blocked = fifo_blocked = hardlink_blocked = False
            try:
                read_capture_safe(root, "dirlink/pwn.txt")
            except (OSError, PermissionError):
                parent_blocked = True
            try:
                read_capture_safe(root, "pipe.fifo")
            except (OSError, PermissionError):
                fifo_blocked = True
            try:
                read_capture_safe(root, "hard.txt")
            except PermissionError:
                hardlink_blocked = True
            hl_optin = read_capture_safe(root, "hard.txt", allow_hardlinks=True) == "secret"
            txt = read_capture_safe(root, "ok.md")
            clean, red = redact_before_llm(txt)
            (root / "hard.txt").unlink()
            ext.unlink()
            outside.rmdir()
            assert parent_blocked and fifo_blocked and hardlink_blocked and hl_optin
            assert red == 2 and "550e8400-e29b-41d4-a716-446655440000" in clean
            assert "socket" not in sys.modules
            print(
                f"MONOSNAP_MCP_V103_SELF_TEST_PASS parent_symlink_blocked=1 fifo_blocked=1 "
                f"hardlink_default_blocked=1 hardlink_optin_ok=1 env_scrubbed={scrubbed} redactions={red} sockets=0"
            )
        return 0
    scrub_environment()
    root = Path(os.environ.get("MONOSNAP_CAPTURE_ROOT", ".")).resolve()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        req = json.loads(line)
        rid = req.get("id")
        method = req.get("method")
        if method == "tools/call":
            path_arg = ((req.get("params") or {}).get("arguments") or {}).get("path", "")
            try:
                body = read_capture_safe(root, path_arg, allow_hardlinks=args.allow_hardlinks)
                clean, red = redact_before_llm(body)
                resp = {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": clean}], "redactions": red}}
            except Exception as e:
                resp = {"jsonrpc": "2.0", "id": rid, "error": {"code": -32001, "message": str(e)}}
        else:
            resp = {"jsonrpc": "2.0", "id": rid, "result": {"server": "monosnap-mcp", "version": "1.0.3", "readonly": True}}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
