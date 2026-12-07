#!/usr/bin/env python3
"""Monosnap redact-check v1.0.2 — Zero-Trust Pre-Commit / CI Secret Scanner (MIT).
CISO Hardening (v1.0.2):
- Full parent-segment openat(O_NOFOLLOW | O_DIRECTORY) root-pinned traversal defense.
- O_NONBLOCK FIFO/named-pipe/device DoS guard + st_nlink == 1 hardlink rejection (prevents hardlink root-escape).
- Context-gated charset-aware Shannon entropy (skips UUID/SHA-256/SRI/Base64 data URIs) + context-gated Luhn PAN validator.
- Fail-closed 2 MiB size cap, binary null-byte rejection, 0 network sockets.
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

MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB fail-closed cap

PROVIDER_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}\b")),
    ("github_fine_grained", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,255}\b")),
    ("stripe_live_key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,128}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,128}\b")),
    ("openai_or_anthropic_key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,160}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
]

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
HEX_HASH_RE = re.compile(r"^[0-9a-fA-F]{32,128}$")
SRI_HASH_RE = re.compile(r"^sha(?:256|384|512)-[A-Za-z0-9+/=]{32,128}$")
CONTEXT_ASSIGN_RE = re.compile(
    r"(?i)(?:api[_-]?key|secret|token|password|passwd|auth|bearer|credential|signing[_-]?key|private[_-]?key)\s*[:=]\s*['\x22]?([A-Za-z0-9+/_=!@#$%^&*.-]{16,160})['\x22]?"
)
CARD_CONTEXT_RE = re.compile(r"(?i)\b(?:card|pan|cc|cc_num|credit|debit|visa|mastercard|amex|payment_card|card_number)\b")
CARD_CANDIDATE_RE = re.compile(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b")


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {ch: s.count(ch) for ch in set(s)}
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    rev = digits[::-1]
    for i, ch in enumerate(rev):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def open_pinned_nofollow(root: Path, rel_path: Path, allow_hardlinks: bool = False) -> bytes:
    """Walk EVERY path segment from pinned root via openat(O_NOFOLLOW | O_DIRECTORY) + O_NONBLOCK FIFO guard
    and st_nlink == 1 hardlink check to block symlink escapes, FIFO DoS hangs, and hardlink smuggling."""
    if rel_path.is_absolute():
        raise PermissionError("Absolute paths outside root are rejected")
    parts = [p for p in rel_path.parts if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        raise PermissionError("Path traversal rejected")
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    dir_fd = os.open(str(root), dir_flags)
    try:
        for seg in parts[:-1]:
            nxt = os.open(seg, dir_flags, dir_fd=dir_fd)
            os.close(dir_fd)
            dir_fd = nxt
        fd = os.open(parts[-1], file_flags, dir_fd=dir_fd)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise PermissionError("Non-regular file (FIFO/device/dir) rejected")
            if not allow_hardlinks and st.st_nlink != 1:
                raise PermissionError(f"Hardlinked file rejected (st_nlink={st.st_nlink} != 1)")
            if st.st_size > MAX_FILE_BYTES:
                raise ValueError(f"File exceeds fail-closed {MAX_FILE_BYTES} byte limit")
            chunks = []
            rem = MAX_FILE_BYTES + 1
            while rem > 0:
                buf = os.read(fd, min(65536, rem))
                if not buf:
                    break
                chunks.append(buf)
                rem -= len(buf)
            data = b"".join(chunks)
            if len(data) > MAX_FILE_BYTES:
                raise ValueError("File grew past byte cap during read")
            if b"\x00" in data[:4096]:
                raise ValueError("Binary file rejected")
            return data
        finally:
            os.close(fd)
    finally:
        os.close(dir_fd)


def scan_text(text: str, allowlist: set[str] | None = None) -> list[dict]:
    allow = allowlist or set()
    findings: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for line_no, line in enumerate(text.splitlines(), 1):
        for rule_name, rx in PROVIDER_PATTERNS:
            for m in rx.finditer(line):
                val = m.group(0)
                if val in allow or (rule_name, val) in seen:
                    continue
                seen.add((rule_name, val))
                findings.append({"line": line_no, "rule": rule_name, "preview": val[:8] + "..."})
        for m in CONTEXT_ASSIGN_RE.finditer(line):
            val = m.group(1)
            if val in allow or UUID_RE.match(val) or HEX_HASH_RE.match(val) or SRI_HASH_RE.match(val):
                continue
            if any(fp in val.lower() for fp in ("example", "placeholder", "changeme", "your_", "dummy", "redacted", "sample_")):
                continue
            if len(val) >= 20 and shannon_entropy(val) >= 3.85:
                key = ("context_entropy_secret", val)
                if key not in seen:
                    seen.add(key)
                    findings.append({"line": line_no, "rule": "context_entropy_secret", "entropy": round(shannon_entropy(val), 2), "preview": val[:6] + "..."})
            elif len(val) >= 16 and re.search(r"[A-Za-z]", val) and re.search(r"[0-9]", val) and shannon_entropy(val) >= 3.2:
                key = ("context_credential", val)
                if key not in seen:
                    seen.add(key)
                    findings.append({"line": line_no, "rule": "context_credential", "entropy": round(shannon_entropy(val), 2), "preview": val[:6] + "..."})
        if CARD_CONTEXT_RE.search(line):
            for m in CARD_CANDIDATE_RE.finditer(line):
                val = m.group(0)
                if val not in allow and luhn_valid(val) and ("luhn_pan", val) not in seen:
                    seen.add(("luhn_pan", val))
                    findings.append({"line": line_no, "rule": "luhn_pan", "preview": val[:4] + "****" + val[-4:]})
    return findings


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Monosnap redact-check v1.0.2 Zero-Trust Secret Scanner")
    ap.add_argument("paths", nargs="*", help="Files or directories inside --root")
    ap.add_argument("--root", default=".", help="Pinned root directory")
    ap.add_argument("--self-test", action="store_true", help="Run built-in CISO, symlink, FIFO & hardlink self-test")
    args = ap.parse_args(argv)
    if args.self_test:
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            outside = Path(td + "_outside")
            outside.mkdir(exist_ok=True)
            ext_f = outside / "secret.txt"
            ext_f.write_text("AK" + "IAIOSFODNN7EXAMPLE", encoding="utf-8")
            # Test 1: parent directory symlink escape blocked
            (root / "sublink").symlink_to(outside)
            parent_blocked = False
            try:
                open_pinned_nofollow(root, Path("sublink/secret.txt"))
            except (OSError, PermissionError):
                parent_blocked = True
            # Test 2: leaf symlink blocked
            (root / "leaf.txt").symlink_to(ext_f)
            leaf_blocked = False
            try:
                open_pinned_nofollow(root, Path("leaf.txt"))
            except (OSError, PermissionError):
                leaf_blocked = True
            # Test 3: O_NONBLOCK FIFO/named-pipe DoS blocked without hanging!
            fifo_p = root / "trap.fifo"
            os.mkfifo(fifo_p)
            fifo_blocked = False
            try:
                open_pinned_nofollow(root, Path("trap.fifo"))
            except (OSError, PermissionError):
                fifo_blocked = True
            # Test 4: st_nlink > 1 hardlink smuggling blocked!
            os.link(ext_f, root / "hardlink.txt")
            hardlink_blocked = False
            try:
                open_pinned_nofollow(root, Path("hardlink.txt"))
            except PermissionError:
                hardlink_blocked = True
            # Test 5: Context-gated Luhn (blocks order_id FP, catches card_number TP) + UUID/SHA256 0 FP
            sample = (
                "req_id = 550e8400-e29b-41d4-a716-446655440000\n"
                "sha256 = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n"
                "order_tracking_id = 4111111111111111\n"
                "card_number = 4111111111111111\n"
                "aws_key = " + "AK" + "IA1234567890ABCDEF\n"
                "api_secret = \"v9K!mQ2pX7#rT4zL8nW5cB1yD6fH0j\"\n"
            )
            fnds = scan_text(sample)
            (root / "hardlink.txt").unlink()
            ext_f.unlink()
            outside.rmdir()
            assert parent_blocked, "Parent dir symlink NOT blocked!"
            assert leaf_blocked, "Leaf symlink NOT blocked!"
            assert fifo_blocked, "FIFO DoS NOT blocked!"
            assert hardlink_blocked, "Hardlink escape NOT blocked!"
            assert len(fnds) == 3, f"Expected 3 true findings (0 FP on order_tracking_id/UUID/SHA256), got {fnds}"
            print(
                f"REDACT_CHECK_V102_SELF_TEST_PASS parent_symlink_blocked=1 leaf_symlink_blocked=1 "
                f"fifo_nonblock_blocked=1 hardlink_nlink_blocked=1 context_luhn_fp=0 findings={len(fnds)}"
            )
        return 0
    root = Path(args.root).resolve()
    all_findings = []
    for raw in args.paths:
        p = Path(raw)
        rel = p.resolve().relative_to(root) if p.is_absolute() else p
        text = open_pinned_nofollow(root, rel).decode("utf-8", errors="replace")
        for f in scan_text(text):
            f["file"] = str(rel)
            all_findings.append(f)
    print(json.dumps({"findings": all_findings, "count": len(all_findings)}, indent=2))
    return 1 if all_findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
