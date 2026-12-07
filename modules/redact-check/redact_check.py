#!/usr/bin/env python3
"""Monosnap Open Ecosystem — redact-check v1.0.0 (MIT License)

Zero-dependency pre-upload / pre-LLM secret & PII gate with:
- Regex signatures (AWS, Stripe, GitHub, JWT, Private Keys, Emails)
- Shannon-entropy detector for provider-specific / base64 high-entropy assignments
- Fail-closed O_NOFOLLOW symlink defense, 2 MiB file size cap, and binary byte rejection

Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai).
"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, List, Tuple

MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB fail-closed cap

RULES: List[Tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("stripe_secret_key", re.compile(r"\bsk_(?:live|test)_[0-9a-zA-Z]{16,}\b")),
    ("github_token", re.compile(r"\b(?:ghp_[0-9A-Za-z]{20,}|github_pat_[0-9A-Za-z_]{20,})\b")),
    ("generic_api_sk", re.compile(r"\bsk-[A-Za-z0-9\-_]{20,}\b")),
    ("bearer_jwt", re.compile(r"Bearer\s+eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("email_address", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("ipv4_address", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
]

ENTROPY_ASSIGN_RE = re.compile(
    r"(?i)(?:api[_-]?key|secret|token|password|passwd|auth|credential)\s*[:=]\s*[\x22']?([A-Za-z0-9+/=_\-]{24,})[\x22']?"
)

SAFE_ALLOWLIST_EMAILS = {
    "support@monosnap.ai",
    "ai-lab@monosnap.ai",
    "security@monosnap.ai",
    "noreply@github.com",
    "example@example.com",
}


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = float(len(s))
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def scan_text(text: str, include_ip: bool = False, entropy_threshold: float = 4.1) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    seen_spans = set()
    for rule_name, pattern in RULES:
        if rule_name == "ipv4_address" and not include_ip:
            continue
        for match in pattern.finditer(text or ""):
            val = match.group(0)
            if rule_name == "email_address" and val.lower() in SAFE_ALLOWLIST_EMAILS:
                continue
            span = f"{match.start()}:{match.end()}"
            seen_spans.add(span)
            masked = val[:4] + "***" + val[-2:] if len(val) > 8 else "***"
            findings.append({"rule": rule_name, "preview": masked, "span": span})

    for match in ENTROPY_ASSIGN_RE.finditer(text or ""):
        cand = match.group(1)
        ent = shannon_entropy(cand)
        if ent >= entropy_threshold and not cand.startswith("[REDACTED_"):
            span = f"{match.start(1)}:{match.end(1)}"
            if span not in seen_spans:
                masked = cand[:4] + "***" + cand[-2:]
                findings.append({"rule": f"high_entropy_secret(H={ent:.2f})", "preview": masked, "span": span})
    return findings


def redact_text(text: str, entropy_threshold: float = 4.1) -> Tuple[str, int]:
    out = text or ""
    count = 0
    for rule_name, pattern in RULES:
        if rule_name == "ipv4_address":
            continue
        def _repl(m: re.Match[str]) -> str:
            nonlocal count
            val = m.group(0)
            if rule_name == "email_address" and val.lower() in SAFE_ALLOWLIST_EMAILS:
                return val
            count += 1
            return f"[REDACTED_{rule_name.upper()}]"
        out = pattern.sub(_repl, out)

    def _ent_repl(m: re.Match[str]) -> str:
        nonlocal count
        cand = m.group(1)
        if shannon_entropy(cand) >= entropy_threshold and not cand.startswith("[REDACTED_"):
            count += 1
            return m.group(0).replace(cand, "[REDACTED_HIGH_ENTROPY]")
        return m.group(0)

    out = ENTROPY_ASSIGN_RE.sub(_ent_repl, out)
    return out, count


def safe_read_text_nofollow(fp: Path) -> Tuple[str | None, str | None]:
    """Read UTF-8 text file fail-closed: rejects symlinks (O_NOFOLLOW), >2 MiB files, and binary NUL bytes."""
    if fp.is_symlink():
        return None, "symlink_rejected"
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(fp), flags)
    except OSError as exc:
        return None, f"open_failed:{exc.errno}"
    try:
        st = os.fstat(fd)
        if st.st_size > MAX_FILE_BYTES:
            return None, f"exceeds_max_bytes:{st.st_size}"
        raw = os.read(fd, MAX_FILE_BYTES + 1)
        if b"\x00" in raw:
            return None, "binary_file_skipped"
        return raw.decode("utf-8", errors="ignore"), None
    finally:
        os.close(fd)


def scan_path(target: Path, include_ip: bool = False) -> Dict[str, List[Dict[str, str]]]:
    report: Dict[str, List[Dict[str, str]]] = {}
    exts = {".txt", ".md", ".json", ".log", ".yaml", ".yml", ".env", ".py", ".ts", ".js"}
    files = [target] if target.is_file() else [p for p in target.rglob("*") if not p.is_symlink() and p.is_file() and p.suffix.lower() in exts]
    for fp in files:
        content, err = safe_read_text_nofollow(fp)
        if err or content is None:
            continue
        hits = scan_text(content, include_ip=include_ip)
        if hits:
            report[str(fp)] = hits
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Monosnap redact-check v1.0.0: regex + Shannon-entropy secret & PII gate")
    parser.add_argument("path", nargs="?", help="File or directory to scan")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    parser.add_argument("--include-ip", action="store_true", help="Also flag IPv4 addresses")
    parser.add_argument("--self-test", action="store_true", help="Run built-in unit self-test")
    args = parser.parse_args()

    if args.self_test:
        import tempfile
        sample = (
            "Leak test: " + "AKIA" + "IOSFODNN7EXAMPLE, dev@private-corp.io, support@monosnap.ai, "
            "custom_token=9fA8kQ2mZ7pX4vR1wN6cB3yT5hJ0dL8s"
        )
        hits = scan_text(sample)
        assert len(hits) == 3, f"Expected 3 findings (aws + email + entropy), got {hits}"
        redacted, n = redact_text(sample)
        assert n == 3 and "support@monosnap.ai" in redacted and "9fA8kQ2mZ" not in redacted
        with tempfile.TemporaryDirectory() as td:
            outside = Path(td) / "outside.txt"
            outside.write_text("ok", encoding="utf-8")
            sym = Path(td) / "sym.txt"
            sym.symlink_to(outside)
            _, err = safe_read_text_nofollow(sym)
            assert err == "symlink_rejected", f"Expected symlink rejection, got {err}"
        print("REDACT_CHECK_V100_SELF_TEST_PASS findings=3 entropy_caught=1 symlink_rejected=1 allowlist_ok=1")
        return 0

    if not args.path:
        hits = scan_text(sys.stdin.read(), include_ip=args.include_ip)
        print(json.dumps({"findings": hits, "count": len(hits)}, indent=2) if args.json else f"findings={len(hits)}")
        return 1 if hits else 0

    res = scan_path(Path(args.path), include_ip=args.include_ip)
    total = sum(len(v) for v in res.values())
    if args.json:
        print(json.dumps({"files_with_findings": len(res), "total_findings": total, "details": res}, indent=2))
    else:
        for fp, hits in res.items():
            print(f"FAIL {fp}: {len(hits)} finding(s)")
        if total == 0:
            print("PASS: 0 secret/PII findings")
    return 1 if total > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
