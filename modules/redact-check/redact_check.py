#!/usr/bin/env python3
"""Monosnap Open Ecosystem — redact-check (MIT License)

Zero-dependency pre-upload / pre-LLM secret and PII detector.
Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Dict, List, Tuple

RULES: List[Tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("stripe_secret_key", re.compile(r"\bsk_(?:live|test)_[0-9a-zA-Z]{16,}\b")),
    ("github_token", re.compile(r"\b(?:ghp_[0-9A-Za-z]{20,}|github_pat_[0-9A-Za-z_]{20,})\b")),
    ("generic_api_sk", re.compile(r"\bsk-[A-Za-z0-9\-_]{20,}\b")),
    ("bearer_jwt", re.compile(r"Bearer\s+eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("email_address", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("ipv4_private_or_public", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
]

SAFE_ALLOWLIST_EMAILS = {
    "support@monosnap.ai",
    "ai-lab@monosnap.ai",
    "security@monosnap.ai",
    "noreply@github.com",
    "example@example.com",
}


def scan_text(text: str, include_ip: bool = False) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    for rule_name, pattern in RULES:
        if rule_name == "ipv4_private_or_public" and not include_ip:
            continue
        for match in pattern.finditer(text or ""):
            val = match.group(0)
            if rule_name == "email_address" and val.lower() in SAFE_ALLOWLIST_EMAILS:
                continue
            masked = val[:4] + "***" + val[-2:] if len(val) > 8 else "***"
            findings.append({"rule": rule_name, "preview": masked, "span": f"{match.start()}:{match.end()}"})
    return findings


def redact_text(text: str) -> Tuple[str, int]:
    out = text or ""
    count = 0
    for rule_name, pattern in RULES:
        if rule_name == "ipv4_private_or_public":
            continue
        def _repl(m: re.Match[str]) -> str:
            nonlocal count
            val = m.group(0)
            if rule_name == "email_address" and val.lower() in SAFE_ALLOWLIST_EMAILS:
                return val
            count += 1
            return f"[REDACTED_{rule_name.upper()}]"
        out = pattern.sub(_repl, out)
    return out, count


def scan_path(target: Path, include_ip: bool = False) -> Dict[str, List[Dict[str, str]]]:
    report: Dict[str, List[Dict[str, str]]] = {}
    files = [target] if target.is_file() else [p for p in target.rglob("*") if p.is_file() and p.suffix.lower() in {".txt", ".md", ".json", ".log", ".yaml", ".yml", ".env", ".py", ".ts", ".js"}]
    for fp in files:
        try:
            content = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        hits = scan_text(content, include_ip=include_ip)
        if hits:
            report[str(fp)] = hits
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Monosnap redact-check: zero-dependency secret & PII scanner")
    parser.add_argument("path", nargs="?", help="File or directory to scan")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    parser.add_argument("--include-ip", action="store_true", help="Also flag IPv4 addresses")
    parser.add_argument("--self-test", action="store_true", help="Run built-in unit self-test")
    args = parser.parse_args()

    if args.self_test:
        sample = "Leak test: " + "AKIA" + "IOSFODNN7EXAMPLE and user@private-corp.io plus support@monosnap.ai"
        hits = scan_text(sample)
        rules_hit = {h["rule"] for h in hits}
        assert "aws_access_key" in rules_hit and "email_address" in rules_hit
        redacted, n = redact_text(sample)
        assert n == 2 and "support@monosnap.ai" in redacted and "AKIA" not in redacted
        print("REDACT_CHECK_SELF_TEST_PASS findings=2 allowlist_preserved=1")
        return 0

    if not args.path:
        data = sys.stdin.read()
        hits = scan_text(data, include_ip=args.include_ip)
        if args.json:
            print(json.dumps({"findings": hits, "count": len(hits)}, indent=2))
        else:
            print(f"findings={len(hits)}")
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
