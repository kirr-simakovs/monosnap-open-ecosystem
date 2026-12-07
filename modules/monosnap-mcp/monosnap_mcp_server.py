#!/usr/bin/env python3
"""Monosnap Open Ecosystem — Hardened Read-Only Local Stdio MCP Server v1.0.0 (MIT License)

Council 3/3 Hardening Included:
- Strict lstat / O_NOFOLLOW symlink rejection on EVERY path component inside MONOSNAP_CAPTURE_DIR
- Regex + Shannon-entropy secret & PII redaction BEFORE any OCR text reaches an LLM prompt
- Fail-closed 32 KiB payload cap & binary byte rejection
- Zero outbound network sockets, zero file mutations

Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai).
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List

SERVER_INFO = {"name": "monosnap-local-mcp", "version": "1.0.0"}
ALLOWED_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp"}
ALLOWED_OCR_EXTS = {".txt", ".ocr.txt", ".json"}
MAX_OCR_BYTES = 32768

SECRET_PATTERNS = [
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\bsk_(?:live|test)_[0-9a-zA-Z]{16,}\b"), "[REDACTED_STRIPE_KEY]"),
    (re.compile(r"\b(?:ghp_[0-9A-Za-z]{20,}|github_pat_[0-9A-Za-z_]{20,})\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\bsk-[A-Za-z0-9\-_]{20,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"Bearer\s+eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+"), "Bearer [REDACTED_JWT]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
]
ENTROPY_ASSIGN_RE = re.compile(
    r"(?i)(?:api[_-]?key|secret|token|password|auth)\s*[:=]\s*[\x22']?([A-Za-z0-9+/=_\-]{24,})[\x22']?"
)


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = float(len(s))
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def redact_strict(text: str) -> Dict[str, Any]:
    out = text or ""
    total = 0
    for pat, repl in SECRET_PATTERNS:
        out, n = pat.subn(repl, out)
        total += n

    def _ent_repl(m: re.Match[str]) -> str:
        nonlocal total
        cand = m.group(1)
        if shannon_entropy(cand) >= 4.1 and not cand.startswith("[REDACTED_"):
            total += 1
            return m.group(0).replace(cand, "[REDACTED_HIGH_ENTROPY]")
        return m.group(0)

    out = ENTROPY_ASSIGN_RE.sub(_ent_repl, out)
    return {"text": out, "redactions_applied": total}


def resolve_capture_root(custom_dir: str | None = None) -> Path:
    raw = custom_dir or os.environ.get("MONOSNAP_CAPTURE_DIR") or str(Path.home() / "Desktop")
    return Path(raw).expanduser().resolve()


def safe_child_nofollow(root: Path, rel_name: str) -> Path:
    """Reject traversal, absolute paths, and ANY symlink inside MONOSNAP_CAPTURE_DIR."""
    if not rel_name or rel_name.startswith("/") or ".." in Path(rel_name).parts:
        raise PermissionError("Path traversal or absolute path blocked")
    cur = root
    for part in Path(rel_name).parts:
        cur = cur / part
        if cur.is_symlink():
            raise PermissionError("Symlink access inside MONOSNAP_CAPTURE_DIR blocked (O_NOFOLLOW)")
    resolved = cur.resolve()
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise PermissionError("Resolved path escapes MONOSNAP_CAPTURE_DIR") from exc
    return resolved


def tool_list_recent_captures(root: Path, limit: int = 10) -> Dict[str, Any]:
    limit = max(1, min(int(limit), 25))
    items: List[Dict[str, Any]] = []
    if root.exists() and root.is_dir():
        files = [p for p in root.iterdir() if not p.is_symlink() and p.is_file() and p.suffix.lower() in ALLOWED_IMAGE_EXTS]
        files.sort(key=lambda p: p.stat().st_mtime, reverse=True)
        for p in files[:limit]:
            st = p.stat()
            ocr_sidecar = p.with_suffix(p.suffix + ".ocr.txt")
            items.append({
                "name": p.name,
                "size_bytes": st.st_size,
                "mtime_epoch": int(st.st_mtime),
                "has_ocr_sidecar": ocr_sidecar.exists() and not ocr_sidecar.is_symlink(),
            })
    return {"capture_dir": str(root), "count": len(items), "captures": items, "network_sockets": 0}


def tool_get_redacted_ocr_text(root: Path, filename: str) -> Dict[str, Any]:
    target = safe_child_nofollow(root, filename)
    if target.suffix.lower() not in {".txt", ".json"} and not target.name.endswith(".ocr.txt"):
        return {"error": "unsupported_sidecar_type", "allowed": sorted(ALLOWED_OCR_EXTS)}
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(target), flags)
    except FileNotFoundError:
        return {"error": "file_not_found", "filename": filename}
    except OSError as exc:
        raise PermissionError(f"Fail-closed O_NOFOLLOW open error: {exc.errno}") from exc
    try:
        raw_bytes = os.read(fd, MAX_OCR_BYTES + 1)
    finally:
        os.close(fd)
    if b"\x00" in raw_bytes:
        return {"error": "binary_sidecar_rejected"}
    truncated = len(raw_bytes) > MAX_OCR_BYTES
    raw = raw_bytes[:MAX_OCR_BYTES].decode("utf-8", errors="ignore")
    red = redact_strict(raw)
    digest = hashlib.sha256(red["text"].encode("utf-8")).hexdigest()[:16]
    return {
        "filename": target.name,
        "redacted_text": red["text"],
        "redactions_applied": red["redactions_applied"],
        "truncated_at_32kb": truncated,
        "sanitized_sha256_prefix": digest,
        "strict_dlp_enforced": True,
        "o_nofollow_enforced": True,
    }


TOOLS_SCHEMA = [
    {
        "name": "list_recent_captures",
        "description": "List recent local Monosnap screenshot filenames & metadata (strictly read-only, no symlinks).",
        "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 25, "default": 10}}},
    },
    {
        "name": "get_redacted_ocr_text",
        "description": "Read a local .ocr.txt sidecar with mandatory regex + Shannon-entropy redaction and O_NOFOLLOW symlink defense.",
        "inputSchema": {"type": "object", "properties": {"filename": {"type": "string"}}, "required": ["filename"]},
    },
]


def handle_rpc(req: Dict[str, Any], root: Path) -> Dict[str, Any]:
    rid = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2024-11-05", "serverInfo": SERVER_INFO, "capabilities": {"tools": {}}}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS_SCHEMA}}
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        try:
            if name == "list_recent_captures":
                payload = tool_list_recent_captures(root, limit=args.get("limit", 10))
            elif name == "get_redacted_ocr_text":
                payload = tool_get_redacted_ocr_text(root, filename=str(args.get("filename", "")))
            else:
                return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Unknown tool: {name}"}}
            return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(payload, indent=2)}]}}
        except PermissionError as exc:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32001, "message": str(exc)}}
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def self_test() -> int:
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        root = Path(td).resolve()
        (root / "shot1.png").write_bytes(b"\x89PNG\r\n\x1a\n")
        (root / "shot1.png.ocr.txt").write_text(
            "Err " + "AKIA" + "IOSFODNN7EXAMPLE dev@corp.example secret=8kQ2mZ9pX4vR1wN6cB3yT5hJ0dL7fA4e",
            encoding="utf-8",
        )
        # Create symlink pointing outside root
        outside = Path(td).parent / "_monosnap_outside_probe.txt"
        (root / "evil_sym.txt").symlink_to(outside)

        r_ocr = handle_rpc({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_redacted_ocr_text", "arguments": {"filename": "shot1.png.ocr.txt"}}}, root)
        ocr = json.loads(r_ocr["result"]["content"][0]["text"])
        assert ocr["redactions_applied"] == 3 and "8kQ2mZ9p" not in ocr["redacted_text"] and ocr["o_nofollow_enforced"] is True

        r_trav = handle_rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "get_redacted_ocr_text", "arguments": {"filename": "../../etc/passwd"}}}, root)
        assert r_trav["error"]["code"] == -32001

        r_sym = handle_rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_redacted_ocr_text", "arguments": {"filename": "evil_sym.txt"}}}, root)
        assert r_sym["error"]["code"] == -32001

    print("MONOSNAP_MCP_V100_SELF_TEST_PASS redactions=3 entropy=1 traversal_blocked=1 symlink_blocked=1 sockets=0")
    return 0


def main() -> int:
    if "--self-test" in sys.argv:
        return self_test()
    root = resolve_capture_root()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        sys.stdout.write(json.dumps(handle_rpc(req, root)) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
