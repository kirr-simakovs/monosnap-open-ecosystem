#!/usr/bin/env python3
"""Monosnap Open Ecosystem — Read-Only Local Stdio MCP Server (MIT License)

Exposes strictly sanitized local Monosnap capture metadata & redacted OCR text
to Cursor, Claude Desktop, and Google Antigravity over local JSON-RPC 2.0 stdio.
Zero outbound network sockets. Zero file mutations. Fail-closed path traversal guard.

Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List

SERVER_INFO = {"name": "monosnap-local-mcp", "version": "0.1.0"}
ALLOWED_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp"}
ALLOWED_OCR_EXTS = {".txt", ".ocr.txt", ".json"}

SECRET_PATTERNS = [
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\bsk_(?:live|test)_[0-9a-zA-Z]{16,}\b"), "[REDACTED_STRIPE_KEY]"),
    (re.compile(r"\b(?:ghp_[0-9A-Za-z]{20,}|github_pat_[0-9A-Za-z_]{20,})\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\bsk-[A-Za-z0-9\-_]{20,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"Bearer\s+eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+"), "Bearer [REDACTED_JWT]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
]


def redact_strict(text: str) -> Dict[str, Any]:
    out = text or ""
    total = 0
    for pat, repl in SECRET_PATTERNS:
        out, n = pat.subn(repl, out)
        total += n
    return {"text": out, "redactions_applied": total}


def resolve_capture_root(custom_dir: str | None = None) -> Path:
    raw = custom_dir or os.environ.get("MONOSNAP_CAPTURE_DIR") or str(Path.home() / "Desktop")
    return Path(raw).expanduser().resolve()


def safe_child(root: Path, rel_name: str) -> Path:
    candidate = (root / rel_name).resolve()
    try:
        candidate.relative_to(root)
    except ValueError as exc:
        raise PermissionError("Path traversal outside MONOSNAP_CAPTURE_DIR blocked") from exc
    return candidate


def tool_list_recent_captures(root: Path, limit: int = 10) -> Dict[str, Any]:
    limit = max(1, min(int(limit), 25))
    items: List[Dict[str, Any]] = []
    if root.exists() and root.is_dir():
        files = [p for p in root.iterdir() if p.is_file() and p.suffix.lower() in ALLOWED_IMAGE_EXTS]
        files.sort(key=lambda p: p.stat().st_mtime, reverse=True)
        for p in files[:limit]:
            st = p.stat()
            ocr_sidecar = p.with_suffix(p.suffix + ".ocr.txt")
            items.append({
                "name": p.name,
                "size_bytes": st.st_size,
                "mtime_epoch": int(st.st_mtime),
                "has_ocr_sidecar": ocr_sidecar.exists(),
            })
    return {"capture_dir": str(root), "count": len(items), "captures": items, "network_sockets": 0}


def tool_get_redacted_ocr_text(root: Path, filename: str) -> Dict[str, Any]:
    target = safe_child(root, filename)
    if not target.exists() or not target.is_file():
        return {"error": "file_not_found", "filename": filename}
    if target.suffix.lower() not in {".txt", ".json"} and not target.name.endswith(".ocr.txt"):
        return {"error": "unsupported_sidecar_type", "allowed": sorted(ALLOWED_OCR_EXTS)}
    raw = target.read_text(encoding="utf-8", errors="ignore")[:32768]
    red = redact_strict(raw)
    digest = hashlib.sha256(red["text"].encode("utf-8")).hexdigest()[:16]
    return {
        "filename": target.name,
        "redacted_text": red["text"],
        "redactions_applied": red["redactions_applied"],
        "sanitized_sha256_prefix": digest,
        "strict_dlp_enforced": True,
    }


TOOLS_SCHEMA = [
    {
        "name": "list_recent_captures",
        "description": "List recent local Monosnap screenshot filenames & metadata (strictly read-only, bounded to MONOSNAP_CAPTURE_DIR).",
        "inputSchema": {
            "type": "object",
            "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 25, "default": 10}},
        },
    },
    {
        "name": "get_redacted_ocr_text",
        "description": "Read a local .ocr.txt sidecar with mandatory pre-LLM secret/PII redaction and fail-closed path traversal protection.",
        "inputSchema": {
            "type": "object",
            "properties": {"filename": {"type": "string"}},
            "required": ["filename"],
        },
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
        (root / "shot1.png.ocr.txt").write_text("API error with " + "AKIA" + "IOSFODNN7EXAMPLE for dev@corp.example", encoding="utf-8")
        r_init = handle_rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize"}, root)
        assert r_init["result"]["serverInfo"]["name"] == "monosnap-local-mcp"
        r_list = handle_rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list_recent_captures", "arguments": {"limit": 5}}}, root)
        listed = json.loads(r_list["result"]["content"][0]["text"])
        assert listed["count"] == 1 and listed["captures"][0]["has_ocr_sidecar"] is True
        r_ocr = handle_rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_redacted_ocr_text", "arguments": {"filename": "shot1.png.ocr.txt"}}}, root)
        ocr = json.loads(r_ocr["result"]["content"][0]["text"])
        assert ocr["redactions_applied"] == 2 and "AKIA" not in ocr["redacted_text"] and "@" not in ocr["redacted_text"]
        r_trav = handle_rpc({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "get_redacted_ocr_text", "arguments": {"filename": "../../etc/passwd"}}}, root)
        assert "error" in r_trav and r_trav["error"]["code"] == -32001
    print("MONOSNAP_MCP_SELF_TEST_PASS rpc=4/4 redactions=2 traversal_blocked=1 network_sockets=0")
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
        resp = handle_rpc(req, root)
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
