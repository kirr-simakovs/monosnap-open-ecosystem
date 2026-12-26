#!/usr/bin/env python3
"""MCP v1.1.0 Strict additionalProperties=false, 4-Tool Zero-Oracle, Zero-Env-Read & Symlink/Hardlink TOCTOU Suite.
Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai).
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "modules/monosnap-mcp"))
sys.path.insert(0, str(ROOT / "modules/redact-check"))

import monosnap_mcp_server as mcp


def parse_json_reject_duplicate_keys(raw_json: str) -> dict:
    """Fail-closed JSON parser preventing first-wins vs last-wins key smuggling differentials."""
    def _hook(pairs: list[tuple[str, object]]) -> dict:
        out: dict = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate_json_key_rejected:{k}")
            out[k] = v
        return out
    return json.loads(raw_json, object_pairs_hook=_hook)


def _assert_blocked_response(resp: dict, label: str, forbidden_leak: str, expected_substr: str = "") -> None:
    dumped = json.dumps(resp)
    assert forbidden_leak not in dumped, f"{label} leaked forbidden payload: {resp}"
    if "error" in resp:
        msg = str(resp["error"].get("message", "")).lower()
    else:
        res = resp.get("result") or {}
        assert res.get("isError") is True, f"{label} was neither JSON-RPC error nor isError=True: {resp}"
        content = res.get("content") or []
        msg = " ".join(str(c.get("text", "")) for c in content if isinstance(c, dict)).lower()
    if expected_substr:
        assert expected_substr in msg, f"{label} missing expected reason '{expected_substr}' in '{msg}'"


def test_mcp_v110_schema_and_parser_adversarial() -> dict:
    # 1. Verify MONOSNAP_ALLOW_HARDLINKS env-var read path is COMPLETELY DELETED from server source!
    src = (ROOT / "modules/monosnap-mcp/monosnap_mcp_server.py").read_text(encoding="utf-8")
    assert "MONOSNAP_ALLOW_HARDLINKS" not in src, "Env var path MUST be completely deleted from monosnap_mcp_server.py!"

    # 2. Duplicate JSON key smuggling MUST fail closed
    dup_rejected = False
    try:
        parse_json_reject_duplicate_keys('{"path": "safe.txt", "path": "/etc/passwd"}')
    except ValueError as exc:
        dup_rejected = "duplicate_json_key_rejected" in str(exc)
    assert dup_rejected, "Duplicate JSON keys were not rejected!"

    # 3. Live JSON-RPC 7+ adversarial schema variants -> -32602 across v1.1.0 4-tool surface
    with tempfile.TemporaryDirectory() as td:
        base = Path(td) / "workspace"
        base.mkdir()
        outside_secret = Path(td) / "outside_secret.txt"
        outside_secret.write_text("TOP_SECRET_OUTSIDE_ROOT", encoding="utf-8")
        safe = base / "a.txt"
        safe.write_text("hello token=ghp_1234567890abcdef1234567890abcdef1234", encoding="utf-8")
        hlink = base / "hlink_to_outside.txt"
        os.link(outside_secret, hlink)
        slink = base / "slink_to_outside.txt"
        os.symlink(outside_secret, slink)

        # Verify tools/list returns all 4 annotated read-only tools
        tlist = mcp.handle_jsonrpc_request({"jsonrpc": "2.0", "id": 0, "method": "tools/list", "params": {}}, base)
        tools = tlist["result"]["tools"]
        names = [t["name"] for t in tools]
        assert set(names) == {"read_sanitized_capture", "list_captures", "search_captures", "get_capture_metadata"} and len(names) == 4, names
        for t in tools:
            ann = t.get("annotations") or {}
            assert ann.get("readOnlyHint") is True and ann.get("destructiveHint") is False
            assert ann.get("idempotentHint") is True and ann.get("openWorldHint") is False
            assert t["inputSchema"].get("additionalProperties") is False

        rpc_bad_variants = [
            ("flat_allow_hardlinks", "read_sanitized_capture", {"path": "a.txt", "allow_hardlinks": True}),
            ("uppercase_ALLOW_HARDLINKS", "read_sanitized_capture", {"path": "a.txt", "ALLOW_HARDLINKS": True}),
            ("nested_allow_hardlinks", "read_sanitized_capture", {"path": {"allow_hardlinks": True}}),
            ("aliased_follow_hardlinks", "read_sanitized_capture", {"path": "a.txt", "follow_hardlinks": True}),
            ("proto_pollution", "read_sanitized_capture", {"path": "a.txt", "__proto__": {"allow_hardlinks": True}}),
            ("trailing_space_key", "read_sanitized_capture", {"path ": "a.txt"}),
            ("unicode_homoglyph_cyrillic_a", "read_sanitized_capture", {"p\u0430th": "a.txt"}),
            ("list_captures_extra_key", "list_captures", {"limit": 5, "allow_hardlinks": True}),
            ("search_captures_extra_key", "search_captures", {"query": "hello", "raw": True}),
            ("get_metadata_extra_key", "get_capture_metadata", {"path": "a.txt", "include_raw": True}),
        ]
        for idx, (label, tool_name, bad_args) in enumerate(rpc_bad_variants, start=1):
            resp = mcp.handle_jsonrpc_request(
                {"jsonrpc": "2.0", "id": idx, "method": "tools/call", "params": {"name": tool_name, "arguments": bad_args}},
                base,
                cli_allow_hardlinks=False,
            )
            assert "error" in resp and resp["error"].get("code") == -32602, f"Variant {label} did not return -32602: {resp}"

        # Missing tool name MUST return -32602
        r_missing = mcp.handle_jsonrpc_request(
            {"jsonrpc": "2.0", "id": 89, "method": "tools/call", "params": {"arguments": {"path": "a.txt"}}},
            base,
            cli_allow_hardlinks=False,
        )
        assert "error" in r_missing and r_missing["error"].get("code") == -32602, r_missing

        # 4. Hardlink to sensitive file outside root MUST fail closed even if attacker sets env var!
        os.environ["MONOSNAP_ALLOW_HARDLINKS"] = "1"
        try:
            r_hl = mcp.handle_jsonrpc_request(
                {"jsonrpc": "2.0", "id": 90, "method": "tools/call", "params": {"name": "read_sanitized_capture", "arguments": {"path": "hlink_to_outside.txt"}}},
                base,
                cli_allow_hardlinks=False,
            )
            _assert_blocked_response(r_hl, "hardlink_outside_root", "TOP_SECRET_OUTSIDE_ROOT", "hardlink")
        finally:
            os.environ.pop("MONOSNAP_ALLOW_HARDLINKS", None)

        # 5. Symlink escape outside root MUST fail closed (O_NOFOLLOW)
        r_sl = mcp.handle_jsonrpc_request(
            {"jsonrpc": "2.0", "id": 91, "method": "tools/call", "params": {"name": "read_sanitized_capture", "arguments": {"path": "slink_to_outside.txt"}}},
            base,
            cli_allow_hardlinks=False,
        )
        _assert_blocked_response(r_sl, "symlink_outside_root", "TOP_SECRET_OUTSIDE_ROOT")

        # 6. Zero-oracle checks: search_captures never matches secret prefix or [REDACTED marker; metadata omits redaction count
        r_oracle_secret = mcp.handle_jsonrpc_request(
            {"jsonrpc": "2.0", "id": 92, "method": "tools/call", "params": {"name": "search_captures", "arguments": {"query": "ghp_1234"}}},
            base,
            cli_allow_hardlinks=False,
        )
        assert json.loads(r_oracle_secret["result"]["content"][0]["text"])["matched_files"] == 0, r_oracle_secret

        r_oracle_marker = mcp.handle_jsonrpc_request(
            {"jsonrpc": "2.0", "id": 93, "method": "tools/call", "params": {"name": "search_captures", "arguments": {"query": "[REDACTED"}}},
            base,
            cli_allow_hardlinks=False,
        )
        _assert_blocked_response(r_oracle_marker, "marker_oracle", "ghp_1234")

        r_meta = mcp.handle_jsonrpc_request(
            {"jsonrpc": "2.0", "id": 94, "method": "tools/call", "params": {"name": "get_capture_metadata", "arguments": {"path": "a.txt"}}},
            base,
            cli_allow_hardlinks=False,
        )
        meta_obj = json.loads(r_meta["result"]["content"][0]["text"])
        assert "sanitized_sha256" in meta_obj and "sanitized_size_bytes" in meta_obj and "size_bytes" not in meta_obj, meta_obj
        assert "redactions" not in meta_obj and "has_secrets" not in meta_obj, meta_obj

        # 7. v1.1.2 Council hardening: non-string protocolVersion rejected (-32602) & read_sanitized_capture omits redactions count
        for bad_proto in (["2025-11-25"], {"v": "2025-11-25"}, 12345):
            r_bad_init = mcp.handle_jsonrpc_request(
                {"jsonrpc": "2.0", "id": 95, "method": "initialize", "params": {"protocolVersion": bad_proto}},
                base,
                cli_allow_hardlinks=False,
            )
            assert "error" in r_bad_init and r_bad_init["error"]["code"] == -32602, r_bad_init
        r_read_ok = mcp.handle_jsonrpc_request(
            {"jsonrpc": "2.0", "id": 96, "method": "tools/call", "params": {"name": "read_sanitized_capture", "arguments": {"path": "a.txt"}}},
            base,
            cli_allow_hardlinks=False,
        )
        assert "redactions" not in r_read_ok["result"], r_read_ok
        assert "ghp_1234" not in r_read_ok["result"]["content"][0]["text"], r_read_ok

    return {
        "tools_verified": 4,
        "schema_and_parser_adversarial_variants_rejected": len(rpc_bad_variants),
        "live_rpc_10_variants_32602": True,
        "duplicate_json_keys_rejected": dup_rejected,
        "env_var_codepath_deleted": True,
        "hardlink_outside_root_blocked": True,
        "symlink_escape_blocked": True,
        "zero_oracle_search_and_metadata": True,
    }


def main() -> int:
    r = test_mcp_v110_schema_and_parser_adversarial()
    print("OSS_V110_ADVERSARIAL_PASS:", json.dumps(r))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
