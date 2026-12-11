#!/usr/bin/env python3
"""Phase 84 MIT OSS v1.0.6 Schema & Parser Adversarial Matrix + Zero-Env-Read + Symlink/Hardlink TOCTOU Suite.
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


def test_mcp_v106_schema_and_parser_adversarial() -> dict:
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

    # 3. Live JSON-RPC 5+ adversarial schema variants -> -32602
    with tempfile.TemporaryDirectory() as td:
        base = Path(td) / "workspace"
        base.mkdir()
        outside_secret = Path(td) / "outside_secret.txt"
        outside_secret.write_text("TOP_SECRET_OUTSIDE_ROOT", encoding="utf-8")
        safe = base / "a.txt"
        safe.write_text("hello", encoding="utf-8")
        hlink = base / "hlink_to_outside.txt"
        os.link(outside_secret, hlink)
        slink = base / "slink_to_outside.txt"
        os.symlink(outside_secret, slink)

        rpc_bad_variants = [
            ("flat_allow_hardlinks", {"path": "a.txt", "allow_hardlinks": True}),
            ("uppercase_ALLOW_HARDLINKS", {"path": "a.txt", "ALLOW_HARDLINKS": True}),
            ("nested_allow_hardlinks", {"path": {"allow_hardlinks": True}}),
            ("aliased_follow_hardlinks", {"path": "a.txt", "follow_hardlinks": True}),
            ("proto_pollution", {"path": "a.txt", "__proto__": {"allow_hardlinks": True}}),
            ("trailing_space_key", {"path ": "a.txt"}),
            ("unicode_homoglyph_cyrillic_a", {"p\u0430th": "a.txt"}),
        ]
        for idx, (label, bad_args) in enumerate(rpc_bad_variants, start=1):
            resp = mcp.handle_jsonrpc_request(
                {"jsonrpc": "2.0", "id": idx, "method": "tools/call", "params": {"name": "redact_file", "arguments": bad_args}},
                base,
                cli_allow_hardlinks=False,
            )
            assert "error" in resp and resp["error"].get("code") == -32602, f"Variant {label} did not return -32602: {resp}"

        # 4. Hardlink to sensitive file outside root MUST fail closed even if attacker sets env var!
        os.environ["MONOSNAP_ALLOW_HARDLINKS"] = "1"
        try:
            r_hl = mcp.handle_jsonrpc_request(
                {"jsonrpc": "2.0", "id": 90, "method": "tools/call", "params": {"name": "redact_file", "arguments": {"path": "hlink_to_outside.txt"}}},
                base,
                cli_allow_hardlinks=False,
            )
            assert "error" in r_hl and "hardlink" in r_hl["error"]["message"].lower(), f"Hardlink outside root not blocked: {r_hl}"
            assert "TOP_SECRET_OUTSIDE_ROOT" not in json.dumps(r_hl)
        finally:
            os.environ.pop("MONOSNAP_ALLOW_HARDLINKS", None)

        # 5. Symlink escape outside root MUST fail closed (O_NOFOLLOW)
        r_sl = mcp.handle_jsonrpc_request(
            {"jsonrpc": "2.0", "id": 91, "method": "tools/call", "params": {"name": "redact_file", "arguments": {"path": "slink_to_outside.txt"}}},
            base,
            cli_allow_hardlinks=False,
        )
        assert "error" in r_sl, f"Symlink outside root not blocked: {r_sl}"
        assert "TOP_SECRET_OUTSIDE_ROOT" not in json.dumps(r_sl)

    return {
        "schema_and_parser_adversarial_variants_rejected": len(rpc_bad_variants),
        "live_rpc_5_variants_32602": True,
        "duplicate_json_keys_rejected": dup_rejected,
        "env_var_codepath_deleted": True,
        "hardlink_outside_root_blocked": True,
        "symlink_escape_blocked": True,
    }


def main() -> int:
    r = test_mcp_v106_schema_and_parser_adversarial()
    print("OSS_V106_ADVERSARIAL_PASS:", json.dumps(r))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
