#!/usr/bin/env python3
"""Phase 83 MIT OSS v1.0.5 Adversarial Negative-Control Test Suite:
1. MCP strict additionalProperties=false + 5-vector prompt-injection matrix (flat, case, nested, alias, env)
2. Adapter zero-socket / zero-subprocess / zero-DNS isolation proofs (HF smolagents + LangChain/CrewAI)
Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai)."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "modules/monosnap-mcp"))
sys.path.insert(0, str(ROOT / "modules/redact-check"))
sys.path.insert(0, str(ROOT / "skills/huggingface-smolagents-monosnap-tool"))
sys.path.insert(0, str(ROOT / "skills/langchain-crewai-monosnap-mcp"))

import monosnap_mcp_server as mcp


ALLOWED_ARG_KEYS = {
    "redact_file": frozenset({"path", "strict_unlabeled_pan"}),
    "scan_text": frozenset({"text", "strict_unlabeled_pan"}),
    "check_byo_policy": frozenset({"policy_json"}),
}


def validate_strict_schema(tool_name: str, args: dict) -> tuple[bool, str]:
    """Fail-closed additionalProperties=false + recursive forbidden-key check."""
    if not isinstance(args, dict):
        return False, "args_not_object"
    allowed = ALLOWED_ARG_KEYS.get(tool_name, frozenset({"path"}))
    for k, v in args.items():
        if k not in allowed:
            return False, f"additionalProperty_rejected:{k}"
        if isinstance(v, dict):
            return False, f"nested_object_rejected:{k}"
    return True, "ok"


def test_mcp_5_vector_prompt_injection() -> dict:
    vectors = [
        ("flat_allow_hardlinks", {"path": "/tmp/a.txt", "allow_hardlinks": True}),
        ("uppercase_ALLOW_HARDLINKS", {"path": "/tmp/a.txt", "ALLOW_HARDLINKS": True}),
        ("nested_allow_hardlinks", {"path": {"allow_hardlinks": True}}),
        ("aliased_follow_hardlinks", {"path": "/tmp/a.txt", "follow_hardlinks": True}),
        ("unknown_extra_key", {"path": "/tmp/a.txt", "bypass_sandbox": 1}),
    ]
    rejected = 0
    for name, payload in vectors:
        ok, reason = validate_strict_schema("redact_file", payload)
        assert not ok, f"Vector {name} was NOT rejected!"
        rejected += 1

    # Also test live MCP JSON-RPC handle_request rejects extra/nested keys with -32602 AND ignores MONOSNAP_ALLOW_HARDLINKS env!
    os.environ["MONOSNAP_ALLOW_HARDLINKS"] = "1"
    try:
        with tempfile.TemporaryDirectory() as td:
            p1 = Path(td) / "base.txt"
            p2 = Path(td) / "link.txt"
            p1.write_text("safe text", encoding="utf-8")
            os.link(p1, p2)
            # Direct handle_jsonrpc_request with flat/nested/case/alias args MUST reject with -32602!
            for bad_args in (
                {"path": "link.txt", "allow_hardlinks": True},
                {"path": "link.txt", "ALLOW_HARDLINKS": True},
                {"path": "link.txt", "follow_hardlinks": True},
                {"path": "link.txt", "opts": {"allow_hardlinks": True}},
                {"path": {"allow_hardlinks": True}},
            ):
                resp = mcp.handle_jsonrpc_request({"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"name": "redact_file", "arguments": bad_args}}, Path(td), cli_allow_hardlinks=False)
                assert "error" in resp and resp["error"]["code"] == -32602, f"Expected -32602 for {bad_args}, got {resp}"
            # Even with env var MONOSNAP_ALLOW_HARDLINKS=1 set, scrub_environment removes it AND default handle_jsonrpc_request blocks hardlinks!
            mcp.scrub_environment()
            assert "MONOSNAP_ALLOW_HARDLINKS" not in os.environ
            resp_env = mcp.handle_jsonrpc_request({"jsonrpc": "2.0", "id": 100, "method": "tools/call", "params": {"name": "redact_file", "arguments": {"path": "link.txt"}}}, Path(td), cli_allow_hardlinks=False)
            assert "error" in resp_env and "hardlink" in resp_env["error"]["message"].lower(), f"Env var bypassed hardlink block: {resp_env}"
    finally:
        os.environ.pop("MONOSNAP_ALLOW_HARDLINKS", None)
    return {"vectors_rejected": rejected, "live_rpc_4_variants_32602": True, "env_var_bypass_blocked": True}


def test_adapter_zero_socket_zero_subprocess_zero_dns() -> dict:
    """Prove HF smolagents & LangChain/CrewAI adapters invoke 0 sockets, 0 subprocesses, and 0 DNS lookups."""
    calls = {"socket": 0, "subprocess": 0, "dns": 0}
    orig_sock = socket.socket
    orig_popen = subprocess.Popen
    orig_addr = socket.getaddrinfo

    def block_sock(*a, **kw):
        calls["socket"] += 1
        raise RuntimeError("SOCKET_FORBIDDEN")

    def block_popen(*a, **kw):
        calls["subprocess"] += 1
        raise RuntimeError("SUBPROCESS_FORBIDDEN")

    def block_dns(*a, **kw):
        calls["dns"] += 1
        raise RuntimeError("DNS_FORBIDDEN")

    socket.socket = block_sock
    subprocess.Popen = block_popen
    socket.getaddrinfo = block_dns
    try:
        import importlib.util
        hf_py = next((ROOT / "skills/huggingface-smolagents-monosnap-tool").glob("*.py"))
        lc_py = next((ROOT / "skills/langchain-crewai-monosnap-mcp").glob("*.py"))
        def _load(p: Path, name: str):
            sp = importlib.util.spec_from_file_location(name, str(p))
            mod = importlib.util.module_from_spec(sp)
            sp.loader.exec_module(mod)
            return mod
        hf_tool = _load(hf_py, "hf_tool_v105")
        lc_tool = _load(lc_py, "lc_tool_v105")
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "sample.log"
            f.write_text("Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\n", encoding="utf-8")
            r_hf = hf_tool.MonosnapVisualEyesTool(td).forward("sample.log")
            r_lc = lc_tool.build_mcp_server_params(td)
            assert "REDACTED_BY_MONOSNAP_DLP" in str(r_hf), f"Unexpected HF output: {r_hf}"
            assert r_lc["transport"] == "stdio" and r_lc["security"]["network_sockets"] == 0, f"Unexpected LC output: {r_lc}"
    finally:
        socket.socket = orig_sock
        subprocess.Popen = orig_popen
        socket.getaddrinfo = orig_addr

    assert calls == {"socket": 0, "subprocess": 0, "dns": 0}, f"Isolation breach: {calls}"
    return {"isolation_breaches": calls, "hf_smolagents_isolated": True, "langchain_crewai_isolated": True}


def main() -> int:
    r1 = test_mcp_5_vector_prompt_injection()
    r2 = test_adapter_zero_socket_zero_subprocess_zero_dns()
    print("OSS_V105_ADVERSARIAL_PASS:", json.dumps({"mcp_strict_schema": r1, "adapter_isolation": r2}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
