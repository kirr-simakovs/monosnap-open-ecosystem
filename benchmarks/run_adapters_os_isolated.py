#!/usr/bin/env python3
"""Standalone adapter runner invoked inside OS-isolated network namespace (`docker --network none` + `strace`)."""
from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "modules/monosnap-mcp"))
sys.path.insert(0, str(ROOT / "modules/redact-check"))

hf_py = next((ROOT / "skills/huggingface-smolagents-monosnap-tool").glob("*.py"))
lc_py = next((ROOT / "skills/langchain-crewai-monosnap-mcp").glob("*.py"))

def _load(p: Path, name: str):
    sp = importlib.util.spec_from_file_location(name, str(p))
    mod = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(mod)
    return mod

hf_tool = _load(hf_py, "hf_tool_v106")
lc_tool = _load(lc_py, "lc_tool_v106")

with tempfile.TemporaryDirectory() as td:
    f = Path(td) / "sample.log"
    f.write_text("Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\n", encoding="utf-8")
    r_hf = hf_tool.MonosnapVisualEyesTool(td).forward("sample.log")
    r_lc = lc_tool.build_mcp_server_params(td)
    assert "REDACTED_BY_MONOSNAP_DLP" in str(r_hf), f"Unexpected HF output: {r_hf}"
    assert r_lc["transport"] == "stdio" and r_lc["security"]["network_sockets"] == 0, f"Unexpected LC output: {r_lc}"

print("OS_ISOLATED_ADAPTERS_OK:", json.dumps({"hf_smolagents": True, "langchain_crewai": True}))
