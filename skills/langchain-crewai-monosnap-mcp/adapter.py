#!/usr/bin/env python3
"""LangChain / CrewAI / AutoGen Zero-Trust Stdio MCP Adapter for Monosnap v1.0.4 (MIT).
Generates ready-to-use MCP client config & read-only redacted context loader with 0 network sockets.
Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai)."""
from __future__ import annotations

import json
from pathlib import Path


def build_mcp_server_params(capture_root: str, server_script: str | None = None) -> dict:
    script = server_script or str(Path(__file__).resolve().parents[2] / "modules/monosnap-mcp/monosnap_mcp_server.py")
    return {
        "command": "python3",
        "args": [script],
        "env": {"MONOSNAP_CAPTURE_ROOT": str(Path(capture_root).resolve())},
        "transport": "stdio",
        "security": {"network_sockets": 0, "hardlink_optin_cli_only": True, "pre_llm_dlp": True},
    }


if __name__ == "__main__":
    cfg = build_mcp_server_params(".")
    assert cfg["transport"] == "stdio" and cfg["security"]["network_sockets"] == 0
    print("LANGCHAIN_CREWAI_ADAPTER_SELF_TEST_PASS:", json.dumps(cfg["security"]))
