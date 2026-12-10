#!/usr/bin/env python3
"""Monosnap Visual Eyes Tool for Hugging Face `smolagents` (MIT · Zero-Trust Local Pre-LLM DLP).
Works standalone or as a `smolagents.Tool` wrapper around `monosnap-mcp` (0 network sockets, root-pinned openat O_NOFOLLOW).
Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai)."""
from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "modules" / "monosnap-mcp"))
import monosnap_mcp_server as mcp


class MonosnapVisualEyesTool:
    name = "monosnap_visual_eyes"
    description = (
        "Read a Monosnap screenshot OCR/annotation note from a pinned local capture directory "
        "with mandatory pre-LLM secret redaction (AWS/GitHub/Stripe/JWT/PEM/high-entropy) and zero network sockets."
    )
    inputs = {"relative_path": {"type": "string", "description": "Relative path inside MONOSNAP_CAPTURE_ROOT"}}
    output_type = "string"

    def __init__(self, capture_root: str | Path):
        self.capture_root = Path(capture_root).resolve()

    def forward(self, relative_path: str) -> str:
        raw = mcp.read_capture_safe(self.capture_root, relative_path, allow_hardlinks=False)
        clean, redactions = mcp.redact_before_llm(raw)
        return f"[monosnap-dlp redactions={redactions} sockets=0]\n{clean}"


if __name__ == "__main__":
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        p = Path(td)
        (p / "bug.md").write_text("Trace key=" + "AK" + "IA1234567890ABCDEF\n", encoding="utf-8")
        res = MonosnapVisualEyesTool(p).forward("bug.md")
        assert "[REDACTED_BY_MONOSNAP_DLP]" in res and "AK" + "IA" not in res
        print("HF_SMOLAGENT_TOOL_SELF_TEST_PASS")
