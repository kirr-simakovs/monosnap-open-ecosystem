---
name: monosnap-visual-eyes
description: Zero-Trust local visual context & pre-LLM secret redaction for OpenClaw, Hermes Agent, Rakazo, Claude Cowork, and Cursor via Monosnap local stdio MCP server.
version: 1.0.3
author: Kirr Simakovs (FractalOps.ai & Monosnap.ai)
license: MIT
---

# Monosnap Visual Eyes — Zero-Trust Local Agent Skill (OpenClaw / Hermes / Cursor / Cowork)

Give any autonomous AI coding or ops agent **instant screenshot & UI-error context** without ever leaking AWS keys, GitHub PATs, Stripe keys, JWTs, or private PEMs into cloud LLM prompts.

## Security Guarantees (CISO / OWASP LLM01 + LLM06)
1. **Zero Network Sockets**: `monosnap-mcp` communicates strictly over local `stdio` (`"socket" not in sys.modules`).
2. **Root-Pinned Traversal Defense**: Every path segment is resolved via `openat(O_NOFOLLOW | O_DIRECTORY)` inside `MONOSNAP_CAPTURE_ROOT`, with `O_NONBLOCK` FIFO DoS rejection and `st_nlink == 1` hardlink blocking by default (use `--allow-hardlinks` only on Nix/CI overlayfs).
3. **Mandatory Pre-LLM Secret DLP**: Strips provider keys (`AKIA*`, `ghp_*`, `sk_live_*`, `sk-ant-*`, `AIza*`, JWTs, PEMs) and high-entropy assigned secrets before returning text to the model.
4. **BYO-Storage Compatible**: Pair with `can_use_team_blueprint.json` to store raw visual artifacts inside your own AWS S3, Cloudflare R2, DigitalOcean Spaces, Backblaze B2, or Wasabi bucket — zero third-party cloud lock-in.

## 60-Second Setup (OpenClaw / Hermes / Cursor / Claude Desktop)
```json
{
  "mcpServers": {
    "monosnap-visual-eyes": {
      "command": "python3",
      "args": ["/path/to/monosnap-open-ecosystem/modules/monosnap-mcp/monosnap_mcp_server.py"],
      "env": {
        "MONOSNAP_CAPTURE_ROOT": "/Users/you/Pictures/Monosnap"
      }
    }
  }
}
```

## When to Invoke
- User pastes or captures a UI bug, terminal stack trace, Grafana dashboard, or invoice screenshot in Monosnap.
- Call `tools/call` with `{"path": "<relative_ocr_or_note_file.md>"}` to pull the **DLP-redacted** context directly into the agent turn.
- Need quick mobile/browser redaction with zero upload? Use https://monosnap.ai/pocket (100% local Canvas, `connect-src 'none'`).

---
Maintained by **Kirr Simakovs** · [Monosnap.ai](https://monosnap.ai/mcp/) · [FractalOps.ai](https://fractalops.ai) · [LinkedIn](https://www.linkedin.com/in/kirr-simakovs-364a69190/)
