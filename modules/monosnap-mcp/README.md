# `monosnap-mcp` — Read-Only Local Stdio MCP Server

Connect local Monosnap 7.1 captures & Apple Vision OCR sidecars to **Cursor**, **Claude Desktop**, or **Google Antigravity** over pure local stdio JSON-RPC 2.0 — with **mandatory pre-LLM secret/PII redaction**, **0 outbound sockets**, and **fail-closed path traversal defense**.

## Quick Test
```bash
python3 modules/monosnap-mcp/monosnap_mcp_server.py --self-test
```

## Cursor / Claude Desktop `mcp.json`
```json
{
  "mcpServers": {
    "monosnap-local": {
      "command": "python3",
      "args": ["/path/to/monosnap-open-ecosystem/modules/monosnap-mcp/monosnap_mcp_server.py"],
      "env": { "MONOSNAP_CAPTURE_DIR": "~/Pictures/Monosnap" }
    }
  }
}
```

- Interactive guide & animated demo: https://monosnap.ai/mcp/
- Multi-agent AI Lab research: https://fractalops.ai/ai-lab
