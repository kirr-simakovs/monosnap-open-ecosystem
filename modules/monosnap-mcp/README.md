# `monosnap-mcp` (`v1.1.2`) — Read-Only Local Stdio MCP Server

Connect local Monosnap captures & Apple Vision OCR sidecars to **Cursor**, **Claude Desktop**, or **Google Antigravity** over pure local stdio JSON-RPC 2.0 (`protocolVersion: 2025-11-25`, compatible with `2025-03-26`) — with `initialize.result.instructions`, **mandatory pre-LLM secret/PII redaction**, **0 outbound sockets**, **FD-pinned `openat(O_NOFOLLOW|O_DIRECTORY)` traversal**, and **zero-oracle metadata/search hardening**.

## Included Read-Only Tools (4)

All 4 tools declare MCP `ToolAnnotations` (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`) and strict `additionalProperties: false` input schemas:

1. `read_sanitized_capture(path)` — Read a single UTF-8 capture/sidecar file (`<= 32 KiB`) with mandatory pre-LLM secret/PII redaction.
2. `list_captures(subdir?, extension?, limit?, offset?, max_depth?)` — Bounded, sorted directory listing pinned to root FD (skips symlinks, hardlinks, FIFOs, and device nodes).
3. `search_captures(query, subdir?, extension?, limit?, case_sensitive?)` — Pre-LLM redacted text search across local captures; strips secrets prior to matching and blocks `[REDACTED:*]` marker oracle probing.
4. `get_capture_metadata(path)` — Zero-oracle file metadata (`sanitized_size_bytes`, `sanitized_sha256`, `mtime_utc`, `line_count`, `char_count`) without returning raw content, raw-size deltas, or secret-count side channels.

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
      "env": { "MONOSNAP_CAPTURE_ROOT": "~/Pictures/Monosnap" }
    }
  }
}
```

- Interactive guide & animated demo: https://monosnap.ai/mcp/
- Multi-agent AI Lab research: https://fractalops.ai/ai-lab
