# Monosnap Open Ecosystem (`v1.1.3`)

[![kirr-simakovs/monosnap-open-ecosystem MCP server](https://glama.ai/mcp/servers/kirr-simakovs/monosnap-open-ecosystem/badges/score.svg)](https://glama.ai/mcp/servers/kirr-simakovs/monosnap-open-ecosystem) [![Official MCP Registry v1.1.3](https://img.shields.io/badge/MCP_Registry-v1.1.3_ACTIVE-10b981)](https://registry.modelcontextprotocol.io/v0/servers?search=monosnap)

Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai). All Rights Reserved.

- **Author**: Kirr Simakovs (https://www.linkedin.com/in/kirr-simakovs-364a69190/ | https://github.com/kirr-simakovs)
- **Website**: https://monosnap.ai | **AI Lab**: https://fractalops.ai | **Contact**: `ai-lab@monosnap.ai`
- **License**: MIT (`LICENSE`) | **Security**: `SECURITY.md`

## Included Open-Source Modules (Zero-Trust, Stdlib-Only)

1. **`modules/monosnap-mcp/monosnap_mcp_server.py`** (`v1.1.3`) — Read-only local stdio MCP server (`protocolVersion: 2025-11-25`, backward-compatible with `2025-03-26`) publishing `initialize.result.instructions` and exposing **4 audited read-only tools** with full MCP `ToolAnnotations` (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`):
   - `read_sanitized_capture` — Read a single UTF-8 capture/sidecar file (`<= 32 KiB`) with mandatory pre-LLM secret & PII redaction (zero redaction-count oracle).
   - `list_captures` — Bounded, FD-pinned directory listing (`os.scandir(dir_fd)` capped at `MAX_WALK_ENTRIES` before sort, `openat(O_NOFOLLOW|O_DIRECTORY)`) with extension filter, pagination (`limit`/`offset`), and depth cap (`max_depth <= 3`).
   - `search_captures` — Pre-LLM redacted full-text search across local OCR/JSON/text captures with zero secret-existence or `[REDACTED:*]` marker oracle leakage.
   - `get_capture_metadata` — Zero-oracle metadata lookup (`sanitized_size_bytes`, `sanitized_sha256`, UTC mtime, line/char counts) without exposing raw content, raw-size deltas, or secret counts.
   - **Hardening**: Root FD pinning, `O_NONBLOCK` FIFO guard, hardlink rejection (`st_nlink > 1`), `additionalProperties: false` schema enforcement (`-32602`), MCP `isError: true` sanitized execution envelopes, startup env scrubbing, `0` network sockets, Docker-ready via root `Dockerfile`.
2. **`bridge/monosnap_mcp_keychain_stdio_bridge.py`** — Zero-Trust Keychain + `0600` offline-queue stdio bridge for macOS AI IDEs (Antigravity, Cursor, Claude Code).
3. **`modules/redact-check/`** — Local pre-LLM secret & PII redaction verifier + GitHub Action (`action.yml`).
4. **`modules/byo-cloud-check/`** — Bring-Your-Own-Cloud least-privilege S3/R2/GCS preflight verifier.
5. **`packages/mcp-server/`** (`@monosnap/mcp-server`) — Zero-dependency npm wrapper + `modules/monosnap-mcp/server.json` (Official MCP Registry manifest) & `glama.json` (Glama maintainer manifest).

## Quick Verification (MCP Stdio Introspection)

```bash
python3 modules/monosnap-mcp/monosnap_mcp_server.py --self-test
mkdir -p /tmp/monosnap_captures
MONOSNAP_CAPTURE_ROOT=/tmp/monosnap_captures \
  printf '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}\n' \
  | python3 modules/monosnap-mcp/monosnap_mcp_server.py
```

## MCP Directory & Inspector

- Browse MCP servers on [Glama MCP Directory](https://glama.ai/mcp/servers) and test local stdio tools with [Glama MCP Inspector](https://glama.ai/mcp/inspector).
- Official Registry manifest: [`modules/monosnap-mcp/server.json`](modules/monosnap-mcp/server.json) (`io.github.kirr-simakovs/monosnap-mcp`) with GitHub OIDC workflow [`.github/workflows/publish-mcp-registry-oidc.yml`](.github/workflows/publish-mcp-registry-oidc.yml).
- Root container for automated MCP introspection checks: [`Dockerfile`](Dockerfile) (`python:3.12-slim`, non-root `USER 65534:65534`, zero runtime dependencies).
