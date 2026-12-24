# Monosnap Open Ecosystem (`v1.0.9`)

[![kirr-simakovs/monosnap-open-ecosystem MCP server](https://glama.ai/mcp/servers/kirr-simakovs/monosnap-open-ecosystem/badges/score.svg)](https://glama.ai/mcp/servers/kirr-simakovs/monosnap-open-ecosystem) [![Official MCP Registry v1.0.9](https://img.shields.io/badge/MCP_Registry-v1.0.9_ACTIVE-10b981)](https://registry.modelcontextprotocol.io/v0/servers?search=monosnap)

Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai). All Rights Reserved.

- **Author**: Kirr Simakovs (https://www.linkedin.com/in/kirr-simakovs-364a69190/ | https://github.com/kirr-simakovs)
- **Website**: https://monosnap.ai | **AI Lab**: https://fractalops.ai | **Contact**: `ai-lab@monosnap.ai`
- **License**: MIT (`LICENSE`) | **Security**: `SECURITY.md`

## Included Open-Source Modules (Zero-Trust, Stdlib-Only)

1. **`modules/monosnap-mcp/monosnap_mcp_server.py`** (`v1.0.9`) — Read-only local stdio MCP server (`protocolVersion: 2025-03-26`, `initialize` + `tools/list` + `read_sanitized_capture`) with `openat(O_NOFOLLOW|O_DIRECTORY)`, `O_NONBLOCK` FIFO guard, hardlink rejection, pre-LLM secret DLP, `0` network sockets, Docker-ready via root `Dockerfile`.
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
