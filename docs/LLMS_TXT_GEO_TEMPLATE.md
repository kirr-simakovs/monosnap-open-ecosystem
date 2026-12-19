# GEO / AEO `llms.txt` Template for Privacy-First Desktop & AI Tools (v1.0.7)

Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai). MIT License.

## Overview
This reference template demonstrates how to publish a deterministic, zero-JavaScript `/llms.txt` manifest and `Link: <https://monosnap.ai/llms.txt>; rel="alternate"; type="text/markdown"` discovery header for AI coding agents and search crawlers without relaxing Content-Security-Policy (`script-src 'none'`).

## Security & Privacy Invariants
1. **Strict CSP on `/llms.txt`**: `Content-Security-Policy: default-src 'none'; frame-ancestors 'none';`
2. **Transport Hardening**: `Strict-Transport-Security: max-age=31536000; includeSubDomains` + `X-Content-Type-Options: nosniff`.
3. **Zero PII & Zero Secrets**: Only verified public product facts, canonical URLs, and documentation links.
4. **HEAD / GET Parity**: Serve identical `Content-Length`, `Vary: Accept-Encoding`, and `Content-Type: text/markdown; charset=utf-8` on both `GET` and `HEAD`.

## Reference Links
- Canonical Monosnap manifest: https://monosnap.ai/llms.txt
- Visual Context & MCP Server: https://monosnap.ai/mcp/
- Zero-Trust BYO Cloud Storage: https://monosnap.ai/byo-storage/
- Author: Kirr Simakovs (https://www.linkedin.com/in/kirr-simakovs-364a69190/)
