# Monosnap 7.2 MCP Visual QA & Zero-Upload BYO-Cloud Integration Guide (v1.0.6)

Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai). MIT License.

## What Is New in Monosnap 7.2 + Open Ecosystem v1.0.6
- **Apple Silicon Native (`17.97 MB`, 0% Rosetta)**: Verified zero private SPI, macOS 15+ native architecture.
- **On-Device Apple Vision OCR & Pre-LLM DLP**: Extract text and redact sensitive tokens locally before attaching screenshots to any LLM or coding agent via local `stdio` MCP (`networkEgress: none`).
- **Capture Previous Area Persistence & 60s Auth Cooldown**: Eliminates duplicate upload retries and preserves exact region geometry across sessions.
- **Zero-Trust BYO Storage**: Connect AWS S3, Cloudflare R2, DigitalOcean Spaces, Backblaze B2, Wasabi, SFTP, or WebDAV directly from your workstation.
- **MCP Registry Ready (`server.json` v1.0.6 + `glama.json`)**: Validated 97-character registry description compliant with the official 2025-12-11 MCP schema.

## Quick Verification
1. Point your MCP client (`stdio` transport) at `@monosnap/mcp-server` (`v1.0.6`).
2. Keep `MONOSNAP_CAPTURE_DIR` scoped to a dedicated sanitized directory (read-only).
3. File bugs or feature proposals in GitHub Issues on https://github.com/kirr-simakovs/monosnap-open-ecosystem.

Author: Kirr Simakovs (https://www.linkedin.com/in/kirr-simakovs-364a69190/) | https://fractalops.ai | https://monosnap.ai
