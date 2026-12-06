# Monosnap Open Ecosystem

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Zero-Trust](https://img.shields.io/badge/Zero--Trust-Pre--Upload%20DLP-10b981.svg)](https://monosnap.ai/ciso-dlp/)
[![Apple Silicon](https://img.shields.io/badge/macOS-17MB%20Apple%20Silicon-0284c7.svg)](https://monosnap.ai/)

Official open-source plugins, local MCP bridges, Zero-Trust security linters, and public issue tracker for **[Monosnap.ai](https://monosnap.ai/)** (17 MB native Apple Silicon capture, local Vision OCR & Auto-Blur DLP, BYO-Cloud S3/R2/B2/Wasabi/Spaces) and **[FractalOps.ai AI Lab](https://fractalops.ai/ai-lab)**.

## Open-Source Modules (MIT, Zero Dependencies)

| Module | Purpose | Quick Self-Test | Guide |
| :--- | :--- | :--- | :--- |
| [`modules/redact-check/`](modules/redact-check/) | Secret & PII detector CLI + reusable GitHub Action (`action.yml`) | `python3 modules/redact-check/redact_check.py --self-test` | [Zero-Upload Redactor](https://monosnap.ai/pocket) |
| [`modules/monosnap-mcp/`](modules/monosnap-mcp/) | Read-only local stdio JSON-RPC 2.0 MCP server for Cursor / Claude / Antigravity | `python3 modules/monosnap-mcp/monosnap_mcp_server.py --self-test` | [Local MCP Guide](https://monosnap.ai/mcp/) |
| [`modules/byo-cloud-check/`](modules/byo-cloud-check/) | Least-privilege IAM JSON & HTTPS endpoint linter for S3 / R2 / B2 / Wasabi / Spaces | `python3 modules/byo-cloud-check/byo_cloud_check.py --self-test` | [BYO-Cloud TCO & IAM](https://monosnap.ai/byo-storage/) |

## Bug Reports, Feature Requests & Community
- **Bug Reports & Feature Requests**: Open an [Issue](https://github.com/kirr-simakovs/monosnap-open-ecosystem/issues) (macOS 7.1, Linux AppImage/Flatpak, BYO-Cloud presets, MCP plugins).
- **Roadmap & Architecture Discussions**: Join [GitHub Discussions](https://github.com/kirr-simakovs/monosnap-open-ecosystem/discussions).
- **Direct Founder Contact**: **Kirr Simakovs** — [LinkedIn](https://www.linkedin.com/in/kirr-simakovs-364a69190/) | `ai-lab@monosnap.ai`.
- **Security Policy**: Report vulnerabilities privately via [GitHub Private Vulnerability Reporting](https://github.com/kirr-simakovs/monosnap-open-ecosystem/security/advisories/new) (`SECURITY.md`).

---
*Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai). MIT Licensed.*
