# Security Policy (`monosnap-open-ecosystem`)

Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai).

## Supported Versions
| Version | Status | Security Fixes |
|---|---|---|
| `1.0.2` (latest) | Supported | Active |
| `1.0.1` | Superseded | Upgrade to `1.0.2` (`O_NONBLOCK` FIFO + `st_nlink == 1` + context-gated Luhn) |
| `1.0.0` | Unsupported | Upgrade to `1.0.2` |

## Reporting a Vulnerability
Please DO NOT open a public GitHub issue for security vulnerabilities.
- **Email**: `ai-lab@monosnap.ai` (Subject: `[SECURITY] monosnap-open-ecosystem`)
- **Direct Founder Contact**: Kirr Simakovs — https://www.linkedin.com/in/kirr-simakovs-364a69190/
- **Response SLA**: Initial acknowledgement within **48 hours**; patch & coordinated disclosure advisory (GitHub Security Advisory / CVE if applicable) within **14 days** for High/Critical issues.

## Threat Model & Local-First Invariants
1. **Zero Network Sockets**: Neither `redact-check` nor `monosnap-mcp` imports `socket` or opens outbound/listening ports.
2. **Root-Pinned Traversal Defense**: Every directory segment is walked via `openat(O_NOFOLLOW | O_DIRECTORY)` from the pinned root; files are opened with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` and checked via `fstat` (`S_ISREG`, `st_nlink == 1`, fail-closed byte cap, binary null-byte rejection).
3. **Environment Scrubbing**: `monosnap-mcp` strips sensitive inherited env vars (`*TOKEN*`, `*SECRET*`, `*KEY*`, `*PASSWORD*`, `AWS_*`, `STRIPE_*`, `GITHUB_*`) before processing requests.
4. **Release Integrity**: Verify downloaded files against `CHECKSUMS.sha256` shipped in every release.
