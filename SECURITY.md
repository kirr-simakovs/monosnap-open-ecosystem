# Security Policy (`monosnap-open-ecosystem`)

Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai).

## Supported Versions
| Version | Status | Security Fixes |
|---|---|---|
| `1.0.3` (latest) | Supported | Active (`--allow-hardlinks` opt-in, external CredData/TruffleHog holdout, live GitHub Actions Docker ClickHouse 24.8 CI, OpenClaw/Hermes Skill) |
| `1.0.2` | Superseded | Upgrade to `1.0.3` |
| `<= 1.0.1` | Unsupported | Upgrade to `1.0.3` |

## Reporting a Vulnerability
Please DO NOT open a public GitHub issue for security vulnerabilities.
- **Email**: `ai-lab@monosnap.ai` (Subject: `[SECURITY] monosnap-open-ecosystem`)
- **Direct Founder Contact**: Kirr Simakovs — https://www.linkedin.com/in/kirr-simakovs-364a69190/
- **Response SLA**: Initial acknowledgement within **48 hours**; patch & coordinated disclosure advisory within **14 days** for High/Critical issues.

## Threat Model & Local-First Invariants
1. **Zero Network Sockets**: Neither `redact-check` nor `monosnap-mcp` imports `socket` or opens outbound/listening ports.
2. **Root-Pinned Traversal Defense**: Every directory segment is walked via `openat(O_NOFOLLOW | O_DIRECTORY)` from the pinned root; leaf files open with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` and enforce `S_ISREG` + `st_nlink == 1` by default (`--allow-hardlinks` explicit opt-in for Nix/CI overlayfs).
3. **Continuous Verification**: GitHub Actions (`ci-ciso-and-clickhouse-chaos.yml`) continuously verifies `CHECKSUMS.sha256`, symlink/FIFO/hardlink self-tests, 600-case + 300-case external holdout benchmarks, and real ClickHouse `24.8-alpine` `async_insert` + `sipHash64` parity.
