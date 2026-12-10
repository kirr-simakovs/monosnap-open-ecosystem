# Security Policy (`monosnap-open-ecosystem`)

Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai).

## Supported Versions
| Version | Status | Security Fixes |
|---|---|---|
| `1.0.4` (latest) | Supported | Active (Prompt-injected MCP `allow_hardlinks` block `-32602`, 50K ClickHouse `24.8` Dual-Hash XOR+SUM+COUNT + real `docker kill -s KILL` CI, 200-case independent unseen holdout, HF `smolagents` + LangChain/CrewAI adapters) |
| `1.0.3` | Superseded | Upgrade to `1.0.4` |
| `<= 1.0.2` | Unsupported | Upgrade to `1.0.4` |

## Reporting a Vulnerability
- **Email**: `ai-lab@monosnap.ai` (Subject: `[SECURITY] monosnap-open-ecosystem`)
- **Direct Founder Contact**: Kirr Simakovs — https://www.linkedin.com/in/kirr-simakovs-364a69190/
- **Response SLA**: 48h initial acknowledgement; 14-day patch target for High/Critical issues.
