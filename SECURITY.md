# Security Policy (Zero-Trust CISO / OWASP Standard)

Security and user privacy are foundational invariants of **Monosnap** (`https://monosnap.ai`) and **FractalOps.ai** (`https://fractalops.ai`).

## Reporting a Vulnerability

**Please do NOT report security vulnerabilities through public GitHub issues.**

Instead, report security findings privately via one of the following channels:
1. **GitHub Private Vulnerability Reporting** (Security tab -> *Report a vulnerability* in this repository).
2. **Email:** `support@monosnap.ai` (subject prefix: `[SECURITY]`) or `ai-lab@monosnap.ai`.
3. **Direct Founder Escalation:** [Kirr Simakovs on LinkedIn](https://www.linkedin.com/in/kirr-simakovs-364a69190/).

Please include:
- Affected component (macOS app version, Windows app version, Chrome extension, `monosnap.ai` web/pocket, or OSS module in this repo).
- Minimal reproducible steps and impact assessment.
- Redacted proof-of-concept (never transmit live customer PII or real credentials).

## Response Targets

- **Initial acknowledgment:** within 48 hours.
- **Triage & severity classification:** within 5 business days.
- **Coordinated disclosure:** once a verified fix is deployed.

## Repository Hygiene Guarantees

- This repository contains **zero production secrets, zero private keys, and zero customer data**.
- All open-source templates follow least-privilege IAM, OWASP Top 10 / OWASP LLM Top 10, and local-first privacy principles.
