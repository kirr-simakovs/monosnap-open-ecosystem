# Security Policy

- **Maintainer**: Kirr Simakovs (<ai-lab@monosnap.ai>)
- **Architecture**: Strictly local `127.0.0.1` loopback + `0600` DLP-redacted offline queue (`degraded_offline_safe`).
- **Zero-Trust Boundaries**: All captured UI text is wrapped inside `<untrusted_ui_capture>` fences (OWASP LLM01). Zero cloud telemetry or secrets are ever transmitted.
- **Reporting**: Report vulnerabilities privately to `ai-lab@monosnap.ai`.
