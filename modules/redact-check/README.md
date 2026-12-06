# `redact-check` — Zero-Dependency Secret & PII Gate (CLI + GitHub Action)

Fast, zero-dependency Python 3 scanner and reusable GitHub Action that blocks API keys (`AKIA*`, `sk_live_*`, `ghp_*`, `Bearer eyJ*`), private keys, and customer emails before screenshots, OCR dumps, or bug tickets reach GitHub, Jira, or an LLM prompt.

## Local CLI Usage
```bash
python3 modules/redact-check/redact_check.py --self-test
python3 modules/redact-check/redact_check.py ./artifacts --json
```

## GitHub Action Usage
```yaml
- name: Block unredacted secrets in OCR/log fixtures
  uses: kirr-simakovs/monosnap-open-ecosystem/modules/redact-check@main
  with:
    path: "./bug-reports"
```

- Web zero-upload redactor: https://monosnap.ai/pocket
- Native macOS 7.1 Apple Silicon auto-blur: https://monosnap.ai/ciso-dlp/
