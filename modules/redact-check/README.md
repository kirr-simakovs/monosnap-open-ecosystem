# `redact-check` v1.0.0 — Regex + Shannon-Entropy Secret & PII Gate (CLI + GitHub Action)

Zero-dependency Python 3 scanner and reusable GitHub Action with **`O_NOFOLLOW` symlink rejection**, **2 MiB fail-closed size cap**, **binary byte rejection**, and **Shannon-entropy high-entropy secret detection** (`H >= 4.1`).

## Local CLI Usage
```bash
python3 modules/redact-check/redact_check.py --self-test
python3 modules/redact-check/redact_check.py ./artifacts --json
```

## Least-Privilege SHA-Pinned GitHub Action Usage (Recommended by CISO Council)
```yaml
permissions:
  contents: read

steps:
  - uses: actions/checkout@v4
  - name: Block unredacted secrets in OCR/log fixtures
    uses: kirr-simakovs/monosnap-open-ecosystem/modules/redact-check@v1.0.0
    with:
      path: "./bug-reports"
```

- Zero-upload browser redactor: https://monosnap.ai/pocket
- Native macOS 7.1 Apple Silicon auto-blur: https://monosnap.ai/ciso-dlp/
