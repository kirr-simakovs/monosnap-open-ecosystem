# Contributing to Monosnap Open Ecosystem

Thank you for helping keep local-first capture & AI IDE workflows Zero-Trust!

## Developer Certificate of Origin (DCO)
All commits MUST include a `Signed-off-by:` line (`git commit -s`) certifying that you have the right to submit the contribution under the repository's MIT License.

## Security & Verification Gates
Before opening a Pull Request, run:
```bash
python3 modules/redact-check/redact_check.py --self-test
python3 modules/monosnap-mcp/monosnap_mcp_server.py --self-test
python3 benchmarks/secret_corpus_benchmark.py
```

Direct founder contact: Kirr Simakovs — https://www.linkedin.com/in/kirr-simakovs-364a69190/
