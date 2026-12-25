# Changelog — monosnap-open-ecosystem

## v1.1.0 (2026-12-25)
- **4 Read-Only Zero-Network MCP Tools (`monosnap_mcp_server.py v1.1.0`)**: Expanded from 1 tool to 4 audited read-only tools (`read_sanitized_capture`, `list_captures`, `search_captures`, `get_capture_metadata`) with full MCP `2025-03-26` `ToolAnnotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), `title`, and strict `additionalProperties: false` schemas.
- **3/3 External Model Council Hardening**:
  - Root directory pinned once via `open_pinned_root_fd(O_DIRECTORY|O_NOFOLLOW)` with `openat` relative traversal (eliminates root swap & TOCTOU races).
  - Zero-oracle search & metadata: `search_captures` strips secrets to spaces prior to matching and blocks `[REDACTED:*]` marker probing; `get_capture_metadata` exposes `sanitized_sha256` and drops raw-secret count side channels.
  - MCP `2025-03-26` compliant `isError: true` sanitized execution error envelopes (zero host path leaks), strict missing-tool-name `-32602` validation, and startup environment variable scrubbing (`scrub_environment()`).
- **Manifests & CI**: Updated `server.json`, `modules/monosnap-mcp/server.json`, `glama.json`, adversarial MCP suites (`v105`/`v106`), and regenerated `CHECKSUMS.sha256`.

## v1.0.9 (2026-12-24)
- Glama non-root `Dockerfile` (`USER 65534:65534`), Official MCP Registry OIDC workflow (`io.github.kirr-simakovs/monosnap-mcp`), and `read_sanitized_capture` tool naming alignment.

## v1.0.8 (2026-12-20)
- **Bridge v2.1 (`monosnap_mcp_keychain_stdio_bridge.py`)**: Live `degraded_offline_safe` mode (`12/12` tests PASS) + `notifications/tools/list_changed` + `monosnap_status` live reporting.
- **`@monosnap/mcp-server@1.0.8`**: Council-hardened stdio MCP server (`6/6 node --test PASS`), full `server.json` & `glama.json` manifests.
- **Zero-Trust CISO Audit**: `0` PII/secrets/customer data leaks; Rule 22 & Rule 23 verified.
