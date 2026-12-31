# Changelog — monosnap-open-ecosystem

## v1.1.4 (2026-12-31)
- **Coordinated Security Fix — Pre-LLM DLP Redaction Bypass Remediation (`monosnap_mcp_server.py v1.1.4` & `@monosnap/mcp-server v1.1.4`)**:
  - **Structural JSON Walker + Embedded JSON Scanner**: Parses whole-document and embedded JSON objects/arrays (`depth <= 32`, `raw_decode` bounded at `256` spans) and recursively redacts all credential fields (`password`, `api_key`, `client_secret`, `access_token`, `authorization`, `cookie`, `private_key`, etc.) regardless of length, spacing, nesting, or escaped JSON-in-JSON wrapping, using `ensure_ascii=False` so `search_captures` PUA sentinel `\ue000` is never escaped into a searchable string.
  - **Explicit HTTP Authorization, Cookie & URL Userinfo Redaction**: Redacts opaque `Authorization` / `Proxy-Authorization` (`Bearer`, `Basic`, `Token`, `ApiKey`, `Digest`, `AWS4-HMAC-SHA256`, `OAuth`, `HMAC`) of any length `>= 4`, standalone `Bearer`/`Basic` tokens, `Cookie`/`Set-Cookie` values & `session_id`/`sid`/`csrftoken`, and URL-embedded credentials (`scheme://user:pass@host`).
  - **Short & Spaced Quoted Passwords, PGP/PEM, `whsec_`, Email PII, Unicode & Entropy**: Fixes quoted/unquoted key-value redaction (`>= 4` chars unquoted; quoted passphrases with spaces & escaped quotes), `-----BEGIN PGP PRIVATE KEY BLOCK-----` + truncated private keys, `whsec_` webhook secrets, email PII, strips invisible Unicode format/zero-width obfuscators (`U+200B..U+200F`, `U+FEFF`, `U+2060..U+2069`), and wires up calibrated Shannon `_entropy()` catch-all (`>= 28` chars, `3+` classes, `H >= 4.5`) with zero false positives on UUIDs or Git SHAs.
  - **Zero-Oracle Search Parity & Companion Package Hardening**: Verified `35/35` adversarial DLP cases, `15/15` zero-oracle `search_captures` probes (`0` leaks), `5/5` benign controls, 100% redaction idempotence, and hardened companion Node.js `packages/mcp-server/src/dlp.mjs` (`7/7` tests). Reported responsibly via coordinated vulnerability disclosure (attribution pending researcher consent).

  - **Researcher Attribution (`MS-CVD-2026-001` / `GHSA-5w4r-4v3m-fvp5`):** Responsibly disclosed by **Salma Azzahra** (credited by full name with researcher consent; zero email or private PII disclosed).
## v1.1.3 (2026-12-26)
- **Phase 132 3/3 External Model Council Hardening (`monosnap_mcp_server.py v1.1.3`)**:
  - **P1 Raw Size Oracle Elimination (`list_captures`)**: Replaced exact raw `size_bytes` with coarse `size_bucket` (`<=4KiB`, `<=16KiB`, `<=32KiB`) so combining `list_captures` with `get_capture_metadata` (`sanitized_size_bytes`) cannot infer pre-vs-post redaction byte delta.
  - **P1 Unconditional Credential-Context DLP & Full PEM Tail Suppression**: Explicit credential fields (`password`, `secret`, `token`, `api_key`, `auth`, `bearer`) are now redacted unconditionally (`16..160` chars, closing low-entropy password bypasses), and truncated `-----BEGIN ... PRIVATE KEY-----` blocks are suppressed to EOF.
  - **P2 PUA Search Sentinel & Parser Hardening**: `search_captures` masks secrets using private-use sentinel `\ue000` (closing double-space probing) and rejects control/PUA query characters; `initialize` rejects explicit `protocolVersion: null` with `-32602`; `json.loads` catches `(JSONDecodeError, ValueError, RecursionError)` cleanly (`-32700`); simplified `os.scandir(cur_dfd)` without redundant `os.dup`.

## v1.1.2 (2026-12-26)
- **Phase 131 3/3 External Model Council Hardening (`monosnap_mcp_server.py v1.1.2`)**:
  - **P1 `initialize` `protocolVersion` Type Guard & Top-Level `-32603` Catch-All**: Rejects non-string/unhashable `protocolVersion` payloads (e.g., list/dict/int) with JSON-RPC `-32602` instead of raising `TypeError`, and wraps the stdio dispatch loop in a catch-all returning sanitized `-32603 Internal error`.
  - **P2 Full 4/4 Zero-Oracle Parity**: `get_capture_metadata` now reports `sanitized_size_bytes` (post-redaction UTF-8 byte length) instead of raw `st.st_size` to eliminate raw-vs-sanitized size delta side channels; `read_sanitized_capture` drops the `redactions` count field from its result envelope.
  - **P2 Bounded Lazy Directory Iteration**: `list_captures` enforces `MAX_WALK_ENTRIES` during lazy `os.scandir(dir_fd)` iteration BEFORE sorting so huge directories cannot cause unbounded memory/CPU spikes.
  - **P2 Manifests & Docs Sync**: Synced module docstring (`v1.1.2`, `MCP 2025-11-25`), `server.json`, `modules/monosnap-mcp/server.json`, `glama.json`, `packages/mcp-server/{package.json,server.json}`, READMEs, adversarial suites (`v105`/`v106`), and regenerated `CHECKSUMS.sha256`.

## v1.1.1 (2026-12-25)
- **MCP `2025-11-25` Server Instructions & Glama TDQS Boost (`monosnap_mcp_server.py v1.1.1`)**:
  - Added top-level `initialize.result.instructions` (`protocolVersion: 2025-11-25`, with backward-compatible negotiation for `2025-03-26`) guiding LLMs through the exact read-only workflow (`list_captures` / `search_captures` -> `get_capture_metadata` -> `read_sanitized_capture`).
  - Sharpened all 4 tool descriptions with explicit action/target, when-to-use, when-not-to-use disambiguation, and exact byte/security limits (`<= 32 KiB UTF-8`, `isError: true` envelopes) targeting Glama TDQS `~4.8/5.0` (4/4 tools Grade A).
  - Aligned README caps (`max_depth <= 3`, `<= 32 KiB UTF-8`), updated `server.json`, `modules/monosnap-mcp/server.json`, `glama.json`, `packages/mcp-server/package.json`, and regenerated `CHECKSUMS.sha256`.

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
