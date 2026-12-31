#!/usr/bin/env python3
"""Monosnap Local Stdio MCP Server v1.1.4 (MIT) — Read-Only, Zero Sockets, Council 3/3 + CVD Hardened.
Remediated P0 Pre-LLM DLP redaction bypasses (JSON credential fields, opaque Bearer/Basic/Token headers,
short & spaced/quoted passwords, Cookie/session headers, URL-embedded credentials, whsec_, PGP/PEM private
key blocks, email PII, zero-width Unicode obfuscation, escaped JSON strings, wired Shannon entropy fallback,
and zero-oracle search_captures parity) + Phase 128/131/132 Council 3/3 hardening:
- 4 orthogonal read-only zero-network `verb_noun` snake_case tools with MCP 2025-11-25 ToolAnnotations & zero-oracle parity:
  1) `list_captures`: bounded fd-pinned directory walk (`os.scandir(cur_dfd)` capped at MAX_WALK_ENTRIES before sort, coarse `size_bucket` eliminating raw-vs-sanitized size delta oracles, hides dotfiles, skips symlinks/FIFOs/hardlinks)
  2) `search_captures`: bounded literal search over PRE-REDACTED text masked with PUA sentinel `\ue000` (blocks double-space, `[REDACTED...]`, & secret-count oracle leaks!)
  3) `get_capture_metadata`: zero-oracle capture stats (`sanitized_size_bytes`, UTC mtime, `sanitized_sha256`, line/char counts; zero raw-size delta or secret-presence oracle bits)
  4) `read_sanitized_capture`: zero-oracle sanitized capture reader (<= 32 KiB strict UTF-8, full-buffer NUL check, loop-to-EOF read, structural JSON + multi-layer credential DLP + full PEM/PGP tail suppression)
- Startup-pinned `root_fd` via O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC (requires explicit MONOSNAP_CAPTURE_ROOT, never defaults to CWD '.').
- Strict MCP 2025-11-25 (and backward-compatible 2025-03-26) protocol compliance: non-string/null `protocolVersion` rejected (-32602), missing/non-string `params.name` rejected (-32602), JSON parser ValueError/RecursionError -> -32700, top-level catch-all (-32603), notifications ignored silently, bounded 256 KiB JSON-RPC frames.
Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai)."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import stat
import sys
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote

SERVER_VERSION = "1.1.4"
PROTOCOL_VERSION = "2025-11-25"
SUPPORTED_PROTOCOL_VERSIONS = frozenset({"2025-11-25", "2025-03-26"})
SERVER_INSTRUCTIONS = (
    "Monosnap local zero-network read-only MCP server for OCR sidecars and UTF-8 captures inside "
    "MONOSNAP_CAPTURE_ROOT. Recommended workflow: (1) call list_captures to browse relative file paths "
    "by directory or extension (never inspects file content), OR call search_captures only when searching "
    "for a literal text phrase across files; (2) call get_capture_metadata before reading unfamiliar files "
    "to verify sanitized_size_bytes (<= 32 KiB UTF-8 cap), line_count, and sanitized_sha256; (3) call "
    "read_sanitized_capture to fetch the full DLP-redacted UTF-8 body. All 4 tools are strictly read-only, "
    "idempotent, local-only (0 outbound sockets), and redact credentials/secrets before returning text. "
    "Policy, missing-file, or size errors return MCP isError: true with sanitized messages."
)
MAX_MCP_BYTES = 32 * 1024
MAX_RPC_LINE_BYTES = 256 * 1024
MAX_WALK_ENTRIES = 1000
MAX_LIST_LIMIT = 100
MAX_LIST_DEPTH = 3
MAX_SEARCH_FILES = 100
MAX_SEARCH_TOTAL_BYTES = 512 * 1024
MAX_SEARCH_LIMIT = 25
MAX_QUERY_LEN = 120
DEFAULT_TEXT_EXTENSIONS = frozenset({"md", "txt", "json", "log", "csv", "yaml", "yml", "xml", "ocr"})

TOOL_ALLOWED_ARG_KEYS: dict[str, frozenset[str]] = {
    "read_sanitized_capture": frozenset({"path"}),
    "list_captures": frozenset({"subdir", "extension", "limit", "offset", "max_depth"}),
    "search_captures": frozenset({"query", "subdir", "extension", "limit", "case_sensitive"}),
    "get_capture_metadata": frozenset({"path"}),
}

INVISIBLE_FORMAT_RE = re.compile(r"[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")

REDACT_PATTERNS = [
    re.compile(r"-----BEGIN (?:[A-Z0-9 ]{0,48})PRIVATE KEY(?: BLOCK)?-----[\s\S]{1,16384}?-----END (?:[A-Z0-9 ]{0,48})PRIVATE KEY(?: BLOCK)?-----"),
    re.compile(r"-----BEGIN (?:[A-Z0-9 ]{0,48})PRIVATE KEY(?: BLOCK)?-----[\s\S]*"),
    re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,255}\b"),
    re.compile(r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{12,128}\b"),
    re.compile(r"\bwhsec_[A-Za-z0-9+/=_-]{12,160}\b"),
    re.compile(r"\bsk-(?:proj-|ant-|svcacct-)?[A-Za-z0-9_-]{20,160}\b"),
    re.compile(r"\bVENICE_INFERENCE_KEY_[A-Za-z0-9_-]{8,160}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,120}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,256}\.[A-Za-z0-9_-]{10,1024}\.[A-Za-z0-9_-]{10,512}\b"),
    re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,128}\.[A-Za-z]{2,24}\b"),
]

# Explicit HTTP Authorization headers (Bearer, Basic, Token, ApiKey, Digest, AWS4, OAuth, HMAC — any length >= 1, supports RFC folded continuation lines!)
AUTH_HEADER_RE = re.compile(
    r"(?im)((?:proxy-)?authorization[ \t]*[:=][ \t]*['\x22]?(?:bearer|basic|token|apikey|api-key|digest|aws4-hmac-sha256|oauth|hmac)[ \t]+)([^\r\n'\"\x00]{1,512}(?:\r?\n[ \t]+[^\r\n'\"\x00]{1,512})*)"
)
STANDALONE_AUTH_SCHEME_RE = re.compile(
    r"(?i)\b((?:bearer|basic)[ \t]+)([A-Za-z0-9._~+/=-]{8,512})"
)
STANDALONE_AUTH_STOPWORDS = frozenset({
    "token", "tokens", "auth", "authentication", "authorization", "header", "headers",
    "credential", "credentials", "plan", "tier", "info", "mode", "example",
    "placeholder", "string", "value", "scheme", "format", "access", "basic",
})

# HTTP Cookie (request) & Set-Cookie (response) headers parsed separately (Council P0 fix!)
REQ_COOKIE_HEADER_RE = re.compile(r"(?im)(^cookie[ \t]*:[ \t]*)([^\r\n\x00]{1,1024}(?:\r?\n[ \t]+[^\r\n\x00]{1,1024})*)")
SET_COOKIE_HEADER_RE = re.compile(r"(?im)(^set-cookie[ \t]*:[ \t]*)([^\r\n\x00]{1,1024}(?:\r?\n[ \t]+[^\r\n\x00]{1,1024})*)")
COOKIE_PAIR_RE = re.compile(r"([^=;\s]{1,64}=)([^;\r\n]{1,512})")
COOKIE_SAFE_ATTRS = frozenset({"path", "domain", "expires", "max-age", "samesite", "priority"})
SESSION_KV_RE = re.compile(
    r"(?i)(\b(?:session(?:[_-]?id)?|sessionid|jsessionid|phpsessid|connect\.sid|csrftoken|csrf[_-]?token|xsrf[_-]?token|sid)[ \t]*[:=][ \t]*['\x22]?)([^\s'\"\x00;,}\]]{1,256})(['\x22]?)"
)

# URL-embedded credentials: remove ENTIRE user:pass@ userinfo (Council P0 fix!)
URL_USERINFO_RE = re.compile(r"(?i)(\b[a-z][a-z0-9+.-]{1,20}://)([^/\s:@\x00]{1,128}:[^/\s@\x00]{1,256})(@)")
# URL query-parameter secrets (supports & and ; separators + percent-decoded parameter names like %74oken=!)
URL_QUERY_PAIR_RE = re.compile(r"([?&;])([^=&;#\s\x00]{1,96}=)([^&#;\s'\"\x00]{1,512})")
URL_SENSITIVE_QUERY_KEYS = frozenset({
    "token", "access_token", "refresh_token", "id_token", "auth_token", "apikey", "api_key",
    "key", "secret", "client_secret", "password", "passwd", "pwd", "auth", "authorization",
    "sig", "signature", "x_amz_signature", "x_amz_security_token", "x_amz_credential",
    "session", "session_id", "sid", "code", "credential", "private_key",
})

# Generalized quoted & unquoted credential key-value patterns (short values >= 1 char; horizontal whitespace)
_CRED_KEY_ALTS = (
    r"(?:(?:x[_-])?(?:api|access|secret|private|client|signing|webhook|master|encryption|auth|refresh|id|bearer|oauth|session|csrf)[_-]?(?:key|secret|token|id)"
    r"|password|passwd|passphrase|passcode|pwd|secret|token|apikey|authorization|credential|credentials|auth)"
)
CTX_QUOTED_SECRET_RE = re.compile(
    r"(?i)(['\x22]?" + _CRED_KEY_ALTS + r"['\x22]?[ \t]*[:=][ \t]*)(?:\"((?:[^\"\\\r\n]|\\.){1,512})\"|'((?:[^'\\\r\n]|\\.){1,512})')"
)
CTX_UNQUOTED_SECRET_RE = re.compile(
    r"(?i)(['\x22]?" + _CRED_KEY_ALTS + r"['\x22]?[ \t]*[:=][ \t]*)([^\s'\"`,;}\x00]{1,256})"
)
CTX_UNQUOTED_SAFE_VALUES = frozenset({"true", "false", "null", "none", "undefined", "required", "optional", "bearer", "basic"})
AUTH_SCHEME_KEYWORDS = frozenset({"bearer", "basic", "token", "apikey", "api-key", "digest", "aws4-hmac-sha256", "oauth", "hmac"})

# Calibrated high-entropy opaque secret token fallback (wires up _entropy safely with low FP)
OPAQUE_HIGH_ENTROPY_RE = re.compile(r"(?<![A-Za-z0-9_./:-])([A-Za-z0-9_+/=-]{28,160})(?![A-Za-z0-9_./:-])")
HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]+$")

SENSITIVE_JSON_EXACT_KEYS = frozenset({
    "password", "passwd", "passphrase", "pwd", "secret", "secrets", "token", "tokens",
    "apikey", "api_key", "access_key", "secret_key", "private_key", "client_secret",
    "signing_secret", "webhook_secret", "master_key", "encryption_key",
    "access_token", "refresh_token", "id_token", "auth_token", "bearer_token",
    "oauth_token", "session_token", "csrf_token", "xsrf_token", "jwt", "pat",
    "authorization", "proxy_authorization", "cookie", "set_cookie",
    "session", "session_id", "sessionid", "sid", "credential", "credentials",
    "x_api_key", "x_auth_token", "x_access_token", "auth_header", "auth",
})
SENSITIVE_JSON_SUFFIXES = (
    "_password", "_passwd", "_passphrase", "_pwd", "_secret", "_token",
    "_api_key", "_apikey", "_access_key", "_private_key", "_signing_key",
    "_credential", "_credentials", "_cookie", "_session_id", "_jwt", "_pat",
)
SAFE_JSON_META_KEYS = frozenset({
    "token_count", "max_tokens", "prompt_tokens", "completion_tokens",
    "total_tokens", "input_tokens", "output_tokens", "password_min_length",
    "token_ttl", "token_expiry", "token_type", "auth_type", "auth_mode",
})
MAX_JSON_RECURSION_DEPTH = 32
MAX_EMBEDDED_JSON_SPANS = 256

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
EXT_SAFE_RE = re.compile(r"^[a-z0-9]{1,12}$")
REDACT_MARKER_SEARCH_BLOCK_RE = re.compile(r"\[redacted", re.I)
SEARCH_MASK_SENTINEL = "\ue000"
DISALLOWED_QUERY_CHARS_RE = re.compile(r"[\x00-\x1f\x7f\ue000-\uf8ff]")


def scrub_environment() -> int:
    removed = 0
    for k in list(os.environ.keys()):
        ku = k.upper()
        if k == "MONOSNAP_CAPTURE_ROOT":
            continue
        if any(s in ku for s in ("TOKEN", "SECRET", "API_KEY", "ACCESS_KEY", "PRIVATE_KEY", "PASSWORD", "AWS_", "STRIPE_", "GITHUB_", "ALLOW_HARDLINKS")):
            os.environ.pop(k, None)
            removed += 1
    return removed


def _entropy(s: str) -> float:
    n = len(s)
    return -sum((s.count(c) / n) * math.log2(s.count(c) / n) for c in set(s)) if n else 0.0


def _is_already_redacted(val: str, replacement: str, entropy_replacement: str) -> bool:
    # Council P0-2 Fix: Exact canonical marker equality ONLY! Never trust attacker prefix `[REDACTED]secret` or embedded `\ue000`!
    return val == replacement or val == entropy_replacement


def _normalize_key_name(key: str) -> str:
    # Council P0/P1 Fix: NFKC canonicalization catches full-width/compatibility Unicode confusables (e.g. ｐａｓｓｗｏｒｄ)
    cleaned = unicodedata.normalize("NFKC", INVISIBLE_FORMAT_RE.sub("", key)).strip().lower()
    return re.sub(r"[\s.-]+", "_", cleaned)


def _is_sensitive_json_key(key: str) -> bool:
    norm = _normalize_key_name(key)
    if norm in SAFE_JSON_META_KEYS:
        return False
    if norm in SENSITIVE_JSON_EXACT_KEYS:
        return True
    return any(norm.endswith(sfx) for sfx in SENSITIVE_JSON_SUFFIXES)


def _redact_cookie_header_value(raw_val: str, replacement: str, entropy_replacement: str, is_set_cookie: bool) -> tuple[str, int]:
    # Council P0 Fix: Request `Cookie:` NEVER exempts any name; `Set-Cookie:` ALWAYS redacts leading pair (idx 0) unconditionally!
    parts = raw_val.split(";")
    out_parts: list[str] = []
    hits = 0
    for idx, seg in enumerate(parts):
        m = COOKIE_PAIR_RE.search(seg)
        if not m:
            out_parts.append(seg)
            continue
        lhs = m.group(1)
        val = m.group(2)
        attr_name = lhs[:-1].strip().lower()
        if is_set_cookie and idx > 0 and attr_name in COOKIE_SAFE_ATTRS:
            out_parts.append(seg)
            continue
        if _is_already_redacted(val.strip(), replacement, entropy_replacement):
            out_parts.append(seg)
            continue
        hits += 1
        out_parts.append(seg[: m.start(2)] + replacement + seg[m.end(2) :])
    return ";".join(out_parts), hits


def _redact_text_rules(text: str, replacement: str, entropy_replacement: str) -> tuple[str, int]:
    count = 0
    out = INVISIBLE_FORMAT_RE.sub("", text)

    # 1. Explicit vendor formats, PEM/PGP blocks, JWTs, whsec_, emails
    for rx in REDACT_PATTERNS:
        out, n = rx.subn(replacement, out)
        count += n

    # 2. URL-embedded credentials: scrub ENTIRE user:pass@ userinfo (Council P0 fix!)
    def _url_repl(m: re.Match[str]) -> str:
        nonlocal count
        val = m.group(2)
        if _is_already_redacted(val, replacement, entropy_replacement):
            return m.group(0)
        count += 1
        return m.group(1) + replacement + m.group(3)

    out = URL_USERINFO_RE.sub(_url_repl, out)

    # 2b. URL query-parameter secrets (?token=, &%61pi_key=, ;password= — Council P0/P1 fix!)
    def _url_q_repl(m: re.Match[str]) -> str:
        nonlocal count
        raw_key = m.group(2)[:-1]
        val = m.group(3)
        norm_k = _normalize_key_name(unquote(raw_key))
        if norm_k in URL_SENSITIVE_QUERY_KEYS and not _is_already_redacted(val, replacement, entropy_replacement):
            count += 1
            return m.group(1) + m.group(2) + replacement
        return m.group(0)

    out = URL_QUERY_PAIR_RE.sub(_url_q_repl, out)

    # 3. HTTP Authorization headers (Bearer, Basic, Token, ApiKey, Digest, AWS4, OAuth, HMAC + folded continuations)
    def _auth_hdr_repl(m: re.Match[str]) -> str:
        nonlocal count
        val = m.group(2)
        if _is_already_redacted(val, replacement, entropy_replacement):
            return m.group(0)
        count += 1
        return m.group(1) + replacement

    out = AUTH_HEADER_RE.sub(_auth_hdr_repl, out)

    # 4. Standalone Bearer / Basic opaque tokens (outside explicit Authorization: header)
    def _standalone_auth_repl(m: re.Match[str]) -> str:
        nonlocal count
        val = m.group(2)
        if val.lower() in STANDALONE_AUTH_STOPWORDS or _is_already_redacted(val, replacement, entropy_replacement):
            return m.group(0)
        count += 1
        return m.group(1) + replacement

    out = STANDALONE_AUTH_SCHEME_RE.sub(_standalone_auth_repl, out)

    # 5. HTTP Cookie (request) & Set-Cookie (response) headers parsed separately + session key-value pairs
    def _req_cookie_repl(m: re.Match[str]) -> str:
        nonlocal count
        scrubbed_val, hits = _redact_cookie_header_value(m.group(2), replacement, entropy_replacement, is_set_cookie=False)
        count += hits
        return m.group(1) + scrubbed_val

    def _set_cookie_repl(m: re.Match[str]) -> str:
        nonlocal count
        scrubbed_val, hits = _redact_cookie_header_value(m.group(2), replacement, entropy_replacement, is_set_cookie=True)
        count += hits
        return m.group(1) + scrubbed_val

    out = REQ_COOKIE_HEADER_RE.sub(_req_cookie_repl, out)
    out = SET_COOKIE_HEADER_RE.sub(_set_cookie_repl, out)

    def _sess_repl(m: re.Match[str]) -> str:
        nonlocal count
        val = m.group(2)
        if _is_already_redacted(val, replacement, entropy_replacement):
            return m.group(0)
        count += 1
        return m.group(1) + replacement + m.group(3)

    out = SESSION_KV_RE.sub(_sess_repl, out)

    # 6. Quoted credential fields (supports JSON fragments, YAML, TOML, spaced passphrases & escaped quotes)
    def _ctx_quoted_repl(m: re.Match[str]) -> str:
        nonlocal count
        if m.group(2) is not None:
            val = m.group(2)
            q = '"'
        else:
            val = m.group(3) or ""
            q = "'"
        if _is_already_redacted(val, replacement, entropy_replacement):
            return m.group(0)
        count += 1
        return m.group(1) + q + replacement + q

    out = CTX_QUOTED_SECRET_RE.sub(_ctx_quoted_repl, out)

    # 7. Unquoted credential fields (short values >= 1 char; Council P0 fix — handles [REDACTED]smuggled cleanly!)
    def _ctx_unquoted_repl(m: re.Match[str]) -> str:
        nonlocal count
        lhs = m.group(1)
        val = m.group(2)
        trailing = ""
        while val.endswith("]") and "[" not in val:
            trailing = "]" + trailing
            val = val[:-1]
        if not val:
            return m.group(0)
        if "authorization" in lhs.lower() and val.lower() in AUTH_SCHEME_KEYWORDS:
            return m.group(0)
        if val.lower() in CTX_UNQUOTED_SAFE_VALUES or _is_already_redacted(val, replacement, entropy_replacement):
            return m.group(0)
        count += 1
        return lhs + entropy_replacement + trailing

    out = CTX_UNQUOTED_SECRET_RE.sub(_ctx_unquoted_repl, out)

    # 8. Wired Shannon entropy fallback for naked opaque high-entropy tokens (>= 28 chars, 3+ classes, H >= 4.5)
    def _ent_repl(m: re.Match[str]) -> str:
        nonlocal count
        tok = m.group(1)
        if _is_already_redacted(tok, replacement, entropy_replacement):
            return m.group(0)
        if UUID_RE.match(tok) or HEX_ONLY_RE.match(tok):
            return m.group(0)
        classes = (
            any("a" <= c <= "z" for c in tok)
            + any("A" <= c <= "Z" for c in tok)
            + any("0" <= c <= "9" for c in tok)
            + any(c in "_+/=-" for c in tok)
        )
        if classes >= 3 and _entropy(tok) >= 4.5:
            count += 1
            return entropy_replacement
        return m.group(0)

    out = OPAQUE_HIGH_ENTROPY_RE.sub(_ent_repl, out)
    return out, count


def _redact_json_node(
    node: Any,
    replacement: str,
    entropy_replacement: str,
    force_redact: bool = False,
    depth: int = 0,
) -> tuple[Any, int]:
    if depth > MAX_JSON_RECURSION_DEPTH:
        return replacement, 1
    if isinstance(node, dict):
        total = 0
        out_dict: dict[Any, Any] = {}
        for k, v in node.items():
            raw_k = str(k) if not isinstance(k, str) else k
            # Council P2 + P0 Fix: Scrub secrets inside key names too while preserving benign key spelling
            scrubbed_k, kn = _redact_text_rules(raw_k, replacement, entropy_replacement)
            total += kn
            # Council P0 Fix: When force_redact=True, SAFE_JSON_META_KEYS NEVER exempts nested leaves inside a sensitive subtree!
            child_force = force_redact or _is_sensitive_json_key(raw_k)
            if child_force and isinstance(v, str):
                if v and not _is_already_redacted(v, replacement, entropy_replacement):
                    out_dict[scrubbed_k] = replacement
                    total += 1
                else:
                    out_dict[scrubbed_k] = v
            elif child_force and isinstance(v, (int, float)) and not isinstance(v, bool):
                out_dict[scrubbed_k] = replacement
                total += 1
            else:
                new_v, n = _redact_json_node(v, replacement, entropy_replacement, force_redact=child_force, depth=depth + 1)
                out_dict[scrubbed_k] = new_v
                total += n
        return out_dict, total
    if isinstance(node, list):
        total = 0
        out_list: list[Any] = []
        for item in node:
            new_item, n = _redact_json_node(item, replacement, entropy_replacement, force_redact=force_redact, depth=depth + 1)
            out_list.append(new_item)
            total += n
        return out_list, total
    if isinstance(node, str):
        if force_redact:
            if node and not _is_already_redacted(node, replacement, entropy_replacement):
                return replacement, 1
            return node, 0
        stripped = INVISIBLE_FORMAT_RE.sub("", node).strip()
        if len(stripped) >= 2 and stripped[0] in ("{", "[") and depth < MAX_JSON_RECURSION_DEPTH - 2:
            try:
                inner = json.loads(stripped)
                if isinstance(inner, (dict, list)):
                    redacted_inner, inner_n = _redact_json_node(inner, replacement, entropy_replacement, force_redact=False, depth=depth + 1)
                    if inner_n > 0:
                        return json.dumps(redacted_inner, ensure_ascii=False), inner_n
            except (json.JSONDecodeError, ValueError, RecursionError):
                pass
        return _redact_text_rules(node, replacement, entropy_replacement)
    return node, 0


def _redact_embedded_json_spans(text: str, replacement: str, entropy_replacement: str) -> tuple[str, int]:
    decoder = json.JSONDecoder()
    pos = 0
    n_len = len(text)
    spans = 0
    total_hits = 0
    chunks: list[str] = []
    while pos < n_len and spans < MAX_EMBEDDED_JSON_SPANS:
        idx_obj = text.find("{", pos)
        idx_arr = text.find("[", pos)
        if idx_obj == -1 and idx_arr == -1:
            chunks.append(text[pos:])
            pos = n_len
            break
        if idx_obj == -1:
            nxt = idx_arr
        elif idx_arr == -1:
            nxt = idx_obj
        else:
            nxt = min(idx_obj, idx_arr)
        chunks.append(text[pos:nxt])
        try:
            obj, end = decoder.raw_decode(text, nxt)
        except (json.JSONDecodeError, ValueError, RecursionError):
            chunks.append(text[nxt])
            pos = nxt + 1
            continue
        spans += 1
        if isinstance(obj, (dict, list)):
            redacted_obj, hits = _redact_json_node(obj, replacement, entropy_replacement, force_redact=False, depth=0)
            if hits > 0:
                total_hits += hits
                chunks.append(json.dumps(redacted_obj, ensure_ascii=False))
            else:
                chunks.append(text[nxt:end])
        else:
            chunks.append(text[nxt:end])
        pos = end
    if pos < n_len:
        chunks.append(text[pos:])
    return "".join(chunks), total_hits


def redact_before_llm(text: str, replacement: str = "[REDACTED_BY_MONOSNAP_DLP]", entropy_replacement: str = "[REDACTED_HIGH_ENTROPY]") -> tuple[str, int]:
    # Council P0-2 Fix: Strip attacker-injected invisible format chars AND pre-existing PUA sentinel `\ue000` (unless called on already-masked sentinel equality)
    normalized = INVISIBLE_FORMAT_RE.sub("", text)
    if replacement != SEARCH_MASK_SENTINEL and entropy_replacement != SEARCH_MASK_SENTINEL:
        normalized = normalized.replace(SEARCH_MASK_SENTINEL, "")
    stripped = normalized.strip()

    # Layer 1: Whole-document structural JSON walker (handles nested objects, escaped quotes, short/spaced secrets)
    if len(stripped) >= 2 and stripped[0] in ("{", "["):
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, (dict, list)):
                redacted_obj, count = _redact_json_node(parsed, replacement, entropy_replacement, force_redact=False, depth=0)
                indent = 2 if "\n" in normalized else None
                # CRITICAL: ensure_ascii=False prevents SEARCH_MASK_SENTINEL (\ue000) from being escaped into searchable ASCII!
                rendered = json.dumps(redacted_obj, indent=indent, ensure_ascii=False)
                if normalized.endswith("\n"):
                    rendered += "\n"
                return rendered, count
        except (json.JSONDecodeError, ValueError, RecursionError):
            pass

    # Layer 2: Embedded JSON objects/arrays inside mixed text/logs/OCR
    out, count = _redact_embedded_json_spans(normalized, replacement, entropy_replacement)

    # Layer 3 + 4: Hardened regex rules + wired Shannon entropy catch-all
    out, text_hits = _redact_text_rules(out, replacement, entropy_replacement)
    return out, count + text_hits


def _dir_flags() -> int:
    if not hasattr(os, "O_DIRECTORY") or not hasattr(os, "O_NOFOLLOW"):
        raise RuntimeError("Platform lacks required O_DIRECTORY/O_NOFOLLOW security flags")
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)


def _file_flags() -> int:
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_NONBLOCK"):
        raise RuntimeError("Platform lacks required O_NOFOLLOW/O_NONBLOCK security flags")
    return os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)


def open_pinned_root_fd(root: Path) -> int:
    fd = os.open(str(root), _dir_flags())
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise PermissionError("Capture root is not a directory")
        return fd
    except Exception:
        os.close(fd)
        raise


def _split_safe_rel_path(rel_str: str, allow_empty: bool = False) -> list[str]:
    if not isinstance(rel_str, str) or "\x00" in rel_str or "\\" in rel_str:
        raise PermissionError("Invalid path blocked")
    if rel_str.startswith("/"):
        raise PermissionError("Absolute path blocked")
    if rel_str == "":
        if allow_empty:
            return []
        raise PermissionError("Empty path blocked")
    raw_parts = rel_str.split("/")
    parts: list[str] = []
    for seg in raw_parts:
        if seg in ("", ".", "..") or seg.startswith("."):
            raise PermissionError("Traversal or hidden path blocked")
        parts.append(seg)
    if not parts and not allow_empty:
        raise PermissionError("Empty path blocked")
    return parts


def _open_sub_dirfd_from_root(root_fd: int, subdir_parts: list[str]) -> int:
    dflags = _dir_flags()
    cur = os.dup(root_fd)
    try:
        for seg in subdir_parts:
            nxt = os.open(seg, dflags, dir_fd=cur)
            os.close(cur)
            cur = nxt
            st = os.fstat(cur)
            if not stat.S_ISDIR(st.st_mode):
                raise PermissionError("Non-directory segment blocked")
        return cur
    except Exception:
        os.close(cur)
        raise


def _read_fd_bounded_eof(fd: int, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    limit = max_bytes + 1
    while total < limit:
        buf = os.read(fd, limit - total)
        if not buf:
            break
        chunks.append(buf)
        total += len(buf)
    return b"".join(chunks)


def _read_capture_with_stat(
    root_or_fd: Path | int,
    rel_str: str,
    allow_hardlinks: bool = False,
) -> tuple[str, bytes, os.stat_result]:
    parts = _split_safe_rel_path(rel_str, allow_empty=False)
    owns_root = isinstance(root_or_fd, Path)
    root_fd = open_pinned_root_fd(root_or_fd) if owns_root else root_or_fd
    try:
        dfd = _open_sub_dirfd_from_root(root_fd, parts[:-1])
        try:
            fd = os.open(parts[-1], _file_flags(), dir_fd=dfd)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise PermissionError("Non-regular file (FIFO/device) blocked")
                if st.st_nlink != 1:
                    if not allow_hardlinks:
                        raise PermissionError("Hardlinked file blocked (st_nlink != 1)")
                    sys.stderr.write(f"[AUDIT] monosnap-mcp --allow-hardlinks bypassed st_nlink={st.st_nlink}\n")
                if st.st_size > MAX_MCP_BYTES:
                    raise ValueError("Exceeds 32 KiB MCP cap")
                raw = _read_fd_bounded_eof(fd, MAX_MCP_BYTES)
                if len(raw) > MAX_MCP_BYTES or b"\x00" in raw:
                    raise ValueError("Binary or oversized file blocked")
                try:
                    decoded = raw.decode("utf-8", errors="strict")
                except UnicodeDecodeError as e:
                    raise ValueError("Invalid UTF-8 capture blocked") from e
                return decoded, raw, st
            finally:
                os.close(fd)
        finally:
            os.close(dfd)
    finally:
        if owns_root:
            os.close(root_fd)


def read_capture_safe(root_or_fd: Path | int, rel_str: str, allow_hardlinks: bool = False) -> str:
    text, _, _ = _read_capture_with_stat(root_or_fd, rel_str, allow_hardlinks=allow_hardlinks)
    return text


def _normalize_extension(ext: str | None) -> str | None:
    if ext is None or ext == "":
        return None
    if not isinstance(ext, str):
        raise ValueError("extension must be a string")
    cleaned = ext.strip().lower().lstrip(".")
    if not EXT_SAFE_RE.match(cleaned):
        raise ValueError("extension must be 1-12 alphanumeric chars")
    return cleaned


def _size_bucket(nbytes: int) -> str:
    if nbytes <= 4096:
        return "<=4KiB"
    if nbytes <= 16384:
        return "<=16KiB"
    return "<=32KiB"


def list_captures_safe(
    root_or_fd: Path | int,
    subdir: str = "",
    extension: str | None = None,
    limit: int = 25,
    offset: int = 0,
    max_depth: int = 2,
    allow_hardlinks: bool = False,
) -> dict[str, Any]:
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > MAX_LIST_LIMIT:
        raise ValueError(f"limit must be integer in [1, {MAX_LIST_LIMIT}]")
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0 or offset > MAX_WALK_ENTRIES:
        raise ValueError(f"offset must be integer in [0, {MAX_WALK_ENTRIES}]")
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 0 or max_depth > MAX_LIST_DEPTH:
        raise ValueError(f"max_depth must be integer in [0, {MAX_LIST_DEPTH}]")
    ext_filter = _normalize_extension(extension)
    base_parts = _split_safe_rel_path(subdir, allow_empty=True)

    owns_root = isinstance(root_or_fd, Path)
    root_fd = open_pinned_root_fd(root_or_fd) if owns_root else root_or_fd
    dflags = _dir_flags()
    fflags = _file_flags()

    discovered: list[dict[str, Any]] = []
    skipped_unsafe = 0
    truncated = False
    visited_entries = 0

    def _walk(cur_dfd: int, rel_prefix: str, depth: int) -> None:
        nonlocal skipped_unsafe, truncated, visited_entries
        # Council P2 Fix: CPython os.scandir(int_fd) dups internally & never closes caller's fd; cap before sorting
        names: list[str] = []
        with os.scandir(cur_dfd) as it:
            for entry in it:
                name = entry.name
                if name in (".", ".."):
                    continue
                visited_entries += 1
                if visited_entries > MAX_WALK_ENTRIES:
                    truncated = True
                    break
                names.append(name)
        names.sort()
        for name in names:
            if name.startswith("."):
                skipped_unsafe += 1
                continue
            rel_item = f"{rel_prefix}/{name}" if rel_prefix else name

            # Race-free directory probe: try open(O_DIRECTORY|O_NOFOLLOW) then fstat()!
            child_dfd = -1
            try:
                child_dfd = os.open(name, dflags, dir_fd=cur_dfd)
            except OSError:
                child_dfd = -1

            if child_dfd >= 0:
                try:
                    dst = os.fstat(child_dfd)
                    if stat.S_ISDIR(dst.st_mode) and depth < max_depth:
                        _walk(child_dfd, rel_item, depth + 1)
                finally:
                    os.close(child_dfd)
                continue

            # Regular-file open(O_NOFOLLOW|O_NONBLOCK) + fstat() eliminates lstat->open TOCTOU!
            try:
                ffd = os.open(name, fflags, dir_fd=cur_dfd)
            except OSError:
                skipped_unsafe += 1
                continue
            try:
                st = os.fstat(ffd)
                if not stat.S_ISREG(st.st_mode):
                    skipped_unsafe += 1
                    continue
                if st.st_nlink != 1 and not allow_hardlinks:
                    skipped_unsafe += 1
                    continue
                if st.st_size > MAX_MCP_BYTES:
                    skipped_unsafe += 1
                    continue
                item_ext = Path(name).suffix.lower().lstrip(".")
                if ext_filter is not None and item_ext != ext_filter:
                    continue
                discovered.append({
                    "path": rel_item,
                    "size_bucket": _size_bucket(int(st.st_size)),
                    "mtime_utc": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
                    "extension": item_ext,
                })
            finally:
                os.close(ffd)

    try:
        start_dfd = _open_sub_dirfd_from_root(root_fd, base_parts)
        try:
            prefix = "/".join(base_parts)
            _walk(start_dfd, prefix, 0)
        finally:
            os.close(start_dfd)
    finally:
        if owns_root:
            os.close(root_fd)

    discovered.sort(key=lambda x: x["path"])
    total = len(discovered)
    page = discovered[offset : offset + limit]
    return {
        "captures": page,
        "total_matched": total,
        "offset": offset,
        "limit": limit,
        "truncated_walk": truncated,
        "skipped_unsafe_entries": skipped_unsafe,
    }


def search_captures_safe(
    root_or_fd: Path | int,
    query: str,
    subdir: str = "",
    extension: str | None = None,
    limit: int = 10,
    case_sensitive: bool = False,
    allow_hardlinks: bool = False,
) -> dict[str, Any]:
    if not isinstance(query, str) or not query.strip() or len(query) > MAX_QUERY_LEN:
        raise ValueError(f"query must be a non-empty string (<= {MAX_QUERY_LEN} chars)")
    if REDACT_MARKER_SEARCH_BLOCK_RE.search(query):
        raise ValueError("Querying DLP redaction markers is not allowed")
    if DISALLOWED_QUERY_CHARS_RE.search(query):
        raise ValueError("Query contains disallowed control or private-use characters")
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > MAX_SEARCH_LIMIT:
        raise ValueError(f"limit must be integer in [1, {MAX_SEARCH_LIMIT}]")
    if not isinstance(case_sensitive, bool):
        raise ValueError("case_sensitive must be a boolean")

    listing = list_captures_safe(
        root_or_fd,
        subdir=subdir,
        extension=extension,
        limit=MAX_SEARCH_FILES,
        offset=0,
        max_depth=MAX_LIST_DEPTH,
        allow_hardlinks=allow_hardlinks,
    )
    needle = query if case_sensitive else query.lower()
    matches: list[dict[str, Any]] = []
    scanned_files = 0
    scanned_bytes = 0
    search_truncated = listing["truncated_walk"] or listing["total_matched"] > MAX_SEARCH_FILES

    for item in listing["captures"]:
        if len(matches) >= limit or scanned_files >= MAX_SEARCH_FILES:
            search_truncated = True
            break
        rel_path = item["path"]
        ext = item.get("extension") or ""
        if extension is None and ext not in DEFAULT_TEXT_EXTENSIONS:
            continue
        if scanned_bytes >= MAX_SEARCH_TOTAL_BYTES:
            search_truncated = True
            break
        try:
            body, raw, _ = _read_capture_with_stat(root_or_fd, rel_path, allow_hardlinks=allow_hardlinks)
        except Exception:
            continue
        if scanned_bytes + len(raw) > MAX_SEARCH_TOTAL_BYTES:
            search_truncated = True
            break
        scanned_files += 1
        scanned_bytes += len(raw)

        # CRITICAL CISO INVARIANT: Mask secrets with unsearchable PUA sentinel BEFORE matching (closes double-space oracle)
        searchable_body, _ = redact_before_llm(body, replacement=SEARCH_MASK_SENTINEL, entropy_replacement=SEARCH_MASK_SENTINEL)
        display_body, _ = redact_before_llm(body)
        search_lines = searchable_body.splitlines()
        display_lines = display_body.splitlines()

        hit_lines: list[dict[str, Any]] = []
        for idx, (s_line, d_line) in enumerate(zip(search_lines, display_lines), 1):
            hay = s_line if case_sensitive else s_line.lower()
            if needle in hay:
                hit_lines.append({"line": idx, "snippet": d_line[:200]})
                if len(hit_lines) >= 3:
                    break
        if hit_lines:
            matches.append({
                "path": rel_path,
                "matches": hit_lines,
            })

    return {
        "query": query,
        "results": matches,
        "matched_files": len(matches),
        "scanned_files": scanned_files,
        "listing_total": listing["total_matched"],
        "truncated": search_truncated,
    }


def get_capture_metadata_safe(root_or_fd: Path | int, rel_str: str, allow_hardlinks: bool = False) -> dict[str, Any]:
    body, _, st = _read_capture_with_stat(root_or_fd, rel_str, allow_hardlinks=allow_hardlinks)
    sanitized, _ = redact_before_llm(body)
    sanitized_bytes = sanitized.encode("utf-8")
    return {
        "path": "/".join(_split_safe_rel_path(rel_str, allow_empty=False)),
        "sanitized_size_bytes": len(sanitized_bytes),
        "sanitized_sha256": hashlib.sha256(sanitized_bytes).hexdigest(),
        "mtime_utc": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
        "line_count": len(sanitized.splitlines()),
        "char_count": len(sanitized),
    }


READ_ONLY_ANNOTATIONS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

MCP_TOOLS_MANIFEST = [
    {
        "name": "list_captures",
        "title": "List Local Monosnap Captures",
        "description": (
            "Enumerate relative paths, byte sizes, extensions, and UTC timestamps of safe non-hidden UTF-8 "
            "capture files inside MONOSNAP_CAPTURE_ROOT. Use FIRST to browse or paginate files by subdirectory "
            "or extension (limit 1..100, offset >= 0, max_depth 0..3). Do NOT use to search file text "
            "(use search_captures) or read file content (use read_sanitized_capture). Strictly read-only, "
            "local-only, and skips symlinks, hardlinks, FIFOs, dotfiles, and files > 32 KiB via fd-pinned "
            "openat(O_NOFOLLOW|O_DIRECTORY) without exposing contents."
        ),
        "annotations": READ_ONLY_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "properties": {
                "subdir": {"type": "string", "description": "Optional relative non-hidden subdirectory inside MONOSNAP_CAPTURE_ROOT (default '')."},
                "extension": {"type": "string", "description": "Optional alphanumeric file extension filter without leading dot (e.g. 'md', 'txt')."},
                "limit": {"type": "integer", "minimum": 1, "maximum": MAX_LIST_LIMIT, "description": "Max capture entries to return per page (1..100, default 25)."},
                "offset": {"type": "integer", "minimum": 0, "maximum": MAX_WALK_ENTRIES, "description": "Zero-based pagination offset (0..1000, default 0)."},
                "max_depth": {"type": "integer", "minimum": 0, "maximum": MAX_LIST_DEPTH, "description": "Max directory recursion depth (0..3, default 2)."},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "search_captures",
        "title": "Search Sanitized Monosnap Captures",
        "description": (
            "Run a bounded literal substring search across local UTF-8 Monosnap captures inside "
            "MONOSNAP_CAPTURE_ROOT and return up to 3 redacted line snippets per matching file. Use ONLY when "
            "locating a known keyword or error phrase across files (query 1..120 chars, caps at 100 files / "
            "512 KiB). Do NOT use to list directory entries (use list_captures) or fetch a full file "
            "(use read_sanitized_capture). Strictly read-only and local-only; strips secrets into unsearchable "
            "spans before matching and blocks [REDACTED marker probing."
        ),
        "annotations": READ_ONLY_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "minLength": 1, "maxLength": MAX_QUERY_LEN, "description": "Non-empty literal substring to search (1..120 chars; DLP redaction markers blocked)."},
                "subdir": {"type": "string", "description": "Optional relative non-hidden subdirectory inside MONOSNAP_CAPTURE_ROOT."},
                "extension": {"type": "string", "description": "Optional alphanumeric file extension filter without leading dot (e.g. 'md', 'txt')."},
                "limit": {"type": "integer", "minimum": 1, "maximum": MAX_SEARCH_LIMIT, "description": "Max matching files to return (1..25, default 10)."},
                "case_sensitive": {"type": "boolean", "description": "Whether matching is case-sensitive (default false)."},
            },
            "required": ["query"],
            "additionalProperties": False,
        },
    },
    {
        "name": "get_capture_metadata",
        "title": "Inspect Monosnap Capture Metadata",
        "description": (
            "Inspect non-sensitive metadata (sanitized_size_bytes, sanitized_sha256, mtime_utc, line_count, char_count) "
            "for a single capture file inside MONOSNAP_CAPTURE_ROOT. Use BEFORE read_sanitized_capture to verify "
            "a capture exists, fits the 32 KiB UTF-8 cap, or changed since an earlier read. Do NOT use to read "
            "file text (use read_sanitized_capture) or enumerate directories (use list_captures). Strictly "
            "read-only, zero-network, and exposes no raw content, raw-size delta, or secret-count side channels."
        ),
        "annotations": READ_ONLY_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Relative non-hidden file path inside MONOSNAP_CAPTURE_ROOT (must be regular UTF-8 file <= 32 KiB)."}
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "read_sanitized_capture",
        "title": "Read Sanitized Monosnap Capture",
        "description": (
            "Read the complete DLP-redacted UTF-8 text of a single capture or OCR sidecar file inside "
            "MONOSNAP_CAPTURE_ROOT. Use AFTER discovering a path via list_captures or search_captures "
            "(optionally checking sanitized_size_bytes via get_capture_metadata first). Do NOT use to browse folders "
            "(use list_captures) or search across multiple files (use search_captures). Strictly read-only, "
            "local-only (0 sockets), enforces <= 32 KiB UTF-8 cap, zero NUL bytes, openat(O_NOFOLLOW|O_DIRECTORY), "
            "O_NONBLOCK FIFO and st_nlink==1 hardlink guards, and returns MCP isError: true on policy/size errors."
        ),
        "annotations": READ_ONLY_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Relative non-hidden file path inside MONOSNAP_CAPTURE_ROOT (must be regular UTF-8 file <= 32 KiB)."}
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
]


def _sanitize_error_reason(exc: Exception) -> str:
    if isinstance(exc, FileNotFoundError):
        return "Capture not found"
    if isinstance(exc, PermissionError):
        return str(exc) if "blocked" in str(exc).lower() else "Access blocked by capture root policy"
    if isinstance(exc, ValueError):
        return str(exc)
    return "Capture operation blocked or unavailable"


def handle_jsonrpc_request(req: dict, root_or_fd: Path | int, cli_allow_hardlinks: bool = False) -> dict | None:
    if not isinstance(req, dict):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
    has_id = "id" in req
    rid = req.get("id")
    method = req.get("method")
    # Per JSON-RPC 2.0: requests without an id are notifications and MUST receive no response
    if not has_id or method == "notifications/initialized" or (rid is None and isinstance(method, str) and method.startswith("notifications/")):
        return None
    if method == "initialize":
        raw_params = req.get("params")
        if raw_params is not None and not isinstance(raw_params, dict):
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "Invalid initialize params object"}}
        params = raw_params if isinstance(raw_params, dict) else {}
        if "protocolVersion" in params:
            requested_proto = params.get("protocolVersion")
            if not isinstance(requested_proto, str):
                return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "protocolVersion must be a string"}}
        else:
            requested_proto = None
        negotiated_proto = requested_proto if requested_proto in SUPPORTED_PROTOCOL_VERSIONS else PROTOCOL_VERSION
        return {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "protocolVersion": negotiated_proto,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "monosnap-mcp", "version": SERVER_VERSION},
                "instructions": SERVER_INSTRUCTIONS,
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": rid, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": MCP_TOOLS_MANIFEST}}
    if method == "tools/call":
        params = req.get("params")
        if not isinstance(params, dict):
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "Invalid params object"}}
        tool_name = params.get("name")
        if not isinstance(tool_name, str) or not tool_name:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "Tool name is required and must be a string"}}
        if tool_name not in TOOL_ALLOWED_ARG_KEYS:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"}}
        args_obj = params.get("arguments")
        if args_obj is None and tool_name == "list_captures":
            args_obj = {}
        if not isinstance(args_obj, dict):
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "Invalid arguments object"}}
        extra_keys = set(args_obj.keys()) - TOOL_ALLOWED_ARG_KEYS[tool_name]
        if extra_keys:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": f"Disallowed tool argument keys rejected: {sorted(extra_keys)}"}}

        try:
            if tool_name == "read_sanitized_capture":
                path_arg = args_obj.get("path")
                if not isinstance(path_arg, str):
                    return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "path must be a string"}}
                body = read_capture_safe(root_or_fd, path_arg, allow_hardlinks=cli_allow_hardlinks)
                clean, _ = redact_before_llm(body)
                return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": clean}], "isError": False}}

            if tool_name == "list_captures":
                data = list_captures_safe(
                    root_or_fd,
                    subdir=args_obj.get("subdir", ""),
                    extension=args_obj.get("extension"),
                    limit=args_obj.get("limit", 25),
                    offset=args_obj.get("offset", 0),
                    max_depth=args_obj.get("max_depth", 2),
                    allow_hardlinks=cli_allow_hardlinks,
                )
                return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(data, indent=2)}], "isError": False}}

            if tool_name == "search_captures":
                if "query" not in args_obj or not isinstance(args_obj.get("query"), str):
                    return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "query must be a string"}}
                data = search_captures_safe(
                    root_or_fd,
                    query=args_obj["query"],
                    subdir=args_obj.get("subdir", ""),
                    extension=args_obj.get("extension"),
                    limit=args_obj.get("limit", 10),
                    case_sensitive=args_obj.get("case_sensitive", False),
                    allow_hardlinks=cli_allow_hardlinks,
                )
                return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(data, indent=2)}], "isError": False}}

            if tool_name == "get_capture_metadata":
                path_arg = args_obj.get("path")
                if not isinstance(path_arg, str):
                    return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "path must be a string"}}
                data = get_capture_metadata_safe(root_or_fd, path_arg, allow_hardlinks=cli_allow_hardlinks)
                return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(data, indent=2)}], "isError": False}}
        except (ValueError, PermissionError, OSError) as e:
            # MCP 2025-03-26 compliant tool execution error envelope (sanitized, zero host path leakage)
            return {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {"content": [{"type": "text", "text": _sanitize_error_reason(e)}], "isError": True},
            }

    return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def main() -> int:
    ap = argparse.ArgumentParser(description=f"Monosnap Read-Only Stdio MCP Server v{SERVER_VERSION}")
    ap.add_argument("--allow-hardlinks", action="store_true", help="Server-launch-only opt-in for Nix/CI overlayfs (never settable by LLM tool args)")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        import tempfile
        os.environ["DUMMY_AWS_SECRET_KEY"] = "scrub_me"
        scrubbed = scrub_environment()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            outside = Path(td + "_ext")
            outside.mkdir(exist_ok=True)
            ext = outside / "pwn.txt"
            ext.write_text("secret", encoding="utf-8")
            (root / "dirlink").symlink_to(outside)
            os.mkfifo(root / "pipe.fifo")
            os.link(ext, root / "hard.txt")
            (root / ".hidden.md").write_text("hidden secret", encoding="utf-8")
            (root / "notes").mkdir()
            (root / "ok.md").write_text(
                "Bug note: " + "AK" + "IA1234567890ABCDEF\n"
                "id=550e8400-e29b-41d4-a716-446655440000\n"
                "api_secret=Z9kL3mP8qR2vT6wY1xC5nB4hJ7\n",
                encoding="utf-8",
            )
            (root / "notes" / "release.txt").write_text("Monosnap 7.3 offline OCR ready\n", encoding="utf-8")

            root_fd = open_pinned_root_fd(root)
            try:
                # 1. Verify initialize exposes protocolVersion 2025-11-25 + server instructions AND rejects non-string/null protocolVersion (-32602)
                r_init = handle_jsonrpc_request({"id": 100, "method": "initialize", "params": {}}, root_fd, False)
                assert r_init["result"]["protocolVersion"] == "2025-11-25"
                assert r_init["result"]["serverInfo"]["version"] == "1.1.4"
                assert "list_captures" in r_init["result"]["instructions"] and "read_sanitized_capture" in r_init["result"]["instructions"]
                r_init_legacy = handle_jsonrpc_request({"id": 101, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}, root_fd, False)
                assert r_init_legacy["result"]["protocolVersion"] == "2025-03-26"
                for bad_p in (["2025-11-25"], {"v": "2025-11-25"}, None):
                    r_bad = handle_jsonrpc_request({"id": 102, "method": "initialize", "params": {"protocolVersion": bad_p}}, root_fd, False)
                    assert r_bad["error"]["code"] == -32602

                r_list_tools = handle_jsonrpc_request({"id": 0, "method": "tools/list"}, root_fd, False)
                tools = r_list_tools["result"]["tools"]
                assert [t["name"] for t in tools] == [
                    "list_captures", "search_captures", "get_capture_metadata", "read_sanitized_capture"
                ]
                assert all(t["annotations"]["readOnlyHint"] is True and t["annotations"]["openWorldHint"] is False for t in tools)

                # 2. Missing tool name MUST be rejected (-32602), notifications ignored (None)
                r_missing = handle_jsonrpc_request({"id": 99, "method": "tools/call", "params": {"arguments": {"path": "ok.md"}}}, root_fd, False)
                assert r_missing["error"]["code"] == -32602
                assert handle_jsonrpc_request({"method": "tools/list"}, root_fd, False) is None

                # 3. Security checks return MCP isError: true without leaking host paths
                r_dir = handle_jsonrpc_request({"id": 1, "method": "tools/call", "params": {"name": "read_sanitized_capture", "arguments": {"path": "dirlink/pwn.txt"}}}, root_fd, False)
                r_fifo = handle_jsonrpc_request({"id": 2, "method": "tools/call", "params": {"name": "read_sanitized_capture", "arguments": {"path": "pipe.fifo"}}}, root_fd, False)
                r_hl_def = handle_jsonrpc_request({"id": 3, "method": "tools/call", "params": {"name": "read_sanitized_capture", "arguments": {"path": "hard.txt"}}}, root_fd, False)
                r_hidden = handle_jsonrpc_request({"id": 31, "method": "tools/call", "params": {"name": "read_sanitized_capture", "arguments": {"path": ".hidden.md"}}}, root_fd, False)
                r_hl_inj = handle_jsonrpc_request({"id": 4, "method": "tools/call", "params": {"name": "read_sanitized_capture", "arguments": {"path": "hard.txt", "allow_hardlinks": True}}}, root_fd, False)
                r_hl_cli = handle_jsonrpc_request({"id": 5, "method": "tools/call", "params": {"name": "read_sanitized_capture", "arguments": {"path": "hard.txt"}}}, root_fd, True)
                r_ok = handle_jsonrpc_request({"id": 6, "method": "tools/call", "params": {"name": "read_sanitized_capture", "arguments": {"path": "ok.md"}}}, root_fd, False)

                # 4. list_captures skips symlink/FIFO/hardlink/dotfiles via race-free fd open & uses coarse size_bucket (no raw size_bytes oracle)
                r_ls = handle_jsonrpc_request({"id": 7, "method": "tools/call", "params": {"name": "list_captures", "arguments": {"limit": 10}}}, root_fd, False)
                ls_data = json.loads(r_ls["result"]["content"][0]["text"])
                assert [c["path"] for c in ls_data["captures"]] == ["notes/release.txt", "ok.md"]
                assert all("size_bucket" in c and "size_bytes" not in c for c in ls_data["captures"])
                assert ls_data["skipped_unsafe_entries"] >= 4

                # 5. search_captures matches safe text, blocks raw-secret, [REDACTED, double-space & PUA oracles!
                r_search_ok = handle_jsonrpc_request({"id": 8, "method": "tools/call", "params": {"name": "search_captures", "arguments": {"query": "offline OCR"}}}, root_fd, False)
                s_ok = json.loads(r_search_ok["result"]["content"][0]["text"])
                assert s_ok["matched_files"] == 1 and s_ok["results"][0]["path"] == "notes/release.txt"
                assert "redactions_applied" not in r_search_ok["result"]["content"][0]["text"]

                r_search_oracle = handle_jsonrpc_request({"id": 9, "method": "tools/call", "params": {"name": "search_captures", "arguments": {"query": "AK" + "IA1234"}}}, root_fd, False)
                s_oracle = json.loads(r_search_oracle["result"]["content"][0]["text"])
                assert s_oracle["matched_files"] == 0

                r_dbl_space = handle_jsonrpc_request({"id": 90, "method": "tools/call", "params": {"name": "search_captures", "arguments": {"query": "note:  "}}}, root_fd, False)
                assert json.loads(r_dbl_space["result"]["content"][0]["text"])["matched_files"] == 0

                r_pua = handle_jsonrpc_request({"id": 92, "method": "tools/call", "params": {"name": "search_captures", "arguments": {"query": "\ue000"}}}, root_fd, False)
                assert r_pua["result"]["isError"] is True

                r_marker_oracle = handle_jsonrpc_request({"id": 91, "method": "tools/call", "params": {"name": "search_captures", "arguments": {"query": "[REDACTED"}}}, root_fd, False)
                assert r_marker_oracle["result"]["isError"] is True

                # 6. get_capture_metadata returns sanitized_size_bytes + sanitized_sha256 with ZERO raw-size delta or secret-presence oracle fields
                r_meta = handle_jsonrpc_request({"id": 10, "method": "tools/call", "params": {"name": "get_capture_metadata", "arguments": {"path": "ok.md"}}}, root_fd, False)
                meta_txt = r_meta["result"]["content"][0]["text"]
                meta_data = json.loads(meta_txt)
                assert "sanitized_sha256" in meta_data and len(meta_data["sanitized_sha256"]) == 64
                assert "sanitized_size_bytes" in meta_data and "size_bytes" not in meta_data
                assert "has_sensitive_tokens" not in meta_data and "redaction_count" not in meta_data
                assert ("AK" + "IA1234") not in meta_txt and "Z9kL3mP8" not in meta_txt

                assert r_dir["result"]["isError"] is True and td not in r_dir["result"]["content"][0]["text"]
                assert r_fifo["result"]["isError"] is True and r_hl_def["result"]["isError"] is True and r_hidden["result"]["isError"] is True
                assert "error" in r_hl_inj and r_hl_inj["error"]["code"] == -32602
                assert r_hl_cli["result"]["content"][0]["text"] == "secret"
                assert "redactions" not in r_ok["result"]
                ok_text = r_ok["result"]["content"][0]["text"]
                assert "[REDACTED" in ok_text and ("AK" + "IA1234") not in ok_text and "Z9kL3mP8" not in ok_text
                assert "550e8400-e29b-41d4-a716-446655440000" in ok_text

                # 7. v1.1.4 CVD Security Regression: JSON credentials, Bearer/Basic, short/spaced passwords, whsec_, cookies, URL userinfo, PGP, email, zero-width & zero-oracle search
                (root / "v114_sec.json").write_text(
                    '{"password": "DummyPassphrase-2026!x", "api_key": "dummyJsonApiKeyValue2026", '
                    '"nested": {"client_secret": "DummyNested99", "raw": "{\\"password\\": \\"DummyEscaped2026!\\"}"}, '
                    '"safe_note": "public release summary", "token_count": 42}\n',
                    encoding="utf-8",
                )
                (root / "v114_hdrs.txt").write_text(
                    "Authorization: Bearer dummyOpaqueTokenValue1234567890\n"
                    "Authorization: Basic ZHVtbXlVc2VyOmR1bW15UGFzczIwMjY=\n"
                    "password=DummyShort1\n"
                    'password="correct horse dummy staple"\n'
                    "STRIPE_WEBHOOK=whsec_dummyWebhookSecret9876543210abcd\n"
                    "https://dummyadmin:DummyDbPass99!@db.example.com:5432/prod\n"
                    "Cookie: session_id=dummySessTok99887766; Path=/; HttpOnly\n"
                    "-----BEGIN PGP PRIVATE KEY BLOCK-----\nDummyPGPBodyLine1234567890\n-----END PGP PRIVATE KEY BLOCK-----\n"
                    "Contact security-ops@example.com for details\n"
                    "api\u200b_key=DummyZeroWidthSecret2026!!\n",
                    encoding="utf-8",
                )
                r_j = handle_jsonrpc_request({"id": 201, "method": "tools/call", "params": {"name": "read_sanitized_capture", "arguments": {"path": "v114_sec.json"}}}, root_fd, False)
                j_txt = r_j["result"]["content"][0]["text"]
                for leaked_s in ("DummyPassphrase", "dummyJsonApiKeyValue2026", "DummyNested99", "DummyEscaped2026"):
                    assert leaked_s not in j_txt, f"JSON leak: {leaked_s}"
                assert "public release summary" in j_txt and "42" in j_txt

                r_h = handle_jsonrpc_request({"id": 202, "method": "tools/call", "params": {"name": "read_sanitized_capture", "arguments": {"path": "v114_hdrs.txt"}}}, root_fd, False)
                h_txt = r_h["result"]["content"][0]["text"]
                for leaked_s in (
                    "dummyOpaqueTokenValue1234567890", "ZHVtbXlVc2Vy", "DummyShort1",
                    "correct horse dummy staple", "whsec_dummyWebhook", "DummyDbPass99!",
                    "dummySessTok99887766", "DummyPGPBodyLine", "security-ops@example.com",
                    "DummyZeroWidthSecret2026",
                ):
                    assert leaked_s not in h_txt, f"Header/text leak: {leaked_s}"
                # Zero-oracle search MUST return 0 matches for every secret class
                for probe in ("DummyPassphrase", "dummyJsonApiKey", "dummyOpaqueToken", "DummyShort1", "correct horse", "dummySessTok", "DummyPGPBody"):
                    r_so = handle_jsonrpc_request({"id": 203, "method": "tools/call", "params": {"name": "search_captures", "arguments": {"query": probe}}}, root_fd, False)
                    assert json.loads(r_so["result"]["content"][0]["text"])["matched_files"] == 0, f"Search oracle leaked for {probe}"
                # Idempotence check
                assert redact_before_llm(j_txt)[0] == j_txt
                assert redact_before_llm(h_txt)[0] == h_txt
            finally:
                os.close(root_fd)
            (root / "hard.txt").unlink()
            ext.unlink()
            outside.rmdir()
            print(
                f"MONOSNAP_MCP_V114_CVD_COUNCIL_HARDENED_SELF_TEST_PASS tools=4 protocol=2025-11-25 instructions=1 "
                f"fd_pinned_root=1 proto_null_guard=1 size_bucket=1 pua_search_mask=1 structural_json_dlp=1 "
                f"bearer_basic_cookie_pgp_url_dlp=1 env_scrubbed={scrubbed}"
            )
        return 0

    scrub_environment()
    raw_root = os.environ.get("MONOSNAP_CAPTURE_ROOT", "").strip()
    if not raw_root:
        sys.stderr.write("ERROR: MONOSNAP_CAPTURE_ROOT must be explicitly configured (refusing implicit CWD).\n")
        return 2
    root_fd = open_pinned_root_fd(Path(raw_root))
    try:
        while True:
            raw_line = sys.stdin.buffer.readline(MAX_RPC_LINE_BYTES + 1)
            if not raw_line:
                break
            if len(raw_line) > MAX_RPC_LINE_BYTES:
                # Drain remainder of oversized line
                while raw_line and not raw_line.endswith(b"\n"):
                    raw_line = sys.stdin.buffer.readline(MAX_RPC_LINE_BYTES)
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Frame exceeds 256 KiB cap"}}) + "\n")
                sys.stdout.flush()
                continue
            line = raw_line.decode("utf-8", errors="replace").strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except (json.JSONDecodeError, ValueError, RecursionError):
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}) + "\n")
                sys.stdout.flush()
                continue
            try:
                resp = handle_jsonrpc_request(req, root_fd, cli_allow_hardlinks=args.allow_hardlinks)
            except Exception:
                rid_fallback = req.get("id") if isinstance(req, dict) else None
                resp = {"jsonrpc": "2.0", "id": rid_fallback, "error": {"code": -32603, "message": "Internal error"}}
            if resp is not None:
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()
    finally:
        os.close(root_fd)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
