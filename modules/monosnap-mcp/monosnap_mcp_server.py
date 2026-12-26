#!/usr/bin/env python3
"""Monosnap Local Stdio MCP Server v1.1.3 (MIT) — Read-Only, Zero Sockets, Council 3/3 Hardened.
Remediated 100% P1/P2 findings from Phase 128 + Phase 131 + Phase 132 Real 3/3 External Model Council (claude-sonnet-5-5 + gpt-6.2-sol + sonar-pro):
- 4 orthogonal read-only zero-network `verb_noun` snake_case tools with MCP 2025-11-25 ToolAnnotations & zero-oracle parity:
  1) `list_captures`: bounded fd-pinned directory walk (`os.scandir(cur_dfd)` capped at MAX_WALK_ENTRIES before sort, coarse `size_bucket` eliminating raw-vs-sanitized size delta oracles, hides dotfiles, skips symlinks/FIFOs/hardlinks)
  2) `search_captures`: bounded literal search over PRE-REDACTED text masked with PUA sentinel `\ue000` (blocks double-space, `[REDACTED...]`, & secret-count oracle leaks!)
  3) `get_capture_metadata`: zero-oracle capture stats (`sanitized_size_bytes`, UTC mtime, `sanitized_sha256`, line/char counts; zero raw-size delta or secret-presence oracle bits)
  4) `read_sanitized_capture`: zero-oracle sanitized capture reader (<= 32 KiB strict UTF-8, full-buffer NUL check, loop-to-EOF read, unconditional credential-field DLP + full PEM tail suppression)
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
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SERVER_VERSION = "1.1.3"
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

REDACT_PATTERNS = [
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,255}\b"),
    re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,128}\b"),
    re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,160}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,80}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,256}\.[A-Za-z0-9_-]{10,1024}\.[A-Za-z0-9_-]{10,512}\b"),
    re.compile(r"-----BEGIN [A-Z0-9 ]{1,40}PRIVATE KEY-----[\s\S]{1,8192}?-----END [A-Z0-9 ]{1,40}PRIVATE KEY-----"),
    re.compile(r"-----BEGIN [A-Z0-9 ]{1,40}PRIVATE KEY-----[\s\S]*"),
]
CTX_SECRET_RE = re.compile(
    r"(?i)((?:api[_-]?key|secret|token|password|auth|bearer)\s*[:=]\s*['\x22]?)([^\s'\"\x00]{16,160})(['\x22]?)"
)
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


def redact_before_llm(text: str, replacement: str = "[REDACTED_BY_MONOSNAP_DLP]", entropy_replacement: str = "[REDACTED_HIGH_ENTROPY]") -> tuple[str, int]:
    count = 0
    out = text
    for rx in REDACT_PATTERNS:
        out, n = rx.subn(replacement, out)
        count += n

    def _ctx_repl(m: re.Match[str]) -> str:
        nonlocal count
        val = m.group(2)
        # Council P1 Fix: Redact explicit credential contexts unconditionally (closing 16-19 char & low-entropy password leaks)
        if val.startswith("[REDACTED"):
            return m.group(0)
        count += 1
        return m.group(1) + entropy_replacement + m.group(3)

    out = CTX_SECRET_RE.sub(_ctx_repl, out)
    return out, count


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
                assert r_init["result"]["serverInfo"]["version"] == "1.1.3"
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
            finally:
                os.close(root_fd)
            (root / "hard.txt").unlink()
            ext.unlink()
            outside.rmdir()
            print(
                f"MONOSNAP_MCP_V113_COUNCIL_HARDENED_SELF_TEST_PASS tools=4 protocol=2025-11-25 instructions=1 "
                f"fd_pinned_root=1 proto_null_guard=1 size_bucket=1 pua_search_mask=1 unconditional_ctx_dlp=1 "
                f"env_scrubbed={scrubbed}"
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
