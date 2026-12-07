#!/usr/bin/env python3
"""Labeled Precision/Recall/F1 Benchmark Corpus for Monosnap redact-check v1.0.1 (20 true secrets + 20 benign high-entropy fixtures)."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "modules" / "redact-check"))
import redact_check as rc

POSITIVES = [
    ("aws_1", "AWS_ACCESS_KEY_ID=" + "AK" + "IA1234567890ABCDEF"),
    ("aws_2", "key: " + "AK" + "IAZYXWVUTSRQ987654"),
    ("gh_1", "GITHUB_TOKEN=" + "ghp" + "_1234567890abcdefghij1234567890abcdef"),
    ("gh_2", "token = " + "gho" + "_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"),
    ("stripe_1", "STRIPE_KEY=" + "sk_" + "live_51N9x8K2mP7qR4vT6wY1zC3nB5"),
    ("stripe_2", "rk_" + "live_99A8b7C6d5E4f3G2h1J0k9L8m7"),
    ("slack_1", "SLACK_BOT=" + "xox" + "b-123456789012-123456789012-AbCdEfGhIjKlMnOpQrStUvWx"),
    ("openai_1", "OPENAI_API_KEY=" + "sk-" + "proj-Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56"),
    ("anthropic_1", "ANTHROPIC_API_KEY=" + "sk-" + "ant-api03-Xy98Zw76Vu54Ts32Rq10Po98Nm76"),
    ("jwt_1", "Bearer " + "eyJ" + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"),
    ("pem_1", "-----BEGIN " + "RSA PRIVATE KEY-----"),
    ("pem_2", "-----BEGIN " + "OPENSSH PRIVATE KEY-----"),
    ("ctx_ent_1", "api_secret = \"Z9kL3mP8qR2vT6wY1xC5nB4hJ7dF0sA\""),
    ("ctx_ent_2", "signing_key: M4nQ8wE2rT6yU1iO5pA9sD3fG7hJ2kL"),
    ("ctx_ent_3", "webhook_secret=K7pL2mN9bV4cX1zA8sD5fG3hJ6qW0eR"),
    ("ctx_ent_4", "auth_token = \"Q2wE4rT6yU8iO0pA3sD5fG7hJ9kL1zX\""),
    ("ctx_cred_1", "password = \"Tr0ub4dor99SecurePass\""),
    ("ctx_cred_2", "client_secret: ProdSecret2026Alpha99"),
    ("luhn_1", "card_number = 4111111111111111"),
    ("luhn_2", "pan: 5500000000000004"),
]

NEGATIVES = [
    ("uuid_1", "request_id = 550e8400-e29b-41d4-a716-446655440000"),
    ("uuid_2", "trace_id: 123e4567-e89b-12d3-a456-426614174000"),
    ("sha256_1", "commit_sha = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    ("sha256_2", "digest: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"),
    ("md5_1", "etag = d41d8cd98f00b204e9800998ecf8427e"),
    ("git_sha", "git_commit = 55a2925c570795eaef046cfdbfba1b45ed3a7f4a"),
    ("css_class", "className = \"flex items-center justify-between rounded-xl px-4 py-2\""),
    ("url_1", "homepage = https://monosnap.ai/byo-storage/"),
    ("url_2", "docs = https://github.com/kirr-simakovs/monosnap-open-ecosystem"),
    ("placeholder_1", "api_key = \"your_api_key_placeholder_12345\""),
    ("placeholder_2", "secret = \"example_changeme_value_98765\""),
    ("version_1", "version = \"7.1.8-web\""),
    ("cjk_1", "title = \"オフラインOCRとローカルDLPによるゼロトラスト画面キャプチャ\""),
    ("cyrillic_1", "caption = \"Мгновенные скриншоты Apple Silicon без загрузки в облако\""),
    ("base64_css", "font_family = -apple-system, BlinkMacSystemFont, Inter, sans-serif"),
    ("non_luhn_1", "order_id = 4111111111111112"),
    ("timestamp_1", "created_at = 2026-12-07T23:40:00Z"),
    ("path_1", "script_dir = ~/Library/Application Scripts/com.monosnap.monosnap/"),
    ("sql_1", "SELECT argMax(last_server_inserted_at, updated_at) FROM ms_etl_watermarks"),
    ("header_1", "Cache-Control: private, no-store, no-transform"),
]

tp = fp = fn = tn = 0
for name, txt in POSITIVES:
    if rc.scan_text(txt):
        tp += 1
    else:
        fn += 1
for name, txt in NEGATIVES:
    if rc.scan_text(txt):
        fp += 1
    else:
        tn += 1

prec = tp / (tp + fp) if (tp + fp) else 0.0
rec = tp / (tp + fn) if (tp + fn) else 0.0
f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
res = {"corpus_total": len(POSITIVES) + len(NEGATIVES), "tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": round(prec, 4), "recall": round(rec, 4), "f1": round(f1, 4)}
print("BENCHMARK_V101:", json.dumps(res))
assert fp == 0 and fn == 0, f"Benchmark failed: {res}"
