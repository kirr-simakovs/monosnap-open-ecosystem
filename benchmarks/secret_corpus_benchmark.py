#!/usr/bin/env python3
"""Expanded 600-Case Labeled Benchmark Corpus for Monosnap redact-check v1.0.2:
- 80 diverse positive secrets across 10 detector families (synthesized deterministically at runtime).
- 520 realistic negatives across 10 engineering/doc/international domains (incl. Luhn-passing non-card IDs,
  UUIDs, SHA-256/MD5/SRI digests, CSS/Tailwind, CJK/Cyrillic/Arabic UTF-8, SQL, IAM ARNs, placeholders).
- Computes exact 95% Wilson Score Confidence Intervals + Per-Detector Confusion Matrix."""
from __future__ import annotations

import hashlib
import json
import math
import random
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "modules" / "redact-check"))
import redact_check as rc


def wilson_ci95(k: int, n: int) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    z = 1.959963984540054
    p = k / n
    denom = 1.0 + (z * z) / n
    center = (p + (z * z) / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * n)) / n)) / denom
    return (round(max(0.0, center - half), 4), round(min(1.0, center + half), 4))


def make_luhn_16(prefix: str, seed_int: int) -> str:
    rng = random.Random(seed_int)
    body = prefix + "".join(str(rng.randint(0, 9)) for _ in range(15 - len(prefix)))
    for check in range(10):
        cand = body + str(check)
        if rc.luhn_valid(cand):
            return cand
    return body + "0"


def build_corpus() -> tuple[list[tuple[str, str, str]], list[tuple[str, str, str]]]:
    rng = random.Random(20261208)
    alnum = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz0123456789"
    upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    positives: list[tuple[str, str, str]] = []

    # 80 positives: 8 per detector family x 10 families
    for i in range(8):
        tok = "".join(rng.choice(upper) for _ in range(16))
        positives.append((f"aws_{i}", "aws_access_key", f"AWS_ACCESS_KEY_ID={'AK' + 'IA'}{tok}"))
    for i in range(8):
        tok = "".join(rng.choice(alnum) for _ in range(36))
        pref = ["ghp", "gho", "ghu", "ghs"][i % 4]
        positives.append((f"gh_{i}", "github_pat", f"GITHUB_TOKEN={pref}_{tok}"))
    for i in range(8):
        tok = "".join(rng.choice(alnum) for _ in range(28))
        pref = "sk_" if i % 2 == 0 else "rk_"
        positives.append((f"stripe_{i}", "stripe_live_key", f"STRIPE_KEY={pref}live_{tok}"))
    for i in range(8):
        tok = "".join(rng.choice(alnum) for _ in range(24))
        positives.append((f"slack_{i}", "slack_token", f"SLACK_BOT={'xox' + 'b'}-1234567890{i:02d}-{tok}"))
    for i in range(8):
        tok = "".join(rng.choice(alnum) for _ in range(32))
        pref = "proj-" if i % 2 == 0 else "ant-"
        positives.append((f"ai_{i}", "openai_or_anthropic_key", f"AI_KEY={'sk' + '-'}{pref}{tok}"))
    for i in range(8):
        tok = "".join(rng.choice(alnum) for _ in range(35))
        positives.append((f"gcp_{i}", "google_api_key", f"MAPS_KEY={'AI' + 'za'}{tok}"))
    for i in range(8):
        sig = "".join(rng.choice(alnum) for _ in range(32))
        positives.append((f"jwt_{i}", "jwt_token", f"Authorization: Bearer {'ey' + 'J'}hbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyXzAw{i}In0.{sig}"))
    for i in range(8):
        kind = ["RSA ", "EC ", "OPENSSH ", ""][i % 4]
        positives.append((f"pem_{i}", "private_key_pem", f"-----BEGIN {kind}" + "PRIVATE KEY-----"))
    for i in range(8):
        tok = "".join(rng.choice(alnum + "!@#$%") for _ in range(28))
        key = ["api_secret", "signing_key", "webhook_secret", "client_secret"][i % 4]
        positives.append((f"ctx_{i}", "context_entropy_secret", f'{key} = "{tok}"'))
    for i in range(8):
        pan = make_luhn_16("4111" if i % 2 == 0 else "5500", 700 + i)
        positives.append((f"pan_{i}", "luhn_pan", f"card_number = {pan}"))

    # 520 realistic negatives: 52 per domain x 10 domains
    negatives: list[tuple[str, str, str]] = []
    for i in range(52):
        u = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"monosnap-req-{i}"))
        negatives.append((f"uuid_{i}", "uuids", f"request_id = {u}"))
    for i in range(52):
        h = hashlib.sha256(f"monosnap-commit-{i}".encode()).hexdigest()
        negatives.append((f"sha_{i}", "sha256_digests", f"commit_sha = {h}"))
    for i in range(52):
        m = hashlib.md5(f"monosnap-etag-{i}".encode()).hexdigest()
        negatives.append((f"md5_{i}", "md5_etags", f"etag = {m}"))
    for i in range(52):
        # Deliberately Luhn-VALID 16-digit numbers WITHOUT card context (tracking/order/invoice IDs!)
        num = make_luhn_16("4532" if i % 2 == 0 else "5199", 9000 + i)
        negatives.append((f"noncard_luhn_{i}", "noncard_luhn_ids", f"shipment_tracking_id = {num}"))
    for i in range(52):
        negatives.append((f"sri_{i}", "sri_integrity", f'integrity = "sha384-{"A" * 20}{i:02d}oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC"'))
    for i in range(52):
        negatives.append((f"css_{i}", "tailwind_css", f'className = "grid grid-cols-{1 + i % 4} gap-4 rounded-2xl bg-slate-900/80 px-5 py-3 text-sky-300"'))
    for i in range(52):
        negatives.append((f"url_{i}", "urls_and_arns", f"resource_arn = arn:aws:s3:::corp-monosnap-bucket-{i:03d}/team-qa/capture-{i}.png"))
    for i in range(52):
        negatives.append((f"placeholder_{i}", "doc_placeholders", f'api_key = "your_example_placeholder_value_{i:04d}"'))
    for i in range(52):
        negatives.append((f"i18n_{i}", "unicode_i18n", f'caption_{i} = "オフラインOCRとローカルDLP — Мгновенные скриншоты Apple Silicon #{i}"'))
    for i in range(52):
        negatives.append((f"sql_{i}", "sql_and_headers", f"SELECT count(), sipHash64(event_id) FROM ms_etl.monosnap_events WHERE bucket_id = {i}"))

    return positives, negatives


def main() -> int:
    positives, negatives = build_corpus()
    tp = fp = fn = tn = 0
    by_family: dict[str, dict[str, int]] = {}
    neg_by_domain: dict[str, dict[str, int]] = {}

    for name, fam, txt in positives:
        by_family.setdefault(fam, {"tp": 0, "fn": 0})
        if rc.scan_text(txt):
            tp += 1
            by_family[fam]["tp"] += 1
        else:
            fn += 1
            by_family[fam]["fn"] += 1

    for name, dom, txt in negatives:
        neg_by_domain.setdefault(dom, {"tn": 0, "fp": 0})
        if rc.scan_text(txt):
            fp += 1
            neg_by_domain[dom]["fp"] += 1
        else:
            tn += 1
            neg_by_domain[dom]["tn"] += 1

    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    spec = tn / (tn + fp) if (tn + fp) else 0.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
    res = {
        "corpus_total": len(positives) + len(negatives),
        "positives": len(positives),
        "negatives": len(negatives),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": round(prec, 4),
        "precision_ci95_wilson": list(wilson_ci95(tp, tp + fp)),
        "recall": round(rec, 4),
        "recall_ci95_wilson": list(wilson_ci95(tp, tp + fn)),
        "specificity": round(spec, 4),
        "specificity_ci95_wilson": list(wilson_ci95(tn, tn + fp)),
        "fpr_upper_ci95_wilson": round(1.0 - wilson_ci95(tn, tn + fp)[0], 4),
        "f1": round(f1, 4),
        "detector_families_passed": sum(1 for v in by_family.values() if v["fn"] == 0),
        "detector_families_total": len(by_family),
        "negative_domains_zero_fp": sum(1 for v in neg_by_domain.values() if v["fp"] == 0),
        "negative_domains_total": len(neg_by_domain),
    }
    print("BENCHMARK_V102:", json.dumps(res))
    assert fp == 0 and fn == 0, f"Benchmark failed: {res}"
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
