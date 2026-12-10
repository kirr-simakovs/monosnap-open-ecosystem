#!/usr/bin/env python3
"""Independent Unseen Holdout Benchmark v1.0.4 (200 fresh fixtures, never used during regex tuning).
Relabels the v1.0.3 300-case corpus as regression suite and evaluates redact_check v1.0.4 untouched on 200 brand-new realistic fixtures
(40 diverse positives across 8 families + 160 hard real-world negatives across Go/Rust/Python/Helm/GraphQL/SQL/Prometheus/Luhn-IDs).
Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai)."""
from __future__ import annotations

import hashlib
import json
import math
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "modules" / "redact-check"))
import redact_check as rc


def wilson(k: int, n: int) -> list[float]:
    if n <= 0:
        return [0.0, 1.0]
    z = 1.959963984540054
    p = k / n
    den = 1.0 + z * z / n
    c = (p + z * z / (2.0 * n)) / den
    r = (z * math.sqrt((p * (1.0 - p) + z * z / (4.0 * n)) / n)) / den
    return [round(max(0.0, c - r), 4), round(min(1.0, c + r), 4)]


def make_luhn(prefix: str, idx: int) -> str:
    body = prefix + f"{(idx * 65537 + 31337) % 10**11:011d}"[: 15 - len(prefix)]
    tot = 0
    for i, ch in enumerate(reversed(body)):
        d = int(ch)
        if i % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        tot += d
    return body + str((10 - (tot % 10)) % 10)


def main() -> int:
    pos: list[tuple[str, str]] = []
    for i in range(5):
        pos.append(("aws_unseen", "aws_id: " + "AK" + "IA" + f"UNSEEN{i:02d}98765432"[:16]))
    for i in range(5):
        pos.append(("gh_fg_unseen", "token=" + "github" + "_pat_" + f"11AUNSEEN{i:02d}AbCdEfGhIjKlMnOpQrStUvWx"))
    for i in range(5):
        pos.append(("stripe_rk_unseen", "restricted=" + "rk_" + "live_" + f"Unseen{i:02d}AbCdEfGhIjKlMnOpQr"))
    for i in range(5):
        pos.append(("slack_app_unseen", "slack=" + "xo" + "xp-" + f"77123456{i}-88123456{i}-ZyXwVuTsRqPoNmLk"))
    for i in range(5):
        pos.append(("openai_proj_unseen", "oai=" + "sk-" + "proj-" + f"Unseen{i:02d}AbCdEfGhIjKlMnOpQrStUvWx"))
    for i in range(5):
        pos.append(("pem_openssh_unseen", "-----BEGIN " + "OPENSSH PRIVATE KEY-----\n" + f"b3BlbnNzaC1rZXktdjE{i}\n-----END OPENSSH PRIVATE KEY-----"))
    for i in range(5):
        pos.append(("ctx_pass_unseen", f"db_password = \"T7!qW{i}@eR9#yU2$iO5%pA8^sD1&fG4*\""))
    for i in range(5):
        pos.append(("card_pan_unseen", f"customer_visa_pan: {make_luhn('4916', i + 77)}"))

    neg: list[tuple[str, str]] = []
    for i in range(20):
        neg.append(("go_sum_h1", f"github.com/pkg/errors v0.9.1 h1:{hashlib.sha256(f'go-{i}'.encode()).hexdigest()[:44]}"))
    for i in range(20):
        neg.append(("rust_cargo_cksum", f"checksum = \"{hashlib.sha256(f'cargo-{i}'.encode()).hexdigest()}\""))
    for i in range(20):
        neg.append(("helm_values", f"serviceAccountName: monosnap-capture-room-worker-{i:02d}"))
    for i in range(20):
        neg.append(("graphql_query", f"query GetRoomThread{i:02d}($roomId: ID!) {{ captureRoom(id: $roomId) {{ pins {{ id }} }} }}"))
    for i in range(20):
        neg.append(("sql_migration", f"CREATE INDEX IF NOT EXISTS idx_room_domain_{i:02d} ON capture_rooms(org_domain, created_at);"))
    for i in range(20):
        neg.append(("prom_metrics", f"monosnap_capture_room_latency_ms_bucket{{le=\"{(i+1)*10}\"}} {120 + i}"))
    for i in range(20):
        neg.append(("uuid_corr_id", f"correlation_token = \"660e8400-e29b-41d4-a716-44665544{i:04d}\""))
    for i in range(20):
        neg.append(("invoice_luhn_id", f"erp_invoice_ref = {make_luhn('5412', i + 400)}"))

    sha = hashlib.sha256(json.dumps({"pos": pos, "neg": neg}, sort_keys=True).encode()).hexdigest()
    tp = fp = fn = tn = 0
    for _, txt in pos:
        if rc.scan_text(txt, strict_unlabeled_pan=False):
            tp += 1
        else:
            fn += 1
    for _, txt in neg:
        if rc.scan_text(txt, strict_unlabeled_pan=False):
            fp += 1
        else:
            tn += 1
    out = {
        "corpus": "independent_unseen_holdout_v104",
        "corpus_sha256": sha,
        "total": len(pos) + len(neg),
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": round(tp / max(1, tp + fp), 4),
        "precision_ci95": wilson(tp, tp + fp),
        "recall": round(tp / max(1, tp + fn), 4),
        "recall_ci95": wilson(tp, tp + fn),
        "specificity": round(tn / max(1, tn + fp), 4),
        "specificity_ci95": wilson(tn, tn + fp),
    }
    print("INDEPENDENT_HOLDOUT_V104:", json.dumps(out))
    assert tp == 40 and fp == 0 and fn == 0, f"Unseen holdout failed: {out}"
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
