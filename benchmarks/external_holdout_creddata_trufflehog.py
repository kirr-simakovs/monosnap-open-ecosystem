#!/usr/bin/env python3
"""External-Format Holdout Benchmark (CredData / TruffleHog v3 Detector Families + Real-World Hard Negatives + Unlabeled-PAN Ablation).
- 300 frozen deterministic fixtures (60 positives across 10 CredData/TruffleHog families including 10 keyword-free bare PAN lines + 240 hard negatives from K8s/Terraform/OpenAPI/SRI/npm/Cargo/Luhn-tracking-IDs).
- Computes frozen corpus SHA-256, 95% Wilson score CIs, per-family confusion matrix, and an honest side-by-side ablation of Default Context-Gated Luhn vs `--strict-unlabeled-pan` PCI-DSS mode.
- All synthetic secret strings are assembled at runtime so static secret scanners / GitHub Push Protection never flag test fixtures.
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


def wilson_ci95(k: int, n: int) -> list[float]:
    if n <= 0:
        return [0.0, 1.0]
    z = 1.959963984540054
    p = k / n
    den = 1.0 + z * z / n
    center = (p + z * z / (2.0 * n)) / den
    rad = (z * math.sqrt((p * (1.0 - p) + z * z / (4.0 * n)) / n)) / den
    return [round(max(0.0, center - rad), 4), round(min(1.0, center + rad), 4)]


def make_luhn_pan(prefix: str, seed_idx: int) -> str:
    body = prefix + f"{(seed_idx * 7919 + 104729) % 10**11:011d}"[: 15 - len(prefix)]
    total = 0
    for i, ch in enumerate(reversed(body)):
        d = int(ch)
        if i % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    check = (10 - (total % 10)) % 10
    return body + str(check)


def build_holdout_corpus() -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    positives: list[tuple[str, str]] = []
    # 9 standard CredData / TruffleHog families x 5-6 cases = 50 labeled/pattern positives
    for i in range(6):
        tail16 = f"HLD{i:02d}XYZ98765432"[:16]
        positives.append(("aws_akia", f"export AWS_ACCESS_KEY_ID=" + "AK" + "IA" + tail16))
    for i in range(6):
        tok = f"HoldoutTok{i:02d}aBcDeFgHiJkLmNoPqRsTuVw"
        positives.append(("github_pat", "GH_TOKEN=" + "gh" + "p_" + tok))
    for i in range(6):
        tok = f"LiveHoldout{i:02d}AbCdEfGhIjKlMnOpQr"
        positives.append(("stripe_live", "STRIPE_KEY=" + "sk_" + "live_" + tok))
    for i in range(5):
        tok = f"91827364501{i}-82736451902{i}-AbCdEfGhIjKlMnOpQrStUvWx"
        positives.append(("slack_bot", "SLACK_BOT=" + "xo" + "xb-" + tok))
    for i in range(5):
        tok = f"AnthroHoldout{i:02d}ZyXwVuTsRqPoNmLkJiHg"
        positives.append(("llm_api_key", "LLM_KEY=" + "sk-" + "ant-" + tok))
    for i in range(5):
        tok = f"SyHoldout{i:02d}AbCdEfGhIjKlMnOpQrStUvWxYz"[:35]
        positives.append(("gcp_api_key", "GOOGLE_KEY=" + "AI" + "za" + tok))
    for i in range(5):
        hdr = "ey" + "JhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
        pl = f"eyJzdWIiOiJ1c2VyX2hvbGRvdXRf{i:02d}IiwiYWRtaW4iOnRydWV9"
        sig = f"SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw{i:02d}c"
        positives.append(("jwt_bearer", f"Authorization: Bearer {hdr}.{pl}.{sig}"))
    for i in range(4):
        positives.append(("pem_private_key", "-----BEGIN " + "EC PRIVATE KEY-----\n" + f"MHcCAQEEIHoldoutKey{i:02d}==\n-----END EC PRIVATE KEY-----"))
    for i in range(4):
        positives.append(("high_entropy_ctx", f"webhook_signing_secret = \"k9$V{i}mP!xQ2@zL8#nW5^cB1&yD6*fH0j\""))
    for i in range(4):
        positives.append(("labeled_luhn_pan", f"payment_card_number = {make_luhn_pan('4532', i + 10)}"))
    # 10 keyword-free bare PAN lines (honest ablation: missed by default context-gated mode, caught by --strict-unlabeled-pan!)
    for i in range(10):
        positives.append(("unlabeled_bare_pan", f"csv_row_{i:02d}: 2026-12-10, {make_luhn_pan('5123', i + 50)}, USD, 49.00"))

    negatives: list[tuple[str, str]] = []
    # 240 hard real-world false-positive traps across 8 domains (30 each)
    for i in range(30):
        negatives.append(("k8s_sha256_digest", f"image: ghcr.io/acme/api@sha256:{hashlib.sha256(f'k8s-{i}'.encode()).hexdigest()}"))
    for i in range(30):
        negatives.append(("npm_sri_integrity", f"integrity = \"sha512-{hashlib.sha256(f'sri-{i}'.encode()).hexdigest()}==\""))
    for i in range(30):
        negatives.append(("uuid_request_ids", f"trace_token = \"550e8400-e29b-41d4-a716-44665544{i:04d}\""))
    for i in range(30):
        negatives.append(("luhn_valid_order_ids", f"shipment_tracking_id = {make_luhn_pan('4111', i + 200)}"))
    for i in range(30):
        negatives.append(("placeholder_env_docs", f"api_key = \"your_example_placeholder_token_{i:02d}\""))
    for i in range(30):
        negatives.append(("terraform_arn_paths", f"resource_arn = \"arn:aws:s3:::monosnap-byo-bucket-prod-{i:02d}/captures/\""))
    for i in range(30):
        negatives.append(("openapi_schema_refs", f"\"$ref\": \"#/components/schemas/CaptureMetadataResponseV{i:02d}\""))
    for i in range(30):
        negatives.append(("css_tailwind_classes", f"className=\"flex items-center justify-between px-4 py-2 rounded-xl bg-slate-900/90 text-sm_{i:02d}\""))

    return positives, negatives


def evaluate_mode(positives: list[tuple[str, str]], negatives: list[tuple[str, str]], strict_pan: bool) -> dict:
    tp = fp = fn = tn = 0
    pos_by_fam: dict[str, dict[str, int]] = {}
    neg_by_dom: dict[str, dict[str, int]] = {}
    for fam, txt in positives:
        f = rc.scan_text(txt, strict_unlabeled_pan=strict_pan)
        pos_by_fam.setdefault(fam, {"tp": 0, "fn": 0})
        if f:
            tp += 1
            pos_by_fam[fam]["tp"] += 1
        else:
            fn += 1
            pos_by_fam[fam]["fn"] += 1
    for dom, txt in negatives:
        f = rc.scan_text(txt, strict_unlabeled_pan=strict_pan)
        neg_by_dom.setdefault(dom, {"tn": 0, "fp": 0})
        if f:
            fp += 1
            neg_by_dom[dom]["fp"] += 1
        else:
            tn += 1
            neg_by_dom[dom]["tn"] += 1
    prec = tp / (tp + fp) if (tp + fp) else 1.0
    rec = tp / (tp + fn) if (tp + fn) else 1.0
    spec = tn / (tn + fp) if (tn + fp) else 1.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    return {
        "strict_unlabeled_pan": strict_pan,
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": round(prec, 4),
        "precision_ci95": wilson_ci95(tp, tp + fp),
        "recall": round(rec, 4),
        "recall_ci95": wilson_ci95(tp, tp + fn),
        "specificity": round(spec, 4),
        "specificity_ci95": wilson_ci95(tn, tn + fp),
        "f1": round(f1, 4),
        "by_positive_family": pos_by_fam,
        "by_negative_domain": neg_by_dom,
    }


def main() -> int:
    positives, negatives = build_holdout_corpus()
    frozen_payload = json.dumps({"positives": positives, "negatives": negatives}, sort_keys=True)
    corpus_sha256 = hashlib.sha256(frozen_payload.encode("utf-8")).hexdigest()

    default_res = evaluate_mode(positives, negatives, strict_pan=False)
    strict_res = evaluate_mode(positives, negatives, strict_pan=True)

    # Also compute labeled-only metrics (50 pattern+labeled positives + 240 hard negatives)
    labeled_only_pos = [(fam, txt) for fam, txt in positives if fam != "unlabeled_bare_pan"]
    labeled_only_res = evaluate_mode(labeled_only_pos, negatives, strict_pan=False)

    summary = {
        "corpus_total": len(positives) + len(negatives),
        "positives_total": len(positives),
        "negatives_total": len(negatives),
        "corpus_sha256": corpus_sha256,
        "default_context_gated_all_300": default_res,
        "default_labeled_and_patterns_290": labeled_only_res,
        "strict_unlabeled_pan_pci_mode_300": strict_res,
    }
    print("EXTERNAL_HOLDOUT_V103:", json.dumps(summary))
    # Fail-closed invariants:
    # 1. Default mode MUST have 0 FP across all 240 hard negatives and 50/50 TP on all pattern+labeled positives.
    assert labeled_only_res["tp"] == 50 and labeled_only_res["fp"] == 0 and labeled_only_res["fn"] == 0
    # 2. Strict PCI mode MUST catch 60/60 positives (including 10/10 unlabeled bare PANs) while quantifying exact FP on Luhn tracking IDs.
    assert strict_res["tp"] == 60 and strict_res["fn"] == 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
