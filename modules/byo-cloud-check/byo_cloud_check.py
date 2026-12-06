#!/usr/bin/env python3
"""Monosnap Open Ecosystem — byo-cloud-check (MIT License)

Audits AWS S3, Cloudflare R2, Backblaze B2, Wasabi S3, and DigitalOcean Spaces
IAM JSON policies and endpoint configs for least-privilege Zero-Trust compliance.

Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

FORBIDDEN_WILDCARD_ACTIONS = {"*", "s3:*", "s3:deletebucket", "s3:putbucketpolicy", "s3:putbucketacl"}


def audit_iam_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    errors: List[str] = []
    warnings: List[str] = []
    stmts = policy.get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]
    if not stmts:
        errors.append("Policy has no Statement array")

    has_tls_deny = False
    for idx, st in enumerate(stmts):
        eff = str(st.get("Effect", "")).lower()
        actions = st.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]
        resources = st.get("Resource", [])
        if isinstance(resources, str):
            resources = [resources]
        cond = st.get("Condition") or {}

        if eff == "deny":
            bool_cond = cond.get("Bool") or {}
            if str(bool_cond.get("aws:SecureTransport", "")).lower() == "false":
                has_tls_deny = True
            continue

        for act in actions:
            if str(act).lower() in FORBIDDEN_WILDCARD_ACTIONS:
                errors.append(f"Statement[{idx}] grants overly broad action: {act}")
        for res in resources:
            if str(res).strip() in {"*", "arn:aws:s3:::*"}:
                errors.append(f"Statement[{idx}] grants wildcard Resource: {res} (scope to arn:aws:s3:::bucket/prefix/*)")

    if not has_tls_deny:
        warnings.append("Missing explicit Deny statement enforcing aws:SecureTransport == true (HTTPS-only)")

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "score": max(0, 100 - 40 * len(errors) - 10 * len(warnings)),
    }


def audit_endpoint(endpoint_url: str) -> Dict[str, Any]:
    issues: List[str] = []
    if not endpoint_url.startswith("https://"):
        issues.append("Endpoint MUST use https:// (TLS 1.2+)")
    if "localhost" in endpoint_url or "127.0.0.1" in endpoint_url:
        issues.append("Loopback endpoint not valid for production BYO-Cloud bucket")
    return {"endpoint": endpoint_url, "ok": len(issues) == 0, "issues": issues}


def self_test() -> int:
    bad = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}
    good = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:PutObject", "s3:GetObject"], "Resource": "arn:aws:s3:::corp-monosnap/team/*"},
            {"Effect": "Deny", "Action": "s3:*", "Resource": "arn:aws:s3:::corp-monosnap/*", "Condition": {"Bool": {"aws:SecureTransport": "false"}}},
        ],
    }
    r_bad = audit_iam_policy(bad)
    r_good = audit_iam_policy(good)
    assert not r_bad["ok"] and len(r_bad["errors"]) == 2
    assert r_good["ok"] and r_good["score"] == 100
    assert audit_endpoint("https://s3.us-west-004.backblazeb2.com")["ok"]
    assert not audit_endpoint("http://insecure.bucket.local")["ok"]
    print("BYO_CLOUD_CHECK_SELF_TEST_PASS bad_blocked=2 good_score=100 tls_enforced=1")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Monosnap BYO-Cloud IAM & TLS Linter")
    ap.add_argument("--policy", help="Path to IAM JSON policy file")
    ap.add_argument("--endpoint", help="Bucket HTTPS endpoint URL to validate")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    if args.self_test:
        return self_test()

    out: Dict[str, Any] = {"ok": True}
    if args.policy:
        pol = json.loads(Path(args.policy).read_text(encoding="utf-8"))
        out["iam_audit"] = audit_iam_policy(pol)
        out["ok"] = out["ok"] and out["iam_audit"]["ok"]
    if args.endpoint:
        out["endpoint_audit"] = audit_endpoint(args.endpoint)
        out["ok"] = out["ok"] and out["endpoint_audit"]["ok"]
    print(json.dumps(out, indent=2))
    return 0 if out["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
