#!/usr/bin/env python3
"""Standalone offline evidence-bundle verifier (P2.5).

This file imports NO project internals - only the Python standard library and
``cryptography``. Hand it a bundle and (ideally) the fingerprints you pinned
out-of-band; it recomputes every hash, verifies every signature, walks the
hash chain, checks monotonic sequence + non-decreasing time, independently
re-derives the policy decision, and optionally enforces a freshness window.
No network calls are made.

Usage:
  python verify_bundle.py --bundle path/to/bundle.json \
      [--expect-signer-fingerprint HEX] [--expect-clock-fingerprint HEX] \
      [--as-of 2026-06-27T00:00:00Z --max-age-seconds 300]
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from datetime import datetime
from typing import Any, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

GENESIS_HASH = "0" * 64


# --- canonicalization (kept byte-identical to the producer) ---
def stable_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_object(obj: Any) -> str:
    return sha256_hex(stable_json(obj).encode("utf-8"))


def receipt_hash(receipt: dict[str, Any]) -> str:
    body = {k: v for k, v in receipt.items() if k != "receipt_hash"}
    return hash_object(body)


def signed_body_of(r: dict[str, Any]) -> dict[str, Any]:
    return {
        "v": r["v"],
        "seq": r["seq"],
        "issued_at": r["issued_at"],
        "prev_receipt_hash": r["prev_receipt_hash"],
        "time_attestation": r["time_attestation"],
        "decision_core": r["decision_core"],
        "request": r["request"],
        "signer_key_id": r["signer_key_id"],
    }


def ed25519_verify(public_pem: bytes, message: bytes, signature: bytes) -> bool:
    try:
        pk = serialization.load_pem_public_key(public_pem)
        if not isinstance(pk, Ed25519PublicKey):
            return False
        pk.verify(signature, message)
        return True
    except Exception:
        return False


def parse_iso(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


# --- independent re-derivation of the demo policy rule ---
def recompute_decision_core(policy: dict[str, Any], request: dict[str, Any]) -> dict[str, Any]:
    policy_hash = hash_object(policy)
    request_hash = hash_object(request)
    requested = request["requested_exposure_usd"]
    limit = policy["max_exposure_usd"]
    over_limit = requested > limit
    allow = not (over_limit and policy.get("enforcement") == "deny")
    if allow:
        event, reason = "ALLOW", "Requested exposure is within policy limit"
    else:
        event, reason = "AUTHORITY_REVOKED", "Requested exposure exceeds policy limit"
    return {
        "v": 1,
        "event": event,
        "reason": reason,
        "policy_id": policy["policy_id"],
        "policy_hash": policy_hash,
        "request_hash": request_hash,
        "requested_exposure_usd": requested,
        "authorized_limit_usd": limit,
        "action": request["action"],
        "symbol": request.get("symbol"),
        "side": request.get("side"),
    }


def verify_bundle(
    bundle: dict[str, Any],
    expect_signer_fp: Optional[str] = None,
    expect_clock_fp: Optional[str] = None,
    as_of: Optional[str] = None,
    max_age_seconds: Optional[float] = None,
) -> tuple[bool, list[tuple[str, bool, str]]]:
    checks: list[tuple[str, bool, str]] = []
    pinned = bundle["pinned"]
    signer = pinned["signer"]
    clock = pinned["clock"]
    policy = bundle["policy"]
    receipts = bundle["receipts"]

    # Out-of-band pinning: the bundle cannot vouch for itself.
    if expect_signer_fp is not None:
        checks.append(("pinned signer fingerprint matches out-of-band value",
                       signer["fingerprint"] == expect_signer_fp, "KEY_NOT_PINNED"))
    if expect_clock_fp is not None:
        checks.append(("pinned clock fingerprint matches out-of-band value",
                       clock["fingerprint"] == expect_clock_fp, "CLOCK_NOT_PINNED"))

    signer_pem = signer["public_key_pem"].encode("ascii")
    clock_pem = clock["public_key_pem"].encode("ascii")
    # Fingerprints must actually match the embedded public keys.
    checks.append(("signer fingerprint == sha256(public key)",
                   sha256_hex(signer_pem) == signer["fingerprint"], "FINGERPRINT_MISMATCH"))
    checks.append(("clock fingerprint == sha256(public key)",
                   sha256_hex(clock_pem) == clock["fingerprint"], "FINGERPRINT_MISMATCH"))

    prev_hash = GENESIS_HASH
    prev_seq: Optional[int] = None
    prev_issued: Optional[str] = None

    for i, r in enumerate(receipts):
        tag = f"receipt[{i}] seq={r.get('seq')}"
        checks.append((f"{tag} signer pinned",
                       r.get("signer_key_id") == signer["key_id"] and r.get("signer_fingerprint") == signer["fingerprint"],
                       "KEY_NOT_PINNED"))
        try:
            sig = base64.b64decode(r["signature"])
        except Exception:
            sig = b""
        checks.append((f"{tag} signer signature",
                       ed25519_verify(signer_pem, stable_json(signed_body_of(r)).encode("utf-8"), sig),
                       "SIG_INVALID"))
        checks.append((f"{tag} receipt_hash integrity",
                       receipt_hash(r) == r.get("receipt_hash"), "RECEIPT_HASH_MISMATCH"))

        att = r.get("time_attestation", {})
        anchor = att.get("anchor", {})
        checks.append((f"{tag} clock pinned",
                       att.get("clock_fingerprint") == clock["fingerprint"], "CLOCK_NOT_PINNED"))
        try:
            csig = base64.b64decode(att.get("signature", ""))
        except Exception:
            csig = b""
        checks.append((f"{tag} clock signature",
                       ed25519_verify(clock_pem, stable_json(anchor).encode("utf-8"), csig), "CLOCK_SIG_INVALID"))
        checks.append((f"{tag} anchor binds seq/issued_at",
                       anchor.get("seq") == r.get("seq") and anchor.get("issued_at") == r.get("issued_at"),
                       "ANCHOR_BINDING_MISMATCH"))

        checks.append((f"{tag} chain link", r.get("prev_receipt_hash") == prev_hash, "CHAIN_BROKEN"))

        seq = r.get("seq")
        checks.append((f"{tag} seq monotonic",
                       prev_seq is None or (isinstance(seq, int) and seq > prev_seq), "SEQ_REWOUND"))
        issued = r.get("issued_at")
        checks.append((f"{tag} issued_at non-decreasing",
                       prev_issued is None or issued >= prev_issued, "BACKDATED"))

        checks.append((f"{tag} decision recompute",
                       recompute_decision_core(policy, r["request"]) == r.get("decision_core"), "DECISION_MISMATCH"))

        if as_of is not None and max_age_seconds is not None:
            try:
                age = (parse_iso(as_of) - parse_iso(issued)).total_seconds()
                fresh = 0 <= age <= max_age_seconds
            except Exception:
                fresh = False
            checks.append((f"{tag} freshness", fresh, "STALE"))

        prev_hash = receipt_hash(r)  # recomputed, so tamper propagates down the chain
        prev_seq = seq if isinstance(seq, int) else prev_seq
        prev_issued = issued

    ok = all(flag for _, flag, _ in checks) and len(receipts) > 0
    return ok, checks


def main() -> int:
    ap = argparse.ArgumentParser(description="Offline evidence-bundle verifier (zero network, zero engine imports)")
    ap.add_argument("--bundle", required=True)
    ap.add_argument("--expect-signer-fingerprint", default=None)
    ap.add_argument("--expect-clock-fingerprint", default=None)
    ap.add_argument("--as-of", default=None)
    ap.add_argument("--max-age-seconds", type=float, default=None)
    args = ap.parse_args()

    with open(args.bundle, "r", encoding="utf-8") as f:
        bundle = json.load(f)

    ok, checks = verify_bundle(
        bundle,
        expect_signer_fp=args.expect_signer_fingerprint,
        expect_clock_fp=args.expect_clock_fingerprint,
        as_of=args.as_of,
        max_age_seconds=args.max_age_seconds,
    )
    print(f"Bundle verification: {'PASS' if ok else 'FAIL'}")
    for name, flag, code in checks:
        if flag:
            print(f"- {name}: OK")
        else:
            print(f"- {name}: FAIL [{code}]")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
