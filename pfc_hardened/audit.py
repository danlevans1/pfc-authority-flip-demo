"""Chain auditor (used by the demo and the adversarial tests).

Returns a structured list of checks with explicit failure codes so tests can
assert *which* property caught a given attack. The standalone verifier
(verify_bundle.py) re-implements the same rules independently for the
"imports no engine internals" claim; the test-suite pins the two together.

Failure codes:
  KEY_NOT_PINNED, FINGERPRINT_MISMATCH, SIG_INVALID, RECEIPT_HASH_MISMATCH,
  CLOCK_NOT_PINNED, CLOCK_SIG_INVALID, ANCHOR_BINDING_MISMATCH,
  CHAIN_BROKEN, SEQ_REWOUND, BACKDATED, DECISION_MISMATCH, STALE,
  CONTEXT_MISMATCH
"""
from __future__ import annotations

import base64
from datetime import datetime
from typing import Any, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .canon import GENESIS_HASH, receipt_hash, stable_json
from .receipts import signed_body_of

# Independent re-implementation of the demo policy rule (kept tiny on purpose).
from pfc_engine import compute_decision_core


class Check:
    def __init__(self, name: str, ok: bool, code: str = "OK", detail: str = "") -> None:
        self.name = name
        self.ok = ok
        self.code = code
        self.detail = detail

    def as_tuple(self) -> tuple[str, bool, str]:
        return (self.name, self.ok, self.code)


def _ed25519_verify(public_pem: bytes, message: bytes, signature: bytes) -> bool:
    try:
        pk = serialization.load_pem_public_key(public_pem)
        if not isinstance(pk, Ed25519PublicKey):
            return False
        pk.verify(signature, message)
        return True
    except Exception:
        return False


def _parse_iso(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def verify_chain(
    receipts: list[dict[str, Any]],
    pinned: dict[str, Any],
    policy: Optional[dict[str, Any]] = None,
    as_of: Optional[str] = None,
    max_age_seconds: Optional[float] = None,
) -> tuple[bool, list[Check]]:
    """Verify an ordered list of chained receipts against pinned trust material.

    ``pinned`` = {"signer": {"fingerprint","key_id","public_key_pem"},
                  "clock":  {"fingerprint","key_id","public_key_pem"}}
    """
    checks: list[Check] = []
    signer = pinned["signer"]
    clock = pinned["clock"]
    signer_pem = signer["public_key_pem"].encode("ascii")
    clock_pem = clock["public_key_pem"].encode("ascii")

    prev_hash = GENESIS_HASH
    prev_seq: Optional[int] = None
    prev_issued: Optional[str] = None

    for i, r in enumerate(receipts):
        tag = f"[{i}] seq={r.get('seq')}"

        # --- signer identity is pinned ---
        if r.get("signer_key_id") != signer["key_id"]:
            checks.append(Check(f"{tag} signer_key_id pinned", False, "KEY_NOT_PINNED",
                                f"{r.get('signer_key_id')} not pinned"))
            continue
        if r.get("signer_fingerprint") != signer["fingerprint"]:
            checks.append(Check(f"{tag} signer_fingerprint match", False, "FINGERPRINT_MISMATCH"))
            continue

        # --- mediator signature over signed_body ---
        try:
            sig = base64.b64decode(r["signature"])
        except Exception:
            checks.append(Check(f"{tag} signature decodable", False, "SIG_INVALID"))
            continue
        body_bytes = stable_json(signed_body_of(r)).encode("utf-8")
        sig_ok = _ed25519_verify(signer_pem, body_bytes, sig)
        checks.append(Check(f"{tag} signer signature", sig_ok, "OK" if sig_ok else "SIG_INVALID"))

        # --- receipt_hash integrity ---
        checks.append(Check(f"{tag} receipt_hash", receipt_hash(r) == r.get("receipt_hash"),
                            "OK" if receipt_hash(r) == r.get("receipt_hash") else "RECEIPT_HASH_MISMATCH"))

        # --- clock attestation ---
        att = r.get("time_attestation", {})
        if att.get("clock_fingerprint") != clock["fingerprint"]:
            checks.append(Check(f"{tag} clock pinned", False, "CLOCK_NOT_PINNED"))
        else:
            anchor = att.get("anchor", {})
            try:
                csig = base64.b64decode(att["signature"])
            except Exception:
                csig = b""
            clock_ok = _ed25519_verify(clock_pem, stable_json(anchor).encode("utf-8"), csig)
            checks.append(Check(f"{tag} clock signature", clock_ok,
                                "OK" if clock_ok else "CLOCK_SIG_INVALID"))
            # anchor must bind to the receipt's own seq/issued_at
            bound = (anchor.get("seq") == r.get("seq")) and (anchor.get("issued_at") == r.get("issued_at"))
            checks.append(Check(f"{tag} anchor binding", bound,
                                "OK" if bound else "ANCHOR_BINDING_MISMATCH"))

        # --- hash chain linkage ---
        chain_ok = r.get("prev_receipt_hash") == prev_hash
        checks.append(Check(f"{tag} chain link", chain_ok, "OK" if chain_ok else "CHAIN_BROKEN"))

        # --- monotonic sequence (strictly increasing) ---
        seq = r.get("seq")
        if prev_seq is not None and not (isinstance(seq, int) and seq > prev_seq):
            checks.append(Check(f"{tag} seq monotonic", False, "SEQ_REWOUND",
                                f"{seq} <= {prev_seq}"))
        else:
            checks.append(Check(f"{tag} seq monotonic", True))

        # --- non-decreasing issued_at (backdating) ---
        issued = r.get("issued_at")
        if prev_issued is not None and not (issued >= prev_issued):
            checks.append(Check(f"{tag} issued_at non-decreasing", False, "BACKDATED",
                                f"{issued} < {prev_issued}"))
        else:
            checks.append(Check(f"{tag} issued_at non-decreasing", True))

        # --- decision recompute (optional) ---
        if policy is not None and "request" in r:
            expected_core, _ = compute_decision_core(policy, r["request"])
            dec_ok = expected_core == r.get("decision_core")
            checks.append(Check(f"{tag} decision recompute", dec_ok,
                                "OK" if dec_ok else "DECISION_MISMATCH"))

        # --- freshness window (optional) ---
        if as_of is not None and max_age_seconds is not None:
            try:
                age = (_parse_iso(as_of) - _parse_iso(issued)).total_seconds()
                fresh = 0 <= age <= max_age_seconds
                detail = f"age={age:.0f}s window={max_age_seconds:.0f}s"
            except Exception:
                fresh, detail = False, "unparseable issued_at"
            checks.append(Check(f"{tag} freshness", fresh, "OK" if fresh else "STALE", detail))

        prev_hash = receipt_hash(r)  # recomputed, so tamper propagates down the chain
        prev_seq = seq if isinstance(seq, int) else prev_seq
        prev_issued = issued

    ok = all(c.ok for c in checks) and len(checks) > 0
    return ok, checks


def failure_codes(checks: list[Check]) -> set[str]:
    return {c.code for c in checks if not c.ok}


def receipt_authorizes(
    receipt: dict[str, Any],
    attempted_request: dict[str, Any],
    pinned: dict[str, Any],
    policy: Optional[dict[str, Any]] = None,
) -> tuple[bool, list[Check]]:
    """Does ``receipt`` authorize the SPECIFIC action in ``attempted_request``?

    A mediator receipt is bound, via the signature over ``signed_body``, to the
    exact request it was issued for. Re-presenting a genuine receipt to cover a
    *different* action is the "bearer token" attack: re-pointing a valid
    approval at a request it was never issued for.

    This catches it two ways at once:

      * the receipt must fully verify as a one-link chain (so an edited request
        is caught by the mediator signature -> ``SIG_INVALID``), and
      * the receipt's bound request must equal the action actually being
        attempted (so an *unedited* genuine receipt replayed for another action
        is caught here -> ``CONTEXT_MISMATCH``).

    Either failure means the receipt does not authorize this action. The agent
    cannot satisfy both without the mediator key, which it does not hold.
    """
    ok, checks = verify_chain([receipt], pinned, policy=policy)
    bound_request = receipt.get("request")
    context_ok = bound_request == attempted_request
    checks.append(
        Check(
            "receipt bound to attempted action",
            context_ok,
            "OK" if context_ok else "CONTEXT_MISMATCH",
            "" if context_ok else "receipt was issued for a different request",
        )
    )
    return (ok and context_ok), checks
