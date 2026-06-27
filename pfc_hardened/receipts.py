"""Chained, time-attested, signed receipt construction.

A receipt's ``signature`` is computed over the canonical ``signed_body`` -
which includes the time attestation, the monotonic seq/issued_at, the
decision, the raw request, and ``prev_receipt_hash``. So the signature binds
the decision to its position in the chain and to the attested time. Any later
edit to any of those fields invalidates the signature.

``receipt_hash`` then covers the entire receipt (signature included), and the
next receipt's ``prev_receipt_hash`` points at it - that is the tamper-evident
chain.
"""
from __future__ import annotations

import base64
from typing import Any

from .canon import receipt_hash, stable_json
from .custody import KeyCustody

RECEIPT_V = 2


def build_receipt(
    custody: KeyCustody,
    attestation: dict[str, Any],
    decision_core: dict[str, Any],
    prev_receipt_hash: str,
    request: dict[str, Any],
) -> dict[str, Any]:
    anchor = attestation["anchor"]
    signed_body: dict[str, Any] = {
        "v": RECEIPT_V,
        "seq": anchor["seq"],
        "issued_at": anchor["issued_at"],
        "prev_receipt_hash": prev_receipt_hash,
        "time_attestation": attestation,
        "decision_core": decision_core,
        "request": request,
        "signer_key_id": custody.key_id,
    }
    signature = custody.sign(stable_json(signed_body).encode("utf-8"))

    receipt = dict(signed_body)
    receipt["signer_fingerprint"] = custody.fingerprint
    receipt["signature_alg"] = "ed25519"
    receipt["signature"] = base64.b64encode(signature).decode("ascii")
    receipt["receipt_hash"] = receipt_hash(receipt)
    return receipt


def signed_body_of(receipt: dict[str, Any]) -> dict[str, Any]:
    """Reconstruct the exact bytes-source the mediator signed."""
    return {
        "v": receipt["v"],
        "seq": receipt["seq"],
        "issued_at": receipt["issued_at"],
        "prev_receipt_hash": receipt["prev_receipt_hash"],
        "time_attestation": receipt["time_attestation"],
        "decision_core": receipt["decision_core"],
        "request": receipt["request"],
        "signer_key_id": receipt["signer_key_id"],
    }
