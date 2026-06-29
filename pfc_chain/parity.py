"""Byte-for-byte parity proof: demo receipt == engine receipt, verified standalone.

This is the Phase 5 definition-of-done made executable.  It proves four things
about the authority-flip BoundaryReceipt the demo now produces:

  1. DETERMINISM — building the chain twice yields byte-identical artifacts
     (canonical signing bytes, signatures, and hashes all equal).
  2. DEMO == ENGINE — an independently constructed *engine-side* reference
     receipt (built from the same inputs using only raw ``pfc_core`` API, no
     ``pfc_chain`` helpers) is byte-for-byte identical to the demo's receipt:
     same ``to_signing_dict``, same canonical bytes, same signature, same hash.
     The demo producer introduces ZERO divergence from the engine.
  3. ONE CANONICAL FORM — the engine canonicalizer
     (``pfc_core.delegation_chain.crypto.jcs_canonicalize``) and the
     engine-INDEPENDENT standalone re-implementation
     (``pfc_core.standalone.verify_bundle.canonicalize``) produce identical
     bytes for the demo receipt.  A third party who trusts neither the engine
     nor the demo reaches the same canonical bytes.
  4. VERIFIES UNDER BOTH — the demo receipt's bundle passes the rich engine
     verifier (``verify_chain_at_boundary_issuance``) AND the standalone
     verifier (``pfc_core.standalone.verify_bundle``).

HONEST SCOPE (stated, not papered over):
  * For THIS receipt (only ASCII strings + integer USD amounts) the legacy
    demo's ``stable_json`` and the engine's NFC+JCS happen to produce identical
    bytes — they diverge only on floats (``1000.0`` -> ``1000``) and non-NFC
    Unicode.  So the cutover's value here is unifying the *schema*, the *crypto
    stack* (nacl/hex vs cryptography/PEM), the *verifier*, and adopting the one
    correct canonicalizer for the general case — NOT that this receipt's bytes
    changed.  ``legacy_canon_contrast()`` shows both the coincidence and the
    divergence truthfully.
  * The legacy flat decision-receipt schema does NOT verify under the engine's
    standalone verifier (different document); the new delegation-chain receipt
    does.  That is the concrete before/after of the cutover.
"""
from __future__ import annotations

import uuid
from typing import Any

from nacl.encoding import HexEncoder
from nacl.signing import SigningKey

from pfc_core.delegation_chain.crypto import jcs_canonicalize, hash_artifact, sign_artifact_dict
from pfc_core.delegation_chain.policy import build_policy_snapshot, hash_policy_snapshot
from pfc_core.delegation_chain.types import (
    BoundaryDelegation,
    BoundaryPayload,
    BoundaryReceipt,
    BoundaryRoot,
    BoundaryVerification,
)
from pfc_core.delegation_chain.verifier import verify_chain_at_boundary_issuance
from pfc_core.evidence.bundle import build_evidence_bundle
from pfc_core.standalone import verify_bundle as sv

from . import scenario


def _engine_reference_boundary(ch: "scenario.Chain", ep_key: SigningKey) -> BoundaryReceipt:
    """Reconstruct the boundary receipt from the SAME inputs using only raw
    pfc_core API — the engine-side reference, with no pfc_chain helpers.

    If the demo's producer diverged from the engine in field ordering, encoding,
    or the signing pre-image, this receipt's bytes would differ.  They do not.
    """
    from pfc_core.delegation_chain.crypto import sha256_jcs

    policy_hash = hash_policy_snapshot(build_policy_snapshot(ch.token, ch.root, ch.config))
    payload_hash = sha256_jcs(ch.request)
    allow = ch.allow
    fields = dict(
        receipt_id=ch.boundary.receipt_id,
        version="1.0",
        issued_at=scenario.BOUNDARY_ISSUED_AT,
        executing_agent="execution-agent",
        enforcement_point_id="trading-desk-ep",
        enforcement_point_key_id="key-ep-1",
        delegation=BoundaryDelegation(token_id=ch.token.token_id, token_hash=hash_artifact(ch.token)),
        root=BoundaryRoot(receipt_id=ch.root.receipt_id, receipt_hash=hash_artifact(ch.root)),
        action=scenario.ACTION,
        target=scenario.TARGET,
        payload=BoundaryPayload(payload_hash),
        verification=BoundaryVerification(
            verified_at=scenario.BOUNDARY_ISSUED_AT,
            result="PASS" if allow else "FAIL",
            verifier_version=ch.config.version,
            policy_hash=policy_hash,
        ),
        execution_nonce=ch.boundary.execution_nonce,
        idempotency_key=ch.boundary.idempotency_key,
        status="PRE_EFFECT" if allow else "BLOCKED",
    )
    temp = BoundaryReceipt(**fields, signature="00" * 64)
    return BoundaryReceipt(**fields, signature=sign_artifact_dict(temp.to_signing_dict(), ep_key))


def prove_parity(*, allow_case: bool = False) -> dict[str, Any]:
    """Run all four parity checks for one case.  Returns a structured report.

    Raises AssertionError if any byte-equality claim fails.
    """
    ch = scenario.build_chain(allow_case=allow_case)
    b = ch.boundary

    # 1. DETERMINISM — rebuild and compare bytes.
    ch2 = scenario.build_chain(allow_case=allow_case)
    determinism = (
        jcs_canonicalize(b.to_signing_dict()) == jcs_canonicalize(ch2.boundary.to_signing_dict())
        and b.signature == ch2.boundary.signature
        and hash_artifact(b).value == hash_artifact(ch2.boundary).value
    )
    assert determinism, "non-deterministic build"

    # 2. DEMO == ENGINE reference (independent raw-API construction).
    ep_key = scenario._seeded_key(scenario._KEY_SEEDS["key-ep-1"])
    ref = _engine_reference_boundary(ch, ep_key)
    demo_dict, ref_dict = b.to_signing_dict(), ref.to_signing_dict()
    demo_canon, ref_canon = jcs_canonicalize(demo_dict), jcs_canonicalize(ref_dict)
    demo_eq_engine = (
        demo_dict == ref_dict
        and demo_canon == ref_canon
        and b.signature == ref.signature
        and hash_artifact(b).value == hash_artifact(ref).value
    )
    assert demo_eq_engine, "demo receipt diverges from engine reference"

    # 3. ONE CANONICAL FORM — engine canonicalizer == standalone independent one.
    serialized = {k: v for k, v in demo_dict.items()}  # body (no signature key present)
    indep_canon = sv.canonicalize(sv.body_without_signature(serialized))
    canon_match = demo_canon == indep_canon
    assert canon_match, "engine vs standalone canonical bytes differ"

    # 4. VERIFIES UNDER BOTH.
    res = verify_chain_at_boundary_issuance(ch.root, ch.token, ch.boundary, config=ch.config)
    bundle = build_evidence_bundle(
        root=ch.root, token=ch.token, boundary=ch.boundary, result=ch.result,
        keys=ch.keys, config=ch.config, exported_at="2026-06-01T13:05:00Z",
    )
    pins = {k["key_id"]: k["fingerprint"] for k in bundle["pinned_keys"]}
    ok_sa, checks = sv.verify_bundle(bundle, expect_signer_fingerprints=pins, timestamp_mode="dev")
    assert res.valid, f"engine verifier rejected: {res.errors}"
    assert ok_sa, [(n, c) for n, f, c in checks if not f]

    return {
        "case": "ALLOW (within-limit control)" if allow_case else "BLOCK (headline $12.4M)",
        "decision": ("ALLOW" if ch.allow else "BLOCK"),
        "reason": ch.reason,
        "boundary_receipt_id": b.receipt_id,
        "status_result": f"{b.status}/{b.verification.result}",
        "receipt_hash": hash_artifact(b).value,
        "signature_hex": b.signature,
        "canonical_bytes_len": len(demo_canon),
        "determinism_ok": determinism,
        "demo_equals_engine_ref": demo_eq_engine,
        "engine_canon_eq_standalone_canon": canon_match,
        "engine_verifier_valid": res.valid,
        "standalone_verifier_ok": ok_sa,
        "standalone_checks": len(checks),
    }


def _legacy_stable_json(obj: Any) -> str:
    """The RETIRED legacy canonical form, inlined here for the honest contrast.

    This is exactly what the deleted ``pfc_hardened.canon.stable_json`` did:
    json.dumps with sorted keys, compact separators, ensure_ascii=False — i.e.
    NOT RFC 8785 JCS (no number normalization, no NFC).  Kept as a one-liner so
    this contrast survives the removal of the legacy demo without depending on it.
    """
    import json
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def legacy_canon_contrast() -> dict[str, Any]:
    """Truthful old-vs-new canonicalization contrast on the actual receipt + edge cases."""
    stable_json = _legacy_stable_json

    ch = scenario.build_chain(allow_case=False)
    body = ch.boundary.to_signing_dict()
    jcs_b = jcs_canonicalize(body)
    legacy_b = stable_json(body).encode("utf-8")

    edge = []
    for label, obj in [
        ("float 1000.0", {"x": 1000.0}),
        ("non-NFC 'Café'", {"name": "Café"}),
        ("integer USD", {"usd": 12_400_000}),
    ]:
        edge.append({
            "input": label,
            "jcs": jcs_canonicalize(obj).decode("utf-8", "replace"),
            "legacy_stable_json": stable_json(obj).encode().decode("utf-8", "replace"),
            "same": jcs_canonicalize(obj) == stable_json(obj).encode("utf-8"),
        })
    return {
        "receipt_bytes_identical_old_vs_new": jcs_b == legacy_b,
        "note": ("This receipt is pure ASCII + integers, so legacy stable_json and "
                 "engine NFC+JCS coincide here. They diverge on floats / non-NFC unicode "
                 "(below). The cutover's value is schema + crypto + verifier unification "
                 "and one correct canonicalizer, not a byte change on this receipt."),
        "edge_cases": edge,
    }


def legacy_schema_rejected_by_standalone() -> dict[str, Any]:
    """Concrete before/after: the legacy flat receipt does NOT verify standalone."""
    # A minimal legacy-shaped flat decision receipt (the old schema).
    legacy_bundle = {"pinned": {}, "policy": {}, "receipts": [{"v": 2, "decision_core": {}}]}
    try:
        ok, _ = sv.verify_bundle(legacy_bundle, timestamp_mode="dev")
        rejected = not ok
        error = None
    except Exception as e:  # wrong schema -> the engine verifier can't parse it
        rejected = True
        error = f"{type(e).__name__}: {e}"
    return {"legacy_flat_schema_verifies_under_engine_standalone": not rejected,
            "rejected": rejected, "error": error}
