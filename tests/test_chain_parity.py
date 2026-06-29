"""Phase 5 — the engine-cutover parity gate.

Proves the definition of done: the authority-flip BoundaryReceipt the demo
produces is byte-for-byte identical to the equivalent engine-produced receipt,
and both verify under the engine's standalone verifier
(``pfc_core.standalone.verify_bundle``).

These tests are the demo's suite after the Phase 5 cutover: the legacy
``pfc_hardened`` / ``pfc_engine`` demo and its tests have been removed, and the
authority-flip scenario now runs entirely on the pfc-core engine.
"""
from __future__ import annotations

import pytest

from pfc_chain import parity, render, scenario
from pfc_core.delegation_chain.crypto import hash_artifact, jcs_canonicalize
from pfc_core.delegation_chain.verifier import verify_chain_at_boundary_issuance
from pfc_core.evidence.bundle import build_evidence_bundle
from pfc_core.standalone import verify_bundle as sv


CASES = [False, True]  # False = headline $12.4M BLOCK, True = within-limit ALLOW


@pytest.mark.parametrize("allow_case", CASES)
def test_chain_verifies_under_engine_verifier(allow_case):
    ch = scenario.build_chain(allow_case=allow_case)
    res = verify_chain_at_boundary_issuance(ch.root, ch.token, ch.boundary, config=ch.config)
    assert res.valid, res.errors


@pytest.mark.parametrize("allow_case", CASES)
def test_chain_verifies_under_standalone_verifier(allow_case):
    ch = scenario.build_chain(allow_case=allow_case)
    bundle = build_evidence_bundle(
        root=ch.root, token=ch.token, boundary=ch.boundary, result=ch.result,
        keys=ch.keys, config=ch.config, exported_at="2026-06-01T13:05:00Z",
    )
    pins = {k["key_id"]: k["fingerprint"] for k in bundle["pinned_keys"]}
    ok, checks = sv.verify_bundle(bundle, expect_signer_fingerprints=pins, timestamp_mode="dev")
    assert ok, [(n, c) for n, f, c in checks if not f]
    assert len(checks) >= 20


@pytest.mark.parametrize("allow_case", CASES)
def test_demo_receipt_is_byte_for_byte_engine_receipt(allow_case):
    """The headline done-bar: demo receipt == engine receipt, byte-for-byte."""
    rep = parity.prove_parity(allow_case=allow_case)
    assert rep["determinism_ok"]
    assert rep["demo_equals_engine_ref"]
    assert rep["engine_canon_eq_standalone_canon"]
    assert rep["engine_verifier_valid"]
    assert rep["standalone_verifier_ok"]


@pytest.mark.parametrize("allow_case", CASES)
def test_rebuild_is_deterministic(allow_case):
    a = scenario.build_chain(allow_case=allow_case).boundary
    b = scenario.build_chain(allow_case=allow_case).boundary
    assert jcs_canonicalize(a.to_signing_dict()) == jcs_canonicalize(b.to_signing_dict())
    assert a.signature == b.signature
    assert hash_artifact(a).value == hash_artifact(b).value


def test_headline_case_is_blocked_authority_flip():
    ch = scenario.build_chain(allow_case=False)
    assert not ch.allow
    assert ch.boundary.status == "BLOCKED"
    assert ch.boundary.verification.result == "FAIL"
    assert ch.result is None  # blocked => no execution result


def test_control_case_is_allowed_with_execution_result():
    ch = scenario.build_chain(allow_case=True)
    assert ch.allow
    assert ch.boundary.status == "PRE_EFFECT"
    assert ch.boundary.verification.result == "PASS"
    assert ch.result is not None and ch.result.outcome == "SUCCESS"


def test_tampered_receipt_fails_standalone():
    """A flipped decision (BLOCKED->PRE_EFFECT) breaks the signature."""
    ch = scenario.build_chain(allow_case=False)
    bundle = build_evidence_bundle(
        root=ch.root, token=ch.token, boundary=ch.boundary, result=ch.result,
        keys=ch.keys, config=ch.config,
    )
    bundle["artifacts"]["boundary_receipt"]["status"] = "PRE_EFFECT"
    ok, checks = sv.verify_bundle(bundle, timestamp_mode="dev")
    assert not ok
    assert any(c == "SIG_INVALID" and not f for _, f, c in checks)


def test_legacy_canon_contrast_is_truthful():
    c = parity.legacy_canon_contrast()
    # On this ASCII+integer receipt the two canonical forms coincide ...
    assert c["receipt_bytes_identical_old_vs_new"] is True
    # ... but they genuinely diverge on floats and non-NFC unicode.
    by_input = {ec["input"]: ec["same"] for ec in c["edge_cases"]}
    assert by_input["float 1000.0"] is False
    assert by_input["non-NFC 'Café'"] is False
    assert by_input["integer USD"] is True


def test_legacy_flat_schema_rejected_by_standalone():
    rej = parity.legacy_schema_rejected_by_standalone()
    assert rej["rejected"] is True
    assert rej["legacy_flat_schema_verifies_under_engine_standalone"] is False


@pytest.mark.parametrize("allow_case", CASES)
def test_render_is_nonempty_plain_text(allow_case):
    ch = scenario.build_chain(allow_case=allow_case)
    out = render.render_decision(ch)
    assert "AUTHORITY-FLIP DECISION" in out
    assert ("BLOCKED" in out) == (not allow_case)
