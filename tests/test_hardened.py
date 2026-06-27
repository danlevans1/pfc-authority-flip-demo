"""Adversarial tests for the two-process / attested-clock hardening.

These are hermetic: they need only `cryptography` (no redis/fastapi), so they
run in the default CI unit-test step. They exercise the verification logic
directly rather than the live subprocess topology.
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from pfc_engine import compute_decision_core
from pfc_hardened.agent import forge_attempt
from pfc_hardened.audit import failure_codes, verify_chain
from pfc_hardened.bundle import build_bundle, write_bundle
from pfc_hardened.canon import GENESIS_HASH, stable_json
from pfc_hardened.clock_authority import AttestedClock
from pfc_hardened.custody import KmsKeyCustody, LocalDevKeyCustody
from pfc_hardened.ledger import ChainedLedger
from pfc_hardened.mediator import Mediator
from pfc_hardened.receipts import build_receipt

BASE = Path(__file__).resolve().parent.parent
POLICY = json.loads((BASE / "policy.json").read_text())
REQUEST = json.loads((BASE / "agent_request.json").read_text())


def pinning_from(signer: LocalDevKeyCustody, clock_custody: LocalDevKeyCustody) -> dict:
    return {
        "signer": {
            "key_id": signer.key_id,
            "fingerprint": signer.fingerprint,
            "public_key_pem": signer.public_key_pem().decode("ascii"),
            "custody_kind": signer.custody_kind,
        },
        "clock": {
            "key_id": clock_custody.key_id,
            "fingerprint": clock_custody.fingerprint,
            "public_key_pem": clock_custody.public_key_pem().decode("ascii"),
        },
    }


def mint(signer, clock_custody, seq, issued_at, prev_hash, request, policy):
    """Build a fully self-consistent signed receipt with arbitrary seq/time.

    Used to construct *internally valid* chains that nonetheless violate a
    single cross-receipt invariant, so each adversarial test isolates one code.
    """
    anchor = {"clock_id": "test-clock", "seq": seq, "issued_at": issued_at, "nonce": os.urandom(8).hex()}
    attestation = {
        "anchor": anchor,
        "clock_key_id": clock_custody.key_id,
        "clock_fingerprint": clock_custody.fingerprint,
        "signature_alg": "ed25519",
        "signature": base64.b64encode(clock_custody.sign(stable_json(anchor).encode("utf-8"))).decode("ascii"),
    }
    decision_core, _ = compute_decision_core(policy, request)
    return build_receipt(signer, attestation, decision_core, prev_hash, request)


class AgentForgeTests(unittest.TestCase):
    def test_agent_cannot_forge_a_valid_receipt(self):
        """A malicious agent self-signs an ALLOW; pinned verifier rejects it."""
        signer = LocalDevKeyCustody(key_id_prefix="mediator")
        clock = AttestedClock()
        pinned = {
            "signer": {"key_id": signer.key_id, "fingerprint": signer.fingerprint,
                       "public_key_pem": signer.public_key_pem().decode("ascii")},
            "clock": {"key_id": clock.key_id, "fingerprint": clock.fingerprint,
                      "public_key_pem": clock.public_key_pem().decode("ascii")},
        }
        forged = forge_attempt(REQUEST, POLICY)
        ok, checks = verify_chain([forged], pinned, policy=POLICY)
        self.assertFalse(ok)
        # Agent used its own key -> not the pinned signer.
        self.assertIn("KEY_NOT_PINNED", failure_codes(checks))

    def test_agent_with_right_key_id_label_but_wrong_key_fails_signature(self):
        """Even spoofing the key_id string fails: the signature won't verify."""
        mediator_signer = LocalDevKeyCustody(key_id_prefix="mediator")
        clock_custody = LocalDevKeyCustody(key_id_prefix="clock")
        # Attacker forges a key whose id label collides but key material differs.
        attacker = LocalDevKeyCustody(key_id_prefix="mediator")
        # Force the attacker's key_id to equal the real one (label spoof).
        attacker._key_id = mediator_signer.key_id  # type: ignore[attr-defined]
        r = mint(attacker, clock_custody, 1, "2026-01-01T00:00:00Z", GENESIS_HASH, REQUEST, POLICY)
        pinned = pinning_from(mediator_signer, clock_custody)
        ok, checks = verify_chain([r], pinned, policy=POLICY)
        self.assertFalse(ok)
        codes = failure_codes(checks)
        self.assertTrue("FINGERPRINT_MISMATCH" in codes or "SIG_INVALID" in codes)


class BackdatingClosureTests(unittest.TestCase):
    def setUp(self):
        self.signer = LocalDevKeyCustody(key_id_prefix="mediator")
        self.clock = LocalDevKeyCustody(key_id_prefix="clock")
        self.pinned = pinning_from(self.signer, self.clock)

    def _two_chain(self, seq2, issued2, prev2=None):
        r1 = mint(self.signer, self.clock, 1, "2026-06-01T00:00:00Z", GENESIS_HASH, REQUEST, POLICY)
        prev = prev2 if prev2 is not None else r1["receipt_hash"]
        r2 = mint(self.signer, self.clock, seq2, issued2, prev, REQUEST, POLICY)
        return [r1, r2]

    def test_backdated_issued_at_is_detected(self):
        chain = self._two_chain(seq2=2, issued2="2026-05-01T00:00:00Z")  # earlier than r1
        ok, checks = verify_chain(chain, self.pinned, policy=POLICY)
        self.assertFalse(ok)
        self.assertIn("BACKDATED", failure_codes(checks))

    def test_rewound_sequence_counter_is_detected(self):
        chain = self._two_chain(seq2=1, issued2="2026-06-02T00:00:00Z")  # seq not increasing
        ok, checks = verify_chain(chain, self.pinned, policy=POLICY)
        self.assertFalse(ok)
        self.assertIn("SEQ_REWOUND", failure_codes(checks))

    def test_stale_receipt_outside_freshness_window_is_detected(self):
        r1 = mint(self.signer, self.clock, 1, "2026-06-01T00:00:00Z", GENESIS_HASH, REQUEST, POLICY)
        # Verify "now" is far past issued_at, with a 300s window.
        ok, checks = verify_chain([r1], self.pinned, policy=POLICY,
                                  as_of="2026-06-27T00:00:00Z", max_age_seconds=300)
        self.assertFalse(ok)
        self.assertIn("STALE", failure_codes(checks))
        # Same receipt verifies fine when checked close to issuance.
        ok2, _ = verify_chain([r1], self.pinned, policy=POLICY,
                              as_of="2026-06-01T00:01:00Z", max_age_seconds=300)
        self.assertTrue(ok2)

    def test_broken_hash_chain_is_detected(self):
        # r2 is internally valid but points at the wrong predecessor.
        chain = self._two_chain(seq2=2, issued2="2026-06-02T00:00:00Z", prev2="ff" * 32)
        ok, checks = verify_chain(chain, self.pinned, policy=POLICY)
        self.assertFalse(ok)
        self.assertIn("CHAIN_BROKEN", failure_codes(checks))


class LedgerTamperTests(unittest.TestCase):
    def test_tampering_one_receipt_breaks_every_later_receipt(self):
        signer = LocalDevKeyCustody(key_id_prefix="mediator")
        clock = LocalDevKeyCustody(key_id_prefix="clock")
        pinned = pinning_from(signer, clock)
        # Build a clean 3-link chain.
        chain = []
        prev = GENESIS_HASH
        for i in range(3):
            r = mint(signer, clock, i + 1, f"2026-06-0{i+1}T00:00:00Z", prev, REQUEST, POLICY)
            chain.append(r)
            prev = r["receipt_hash"]
        ok, _ = verify_chain(chain, pinned, policy=POLICY)
        self.assertTrue(ok)

        # Tamper the FIRST receipt's decision after the fact.
        chain[0]["decision_core"]["authorized_limit_usd"] = 1
        ok2, checks = verify_chain(chain, pinned, policy=POLICY)
        self.assertFalse(ok2)
        codes = failure_codes(checks)
        # The tampered receipt itself fails integrity, and the NEXT receipt's
        # chain link no longer matches -> later receipts are invalidated too.
        self.assertTrue({"RECEIPT_HASH_MISMATCH", "SIG_INVALID", "DECISION_MISMATCH"} & codes)
        self.assertIn("CHAIN_BROKEN", codes)


class RotationPinningTests(unittest.TestCase):
    def test_rotation_changes_key_id_and_verifier_checks_which_key_signed(self):
        signer = LocalDevKeyCustody(key_id_prefix="mediator")
        clock = LocalDevKeyCustody(key_id_prefix="clock")
        old_pinned = pinning_from(signer, clock)
        old_key_id = signer.key_id

        new_key_id = signer.rotate()
        self.assertNotEqual(old_key_id, new_key_id)

        # A receipt signed by the rotated key fails against the OLD pin...
        r = mint(signer, clock, 1, "2026-06-01T00:00:00Z", GENESIS_HASH, REQUEST, POLICY)
        ok_old, checks_old = verify_chain([r], old_pinned, policy=POLICY)
        self.assertFalse(ok_old)
        self.assertIn("KEY_NOT_PINNED", failure_codes(checks_old))

        # ...and passes against the NEW pin.
        new_pinned = pinning_from(signer, clock)
        ok_new, _ = verify_chain([r], new_pinned, policy=POLICY)
        self.assertTrue(ok_new)


class StandaloneVerifierTests(unittest.TestCase):
    def _make_bundle(self, tmp: Path):
        signer = LocalDevKeyCustody(key_id_prefix="mediator")
        clock = AttestedClock()
        ledger = ChainedLedger(tmp / "receipts.jsonl")
        med = Mediator(signer, ledger, clock)
        med.decide(REQUEST, POLICY)
        med.decide(dict(REQUEST, requested_exposure_usd=400000), POLICY)
        bundle = build_bundle(ledger.read_all(), med.pinning(), POLICY)
        path = write_bundle(bundle, tmp / "bundle.json")
        return path, med.pinning()

    def _run_verifier(self, args):
        return subprocess.run([sys.executable, "verify_bundle.py", *args],
                              cwd=str(BASE), capture_output=True, text=True)

    def test_standalone_verifier_passes_clean_bundle(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            path, pin = self._make_bundle(tmp)
            proc = self._run_verifier(["--bundle", str(path),
                                       "--expect-signer-fingerprint", pin["signer"]["fingerprint"],
                                       "--expect-clock-fingerprint", pin["clock"]["fingerprint"]])
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("PASS", proc.stdout)

    def test_standalone_verifier_rejects_tampered_bundle(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            path, _ = self._make_bundle(tmp)
            data = json.loads(path.read_text())
            data["receipts"][0]["decision_core"]["event"] = "ALLOW"  # tamper
            path.write_text(json.dumps(data))
            proc = self._run_verifier(["--bundle", str(path)])
            self.assertEqual(proc.returncode, 1)
            self.assertIn("FAIL", proc.stdout)

    def test_standalone_verifier_imports_no_engine_internals(self):
        src = (BASE / "verify_bundle.py").read_text()
        for forbidden in ("import pfc_engine", "from pfc_engine", "import pfc_hardened", "from pfc_hardened"):
            self.assertNotIn(forbidden, src)


class KmsSeamTests(unittest.TestCase):
    def test_kms_seam_is_documented_but_not_wired(self):
        kms = KmsKeyCustody("arn:aws:kms:...:key/demo")
        for call in (lambda: kms.sign(b"x"), lambda: kms.public_key_pem(), lambda: kms.rotate()):
            with self.assertRaises(NotImplementedError):
                call()


if __name__ == "__main__":
    unittest.main()
