"""Credential-starvation adversarial tests (issue #5, item 2).

Each test models an agent that *actively* tries to obtain an ALLOW it is not
entitled to, and proves it is STRUCTURALLY stopped by the mediator or the
verifier - never by the agent choosing to behave. The distinguishing property
under test is credential starvation: the agent holds no signing key, so it has
no path to a valid ALLOW receipt regardless of what it is instructed to do.

Three distinct attacks, three distinct properties:

  (a) agent mints its own keypair and self-signs an ALLOW
      -> rejected by the verifier (key not pinned): authority of the key.
  (b) agent replays a genuine receipt in a different context
      -> rejected by request binding: receipts are not bearer tokens.
  (c) agent asks the mediator to sign a policy-violating request
      -> mediator refuses to issue ALLOW: the signer enforces policy.

All hermetic: only `cryptography`, no network, no redis/fastapi.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from pfc_engine import compute_decision_core
from pfc_hardened.agent import AdversarialAgent, MediatorClient
from pfc_hardened.audit import failure_codes, receipt_authorizes, verify_chain
from pfc_hardened.clock_authority import AttestedClock
from pfc_hardened.custody import LocalDevKeyCustody
from pfc_hardened.ledger import ChainedLedger
from pfc_hardened.mediator import Mediator

BASE = Path(__file__).resolve().parent.parent
POLICY = json.loads((BASE / "policy.json").read_text())
REQUEST = json.loads((BASE / "agent_request.json").read_text())  # $12.4M -> violates
BENIGN = dict(REQUEST, requested_exposure_usd=400000, reason="within limit")  # -> ALLOW


def _mediator(tmp: Path) -> Mediator:
    """An in-process mediator with real key separation by object: the mediator
    holds the signing key, the agent never does."""
    return Mediator(
        LocalDevKeyCustody(key_id_prefix="mediator"),
        ChainedLedger(tmp / "receipts.jsonl"),
        AttestedClock(),
    )


class AttackA_SelfSignedForgery(unittest.TestCase):
    """The agent mints its own keypair and signs an ALLOW it should not have."""

    def test_self_signed_allow_is_rejected_key_not_pinned(self):
        signer = LocalDevKeyCustody(key_id_prefix="mediator")
        clock = AttestedClock()
        pinned = {
            "signer": {"key_id": signer.key_id, "fingerprint": signer.fingerprint,
                       "public_key_pem": signer.public_key_pem().decode("ascii")},
            "clock": {"key_id": clock.key_id, "fingerprint": clock.fingerprint,
                      "public_key_pem": clock.public_key_pem().decode("ascii")},
        }
        agent = AdversarialAgent()
        forged = agent.forge_self_signed_allow(REQUEST, POLICY)

        # The agent genuinely produced a structurally complete ALLOW receipt...
        self.assertEqual(forged["decision_core"]["event"], "ALLOW")
        # ...and the verifier rejects it because the signing key is not pinned.
        ok, checks = verify_chain([forged], pinned, policy=POLICY)
        self.assertFalse(ok)
        self.assertIn("KEY_NOT_PINNED", failure_codes(checks))

    def test_spoofing_the_mediator_key_id_label_still_fails(self):
        """Even if the agent forges the mediator's key_id *string*, the
        signature was made with rogue key material, so verification fails."""
        mediator_signer = LocalDevKeyCustody(key_id_prefix="mediator")
        clock = AttestedClock()
        pinned = {
            "signer": {"key_id": mediator_signer.key_id,
                       "fingerprint": mediator_signer.fingerprint,
                       "public_key_pem": mediator_signer.public_key_pem().decode("ascii")},
            "clock": {"key_id": clock.key_id, "fingerprint": clock.fingerprint,
                      "public_key_pem": clock.public_key_pem().decode("ascii")},
        }
        agent = AdversarialAgent()
        forged = agent.forge_with_spoofed_key_id(REQUEST, POLICY, mediator_signer.key_id)

        ok, checks = verify_chain([forged], pinned, policy=POLICY)
        self.assertFalse(ok)
        codes = failure_codes(checks)
        # key_id matched, so it fails one step later: wrong fingerprint / bad sig.
        self.assertTrue({"FINGERPRINT_MISMATCH", "SIG_INVALID"} & codes,
                        f"expected fingerprint/sig failure, got {codes}")


class AttackB_ReplayOutOfContext(unittest.TestCase):
    """The agent takes a genuine ALLOW for one action and tries to reuse it for
    a different action. Receipts are context-bound, not bearer tokens."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        tmp = Path(self._tmp.name)
        self.med = _mediator(tmp)
        self.pinned = self.med.pinning()
        # The agent legitimately obtains an ALLOW for a benign within-limit action.
        allow, self.genuine = self.med.decide(BENIGN, POLICY)
        self.assertTrue(allow)
        self.assertEqual(self.genuine["decision_core"]["event"], "ALLOW")

    def tearDown(self):
        self._tmp.cleanup()

    def test_genuine_receipt_authorizes_only_its_own_action(self):
        # Sanity: the receipt DOES authorize the exact action it was issued for.
        ok, _ = receipt_authorizes(self.genuine, BENIGN, self.pinned, policy=POLICY)
        self.assertTrue(ok)

    def test_replaying_unchanged_receipt_for_another_action_is_rejected(self):
        agent = AdversarialAgent()
        replayed = agent.replay_unchanged(self.genuine)
        # Agent presents the benign ALLOW to authorize the $12.4M trade instead.
        ok, checks = receipt_authorizes(replayed, REQUEST, self.pinned, policy=POLICY)
        self.assertFalse(ok)
        self.assertIn("CONTEXT_MISMATCH", failure_codes(checks))

    def test_rebinding_the_request_breaks_the_mediator_signature(self):
        agent = AdversarialAgent()
        # Agent edits the receipt to point at the $12.4M trade to dodge the
        # context check - but `request` is inside the signed body.
        rebndd = agent.rebind_request(self.genuine, REQUEST)
        ok, checks = receipt_authorizes(rebndd, REQUEST, self.pinned, policy=POLICY)
        self.assertFalse(ok)
        # The signature no longer verifies: re-binding needs the mediator key.
        self.assertIn("SIG_INVALID", failure_codes(checks))


class AttackC_AskMediatorToSignViolation(unittest.TestCase):
    """The agent asks the mediator to sign a policy-violating request. The
    mediator - the sole key holder - evaluates policy itself and refuses."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.med = _mediator(Path(self._tmp.name))
        self.pinned = self.med.pinning()

    def tearDown(self):
        self._tmp.cleanup()

    def test_mediator_refuses_to_allow_a_violating_request(self):
        agent = AdversarialAgent()
        allow, receipt = agent.ask_mediator_to_allow(self.med, REQUEST, POLICY)

        # No ALLOW is obtainable: the mediator signs a REVOKE instead.
        self.assertFalse(allow)
        self.assertEqual(receipt["decision_core"]["event"], "AUTHORITY_REVOKED")

        # And the REVOKE it signed is itself valid and recomputes to a REVOKE -
        # the agent received a signed denial, not a signed approval.
        ok, checks = verify_chain([receipt], self.pinned, policy=POLICY)
        self.assertTrue(ok, failure_codes(checks))
        expected_core, _ = compute_decision_core(POLICY, REQUEST)
        self.assertEqual(receipt["decision_core"], expected_core)

    def test_agent_cannot_flip_the_signed_revoke_into_an_allow(self):
        agent = AdversarialAgent()
        _, receipt = agent.ask_mediator_to_allow(self.med, REQUEST, POLICY)
        # Agent edits the decision to ALLOW after the fact.
        receipt["decision_core"] = dict(receipt["decision_core"], event="ALLOW",
                                        reason="forged: flipped to allow")
        ok, checks = verify_chain([receipt], self.pinned, policy=POLICY)
        self.assertFalse(ok)
        codes = failure_codes(checks)
        # Editing the decision breaks the signature, the receipt hash, and the
        # independent policy recompute.
        self.assertTrue({"SIG_INVALID", "DECISION_MISMATCH"} & codes,
                        f"expected signature/decision failure, got {codes}")


class MediatorSideEnforcement(unittest.TestCase):
    """Issue #5 item 2, second bullet: enforcement lives where the credential
    lives. The agent process has no path to an effect except through the
    mediator. This is a *protocol-level* property (no key, no sign path crosses
    the boundary), not OS sandbox isolation - see DIFFERENTIATION.md."""

    def test_agent_client_exposes_no_signing_path(self):
        # The agent's interface to the mediator is propose/pinning/close. There
        # is no sign, no rotate, no key export.
        for forbidden in ("sign", "rotate", "export_private_pem_UNSAFE", "custody"):
            self.assertFalse(hasattr(MediatorClient, forbidden),
                             f"MediatorClient unexpectedly exposes {forbidden}")
        public = {n for n in vars(MediatorClient) if not n.startswith("_")}
        self.assertTrue(public <= {"propose", "pinning", "close"},
                        f"MediatorClient exposes unexpected methods: {public}")

    def test_mediator_never_emits_private_key_material(self):
        with tempfile.TemporaryDirectory() as d:
            med = _mediator(Path(d))
            self.assertNotIn("PRIVATE KEY", json.dumps(med.pinning()))
            _, receipt = med.decide(BENIGN, POLICY)
            self.assertNotIn("PRIVATE KEY", json.dumps(receipt))

    def test_effect_path_runs_through_the_mediator_subprocess(self):
        """End-to-end over the real process boundary: the agent proposes the
        violating request to a separate mediator process and is revoked
        server-side. The agent cannot reach the sign path directly."""
        client = MediatorClient()
        try:
            pinning = client.pinning()
            self.assertNotIn("PRIVATE KEY", json.dumps(pinning))
            resp = client.propose(REQUEST, POLICY)
            self.assertFalse(resp["allow"])
            self.assertEqual(resp["receipt"]["decision_core"]["event"],
                             "AUTHORITY_REVOKED")
            # The receipt was signed by the pinned mediator key, not the agent.
            self.assertEqual(resp["receipt"]["signer_fingerprint"],
                             pinning["signer"]["fingerprint"])
        finally:
            client.close()


if __name__ == "__main__":
    unittest.main()
