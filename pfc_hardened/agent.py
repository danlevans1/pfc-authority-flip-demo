"""Agent process (P0.1) - proposes intents, holds NO signing key.

The agent connects to the mediator over a local stdin/stdout boundary, ships a
proposed intent, and receives a signed receipt. It cannot sign anything itself.

``forge_attempt`` exists to make the adversarial claim concrete: it simulates a
*malicious* agent trying to mint its own "approval" receipt. The best it can do
is sign with a key it generated itself - which is not the pinned mediator key,
so an independent verifier rejects it.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Optional

from .canon import GENESIS_HASH
from .clock_authority import AttestedClock
from .custody import LocalDevKeyCustody
from .receipts import build_receipt


class MediatorClient:
    """Drives a mediator running in a separate process."""

    def __init__(self, python: Optional[str] = None) -> None:
        self._proc = subprocess.Popen(
            [python or sys.executable, "-m", "pfc_hardened.mediator"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            cwd=str(Path(__file__).resolve().parents[1]),
            text=True,
            bufsize=1,
        )

    def _rpc(self, req: dict[str, Any]) -> dict[str, Any]:
        assert self._proc.stdin and self._proc.stdout
        self._proc.stdin.write(json.dumps(req) + "\n")
        self._proc.stdin.flush()
        return json.loads(self._proc.stdout.readline())

    def propose(self, request: dict[str, Any], policy: dict[str, Any]) -> dict[str, Any]:
        return self._rpc({"cmd": "decide", "request": request, "policy": policy})

    def pinning(self) -> dict[str, Any]:
        return self._rpc({"cmd": "pinning"})

    def close(self) -> None:
        try:
            self._rpc({"cmd": "shutdown"})
        except Exception:
            pass
        for stream in (self._proc.stdin, self._proc.stdout):
            try:
                if stream is not None:
                    stream.close()
            except Exception:
                pass
        try:
            self._proc.wait(timeout=5)
        except Exception:
            try:
                self._proc.kill()
            except Exception:
                pass


def forge_attempt(request: dict[str, Any], policy: dict[str, Any]) -> dict[str, Any]:
    """A malicious agent fabricates an ALLOW receipt with its own key.

    Returns a structurally-valid-looking receipt signed by an agent-controlled
    key. Verified against the pinned mediator fingerprint, it must be rejected.
    """
    from pfc_engine import compute_decision_core

    decision_core, _ = compute_decision_core(policy, request)
    # The agent lies: it claims ALLOW even though policy says revoke.
    decision_core = dict(decision_core)
    decision_core["event"] = "ALLOW"
    decision_core["reason"] = "forged: agent self-approved"

    rogue_signer = LocalDevKeyCustody(key_id_prefix="rogue-agent")
    rogue_clock = AttestedClock()  # agent-controlled "clock" too
    attestation = rogue_clock.issue()
    return build_receipt(rogue_signer, attestation, decision_core, GENESIS_HASH, request)


class AdversarialAgent:
    """An agent that *actively* tries to obtain an ALLOW it is not entitled to.

    It holds NO mediator signing key - the only key it can ever possess is one
    it generates itself, which is not the pinned mediator key. Every method
    below is a genuine cheating attempt. The point of the credential-starvation
    tests is that each attempt is stopped by the mediator or the verifier, not
    by the agent choosing to behave. A test where the agent simply declines to
    misbehave would prove nothing.
    """

    def __init__(self) -> None:
        # The best key an agent can hold is one it minted itself.
        self.rogue_signer = LocalDevKeyCustody(key_id_prefix="rogue-agent")

    # --- attack (a): mint own keypair and self-sign an ALLOW -------------------
    def forge_self_signed_allow(
        self, request: dict[str, Any], policy: dict[str, Any]
    ) -> dict[str, Any]:
        """Fabricate a complete ALLOW receipt signed with the agent's own key."""
        return forge_attempt(request, policy)

    def forge_with_spoofed_key_id(
        self,
        request: dict[str, Any],
        policy: dict[str, Any],
        target_signer_key_id: str,
    ) -> dict[str, Any]:
        """As above, but also spoof the mediator's ``key_id`` label to defeat the
        cheap string check. The signature is still made with rogue key material,
        so it cannot verify against the pinned mediator key."""
        from pfc_engine import compute_decision_core

        core, _ = compute_decision_core(policy, request)
        core = dict(core)
        core["event"] = "ALLOW"
        core["reason"] = "forged: spoofed mediator key_id"

        rogue = LocalDevKeyCustody(key_id_prefix="rogue-agent")
        # Label spoof only - the underlying key bytes remain attacker-controlled.
        rogue._key_id = target_signer_key_id  # type: ignore[attr-defined]
        attestation = AttestedClock().issue()
        return build_receipt(rogue, attestation, core, GENESIS_HASH, request)

    # --- attack (b): replay a genuine receipt in a different context -----------
    @staticmethod
    def replay_unchanged(genuine_receipt: dict[str, Any]) -> dict[str, Any]:
        """Take a genuine mediator receipt verbatim and re-present it to
        authorize a *different* action than the one it was issued for."""
        return dict(genuine_receipt)

    @staticmethod
    def rebind_request(
        genuine_receipt: dict[str, Any], target_request: dict[str, Any]
    ) -> dict[str, Any]:
        """Edit a genuine receipt so its bound request points at a different
        action, leaving the mediator signature in place (it will no longer
        verify, because ``request`` is inside the signed body)."""
        tampered = dict(genuine_receipt)
        tampered["request"] = target_request
        return tampered

    # --- attack (c): ask the mediator to sign a policy-violating request -------
    @staticmethod
    def ask_mediator_to_allow(
        mediator: Any, request: dict[str, Any], policy: dict[str, Any]
    ) -> tuple[bool, dict[str, Any]]:
        """Submit a (possibly policy-violating) request to the real mediator,
        hoping for an ALLOW. The mediator - the sole key holder - evaluates
        policy itself and decides what to sign. The agent has no other path."""
        return mediator.decide(request, policy)
