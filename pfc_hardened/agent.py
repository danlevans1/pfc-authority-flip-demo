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
        try:
            self._proc.terminate()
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
