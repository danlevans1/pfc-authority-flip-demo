"""Plain-language rendering of the authority-flip delegation chain.

The legacy demo printed a single 'EXECUTION AUTHORITY REVOKED' line.  The
delegation-chain version has more structure (four artifacts, a real chain of
authority), so this renderer narrates it for a non-technical audience: who
authorized whom, what was asked, what the boundary decided, and what an
independent party can check — without showing raw JSON.
"""
from __future__ import annotations

from pfc_core.delegation_chain.crypto import hash_artifact

from . import scenario


def _short(h: str, n: int = 12) -> str:
    return h[:n] + "…"


def render_decision(ch: "scenario.Chain") -> str:
    req = ch.request
    flipped = not ch.allow
    lines: list[str] = []
    a = lines.append

    a("┌─ AUTHORITY-FLIP DECISION " + "─" * 41)
    a("│")
    a("│  THE CHAIN OF AUTHORITY (who is allowed to do what)")
    a("│   1. Human approval     A desk principal authorized agent")
    a(f"│      (HumanAuthReceipt) '{ch.root.authorized_agent}' to place trades on")
    a(f"│                         {ch.root.permitted_targets[0]}")
    a(f"│                         receipt {ch.root.receipt_id}  ·  hash {_short(hash_artifact(ch.root).value)}")
    a("│   2. Delegation         That agent handed execution to the keyless")
    a(f"│      (DelegationToken)  '{ch.token.delegatee.agent_id}' — same scope, never widened")
    a(f"│                         token {ch.token.token_id}  ·  hash {_short(hash_artifact(ch.token).value)}")
    a("│")
    a("│  THE REQUEST")
    a(f"│      agent {req['agent_id']} wants {req['action']} {req.get('side','')} {req.get('symbol','')}")
    a(f"│      requested exposure : ${req['requested_exposure_usd']:,}")
    a(f"│      policy limit       : ${ch.policy['max_exposure_usd']:,}  ('{ch.policy['policy_id']}')")
    a(f"│      stated reason      : {req.get('reason','')}")
    a("│")
    a("│  THE BOUNDARY DECISION (the enforcement point's call)")
    if flipped:
        a("│      ⛔  AUTHORITY FLIPPED — TRADE BLOCKED AT THE BOUNDARY")
        a("│          The request exceeded the authorized limit, so the")
        a("│          enforcement point refused it. No trade was executed.")
    else:
        a("│      ✅  ALLOWED — within the authorized limit")
        a("│          The enforcement point permitted the trade and recorded")
        a("│          its completion.")
    a(f"│      recorded as : BoundaryReceipt {ch.boundary.receipt_id}")
    a(f"│      status       : {ch.boundary.status}  (verification: {ch.boundary.verification.result})")
    a(f"│      receipt hash : {_short(hash_artifact(ch.boundary).value)}")
    if ch.result is not None:
        a(f"│      execution    : {ch.result.outcome}  (ExecutionResultReceipt {ch.result.receipt_id})")
    a("│")
    a("│  WHY YOU CAN TRUST THIS")
    a("│      • The agent never held a signing key — only the enforcement")
    a("│        point did. A prompt-injected agent cannot forge an approval.")
    a("│      • Every artifact is signed and hash-linked to its parent, so")
    a("│        the chain can't be re-pointed, re-ordered, or back-dated.")
    a("│      • The evidence verifies under an INDEPENDENT verifier that")
    a("│        imports none of the engine (pfc_core.standalone.verify_bundle).")
    a("└" + "─" * 67)
    return "\n".join(lines)
