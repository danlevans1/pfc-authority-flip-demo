#!/usr/bin/env python3
"""Two-process, attested-clock authority-flip demo (hardened).

Same scenario as run_demo.py - a simulated agent requests a $12.4M trade while
policy allows $500K - but now:

  * the agent process holds NO signing key; a separate mediator/signer process
    does, and a third clock-authority process holds the time key;
  * each receipt binds a clock-signed, monotonic time anchor and chains to the
    previous receipt;
  * a malicious agent's attempt to self-sign an ALLOW is shown to be rejected;
  * the evidence is exported as an offline bundle and re-validated by the
    standalone verifier (which imports none of the engine internals).

Runs in a few seconds, no network.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from pfc_hardened.agent import MediatorClient, forge_attempt
from pfc_hardened.audit import failure_codes, verify_chain
from pfc_hardened.bundle import build_bundle, write_bundle
from pfc_hardened.config import BUNDLE_DIR, default_ledger_path
from pfc_hardened.ledger import ChainedLedger

ROOT = Path(__file__).resolve().parent


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> int:
    policy = load_json(ROOT / "policy.json")
    request = load_json(ROOT / "agent_request.json")

    # Fresh ledger for a deterministic demo run.
    ledger_path = default_ledger_path()
    if ledger_path.exists():
        ledger_path.unlink()

    print("=== Two-Process Attested-Clock Authority Flip Demo ===")
    print(f"Agent process PID: {Path('/proc/self').resolve().name if Path('/proc/self').exists() else 'n/a'}")
    print("Agent holds NO signing key. Mediator/Signer + Clock are separate processes.\n")

    client = MediatorClient()
    try:
        pinning = client.pinning()
        print(f"Mediator signer key : {pinning['signer']['key_id']}  ({pinning['signer']['custody_kind']})")
        print(f"  signer fingerprint: {pinning['signer']['fingerprint']}")
        print(f"Clock authority key : {pinning['clock']['key_id']}")
        print(f"  clock fingerprint : {pinning['clock']['fingerprint']}\n")

        # 1) The headline scenario: oversized trade is revoked at the boundary.
        requested = request["requested_exposure_usd"]
        limit = policy["max_exposure_usd"]
        print(f"Agent proposes: exposure ${requested:,.0f} (policy limit ${limit:,.0f})")
        resp = client.propose(request, policy)
        core = resp["receipt"]["decision_core"]
        print(f"STATUS: {'ALLOW' if resp['allow'] else 'EXECUTION AUTHORITY REVOKED'}")
        print(f"REASON: {core['reason']}")
        print(f"RESULT: {'Trade would execute (simulated).' if resp['allow'] else 'Trade blocked.'}")
        print(f"  receipt seq={resp['receipt']['seq']} issued_at={resp['receipt']['issued_at']}")
        print(f"  prev_receipt_hash={resp['receipt']['prev_receipt_hash'][:16]}...\n")

        # 2) A within-limit follow-up, to grow the chain and show monotonicity.
        ok_request = dict(request, requested_exposure_usd=400000, reason="within limit")
        resp2 = client.propose(ok_request, policy)
        print(f"Agent proposes: exposure $400,000 -> {('ALLOW' if resp2['allow'] else 'REVOKED')} "
              f"(seq={resp2['receipt']['seq']})\n")

        # 3) Adversarial: malicious agent self-signs an ALLOW. Must be rejected.
        forged = forge_attempt(request, policy)
        fok, fchecks = verify_chain([forged], pinning, policy=policy)
        print("Adversarial check - agent self-signs a forged ALLOW receipt:")
        print(f"  verifier verdict: {'ACCEPTED (BUG!)' if fok else 'REJECTED'} "
              f"codes={sorted(failure_codes(fchecks))}\n")
        if fok:
            print("FATAL: forged receipt was accepted")
            return 1
    finally:
        client.close()

    # 4) Export the offline evidence bundle from the ledger and re-verify it
    #    with the standalone verifier (zero engine imports, zero network).
    receipts = ChainedLedger(ledger_path).read_all()
    bundle = build_bundle(receipts, pinning, policy)
    bundle_path = write_bundle(bundle, BUNDLE_DIR / "evidence_bundle.json")
    print(f"Evidence bundle written: {bundle_path}")

    proc = subprocess.run(
        [sys.executable, "verify_bundle.py", "--bundle", str(bundle_path),
         "--expect-signer-fingerprint", pinning["signer"]["fingerprint"],
         "--expect-clock-fingerprint", pinning["clock"]["fingerprint"]],
        cwd=str(ROOT), capture_output=True, text=True,
    )
    print("\n--- standalone verify_bundle.py ---")
    print(proc.stdout.strip())
    return proc.returncode


if __name__ == "__main__":
    sys.exit(main())
