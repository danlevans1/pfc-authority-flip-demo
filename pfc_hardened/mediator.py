"""Mediator / Signer process (P0.1).

This is the ONLY holder of the Ed25519 signing key (via a KeyCustody). The
agent process proposes an intent and ships it across a local boundary; the
mediator evaluates policy, binds an attested time anchor, signs a chained
receipt, appends it to the ledger, and returns the receipt. The agent never
sees the key and cannot mint a valid receipt itself (see the adversarial
tests).

Topology for the end-to-end demo (all local, no network):

    agent (parent)  --stdin/stdout-->  mediator (child)  --stdin/stdout-->  clock authority (grandchild)

The mediator holds the signing key; the clock authority holds the clock key in
a *different* process. Neither key lives in the agent's memory.
"""
from __future__ import annotations

import base64
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Optional

from .canon import GENESIS_HASH
from .clock_authority import AttestedClock
from .custody import KeyCustody, LocalDevKeyCustody
from .ledger import ChainedLedger
from .receipts import build_receipt

# Reuse the existing demo's deterministic policy decision so the original
# authority-flip scenario is preserved byte-for-byte.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from pfc_engine import compute_decision_core  # noqa: E402


class ClockSubprocess:
    """Talks to a clock authority running in a separate process.

    Implements the minimal clock interface the mediator needs (``issue``,
    ``fingerprint``, ``key_id``, ``public_key_pem``). The mediator therefore
    cannot forge anchors - it can only ask the other process for them.
    """

    def __init__(self, python: Optional[str] = None) -> None:
        self._proc = subprocess.Popen(
            [python or sys.executable, "-m", "pfc_hardened.clock_authority"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            cwd=str(Path(__file__).resolve().parents[1]),
            text=True,
            bufsize=1,
        )
        info = self._rpc({"cmd": "pubkey"})
        self._fingerprint = info["clock_fingerprint"]
        self._key_id = info["clock_key_id"]
        self._public_pem = info["public_key_pem"].encode("ascii")

    def _rpc(self, req: dict[str, Any]) -> dict[str, Any]:
        assert self._proc.stdin and self._proc.stdout
        self._proc.stdin.write(json.dumps(req) + "\n")
        self._proc.stdin.flush()
        line = self._proc.stdout.readline()
        return json.loads(line)

    @property
    def fingerprint(self) -> str:
        return self._fingerprint

    @property
    def key_id(self) -> str:
        return self._key_id

    def public_key_pem(self) -> bytes:
        return self._public_pem

    def issue(self) -> dict[str, Any]:
        return self._rpc({"cmd": "anchor"})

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


class Mediator:
    def __init__(self, signer: KeyCustody, ledger: ChainedLedger, clock: Any) -> None:
        self.signer = signer
        self.ledger = ledger
        self.clock = clock

    def decide(self, request: dict[str, Any], policy: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
        decision_core, allow = compute_decision_core(policy, request)
        attestation = self.clock.issue()
        prev = self.ledger.head_hash()
        receipt = build_receipt(self.signer, attestation, decision_core, prev, request)
        self.ledger.append(receipt)
        return allow, receipt

    def pinning(self) -> dict[str, Any]:
        """The out-of-band trust material an independent verifier must pin."""
        return {
            "signer": {
                "key_id": self.signer.key_id,
                "fingerprint": self.signer.fingerprint,
                "public_key_pem": self.signer.public_key_pem().decode("ascii"),
                "custody_kind": getattr(self.signer, "custody_kind", "unknown"),
            },
            "clock": {
                "key_id": self.clock.key_id,
                "fingerprint": self.clock.fingerprint,
                "public_key_pem": self.clock.public_key_pem().decode("ascii"),
            },
        }


def serve_stdio() -> int:
    """Run the mediator as a separate process; spawn the clock as its child."""
    from .config import default_ledger_path

    signer = LocalDevKeyCustody(key_id_prefix="mediator")
    clock = ClockSubprocess()
    ledger = ChainedLedger(default_ledger_path())
    med = Mediator(signer, ledger, clock)

    out = sys.stdout
    try:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            req = json.loads(line)
            cmd = req.get("cmd")
            if cmd == "decide":
                allow, receipt = med.decide(req["request"], req["policy"])
                out.write(json.dumps({"allow": allow, "receipt": receipt}) + "\n")
            elif cmd == "pinning":
                out.write(json.dumps(med.pinning()) + "\n")
            elif cmd == "shutdown":
                out.write(json.dumps({"ok": True}) + "\n")
                out.flush()
                break
            else:
                out.write(json.dumps({"error": "unknown_cmd"}) + "\n")
            out.flush()
    finally:
        clock.close()
    return 0


def in_process_mediator(ledger_path: Path) -> Mediator:
    """Convenience for tests / single-host demo: real key separation by object,
    in-process clock. The subprocess topology is exercised by the e2e demo."""
    return Mediator(
        LocalDevKeyCustody(key_id_prefix="mediator"),
        ChainedLedger(ledger_path),
        AttestedClock(),
    )


if __name__ == "__main__":
    raise SystemExit(serve_stdio())
