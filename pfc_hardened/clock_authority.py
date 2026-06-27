"""Attested clock authority (P0.2) - the backdating-closure differentiator.

Comparable signed-receipt governance systems read the *local system clock* at
the moment they sign. A compromised enforcement point can therefore set the
clock back and mint a receipt that appears to predate an event. This module
removes that freedom.

The clock authority is a SEPARATE trust domain with its OWN Ed25519 key. It
issues time *anchors* that are:

  * signed by the clock key (the mediator cannot forge one - it does not hold
    that key), and
  * carry a strictly-increasing ``seq`` and a non-decreasing ``issued_at``
    (the authority refuses to ever go backwards).

The mediator binds a fresh anchor into every receipt. An auditor later checks
the anchor signature, the monotonic ``seq``, and the non-decreasing
``issued_at`` across the chain. Backdating, rewinding, and re-ordering all
become detectable after the fact.

What this still does NOT prove: the anchor is from a *local, simulated* time
authority, not a real external timestamping authority (e.g. an RFC 3161 TSA or
a Roughtime server). It proves monotonicity and separation-of-key, not
correspondence to true wall-clock time. Closing that fully needs a real
external TSA, which a public-safe demo cannot carry.
"""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from typing import Any, Callable, Optional

from .canon import stable_json
from .custody import KeyCustody, LocalDevKeyCustody


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class AttestedClock:
    """In-process attested clock. Wraps a clock-key custodian.

    ``now_fn`` is injectable so tests can drive time deterministically. The
    monotonic guarantees hold regardless of what ``now_fn`` returns: the clock
    never issues an ``issued_at`` earlier than the previous one, and ``seq``
    is strictly increasing.
    """

    def __init__(
        self,
        custody: Optional[KeyCustody] = None,
        clock_id: str = "clock-authority-local",
        now_fn: Callable[[], str] = _utc_now_iso,
    ) -> None:
        self._custody = custody or LocalDevKeyCustody(key_id_prefix="clock")
        self._clock_id = clock_id
        self._now_fn = now_fn
        self._seq = 0
        self._last_issued = ""  # ISO strings compare lexicographically when same format

    @property
    def fingerprint(self) -> str:
        return self._custody.fingerprint

    @property
    def key_id(self) -> str:
        return self._custody.key_id

    def public_key_pem(self) -> bytes:
        return self._custody.public_key_pem()

    def issue(self) -> dict[str, Any]:
        self._seq += 1
        now = self._now_fn()
        # Never move backwards, even if the underlying wall clock is rewound.
        issued_at = now if now >= self._last_issued else self._last_issued
        self._last_issued = issued_at
        anchor = {
            "clock_id": self._clock_id,
            "seq": self._seq,
            "issued_at": issued_at,
            "nonce": os.urandom(16).hex(),
        }
        signature = self._custody.sign(stable_json(anchor).encode("utf-8"))
        import base64

        return {
            "anchor": anchor,
            "clock_key_id": self._custody.key_id,
            "clock_fingerprint": self._custody.fingerprint,
            "signature_alg": "ed25519",
            "signature": base64.b64encode(signature).decode("ascii"),
        }


def serve_stdio(clock: Optional[AttestedClock] = None) -> int:
    """Run the clock authority as a separate process over stdin/stdout.

    Protocol: one JSON request per line on stdin, one JSON response per line
    on stdout. This is a local IPC boundary - no network, no sockets to the
    outside world. The mediator spawns this as a child and requests anchors;
    it can never read this process's key memory.
    """
    clock = clock or AttestedClock()
    out = sys.stdout
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            out.write(json.dumps({"error": "bad_json"}) + "\n")
            out.flush()
            continue
        cmd = req.get("cmd")
        if cmd == "anchor":
            out.write(json.dumps(clock.issue()) + "\n")
        elif cmd == "pubkey":
            out.write(
                json.dumps(
                    {
                        "clock_key_id": clock.key_id,
                        "clock_fingerprint": clock.fingerprint,
                        "public_key_pem": clock.public_key_pem().decode("ascii"),
                    }
                )
                + "\n"
            )
        elif cmd == "shutdown":
            out.write(json.dumps({"ok": True}) + "\n")
            out.flush()
            return 0
        else:
            out.write(json.dumps({"error": "unknown_cmd"}) + "\n")
        out.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(serve_stdio())
