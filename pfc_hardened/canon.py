"""Deterministic canonicalization + hashing shared by the producer side.

The *standalone* verifier (verify_bundle.py) deliberately re-implements these
few lines so it imports none of the engine internals. They must stay byte-for-
byte identical: sort_keys=True, compact separators, ensure_ascii=False, UTF-8.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

GENESIS_HASH = "0" * 64


def stable_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_object(obj: Any) -> str:
    return sha256_hex(stable_json(obj).encode("utf-8"))


def receipt_hash(receipt: dict[str, Any]) -> str:
    """Hash of the whole receipt EXCEPT its own ``receipt_hash`` field.

    Because this covers the signature too, tampering with any byte of a
    receipt changes its hash, which breaks the ``prev_receipt_hash`` linkage
    of every later receipt in the chain.
    """
    body = {k: v for k, v in receipt.items() if k != "receipt_hash"}
    return hash_object(body)
