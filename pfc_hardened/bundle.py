"""Offline evidence bundle (P2.5) - one self-contained artifact.

A bundle is a single JSON file holding everything an independent reviewer needs
to validate the decision chain with zero network calls:

  * the policy snapshot that was in force,
  * the pinned trust material (signer + clock key ids, fingerprints, public
    keys),
  * the full hash-chained receipt list.

The bundle embeds public keys for convenience, but a real verifier must still
pin the *fingerprints* from a trusted out-of-band channel (see verify_bundle.py
--expect-signer-fingerprint). The bundle cannot vouch for its own authenticity.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .canon import sha256_hex

BUNDLE_VERSION = 1


def build_bundle(receipts: list[dict[str, Any]], pinning: dict[str, Any], policy: dict[str, Any]) -> dict[str, Any]:
    return {
        "bundle_version": BUNDLE_VERSION,
        "exported_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "policy": policy,
        "pinned": pinning,
        "receipts": receipts,
    }


def write_bundle(bundle: dict[str, Any], out_path: Path) -> Path:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(bundle, ensure_ascii=False, indent=2)
    out_path.write_text(data, encoding="utf-8")
    # Side manifest so the file's own integrity can be checked before parsing.
    manifest = out_path.with_suffix(out_path.suffix + ".sha256")
    manifest.write_text(f"{sha256_hex(data.encode('utf-8'))}  {out_path.name}\n", encoding="utf-8")
    return out_path
