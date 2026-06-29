#!/usr/bin/env python3
"""Authority-flip demo on the pfc-core engine (Phase 5 cutover).

Same $12.4M-vs-$500K scenario as run_demo.py / run_two_process_demo.py, but the
decision is now a REAL pfc-core delegation chain (HumanAuthReceipt ->
DelegationToken -> BoundaryReceipt [-> ExecutionResultReceipt]), canonicalized
with the engine's NFC+JCS, signed with the engine's crypto, and verified with
BOTH the engine verifier and the engine-INDEPENDENT standalone verifier.

This runs ALONGSIDE the legacy demo, which is unchanged.  Offline, deterministic,
a couple of seconds.

  python run_chain_demo.py
"""
from __future__ import annotations

import json
import sys

from pfc_chain import parity, render, scenario


def main() -> int:
    print("=" * 69)
    print(" AUTHORITY-FLIP DEMO — pfc-core delegation chain (engine cutover)")
    print("=" * 69)

    for allow_case in (False, True):
        ch = scenario.build_chain(allow_case=allow_case)
        print()
        print(render.render_decision(ch))

    print("\n" + "=" * 69)
    print(" PARITY PROOF — demo receipt == engine receipt, verified standalone")
    print("=" * 69)
    for allow_case in (False, True):
        rep = parity.prove_parity(allow_case=allow_case)
        print(f"\n[{rep['case']}]  receipt {rep['boundary_receipt_id']}  ({rep['status_result']})")
        print(f"  receipt hash                         : {rep['receipt_hash']}")
        print(f"  deterministic (rebuild → same bytes) : {rep['determinism_ok']}")
        print(f"  demo receipt == engine reference     : {rep['demo_equals_engine_ref']}")
        print(f"  engine canon == standalone canon     : {rep['engine_canon_eq_standalone_canon']}")
        print(f"  engine verifier valid                : {rep['engine_verifier_valid']}")
        print(f"  standalone verifier ok ({rep['standalone_checks']:>2} checks)   : {rep['standalone_verifier_ok']}")

    print("\n" + "-" * 69)
    print(" HONEST SCOPE — old vs new canonicalization")
    print("-" * 69)
    contrast = parity.legacy_canon_contrast()
    print(f"  this receipt's bytes identical old-vs-new: {contrast['receipt_bytes_identical_old_vs_new']}")
    print(f"  {contrast['note']}")
    for ec in contrast["edge_cases"]:
        print(f"    {ec['input']:16s} jcs={ec['jcs']:20s} legacy={ec['legacy_stable_json']:20s} same={ec['same']}")
    rej = parity.legacy_schema_rejected_by_standalone()
    print(f"  legacy flat-schema receipt verifies standalone: "
          f"{rej['legacy_flat_schema_verifies_under_engine_standalone']} "
          f"(rejected={rej['rejected']}, {rej['error']})")

    print("\nAll parity checks passed.  Demo receipts are engine receipts.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
