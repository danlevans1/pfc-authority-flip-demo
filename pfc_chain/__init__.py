"""pfc_chain — the authority-flip demo re-expressed as a real pfc-core delegation chain.

Phase 5 (engine cutover).  This package replaces the demo's bespoke
``stable_json`` canonicalization and flat decision-receipt schema with the
pfc-core engine: it produces genuine delegation-chain artifacts
(HumanAuthReceipt -> DelegationToken -> BoundaryReceipt [-> ExecutionResultReceipt])
using pfc-core's NFC+JCS canonicalization, its KeyCustody/crypto (nacl/hex), and
its types, then verifies them with BOTH the engine verifier and the
engine-INDEPENDENT standalone verifier (``pfc_core.standalone.verify_bundle``).

It is built ALONGSIDE the legacy ``pfc_hardened`` / ``pfc_engine`` demo, which is
left intact.  The same logical authority-flip decision (a trading agent asks for
$12.4M exposure while policy caps at $500K) is the scenario; here it is modeled
as a delegated action that the enforcement point BLOCKS at the boundary.

The defining property this package proves: a demo-produced receipt for the
authority-flip decision is byte-for-byte identical to the equivalent
engine-produced receipt, and both verify under the engine's standalone verifier.
"""
