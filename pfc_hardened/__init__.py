"""pfc_hardened: production-credible hardening of the authority-flip demo.

This package keeps the public-safe posture of the original demo (no real
network mutation, no real credentials, no deployment) while closing two
specific gaps the single-process demo could not:

  1. Two-process key separation - the agent that *proposes* an intent never
     holds the signing key. A separate mediator/signer process is the only
     holder of the Ed25519 signing key.

  2. Attested-clock / backdating closure - each receipt binds a time anchor
     signed by a *separate* clock authority plus a monotonic sequence
     counter, and chains to its predecessor. A compromised enforcement point
     cannot backdate, rewind, or silently re-order receipts without detection.

Nothing here imports or reconstructs any private PFC internals; it is a
minimal public re-implementation of the pattern.
"""
