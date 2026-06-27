# Hardening Notes

This note explains, in reviewer terms, why the authority-flip demo is now more
credible than a "trusted single process" proof, and which specific gap it
closes that comparable signed-receipt governance systems tend to leave open.

## What changed

The original demo proved a real and useful thing: a policy runtime can revoke
an agent's execution authority *before* a real-world action occurs, and emit a
deterministic, signed, offline-replayable receipt. But it proved it under two
assumptions a skeptical security reviewer would immediately challenge. First,
the agent and the signer were the same process, so "the agent was blocked" and
"the thing that signs the receipt decided to block it" were the same trust
domain. Second, the receipt's time came from whatever the signing process
chose to write down. Both are now addressed.

Key separation is now structural rather than asserted. The agent process
proposes the $12.4M intent and holds no signing key. A separate mediator/signer
process is the only holder of the Ed25519 signing key, reached over a local
process boundary. The adversarial test makes the consequence explicit: when a
malicious agent fabricates its own "approved" receipt, the best it can produce
is a receipt signed by a key it controls, and an independent verifier that pins
the mediator's fingerprint rejects it. The key never lived in the agent's
memory, so the agent cannot forge an authorization no matter what it does.

## The gap this closes

The differentiator is the attested clock. Most signed-receipt governance
systems — audit logs, policy engines that emit signed decisions, "tamper-proof"
ledgers — read the local system clock at the moment they sign. That means the
timestamp is only as trustworthy as the machine doing the signing. An attacker
who compromises the enforcement point can set the clock back and mint a receipt
that appears to have been issued before an event it is meant to authorize.
Nothing in the signature catches this, because the signature is computed over
whatever time the compromised host supplied. Backdating is the quiet failure
mode of signed-receipt governance, and it is rarely tested.

This demo removes that freedom three ways at once. Every receipt binds a time
anchor signed by a *separate* clock authority that holds its own key, so the
mediator cannot fabricate a timestamp it likes — it can only request one. Every
anchor carries a strictly increasing sequence number and a non-decreasing
issued-at, so reusing or rewinding an old anchor is detectable. And every
receipt chains to its predecessor by hash, so a backdated or reordered receipt
breaks the chain for every receipt after it. The audit checks fail closed on
all four attacks — a backdated issued-at, a rewound counter, a receipt outside
its freshness window, and a broken hash chain — and each has a dedicated
adversarial test.

The offline evidence bundle ties this together for a third party. It is a
single file containing the policy snapshot, the pinned key fingerprints, and
the full receipt chain. A standalone verifier validates it with zero network
calls and imports none of the engine internals, so a reviewer does not have to
trust the system that produced the evidence in order to check it.

## What this still does not prove

Honesty about scope is part of the claim. The clock authority is a local,
simulated time source, not a real external timestamping authority such as an
RFC 3161 TSA or a Roughtime server. The demo proves monotonicity and
separation of the time key from the signing key; it does not prove that
issued-at corresponds to true wall-clock time, and it does not defend against
an adversary who compromises the clock authority's key itself. The local-dev
key custody holds raw keys in process memory and is labelled unsafe; production
credibility requires the documented KMS/HSM seam to be wired to a real
provider. And as before, this is a simulation: no real funds, no real network
mutation, no deployment. The point is to make the cryptographic and structural
properties checkable, not to ship a product.
