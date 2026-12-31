# Omission Fraud Proofs — Design Proposal (Not Implemented)

> **Status:** Proposal only (`v0.2.0-testnet` research code). Live omission
> slashing has been **disabled** in `cli/src/node_runtime.rs` because the prior
> implementation hard-coded slashing the `"chaos"` node and trusted unverified
> `median_slot_fees`, `lower_fee_included`, and witness timestamps.
> `consensus::slashing::verify_omission_fraud_proof` remains in the repo only
> as unwired draft math.

## 1. Why the Current Draft Cannot Slash Safely

The draft `OmissionFraudProof` structure cannot establish censorship for five
independent reasons:

1. **No Receipt / Availability Proof:** A single signed `GossipWitness` saying
   *"I saw intent X at slot S"* does not prove that the culpable proposer ever
   received `X` before assembling block `S`, or even that `X` was propagated
   beyond the witness itself.
2. **Unprovable Timing (Speaker-Listener Equivalence Fault):** An honest
   proposer cannot distinguish a genuinely censored transaction from one that
   was withheld until after block proposal cutoff.
3. **No Validity or Conflict Check:** The proof does not include the full
   `TransitionProof` or show that it was valid against the pre-state root of
   each omitted slot (nor that it did not conflict with a higher-fee or earlier
   transaction touching the same object/nullifier).
4. **Self-Asserted Block Metadata:** `median_slot_fees` and `lower_fee_included`
   are caller-supplied vectors rather than Merkle openings against finalized
   canonical block headers.
5. **No Proposer Attribution:** `OmissionFraudProof` does not name or prove who
   was the authorized leader for each omitted slot. Previously,
   `node_runtime.rs` literally hard-coded `folder_id_for_name("chaos")`.

## 2. Proposed Protocol Design

To make censorship slashing cryptographically attributable and resistant to
griefing, omission proofs require **consensus-enforced inclusion lists** (e.g.,
FOCIL / multiple-concurrent-proposer style constraints) paired with canonical
block-header fee commitments:

### 2.1 Signed Inclusion Lists (Receipt + Timing)
For every slot `s`:
- A pseudorandom committee of `k` includers (e.g., `k = 16`, weighted by
  consensus weight `W_i`) monitors the gossip mempool during the slot window.
- Before a fixed cutoff `t_cut` inside slot `s`, each includer broadcasts a
  signed `InclusionList { slot: s, tx_hashes: Vec<Digest>, fees: Vec<u64> }`
  referencing valid, non-conflicting transactions verified against the parent
  state root `state_root_{s-1}`.
- A slot `s` block proposal is only valid for attestors if it satisfies the
  inclusion-list union constraint **or** explicitly cites a full-block gas/size
  cap or conflicting spent nullifier.

### 2.2 Canonical Block Fee Commitments
Every finalized `BlockProof` header must commit to:
- `tx_fee_root: Digest` — Merkle root over `(tx_hash, fee_paid)` sorted by fee
- `median_fee: u64` — deterministically computed from the block's fee list
- `proposer_id: Digest` — bound to the leader schedule derived from the prior
  epoch randomness beacon
- `space_used / space_cap` — proving whether capacity was exhausted

### 2.3 On-Chain Attributable Slash Predicate
An omission slash may execute **only** as a deterministic chain-state
transition inside a finalized block when all of the following verify:
1. Full serialized `TransitionProof` `T` is supplied and verifies valid against
   the canonical pre-state root of every slot `s in [s_0, s_0 + 3]` (not
   conflicting with any included tx).
2. A **>= 2/3** (or calibrated threshold) subset of the slot's inclusion-list
   committee signed `InclusionList` attestations containing `T.tx_hash` prior to
   slot `s`'s cutoff.
3. Merkle openings against the finalized `tx_fee_root` of slots `s_0 ..= s_0+3`
   prove:
   - `T.tx_hash` was NOT included in any of those 4 consecutive blocks,
   - `T.fee >= 2 * median_fee` for every slot in the window,
   - each block either had remaining capacity or included at least one tx with
     `fee_paid < T.fee`.
4. Slashing targets **only** the `proposer_id` assigned to the omitting slots,
   keyed by `(intent_id, slot_window)` in chain state for replay safety.

## 3. Open Questions Before Implementation

- **Griefing / Bribery:** Can an adversary pay `1` includer committee member to
  withhold or flood inclusion lists? What quorum threshold balances censorship
  resistance vs. network partition safety?
- **Statefulness Trade-off:** Committing `tx_fee_root` and per-slot inclusion
  attestations adds header bytes and requires a lightweight DA guarantee so
  historical block bodies remain available for fraud proofs.
- **Liveness vs. Safety:** Under asynchronous network partitions, strict
  inclusion-list slashing risks penalizing honest proposers. A conservative
  rollout should begin with soft inclusion-list enforcement (fork-choice weight)
  before enabling automatic `B_i` slashing.

## 4. Required Approval

Implementing this proposal changes the consensus block header, adds inclusion-list
messages, and introduces DA assumptions. Per project rules, no live omission
slashing will be enabled until this design is reviewed and approved.
