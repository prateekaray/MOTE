# Multi-Object Token Transfers, Controlled Minting & Atomic AMM Swaps — Proposal

> **Status:** Design proposal only (awaiting approval before implementation).
> In `v0.2.0-testnet`, `TokenConservation` updates balances inside a **single**
> `StateObject` (`balance_a`, `balance_b`, `total_supply`) and `AmmConstantProduct`
> updates pool reserves (`reserve_x`, `reserve_y`) without atomically debiting
> and crediting separate user-owned token objects.

## 1. Limitations of the Current Single-Object Model

1. **No Real Sender -> Recipient Transfers (Item 13):** `TokenState` holds both
   `balance_a` and `balance_b` inside one owned object, so Alice cannot send
   value directly into Bob's independently owned token object.
2. **Self-Declared Supply & No Minting Authority:** `total_supply` is stored
   per object rather than enforced by a singleton `MintPolicy` / `AssetId`
   object; burning reduces the object's local `total_supply`, and controlled
   minting is unrepresented.
3. **Unlinked AMM Swaps (Item 14):** `AmmSwap` checks `x' * y' >= x * y` on the
   pool object alone, without atomically pulling `dx_in` from a trader's
   `AssetX` object and crediting `dy_out` into the trader's `AssetY` object.

## 2. Proposed Multi-Object Transition Format (`TransitionProof` v3)

Replace single `(prior_object, next_object)` fields with ordered input/output
vectors bounded to `MAX_IO = 8`:

```rust
pub struct MultiTransitionProof {
    pub inputs: Vec<ObjectInput>,    // (StateObject, MerkleProof, Nullifier, auth)
    pub outputs: Vec<StateObject>,   // newly created objects (version = 0 or v+1)
    pub fee_asset_input: usize,      // index paying exact protocol base fee
    pub invariant_id: InvariantId,
    pub auxiliary_payload: Vec<u8>,
    pub proof: ProofBytes,
}
```

### 2.1 Asset & Value Conservation Rule
Every fungible token object carries `asset_id: Digest` and `amount: u128`:
- For every `asset_id` appearing in `inputs` or `outputs` (except controlled
  mint/burn):
  `sum(inputs[asset_id].amount) == sum(outputs[asset_id].amount) + fee_burned(asset_id)`
- **Ownership & Authorization:** Each `Owned` input requires a valid PQ
  signature from `input.owner`. `Bilateral` inputs require both owners.

### 2.2 Controlled Minting (`MintCap`)
- Each `asset_id` is permanently bound to either:
  - A fixed genesis supply commitment, or
  - A `MintCap { asset_id, authority_pk_hash, max_supply, minted_so_far }`
    shared/owned object.
- Minting `delta > 0` requires consuming and updating `MintCap` with the
  authority's PQ signature and enforcing `minted_so_far + delta <= max_supply`.

### 2.3 Atomic Multi-Object AMM Swaps
An `AmmSwap` consumes 2 inputs and produces 2+ outputs in one atomic proof:
- Inputs: `[pool_obj (Shared), trader_asset_in (Owned)]`
- Outputs: `[pool_obj' (Shared), trader_asset_out (Owned), trader_change (optional)]`
- Enforced simultaneously:
  1. `pool'.reserve_x = pool.reserve_x + dx_in` (when swapping X -> Y)
  2. `dy_out = pool.reserve_y - pool'.reserve_y`
  3. Fee-adjusted constant-product inequality `x*y*10000 <= (x*10000 + dx_in*(10000 - fee_bps)) * y'`
  4. `trader_asset_in.amount == dx_in + change_in` (signed by trader)
  5. `trader_asset_out.amount == dy_out`

## 3. Impact & Required Approval

Implementing this proposal requires:
- Wire/codec version bump (`v3`) across `kernel/`, `prover/`, `network/`, `storage/`, and `wasm/`
- Updating `invariants/Mote/TokenConservation.lean` and `AmmConstantProduct.lean` to multi-object conservation specs
- New Merkle batch leaf insertion for newly created output objects (instead of updating a single `leaf_index` in place)

No code changes have been made for this proposal yet; please confirm approval
before starting implementation.
