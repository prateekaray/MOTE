# Mote Tokenomics & Slashing Security Analysis (`v0.2.0-testnet`)

> **Research Prototype Disclaimer:** Economic mechanisms below describe the Mote protocol design and what is currently enforced in `v0.2.0-testnet`. Live omission/censorship slashing and locked-asset bonding (`POST /bond`) are **not** active yet. Multi-object token transfers and atomic AMM swaps remain proposal-only ([`MULTI_OBJECT_TOKENS.md`](MULTI_OBJECT_TOKENS.md)).

## 1. Sybil-Neutral Consensus Weight

Each Folder `i` participates in shared-object ordering with consensus weight:

$$W_i = \min(B_i,\; \kappa \cdot F_i)$$

where:
- **`B_i`:** Active slashable LP bond liquidity registered in the genesis validator committee (in Testnet-0, static genesis entries; dynamic locked-asset bonding via `POST /bond` is disabled with `501` until implemented).
- **`F_i`:** Exponentially decaying rolling 90-day burned base fees. In `cli/src/node_runtime.rs`, `F_i` is credited strictly from actual `tx.fee` burned in finalized blocks (`compute_fee_split(sum(tx.fee)).burned` credited to the height's leader) — never synthetic constants.
- **`κ` (leverage cap):** Protocol parameter defaulting to `κ = 70`.

### Sybil Neutrality Property
Suppose an operator splits `(B, F)` across `m` identities `(B_1, F_1), …, (B_m, F_m)` with `Σ B_k = B` and `Σ F_k = F`. By concavity of `min`:

$$\sum_{k=1}^{m} \min(B_k,\; \kappa F_k) \;\le\; \min\!\left(\sum_{k=1}^{m} B_k,\; \kappa \sum_{k=1}^{m} F_k\right) = \min(B,\; \kappa F)$$

Splitting stake or fee history across multiple validator keys cannot increase total consensus weight.

## 2. Fee Split Conservation

Base fees paid on finalized batches split deterministically with exact integer remainder conservation (`burned + lp_tip + folder_tip == total_fee`):

| Share | Allocation | Effect |
|---|---|---|
| **70%** | Burned (plus rounding dust) | Mints `F_i` credit for the finalizing Folder |
| **20%** | LP Security Tip | Allocated toward active slashable LP liquidity (`B_i`) |
| **10%** | Folder Execution Tip | Allocated to the executing Folder |

### 90-Day Exponential Decay
`F_i` decays deterministically using fixed-point integer math (no floating point in consensus):

$$F_i(t + 1) = \left\lfloor \frac{F_i(t) \cdot d}{10^9} \right\rfloor$$

where `d = 992_327_946` (`2^(-1/90) ≈ 0.992327946`) for normal daily decay.

## 3. Automated Slashing Regimes (Current Status)

### Regime 1: Equivocation (Double-Finality) — **LIVE in `mote node`**
Triggered when two valid PQ-signed `VoteMessage`s from the same committee member `i` endorse distinct `block_hash` values at the same `height`.
- **Correlated slash fraction:** `s(p) = min(1.0, 3.0 · p)` in parts-per-million (`ppm = 1_000_000`), where `p = equivocating_weight / total_weight`.
- **Bond penalty:** At `p >= 33.4%` (`334_000 ppm`), capped at **100% slash (`B_i' = 0`)**.
- **Fee-credit burn:** `F_i' = 0` immediately.
- **Replay safety:** Slashed `(height, folder_id)` pairs are persisted in `MoteStore` (`WAL_TAG_EQUIVOCATION`) so restarts and re-gossiped evidence never double-slash.

### Regime 2: Censorship (Omission Fraud Proofs) — **DISABLED in live nodes**
The standalone penalty math (`5%` of `B_i`, `F_i' = floor(F_i / 2)`) remains in `consensus/src/slashing.rs` for unit tests and `mote simulate-attack`, **but live `mote node` does NOT slash on omission**. The prior hard-coded `"chaos"` slash was removed because receipt and timing cannot yet be proven cryptographically. See [`OMISSION_PROOFS.md`](OMISSION_PROOFS.md) for the proposed design.

### Regime 3: Liveness Fault — **Simulation / Unit Math Only**
Penalty math (`4×` normal `F_i` decay and `0.1%` `B_i` leak per missed epoch) exists in `consensus/src/slashing.rs` and is not yet enforced automatically on-chain.

### LP Cooldown Authorization
`kernel/src/verifier.rs` and `invariants/Mote/LpCooldownBond.lean` enforce:
- `deposit`, `requestUnbond`, and `finalizeUnbond` require the bond owner's signature.
- `slash` requires protocol-level authorization (`allow_lp_slash = true`) and `slash_amount > 0`.
- `prior.current_epoch` must match the trusted `expected_epoch`.

## 4. Testnet-0 Parameters (`mote-testnet-0`)

Defined in [`testnet/genesis.json`](../testnet/genesis.json):

| Parameter | Value | Description |
| :--- | :--- | :--- |
| `chain_id` | `"mote-testnet-0"` | Enforced during v2 PQ handshake |
| `kappa` | `70` | Leverage cap in `W_i = min(B_i, κ · F_i)` |
| `epoch_length_slots` | `10` | Slots per Testnet-0 epoch |
| `lp_cooldown_epochs` | `1` | Minimum cooldown before unbonding exits slashing scope |
| `faucet_tmote_amount` | `10,000 tMOTE` | Per-drip mock grant via `POST /faucet` |
| `faucet_lp_amount` | `5,000` USD-equiv | Mock LP label value (does **not** mint stake in consensus) |
| `faucet_cooldown_secs` | `60` s | Per-recipient rate-limit window (`HTTP 429`) |
| `validators` | `[]` (empty by default) | Operators add real `mote keygen` public keys & weights; no hardcoded secret keys |
| Genesis AMM Pool | `10M tMOTE / 20M tUSDC` | `fee_bps = 30`, `lp_shares = 1,000,000` |

## 5. Theoretical Design Comparison (Target Model vs. Ethereum PoS)

> These rows describe the **target protocol economics** simulated in `mote simulate-attack`, not an audited mainnet deployment.

| Scenario | Target Mote PoF (`κ = 70`) | Ethereum PoS (Baseline) |
|---|---|---|
| **34% Equivocation** | `100%` of `B_i` slashed (`min(1, 3×0.34) = 1.0`) + `F_i = 0` | Up to `100%` correlated slash over exit queue |
| **51% Censorship** | *Requires [`OMISSION_PROOFS.md`](OMISSION_PROOFS.md)*: target `5%` `B_i` + `F_i / 2` per proven epoch while owned transfers stay live | Social-layer UASF recovery |
| **Sybil Splitting** | Neutral or penalized (`Σ min(B_k, κF_k) ≤ min(B, κF)`) | Neutral (32 ETH increments) |
| **Capital Efficiency** | Targets productive LP collateral (`B_i`) with fee-funded tips | Staked ETH locked exclusively for consensus |
