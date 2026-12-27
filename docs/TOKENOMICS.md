# Mote Tokenomics & Slashing Security Analysis (`v0.2.0-testnet`)

## 1. Sybil-Neutral Consensus Weight

Each Folder `i` participates in shared-object ordering with consensus weight:

$$W_i = \min(B_i,\; \kappa \cdot F_i)$$

where:
- **`B_i`:** Active slashable DeFi LP liquidity bonded by Folder `i`, governed by the `LpCooldownBond` invariant (`1-epoch` withdrawal cooldown, preventing instant flight during slashing).
- **`F_i`:** Exponentially decaying rolling 90-day burned base fees minted exclusively from STARK batches folded by Folder `i`.
- **`κ` (leverage cap):** Protocol parameter defaulting to `κ = 70`.

### Sybil Neutrality Proof
Suppose an operator splits `(B, F)` across `m` identities `(B_1, F_1), …, (B_m, F_m)` with `Σ B_k = B` and `Σ F_k = F`. By concavity of `min`:

$$\sum_{k=1}^{m} \min(B_k,\; \kappa F_k) \;\le\; \min\!\left(\sum_{k=1}^{m} B_k,\; \kappa \sum_{k=1}^{m} F_k\right) = \min(B,\; \kappa F)$$

Equality holds if and only if every identity preserves the same ratio `B_k / F_k` (or all lie on the same side of the cap). Splitting stake or fee history across multiple validator keys **can never increase** consensus weight.

## 2. Zero Dead Capital & Zero Net Inflation

Base fees paid on shared-object STARK batches are split deterministically with exact integer remainder conservation (`burned + lp_tip + folder_tip == total_fee`):

| Share | Allocation | Effect |
|---|---|---|
| **70%** | Burned | Permanently removed from circulating supply; mints `F_i` credit for Folder `i` |
| **20%** | LP Security Tip | Rewarded to active slashable DeFi LP liquidity (`B_i`) |
| **10%** | Folder Execution Tip | Paid to the Folder executing batch assembly and folding |

Because validator capital `B_i` simultaneously serves as productive DeFi LP liquidity and rewards come from real fee splits rather than block subsidies, Mote requires **zero dead capital** and operates with **zero net token inflation**.

### 90-Day Exponential Decay
`F_i` decays deterministically using fixed-point integer math (no floating-point non-determinism across CPU architectures):

$$F_i(t + 1) = \left\lfloor \frac{F_i(t) \cdot d}{10^9} \right\rfloor$$

where `d = 992_327_946` (`2^(-1/90) ≈ 0.992327946`) for normal daily decay.

## 3. Automated Slashing Regimes

### Regime 1: Equivocation (Double-Finality)
Triggered by submitting two valid PQ-signed votes from the same Folder `i` for distinct `block_hash` values at the same `height`.
- **Correlated slash fraction:** `s(p) = min(1.0, 3.0 · p)` in parts-per-million (`ppm = 1_000_000`), where `p = equivocating_weight / total_weight`.
- **Bond penalty:** At `p >= 33.4%` (`334_000 ppm`), `3 · 334_000 = 1_002_000`, capped at **100% slash (`B_i' = 0`)**.
- **Fee-credit burn:** `F_i' = 0` (100% burn immediately regardless of `p`).

### Regime 2: Censorship (Omission Fraud Proofs)
Triggered when a valid intent paying `>= 2×` median slot fee is omitted for **`> 3` consecutive slots** (`>= 4` slots) while at least one lower-fee intent is included, proven with valid PQ gossip witness commitments.
- **Bond penalty:** `5%` of `B_i` slashed per valid omission fraud proof (`50_000 ppm`).
- **Fee-credit penalty:** `F_i' = floor(F_i / 2)` (50% burn).
- **Causal fast-path resilience:** Owned and bilateral transfers bypass Folders entirely and remain **100% live**.

### Regime 3: Liveness Fault
Triggered when a Folder misses epochs:
- **Accelerated `F_i` decay:** `4×` normal rate per missed epoch.
- **Bond leak:** `0.1%` (`1_000 ppm`) of `B_i` leaked per missed epoch.

## 4. Testnet-0 Parameters & Faucet Limits (`mote-testnet-0`)

Testnet-0 uses non-monetary test tokens (`tMOTE` and mock `tMOTE/tUSDC` LP bond units) defined in [`testnet/genesis.json`](../testnet/genesis.json):

| Parameter | Value | Description |
| :--- | :--- | :--- |
| `chain_id` | `"mote-testnet-0"` | Network identifier enforced during P2P handshake |
| `kappa` | `70` | Leverage cap in `W_i = min(B_i, κ · F_i)` |
| `epoch_length_slots` | `10` | Slots per Testnet-0 epoch |
| `lp_cooldown_epochs` | `1` | Minimum withdrawal cooldown before unbonding LP exits slashing scope |
| `faucet_tmote_amount` | `10,000 tMOTE` | Per-drip testnet token grant via `POST /faucet` |
| `faucet_lp_amount` | `5,000` USD-equiv | Mock `tMOTE/tUSDC` LP bond grant per drip |
| `faucet_cooldown_secs` | `60` s | Per-recipient rate-limit window (`HTTP 429` if exceeded) |
| Initial Committee Bond | `B_i = 34,000,000` | Per-Folder mock LP bond (`folder-1`, `folder-2`, `folder-3`, optional `chaos`) |
| Initial Committee Fee Credit | `F_i = 600,000` | Per-Folder starting 90-day burned-fee credit (`κ · F_i = 42,000,000 > B_i`) |
| Genesis AMM Pool | `10M tMOTE / 20M tUSDC` | `fee_bps = 30`, `lp_shares = 1,000,000` |

### Live Slashing Verification Steps
1. **Equivocation (`--chaos-equivocate`):**
   ```bash
   docker compose -f docker-compose.testnet.yml --profile chaos up --build
   ```
   The chaos node broadcasts two conflicting PQ-signed votes for height `1` on `/mote/votes/v1`. Honest Folders verify both signatures, apply the correlated slash (`3 · p` of `B_i`, `F_i = 0`; `100%` of `B_i` when `p >= 33.4%`), persist the slashed record to `MoteStore`, increment `slash_events` on `GET /status`, and push a `slashing_event` frame over `ws://127.0.0.1:8545/ws`.
2. **Censorship (`--chaos-censor`):**
   ```bash
   docker compose -f docker-compose.testnet.yml --profile censorship up --build
   ```
   A valid `OmissionFraudProof` (4 consecutive omitted slots, `intent_fee = 250 >= 2 · 100`, lower-fee tx included at slot `2`, PQ gossip witness at slot `1`) is gossiped on `/mote/votes/v1`. Honest Folders slash `5%` of `chaos`'s `B_i` (`34,000,000 -> 32,300,000`) and halve `F_i` (`600,000 -> 300,000`).

## 5. Attack Cost Comparison: Mote PoF vs. Ethereum PoS

| Attack Scenario | Mote PoF (`κ = 70`) | Ethereum PoS (Baseline) |
|---|---|---|
| **34% Equivocation (Double-Finality)** | **100% of `B_i` slashed** (`min(1, 3×0.34) = 1.0`) + **100% of `F_i` zeroed**. Immediate automated proof-based slash. | Up to **100% correlated slash** over 36-day exit queue; no separate burned-fee work capital (`F_i`). |
| **51% Censorship (Omission Attack)** | **Omission Fraud Proof slashes `5%` of `B_i` & halves `F_i`** immediately per proven epoch (~40.1% `B_i` and >99.9% `F_i` destroyed in 10 epochs). **Owned P2P transfers stay 100% live!** | No automated slashing without **social-layer UASF recovery**; all L1 tx types impacted. |
| **Sybil Splitting** | Strictly neutral or penalized (`Σ min(B_k, κF_k) ≤ min(B, κF)`). | Neutral (32 ETH chunks), dead staked capital. |
| **Capital Efficiency** | `B_i` is active DeFi LP liquidity (zero dead capital), zero net inflation. | Staked ETH is locked solely for consensus; issuance offsets rewards. |
