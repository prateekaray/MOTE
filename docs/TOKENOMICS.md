# Mote Tokenomics & Slashing Security Analysis (`v0.1.0-alpha`)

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

Equality holds if and only if every identity preserves the same ratio `B_k / F_k` (or all lie on the same side of the cap). Therefore, splitting stake or fee history across multiple validator keys **can never increase** consensus weight.

## 2. Zero Dead Capital & Zero Net Inflation

Base fees paid on shared-object STARK batches are split deterministically with exact integer remainder conservation (`burned + lp_tip + folder_tip == total_fee`):

| Share | Allocation | Effect |
|---|---|---|
| **70%** | Burned | Permanently removed from circulating supply; mints `F_i` credit for Folder `i` |
| **20%** | LP Security Tip | Rewarded to active slashable DeFi LP liquidity (`B_i`) |
| **10%** | Folder Execution Tip | Paid to the Folder executing batch assembly and folding |

Because validator capital `B_i` simultaneously serves as productive DeFi LP liquidity (e.g., AMM market-making depth) and rewards come from real fee splits rather than block subsidies, Mote requires **zero dead capital** and operates with **zero net token inflation**.

### 90-Day Exponential Decay
`F_i` decays deterministically using fixed-point integer math (no floating-point non-determinism across nodes). Using a 90-day half-life (`2^(-1/90) ≈ 0.992327946` per day, represented as `992_327_946 / 1_000_000_000`):

$$F_i(t + 1) = \left\lfloor \frac{F_i(t) \cdot d}{10^9} \right\rfloor$$

where `d = 992_327_946` for normal daily decay (1 epoch = 1 day in default simulation parameters).

## 3. Automated Slashing Regimes

### Regime 1: Equivocation (Double-Finality)
Triggered by submitting two valid PQ-signed votes from the same Folder `i` for distinct `block_hash` values at the same `height`.
- **Correlated slash fraction:**
  $$s(p) = \min(1.0,\; 3.0 \cdot p)$$
  where `p = equivocating_weight / total_weight` (computed in integer parts-per-million `ppm = 1_000_000`).
- **Bond penalty:** `B_i' = B_i - floor(B_i * s(p))`. At `p >= 33.4%` (`334_000 ppm`), `3 * 334_000 = 1_002_000`, capped at **100% slash (`B_i' = 0`)**.
- **Fee-credit burn:** `F_i' = 0` (100% burn immediately regardless of `p`).

### Regime 2: Censorship (Omission Fraud Proofs)
Triggered when a valid intent paying `>= 2×` the median slot fee is omitted for **`> 3` consecutive slots** (4+ slots) while at least one lower-fee intent is included, proven with PQ gossip witness commitments.
- **Bond penalty:** `5%` of `B_i` slashed per valid omission fraud proof (`50_000 ppm`).
- **Fee-credit penalty:** `F_i' = floor(F_i / 2)` (50% burn).
- **Liveness invariant for users:** Owned and bilateral transfers travel on the consensusless causal fast-path (`causal.rs`) and remain **100% unaffected** during shared-object censorship!

### Regime 3: Liveness Fault
Triggered when a Folder misses epochs:
- **Accelerated `F_i` decay:** `4×` normal decay rate (decay factor applied 4 times per missed epoch).
- **Bond leak:** `0.1%` (`1_000 ppm`) of `B_i` leaked per missed epoch.

## 4. Attack Cost Comparison: Mote PoF vs. Ethereum PoS

| Attack Scenario | Mote PoF (`κ = 70`) | Ethereum PoS (Baseline) |
|---|---|---|
| **34% Equivocation (Double-Finality)** | **100% of `B_i` slashed** (`min(1, 3×0.34) = 1.0`) + **100% of `F_i` zeroed** (destroys 90 days of burned-fee capital too). Instant automated proof-based slash. | Up to **100% correlated slash** over 36-day exit queue window; no separate burned-fee work capital (`F_i`) to forfeit. |
| **51% Censorship (Omission Attack)** | **Omission Fraud Proof slashes `5%` of `B_i` & halves `F_i`** immediately per proven censorship epoch. At 10 epochs, attacker loses ~40% of `B_i` and >99.9% of `F_i`. **Owned/bilateral P2P transfers stay 100% live** via causal fast-path! | Protocol cannot automatically slash censorship without **social-layer UASF recovery**; inactivity leak does not trigger if censors still finalize blocks. All L1 tx types affected. |
| **Sybil Splitting** | Strictly neutral or penalized (`Σ min(B_k, κF_k) ≤ min(B, κF)`). | Neutral (32 ETH chunks), but requires dead staked capital. |
| **Capital Efficiency** | `B_i` is active DeFi LP liquidity (zero dead capital), zero net inflation. | Staked ETH is locked solely for consensus; new ETH issuance offsets rewards. |
