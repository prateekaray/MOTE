# Tokenomics — Mote v0.3 (Draft)

Matches §§7–10 of
[`Mote_v0.3_Invariant-First_Post-Quantum_Settlement.pdf`](Mote_v0.3_Invariant-First_Post-Quantum_Settlement.pdf).

## Supply & Two-Part Fees (§9)

- **Hard supply cap:** `1,000,000,000` MOTE (`10^6` base units per MOTE).
- **Base fee:** Demand-priced and **burned**. Makes block stuffing costly to proposers. Grants **zero voting power**.
- **Service fee:** Split among bonders, folders, and storage nodes. The draft code uses `60% / 25% / 15%` purely as a placeholder pending pre-launch benchmarks.

## Voting Weight & Bonds (§7.1–§7.3)

- **Voting weight equals slashable bond.** Fees burned never add voting weight (§8).
- **Accepted forms:**
  - `MOTE`, counted at face value.
  - Shares of the canonical `MOTE/USDC` pool, counting **only the MOTE side** at the **lowest time-weighted amount per share over the previous epoch**, after a haircut (default draft: `2000` bps = 20% haircut).
- **LP-backed cap:** Capped at **1/3** of total bonded weight (initial proposal).
- **Withdrawal & evidence:** `28` days unbonding > `21` days equivocation evidence window. Bonds remain slashable during unbonding.
- **Delegation:** Operators post at least **10%** of delegated backing as first-loss capital.
- **Equivocation:** Offenders lose `min(1, 3p)` of bonded weight (`100%` at `p ≥ 1/3`). Slashed funds are **burned**.
- **Inactivity:** When finality stalls, absent weight leaks gradually until the active set regains `> 2/3`.
- **Censorship:** **No automatic omission slashing** (§7.4). Handled via FOCIL-style random committee inclusion lists.

## Genesis Allocation (§10)

| Allocation | Share | Terms | Votes at Genesis? |
|---|---:|---|---|
| Community (subsidies, bounties, grants) | 55% | Released over 8–10 years by a published schedule | No |
| Protocol insurance reserve | 15% | Release only under fixed rules; cannot bond | No |
| Future core contributors | 15% | 1-year cliff, then 4-year linear vest | No |
| Founder | 10% | 1-year cliff, then 4-year linear vest | No |
| Genesis MOTE/USDC pool | 5% | Seeds liquidity | Yes |

## Security Budget (Illustrative, §9)

- At annual bonder revenue `F` and required return `r`, sustainable bonded value is roughly `B ≈ F / r` (e.g., `$100M / 2.5% = $4B`).
- An outsider adding new bonds against honest bond `B` needs roughly `0.5B` to exceed `1/3` (stall) and `2B` to exceed `2/3` (control).
- Buying, borrowing, or bribing existing bonds may be far cheaper.
