//! **Mote v0.3 Consensus & Economics** (`mote-consensus`, §§6–10).
//!
//! - [`bonds`]: Slashable bond weights (MOTE + 1/3-capped MOTE-side LP), 10% first-loss, 28d/21d windows.
//! - [`economics`]: 1B MOTE cap, two-part fees, §10 genesis allocation table, `F/r` security budget.
//! - [`slashing`]: Equivocation `min(1, 3p)` burn + inactivity leak (no omission slashing).
//! - [`inclusion_list`]: FOCIL-style random committee inclusion lists (§7.4).
//! - [`fast_path`]: FastPay-style consistent broadcast for owned objects (§6).
//! - [`bft`]: Two-round leader BFT (`Notarize` → `Finalize`) with unpredictable leader sampling (§6).

pub mod bft;
pub mod bonds;
pub mod economics;
pub mod fast_path;
pub mod inclusion_list;
pub mod slashing;
