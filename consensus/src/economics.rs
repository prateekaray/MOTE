//! Token supply cap, two-part fees, genesis allocation, and security budget math (§9, §10).

use mote_kernel::invariant::{MAX_SUPPLY_MOTE, MAX_SUPPLY_UNITS, ONE_MOTE};

/// Error returned by economics configuration checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EconomicsError {
    /// Service fee split basis points did not sum exactly to `10_000`.
    InvalidFeeSplit,
}

impl core::fmt::Display for EconomicsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidFeeSplit => write!(f, "service fee split bps must sum to 10000"),
        }
    }
}

impl std::error::Error for EconomicsError {}

/// Configurable pre-benchmark service-fee split (must sum to `10_000` bps).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ServiceFeeSplit {
    /// Share paid to bonders/validators (bps).
    pub bonders_bps: u128,
    /// Share paid to open folding market provers (bps).
    pub folders_bps: u128,
    /// Share paid to storage nodes holding full shared state & serving witnesses (bps).
    pub storage_bps: u128,
}

impl Default for ServiceFeeSplit {
    /// Draft placeholder split before launch benchmarks: 60% bonders / 25% folders / 15% storage.
    fn default() -> Self {
        Self {
            bonders_bps: 6_000,
            folders_bps: 2_500,
            storage_bps: 1_500,
        }
    }
}

impl ServiceFeeSplit {
    /// Validates that all three shares sum to exactly `10_000` bps without overflowing.
    pub fn validate(&self) -> Result<(), EconomicsError> {
        let sum = self
            .bonders_bps
            .checked_add(self.folders_bps)
            .and_then(|v| v.checked_add(self.storage_bps))
            .ok_or(EconomicsError::InvalidFeeSplit)?;
        if sum != 10_000 {
            return Err(EconomicsError::InvalidFeeSplit);
        }
        Ok(())
    }
}

/// Concrete result of distributing a two-part fee.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FeeDistribution {
    /// Base fee burned permanently (zero voting weight).
    pub base_burned: u128,
    /// Service fee share for bonders.
    pub to_bonders: u128,
    /// Service fee share for folders (open proving market).
    pub to_folders: u128,
    /// Service fee share for storage nodes.
    pub to_storage: u128,
}

/// Distributes `(base_fee, service_fee)` strictly validating `split` sums to `10_000` bps.
pub fn distribute_fees(
    base_fee: u128,
    service_fee: u128,
    split: ServiceFeeSplit,
) -> Result<FeeDistribution, EconomicsError> {
    split.validate()?;
    let to_folders = service_fee.saturating_mul(split.folders_bps) / 10_000;
    let to_storage = service_fee.saturating_mul(split.storage_bps) / 10_000;
    let to_bonders = service_fee.saturating_sub(to_folders.saturating_add(to_storage));
    Ok(FeeDistribution {
        base_burned: base_fee,
        to_bonders,
        to_folders,
        to_storage,
    })
}

/// Canonical §10 genesis allocation row.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct GenesisAllocation {
    /// Bucket label.
    pub name: &'static str,
    /// Share of total 1B supply (percent, sums to 100).
    pub share_pct: u128,
    /// Total base units (`share_pct%` of `MAX_SUPPLY_UNITS`).
    pub amount_units: u128,
    /// Whether this bucket is allowed to bond/vote before distribution.
    pub can_vote_at_genesis: bool,
    /// Cliff duration in days (`0` if none).
    pub cliff_days: u64,
    /// Linear vest duration in days (`0` if none).
    pub linear_vest_days: u64,
}

/// Returns the exact §10 genesis allocation table (sums to 100% / 1B MOTE).
pub fn genesis_allocations() -> [GenesisAllocation; 5] {
    [
        GenesisAllocation {
            name: "Community (subsidies, bounties, grants)",
            share_pct: 55,
            amount_units: MAX_SUPPLY_UNITS / 100 * 55,
            can_vote_at_genesis: false,
            cliff_days: 0,
            linear_vest_days: 9 * 365,
        },
        GenesisAllocation {
            name: "Protocol insurance reserve",
            share_pct: 15,
            amount_units: MAX_SUPPLY_UNITS / 100 * 15,
            can_vote_at_genesis: false,
            cliff_days: 0,
            linear_vest_days: 0,
        },
        GenesisAllocation {
            name: "Future core contributors",
            share_pct: 15,
            amount_units: MAX_SUPPLY_UNITS / 100 * 15,
            can_vote_at_genesis: false,
            cliff_days: 365,
            linear_vest_days: 4 * 365,
        },
        GenesisAllocation {
            name: "Founder",
            share_pct: 10,
            amount_units: MAX_SUPPLY_UNITS / 100 * 10,
            can_vote_at_genesis: false,
            cliff_days: 365,
            linear_vest_days: 4 * 365,
        },
        GenesisAllocation {
            name: "Genesis MOTE/USDC pool",
            share_pct: 5,
            amount_units: MAX_SUPPLY_UNITS / 100 * 5,
            can_vote_at_genesis: true,
            cliff_days: 0,
            linear_vest_days: 0,
        },
    ]
}

/// Sustainable bonded value `B ≈ F / r` from annual bonder revenue `F` and required return `r` (bps) (§9).
pub fn sustainable_bond_value(annual_bonder_revenue: u128, required_return_bps: u128) -> u128 {
    if required_return_bps == 0 {
        return 0;
    }
    annual_bonder_revenue.saturating_mul(10_000) / required_return_bps
}

/// Marginal bond additions needed by an outsider against honest bond `B` (§9).
pub fn outsider_attack_cost(honest_bond: u128) -> (u128, u128) {
    (honest_bond / 2, honest_bond.saturating_mul(2))
}

/// Re-exported supply constants for convenience.
pub const SUPPLY_CAP_MOTE: u128 = MAX_SUPPLY_MOTE;
/// Base unit factor.
pub const BASE_UNIT: u128 = ONE_MOTE;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn genesis_table_sums_to_100pct_and_1b_mote() {
        let rows = genesis_allocations();
        let pct: u128 = rows.iter().map(|r| r.share_pct).sum();
        let units: u128 = rows.iter().map(|r| r.amount_units).sum();
        assert_eq!(pct, 100);
        assert_eq!(units, MAX_SUPPLY_UNITS);
        assert_eq!(MAX_SUPPLY_MOTE, 1_000_000_000);
        assert!(!rows[1].can_vote_at_genesis);
        assert!(!rows[2].can_vote_at_genesis);
        assert!(!rows[3].can_vote_at_genesis);
    }

    #[test]
    fn fee_split_validates_sum_and_matches_whitepaper_example() {
        let dist = distribute_fees(1_000, 1_000, ServiceFeeSplit::default()).unwrap();
        assert_eq!(dist.base_burned, 1_000);
        assert_eq!(dist.to_bonders + dist.to_folders + dist.to_storage, 1_000);

        let bad_split = ServiceFeeSplit { bonders_bps: 7_000, folders_bps: 2_500, storage_bps: 1_500 };
        assert_eq!(distribute_fees(0, 1_000, bad_split), Err(EconomicsError::InvalidFeeSplit));

        assert_eq!(sustainable_bond_value(100_000_000, 250), 4_000_000_000);
        assert_eq!(outsider_attack_cost(4_000_000_000), (2_000_000_000, 8_000_000_000));
    }
}
