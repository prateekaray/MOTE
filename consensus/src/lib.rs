//! Proof-of-Folding (PoF) consensus engine for the Mote protocol.
//!
//! - [`causal`]: 1-round consensusless fast-path for owned and bilateral objects.
//! - [`weights`]: Sybil-neutral consensus weighting `W_i = min(B_i, kappa * F_i)`, 70/20/10 fee split,
//!   and deterministic 90-day exponential fee-burn decay.
//! - [`slashing`]: Automated Equivocation, Censorship (Omission Fraud Proof), and Liveness slashing.
//! - [`finality`]: 1-round post-quantum quorum certificate finality engine.

pub mod causal;
pub mod finality;
pub mod slashing;
pub mod weights;

pub use causal::{CausalError, CausalFastPath, CausalReceipt, CausalTransfer};
pub use finality::{FinalityEngine, FinalityError, FinalityOutcome, FolderRecord};
pub use slashing::{
    apply_censorship_slash, apply_equivocation_slash, apply_liveness_fault,
    verify_omission_fraud_proof, EquivocationEvidence, GossipWitness, IncludedTxRecord,
    OmissionFraudProof, SlashError, SlashReport, PPM_DENOM,
};
pub use weights::{
    compute_fee_split, compute_weight, decay_burned_fees, FeeSplit, FolderState,
    DEFAULT_KAPPA, DAILY_DECAY_NUM, DECAY_DENOM,
};
