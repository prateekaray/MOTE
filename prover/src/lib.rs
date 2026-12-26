//! Client-side proving, local witness storage, and stateless block folding for Mote.
//!
//! - [`witness`]: Local client/agent object store and Merkle witness management.
//! - [`stark`]: Self-contained Goldilocks DEEP-ALI STARK/FRI prover (`HashStarkBackend`).
//! - [`folder`]: Batch folding of transitions and post-quantum vote aggregation into `BlockProof`.

pub mod folder;
pub mod stark;
pub mod witness;

pub use folder::{fold_block, fold_quorum_cert, FolderError, FolderVote, ValidatorEntry};
pub use stark::{prove_folding_step, prove_transition, HashStarkBackend, ProverError};
pub use witness::{LocalStateStore, WitnessBundle, WitnessError};
