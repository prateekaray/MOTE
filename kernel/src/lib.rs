//! **Mote v0.3 Minimal Validity Kernel** (`mote-kernel`).
//!
//! Zero external dependencies, `#![forbid(unsafe_code)]`, hash-based cryptography only:
//! - [`hash`]: Pure-Rust BLAKE3 (`Digest`, domain separation, Merkle accumulator).
//! - [`slh_dsa`]: Stateless FIPS 205-inspired hash-based signatures (reduced research params).
//! - [`invariant`]: Immutable Lean-source-bound invariants (`PoolInvariant` §3, `Token`, `Vesting`, `Bond`).
//! - [`object`]: `VersionedObject`, atomic multi-object `Transition`, and the 5 kernel validity checks (§2).
//! - [`proof`]: Modular `ProofBackend`, `FinalityCert`, `ChainProof`, and `TrustedCheckpoint` light-client check (§4).

pub mod hash;
pub mod invariant;
pub mod object;
pub mod proof;
pub mod slh_dsa;
