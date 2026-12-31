//! Minimal post-quantum verifier kernel for the Mote protocol.
//!
//! Contains zero unsafe code and zero external dependencies:
//! - [`hash`]: Pure-Rust BLAKE3, domain-separated digests, nullifiers, and sparse Merkle accumulator.
//! - [`pq_sig`]: Post-quantum WOTS+ one-time signatures wrapped in a Merkle Signature Scheme (MSS).
//! - [`predicate`]: Deterministic algebraic invariant predicates mirroring the Lean 4 specs.
//! - [`verifier`]: Goldilocks prime field, Fiat-Shamir transcript, STARK/FRI verifier, and block proof types.
//! - [`codec`]: Canonical bounds-checked binary codec for wire and storage framing.

pub mod codec;
pub mod hash;
pub mod pq_sig;
pub mod predicate;
pub mod verifier;

pub use codec::{CodecError, Decoder, Encoder};
pub use hash::{ct_eq, Digest, MerkleProof, MerkleTree, Nullifier, OwnershipMode, StateObject};
pub use pq_sig::{PqError, PqKeypair, PqPublicKey, PqSignature, WOTS_CHAINS};
pub use predicate::{
    AmmPoolState, InvariantId, LpBondAction, LpBondState, PredicateError, TokenState,
    TransitionPayload, COOLDOWN_EPOCHS,
};
pub use verifier::{
    committee_root, verify_block_proof, verify_quorum_cert, verify_transition,
    verify_transition_with_context, vote_sign_message, BlockProof, CommitteeMember,
    FoldedQuorumCert, Fp, ProofBackend, StarkProof, StarkPublicInputs, StarkVerifierBackend,
    TransitionProof, VerifierError, VerifyContext,
};
