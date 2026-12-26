//! Stateless batch folding and post-quantum quorum vote aggregation.
//!
//! Folders verify all incoming [`TransitionProof`]s, enforce nullifier uniqueness, collect
//! WOTS+/MSS votes from a 2/3+ weighted quorum, and fold the previous [`BlockProof`] plus
//! the new batch into a single constant-size [`BlockProof`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use mote_kernel::hash::{domain_hash, merkle_root_of_digests, Digest};
use mote_kernel::pq_sig::{PqError, PqPublicKey, PqSignature};
use mote_kernel::verifier::{
    verify_block_proof, verify_transition, BlockProof, FoldedQuorumCert, ProofBackend,
    TransitionProof, VerifierError,
};

use crate::stark::{prove_folding_step, ProverError};
use crate::witness::LocalStateStore;

/// Active validator metadata used during post-quantum quorum aggregation.
#[derive(Clone, Debug)]
pub struct ValidatorEntry {
    /// Stable Folder identifier.
    pub id: Digest,
    /// Post-quantum Merkle Signature Scheme public key.
    pub public_key: PqPublicKey,
    /// Sybil-neutral consensus weight `W_i = min(B_i, kappa * F_i)`.
    pub weight: u128,
}

impl ValidatorEntry {
    /// Canonical digest commitment for the validator set Merkle tree.
    pub fn commitment(&self) -> Digest {
        domain_hash(
            b"MOTE:VAL:V1",
            &[
                self.id.as_bytes(),
                self.public_key.key_hash().as_bytes(),
                &self.weight.to_le_bytes(),
            ],
        )
    }
}

/// A single Folder's post-quantum vote over a proposed block header.
#[derive(Clone, Debug)]
pub struct FolderVote {
    /// Voting Folder identifier.
    pub folder_id: Digest,
    /// Height being voted on.
    pub block_height: u64,
    /// Proposed block header hash.
    pub block_hash: Digest,
    /// Post-block global `StateRoot`.
    pub state_root: Digest,
    /// Post-quantum WOTS+/MSS signature over the canonical vote digest.
    pub signature: PqSignature,
}

impl FolderVote {
    /// Canonical message signed by the Folder.
    pub fn sign_message(block_height: u64, block_hash: &Digest, state_root: &Digest) -> Digest {
        domain_hash(
            b"MOTE:VOTE:V1",
            &[
                &block_height.to_le_bytes(),
                block_hash.as_bytes(),
                state_root.as_bytes(),
            ],
        )
    }

    /// Returns the vote's canonical message digest.
    pub fn message(&self) -> Digest {
        Self::sign_message(self.block_height, &self.block_hash, &self.state_root)
    }
}

/// Errors produced by batch folding or PQ vote aggregation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FolderError {
    /// A transition proof failed verification.
    InvalidTransition(VerifierError),
    /// Previous block proof failed verification.
    InvalidPrevBlock(VerifierError),
    /// Duplicate nullifier detected in the batch.
    DuplicateNullifier,
    /// Unknown validator submitted a vote.
    UnknownValidator(Digest),
    /// Validator vote failed post-quantum signature verification.
    InvalidVoteSignature(PqError),
    /// Equivocating vote detected for the same height and validator.
    EquivocationDetected(Digest),
    /// Vote did not match the target block header or state root.
    VoteTargetMismatch,
    /// Aggregated weight did not reach 2/3 supermajority.
    InsufficientQuorum {
        /// Total weight of valid distinct votes.
        signed: u128,
        /// Total active validator weight.
        total: u128,
    },
    /// Underlying STARK proving failed.
    Prover(ProverError),
    /// State store update failed.
    StateUpdateFailed,
}

impl fmt::Display for FolderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTransition(e) => write!(f, "transition verification failed: {e}"),
            Self::InvalidPrevBlock(e) => write!(f, "previous block verification failed: {e}"),
            Self::DuplicateNullifier => write!(f, "duplicate nullifier in block batch"),
            Self::UnknownValidator(id) => write!(f, "unknown validator {id}"),
            Self::InvalidVoteSignature(e) => write!(f, "invalid PQ vote signature: {e}"),
            Self::EquivocationDetected(id) => write!(f, "equivocation detected for Folder {id}"),
            Self::VoteTargetMismatch => write!(f, "vote header/root mismatch"),
            Self::InsufficientQuorum { signed, total } => {
                write!(f, "insufficient quorum weight: {signed}/{total} (< 2/3)")
            }
            Self::Prover(e) => write!(f, "folding prover failed: {e}"),
            Self::StateUpdateFailed => write!(f, "failed updating state accumulator"),
        }
    }
}

impl std::error::Error for FolderError {}

impl From<ProverError> for FolderError {
    fn from(value: ProverError) -> Self {
        Self::Prover(value)
    }
}

/// Computes the Merkle root over the active validator set.
pub fn validator_set_root(validators: &[ValidatorEntry]) -> Digest {
    let leaves: Vec<Digest> = validators.iter().map(ValidatorEntry::commitment).collect();
    merkle_root_of_digests(&leaves)
}

/// Verifies every individual Folder WOTS+/MSS signature and compresses them into a compact
/// constant-size [`FoldedQuorumCert`].
pub fn fold_quorum_cert(
    validators: &[ValidatorEntry],
    votes: &[FolderVote],
    block_height: u64,
    block_hash: Digest,
    state_root: Digest,
) -> Result<FoldedQuorumCert, FolderError> {
    let mut val_map: BTreeMap<Digest, &ValidatorEntry> = BTreeMap::new();
    let mut total_weight: u128 = 0;
    for v in validators {
        val_map.insert(v.id, v);
        total_weight = total_weight.saturating_add(v.weight);
    }

    let mut seen_signers: BTreeMap<Digest, Digest> = BTreeMap::new();
    let mut signer_ids: Vec<Digest> = Vec::new();
    let mut sig_commitments: Vec<Digest> = Vec::new();
    let mut signed_weight: u128 = 0;

    for vote in votes {
        let entry = val_map
            .get(&vote.folder_id)
            .ok_or(FolderError::UnknownValidator(vote.folder_id))?;
        let msg = vote.message();
        entry
            .public_key
            .verify(&msg, &vote.signature)
            .map_err(FolderError::InvalidVoteSignature)?;

        if let Some(prev_hash) = seen_signers.get(&vote.folder_id) {
            if *prev_hash != vote.block_hash {
                return Err(FolderError::EquivocationDetected(vote.folder_id));
            }
            continue;
        }
        if vote.block_height != block_height
            || vote.block_hash != block_hash
            || vote.state_root != state_root
        {
            return Err(FolderError::VoteTargetMismatch);
        }

        seen_signers.insert(vote.folder_id, vote.block_hash);
        signer_ids.push(vote.folder_id);
        sig_commitments.push(vote.signature.commitment(&entry.public_key.key_hash(), &msg));
        signed_weight = signed_weight.saturating_add(entry.weight);
    }

    if total_weight == 0 || signed_weight.saturating_mul(3) < total_weight.saturating_mul(2) {
        return Err(FolderError::InsufficientQuorum {
            signed: signed_weight,
            total: total_weight,
        });
    }

    let val_root = validator_set_root(validators);
    let sigs_root = merkle_root_of_digests(&sig_commitments);
    let fold_commitment = domain_hash(
        b"MOTE:QC_FOLD:V1",
        &[
            &block_height.to_le_bytes(),
            block_hash.as_bytes(),
            state_root.as_bytes(),
            val_root.as_bytes(),
            sigs_root.as_bytes(),
            &signed_weight.to_le_bytes(),
            &total_weight.to_le_bytes(),
        ],
    );

    Ok(FoldedQuorumCert {
        block_height,
        block_hash,
        state_root,
        validator_set_root: val_root,
        signer_ids,
        total_weight,
        signed_weight,
        sigs_merkle_root: sigs_root,
        fold_commitment,
    })
}

/// Folds `prev_block` and a batch of verified [`TransitionProof`]s into a new constant-size
/// [`BlockProof`], updating `state_store` as transitions are applied.
#[allow(clippy::too_many_arguments)]
pub fn fold_block<B: ProofBackend, F>(
    genesis_root: Digest,
    prev_block: Option<&BlockProof>,
    state_store: &mut LocalStateStore,
    transitions: &[TransitionProof],
    validators: &[ValidatorEntry],
    backend: &B,
    mut sign_votes: F,
) -> Result<BlockProof, FolderError>
where
    F: FnMut(u64, Digest, Digest) -> Vec<FolderVote>,
{
    if let Some(prev) = prev_block {
        verify_block_proof(prev, &genesis_root, None, backend)
            .map_err(FolderError::InvalidPrevBlock)?;
    }

    let height = prev_block.map_or(0, |p| p.height + 1);
    let prev_state_root = state_store.state_root();
    let prev_block_proof_hash = prev_block.map_or(Digest::ZERO, BlockProof::proof_hash);
    let prev_total_txs = prev_block.map_or(0, |p| p.total_txs);
    let prev_null_root = prev_block.map_or(
        domain_hash(b"MOTE:NULL_ACC:GENESIS", &[]),
        |p| p.nullifier_accumulator_root,
    );

    let mut seen_nullifiers = BTreeSet::new();
    let mut tx_hashes = Vec::with_capacity(transitions.len());
    let mut null_hashes = Vec::with_capacity(transitions.len());

    // Verify every transition sequentially against the evolving StateRoot.
    for tx in transitions {
        if !seen_nullifiers.insert(tx.nullifier) {
            return Err(FolderError::DuplicateNullifier);
        }
        let cur_root = state_store.state_root();
        verify_transition(tx, &cur_root, backend).map_err(FolderError::InvalidTransition)?;
        state_store
            .apply_commitment(tx.leaf_index, tx.next_commitment)
            .map_err(|_| FolderError::StateUpdateFailed)?;
        tx_hashes.push(tx.tx_hash());
        null_hashes.push(tx.nullifier.digest());
    }

    let next_state_root = state_store.state_root();
    let batch_merkle_root = merkle_root_of_digests(&tx_hashes);
    let batch_null_root = merkle_root_of_digests(&null_hashes);
    let next_null_root = domain_hash(
        b"MOTE:NULL_ACC:STEP",
        &[prev_null_root.as_bytes(), batch_null_root.as_bytes()],
    );
    let block_txs = transitions.len() as u64;
    let total_txs = prev_total_txs + block_txs;

    let header_hash = domain_hash(
        b"MOTE:BLK:V1",
        &[
            &height.to_le_bytes(),
            genesis_root.as_bytes(),
            prev_state_root.as_bytes(),
            next_state_root.as_bytes(),
            prev_block_proof_hash.as_bytes(),
            batch_merkle_root.as_bytes(),
            &block_txs.to_le_bytes(),
            &total_txs.to_le_bytes(),
            next_null_root.as_bytes(),
        ],
    );

    let votes = sign_votes(height, header_hash, next_state_root);
    let quorum_cert = fold_quorum_cert(validators, &votes, height, header_hash, next_state_root)?;

    let folding_proof = prove_folding_step(
        height,
        prev_state_root,
        next_state_root,
        prev_block_proof_hash,
        batch_merkle_root,
        quorum_cert.digest(),
        block_txs,
        total_txs,
    )?;

    let block = BlockProof {
        height,
        genesis_root,
        prev_state_root,
        state_root: next_state_root,
        prev_block_proof_hash,
        batch_merkle_root,
        block_txs,
        total_txs,
        nullifier_accumulator_root: next_null_root,
        quorum_cert,
        folding_proof,
    };

    let expected_prev = prev_block.map(|p| (p.height, &p.state_root, &prev_block_proof_hash));
    verify_block_proof(&block, &genesis_root, expected_prev, backend)
        .map_err(FolderError::InvalidPrevBlock)?;

    Ok(block)
}
