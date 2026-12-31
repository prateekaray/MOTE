//! Stateless batch folding and post-quantum quorum vote aggregation.
//!
//! Folders verify all incoming [`TransitionProof`]s, enforce nullifier uniqueness, collect
//! WOTS+/MSS votes from a 2/3+ weighted quorum, and fold the previous [`BlockProof`] plus
//! the new batch into a single constant-size [`BlockProof`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use mote_kernel::hash::{
    chain_id_hash, domain_hash, merkle_root_of_digests, Digest, Nullifier, DEFAULT_CHAIN_ID,
};
use mote_kernel::pq_sig::{PqError, PqSignature};
use mote_kernel::verifier::{
    committee_root, proposal_sign_message, verify_block_proof, verify_quorum_cert,
    verify_transition_with_context, vote_sign_message, BlockProof, CommitteeMember,
    FoldedQuorumCert, ProofBackend, TimeoutCert, TransitionProof, VerifierError, VerifyContext,
    VotePhase,
};

use crate::stark::{prove_folding_step, ProverError};
use crate::witness::LocalStateStore;

/// Active validator metadata used during post-quantum quorum aggregation.
pub use mote_kernel::verifier::CommitteeMember as ValidatorEntry;

/// A single Folder's post-quantum v3 vote over `(chain_id_hash, height, view, phase)`.
#[derive(Clone, Debug)]
pub struct FolderVote {
    /// Domain-separated hash of the chain ID.
    pub chain_id_hash: Digest,
    /// Voting Folder identifier.
    pub folder_id: Digest,
    /// Height being voted on.
    pub block_height: u64,
    /// View within `block_height`.
    pub view: u64,
    /// Voting phase (`Prepare` or `Commit`).
    pub phase: VotePhase,
    /// Proposed block header hash.
    pub block_hash: Digest,
    /// Post-block global `StateRoot`.
    pub state_root: Digest,
    /// Post-quantum WOTS+/MSS signature over the canonical v3 vote digest.
    pub signature: PqSignature,
}

impl FolderVote {
    /// Canonical v3 message signed by the Folder.
    pub fn sign_message(
        chain_id_hash: &Digest,
        block_height: u64,
        view: u64,
        phase: VotePhase,
        block_hash: &Digest,
        state_root: &Digest,
    ) -> Digest {
        vote_sign_message(chain_id_hash, block_height, view, phase, block_hash, state_root)
    }

    /// Returns the vote's canonical message digest.
    pub fn message(&self) -> Digest {
        Self::sign_message(
            &self.chain_id_hash,
            self.block_height,
            self.view,
            self.phase,
            &self.block_hash,
            &self.state_root,
        )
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
    /// Equivocating vote detected for the same height/view/phase and validator.
    EquivocationDetected(Digest),
    /// Vote did not match the target block header, chain ID, view, phase, or state root.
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
            Self::VoteTargetMismatch => write!(f, "vote header/root/chain/view/phase mismatch"),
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
    committee_root(validators)
}

/// Verifies every individual Folder WOTS+/MSS signature and builds a v3 [`FoldedQuorumCert`]
/// carrying verifiable `vote_sigs`.
#[allow(clippy::too_many_arguments)]
pub fn fold_quorum_cert(
    validators: &[ValidatorEntry],
    votes: &[FolderVote],
    chain_id_hash: &Digest,
    block_height: u64,
    view: u64,
    phase: VotePhase,
    block_hash: Digest,
    state_root: Digest,
) -> Result<FoldedQuorumCert, FolderError> {
    let mut val_map: BTreeMap<Digest, &CommitteeMember> = BTreeMap::new();
    let mut total_weight: u128 = 0;
    for v in validators {
        if val_map.insert(v.id, v).is_some() {
            return Err(FolderError::UnknownValidator(v.id));
        }
        total_weight = total_weight
            .checked_add(v.weight)
            .ok_or(FolderError::StateUpdateFailed)?;
    }

    let mut seen_signers: BTreeMap<Digest, (u64, u64, VotePhase, Digest, Digest)> = BTreeMap::new();
    let mut signer_ids: Vec<Digest> = Vec::new();
    let mut vote_sigs: Vec<(Digest, PqSignature)> = Vec::new();
    let mut sig_commitments: Vec<Digest> = Vec::new();
    let mut signed_weight: u128 = 0;

    for vote in votes {
        let entry = val_map
            .get(&vote.folder_id)
            .ok_or(FolderError::UnknownValidator(vote.folder_id))?;
        if entry.weight == 0 {
            continue;
        }
        let msg = vote.message();
        entry
            .public_key
            .verify(&msg, &vote.signature)
            .map_err(FolderError::InvalidVoteSignature)?;

        if vote.chain_id_hash != *chain_id_hash
            || vote.block_height != block_height
            || vote.view != view
            || vote.phase != phase
            || vote.block_hash != block_hash
            || vote.state_root != state_root
        {
            return Err(FolderError::VoteTargetMismatch);
        }
        if let Some((prev_h, prev_v, prev_p, prev_hash, prev_root)) = seen_signers.get(&vote.folder_id) {
            if *prev_h != vote.block_height
                || *prev_v != vote.view
                || *prev_p != vote.phase
                || *prev_hash != vote.block_hash
                || *prev_root != vote.state_root
            {
                return Err(FolderError::EquivocationDetected(vote.folder_id));
            }
            continue;
        }

        seen_signers.insert(
            vote.folder_id,
            (vote.block_height, vote.view, vote.phase, vote.block_hash, vote.state_root),
        );
        signer_ids.push(vote.folder_id);
        vote_sigs.push((vote.folder_id, vote.signature.clone()));
        sig_commitments.push(vote.signature.commitment(&entry.public_key.key_hash(), &msg));
        signed_weight = signed_weight
            .checked_add(entry.weight)
            .ok_or(FolderError::StateUpdateFailed)?;
    }

    if total_weight == 0
        || mote_kernel::predicate::u256_mul(signed_weight, 3)
            < mote_kernel::predicate::u256_mul(total_weight, 2)
    {
        return Err(FolderError::InsufficientQuorum {
            signed: signed_weight,
            total: total_weight,
        });
    }

    let val_root = validator_set_root(validators);
    let signers_root = merkle_root_of_digests(&signer_ids);
    let sigs_root = merkle_root_of_digests(&sig_commitments);
    let fold_commitment = domain_hash(
        b"MOTE:QC_FOLD:V3",
        &[
            chain_id_hash.as_bytes(),
            &block_height.to_le_bytes(),
            &view.to_le_bytes(),
            &[phase.to_u8()],
            block_hash.as_bytes(),
            state_root.as_bytes(),
            val_root.as_bytes(),
            signers_root.as_bytes(),
            sigs_root.as_bytes(),
            &signed_weight.to_le_bytes(),
            &total_weight.to_le_bytes(),
        ],
    );

    Ok(FoldedQuorumCert {
        chain_id_hash: *chain_id_hash,
        block_height,
        view,
        phase,
        block_hash,
        state_root,
        validator_set_root: val_root,
        signer_ids,
        vote_sigs,
        total_weight,
        signed_weight,
        sigs_merkle_root: sigs_root,
        fold_commitment,
    })
}

/// Folds `prev_block` and a batch of verified [`TransitionProof`]s into a v3 [`BlockProof`]
/// carrying the leader's signed proposal, optional `TimeoutCert`, and `CommitQC`.
#[allow(clippy::too_many_arguments)]
pub fn fold_block_v3<B: ProofBackend, F>(
    chain_id_hash: Digest,
    genesis_root: Digest,
    prev_block: Option<&BlockProof>,
    view: u64,
    proposer_id: Digest,
    justify_qc_digest: Digest,
    justify_tc: Option<TimeoutCert>,
    proposal_signature: PqSignature,
    state_store: &mut LocalStateStore,
    transitions: &[TransitionProof],
    spent_nullifiers: &BTreeSet<Nullifier>,
    ctx: VerifyContext,
    validators: &[ValidatorEntry],
    backend: &B,
    mut sign_commit_votes: F,
) -> Result<BlockProof, FolderError>
where
    F: FnMut(u64, u64, Digest, Digest) -> Vec<FolderVote>,
{
    if let Some(prev) = prev_block {
        if prev.chain_id_hash != chain_id_hash || prev.genesis_root != genesis_root {
            return Err(FolderError::InvalidPrevBlock(
                VerifierError::BlockLinkageInvalid("prev_block chain/genesis mismatch"),
            ));
        }
        verify_quorum_cert(
            &prev.quorum_cert,
            &chain_id_hash,
            prev.height,
            prev.view,
            VotePhase::Commit,
            &prev.header_hash(),
            &prev.state_root,
            validators,
        )
        .map_err(FolderError::InvalidPrevBlock)?;
        if prev.state_root != state_store.state_root() {
            return Err(FolderError::InvalidPrevBlock(
                VerifierError::BlockLinkageInvalid("prev_block state_root != state_store root"),
            ));
        }
    } else if state_store.state_root() != genesis_root {
        return Err(FolderError::InvalidPrevBlock(
            VerifierError::BlockLinkageInvalid("state_store root != genesis_root"),
        ));
    }

    let height = match prev_block {
        None => 0,
        Some(p) => p.height.checked_add(1).ok_or(FolderError::StateUpdateFailed)?,
    };
    let prev_state_root = state_store.state_root();
    let prev_block_proof_hash = prev_block.map_or(Digest::ZERO, BlockProof::proof_hash);
    let prev_total_txs = prev_block.map_or(0, |p| p.total_txs);
    let prev_null_root = prev_block.map_or(
        domain_hash(b"MOTE:NULL_ACC:GENESIS", &[]),
        |p| p.nullifier_accumulator_root,
    );

    let mut working_store = state_store.clone();
    let mut seen_nullifiers = spent_nullifiers.clone();
    let mut tx_hashes = Vec::with_capacity(transitions.len());
    let mut null_hashes = Vec::with_capacity(transitions.len());

    // Verify every transition sequentially against the evolving working StateRoot.
    for tx in transitions {
        let cur_root = working_store.state_root();
        verify_transition_with_context(tx, &cur_root, &seen_nullifiers, ctx, backend).map_err(
            |e| {
                if e == VerifierError::DuplicateNullifier {
                    FolderError::DuplicateNullifier
                } else {
                    FolderError::InvalidTransition(e)
                }
            },
        )?;
        seen_nullifiers.insert(tx.nullifier);
        working_store
            .put_object(tx.leaf_index, tx.next_object.clone())
            .map_err(|_| FolderError::StateUpdateFailed)?;
        tx_hashes.push(tx.tx_hash());
        null_hashes.push(tx.nullifier.digest());
    }

    let next_state_root = working_store.state_root();
    let batch_merkle_root = merkle_root_of_digests(&tx_hashes);
    let batch_null_root = merkle_root_of_digests(&null_hashes);
    let next_null_root = domain_hash(
        b"MOTE:NULL_ACC:STEP",
        &[prev_null_root.as_bytes(), batch_null_root.as_bytes()],
    );
    let block_txs = transitions.len() as u64;
    let total_txs = prev_total_txs
        .checked_add(block_txs)
        .ok_or(FolderError::StateUpdateFailed)?;
    let justify_tc_digest = justify_tc
        .as_ref()
        .map_or(Digest::ZERO, TimeoutCert::digest);

    let header_hash = domain_hash(
        b"MOTE:BLK:V3",
        &[
            chain_id_hash.as_bytes(),
            &height.to_le_bytes(),
            &view.to_le_bytes(),
            proposer_id.as_bytes(),
            justify_qc_digest.as_bytes(),
            justify_tc_digest.as_bytes(),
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

    let votes = sign_commit_votes(height, view, header_hash, next_state_root);
    let quorum_cert = fold_quorum_cert(
        validators,
        &votes,
        &chain_id_hash,
        height,
        view,
        VotePhase::Commit,
        header_hash,
        next_state_root,
    )?;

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
        chain_id_hash,
        height,
        view,
        proposer_id,
        justify_qc_digest,
        justify_tc,
        proposal_signature,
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
    verify_block_proof(
        &block,
        &chain_id_hash,
        &genesis_root,
        expected_prev,
        validators,
        backend,
    )
    .map_err(FolderError::InvalidPrevBlock)?;

    *state_store = working_store;
    Ok(block)
}

/// Convenience helper for computing the v3 proposal digest matching [`fold_block_v3`].
#[allow(clippy::too_many_arguments)]
pub fn compute_proposal_digest(
    chain_id_hash: &Digest,
    height: u64,
    view: u64,
    proposer_id: &Digest,
    prev_state_root: &Digest,
    prev_block_proof_hash: &Digest,
    batch_merkle_root: &Digest,
    next_state_root: &Digest,
    nullifier_root: &Digest,
    justify_qc_digest: &Digest,
    justify_tc_digest: &Digest,
) -> Digest {
    proposal_sign_message(
        chain_id_hash,
        height,
        view,
        proposer_id,
        prev_state_root,
        prev_block_proof_hash,
        batch_merkle_root,
        next_state_root,
        nullifier_root,
        justify_qc_digest,
        justify_tc_digest,
    )
}

/// Convenience wrapper matching `DEFAULT_CHAIN_ID`, `view = 0`, and caller-supplied leader signature.
#[allow(clippy::too_many_arguments)]
pub fn fold_block<B: ProofBackend, F, P>(
    genesis_root: Digest,
    prev_block: Option<&BlockProof>,
    state_store: &mut LocalStateStore,
    transitions: &[TransitionProof],
    validators: &[ValidatorEntry],
    backend: &B,
    mut sign_proposal: P,
    sign_votes: F,
) -> Result<BlockProof, FolderError>
where
    P: FnMut(Digest) -> Result<(Digest, PqSignature), FolderError>,
    F: FnMut(u64, u64, Digest, Digest) -> Vec<FolderVote>,
{
    let ch = chain_id_hash(DEFAULT_CHAIN_ID);
    let height = prev_block.map_or(0, |p| p.height.saturating_add(1));
    let prev_state_root = state_store.state_root();
    let prev_hash = prev_block.map_or(Digest::ZERO, BlockProof::proof_hash);
    let prev_null = prev_block.map_or(
        domain_hash(b"MOTE:NULL_ACC:GENESIS", &[]),
        |p| p.nullifier_accumulator_root,
    );
    let mut work = state_store.clone();
    let mut tx_hashes = Vec::with_capacity(transitions.len());
    let mut null_hashes = Vec::with_capacity(transitions.len());
    for tx in transitions {
        work.put_object(tx.leaf_index, tx.next_object.clone())
            .map_err(|_| FolderError::StateUpdateFailed)?;
        tx_hashes.push(tx.tx_hash());
        null_hashes.push(tx.nullifier.digest());
    }
    let next_root = work.state_root();
    let batch_root = merkle_root_of_digests(&tx_hashes);
    let next_null = domain_hash(
        b"MOTE:NULL_ACC:STEP",
        &[prev_null.as_bytes(), merkle_root_of_digests(&null_hashes).as_bytes()],
    );
    let leader_id = mote_kernel::verifier::leader_for_height_view(height, 0, validators)
        .ok_or(FolderError::UnknownValidator(Digest::ZERO))?;
    let prop_msg = proposal_sign_message(
        &ch,
        height,
        0,
        &leader_id,
        &prev_state_root,
        &prev_hash,
        &batch_root,
        &next_root,
        &next_null,
        &Digest::ZERO,
        &Digest::ZERO,
    );
    let (proposer_id, proposal_sig) = sign_proposal(prop_msg)?;
    fold_block_v3(
        ch,
        genesis_root,
        prev_block,
        0,
        proposer_id,
        Digest::ZERO,
        None,
        proposal_sig,
        state_store,
        transitions,
        &BTreeSet::new(),
        VerifyContext::default(),
        validators,
        backend,
        sign_votes,
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::stark::HashStarkBackend;
    use mote_kernel::hash::OwnershipMode;
    use mote_kernel::hash::StateObject;
    use mote_kernel::pq_sig::PqKeypair;
    use mote_kernel::predicate::{InvariantId, TokenState, TransitionPayload};

    #[test]
    fn duplicate_validator_entries_do_not_inflate_total_weight() {
        let mut kp1 = PqKeypair::from_seed([0x11u8; 32], 2).unwrap();
        let kp2 = PqKeypair::from_seed([0x22u8; 32], 2).unwrap();
        let id1 = domain_hash(b"V", &[b"1"]);
        let id2 = domain_hash(b"V", &[b"2"]);
        let ch = chain_id_hash(DEFAULT_CHAIN_ID);
        let bh = domain_hash(b"BH", &[b"1"]);
        let sr = domain_hash(b"SR", &[b"1"]);
        let msg = FolderVote::sign_message(&ch, 0, 0, VotePhase::Commit, &bh, &sr);
        let vote1 = FolderVote {
            chain_id_hash: ch,
            folder_id: id1,
            block_height: 0,
            view: 0,
            phase: VotePhase::Commit,
            block_hash: bh,
            state_root: sr,
            signature: kp1.sign(&msg).unwrap(),
        };
        let validators = vec![
            ValidatorEntry {
                id: id1,
                public_key: kp1.public_key(),
                weight: 50,
            },
            ValidatorEntry {
                id: id1,
                public_key: kp1.public_key(),
                weight: 50,
            },
            ValidatorEntry {
                id: id2,
                public_key: kp2.public_key(),
                weight: 50,
            },
        ];
        assert!(matches!(
            fold_quorum_cert(&validators, &[vote1], &ch, 0, 0, VotePhase::Commit, bh, sr),
            Err(FolderError::UnknownValidator(dup_id)) if dup_id == id1
        ));
    }

    #[test]
    fn fold_block_leaves_state_store_unchanged_on_failure() {
        let mut store = LocalStateStore::new_default().unwrap();
        let mut user_kp = PqKeypair::from_seed([0x33u8; 32], 2).unwrap();
        let state = TokenState {
            balance_a: 100,
            balance_b: 0,
            total_supply: 100,
        };
        let obj = StateObject {
            id: domain_hash(b"OBJ", &[b"1"]),
            owner: user_kp.key_hash(),
            counterparty: None,
            invariant_id: InvariantId::TokenConservation.as_u32(),
            ownership: OwnershipMode::Owned,
            version: 0,
            payload: state.encode(),
        };
        let genesis_root = store.put_object(0, obj.clone()).unwrap();
        let next_state = TokenState {
            balance_a: 80,
            balance_b: 20,
            total_supply: 100,
        };
        let next_obj = StateObject {
            version: 1,
            payload: next_state.encode(),
            ..obj.clone()
        };
        let witness = store.build_witness(0).unwrap();
        let null = mote_kernel::hash::Nullifier::derive_for_object(&obj);
        let ch = chain_id_hash(DEFAULT_CHAIN_ID);
        let msg = TransitionProof::sign_message(
            &ch,
            InvariantId::TokenConservation,
            OwnershipMode::Owned,
            &obj.id,
            &obj.commitment(),
            &next_obj.commitment(),
            &null,
            10,
        );
        let sig = user_kp.sign(&msg).unwrap();
        let tx = crate::stark::prove_transition(
            &witness,
            next_obj,
            TransitionPayload::Token {
                prior: state,
                next: next_state,
                fee_burned: 0,
            },
            OwnershipMode::Owned,
            10,
            &user_kp.public_key(),
            &sig,
        )
        .unwrap();

        let mut kp_v = PqKeypair::from_seed([0x44u8; 32], 2).unwrap();
        let vid = domain_hash(b"V", &[b"1"]);
        let vals = vec![ValidatorEntry {
            id: vid,
            public_key: kp_v.public_key(),
            weight: 100,
        }];
        let res = fold_block(
            genesis_root,
            None,
            &mut store,
            &[tx],
            &vals,
            &HashStarkBackend,
            |p_msg| Ok((vid, kp_v.sign(&p_msg).unwrap())),
            |_, _, _, _| vec![], // Forces InsufficientQuorum after tx application on working_store.
        );
        assert!(res.is_err());
        assert_eq!(store.state_root(), genesis_root);
    }
}
