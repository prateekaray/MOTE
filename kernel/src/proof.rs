//! Proof abstraction, chain proofs, finality certificates, and light-client verification (§4).
//!
//! # Security Disclaimer
//! [`ResearchHashProof`] is a **non-production, non-zero-knowledge** hash commitment
//! placeholder behind the modular [`ProofBackend`] trait. It binds witness digests
//! and public inputs via BLAKE3/Fiat-Shamir so architecture, folding interfaces, and
//! light-client checkpoint checks can be exercised end-to-end with zero external
//! crates. It does **not** achieve cryptographic soundness or zero knowledge.
//! Production parameters must use proven Reed-Solomon bounds without relying on
//! "up-to-capacity" conjectures disproved in 2025 (Crites & Stewart, ePrint 2025/2046).

use crate::hash::{domain_hash, Digest};
use crate::slh_dsa::{verify_slh, SlhPublicKey, SlhSignature};

/// Modular proof backend trait using an associated `Proof` type so a production
/// hash-based STARK/FRI prover can replace [`ResearchHashProof`] cleanly.
pub trait ProofBackend {
    /// Concrete proof representation verified by this backend.
    type Proof;

    /// Verifies a transition or folded chain proof envelope against its public statement digest.
    fn verify_proof(&self, statement: &Digest, proof: &Self::Proof) -> Result<(), ProofError>;
}

/// Errors produced during proof or light-client verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofError {
    /// Proof commitment or Fiat-Shamir binding check failed.
    InvalidProof,
    /// Block header chain link (height or parent root) mismatch.
    InvalidChainLink,
    /// Finality certificate lacks `> 2/3` valid bonded weight from the committed committee.
    InsufficientQuorum,
    /// Finality certificate contained duplicate, unknown, or invalid validator vote.
    InvalidVote(Digest),
    /// Checkpoint is too stale to guard against long-range forgery (§4).
    StaleCheckpoint,
}

impl core::fmt::Display for ProofError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidProof => write!(f, "invalid proof envelope"),
            Self::InvalidChainLink => write!(f, "invalid block height or parent link"),
            Self::InsufficientQuorum => write!(f, "certificate lacks >2/3 bonded weight"),
            Self::InvalidVote(id) => write!(f, "invalid vote from validator {id}"),
            Self::StaleCheckpoint => write!(f, "trusted checkpoint is stale (long-range guard)"),
        }
    }
}

impl std::error::Error for ProofError {}

/// Non-production hash-commitment proof envelope keeping private signatures out of block bodies.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ResearchHashProof {
    /// Digest over private witness data (e.g., SLH-DSA signatures).
    pub witness_commitment: Digest,
    /// Public statement digest bound to `tx_id` or folded block transition.
    pub statement: Digest,
    /// Fiat-Shamir challenge binding `witness_commitment` and `statement`.
    pub challenge: Digest,
    /// Response digest authenticating the statement commitment.
    pub response: Digest,
}

impl ResearchHashProof {
    /// Produces a deterministic hash-bound placeholder proof envelope (NOT ZK/STARK-sound).
    pub fn prove_placeholder(statement: Digest, witness_commitment: Digest) -> Self {
        let challenge = domain_hash(
            b"MOTE:V3:RESEARCH_FS",
            &[statement.as_bytes(), witness_commitment.as_bytes()],
        );
        let response = domain_hash(
            b"MOTE:V3:RESEARCH_RESP",
            &[challenge.as_bytes(), statement.as_bytes(), witness_commitment.as_bytes()],
        );
        Self {
            witness_commitment,
            statement,
            challenge,
            response,
        }
    }

    /// Serialized byte length (`4 * 32 = 128` bytes).
    pub const fn byte_len(&self) -> usize {
        128
    }
}

/// Placeholder [`ProofBackend`] checking hash-commitment consistency only.
#[derive(Clone, Copy, Default, Debug)]
pub struct ResearchHashBackend;

impl ProofBackend for ResearchHashBackend {
    type Proof = ResearchHashProof;

    fn verify_proof(&self, statement: &Digest, proof: &Self::Proof) -> Result<(), ProofError> {
        if &proof.statement != statement {
            return Err(ProofError::InvalidProof);
        }
        let expected_ch = domain_hash(
            b"MOTE:V3:RESEARCH_FS",
            &[statement.as_bytes(), proof.witness_commitment.as_bytes()],
        );
        if proof.challenge != expected_ch {
            return Err(ProofError::InvalidProof);
        }
        let expected_resp = domain_hash(
            b"MOTE:V3:RESEARCH_RESP",
            &[expected_ch.as_bytes(), statement.as_bytes(), proof.witness_commitment.as_bytes()],
        );
        if proof.response != expected_resp {
            return Err(ProofError::InvalidProof);
        }
        Ok(())
    }
}

/// Validator entry committed inside a checkpoint / epoch committee snapshot.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CommitteeMember {
    /// Validator ID (`public_key.key_hash()`).
    pub id: Digest,
    /// Stateless SLH-DSA public key.
    pub public_key: SlhPublicKey,
    /// Effective voting weight from slashable bonds (fees add ZERO weight, §7.1 & §8).
    pub weight: u128,
}

/// Sums committee weights safely without overflowing `u128`.
pub fn checked_total_weight(committee: &[CommitteeMember]) -> Option<u128> {
    committee.iter().try_fold(0u128, |acc, m| acc.checked_add(m.weight))
}

/// Canonical order-independent root digest over a committee snapshot (sorted by `id`).
pub fn committee_root(committee: &[CommitteeMember]) -> Digest {
    let mut sorted: Vec<&CommitteeMember> = committee.iter().collect();
    sorted.sort_by_key(|m| m.id);
    let mut parts: Vec<Vec<u8>> = Vec::with_capacity(sorted.len());
    for m in sorted {
        let mut buf = Vec::with_capacity(80);
        buf.extend_from_slice(m.id.as_bytes());
        buf.extend_from_slice(&m.public_key.to_bytes());
        buf.extend_from_slice(&m.weight.to_be_bytes());
        parts.push(buf);
    }
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    domain_hash(b"MOTE:V3:COMMITTEE", &refs)
}

/// Vote phase in the two-round leader-based BFT protocol (§6).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum BftPhase {
    /// First quorum (>2/3 bonded weight notarizes the block after DAS sampling).
    Notarize = 1,
    /// Second quorum (>2/3 bonded weight finalizes the notarized block).
    Finalize = 2,
}

/// Canonical signing message for a BFT vote bound to `chain_id_hash`, height, view, phase, and block hash.
pub fn bft_vote_message(
    chain_id_hash: &Digest,
    height: u64,
    view: u64,
    phase: BftPhase,
    block_hash: &Digest,
    state_root: &Digest,
) -> Digest {
    let h = height.to_le_bytes();
    let v = view.to_le_bytes();
    let p = [phase as u8];
    domain_hash(
        b"MOTE:V3:BFT_VOTE",
        &[
            chain_id_hash.as_bytes(),
            &h,
            &v,
            &p,
            block_hash.as_bytes(),
            state_root.as_bytes(),
        ],
    )
}

/// Compressed/aggregated finality certificate over a `> 2/3` quorum of stateless votes (§6).
#[derive(Clone, Debug)]
pub struct FinalityCert {
    /// Chain ID digest.
    pub chain_id_hash: Digest,
    /// Block height certified.
    pub height: u64,
    /// BFT view certified.
    pub view: u64,
    /// Phase (`Notarize` or `Finalize`).
    pub phase: BftPhase,
    /// Block header digest certified.
    pub block_hash: Digest,
    /// Post-block state root.
    pub state_root: Digest,
    /// Committee root against which weights and keys are verified.
    pub committee_root: Digest,
    /// Individual validator votes compressed into this certificate.
    pub votes: Vec<(Digest, SlhSignature)>,
    /// Declared total committee weight (re-derived and checked on verify).
    pub total_weight: u128,
    /// Declared signed weight (re-derived and checked on verify).
    pub signed_weight: u128,
}

impl FinalityCert {
    /// Verifies that every vote belongs to the committed committee, has a valid SLH-DSA signature,
    /// has no duplicates, and achieves strict `> 2/3` of total bonded weight.
    pub fn verify(
        &self,
        expected_chain_id: &Digest,
        expected_phase: BftPhase,
        committee: &[CommitteeMember],
    ) -> Result<(), ProofError> {
        if &self.chain_id_hash != expected_chain_id || self.phase != expected_phase {
            return Err(ProofError::InsufficientQuorum);
        }
        let actual_root = committee_root(committee);
        if self.committee_root != actual_root {
            return Err(ProofError::InsufficientQuorum);
        }
        let actual_total =
            checked_total_weight(committee).ok_or(ProofError::InsufficientQuorum)?;
        if actual_total == 0 || actual_total != self.total_weight {
            return Err(ProofError::InsufficientQuorum);
        }
        let msg = bft_vote_message(
            expected_chain_id,
            self.height,
            self.view,
            expected_phase,
            &self.block_hash,
            &self.state_root,
        );
        let mut seen = std::collections::BTreeSet::new();
        let mut signed: u128 = 0;
        for (vid, sig) in &self.votes {
            if !seen.insert(*vid) {
                return Err(ProofError::InvalidVote(*vid));
            }
            let member = committee
                .iter()
                .find(|m| m.id == *vid && m.weight > 0)
                .ok_or(ProofError::InvalidVote(*vid))?;
            verify_slh(&member.public_key, msg.as_bytes(), sig)
                .map_err(|_| ProofError::InvalidVote(*vid))?;
            signed = signed
                .checked_add(member.weight)
                .ok_or(ProofError::InsufficientQuorum)?;
        }
        if signed != self.signed_weight {
            return Err(ProofError::InsufficientQuorum);
        }
        if !gt_two_thirds(signed, actual_total) {
            return Err(ProofError::InsufficientQuorum);
        }
        Ok(())
    }
}

/// Returns `signed * 3 > total * 2` without overflowing `u128`.
pub fn gt_two_thirds(signed: u128, total: u128) -> bool {
    if total == 0 {
        return false;
    }
    let q = total / 3;
    let r = total % 3;
    let threshold = q.saturating_mul(2).saturating_add((r * 2) / 3);
    signed > threshold
}

/// Compact recursive-style chain proof envelope pairing state transition validity with header metadata.
#[derive(Clone, Debug)]
pub struct ChainProof<P = ResearchHashProof> {
    /// Genesis state root.
    pub genesis_root: Digest,
    /// Block height (`0` for first block after genesis).
    pub height: u64,
    /// Protocol epoch containing `height`.
    pub epoch: u64,
    /// Parent state root.
    pub prev_state_root: Digest,
    /// Resulting state root.
    pub state_root: Digest,
    /// Erasure-coded DA commitment over block state changes (§5).
    pub da_root: Digest,
    /// Checkpoint root over fast-path certificates included in this block (§6).
    pub fast_path_root: Digest,
    /// Inclusion-list root honored by this block (§7.4).
    pub inclusion_list_root: Digest,
    /// Proof envelope verified by [`ProofBackend`].
    pub proof: P,
}

impl<P> ChainProof<P> {
    /// Canonical header digest signed by validators in BFT.
    pub fn header_hash(&self) -> Digest {
        let h = self.height.to_le_bytes();
        let e = self.epoch.to_le_bytes();
        domain_hash(
            b"MOTE:V3:BLOCK_HDR",
            &[
                self.genesis_root.as_bytes(),
                &h,
                &e,
                self.prev_state_root.as_bytes(),
                self.state_root.as_bytes(),
                self.da_root.as_bytes(),
                self.fast_path_root.as_bytes(),
                self.inclusion_list_root.as_bytes(),
            ],
        )
    }

    /// Public statement digest verified by [`ProofBackend`].
    pub fn statement_digest(&self) -> Digest {
        domain_hash(b"MOTE:V3:CHAIN_STMT", &[self.header_hash().as_bytes()])
    }
}

/// Recent trusted validator-set checkpoint protecting light clients against long-range forgery (§4).
#[derive(Clone, Debug)]
pub struct TrustedCheckpoint {
    /// Epoch of the checkpointed validator set.
    pub epoch: u64,
    /// Committed active validator set.
    pub committee: Vec<CommitteeMember>,
    /// Maximum epoch distance accepted past this checkpoint before requiring refresh.
    pub max_epoch_age: u64,
}

/// Light-client verification (§4): a valid chain proof alone does NOT establish canonicality;
/// the client MUST also verify a `Finalize` certificate against a recent trusted checkpoint.
pub fn verify_light_client<B: ProofBackend>(
    chain_id_hash: &Digest,
    chain_proof: &ChainProof<B::Proof>,
    finalize_cert: &FinalityCert,
    checkpoint: &TrustedCheckpoint,
    backend: &B,
) -> Result<(), ProofError> {
    if chain_proof.epoch < checkpoint.epoch
        || chain_proof.epoch > checkpoint.epoch.saturating_add(checkpoint.max_epoch_age)
    {
        return Err(ProofError::StaleCheckpoint);
    }
    let stmt = chain_proof.statement_digest();
    backend.verify_proof(&stmt, &chain_proof.proof)?;
    let hdr = chain_proof.header_hash();
    if finalize_cert.height != chain_proof.height
        || finalize_cert.block_hash != hdr
        || finalize_cert.state_root != chain_proof.state_root
    {
        return Err(ProofError::InvalidChainLink);
    }
    finalize_cert.verify(chain_id_hash, BftPhase::Finalize, &checkpoint.committee)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::hash::chain_id_hash;
    use crate::slh_dsa::SlhKeypair;

    #[test]
    fn committee_root_is_order_independent_and_overflow_checked() {
        let kps: Vec<SlhKeypair> = (0..3).map(|i| SlhKeypair::from_seed([i + 10; 32])).collect();
        let c1: Vec<CommitteeMember> = kps
            .iter()
            .map(|kp| CommitteeMember { id: kp.key_hash(), public_key: kp.public_key(), weight: 100 })
            .collect();
        let mut c2 = c1.clone();
        c2.reverse();
        assert_eq!(committee_root(&c1), committee_root(&c2));

        let ov = vec![
            CommitteeMember { weight: u128::MAX, ..c1[0] },
            CommitteeMember { weight: 1, ..c1[1] },
        ];
        assert_eq!(checked_total_weight(&ov), None);
    }

    #[test]
    fn light_client_requires_both_valid_proof_finality_cert_and_recent_checkpoint() {
        let cid = chain_id_hash("mote-v0.3-devnet");
        let kps: Vec<SlhKeypair> = (0..3).map(|i| SlhKeypair::from_seed([i + 10; 32])).collect();
        let committee: Vec<CommitteeMember> = kps
            .iter()
            .map(|kp| CommitteeMember { id: kp.key_hash(), public_key: kp.public_key(), weight: 100 })
            .collect();
        let mut cp = ChainProof {
            genesis_root: Digest::ZERO,
            height: 1,
            epoch: 2,
            prev_state_root: Digest::ZERO,
            state_root: domain_hash(b"STATE", &[b"1"]),
            da_root: domain_hash(b"DA", &[b"1"]),
            fast_path_root: Digest::ZERO,
            inclusion_list_root: Digest::ZERO,
            proof: ResearchHashProof::prove_placeholder(Digest::ZERO, domain_hash(b"WIT", &[b"1"])),
        };
        cp.proof = ResearchHashProof::prove_placeholder(cp.statement_digest(), domain_hash(b"WIT", &[b"1"]));
        let hdr = cp.header_hash();
        let msg = bft_vote_message(&cid, 1, 0, BftPhase::Finalize, &hdr, &cp.state_root);
        let votes = vec![
            (committee[0].id, kps[0].sign(msg.as_bytes())),
            (committee[1].id, kps[1].sign(msg.as_bytes())),
            (committee[2].id, kps[2].sign(msg.as_bytes())),
        ];
        let cert = FinalityCert {
            chain_id_hash: cid,
            height: 1,
            view: 0,
            phase: BftPhase::Finalize,
            block_hash: hdr,
            state_root: cp.state_root,
            committee_root: committee_root(&committee),
            votes: votes.clone(),
            total_weight: 300,
            signed_weight: 300,
        };
        let checkpoint = TrustedCheckpoint { epoch: 2, committee: committee.clone(), max_epoch_age: 1 };
        verify_light_client(&cid, &cp, &cert, &checkpoint, &ResearchHashBackend).unwrap();

        let stale = TrustedCheckpoint { epoch: 0, committee: committee.clone(), max_epoch_age: 1 };
        assert_eq!(
            verify_light_client(&cid, &cp, &cert, &stale, &ResearchHashBackend),
            Err(ProofError::StaleCheckpoint)
        );
        let exact_two_thirds = FinalityCert { votes: votes[..2].to_vec(), signed_weight: 200, ..cert.clone() };
        assert_eq!(
            verify_light_client(&cid, &cp, &exact_two_thirds, &checkpoint, &ResearchHashBackend),
            Err(ProofError::InsufficientQuorum)
        );
    }
}
