//! Off-chain transaction proving, open folding market (§8), and certificate compression (§6).
//!
//! # Key v0.3 Principle
//! Proving ("folding") is an **open, paid service that carries zero voting power**.
//! A bad proof is rejected by the kernel, so folders require no trust for safety.

use mote_kernel::hash::{domain_hash, Digest};
use mote_kernel::object::{verify_transition, KernelError, Transition, VerifyContext};
use mote_kernel::proof::{ChainProof, FinalityCert, ProofBackend, ProofError, ResearchHashProof};

/// Client-side proof-carrying transaction envelope keeping SLH-DSA signatures
/// out of the public serialized body (`witness_commitment` commits to signatures).
#[derive(Clone, Debug)]
pub struct ProvedTransition<P = ResearchHashProof> {
    /// Public transition digest (`tx_id`, independent of raw signatures).
    pub tx_id: Digest,
    /// Public input/output/fee payload with signatures stripped for compact blocks.
    pub public_body_hash: Digest,
    /// Proof envelope (non-production research backend by default).
    pub proof: P,
}

/// Verifies all 5 kernel checks off-chain and produces a [`ProvedTransition`]
/// committing to private SLH-DSA signatures without publishing them inline.
pub fn prove_transition(
    tx: &Transition,
    ctx: &VerifyContext<'_>,
) -> Result<ProvedTransition<ResearchHashProof>, KernelError> {
    verify_transition(tx, ctx)?;
    let tx_id = tx.tx_id();
    let public_body_hash = tx.signing_message();

    let mut sig_parts: Vec<Vec<u8>> = Vec::with_capacity(tx.authorizations.len());
    for (owner, auth) in &tx.authorizations {
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(owner.as_bytes());
        buf.extend_from_slice(auth.signature.commitment().as_bytes());
        sig_parts.push(buf);
    }
    let refs: Vec<&[u8]> = sig_parts.iter().map(Vec::as_slice).collect();
    let witness_commitment = domain_hash(b"MOTE:V3:PRIV_SIG_WIT", &refs);
    let proof = ResearchHashProof::prove_placeholder(tx_id, witness_commitment);

    Ok(ProvedTransition {
        tx_id,
        public_body_hash,
        proof,
    })
}

/// Verifies a [`ProvedTransition`] envelope against any [`ProofBackend`].
pub fn verify_proved_transition<B: ProofBackend>(
    proved: &ProvedTransition<B::Proof>,
    backend: &B,
) -> Result<(), ProofError> {
    backend.verify_proof(&proved.tx_id, &proved.proof)
}

/// Folds a batch of proved transitions and the prior block root into a compact [`ChainProof`].
#[allow(clippy::too_many_arguments)]
pub fn fold_chain_proof<B: ProofBackend<Proof = ResearchHashProof>>(
    genesis_root: Digest,
    height: u64,
    epoch: u64,
    prev_state_root: Digest,
    state_root: Digest,
    da_root: Digest,
    fast_path_root: Digest,
    inclusion_list_root: Digest,
    tx_proofs: &[ProvedTransition<ResearchHashProof>],
    backend: &B,
) -> Result<ChainProof<ResearchHashProof>, ProofError> {
    for tp in tx_proofs {
        backend.verify_proof(&tp.tx_id, &tp.proof)?;
    }
    let mut parts: Vec<[u8; 32]> = Vec::with_capacity(tx_proofs.len() + 1);
    parts.push(prev_state_root.0);
    for tp in tx_proofs {
        parts.push(tp.proof.response.0);
    }
    let refs: Vec<&[u8]> = parts.iter().map(|b| b.as_slice()).collect();
    let witness_commitment = domain_hash(b"MOTE:V3:FOLD_WIT", &refs);

    let mut cp = ChainProof {
        genesis_root,
        height,
        epoch,
        prev_state_root,
        state_root,
        da_root,
        fast_path_root,
        inclusion_list_root,
        proof: ResearchHashProof::prove_placeholder(Digest::ZERO, witness_commitment),
    };
    cp.proof = ResearchHashProof::prove_placeholder(cp.statement_digest(), witness_commitment);
    Ok(cp)
}

/// Compressed certificate envelope produced by any aggregator node (§6).
#[derive(Clone, Debug)]
pub struct CompressedCert {
    /// Block hash certified.
    pub block_hash: Digest,
    /// Height certified.
    pub height: u64,
    /// View certified.
    pub view: u64,
    /// Number of validator votes aggregated.
    pub signer_count: usize,
    /// Total bonded weight signed.
    pub signed_weight: u128,
    /// Proof binding the vote set to the block header (placeholder backend).
    pub proof: ResearchHashProof,
}

/// Compresses a validated [`FinalityCert`] into a constant-size [`CompressedCert`] envelope.
pub fn compress_certificate(cert: &FinalityCert) -> CompressedCert {
    let mut parts: Vec<Vec<u8>> = Vec::with_capacity(cert.votes.len());
    for (vid, sig) in &cert.votes {
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(vid.as_bytes());
        buf.extend_from_slice(sig.commitment().as_bytes());
        parts.push(buf);
    }
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    let wit = domain_hash(b"MOTE:V3:CERT_AGG", &refs);
    let stmt = domain_hash(
        b"MOTE:V3:CERT_STMT",
        &[
            cert.block_hash.as_bytes(),
            &cert.height.to_le_bytes(),
            &cert.view.to_le_bytes(),
            &cert.signed_weight.to_be_bytes(),
        ],
    );
    CompressedCert {
        block_hash: cert.block_hash,
        height: cert.height,
        view: cert.view,
        signer_count: cert.votes.len(),
        signed_weight: cert.signed_weight,
        proof: ResearchHashProof::prove_placeholder(stmt, wit),
    }
}

/// Bid submitted to the per-slot open folding market auction (§8).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FoldingBid {
    /// Folder account receiving the folding share of the service fee (no voting power).
    pub folder: Digest,
    /// Target slot/height.
    pub height: u64,
    /// Requested fee bid (lowest valid bid wins).
    pub fee_bid: u128,
}

/// Slot state for the open folding auction with open-submission fallback (§8).
#[derive(Clone, Debug)]
pub struct FoldingAuction {
    /// Target block height.
    pub height: u64,
    /// Deadline tick by which bids close and the winning folder must submit a valid proof.
    pub deadline_tick: u64,
    /// Winning bid selected from open auction (if any).
    pub winner: Option<FoldingBid>,
    /// True once deadline passed without a valid winner proof; any node may submit.
    pub open_fallback: bool,
    /// Recorded accepted folder (paid for verified proof; carries zero voting weight).
    pub accepted_folder: Option<Digest>,
}

impl FoldingAuction {
    /// Creates an auction for `height` with delivery deadline `deadline_tick`.
    pub fn new(height: u64, deadline_tick: u64) -> Self {
        Self {
            height,
            deadline_tick,
            winner: None,
            open_fallback: false,
            accepted_folder: None,
        }
    }

    /// Registers a bid before `deadline_tick`; selects the lowest fee bid.
    pub fn submit_bid(&mut self, bid: FoldingBid, current_tick: u64) -> bool {
        if current_tick >= self.deadline_tick
            || bid.height != self.height
            || self.accepted_folder.is_some()
            || self.open_fallback
        {
            return false;
        }
        let replace = match &self.winner {
            None => true,
            Some(cur) => {
                bid.fee_bid < cur.fee_bid
                    || (bid.fee_bid == cur.fee_bid && bid.folder < cur.folder)
            }
        };
        if replace {
            self.winner = Some(bid);
            true
        } else {
            false
        }
    }

    /// Advances clock to `tick`; opens fallback submission if deadline expired without proof.
    pub fn check_deadline(&mut self, tick: u64) {
        if self.accepted_folder.is_none() && tick >= self.deadline_tick {
            self.open_fallback = true;
        }
    }

    /// Accepts a proof submission only if verified AND submitted by the auction winner
    /// (or by anyone once `open_fallback` is active). Empty auctions cannot be bypassed
    /// before the deadline.
    pub fn submit_proof<B: ProofBackend>(
        &mut self,
        submitter: Digest,
        chain_proof: &ChainProof<B::Proof>,
        backend: &B,
    ) -> Result<(), ProofError> {
        if self.accepted_folder.is_some() || chain_proof.height != self.height {
            return Err(ProofError::InvalidChainLink);
        }
        let authorized = self.open_fallback
            || self.winner.as_ref().is_some_and(|w| w.folder == submitter);
        if !authorized {
            return Err(ProofError::InvalidVote(submitter));
        }
        backend.verify_proof(&chain_proof.statement_digest(), &chain_proof.proof)?;
        self.accepted_folder = Some(submitter);
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use mote_kernel::hash::chain_id_hash;
    use mote_kernel::invariant::{AssetId, InvariantKind, TokenPayload};
    use mote_kernel::object::{DeclaredFee, InputAuth, Ownership, ResourceLimits, VersionedObject};
    use mote_kernel::proof::ResearchHashBackend;
    use mote_kernel::slh_dsa::SlhKeypair;
    use std::collections::{BTreeMap, BTreeSet};

    #[test]
    fn folding_auction_blocks_empty_bypass_and_late_bids_and_falls_back() {
        let mut auction = FoldingAuction::new(1, 100);
        let f1 = domain_hash(b"F", &[b"1"]);
        let f2 = domain_hash(b"F", &[b"2"]);
        let f3 = domain_hash(b"F", &[b"3"]);

        let cp = fold_chain_proof(
            Digest::ZERO, 1, 0, Digest::ZERO,
            domain_hash(b"S", &[b"1"]),
            domain_hash(b"D", &[b"1"]),
            Digest::ZERO, Digest::ZERO, &[], &ResearchHashBackend,
        )
        .unwrap();

        // Empty auction cannot be bypassed before deadline.
        assert!(auction.submit_proof(f1, &cp, &ResearchHashBackend).is_err());
        // Late bid at or after deadline rejected.
        assert!(!auction.submit_bid(FoldingBid { folder: f1, height: 1, fee_bid: 500 }, 100));

        assert!(auction.submit_bid(FoldingBid { folder: f1, height: 1, fee_bid: 500 }, 10));
        assert!(auction.submit_bid(FoldingBid { folder: f2, height: 1, fee_bid: 300 }, 20));
        assert!(!auction.submit_bid(FoldingBid { folder: f3, height: 1, fee_bid: 400 }, 30));
        assert_eq!(auction.winner.as_ref().unwrap().folder, f2);

        // Non-winner cannot hijack before deadline.
        assert!(auction.submit_proof(f1, &cp, &ResearchHashBackend).is_err());

        // After deadline expires, open fallback lets any node submit a valid proof.
        auction.check_deadline(100);
        assert!(auction.open_fallback);
        auction.submit_proof(f3, &cp, &ResearchHashBackend).unwrap();
        assert_eq!(auction.accepted_folder, Some(f3));
    }

    #[test]
    fn prove_transition_strips_signature_and_verifies_envelope() {
        let cid = chain_id_hash("mote-v0.3-devnet");
        let kp = SlhKeypair::from_seed([9u8; 32]);
        let pk = kp.public_key();
        let inp = VersionedObject {
            id: domain_hash(b"C", &[b"in"]),
            version: 0,
            invariant_id: InvariantKind::Token.digest(),
            ownership: Ownership::Owned(pk.key_hash()),
            asset: Some(AssetId::mote()),
            payload: TokenPayload { amount: 1_000 }.encode(),
        };
        let out = VersionedObject {
            id: domain_hash(b"C", &[b"out"]),
            version: 0,
            invariant_id: InvariantKind::Token.digest(),
            ownership: Ownership::Owned(pk.key_hash()),
            asset: Some(AssetId::mote()),
            payload: TokenPayload { amount: 700 }.encode(),
        };
        let mut tx = Transition {
            chain_id_hash: cid,
            inputs: vec![inp],
            outputs: vec![out],
            fee: DeclaredFee { base_fee: 200, service_fee: 100 },
            expiry_height: 5,
            authorizations: BTreeMap::new(),
        };
        let msg = tx.signing_message();
        tx.authorizations.insert(
            pk.key_hash(),
            InputAuth { public_key: pk, signature: kp.sign(msg.as_bytes()) },
        );
        let spent = BTreeSet::new();
        let limits = ResourceLimits::default();
        let ctx = VerifyContext {
            chain_id_hash: &cid,
            current_height: 1,
            current_day: 0,
            spent_versions: &spent,
            limits: &limits,
            proof_bytes: 128,
        };
        let proved = prove_transition(&tx, &ctx).unwrap();
        verify_proved_transition(&proved, &ResearchHashBackend).unwrap();

        let mut bad = proved.clone();
        bad.proof.response.0[0] ^= 1;
        assert!(verify_proved_transition(&bad, &ResearchHashBackend).is_err());
    }
}
