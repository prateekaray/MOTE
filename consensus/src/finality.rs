//! 1-round post-quantum quorum certificate finality engine.
//!
//! Coordinates active Folder consensus weights, collects WOTS+/MSS signed votes,
//! automatically detects and slashes equivocating Folders, and emits finalized
//! [`FoldedQuorumCert`] certificates once `>= 2/3` weight agrees.

use std::collections::BTreeMap;
use std::fmt;

use mote_kernel::hash::Digest;
use mote_kernel::pq_sig::PqPublicKey;
use mote_kernel::verifier::FoldedQuorumCert;
use mote_prover::folder::{fold_quorum_cert, FolderError, FolderVote, ValidatorEntry};

use crate::slashing::{apply_equivocation_slash, EquivocationEvidence, SlashReport};
use crate::weights::FolderState;

/// Registered Folder pairing its economic state with its post-quantum public key.
#[derive(Clone, Debug)]
pub struct FolderRecord {
    /// Economic state `(B_i, F_i, missed_epochs, slashed)`.
    pub state: FolderState,
    /// Post-quantum MSS public key.
    pub public_key: PqPublicKey,
}

/// Result of finalizing a block height in 1 round.
#[derive(Clone, Debug)]
pub struct FinalityOutcome {
    /// Finalized post-quantum quorum certificate.
    pub quorum_cert: FoldedQuorumCert,
    /// Automated slashing reports triggered during vote aggregation (if any).
    pub slash_reports: Vec<SlashReport>,
}

/// Errors produced by the finality engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FinalityError {
    /// Vote aggregation or quorum check failed.
    Folder(FolderError),
    /// Unknown Folder encountered during slashing.
    UnknownFolder(Digest),
}

impl fmt::Display for FinalityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Folder(e) => write!(f, "finality error: {e}"),
            Self::UnknownFolder(id) => write!(f, "unknown folder {id}"),
        }
    }
}

impl std::error::Error for FinalityError {}

impl From<FolderError> for FinalityError {
    fn from(value: FolderError) -> Self {
        Self::Folder(value)
    }
}

/// 1-round Proof-of-Folding finality engine.
#[derive(Clone, Debug)]
pub struct FinalityEngine {
    kappa: u128,
    folders: BTreeMap<Digest, FolderRecord>,
    last_finalized_height: Option<u64>,
}

impl FinalityEngine {
    /// Initializes a finality engine with leverage cap `kappa` (default `70`).
    pub fn new(kappa: u128) -> Self {
        Self {
            kappa,
            folders: BTreeMap::new(),
            last_finalized_height: None,
        }
    }

    /// Registers a Folder validator.
    pub fn register_folder(&mut self, record: FolderRecord) {
        self.folders.insert(record.state.id, record);
    }

    /// Returns a reference to a Folder's current record.
    pub fn get_folder(&self, id: &Digest) -> Option<&FolderRecord> {
        self.folders.get(id)
    }

    /// Returns a mutable reference to a Folder's economic state.
    pub fn get_folder_mut(&mut self, id: &Digest) -> Option<&mut FolderState> {
        self.folders.get_mut(id).map(|r| &mut r.state)
    }

    /// Total active Sybil-neutral consensus weight `Σ min(B_i, kappa * F_i)`.
    pub fn total_weight(&self) -> u128 {
        self.folders
            .values()
            .fold(0u128, |acc, r| acc.saturating_add(r.state.weight(self.kappa)))
    }

    /// Restores the last finalized height across restarts.
    pub fn set_last_finalized_height(&mut self, height: u64) {
        self.last_finalized_height = Some(height);
    }

    /// Credits verified burned base fees `F_i` to a non-slashed Folder.
    pub fn credit_burned_fee(&mut self, folder_id: &Digest, fee_burned: u128) {
        if let Some(rec) = self.folders.get_mut(folder_id) {
            if !rec.state.slashed {
                rec.state.burned_fee_f = rec.state.burned_fee_f.saturating_add(fee_burned);
            }
        }
    }

    /// Verifies and applies external equivocation evidence against pre-slash total weight.
    pub fn apply_external_equivocation(
        &mut self,
        ev: &EquivocationEvidence,
    ) -> Result<Option<SlashReport>, FinalityError> {
        let Some(rec) = self.folders.get(&ev.folder_id) else {
            return Err(FinalityError::UnknownFolder(ev.folder_id));
        };
        let eq_w = rec.state.weight(self.kappa);
        if eq_w == 0 {
            return Ok(None);
        }
        if ev.verify(&rec.public_key).is_err() {
            return Ok(None);
        }
        let total_w = self.total_weight();
        if total_w == 0 {
            return Ok(None);
        }
        let Some(rec_mut) = self.folders.get_mut(&ev.folder_id) else {
            return Err(FinalityError::UnknownFolder(ev.folder_id));
        };
        match apply_equivocation_slash(&mut rec_mut.state, eq_w, total_w) {
            Ok(rep) => Ok(Some(rep)),
            Err(_) => Ok(None),
        }
    }

    /// Exports active validator entries for block folding.
    pub fn validator_entries(&self) -> Vec<ValidatorEntry> {
        self.folders
            .values()
            .map(|r| ValidatorEntry {
                id: r.state.id,
                public_key: r.public_key,
                weight: r.state.weight(self.kappa),
            })
            .collect()
    }

    /// Exports a snapshot of all registered folder economic states.
    pub fn folder_states(&self) -> Vec<FolderState> {
        self.folders.values().map(|r| r.state).collect()
    }

    /// Runs 1-round PQ vote aggregation, automatically detecting & slashing equivocation,
    /// and finalizing with a [`FoldedQuorumCert`] if honest quorum reaches `>= 2/3` of the
    /// pre-slash validator set weight.
    pub fn finalize_round(
        &mut self,
        block_height: u64,
        block_hash: Digest,
        state_root: Digest,
        votes: &[FolderVote],
    ) -> Result<FinalityOutcome, FinalityError> {
        if let Some(last_h) = self.last_finalized_height {
            if block_height <= last_h {
                return Err(FinalityError::Folder(FolderError::VoteTargetMismatch));
            }
        }
        // Snapshot pre-slash validator weights so equivocators cannot lower the 2/3 quorum bar.
        let pre_slash_entries = self.validator_entries();

        // Detect equivocating Folders for this exact block height before folding quorum.
        let mut seen_votes: BTreeMap<Digest, &FolderVote> = BTreeMap::new();
        let mut equivocators: Vec<EquivocationEvidence> = Vec::new();
        let mut bad_ids: BTreeMap<Digest, ()> = BTreeMap::new();

        for vote in votes {
            if vote.block_height != block_height {
                continue;
            }
            if let Some(record) = self.folders.get(&vote.folder_id) {
                if record
                    .public_key
                    .verify(&vote.message(), &vote.signature)
                    .is_err()
                {
                    continue;
                }
                if let Some(prev) = seen_votes.get(&vote.folder_id) {
                    if (prev.block_hash != vote.block_hash || prev.state_root != vote.state_root)
                        && bad_ids.insert(vote.folder_id, ()).is_none()
                    {
                        equivocators.push(EquivocationEvidence {
                            folder_id: vote.folder_id,
                            height: block_height,
                            vote_a: (*prev).clone(),
                            vote_b: vote.clone(),
                        });
                    }
                } else {
                    seen_votes.insert(vote.folder_id, vote);
                }
            }
        }

        // Verify all collected evidence strictly before summing equivocating_w.
        let verified_equivocators: Vec<EquivocationEvidence> = equivocators
            .into_iter()
            .filter(|ev| {
                self.folders
                    .get(&ev.folder_id)
                    .is_some_and(|rec| {
                        rec.state.weight(self.kappa) > 0 && ev.verify(&rec.public_key).is_ok()
                    })
            })
            .collect();

        // Compute total and combined equivocating weights prior to applying correlated slash.
        let total_w = self.total_weight();
        let equivocating_w: u128 = verified_equivocators
            .iter()
            .filter_map(|ev| self.folders.get(&ev.folder_id))
            .fold(0u128, |acc, r| acc.saturating_add(r.state.weight(self.kappa)));

        // Stage slashes so a failed round never drops slash_reports or lowers the quorum bar on retry.
        let mut staged_folders = self.folders.clone();
        let mut slash_reports = Vec::new();
        for ev in &verified_equivocators {
            if let Some(rec) = staged_folders.get_mut(&ev.folder_id) {
                if let Ok(rep) = apply_equivocation_slash(&mut rec.state, equivocating_w, total_w) {
                    slash_reports.push(rep);
                }
            }
        }

        // Pass only valid, known, non-equivocating votes matching this exact block target.
        let honest_votes: Vec<FolderVote> = votes
            .iter()
            .filter(|v| {
                v.block_height == block_height
                    && v.block_hash == block_hash
                    && v.state_root == state_root
                    && !bad_ids.contains_key(&v.folder_id)
                    && self.folders.get(&v.folder_id).is_some_and(|rec| {
                        rec.public_key.verify(&v.message(), &v.signature).is_ok()
                    })
            })
            .cloned()
            .collect();

        let quorum_cert = fold_quorum_cert(
            &pre_slash_entries,
            &honest_votes,
            block_height,
            block_hash,
            state_root,
        )?;
        self.folders = staged_folders;
        self.last_finalized_height = Some(block_height);
        Ok(FinalityOutcome {
            quorum_cert,
            slash_reports,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::weights::DEFAULT_KAPPA;
    use mote_kernel::hash::domain_hash;
    use mote_kernel::pq_sig::PqKeypair;

    #[test]
    fn finality_engine_slashes_equivocator_and_finalizes_with_honest_supermajority() {
        let mut engine = FinalityEngine::new(DEFAULT_KAPPA);
        let mut kps = Vec::new();
        let mut ids = Vec::new();
        // 4 validators: weights 30, 30, 30, 10 (total = 100).
        let bonds = [3_000_000u128, 3_000_000, 3_000_000, 1_000_000];
        let fees = [50_000u128, 50_000, 50_000, 20_000];
        for i in 0..4 {
            let mut seed = [0u8; 32];
            seed[0] = (i + 1) as u8;
            let kp = PqKeypair::from_seed(seed, 3).unwrap();
            let id = domain_hash(b"VAL", &[&(i as u32).to_le_bytes()]);
            engine.register_folder(FolderRecord {
                state: FolderState::new(id, bonds[i], fees[i]),
                public_key: kp.public_key(),
            });
            kps.push(kp);
            ids.push(id);
        }

        let b_hash = domain_hash(b"BLK", &[b"canonical"]);
        let b_fork = domain_hash(b"BLK", &[b"fork"]);
        let root = domain_hash(b"ROOT", &[b"1"]);

        // Honest 3 vote for canonical (90 / 90 post-slash = 100%!).
        let mut votes = Vec::new();
        for i in 0..3 {
            let msg = FolderVote::sign_message(1, &b_hash, &root);
            votes.push(FolderVote {
                folder_id: ids[i],
                block_height: 1,
                block_hash: b_hash,
                state_root: root,
                signature: kps[i].sign(&msg).unwrap(),
            });
        }
        // Validator 3 (10% weight) equivocates!
        let m_a = FolderVote::sign_message(1, &b_hash, &root);
        let m_b = FolderVote::sign_message(1, &b_fork, &root);
        votes.push(FolderVote {
            folder_id: ids[3],
            block_height: 1,
            block_hash: b_hash,
            state_root: root,
            signature: kps[3].sign(&m_a).unwrap(),
        });
        votes.push(FolderVote {
            folder_id: ids[3],
            block_height: 1,
            block_hash: b_fork,
            state_root: root,
            signature: kps[3].sign(&m_b).unwrap(),
        });
        // Third conflicting vote from the same equivocator must NOT double-slash!
        let b_fork2 = domain_hash(b"BLK", &[b"fork2"]);
        let m_c = FolderVote::sign_message(1, &b_fork2, &root);
        votes.push(FolderVote {
            folder_id: ids[3],
            block_height: 1,
            block_hash: b_fork2,
            state_root: root,
            signature: kps[3].sign(&m_c).unwrap(),
        });

        let out = engine.finalize_round(1, b_hash, root, &votes).unwrap();
        assert_eq!(out.slash_reports.len(), 1);
        // 10% equivocation -> 3 * 10% = 30% bond slash, 100% F_i zeroed!
        assert_eq!(out.slash_reports[0].slash_ppm, 300_000);
        assert_eq!(out.slash_reports[0].remaining_bond_b, 700_000);
        assert_eq!(out.slash_reports[0].remaining_fee_f, 0);
        assert_eq!(out.quorum_cert.signer_ids.len(), 3);
    }

    #[test]
    fn failed_round_preserves_state_and_single_dissent_does_not_halt_finality() {
        let mut engine = FinalityEngine::new(70);
        let mut kps = Vec::new();
        let mut ids = Vec::new();
        for i in 0..4u8 {
            let kp = PqKeypair::from_seed([0x90 + i; 32], 3).unwrap();
            let id = domain_hash(b"VF", &[&[i]]);
            let bond = if i == 3 { 100_000 } else { 300_000 };
            engine.register_folder(FolderRecord {
                state: FolderState::new(id, bond, 50_000),
                public_key: kp.public_key(),
            });
            kps.push(kp);
            ids.push(id);
        }

        let b_hash = domain_hash(b"BLK", &[b"ok"]);
        let b_fork = domain_hash(b"BLK", &[b"fork"]);
        let root = domain_hash(b"ROOT", &[b"ok"]);

        // 1. Round with equivocation + insufficient honest votes must FAIL without slashing validator 3.
        let m_a = FolderVote::sign_message(1, &b_hash, &root);
        let m_b = FolderVote::sign_message(1, &b_fork, &root);
        let fail_votes = vec![
            FolderVote {
                folder_id: ids[0],
                block_height: 1,
                block_hash: b_hash,
                state_root: root,
                signature: kps[0].sign(&m_a).unwrap(),
            },
            FolderVote {
                folder_id: ids[3],
                block_height: 1,
                block_hash: b_hash,
                state_root: root,
                signature: kps[3].sign(&m_a).unwrap(),
            },
            FolderVote {
                folder_id: ids[3],
                block_height: 1,
                block_hash: b_fork,
                state_root: root,
                signature: kps[3].sign(&m_b).unwrap(),
            },
        ];
        assert!(engine.finalize_round(1, b_hash, root, &fail_votes).is_err());
        assert_eq!(engine.folders.get(&ids[3]).unwrap().state.lp_bond_b, 100_000);
        assert!(!engine.folders.get(&ids[3]).unwrap().state.slashed);

        // 2. Round with 3 honest votes (900k) + 1 dissenting (non-equivocating) vote (100k) must succeed.
        let mut ok_votes = Vec::new();
        for i in 0..3 {
            ok_votes.push(FolderVote {
                folder_id: ids[i],
                block_height: 2,
                block_hash: b_hash,
                state_root: root,
                signature: kps[i].sign(&FolderVote::sign_message(2, &b_hash, &root)).unwrap(),
            });
        }
        let m_dissent = FolderVote::sign_message(2, &b_fork, &root);
        ok_votes.push(FolderVote {
            folder_id: ids[3],
            block_height: 2,
            block_hash: b_fork,
            state_root: root,
            signature: kps[3].sign(&m_dissent).unwrap(),
        });
        let out = engine.finalize_round(2, b_hash, root, &ok_votes).unwrap();
        assert_eq!(out.quorum_cert.signer_ids.len(), 3);
        assert!(out.slash_reports.is_empty());
    }
}
