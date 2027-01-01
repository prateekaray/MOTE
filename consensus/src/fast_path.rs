//! Owned-object fast path based on consistent broadcast (FastPay [5]) (§6).
//!
//! Each validator signs **at most one spend per `(object_id, version)`**.
//! Signatures from `> 2/3` of bonded weight form a [`FastPathCert`] bound to `epoch`
//! and `committee_root`. Conflicting owner spends lock that object until the epoch ends.

use std::collections::{BTreeMap, BTreeSet};

use mote_kernel::hash::{domain_hash, Digest};
use mote_kernel::proof::{checked_total_weight, committee_root, gt_two_thirds, CommitteeMember};
use mote_kernel::slh_dsa::{verify_slh, SlhKeypair, SlhSignature};

/// Canonical signing message for a validator's fast-path approval bound to `epoch` and `committee_root`.
pub fn fast_path_vote_message(
    chain_id_hash: &Digest,
    epoch: u64,
    committee_root: &Digest,
    object_id: &Digest,
    version: u64,
    tx_id: &Digest,
) -> Digest {
    let e = epoch.to_le_bytes();
    let v = version.to_le_bytes();
    domain_hash(
        b"MOTE:V3:FASTPAY_VOTE",
        &[
            chain_id_hash.as_bytes(),
            &e,
            committee_root.as_bytes(),
            object_id.as_bytes(),
            &v,
            tx_id.as_bytes(),
        ],
    )
}

/// Certificate proving `> 2/3` of bonded weight approved a single owned-object spend.
#[derive(Clone, Debug)]
pub struct FastPathCert {
    /// Chain ID digest.
    pub chain_id_hash: Digest,
    /// Epoch in which this certificate was formed.
    pub epoch: u64,
    /// Spent owned object ID.
    pub object_id: Digest,
    /// Consumed object version.
    pub version: u64,
    /// Approved transaction ID.
    pub tx_id: Digest,
    /// Committee root against which votes verify.
    pub committee_root: Digest,
    /// Validator approvals.
    pub votes: Vec<(Digest, SlhSignature)>,
    /// Total committee weight.
    pub total_weight: u128,
    /// Total signed weight.
    pub signed_weight: u128,
}

impl FastPathCert {
    /// Digest binding `chain_id`, `epoch`, `committee_root`, `object_id`, `version`, and `tx_id`.
    pub fn digest(&self) -> Digest {
        domain_hash(
            b"MOTE:V3:FASTPAY_CERT",
            &[
                self.chain_id_hash.as_bytes(),
                &self.epoch.to_le_bytes(),
                self.committee_root.as_bytes(),
                self.object_id.as_bytes(),
                &self.version.to_le_bytes(),
                self.tx_id.as_bytes(),
            ],
        )
    }

    /// Verifies every vote signature, uniqueness, committee membership, and strict `> 2/3` quorum.
    pub fn verify(&self, expected_chain_id: &Digest, expected_epoch: u64, committee: &[CommitteeMember]) -> bool {
        if &self.chain_id_hash != expected_chain_id
            || self.epoch != expected_epoch
            || self.committee_root != committee_root(committee)
        {
            return false;
        }
        let Some(actual_total) = checked_total_weight(committee) else {
            return false;
        };
        if actual_total == 0 || actual_total != self.total_weight {
            return false;
        }
        let msg = fast_path_vote_message(
            expected_chain_id,
            self.epoch,
            &self.committee_root,
            &self.object_id,
            self.version,
            &self.tx_id,
        );
        let mut seen = BTreeSet::new();
        let mut signed = 0u128;
        for (vid, sig) in &self.votes {
            if !seen.insert(*vid) {
                return false;
            }
            let Some(m) = committee.iter().find(|m| m.id == *vid && m.weight > 0) else {
                return false;
            };
            if verify_slh(&m.public_key, msg.as_bytes(), sig).is_err() {
                return false;
            }
            let Some(next_signed) = signed.checked_add(m.weight) else {
                return false;
            };
            signed = next_signed;
        }
        signed == self.signed_weight && gt_two_thirds(signed, actual_total)
    }
}

/// Errors produced by a validator's local [`FastPathState`] signer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FastPathError {
    /// Conflicting spend attempted for the same `(object_id, version)` — object locked until epoch end.
    ConflictLockedUntilEpochEnd,
    /// Object is already locked by an earlier conflict this epoch.
    ObjectLocked,
}

/// Validator-local consistent-broadcast state tracking signed owned spends and conflict locks.
#[derive(Default, Clone, Debug)]
pub struct FastPathState {
    /// `(object_id, version) -> (first approved tx_id, epoch)`.
    pub signed_spends: BTreeMap<(Digest, u64), (Digest, u64)>,
    /// Objects locked until `lock_epoch` ends due to conflicting owner spends.
    pub locked_objects: BTreeMap<Digest, u64>,
}

impl FastPathState {
    /// Approves `tx_id` for `(object_id, version)` if unlocked and non-conflicting.
    /// Conflicting spend attempts lock `object_id` until `epoch` ends (§6).
    #[allow(clippy::too_many_arguments)]
    pub fn approve_spend(
        &mut self,
        chain_id_hash: &Digest,
        committee_root: &Digest,
        signer: &SlhKeypair,
        object_id: Digest,
        version: u64,
        tx_id: Digest,
        epoch: u64,
    ) -> Result<SlhSignature, FastPathError> {
        if let Some(&lock_epoch) = self.locked_objects.get(&object_id) {
            if epoch <= lock_epoch {
                return Err(FastPathError::ObjectLocked);
            }
            self.locked_objects.remove(&object_id);
        }
        let key = (object_id, version);
        if let Some(&(existing_tx, _)) = self.signed_spends.get(&key) {
            if existing_tx != tx_id {
                self.locked_objects.insert(object_id, epoch);
                return Err(FastPathError::ConflictLockedUntilEpochEnd);
            }
        } else {
            self.signed_spends.insert(key, (tx_id, epoch));
        }
        let msg = fast_path_vote_message(chain_id_hash, epoch, committee_root, &object_id, version, &tx_id);
        Ok(signer.sign(msg.as_bytes()))
    }

    /// Rolls over to `new_epoch`, clearing expired conflict locks and old-epoch spend records
    /// so unlocked objects can be transacted again (§6).
    pub fn advance_epoch(&mut self, new_epoch: u64) {
        self.locked_objects.retain(|_, &mut lock_epoch| lock_epoch >= new_epoch);
        self.signed_spends.retain(|_, &mut (_, spend_epoch)| spend_epoch >= new_epoch);
    }
}

/// Computes the checkpoint root over fast-path certificates included in an ordered block.
pub fn fast_path_checkpoint_root(certs: &[FastPathCert]) -> Digest {
    let digests: Vec<Digest> = certs.iter().map(FastPathCert::digest).collect();
    let refs: Vec<&[u8]> = digests.iter().map(|d| d.as_bytes().as_slice()).collect();
    domain_hash(b"MOTE:V3:FASTPAY_ROOT", &refs)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use mote_kernel::hash::chain_id_hash;

    #[test]
    fn fast_path_binds_epoch_and_committee_root_and_unlocks_on_epoch_rollover() {
        let cid = chain_id_hash("mote-v0.3-devnet");
        let kps: Vec<SlhKeypair> = (0..3).map(|i| SlhKeypair::from_seed([i + 30; 32])).collect();
        let committee: Vec<CommitteeMember> = kps
            .iter()
            .map(|k| CommitteeMember { id: k.key_hash(), public_key: k.public_key(), weight: 100 })
            .collect();
        let croot = committee_root(&committee);
        let obj = domain_hash(b"OBJ", &[b"owned-1"]);
        let tx1 = domain_hash(b"TX", &[b"1"]);
        let tx2 = domain_hash(b"TX", &[b"2"]);

        let mut states = [FastPathState::default(), FastPathState::default(), FastPathState::default()];
        let votes: Vec<(Digest, SlhSignature)> = kps
            .iter()
            .zip(states.iter_mut())
            .map(|(kp, st)| {
                let sig = st.approve_spend(&cid, &croot, kp, obj, 0, tx1, 1).unwrap();
                (kp.key_hash(), sig)
            })
            .collect();

        let cert = FastPathCert {
            chain_id_hash: cid,
            epoch: 1,
            object_id: obj,
            version: 0,
            tx_id: tx1,
            committee_root: croot,
            votes,
            total_weight: 300,
            signed_weight: 300,
        };
        assert!(cert.verify(&cid, 1, &committee));
        assert!(!cert.verify(&cid, 2, &committee)); // wrong epoch rejected

        // Conflicting spend locks object for epoch 1.
        assert_eq!(
            states[0].approve_spend(&cid, &croot, &kps[0], obj, 0, tx2, 1),
            Err(FastPathError::ConflictLockedUntilEpochEnd)
        );
        assert_eq!(
            states[0].approve_spend(&cid, &croot, &kps[0], obj, 0, tx1, 1),
            Err(FastPathError::ObjectLocked)
        );

        // Epoch rollover clears expired locks and old-epoch spend entries.
        states[0].advance_epoch(2);
        assert!(states[0].approve_spend(&cid, &croot, &kps[0], obj, 0, tx2, 2).is_ok());
    }
}
