//! Data Availability Sampling (DAS) and witness-serving storage view (§5).
//!
//! Blocks publish erasure-coded state changes committed under a single Merkle `da_root`.
//! Validators verify exact expected sample indices and Merkle depth against `da_root`
//! **before** casting BFT votes.
//! Note: sampling proves data was published, not long-term archival retention.

use std::collections::BTreeSet;

use crate::erasure::{erasure_decode, erasure_encode, DaError};
use mote_kernel::hash::{blake3_hash, domain_hash, Digest, MerkleProof, MerkleTree};

/// Merkle-committed erasure-coded block blob published alongside a block header.
#[derive(Clone, Debug)]
pub struct DaBlob {
    /// Systematic data shard count (`k`).
    pub data_shards: usize,
    /// Parity shard count (`m`).
    pub parity_shards: usize,
    /// Merkle tree depth committing the shards.
    pub tree_depth: usize,
    /// Merkle root committing to all `k + m` shards (`da_root` in block header).
    pub da_root: Digest,
    /// All encoded shards (`len == k + m`).
    pub shards: Vec<Vec<u8>>,
    tree: MerkleTree,
}

/// Single sampled shard plus its Merkle inclusion proof against `da_root`.
#[derive(Clone, Debug)]
pub struct DaSample {
    /// Shard index (`0..data_shards + parity_shards`).
    pub index: usize,
    /// Raw shard bytes.
    pub shard: Vec<u8>,
    /// Merkle inclusion proof for `shard_commitment(shard)`.
    pub proof: MerkleProof,
}

fn shard_digest(index: usize, shard: &[u8]) -> Digest {
    let idx_b = (index as u64).to_le_bytes();
    domain_hash(b"MOTE:V3:DA_SHARD", &[&idx_b, shard])
}

impl DaBlob {
    /// Erasure-codes `state_changes` and commits all shards in a BLAKE3 Merkle tree.
    pub fn publish(
        state_changes: &[u8],
        data_shards: usize,
        parity_shards: usize,
    ) -> Result<Self, DaError> {
        let shards = erasure_encode(state_changes, data_shards, parity_shards)?;
        let depth = (shards.len().next_power_of_two()).trailing_zeros() as usize;
        let tree_depth = depth.max(1);
        let mut tree =
            MerkleTree::new(tree_depth).map_err(|_| DaError::InvalidParams("tree depth"))?;
        for (i, s) in shards.iter().enumerate() {
            tree.update(i as u64, shard_digest(i, s))
                .map_err(|_| DaError::InvalidParams("leaf insert"))?;
        }
        let da_root = tree.root();
        Ok(Self {
            data_shards,
            parity_shards,
            tree_depth,
            da_root,
            shards,
            tree,
        })
    }

    /// Serves a [`DaSample`] for shard `index`.
    pub fn sample(&self, index: usize) -> Result<DaSample, DaError> {
        let shard = self.shards.get(index).ok_or(DaError::InvalidSample)?.clone();
        let proof = self
            .tree
            .prove(index as u64)
            .map_err(|_| DaError::InvalidSample)?;
        Ok(DaSample {
            index,
            shard,
            proof,
        })
    }

    /// Reconstructs original state changes from any `data_shards` verified samples.
    pub fn reconstruct(
        samples: &[(usize, Vec<u8>)],
        data_shards: usize,
        parity_shards: usize,
    ) -> Result<Vec<u8>, DaError> {
        erasure_decode(samples, data_shards, parity_shards)
    }
}

/// Deterministic pseudo-random shard indices derived from validator ID and block root.
pub fn select_sample_indices(
    validator_id: &Digest,
    da_root: &Digest,
    total_shards: usize,
    sample_count: usize,
) -> Vec<usize> {
    let mut out = Vec::with_capacity(sample_count.min(total_shards));
    let mut ctr: u64 = 0;
    while out.len() < sample_count && out.len() < total_shards {
        let seed = blake3_hash(
            &[
                validator_id.as_bytes().as_slice(),
                da_root.as_bytes().as_slice(),
                &ctr.to_le_bytes(),
            ]
            .concat(),
        );
        let mut b = [0u8; 8];
        b.copy_from_slice(&seed.0[..8]);
        let idx = (u64::from_le_bytes(b) as usize) % total_shards;
        if !out.contains(&idx) {
            out.push(idx);
        }
        ctr = ctr.wrapping_add(1);
    }
    out
}

/// Verifies that `samples` cover the exact `expected_indices` set and match
/// `expected_da_root` at exact Merkle `expected_depth` before voting (§5).
pub fn verify_das_samples(
    expected_da_root: &Digest,
    expected_depth: usize,
    expected_indices: &[usize],
    samples: &[DaSample],
) -> Result<(), DaError> {
    let expected_set: BTreeSet<usize> = expected_indices.iter().copied().collect();
    if expected_set.len() != expected_indices.len() || samples.len() != expected_set.len() {
        return Err(DaError::InsufficientSamples);
    }
    let mut seen = BTreeSet::new();
    for s in samples {
        if !seen.insert(s.index) || !expected_set.contains(&s.index) {
            return Err(DaError::InvalidSample);
        }
        let d = shard_digest(s.index, &s.shard);
        if s.proof.leaf_index != s.index as u64
            || !s.proof.verify_with_depth(expected_depth, &d, expected_da_root)
        {
            return Err(DaError::InvalidSample);
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn erasure_dedups_and_das_enforces_exact_indices_and_depth() {
        let payload = b"mote-v0.3-state-changes:pool-swap-object-1->object-2";
        let blob = DaBlob::publish(payload, 4, 4).unwrap();
        assert_eq!(blob.shards.len(), 8);

        // Duplicate shard entries in a larger pool must be deduplicated cleanly.
        let with_dups = vec![
            (4, blob.shards[4].clone()),
            (4, blob.shards[4].clone()),
            (5, blob.shards[5].clone()),
            (6, blob.shards[6].clone()),
            (7, blob.shards[7].clone()),
        ];
        assert_eq!(DaBlob::reconstruct(&with_dups, 4, 4).unwrap(), payload);

        let only_parity: Vec<(usize, Vec<u8>)> =
            (4..8).map(|i| (i, blob.shards[i].clone())).collect();
        assert_eq!(DaBlob::reconstruct(&only_parity, 4, 4).unwrap(), payload);
        assert!(DaBlob::reconstruct(&only_parity[..3], 4, 4).is_err());

        // DAS verification succeeds on exact expected indices and depth.
        let vid = domain_hash(b"VAL", &[b"1"]);
        let idxs = select_sample_indices(&vid, &blob.da_root, 8, 3);
        let samples: Vec<DaSample> = idxs.iter().map(|&i| blob.sample(i).unwrap()).collect();
        verify_das_samples(&blob.da_root, blob.tree_depth, &idxs, &samples).unwrap();

        // Wrong depth rejected.
        assert_eq!(
            verify_das_samples(&blob.da_root, blob.tree_depth + 1, &idxs, &samples),
            Err(DaError::InvalidSample)
        );

        // Substituted shard index not in expected_indices rejected.
        let other_idx = (0..8).find(|i| !idxs.contains(i)).unwrap();
        let mut wrong_set = samples.clone();
        wrong_set[0] = blob.sample(other_idx).unwrap();
        assert_eq!(
            verify_das_samples(&blob.da_root, blob.tree_depth, &idxs, &wrong_set),
            Err(DaError::InvalidSample)
        );

        // Tampered shard fails DAS check.
        let mut bad = samples.clone();
        bad[0].shard[0] ^= 0xff;
        assert_eq!(
            verify_das_samples(&blob.da_root, blob.tree_depth, &idxs, &bad),
            Err(DaError::InvalidSample)
        );
    }
}
