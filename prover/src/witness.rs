//! Client-held object and Merkle inclusion witness management.
//!
//! In Mote's stateless architecture, users and AI agents store their own [`StateObject`]
//! payloads and Merkle witnesses locally. Global nodes only keep the 32-byte `StateRoot`.

use std::collections::BTreeMap;
use std::fmt;

use mote_kernel::hash::{Digest, HashError, MerkleProof, MerkleTree, StateObject};

/// Errors produced by local witness management.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WitnessError {
    /// Underlying Merkle tree operation failed.
    Merkle(HashError),
    /// Requested object was not found in the local witness store.
    ObjectNotFound(u64),
    /// Supplied Merkle witness did not match the expected state root.
    InvalidWitness,
}

impl fmt::Display for WitnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Merkle(e) => write!(f, "merkle error: {e}"),
            Self::ObjectNotFound(idx) => write!(f, "object at leaf index {idx} not found"),
            Self::InvalidWitness => write!(f, "witness failed root verification"),
        }
    }
}

impl std::error::Error for WitnessError {}

impl From<HashError> for WitnessError {
    fn from(value: HashError) -> Self {
        Self::Merkle(value)
    }
}

/// Self-contained witness bundle held by a user or AI agent to construct a transition proof.
#[derive(Clone, Debug)]
pub struct WitnessBundle {
    /// Leaf slot inside the global Merkle accumulator.
    pub leaf_index: u64,
    /// Full prior state object.
    pub object: StateObject,
    /// Merkle inclusion path against `state_root`.
    pub merkle_proof: MerkleProof,
    /// Expected global `StateRoot` at the time this witness was captured.
    pub state_root: Digest,
}

impl WitnessBundle {
    /// Verifies that the embedded object commitment matches `merkle_proof` and `state_root`.
    pub fn verify(&self) -> Result<(), WitnessError> {
        let comm = self.object.commitment();
        if self.merkle_proof.leaf_index != self.leaf_index
            || !self.merkle_proof.verify(&comm, &self.state_root)
        {
            return Err(WitnessError::InvalidWitness);
        }
        Ok(())
    }
}

/// Local accumulator tracking state objects and generating fresh Merkle inclusion witnesses.
#[derive(Clone, Debug)]
pub struct LocalStateStore {
    tree: MerkleTree,
    objects: BTreeMap<u64, StateObject>,
}

impl LocalStateStore {
    /// Creates an empty local state store of height `depth`.
    pub fn new(depth: usize) -> Result<Self, WitnessError> {
        Ok(Self {
            tree: MerkleTree::new(depth)?,
            objects: BTreeMap::new(),
        })
    }

    /// Creates a store using the default devnet depth (`16` -> `65,536` slots).
    pub fn new_default() -> Result<Self, WitnessError> {
        Self::new(MerkleTree::DEFAULT_DEPTH)
    }

    /// Returns the current 32-byte `StateRoot`.
    pub fn state_root(&self) -> Digest {
        self.tree.root()
    }

    /// Returns the number of tracked state objects.
    pub fn len(&self) -> usize {
        self.objects.len()
    }

    /// Returns `true` if no objects are stored.
    pub fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }

    /// Inserts or replaces an object at `leaf_index`, returning the updated `StateRoot`.
    pub fn put_object(
        &mut self,
        leaf_index: u64,
        object: StateObject,
    ) -> Result<Digest, WitnessError> {
        let comm = object.commitment();
        let root = self.tree.update(leaf_index, comm)?;
        self.objects.insert(leaf_index, object);
        Ok(root)
    }

    /// Retrieves a stored object by leaf index.
    pub fn get_object(&self, leaf_index: u64) -> Option<&StateObject> {
        self.objects.get(&leaf_index)
    }

    /// Generates a verified [`WitnessBundle`] for `leaf_index`.
    pub fn build_witness(&self, leaf_index: u64) -> Result<WitnessBundle, WitnessError> {
        let object = self
            .objects
            .get(&leaf_index)
            .cloned()
            .ok_or(WitnessError::ObjectNotFound(leaf_index))?;
        let merkle_proof = self.tree.prove(leaf_index)?;
        let state_root = self.tree.root();
        let bundle = WitnessBundle {
            leaf_index,
            object,
            merkle_proof,
            state_root,
        };
        bundle.verify()?;
        Ok(bundle)
    }

    /// Advances only the underlying Merkle commitment at `leaf_index` (simulates a stateless node
    /// applying a verified transition commitment without inspecting private payloads).
    pub fn apply_commitment(
        &mut self,
        leaf_index: u64,
        next_commitment: Digest,
    ) -> Result<Digest, WitnessError> {
        self.objects.remove(&leaf_index);
        Ok(self.tree.update(leaf_index, next_commitment)?)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use mote_kernel::hash::{domain_hash, OwnershipMode};
    use mote_kernel::predicate::{InvariantId, TokenState};

    #[test]
    fn witness_bundle_roundtrip_and_update() {
        let mut store = LocalStateStore::new(8).unwrap();
        let obj = StateObject {
            id: domain_hash(b"OBJ", &[b"acct-1"]),
            owner: domain_hash(b"PK", &[b"alice"]),
            counterparty: None,
            invariant_id: InvariantId::TokenConservation.as_u32(),
            ownership: OwnershipMode::Owned,
            version: 0,
            payload: TokenState {
                balance_a: 1_000,
                balance_b: 0,
                total_supply: 1_000,
            }
            .encode(),
        };
        let root0 = store.put_object(3, obj.clone()).unwrap();
        let w = store.build_witness(3).unwrap();
        assert_eq!(w.state_root, root0);
        assert!(w.verify().is_ok());

        let mut next_obj = obj;
        next_obj.version = 1;
        let root1 = store.put_object(3, next_obj).unwrap();
        assert_ne!(root0, root1);

        // Old witness must no longer verify against the new root.
        let mut stale = w;
        stale.state_root = root1;
        assert_eq!(stale.verify(), Err(WitnessError::InvalidWitness));
    }
}
