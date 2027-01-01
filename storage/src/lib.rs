//! Durable atomic persistence for Mote v0.3 storage nodes and validators (§5, §6).
//!
//! Stores:
//! - Chain metadata (`chain_id`, `height`, `epoch`, `state_root`, `last_block_hash`)
//! - Spent `(object_id, version)` set for replay protection across restarts (§2.3)
//! - Shared state objects for witness serving (§5)
//! - BFT vote log persisted **before** releasing any vote signature (§6)
//! - Fast-path spend log persisted **before** releasing any FastPay signature (§6)
//!
//! Every mutation commits via `write tmp -> fsync tmp -> atomic rename -> fsync dir`,
//! protected by a BLAKE3 integrity checksum.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use mote_kernel::hash::{blake3_hash, Digest};
use mote_kernel::object::{AssetId, Ownership, VersionedObject};
use mote_kernel::proof::BftPhase;

const SNAPSHOT_MAGIC: &[u8; 8] = b"MOTEV3DB";
const SNAPSHOT_VERSION: u32 = 3;

/// Errors returned by [`NodeStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageError {
    /// Filesystem I/O failure.
    Io(String),
    /// Snapshot magic, version, checksum, or decoding failure.
    Corrupt(String),
    /// Conflicting vote attempted for the same `(height, view, phase)`.
    ConflictingVote,
    /// Conflicting fast-path spend attempted for the same `(object_id, version)`.
    ConflictingFastPathSpend,
}

impl core::fmt::Display for StorageError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(s) => write!(f, "storage I/O error: {s}"),
            Self::Corrupt(s) => write!(f, "corrupt storage snapshot: {s}"),
            Self::ConflictingVote => write!(f, "refusing conflicting BFT vote"),
            Self::ConflictingFastPathSpend => write!(f, "refusing conflicting fast-path spend"),
        }
    }
}

impl std::error::Error for StorageError {}

/// Full persisted state of a v0.3 node/storage snapshot.
#[derive(Clone, Debug)]
pub struct SnapshotData {
    /// Chain identifier string.
    pub chain_id: String,
    /// Latest finalized block height (`0` at genesis).
    pub height: u64,
    /// Latest finalized epoch.
    pub epoch: u64,
    /// Latest finalized state root.
    pub state_root: Digest,
    /// Latest finalized block header hash.
    pub last_block_hash: Digest,
    /// Spent `(object_id, version)` set (§2.3).
    pub spent_versions: BTreeSet<(Digest, u64)>,
    /// Stored live objects (for storage-node witness serving, §5).
    pub objects: BTreeMap<Digest, VersionedObject>,
    /// Pre-sign BFT vote log: `(height, view, phase_u8) -> block_hash`.
    pub bft_votes: BTreeMap<(u64, u64, u8), Digest>,
    /// Pre-sign fast-path spend log: `(object_id, version) -> tx_id`.
    pub fast_path_spends: BTreeMap<(Digest, u64), Digest>,
}

impl SnapshotData {
    /// Constructs a fresh genesis snapshot.
    pub fn genesis(chain_id: impl Into<String>, state_root: Digest) -> Self {
        Self {
            chain_id: chain_id.into(),
            height: 0,
            epoch: 0,
            state_root,
            last_block_hash: Digest::ZERO,
            spent_versions: BTreeSet::new(),
            objects: BTreeMap::new(),
            bft_votes: BTreeMap::new(),
            fast_path_spends: BTreeMap::new(),
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(SNAPSHOT_MAGIC);
        buf.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());

        let cid = self.chain_id.as_bytes();
        buf.extend_from_slice(&(cid.len() as u32).to_le_bytes());
        buf.extend_from_slice(cid);
        buf.extend_from_slice(&self.height.to_le_bytes());
        buf.extend_from_slice(&self.epoch.to_le_bytes());
        buf.extend_from_slice(self.state_root.as_bytes());
        buf.extend_from_slice(self.last_block_hash.as_bytes());

        buf.extend_from_slice(&(self.spent_versions.len() as u32).to_le_bytes());
        for (id, ver) in &self.spent_versions {
            buf.extend_from_slice(id.as_bytes());
            buf.extend_from_slice(&ver.to_le_bytes());
        }

        buf.extend_from_slice(&(self.objects.len() as u32).to_le_bytes());
        for obj in self.objects.values() {
            buf.extend_from_slice(obj.id.as_bytes());
            buf.extend_from_slice(&obj.version.to_le_bytes());
            buf.extend_from_slice(obj.invariant_id.as_bytes());
            match obj.ownership {
                Ownership::Owned(pk) => {
                    buf.push(0);
                    buf.extend_from_slice(pk.as_bytes());
                }
                Ownership::Shared => {
                    buf.push(1);
                    buf.extend_from_slice(&[0u8; 32]);
                }
            }
            match obj.asset {
                Some(a) => {
                    buf.push(1);
                    buf.extend_from_slice(a.0.as_bytes());
                }
                None => {
                    buf.push(0);
                    buf.extend_from_slice(&[0u8; 32]);
                }
            }
            buf.extend_from_slice(&(obj.payload.len() as u32).to_le_bytes());
            buf.extend_from_slice(&obj.payload);
        }

        buf.extend_from_slice(&(self.bft_votes.len() as u32).to_le_bytes());
        for ((h, v, p), bh) in &self.bft_votes {
            buf.extend_from_slice(&h.to_le_bytes());
            buf.extend_from_slice(&v.to_le_bytes());
            buf.push(*p);
            buf.extend_from_slice(bh.as_bytes());
        }

        buf.extend_from_slice(&(self.fast_path_spends.len() as u32).to_le_bytes());
        for ((id, ver), tx_id) in &self.fast_path_spends {
            buf.extend_from_slice(id.as_bytes());
            buf.extend_from_slice(&ver.to_le_bytes());
            buf.extend_from_slice(tx_id.as_bytes());
        }

        let cksum = blake3_hash(&buf);
        buf.extend_from_slice(cksum.as_bytes());
        buf
    }

    fn decode(bytes: &[u8]) -> Result<Self, StorageError> {
        if bytes.len() < 8 + 4 + 32 {
            return Err(StorageError::Corrupt("truncated snapshot".to_string()));
        }
        let body_len = bytes.len() - 32;
        let body = &bytes[..body_len];
        let expected_cksum = blake3_hash(body);
        if &bytes[body_len..] != expected_cksum.as_bytes() {
            return Err(StorageError::Corrupt("checksum mismatch".to_string()));
        }
        let mut pos = 0usize;
        let take = |p: &mut usize, n: usize| -> Result<&[u8], StorageError> {
            let end = p
                .checked_add(n)
                .ok_or_else(|| StorageError::Corrupt("offset overflow".to_string()))?;
            if end > body.len() {
                return Err(StorageError::Corrupt("unexpected EOF".to_string()));
            }
            let slice = &body[*p..end];
            *p = end;
            Ok(slice)
        };
        if take(&mut pos, 8)? != SNAPSHOT_MAGIC {
            return Err(StorageError::Corrupt("bad magic".to_string()));
        }
        let read_u32 = |p: &mut usize| -> Result<u32, StorageError> {
            let mut b = [0u8; 4];
            b.copy_from_slice(take(p, 4)?);
            Ok(u32::from_le_bytes(b))
        };
        let read_u64 = |p: &mut usize| -> Result<u64, StorageError> {
            let mut b = [0u8; 8];
            b.copy_from_slice(take(p, 8)?);
            Ok(u64::from_le_bytes(b))
        };
        let read_digest = |p: &mut usize| -> Result<Digest, StorageError> {
            let mut b = [0u8; 32];
            b.copy_from_slice(take(p, 32)?);
            Ok(Digest(b))
        };

        let ver = read_u32(&mut pos)?;
        if ver != SNAPSHOT_VERSION {
            return Err(StorageError::Corrupt(format!("unsupported version {ver}")));
        }
        let cid_len = read_u32(&mut pos)? as usize;
        let chain_id = std::str::from_utf8(take(&mut pos, cid_len)?)
            .map_err(|_| StorageError::Corrupt("invalid chain_id UTF-8".to_string()))?
            .to_string();
        let height = read_u64(&mut pos)?;
        let epoch = read_u64(&mut pos)?;
        let state_root = read_digest(&mut pos)?;
        let last_block_hash = read_digest(&mut pos)?;

        let spent_n = read_u32(&mut pos)? as usize;
        let mut spent_versions = BTreeSet::new();
        for _ in 0..spent_n {
            spent_versions.insert((read_digest(&mut pos)?, read_u64(&mut pos)?));
        }

        let obj_n = read_u32(&mut pos)? as usize;
        let mut objects = BTreeMap::new();
        for _ in 0..obj_n {
            let id = read_digest(&mut pos)?;
            let version = read_u64(&mut pos)?;
            let invariant_id = read_digest(&mut pos)?;
            let own_tag = take(&mut pos, 1)?[0];
            let own_d = read_digest(&mut pos)?;
            let ownership = match own_tag {
                0 => Ownership::Owned(own_d),
                1 => Ownership::Shared,
                _ => return Err(StorageError::Corrupt("invalid ownership tag".to_string())),
            };
            let asset_tag = take(&mut pos, 1)?[0];
            let asset_d = read_digest(&mut pos)?;
            let asset = match asset_tag {
                0 => None,
                1 => Some(AssetId(asset_d)),
                _ => return Err(StorageError::Corrupt("invalid asset tag".to_string())),
            };
            let plen = read_u32(&mut pos)? as usize;
            let payload = take(&mut pos, plen)?.to_vec();
            objects.insert(
                id,
                VersionedObject {
                    id,
                    version,
                    invariant_id,
                    ownership,
                    asset,
                    payload,
                },
            );
        }

        let vote_n = read_u32(&mut pos)? as usize;
        let mut bft_votes = BTreeMap::new();
        for _ in 0..vote_n {
            let h = read_u64(&mut pos)?;
            let v = read_u64(&mut pos)?;
            let p = take(&mut pos, 1)?[0];
            let bh = read_digest(&mut pos)?;
            bft_votes.insert((h, v, p), bh);
        }

        let fp_n = read_u32(&mut pos)? as usize;
        let mut fast_path_spends = BTreeMap::new();
        for _ in 0..fp_n {
            let id = read_digest(&mut pos)?;
            let v = read_u64(&mut pos)?;
            let tx = read_digest(&mut pos)?;
            fast_path_spends.insert((id, v), tx);
        }

        if pos != body.len() {
            return Err(StorageError::Corrupt("trailing snapshot bytes".to_string()));
        }

        Ok(Self {
            chain_id,
            height,
            epoch,
            state_root,
            last_block_hash,
            spent_versions,
            objects,
            bft_votes,
            fast_path_spends,
        })
    }
}

/// Persistent atomic store backed by a single checksummed snapshot file.
pub struct NodeStore {
    dir: PathBuf,
    path: PathBuf,
    data: SnapshotData,
}

impl NodeStore {
    /// Opens an existing snapshot or initializes a fresh genesis snapshot atomically.
    pub fn open(dir: &Path, genesis: SnapshotData) -> Result<Self, StorageError> {
        fs::create_dir_all(dir).map_err(|e| StorageError::Io(e.to_string()))?;
        let path = dir.join("state.v3.snap");
        let data = if path.exists() {
            let raw = fs::read(&path).map_err(|e| StorageError::Io(e.to_string()))?;
            let loaded = SnapshotData::decode(&raw)?;
            if loaded.chain_id != genesis.chain_id {
                return Err(StorageError::Corrupt("chain_id mismatch on reopen".to_string()));
            }
            loaded
        } else {
            genesis
        };
        let store = Self { dir: dir.to_path_buf(), path, data };
        store.flush_atomic(&store.data)?;
        Ok(store)
    }

    /// Read-only view of the current persisted state.
    pub fn state(&self) -> &SnapshotData {
        &self.data
    }

    fn flush_atomic(&self, next: &SnapshotData) -> Result<(), StorageError> {
        let bytes = next.encode();
        let tmp = self.dir.join("state.v3.snap.tmp");
        {
            let mut f = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&tmp)
                .map_err(|e| StorageError::Io(e.to_string()))?;
            f.write_all(&bytes).map_err(|e| StorageError::Io(e.to_string()))?;
            f.sync_all().map_err(|e| StorageError::Io(e.to_string()))?;
        }
        fs::rename(&tmp, &self.path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            StorageError::Io(e.to_string())
        })?;
        if let Ok(dir_f) = File::open(&self.dir) {
            let _ = dir_f.sync_all();
        }
        Ok(())
    }

    /// Durably persists a BFT vote **before** the caller releases the SLH-DSA signature.
    pub fn record_bft_vote_before_sign(
        &mut self,
        height: u64,
        view: u64,
        phase: BftPhase,
        block_hash: Digest,
    ) -> Result<(), StorageError> {
        let key = (height, view, phase as u8);
        if let Some(&prev) = self.data.bft_votes.get(&key) {
            if prev != block_hash {
                return Err(StorageError::ConflictingVote);
            }
            return Ok(());
        }
        let mut next = self.data.clone();
        next.bft_votes.insert(key, block_hash);
        self.flush_atomic(&next)?;
        self.data = next;
        Ok(())
    }

    /// Durably persists a fast-path spend approval **before** releasing the signature.
    pub fn record_fast_path_before_sign(
        &mut self,
        object_id: Digest,
        version: u64,
        tx_id: Digest,
    ) -> Result<(), StorageError> {
        let key = (object_id, version);
        if let Some(&prev) = self.data.fast_path_spends.get(&key) {
            if prev != tx_id {
                return Err(StorageError::ConflictingFastPathSpend);
            }
            return Ok(());
        }
        let mut next = self.data.clone();
        next.fast_path_spends.insert(key, tx_id);
        self.flush_atomic(&next)?;
        self.data = next;
        Ok(())
    }

    /// Atomically commits a finalized block (metadata + spent versions + updated objects).
    pub fn commit_block_atomic(
        &mut self,
        height: u64,
        epoch: u64,
        state_root: Digest,
        block_hash: Digest,
        spent: &[(Digest, u64)],
        upserts: &[VersionedObject],
    ) -> Result<(), StorageError> {
        let mut next = self.data.clone();
        next.height = height;
        next.epoch = epoch;
        next.state_root = state_root;
        next.last_block_hash = block_hash;
        for &s in spent {
            next.spent_versions.insert(s);
        }
        for obj in upserts {
            next.objects.insert(obj.id, obj.clone());
        }
        self.flush_atomic(&next)?;
        self.data = next;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use mote_kernel::hash::domain_hash;
    use mote_kernel::invariant::{InvariantKind, TokenPayload};

    #[test]
    fn atomic_commit_vote_lock_and_checksum_recovery() {
        let dir = std::env::temp_dir().join(format!("mote_v3_store_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let gen_root = domain_hash(b"GEN", &[b"0"]);

        let mut store = NodeStore::open(&dir, SnapshotData::genesis("mote-v0.3-devnet", gen_root)).unwrap();
        let bh1 = domain_hash(b"BLK", &[b"1"]);
        let bh2 = domain_hash(b"BLK", &[b"2"]);
        store.record_bft_vote_before_sign(1, 0, BftPhase::Notarize, bh1).unwrap();
        assert_eq!(
            store.record_bft_vote_before_sign(1, 0, BftPhase::Notarize, bh2),
            Err(StorageError::ConflictingVote)
        );

        let obj = VersionedObject {
            id: domain_hash(b"OBJ", &[b"1"]),
            version: 1,
            invariant_id: InvariantKind::Token.digest(),
            ownership: Ownership::Shared,
            asset: Some(AssetId::mote()),
            payload: TokenPayload { amount: 42 }.encode(),
        };
        store
            .commit_block_atomic(1, 0, bh2, bh1, &[(obj.id, 0)], std::slice::from_ref(&obj))
            .unwrap();
        drop(store);

        // Reopen and verify all records persisted across restart.
        let reopened = NodeStore::open(&dir, SnapshotData::genesis("mote-v0.3-devnet", gen_root)).unwrap();
        assert_eq!(reopened.state().height, 1);
        assert!(reopened.state().spent_versions.contains(&(obj.id, 0)));
        assert_eq!(reopened.state().objects.get(&obj.id), Some(&obj));
        assert_eq!(reopened.state().bft_votes.get(&(1, 0, BftPhase::Notarize as u8)), Some(&bh1));

        // Corrupt a single byte and confirm fail-closed rejection.
        let p = dir.join("state.v3.snap");
        let mut raw = fs::read(&p).unwrap();
        raw[10] ^= 0xff;
        fs::write(&p, raw).unwrap();
        assert!(matches!(
            NodeStore::open(&dir, SnapshotData::genesis("mote-v0.3-devnet", gen_root)),
            Err(StorageError::Corrupt(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
