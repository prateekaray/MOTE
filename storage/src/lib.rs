//! Durable atomic persistence for Mote v0.3 storage nodes and validators (§5, §6).
//!
//! Splits state into two files:
//! - `state.v3.snap` — atomic checksummed snapshot (`write tmp -> fsync -> rename -> fsync dir`)
//!   storing chain metadata, spent-object set, and live shared objects (with spent objects pruned).
//! - `votes.v3.wal` — small append-only BLAKE3-checksummed log storing pre-sign BFT votes and
//!   FastPay spend approvals so every vote persists durably **without** rewriting the full snapshot.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use mote_kernel::hash::{blake3_hash, Digest};
use mote_kernel::object::{AssetId, Ownership, VersionedObject};
use mote_kernel::proof::BftPhase;

const SNAPSHOT_MAGIC: &[u8; 8] = b"MOTEV3DB";
const SNAPSHOT_VERSION: u32 = 4;
const WAL_TAG_BFT_VOTE: u8 = 1;
const WAL_TAG_FASTPAY: u8 = 2;

/// Errors returned by [`NodeStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageError {
    /// Filesystem I/O failure.
    Io(String),
    /// Snapshot or WAL magic, version, checksum, or decoding failure.
    Corrupt(String),
    /// Attempted to commit a non-monotonic block height.
    NonMonotonicHeight,
    /// Conflicting vote attempted for the same `(height, view, phase)`.
    ConflictingVote,
    /// Conflicting fast-path spend attempted for the same `(object_id, version)`.
    ConflictingFastPathSpend,
}

impl core::fmt::Display for StorageError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(s) => write!(f, "storage I/O error: {s}"),
            Self::Corrupt(s) => write!(f, "corrupt storage data: {s}"),
            Self::NonMonotonicHeight => write!(f, "block height must increase strictly"),
            Self::ConflictingVote => write!(f, "refusing conflicting BFT vote"),
            Self::ConflictingFastPathSpend => write!(f, "refusing conflicting fast-path spend"),
        }
    }
}

impl std::error::Error for StorageError {}

/// Full in-memory view of a v0.3 node/storage state.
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
    /// Stored live objects (spent objects pruned on commit).
    pub objects: BTreeMap<Digest, VersionedObject>,
    /// Pre-sign BFT vote log (persisted in `votes.v3.wal`): `(height, view, phase_u8) -> block_hash`.
    pub bft_votes: BTreeMap<(u64, u64, u8), Digest>,
    /// Pre-sign fast-path spend log (persisted in `votes.v3.wal`): `(object_id, version) -> tx_id`.
    pub fast_path_spends: BTreeMap<(Digest, u64), Digest>,
}

fn len_u32(n: usize) -> Result<u32, StorageError> {
    u32::try_from(n).map_err(|_| StorageError::Corrupt("length exceeds u32::MAX".to_string()))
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

    fn encode(&self) -> Result<Vec<u8>, StorageError> {
        let mut buf = Vec::new();
        buf.extend_from_slice(SNAPSHOT_MAGIC);
        buf.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());

        let cid = self.chain_id.as_bytes();
        buf.extend_from_slice(&len_u32(cid.len())?.to_le_bytes());
        buf.extend_from_slice(cid);
        buf.extend_from_slice(&self.height.to_le_bytes());
        buf.extend_from_slice(&self.epoch.to_le_bytes());
        buf.extend_from_slice(self.state_root.as_bytes());
        buf.extend_from_slice(self.last_block_hash.as_bytes());

        buf.extend_from_slice(&len_u32(self.spent_versions.len())?.to_le_bytes());
        for (id, ver) in &self.spent_versions {
            buf.extend_from_slice(id.as_bytes());
            buf.extend_from_slice(&ver.to_le_bytes());
        }

        buf.extend_from_slice(&len_u32(self.objects.len())?.to_le_bytes());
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
            buf.extend_from_slice(&len_u32(obj.payload.len())?.to_le_bytes());
            buf.extend_from_slice(&obj.payload);
        }

        let cksum = blake3_hash(&buf);
        buf.extend_from_slice(cksum.as_bytes());
        Ok(buf)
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
            bft_votes: BTreeMap::new(),
            fast_path_spends: BTreeMap::new(),
        })
    }
}

fn sync_dir(dir: &Path) -> Result<(), StorageError> {
    let dir_f = File::open(dir).map_err(|e| StorageError::Io(e.to_string()))?;
    match dir_f.sync_all() {
        Ok(()) => Ok(()),
        Err(e) if matches!(e.kind(), ErrorKind::Unsupported | ErrorKind::InvalidInput) => Ok(()),
        Err(e) => Err(StorageError::Io(e.to_string())),
    }
}

fn replay_vote_wal(
    bytes: &[u8],
    bft_votes: &mut BTreeMap<(u64, u64, u8), Digest>,
    fast_path_spends: &mut BTreeMap<(Digest, u64), Digest>,
) -> Result<(), StorageError> {
    // Record layout: tag(1) + payload_len(4) + payload + blake3(32).
    let mut pos = 0usize;
    while pos < bytes.len() {
        if bytes.len() - pos < 5 + 32 {
            return Err(StorageError::Corrupt("truncated vote WAL record".to_string()));
        }
        let tag = bytes[pos];
        let mut lb = [0u8; 4];
        lb.copy_from_slice(&bytes[pos + 1..pos + 5]);
        let plen = u32::from_le_bytes(lb) as usize;
        let rec_end = pos
            .checked_add(5)
            .and_then(|v| v.checked_add(plen))
            .and_then(|v| v.checked_add(32))
            .ok_or_else(|| StorageError::Corrupt("vote WAL offset overflow".to_string()))?;
        if rec_end > bytes.len() {
            return Err(StorageError::Corrupt("incomplete vote WAL record".to_string()));
        }
        let body = &bytes[pos..pos + 5 + plen];
        let cksum = blake3_hash(body);
        if &bytes[pos + 5 + plen..rec_end] != cksum.as_bytes() {
            return Err(StorageError::Corrupt("vote WAL checksum mismatch".to_string()));
        }
        let payload = &bytes[pos + 5..pos + 5 + plen];
        match tag {
            WAL_TAG_BFT_VOTE => {
                if payload.len() != 8 + 8 + 1 + 32 {
                    return Err(StorageError::Corrupt("bad BFT vote WAL payload".to_string()));
                }
                let mut h = [0u8; 8];
                let mut v = [0u8; 8];
                let mut bh = [0u8; 32];
                h.copy_from_slice(&payload[0..8]);
                v.copy_from_slice(&payload[8..16]);
                let p = payload[16];
                bh.copy_from_slice(&payload[17..49]);
                bft_votes.insert((u64::from_le_bytes(h), u64::from_le_bytes(v), p), Digest(bh));
            }
            WAL_TAG_FASTPAY => {
                if payload.len() != 32 + 8 + 32 {
                    return Err(StorageError::Corrupt("bad FastPay WAL payload".to_string()));
                }
                let mut id = [0u8; 32];
                let mut ver = [0u8; 8];
                let mut tx = [0u8; 32];
                id.copy_from_slice(&payload[0..32]);
                ver.copy_from_slice(&payload[32..40]);
                tx.copy_from_slice(&payload[40..72]);
                fast_path_spends.insert((Digest(id), u64::from_le_bytes(ver)), Digest(tx));
            }
            _ => return Err(StorageError::Corrupt("unknown vote WAL tag".to_string())),
        }
        pos = rec_end;
    }
    Ok(())
}

/// Persistent atomic store backed by a checksummed snapshot + dedicated vote WAL.
pub struct NodeStore {
    dir: PathBuf,
    path: PathBuf,
    wal_path: PathBuf,
    data: SnapshotData,
}

impl NodeStore {
    /// Opens an existing snapshot + vote WAL (without rewriting the snapshot),
    /// or initializes a fresh genesis snapshot atomically.
    pub fn open(dir: &Path, genesis: SnapshotData) -> Result<Self, StorageError> {
        fs::create_dir_all(dir).map_err(|e| StorageError::Io(e.to_string()))?;
        let path = dir.join("state.v3.snap");
        let wal_path = dir.join("votes.v3.wal");
        let existed = path.exists();
        let mut data = if existed {
            let raw = fs::read(&path).map_err(|e| StorageError::Io(e.to_string()))?;
            let loaded = SnapshotData::decode(&raw)?;
            if loaded.chain_id != genesis.chain_id {
                return Err(StorageError::Corrupt("chain_id mismatch on reopen".to_string()));
            }
            loaded
        } else {
            genesis
        };
        if wal_path.exists() {
            let wal_bytes = fs::read(&wal_path).map_err(|e| StorageError::Io(e.to_string()))?;
            replay_vote_wal(&wal_bytes, &mut data.bft_votes, &mut data.fast_path_spends)?;
        }
        let store = Self {
            dir: dir.to_path_buf(),
            path,
            wal_path,
            data,
        };
        if !existed {
            store.flush_atomic(&store.data)?;
        }
        Ok(store)
    }

    /// Read-only view of the current persisted state.
    pub fn state(&self) -> &SnapshotData {
        &self.data
    }

    fn flush_atomic(&self, next: &SnapshotData) -> Result<(), StorageError> {
        let bytes = next.encode()?;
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
        sync_dir(&self.dir)
    }

    fn append_wal(&self, tag: u8, payload: &[u8]) -> Result<(), StorageError> {
        let plen = len_u32(payload.len())?;
        let mut frame = Vec::with_capacity(5 + payload.len() + 32);
        frame.push(tag);
        frame.extend_from_slice(&plen.to_le_bytes());
        frame.extend_from_slice(payload);
        let cksum = blake3_hash(&frame);
        frame.extend_from_slice(cksum.as_bytes());

        let existed = self.wal_path.exists();
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.wal_path)
            .map_err(|e| StorageError::Io(e.to_string()))?;
        f.write_all(&frame).map_err(|e| StorageError::Io(e.to_string()))?;
        f.sync_all().map_err(|e| StorageError::Io(e.to_string()))?;
        if !existed {
            sync_dir(&self.dir)?;
        }
        Ok(())
    }

    /// Durably appends a BFT vote to `votes.v3.wal` **before** releasing the SLH-DSA signature.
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
        let mut payload = Vec::with_capacity(49);
        payload.extend_from_slice(&height.to_le_bytes());
        payload.extend_from_slice(&view.to_le_bytes());
        payload.push(phase as u8);
        payload.extend_from_slice(block_hash.as_bytes());
        self.append_wal(WAL_TAG_BFT_VOTE, &payload)?;
        self.data.bft_votes.insert(key, block_hash);
        Ok(())
    }

    /// Durably appends a fast-path spend approval to `votes.v3.wal` **before** releasing the signature.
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
        let mut payload = Vec::with_capacity(72);
        payload.extend_from_slice(object_id.as_bytes());
        payload.extend_from_slice(&version.to_le_bytes());
        payload.extend_from_slice(tx_id.as_bytes());
        self.append_wal(WAL_TAG_FASTPAY, &payload)?;
        self.data.fast_path_spends.insert(key, tx_id);
        Ok(())
    }

    /// Atomically commits a finalized block with strict monotonic height and prunes spent objects.
    pub fn commit_block_atomic(
        &mut self,
        height: u64,
        epoch: u64,
        state_root: Digest,
        block_hash: Digest,
        spent: &[(Digest, u64)],
        upserts: &[VersionedObject],
    ) -> Result<(), StorageError> {
        if height <= self.data.height {
            return Err(StorageError::NonMonotonicHeight);
        }
        let mut next = self.data.clone();
        next.height = height;
        next.epoch = epoch;
        next.state_root = state_root;
        next.last_block_hash = block_hash;
        for &(id, ver) in spent {
            next.spent_versions.insert((id, ver));
            if next.objects.get(&id).is_some_and(|o| o.version <= ver) {
                next.objects.remove(&id);
            }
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
    use mote_kernel::invariant::{AssetId, InvariantKind, TokenPayload};

    #[test]
    fn decoupled_wal_monotonic_height_pruning_and_checksum_recovery() {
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
        // Vote WAL exists separately from snapshot and persists even before block commit.
        assert!(dir.join("votes.v3.wal").exists());

        let dead_obj = VersionedObject {
            id: domain_hash(b"OBJ", &[b"dead"]),
            version: 0,
            invariant_id: InvariantKind::Token.digest(),
            ownership: Ownership::Shared,
            asset: Some(AssetId::mote()),
            payload: TokenPayload { amount: 10 }.encode(),
        };
        store.commit_block_atomic(1, 0, bh1, bh1, &[], std::slice::from_ref(&dead_obj)).unwrap();
        // Non-monotonic height rejected.
        assert_eq!(
            store.commit_block_atomic(1, 0, bh2, bh2, &[], &[]),
            Err(StorageError::NonMonotonicHeight)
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
            .commit_block_atomic(2, 0, bh2, bh1, &[(dead_obj.id, 0), (obj.id, 0)], std::slice::from_ref(&obj))
            .unwrap();
        assert!(!store.state().objects.contains_key(&dead_obj.id)); // spent object pruned!
        drop(store);

        let reopened = NodeStore::open(&dir, SnapshotData::genesis("mote-v0.3-devnet", gen_root)).unwrap();
        assert_eq!(reopened.state().height, 2);
        assert!(reopened.state().spent_versions.contains(&(dead_obj.id, 0)));
        assert!(!reopened.state().objects.contains_key(&dead_obj.id));
        assert_eq!(reopened.state().objects.get(&obj.id), Some(&obj));
        assert_eq!(reopened.state().bft_votes.get(&(1, 0, BftPhase::Notarize as u8)), Some(&bh1));

        // Corrupt vote WAL fails closed.
        let wp = dir.join("votes.v3.wal");
        let mut wraw = fs::read(&wp).unwrap();
        wraw[6] ^= 0xff;
        fs::write(&wp, wraw).unwrap();
        assert!(matches!(
            NodeStore::open(&dir, SnapshotData::genesis("mote-v0.3-devnet", gen_root)),
            Err(StorageError::Corrupt(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
