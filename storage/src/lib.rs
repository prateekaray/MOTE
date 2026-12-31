//! Minimal embedded persistent storage for stateless Mote Folders and light nodes (`v0.2.0-testnet`).
//!
//! Designed around a modular [`StorageBackend`] trait mirroring `redb` table semantics so `redb`
//! can drop in when crates.io is available. In offline/zero-dependency builds, [`MoteStore`]
//! provides real crash-safe persistence using:
//! - An append-only, BLAKE3-checksummed, fsynced write-ahead log (`wal.log`), and
//! - Atomic temp-file + `sync_all()` + `rename()` snapshots (`state.db`) with full BLAKE3 integrity verification.
//!
//! Persists strictly minimal stateless data (zero full-history bloat):
//! - Latest 32-byte `StateRoot`, slot height, epoch, and constant-size `BlockProof`
//! - Bounded ring buffer of recent slot proof summaries (for `GET /proof/:slot`)
//! - Spent causal nullifier set
//! - Local client `StateObject` witness cache
//! - Rolling 90-day `F_i` fee-burn ledger and active `B_i` LP bond/cooldown state
//! - Rate-limited testnet faucet claim records

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mote_consensus::weights::FolderState;
use mote_kernel::codec::{CodecError, Decoder, Encoder, MAX_CODEC_VEC_LEN};
use mote_kernel::hash::{blake3_hash, ct_eq, Digest, Nullifier, StateObject};
use mote_kernel::pq_sig::{os_random_seed_32, PqKeypair, PqPublicKey, PqSignature};
use mote_kernel::verifier::{BlockProof, FoldedQuorumCert, TransitionProof, VotePhase};

const SNAPSHOT_MAGIC: &[u8; 8] = b"MOTE_DB4";
const SNAPSHOT_VERSION: u32 = 4;
const KEY_MAGIC: &[u8; 8] = b"MOTE_KY1";
const MAX_STORAGE_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_CONSENSUS_RECORDS: usize = 256;
const WAL_TAG_META: u8 = 1;
const WAL_TAG_BLOCK: u8 = 2;
const WAL_TAG_NULLIFIER: u8 = 3;
const WAL_TAG_WITNESS: u8 = 4;
const WAL_TAG_FOLDER: u8 = 5;
const WAL_TAG_FAUCET: u8 = 6;
const WAL_TAG_SUMMARY: u8 = 7;
const WAL_TAG_EQUIVOCATION: u8 = 8;
const WAL_TAG_RECENT_BLOCK: u8 = 9;
const WAL_TAG_CONSENSUS: u8 = 10;
const WAL_TAG_COMMIT_BATCH: u8 = 11;

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Failpoint {
    WalWrite,
    WalSync,
    SnapTmpWrite,
    SnapTmpSync,
    SnapRename,
    DirSync,
    WalTruncate,
}

#[cfg(test)]
thread_local! {
    static NEXT_FAILPOINT: std::cell::Cell<Option<Failpoint>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn take_failpoint(target: Failpoint) -> Result<(), std::io::Error> {
    let hit = NEXT_FAILPOINT.with(|c| {
        if c.get() == Some(target) {
            c.set(None);
            true
        } else {
            false
        }
    });
    if hit {
        Err(std::io::Error::other(format!("injected failpoint {target:?}")))
    } else {
        Ok(())
    }
}

#[cfg(test)]
macro_rules! maybe_fail {
    ($fp:expr) => {
        take_failpoint($fp)
    };
}

#[cfg(not(test))]
macro_rules! maybe_fail {
    ($fp:expr) => {
        Ok::<(), std::io::Error>(())
    };
}

/// Maximum number of recent slot proof summaries retained for `GET /proof/:slot`.
pub const MAX_RETAINED_SUMMARIES: usize = 64;
/// Maximum number of recent finalized `(BlockProof, Vec<TransitionProof>)` retained for catch-up sync.
pub const MAX_RETAINED_BLOCKS: usize = 64;

/// Core persisted node metadata.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ChainMeta {
    /// Network identifier (e.g., `"mote-testnet-0"`).
    pub chain_id: String,
    /// Genesis 32-byte `StateRoot`.
    pub genesis_root: Digest,
    /// Latest finalized slot height.
    pub slot: u64,
    /// Current protocol epoch.
    pub epoch: u64,
    /// Latest 32-byte global `StateRoot`.
    pub state_root: Digest,
    /// Cumulative shared-path transactions folded since genesis.
    pub total_txs: u64,
    /// Cumulative causal fast-path transactions settled locally.
    pub causal_txs: u64,
    /// Latest measured finality latency in milliseconds.
    pub finality_ms: u64,
    /// Cumulative slashing events recorded.
    pub slash_events: u64,
}

impl ChainMeta {
    /// Initializes genesis metadata for a fresh store.
    pub fn genesis(chain_id: impl Into<String>, genesis_root: Digest) -> Self {
        Self {
            chain_id: chain_id.into(),
            genesis_root,
            slot: 0,
            epoch: 0,
            state_root: genesis_root,
            total_txs: 0,
            causal_txs: 0,
            finality_ms: 0,
            slash_events: 0,
        }
    }

    fn encode(&self, enc: &mut Encoder) {
        enc.write_str(&self.chain_id);
        enc.write_digest(&self.genesis_root);
        enc.write_u64(self.slot);
        enc.write_u64(self.epoch);
        enc.write_digest(&self.state_root);
        enc.write_u64(self.total_txs);
        enc.write_u64(self.causal_txs);
        enc.write_u64(self.finality_ms);
        enc.write_u64(self.slash_events);
    }

    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            chain_id: dec.read_str()?,
            genesis_root: dec.read_digest()?,
            slot: dec.read_u64()?,
            epoch: dec.read_u64()?,
            state_root: dec.read_digest()?,
            total_txs: dec.read_u64()?,
            causal_txs: dec.read_u64()?,
            finality_ms: dec.read_u64()?,
            slash_events: dec.read_u64()?,
        })
    }
}

/// Compact proof summary retained in a bounded ring buffer for `GET /proof/:slot`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SlotProofSummary {
    /// Slot height.
    pub slot: u64,
    /// Epoch index.
    pub epoch: u64,
    /// Previous 32-byte `StateRoot`.
    pub prev_state_root: Digest,
    /// Resulting 32-byte `StateRoot`.
    pub state_root: Digest,
    /// Batch Merkle root covering transitions in this slot.
    pub batch_merkle_root: Digest,
    /// Rolling nullifier accumulator root.
    pub nullifier_root: Digest,
    /// Folded quorum certificate digest.
    pub quorum_cert_digest: Digest,
    /// Number of transitions included in this slot.
    pub tx_count: u64,
    /// Burned base fees minted into `F_i` during this slot.
    pub fee_burned: u128,
    /// Folded tip proof size in bytes.
    pub tip_proof_bytes: u64,
    /// Measured finality latency in milliseconds.
    pub finality_ms: u64,
}

impl SlotProofSummary {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_u64(self.slot);
        enc.write_u64(self.epoch);
        enc.write_digest(&self.prev_state_root);
        enc.write_digest(&self.state_root);
        enc.write_digest(&self.batch_merkle_root);
        enc.write_digest(&self.nullifier_root);
        enc.write_digest(&self.quorum_cert_digest);
        enc.write_u64(self.tx_count);
        enc.write_u128(self.fee_burned);
        enc.write_u64(self.tip_proof_bytes);
        enc.write_u64(self.finality_ms);
    }

    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            slot: dec.read_u64()?,
            epoch: dec.read_u64()?,
            prev_state_root: dec.read_digest()?,
            state_root: dec.read_digest()?,
            batch_merkle_root: dec.read_digest()?,
            nullifier_root: dec.read_digest()?,
            quorum_cert_digest: dec.read_digest()?,
            tx_count: dec.read_u64()?,
            fee_burned: dec.read_u128()?,
            tip_proof_bytes: dec.read_u64()?,
            finality_ms: dec.read_u64()?,
        })
    }
}

/// Persisted LP bond + cooldown record paired with rolling 90-day `F_i` fee-burn state.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PersistedFolderRecord {
    /// Core economic state (`B_i`, `F_i`, `missed_epochs`, `slashed`).
    pub state: FolderState,
    /// Active unbonding liquidity awaiting cooldown expiry.
    pub unbonding_amount: u128,
    /// Earliest epoch at which `unbonding_amount` can withdraw.
    pub unlock_epoch: u64,
}

impl PersistedFolderRecord {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_digest(&self.state.id);
        enc.write_u128(self.state.lp_bond_b);
        enc.write_u128(self.state.burned_fee_f);
        enc.write_u64(self.state.missed_epochs);
        enc.write_bool(self.state.slashed);
        enc.write_u128(self.unbonding_amount);
        enc.write_u64(self.unlock_epoch);
    }

    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            state: FolderState {
                id: dec.read_digest()?,
                lp_bond_b: dec.read_u128()?,
                burned_fee_f: dec.read_u128()?,
                missed_epochs: dec.read_u64()?,
                slashed: dec.read_bool()?,
            },
            unbonding_amount: dec.read_u128()?,
            unlock_epoch: dec.read_u64()?,
        })
    }
}

/// Persisted faucet balance & rate-limit claim record.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct FaucetRecord {
    /// Cumulative testnet `tMOTE` granted.
    pub tmote_balance: u128,
    /// Cumulative mock `tMOTE/tUSDC` LP bond units granted.
    pub lp_bond_balance: u128,
    /// Unix timestamp (seconds) of the last faucet drip.
    pub last_claim_unix: u64,
}

/// Durably persisted consensus safety state written **before** releasing any proposal,
/// vote, or timeout signature (Item 2).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct PersistedConsensusState {
    /// Highest block height for which consensus state is tracked.
    pub highest_height: u64,
    /// Current consensus view at `highest_height`.
    pub current_view: u64,
    /// Highest `(height, view)` for which this validator signed a `Timeout` message.
    pub highest_timeout: Option<(u64, u64)>,
    /// Recorded `(height, view, phase_u8) -> block_hash` vote commitments (refuse double-voting).
    pub last_votes: BTreeMap<(u64, u64, u8), Digest>,
    /// Recorded `(height, view) -> proposal_digest` proposal commitments.
    pub last_proposals: BTreeMap<(u64, u64), Digest>,
    /// Highest durably locked `PrepareQC` for the current uncommitted height.
    pub locked_qc: Option<FoldedQuorumCert>,
}

impl PersistedConsensusState {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_u64(self.highest_height);
        enc.write_u64(self.current_view);
        match self.highest_timeout {
            Some((h, v)) => {
                enc.write_bool(true);
                enc.write_u64(h);
                enc.write_u64(v);
            }
            None => enc.write_bool(false),
        }
        enc.write_u32(self.last_votes.len() as u32);
        for (&(h, v, p), bh) in &self.last_votes {
            enc.write_u64(h);
            enc.write_u64(v);
            enc.write_u8(p);
            enc.write_digest(bh);
        }
        enc.write_u32(self.last_proposals.len() as u32);
        for (&(h, v), pd) in &self.last_proposals {
            enc.write_u64(h);
            enc.write_u64(v);
            enc.write_digest(pd);
        }
        match &self.locked_qc {
            Some(qc) => {
                enc.write_bool(true);
                enc.write_quorum_cert(qc);
            }
            None => enc.write_bool(false),
        }
    }

    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        let highest_height = dec.read_u64()?;
        let current_view = dec.read_u64()?;
        let highest_timeout = if dec.read_bool()? {
            Some((dec.read_u64()?, dec.read_u64()?))
        } else {
            None
        };
        let lv_len = dec.read_u32()? as usize;
        if lv_len > MAX_CONSENSUS_RECORDS {
            return Err(CodecError::LengthLimitExceeded("last_votes", lv_len));
        }
        let mut last_votes = BTreeMap::new();
        for _ in 0..lv_len {
            let h = dec.read_u64()?;
            let v = dec.read_u64()?;
            let p = dec.read_u8()?;
            let _ = VotePhase::from_u8(p)
                .ok_or(CodecError::InvalidTag("VotePhase", u32::from(p)))?;
            let bh = dec.read_digest()?;
            last_votes.insert((h, v, p), bh);
        }
        let lp_len = dec.read_u32()? as usize;
        if lp_len > MAX_CONSENSUS_RECORDS {
            return Err(CodecError::LengthLimitExceeded("last_proposals", lp_len));
        }
        let mut last_proposals = BTreeMap::new();
        for _ in 0..lp_len {
            let h = dec.read_u64()?;
            let v = dec.read_u64()?;
            let pd = dec.read_digest()?;
            last_proposals.insert((h, v), pd);
        }
        let locked_qc = if dec.read_bool()? {
            Some(dec.read_quorum_cert()?)
        } else {
            None
        };
        Ok(Self {
            highest_height,
            current_view,
            highest_timeout,
            last_votes,
            last_proposals,
            locked_qc,
        })
    }

    fn prune_committed(&mut self, committed_height: u64) {
        self.last_votes.retain(|&(h, _, _), _| h > committed_height);
        self.last_proposals.retain(|&(h, _), _| h > committed_height);
        if self
            .highest_timeout
            .is_some_and(|(th, _)| th <= committed_height)
        {
            self.highest_timeout = None;
        }
        if self
            .locked_qc
            .as_ref()
            .is_some_and(|qc| qc.block_height <= committed_height)
        {
            self.locked_qc = None;
        }
        let next_h = committed_height.saturating_add(1);
        if next_h > self.highest_height {
            self.highest_height = next_h;
            self.current_view = 0;
        }
    }
}

/// Complete finalized block mutation bundle committed in **one** atomic WAL record (Item 3).
#[derive(Clone, Debug)]
pub struct BlockCommitBatch {
    /// Updated chain metadata (`slot`, `epoch`, `state_root`, `total_txs`, `finality_ms`).
    pub meta: ChainMeta,
    /// Finalized v3 block proof.
    pub block_proof: BlockProof,
    /// Verified transactions belonging to this block (retained for catch-up sync).
    pub transactions: Vec<TransitionProof>,
    /// Compact slot proof summary for `GET /proof/:slot`.
    pub summary: SlotProofSummary,
    /// Updated client witness objects (`(leaf_index, next_object)`).
    pub witnesses: Vec<(u64, StateObject)>,
    /// Nullifiers spent by transitions in this block.
    pub nullifiers: Vec<Nullifier>,
    /// Updated Folder economic records (fee burns, missed epochs, slashing).
    pub folders: Vec<PersistedFolderRecord>,
    /// Newly processed `(height, folder_id)` equivocation markers.
    pub equivocations: Vec<(u64, Digest)>,
}

impl BlockCommitBatch {
    fn encode(&self, enc: &mut Encoder) {
        self.meta.encode(enc);
        enc.write_block_proof(&self.block_proof);
        enc.write_u32(self.transactions.len() as u32);
        for tx in &self.transactions {
            enc.write_transition_proof(tx);
        }
        self.summary.encode(enc);
        enc.write_u32(self.witnesses.len() as u32);
        for (idx, obj) in &self.witnesses {
            enc.write_u64(*idx);
            enc.write_state_object(obj);
        }
        enc.write_u32(self.nullifiers.len() as u32);
        for n in &self.nullifiers {
            enc.write_nullifier(n);
        }
        enc.write_u32(self.folders.len() as u32);
        for f in &self.folders {
            f.encode(enc);
        }
        enc.write_u32(self.equivocations.len() as u32);
        for (h, fid) in &self.equivocations {
            enc.write_u64(*h);
            enc.write_digest(fid);
        }
    }

    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        let meta = ChainMeta::decode(dec)?;
        let block_proof = dec.read_block_proof()?;
        let tx_len = dec.read_u32()? as usize;
        if tx_len > 64 {
            return Err(CodecError::LengthLimitExceeded("commit_batch_txs", tx_len));
        }
        let mut transactions = Vec::with_capacity(tx_len);
        for _ in 0..tx_len {
            transactions.push(dec.read_transition_proof()?);
        }
        let summary = SlotProofSummary::decode(dec)?;
        let wit_len = dec.read_u32()? as usize;
        if wit_len > MAX_CODEC_VEC_LEN {
            return Err(CodecError::LengthLimitExceeded("commit_batch_witnesses", wit_len));
        }
        let mut witnesses = Vec::with_capacity(wit_len.min(64));
        for _ in 0..wit_len {
            witnesses.push((dec.read_u64()?, dec.read_state_object()?));
        }
        let null_len = dec.read_u32()? as usize;
        if null_len > MAX_CODEC_VEC_LEN {
            return Err(CodecError::LengthLimitExceeded("commit_batch_nullifiers", null_len));
        }
        let mut nullifiers = Vec::with_capacity(null_len.min(64));
        for _ in 0..null_len {
            nullifiers.push(dec.read_nullifier()?);
        }
        let f_len = dec.read_u32()? as usize;
        if f_len > MAX_CODEC_VEC_LEN {
            return Err(CodecError::LengthLimitExceeded("commit_batch_folders", f_len));
        }
        let mut folders = Vec::with_capacity(f_len.min(64));
        for _ in 0..f_len {
            folders.push(PersistedFolderRecord::decode(dec)?);
        }
        let eq_len = dec.read_u32()? as usize;
        if eq_len > MAX_CODEC_VEC_LEN {
            return Err(CodecError::LengthLimitExceeded("commit_batch_equivocations", eq_len));
        }
        let mut equivocations = Vec::with_capacity(eq_len.min(64));
        for _ in 0..eq_len {
            equivocations.push((dec.read_u64()?, dec.read_digest()?));
        }
        Ok(Self {
            meta,
            block_proof,
            transactions,
            summary,
            witnesses,
            nullifiers,
            folders,
            equivocations,
        })
    }
}

/// Errors produced by embedded storage operations or integrity checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageError {
    /// Underlying filesystem error.
    Io(String),
    /// Binary decoding error.
    Codec(CodecError),
    /// Snapshot header magic or BLAKE3 integrity checksum did not match.
    CorruptedSnapshot(&'static str),
    /// Consensus safety rule refused to persist a conflicting/stale vote, proposal, or timeout.
    ConsensusViolation(&'static str),
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(m) => write!(f, "storage I/O error: {m}"),
            Self::Codec(e) => write!(f, "storage codec error: {e}"),
            Self::CorruptedSnapshot(m) => write!(f, "corrupted storage snapshot: {m}"),
            Self::ConsensusViolation(m) => write!(f, "consensus persistence violation: {m}"),
        }
    }
}

impl std::error::Error for StorageError {}

impl From<CodecError> for StorageError {
    fn from(value: CodecError) -> Self {
        Self::Codec(value)
    }
}

/// Modular persistence trait mirroring `redb` table semantics.
pub trait StorageBackend {
    /// Returns persisted chain metadata.
    fn meta(&self) -> &ChainMeta;
    /// Updates persisted chain metadata.
    fn put_meta(&mut self, meta: ChainMeta) -> Result<(), StorageError>;
    /// Persists the latest constant-size `BlockProof`.
    fn put_latest_block_proof(&mut self, proof: BlockProof) -> Result<(), StorageError>;
    /// Reads the latest `BlockProof`, if any.
    fn latest_block_proof(&self) -> Option<&BlockProof>;
    /// Records a spent causal nullifier.
    fn insert_nullifier(&mut self, nullifier: Nullifier) -> Result<(), StorageError>;
    /// Checks whether a causal nullifier is already recorded.
    fn has_nullifier(&self, nullifier: &Nullifier) -> bool;
    /// Stores a local client witness `StateObject`.
    fn put_witness(&mut self, leaf_index: u64, obj: StateObject) -> Result<(), StorageError>;
    /// Persists a Folder's active LP bond, cooldown state, and rolling `F_i` ledger entry.
    fn put_folder(&mut self, record: PersistedFolderRecord) -> Result<(), StorageError>;
    /// Flushes and compacts WAL into an atomic checksummed snapshot.
    fn checkpoint(&mut self) -> Result<(), StorageError>;
}

struct DbState {
    meta: ChainMeta,
    latest_block_proof: Option<BlockProof>,
    summaries: BTreeMap<u64, SlotProofSummary>,
    nullifiers: BTreeSet<Nullifier>,
    witnesses: BTreeMap<u64, StateObject>,
    folders: BTreeMap<Digest, PersistedFolderRecord>,
    faucet: BTreeMap<String, FaucetRecord>,
    seen_equivocations: BTreeSet<(u64, Digest)>,
    recent_blocks: BTreeMap<u64, (BlockProof, Vec<TransitionProof>)>,
    consensus: PersistedConsensusState,
}

impl DbState {
    fn empty(default_meta: ChainMeta) -> Self {
        Self {
            meta: default_meta,
            latest_block_proof: None,
            summaries: BTreeMap::new(),
            nullifiers: BTreeSet::new(),
            witnesses: BTreeMap::new(),
            folders: BTreeMap::new(),
            faucet: BTreeMap::new(),
            seen_equivocations: BTreeSet::new(),
            recent_blocks: BTreeMap::new(),
            consensus: PersistedConsensusState::default(),
        }
    }

    fn apply_commit_batch(&mut self, batch: BlockCommitBatch) {
        let committed_height = batch.block_proof.height;
        self.meta = batch.meta;
        self.latest_block_proof = Some(batch.block_proof.clone());
        self.summaries.insert(batch.summary.slot, batch.summary);
        while self.summaries.len() > MAX_RETAINED_SUMMARIES {
            if let Some(&oldest) = self.summaries.keys().next() {
                self.summaries.remove(&oldest);
            }
        }
        for (idx, obj) in batch.witnesses {
            self.witnesses.insert(idx, obj);
        }
        for n in batch.nullifiers {
            self.nullifiers.insert(n);
        }
        for f in batch.folders {
            self.folders.insert(f.state.id, f);
        }
        for (h, fid) in batch.equivocations {
            self.seen_equivocations.insert((h, fid));
        }
        self.recent_blocks
            .insert(committed_height, (batch.block_proof, batch.transactions));
        while self.recent_blocks.len() > MAX_RETAINED_BLOCKS {
            if let Some(&oldest) = self.recent_blocks.keys().next() {
                self.recent_blocks.remove(&oldest);
            }
        }
        self.consensus.prune_committed(committed_height);
    }

    fn encode_snapshot(&self) -> Vec<u8> {
        let mut enc = Encoder::new();
        self.meta.encode(&mut enc);
        match &self.latest_block_proof {
            None => enc.write_bool(false),
            Some(bp) => {
                enc.write_bool(true);
                enc.write_block_proof(bp);
            }
        }
        enc.write_u32(self.summaries.len() as u32);
        for s in self.summaries.values() {
            s.encode(&mut enc);
        }
        enc.write_u32(self.nullifiers.len() as u32);
        for n in &self.nullifiers {
            enc.write_nullifier(n);
        }
        enc.write_u32(self.witnesses.len() as u32);
        for (&idx, obj) in &self.witnesses {
            enc.write_u64(idx);
            enc.write_state_object(obj);
        }
        enc.write_u32(self.folders.len() as u32);
        for rec in self.folders.values() {
            rec.encode(&mut enc);
        }
        enc.write_u32(self.faucet.len() as u32);
        for (addr, rec) in &self.faucet {
            enc.write_str(addr);
            enc.write_u128(rec.tmote_balance);
            enc.write_u128(rec.lp_bond_balance);
            enc.write_u64(rec.last_claim_unix);
        }
        enc.write_u32(self.seen_equivocations.len() as u32);
        for &(h, fid) in &self.seen_equivocations {
            enc.write_u64(h);
            enc.write_digest(&fid);
        }
        enc.write_u32(self.recent_blocks.len() as u32);
        for (bp, txs) in self.recent_blocks.values() {
            enc.write_block_proof(bp);
            enc.write_u32(txs.len() as u32);
            for tx in txs {
                enc.write_transition_proof(tx);
            }
        }
        self.consensus.encode(&mut enc);
        let body = enc.finish();
        let checksum = blake3_hash(&body);
        let mut file_bytes = Vec::with_capacity(8 + 4 + body.len() + 32);
        file_bytes.extend_from_slice(SNAPSHOT_MAGIC);
        file_bytes.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
        file_bytes.extend_from_slice(&body);
        file_bytes.extend_from_slice(checksum.as_bytes());
        file_bytes
    }

    fn decode_snapshot(bytes: &[u8]) -> Result<Self, StorageError> {
        if bytes.len() < 8 + 4 + 32 {
            return Err(StorageError::CorruptedSnapshot("snapshot too short"));
        }
        if &bytes[0..8] != SNAPSHOT_MAGIC {
            return Err(StorageError::CorruptedSnapshot("invalid magic header"));
        }
        let version = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if version != SNAPSHOT_VERSION {
            return Err(StorageError::CorruptedSnapshot("unsupported schema version"));
        }
        let body_end = bytes.len() - 32;
        let body = &bytes[12..body_end];
        let expected_cksum = &bytes[body_end..];
        let computed = blake3_hash(body);
        if !ct_eq(computed.as_bytes(), expected_cksum) {
            return Err(StorageError::CorruptedSnapshot("BLAKE3 checksum mismatch"));
        }

        let mut dec = Decoder::new(body);
        let meta = ChainMeta::decode(&mut dec)?;
        let latest_block_proof = if dec.read_bool()? {
            Some(dec.read_block_proof()?)
        } else {
            None
        };
        let sum_len = read_bounded_len(&mut dec, "summaries")?;
        let mut summaries = BTreeMap::new();
        for _ in 0..sum_len {
            let s = SlotProofSummary::decode(&mut dec)?;
            summaries.insert(s.slot, s);
        }
        let null_len = read_bounded_len(&mut dec, "nullifiers")?;
        let mut nullifiers = BTreeSet::new();
        for _ in 0..null_len {
            nullifiers.insert(dec.read_nullifier()?);
        }
        let wit_len = read_bounded_len(&mut dec, "witnesses")?;
        let mut witnesses = BTreeMap::new();
        for _ in 0..wit_len {
            let idx = dec.read_u64()?;
            let obj = dec.read_state_object()?;
            witnesses.insert(idx, obj);
        }
        let f_len = read_bounded_len(&mut dec, "folders")?;
        let mut folders = BTreeMap::new();
        for _ in 0..f_len {
            let rec = PersistedFolderRecord::decode(&mut dec)?;
            folders.insert(rec.state.id, rec);
        }
        let fc_len = read_bounded_len(&mut dec, "faucet")?;
        let mut faucet = BTreeMap::new();
        for _ in 0..fc_len {
            let addr = dec.read_str()?;
            let rec = FaucetRecord {
                tmote_balance: dec.read_u128()?,
                lp_bond_balance: dec.read_u128()?,
                last_claim_unix: dec.read_u64()?,
            };
            faucet.insert(addr, rec);
        }
        let eq_len = read_bounded_len(&mut dec, "equivocations")?;
        let mut seen_equivocations = BTreeSet::new();
        for _ in 0..eq_len {
            let h = dec.read_u64()?;
            let fid = dec.read_digest()?;
            seen_equivocations.insert((h, fid));
        }
        let rb_len = dec.read_u32()? as usize;
        if rb_len > MAX_RETAINED_BLOCKS {
            return Err(StorageError::Codec(CodecError::LengthLimitExceeded(
                "recent_blocks",
                rb_len,
            )));
        }
        let mut recent_blocks = BTreeMap::new();
        for _ in 0..rb_len {
            let bp = dec.read_block_proof()?;
            let tx_len = dec.read_u32()? as usize;
            if tx_len > 64 {
                return Err(StorageError::Codec(CodecError::LengthLimitExceeded(
                    "recent_block_txs",
                    tx_len,
                )));
            }
            let mut txs = Vec::with_capacity(tx_len);
            for _ in 0..tx_len {
                txs.push(dec.read_transition_proof()?);
            }
            recent_blocks.insert(bp.height, (bp, txs));
        }
        let consensus = PersistedConsensusState::decode(&mut dec)?;
        dec.ensure_finished()?;
        Ok(Self {
            meta,
            latest_block_proof,
            summaries,
            nullifiers,
            witnesses,
            folders,
            faucet,
            seen_equivocations,
            recent_blocks,
            consensus,
        })
    }

    fn apply_wal_entry(&mut self, tag: u8, payload: &[u8]) -> Result<(), StorageError> {
        let mut dec = Decoder::new(payload);
        match tag {
            WAL_TAG_META => {
                self.meta = ChainMeta::decode(&mut dec)?;
            }
            WAL_TAG_BLOCK => {
                self.latest_block_proof = Some(dec.read_block_proof()?);
            }
            WAL_TAG_NULLIFIER => {
                self.nullifiers.insert(dec.read_nullifier()?);
            }
            WAL_TAG_WITNESS => {
                let idx = dec.read_u64()?;
                let obj = dec.read_state_object()?;
                self.witnesses.insert(idx, obj);
            }
            WAL_TAG_FOLDER => {
                let rec = PersistedFolderRecord::decode(&mut dec)?;
                self.folders.insert(rec.state.id, rec);
            }
            WAL_TAG_FAUCET => {
                let addr = dec.read_str()?;
                let rec = FaucetRecord {
                    tmote_balance: dec.read_u128()?,
                    lp_bond_balance: dec.read_u128()?,
                    last_claim_unix: dec.read_u64()?,
                };
                self.faucet.insert(addr, rec);
            }
            WAL_TAG_SUMMARY => {
                let s = SlotProofSummary::decode(&mut dec)?;
                self.summaries.insert(s.slot, s);
                while self.summaries.len() > MAX_RETAINED_SUMMARIES {
                    if let Some(&oldest) = self.summaries.keys().next() {
                        self.summaries.remove(&oldest);
                    }
                }
            }
            WAL_TAG_EQUIVOCATION => {
                let h = dec.read_u64()?;
                let fid = dec.read_digest()?;
                self.seen_equivocations.insert((h, fid));
            }
            WAL_TAG_RECENT_BLOCK => {
                let bp = dec.read_block_proof()?;
                let tx_len = dec.read_u32()? as usize;
                if tx_len > 64 {
                    return Err(StorageError::Codec(CodecError::LengthLimitExceeded(
                        "recent_block_txs",
                        tx_len,
                    )));
                }
                let mut txs = Vec::with_capacity(tx_len);
                for _ in 0..tx_len {
                    txs.push(dec.read_transition_proof()?);
                }
                self.recent_blocks.insert(bp.height, (bp, txs));
                while self.recent_blocks.len() > MAX_RETAINED_BLOCKS {
                    if let Some(&oldest) = self.recent_blocks.keys().next() {
                        self.recent_blocks.remove(&oldest);
                    }
                }
            }
            WAL_TAG_CONSENSUS => {
                self.consensus = PersistedConsensusState::decode(&mut dec)?;
            }
            WAL_TAG_COMMIT_BATCH => {
                let batch = BlockCommitBatch::decode(&mut dec)?;
                dec.ensure_finished()?;
                self.apply_commit_batch(batch);
                return Ok(());
            }
            other => {
                return Err(StorageError::Codec(CodecError::InvalidTag(
                    "WAL",
                    u32::from(other),
                )));
            }
        }
        dec.ensure_finished()?;
        Ok(())
    }
}

fn read_bounded_len(dec: &mut Decoder<'_>, label: &'static str) -> Result<usize, CodecError> {
    let n = dec.read_u32()? as usize;
    if n > MAX_CODEC_VEC_LEN * 4 {
        return Err(CodecError::LengthLimitExceeded(label, n));
    }
    Ok(n)
}

/// Crash-safe embedded stateless store backed by `state.db` + `wal.log`.
pub struct MoteStore {
    dir: PathBuf,
    snapshot_path: PathBuf,
    wal_path: PathBuf,
    wal_file: File,
    wal_entries_since_checkpoint: usize,
    state: DbState,
}

impl MoteStore {
    /// Opens an existing store at `dir`, recovering from `state.db` + valid `wal.log` entries,
    /// or initializes a new store with `default_meta`.
    pub fn open(dir: impl AsRef<Path>, default_meta: ChainMeta) -> Result<Self, StorageError> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir).map_err(|e| StorageError::Io(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }
        let snapshot_path = dir.join("state.db");
        let wal_path = dir.join("wal.log");

        let open_regular_bounded = |path: &Path, label: &'static str| -> Result<Vec<u8>, StorageError> {
            let lmeta = fs::symlink_metadata(path).map_err(|e| StorageError::Io(e.to_string()))?;
            if !lmeta.file_type().is_file() {
                return Err(StorageError::CorruptedSnapshot(label));
            }
            let mut opts = OpenOptions::new();
            opts.read(true);
            #[cfg(target_os = "linux")]
            {
                use std::os::unix::fs::OpenOptionsExt;
                // O_NOFOLLOW | O_NONBLOCK prevents symlink swaps and FIFO hangs.
                #[cfg(target_arch = "aarch64")]
                const O_NOFOLLOW: i32 = 0x8000;
                #[cfg(not(target_arch = "aarch64"))]
                const O_NOFOLLOW: i32 = 0x20000;
                const O_NONBLOCK: i32 = 0x800;
                opts.custom_flags(O_NOFOLLOW | O_NONBLOCK);
            }
            let f = opts.open(path).map_err(|e| StorageError::Io(e.to_string()))?;
            let meta = f.metadata().map_err(|e| StorageError::Io(e.to_string()))?;
            if !meta.is_file() || meta.len() > MAX_STORAGE_FILE_BYTES {
                return Err(StorageError::CorruptedSnapshot(label));
            }
            let mut bytes = Vec::new();
            f.take(MAX_STORAGE_FILE_BYTES.saturating_add(1))
                .read_to_end(&mut bytes)
                .map_err(|e| StorageError::Io(e.to_string()))?;
            if (bytes.len() as u64) > MAX_STORAGE_FILE_BYTES {
                return Err(StorageError::CorruptedSnapshot(label));
            }
            Ok(bytes)
        };

        let mut state = if fs::symlink_metadata(&snapshot_path).is_ok() {
            let bytes = open_regular_bounded(&snapshot_path, "invalid or oversized snapshot")?;
            let decoded = DbState::decode_snapshot(&bytes)?;
            if !default_meta.chain_id.is_empty()
                && (decoded.meta.chain_id != default_meta.chain_id
                    || decoded.meta.genesis_root != default_meta.genesis_root)
            {
                return Err(StorageError::CorruptedSnapshot(
                    "snapshot chain_id or genesis_root mismatch",
                ));
            }
            decoded
        } else {
            DbState::empty(default_meta)
        };

        // Replay valid WAL entries; fail closed on oversized WAL, FIFO, or symlink.
        let mut replayed = 0usize;
        let mut wal_had_garbage = false;
        if fs::symlink_metadata(&wal_path).is_ok() {
            let wal_bytes = open_regular_bounded(&wal_path, "invalid or oversized WAL")?;
            let mut pos = 0usize;
            while pos + 4 + 1 + 32 <= wal_bytes.len() {
                let len = u32::from_le_bytes([
                    wal_bytes[pos],
                    wal_bytes[pos + 1],
                    wal_bytes[pos + 2],
                    wal_bytes[pos + 3],
                ]) as usize;
                let tag = wal_bytes[pos + 4];
                let end_payload = match (pos + 5).checked_add(len) {
                    Some(v) => v,
                    None => break,
                };
                let end_rec = match end_payload.checked_add(32) {
                    Some(v) => v,
                    None => break,
                };
                if end_rec > wal_bytes.len() {
                    break; // Torn trailing WAL record from crash.
                }
                let payload = &wal_bytes[pos + 5..end_payload];
                let cksum = &wal_bytes[end_payload..end_rec];
                let mut hash_input = Vec::with_capacity(1 + payload.len());
                hash_input.push(tag);
                hash_input.extend_from_slice(payload);
                if !ct_eq(blake3_hash(&hash_input).as_bytes(), cksum) {
                    break; // Corrupted trailing WAL record.
                }
                if state.apply_wal_entry(tag, payload).is_err() {
                    break;
                }
                pos = end_rec;
                replayed += 1;
            }
            if pos < wal_bytes.len() {
                wal_had_garbage = true;
            }
        }

        let mut wal_opts = OpenOptions::new();
        wal_opts.create(true).read(true).append(true);
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::OpenOptionsExt;
            #[cfg(target_arch = "aarch64")]
            const O_NOFOLLOW: i32 = 0x8000;
            #[cfg(not(target_arch = "aarch64"))]
            const O_NOFOLLOW: i32 = 0x20000;
            wal_opts.custom_flags(O_NOFOLLOW);
        }
        let wal_file = wal_opts
            .open(&wal_path)
            .map_err(|e| StorageError::Io(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&wal_path, fs::Permissions::from_mode(0o600));
        }

        let mut store = Self {
            dir,
            snapshot_path,
            wal_path,
            wal_file,
            wal_entries_since_checkpoint: replayed,
            state,
        };
        if !store.snapshot_path.exists() || replayed > 0 || wal_had_garbage {
            store.checkpoint()?;
        }
        Ok(store)
    }

    fn append_wal(&mut self, tag: u8, payload: &[u8]) -> Result<(), StorageError> {
        let len_u32 = u32::try_from(payload.len())
            .map_err(|_| StorageError::CorruptedSnapshot("WAL payload exceeds u32"))?;
        let mut hash_input = Vec::with_capacity(1 + payload.len());
        hash_input.push(tag);
        hash_input.extend_from_slice(payload);
        let cksum = blake3_hash(&hash_input);

        let mut frame = Vec::with_capacity(4 + 1 + payload.len() + 32);
        frame.extend_from_slice(&len_u32.to_le_bytes());
        frame.push(tag);
        frame.extend_from_slice(payload);
        frame.extend_from_slice(cksum.as_bytes());

        // Capture pre-write offset so partial writes roll back both size and fd cursor.
        let pre_len = self
            .wal_file
            .metadata()
            .map_err(|e| StorageError::Io(e.to_string()))?
            .len();
        let res = (|| -> std::io::Result<()> {
            maybe_fail!(Failpoint::WalWrite)?;
            self.wal_file.write_all(&frame)?;
            maybe_fail!(Failpoint::WalSync)?;
            self.wal_file.sync_all()
        })();
        if let Err(e) = res {
            let _ = self.wal_file.set_len(pre_len);
            let _ = self.wal_file.seek(SeekFrom::Start(pre_len));
            let _ = self.wal_file.sync_all();
            return Err(StorageError::Io(e.to_string()));
        }
        self.wal_entries_since_checkpoint += 1;
        Ok(())
    }

    /// Triggers automatic checkpoint strictly *after* in-memory `self.state` reflects the latest WAL write.
    fn maybe_checkpoint(&mut self) -> Result<(), StorageError> {
        if self.wal_entries_since_checkpoint >= 64 {
            self.checkpoint()?;
        }
        Ok(())
    }

    /// Returns the durably persisted consensus safety state.
    pub fn consensus_state(&self) -> &PersistedConsensusState {
        &self.state.consensus
    }

    /// Persists an updated [`PersistedConsensusState`] via an fsynced WAL entry.
    pub fn persist_consensus_state(
        &mut self,
        next: PersistedConsensusState,
    ) -> Result<(), StorageError> {
        if next.last_votes.len() > MAX_CONSENSUS_RECORDS
            || next.last_proposals.len() > MAX_CONSENSUS_RECORDS
        {
            return Err(StorageError::ConsensusViolation("consensus record cap reached"));
        }
        let mut enc = Encoder::new();
        next.encode(&mut enc);
        self.append_wal(WAL_TAG_CONSENSUS, &enc.finish())?;
        self.state.consensus = next;
        self.maybe_checkpoint()?;
        Ok(())
    }

    /// Durably records a leader proposal **before** the signer releases its PQ signature.
    pub fn record_proposal_before_sign(
        &mut self,
        height: u64,
        view: u64,
        proposal_digest: Digest,
    ) -> Result<(), StorageError> {
        let mut next = self.state.consensus.clone();
        if let Some(prev) = next.last_proposals.get(&(height, view)) {
            if *prev != proposal_digest {
                return Err(StorageError::ConsensusViolation(
                    "conflicting proposal already persisted for (height, view)",
                ));
            }
            return Err(StorageError::ConsensusViolation(
                "proposal already persisted for (height, view)",
            ));
        }
        if next
            .highest_timeout
            .is_some_and(|(th, tv)| th > height || (th == height && view <= tv))
        {
            return Err(StorageError::ConsensusViolation(
                "refusing to propose at or below timed-out view",
            ));
        }
        if height > next.highest_height {
            next.highest_height = height;
            next.current_view = view;
        } else if height == next.highest_height && view > next.current_view {
            next.current_view = view;
        }
        next.last_proposals.insert((height, view), proposal_digest);
        self.persist_consensus_state(next)
    }

    /// Durably records a vote (and optional `PrepareQC` lock) **before** releasing the vote signature.
    pub fn record_vote_before_sign(
        &mut self,
        height: u64,
        view: u64,
        phase: VotePhase,
        block_hash: Digest,
        lock_qc: Option<FoldedQuorumCert>,
    ) -> Result<(), StorageError> {
        let mut next = self.state.consensus.clone();
        if next
            .highest_timeout
            .is_some_and(|(th, tv)| th > height || (th == height && view <= tv))
        {
            return Err(StorageError::ConsensusViolation(
                "refusing to vote at or below timed-out view",
            ));
        }
        if next.last_votes.contains_key(&(height, view, phase.to_u8())) {
            return Err(StorageError::ConsensusViolation(
                "vote already persisted for (height, view, phase)",
            ));
        }
        if let Some(lqc) = &lock_qc {
            if lqc.phase != VotePhase::Prepare
                || lqc.block_height != height
                || lqc.view > view
                || (lqc.view == view && phase == VotePhase::Commit && lqc.block_hash != block_hash)
            {
                return Err(StorageError::ConsensusViolation(
                    "invalid PrepareQC lock attached to vote",
                ));
            }
            if phase == VotePhase::Prepare && lqc.view == view {
                return Err(StorageError::ConsensusViolation(
                    "Prepare justification must come from a strictly prior view",
                ));
            }
            if phase == VotePhase::Commit && lqc.view != view {
                return Err(StorageError::ConsensusViolation(
                    "Commit vote must lock the PrepareQC for the same view",
                ));
            }
            if lqc.block_hash == block_hash {
                let can_update = next
                    .locked_qc
                    .as_ref()
                    .is_none_or(|cur| cur.block_height < height || lqc.view > cur.view);
                if can_update {
                    next.locked_qc = Some(lqc.clone());
                }
            }
        } else if phase == VotePhase::Commit {
            return Err(StorageError::ConsensusViolation(
                "Commit vote requires a persisted PrepareQC lock",
            ));
        }
        if let Some(cur_lock) = &next.locked_qc {
            if cur_lock.block_height == height && cur_lock.block_hash != block_hash {
                return Err(StorageError::ConsensusViolation(
                    "vote conflicts with durably locked PrepareQC",
                ));
            }
        }
        if height > next.highest_height {
            next.highest_height = height;
            next.current_view = view;
        } else if height == next.highest_height && view > next.current_view {
            next.current_view = view;
        }
        next.last_votes.insert((height, view, phase.to_u8()), block_hash);
        self.persist_consensus_state(next)
    }

    /// Durably records a view-change timeout **before** releasing the timeout signature.
    pub fn record_timeout_before_sign(
        &mut self,
        height: u64,
        view: u64,
        high_prepare_qc: Option<FoldedQuorumCert>,
    ) -> Result<(), StorageError> {
        let mut next = self.state.consensus.clone();
        if next
            .highest_timeout
            .is_some_and(|(th, tv)| th > height || (th == height && view <= tv))
        {
            return Err(StorageError::ConsensusViolation(
                "timeout already persisted for this or higher (height, view)",
            ));
        }
        if let Some(hqc) = high_prepare_qc {
            if hqc.phase != VotePhase::Prepare || hqc.block_height != height || hqc.view > view {
                return Err(StorageError::ConsensusViolation(
                    "invalid high_prepare_qc attached to timeout",
                ));
            }
            let can_update = next
                .locked_qc
                .as_ref()
                .is_none_or(|cur| cur.block_height < height || hqc.view >= cur.view);
            if can_update {
                next.locked_qc = Some(hqc);
            }
        }
        next.highest_timeout = Some((height, view));
        next.highest_height = next.highest_height.max(height);
        if height == next.highest_height {
            next.current_view = next.current_view.max(view.saturating_add(1));
        }
        self.persist_consensus_state(next)
    }

    /// Commits all mutations of a finalized block in **one** length-prefixed, BLAKE3-checksummed,
    /// fsynced `WAL_TAG_COMMIT_BATCH` record so a crash at any step recovers either entirely at
    /// `height - 1` or entirely at `height` (Item 3).
    pub fn commit_block_atomic(&mut self, batch: BlockCommitBatch) -> Result<(), StorageError> {
        if batch.transactions.len() > 64 {
            return Err(StorageError::Codec(CodecError::LengthLimitExceeded(
                "commit_batch_txs",
                batch.transactions.len(),
            )));
        }
        let mut enc = Encoder::new();
        batch.encode(&mut enc);
        self.append_wal(WAL_TAG_COMMIT_BATCH, &enc.finish())?;
        self.state.apply_commit_batch(batch);
        self.maybe_checkpoint()?;
        Ok(())
    }

    /// Persists a compact slot proof summary in the bounded ring cache.
    pub fn put_slot_summary(&mut self, summary: SlotProofSummary) -> Result<(), StorageError> {
        let mut enc = Encoder::new();
        summary.encode(&mut enc);
        let bytes = enc.finish();
        self.append_wal(WAL_TAG_SUMMARY, &bytes)?;
        self.state.summaries.insert(summary.slot, summary);
        while self.state.summaries.len() > MAX_RETAINED_SUMMARIES {
            if let Some(&oldest) = self.state.summaries.keys().next() {
                self.state.summaries.remove(&oldest);
            }
        }
        self.maybe_checkpoint()?;
        Ok(())
    }

    /// Looks up a retained slot proof summary by slot number.
    pub fn get_slot_summary(&self, slot: u64) -> Option<&SlotProofSummary> {
        self.state.summaries.get(&slot)
    }

    /// Reads a cached client `StateObject` witness.
    pub fn get_witness(&self, leaf_index: u64) -> Option<&StateObject> {
        self.state.witnesses.get(&leaf_index)
    }

    /// Reads a persisted Folder bond & rolling `F_i` record.
    pub fn get_folder(&self, id: &Digest) -> Option<&PersistedFolderRecord> {
        self.state.folders.get(id)
    }

    /// Returns all persisted Folder records.
    pub fn all_folders(&self) -> Vec<PersistedFolderRecord> {
        self.state.folders.values().copied().collect()
    }

    /// Reads a persisted faucet claim record for `recipient`.
    pub fn get_faucet_record(&self, recipient: &str) -> FaucetRecord {
        self.state.faucet.get(recipient).copied().unwrap_or_default()
    }

    /// Prunes expired faucet cooldown entries so attackers cannot lock out the faucet,
    /// persisting a snapshot checkpoint if any entries were removed.
    pub fn prune_expired_faucet(
        &mut self,
        now_unix: u64,
        cooldown_secs: u64,
    ) -> Result<usize, StorageError> {
        let before = self.state.faucet.len();
        self.state
            .faucet
            .retain(|_, rec| now_unix.saturating_sub(rec.last_claim_unix) < cooldown_secs);
        let removed = before.saturating_sub(self.state.faucet.len());
        if removed > 0 {
            self.checkpoint()?;
        }
        Ok(removed)
    }

    /// Updates a persisted faucet claim record (bounded key length and table cap).
    pub fn put_faucet_record(
        &mut self,
        recipient: &str,
        record: FaucetRecord,
    ) -> Result<(), StorageError> {
        if recipient.len() > 128 {
            return Err(StorageError::CorruptedSnapshot("faucet recipient exceeds 128 bytes"));
        }
        if !self.state.faucet.contains_key(recipient) && self.state.faucet.len() >= 4096 {
            return Err(StorageError::CorruptedSnapshot("faucet ledger capacity reached"));
        }
        let mut enc = Encoder::new();
        enc.write_str(recipient);
        enc.write_u128(record.tmote_balance);
        enc.write_u128(record.lp_bond_balance);
        enc.write_u64(record.last_claim_unix);
        self.append_wal(WAL_TAG_FAUCET, &enc.finish())?;
        self.state.faucet.insert(recipient.to_string(), record);
        self.maybe_checkpoint()?;
        Ok(())
    }

    /// Records an `(height, folder_id)` equivocation event durably for replay-safe slashing.
    /// Returns `true` if newly inserted or `false` if already recorded.
    pub fn put_equivocation(&mut self, height: u64, folder_id: Digest) -> Result<bool, StorageError> {
        if self.state.seen_equivocations.contains(&(height, folder_id)) {
            return Ok(false);
        }
        if self.state.seen_equivocations.len() >= MAX_CODEC_VEC_LEN * 4 {
            return Err(StorageError::CorruptedSnapshot("equivocation table limit reached"));
        }
        let mut enc = Encoder::new();
        enc.write_u64(height);
        enc.write_digest(&folder_id);
        self.append_wal(WAL_TAG_EQUIVOCATION, &enc.finish())?;
        self.state.seen_equivocations.insert((height, folder_id));
        self.maybe_checkpoint()?;
        Ok(true)
    }

    /// Checks whether an equivocation for `(height, folder_id)` has already been slashed.
    pub fn has_equivocation(&self, height: u64, folder_id: &Digest) -> bool {
        self.state.seen_equivocations.contains(&(height, *folder_id))
    }

    /// Returns all persisted `(height, folder_id)` equivocation records.
    pub fn seen_equivocations(&self) -> &BTreeSet<(u64, Digest)> {
        &self.state.seen_equivocations
    }

    /// Retains a finalized block and its full v2 transactions in the bounded catch-up ring buffer.
    pub fn put_recent_block(
        &mut self,
        proof: BlockProof,
        txs: Vec<TransitionProof>,
    ) -> Result<(), StorageError> {
        if txs.len() > 64 {
            return Err(StorageError::Codec(CodecError::LengthLimitExceeded(
                "recent_block_txs",
                txs.len(),
            )));
        }
        let mut enc = Encoder::new();
        enc.write_block_proof(&proof);
        enc.write_u32(txs.len() as u32);
        for tx in &txs {
            enc.write_transition_proof(tx);
        }
        self.append_wal(WAL_TAG_RECENT_BLOCK, &enc.finish())?;
        self.state.recent_blocks.insert(proof.height, (proof, txs));
        while self.state.recent_blocks.len() > MAX_RETAINED_BLOCKS {
            if let Some(&oldest) = self.state.recent_blocks.keys().next() {
                self.state.recent_blocks.remove(&oldest);
            }
        }
        self.maybe_checkpoint()?;
        Ok(())
    }

    /// Returns sequential `(BlockProof, Vec<TransitionProof>)` starting at `from_height`.
    pub fn recent_blocks_from(&self, from_height: u64) -> Vec<(BlockProof, Vec<TransitionProof>)> {
        self.state
            .recent_blocks
            .range(from_height..)
            .map(|(_, v)| v.clone())
            .collect()
    }

    /// Returns all cached `StateObject` entries (`leaf_index -> StateObject`).
    pub fn witnesses(&self) -> &BTreeMap<u64, StateObject> {
        &self.state.witnesses
    }

    /// Returns all recorded spent nullifiers.
    pub fn nullifiers(&self) -> &BTreeSet<Nullifier> {
        &self.state.nullifiers
    }

    /// Total number of recorded causal nullifiers.
    pub fn nullifier_count(&self) -> usize {
        self.state.nullifiers.len()
    }

    /// Total bytes on disk across `state.db` and `wal.log`.
    pub fn disk_usage_bytes(&self) -> u64 {
        let s = fs::metadata(&self.snapshot_path).map(|m| m.len()).unwrap_or(0);
        let w = fs::metadata(&self.wal_path).map(|m| m.len()).unwrap_or(0);
        s + w
    }
}

/// Crash-safe persistent MSS validator signer (`0o600`, `O_NOFOLLOW`, atomic tmp+fsync+rename).
///
/// Always persists the incremented `next_leaf` counter durably to disk **before** returning
/// any WOTS+/MSS signature so restarts or crashes can never reuse a one-time key leaf.
pub struct PersistentSigner {
    path: PathBuf,
    seed: [u8; 32],
    height: u8,
    kp: PqKeypair,
}

impl Drop for PersistentSigner {
    fn drop(&mut self) {
        self.seed.fill(0);
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        let _ = core::hint::black_box(&self.seed);
    }
}

fn write_key_file_atomic(
    path: &Path,
    height: u8,
    next_leaf: u32,
    seed: &[u8; 32],
) -> Result<(), StorageError> {
    static KEY_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let mut body = Vec::with_capacity(1 + 4 + 32);
    body.push(height);
    body.extend_from_slice(&next_leaf.to_le_bytes());
    body.extend_from_slice(seed);
    let cksum = blake3_hash(&body);

    let mut out = Vec::with_capacity(8 + 4 + body.len() + 32);
    out.extend_from_slice(KEY_MAGIC);
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&body);
    out.extend_from_slice(cksum.as_bytes());

    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| StorageError::Io(e.to_string()))?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = KEY_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".mote_key.tmp.{}.{nanos}.{seq}", std::process::id()));
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| StorageError::Io(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        if let Err(e) = f.write_all(&out).and_then(|()| f.sync_all()) {
            let _ = fs::remove_file(&tmp);
            return Err(StorageError::Io(e.to_string()));
        }
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        StorageError::Io(e.to_string())
    })?;
    File::open(parent)
        .and_then(|d| d.sync_all())
        .map_err(|e| StorageError::Io(e.to_string()))?;
    Ok(())
}

impl PersistentSigner {
    /// Generates a new OS-random MSS validator keypair and persists it durably at `path` (`0o600`).
    pub fn create_random(path: impl AsRef<Path>, height: u8) -> Result<Self, StorageError> {
        let path = path.as_ref().to_path_buf();
        if fs::symlink_metadata(&path).is_ok() {
            return Err(StorageError::Io(format!(
                "refusing to overwrite existing key file {}",
                path.display()
            )));
        }
        let seed = os_random_seed_32().map_err(|e| StorageError::Io(e.to_string()))?;
        let kp = PqKeypair::from_seed_at_leaf(seed, height, 0)
            .map_err(|e| StorageError::Io(e.to_string()))?;
        write_key_file_atomic(&path, height, 0, &seed)?;
        Ok(Self {
            path,
            seed,
            height,
            kp,
        })
    }

    /// Loads an existing persisted MSS validator keypair (rejecting symlinks and corruption).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let path = path.as_ref().to_path_buf();
        let lmeta = fs::symlink_metadata(&path).map_err(|e| StorageError::Io(e.to_string()))?;
        if !lmeta.file_type().is_file() {
            return Err(StorageError::CorruptedSnapshot("key file is not a regular file"));
        }
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::OpenOptionsExt;
            #[cfg(target_arch = "aarch64")]
            const O_NOFOLLOW: i32 = 0x8000;
            #[cfg(not(target_arch = "aarch64"))]
            const O_NOFOLLOW: i32 = 0x20000;
            const O_NONBLOCK: i32 = 0x800;
            opts.custom_flags(O_NOFOLLOW | O_NONBLOCK);
        }
        let f = opts.open(&path).map_err(|e| StorageError::Io(e.to_string()))?;
        let mut bytes = Vec::new();
        f.take(256)
            .read_to_end(&mut bytes)
            .map_err(|e| StorageError::Io(e.to_string()))?;
        if bytes.len() != 8 + 4 + 1 + 4 + 32 + 32 {
            return Err(StorageError::CorruptedSnapshot("invalid key file length"));
        }
        if &bytes[0..8] != KEY_MAGIC {
            return Err(StorageError::CorruptedSnapshot("invalid key file magic"));
        }
        let ver = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if ver != 1 {
            return Err(StorageError::CorruptedSnapshot("unsupported key file version"));
        }
        let body = &bytes[12..49];
        let cksum = &bytes[49..81];
        if !ct_eq(blake3_hash(body).as_bytes(), cksum) {
            return Err(StorageError::CorruptedSnapshot("key file checksum mismatch"));
        }
        let height = body[0];
        let next_leaf = u32::from_le_bytes([body[1], body[2], body[3], body[4]]);
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&body[5..37]);
        let kp = PqKeypair::from_seed_at_leaf(seed, height, next_leaf)
            .map_err(|e| StorageError::Io(e.to_string()))?;
        Ok(Self {
            path,
            seed,
            height,
            kp,
        })
    }

    /// Returns the public key.
    pub fn public_key(&self) -> PqPublicKey {
        self.kp.public_key()
    }

    /// Returns the validator identifier (`public_key.key_hash()`).
    pub fn key_hash(&self) -> Digest {
        self.kp.key_hash()
    }

    /// Returns the next unused MSS leaf index.
    pub fn next_leaf(&self) -> u32 {
        self.kp.next_leaf()
    }

    /// Returns the number of remaining one-time signatures.
    pub fn remaining_signatures(&self) -> u32 {
        self.kp.remaining_signatures()
    }

    /// Persists the incremented `next_leaf` durably **before** releasing the PQ signature.
    pub fn sign(&mut self, msg: &Digest) -> Result<PqSignature, StorageError> {
        let path = self.path.clone();
        let height = self.height;
        let seed = self.seed;
        self.kp
            .sign_with_persist(msg, |new_next_leaf| {
                write_key_file_atomic(&path, height, new_next_leaf, &seed)
                    .map_err(|e| e.to_string())
            })
            .map_err(|e| StorageError::Io(e.to_string()))
    }
}

impl StorageBackend for MoteStore {
    fn meta(&self) -> &ChainMeta {
        &self.state.meta
    }

    fn put_meta(&mut self, meta: ChainMeta) -> Result<(), StorageError> {
        let mut enc = Encoder::new();
        meta.encode(&mut enc);
        self.append_wal(WAL_TAG_META, &enc.finish())?;
        self.state.meta = meta;
        self.maybe_checkpoint()?;
        Ok(())
    }

    fn put_latest_block_proof(&mut self, proof: BlockProof) -> Result<(), StorageError> {
        let mut enc = Encoder::new();
        enc.write_block_proof(&proof);
        self.append_wal(WAL_TAG_BLOCK, &enc.finish())?;
        self.state.latest_block_proof = Some(proof);
        self.maybe_checkpoint()?;
        Ok(())
    }

    fn latest_block_proof(&self) -> Option<&BlockProof> {
        self.state.latest_block_proof.as_ref()
    }

    fn insert_nullifier(&mut self, nullifier: Nullifier) -> Result<(), StorageError> {
        if !self.state.nullifiers.contains(&nullifier)
            && self.state.nullifiers.len() >= MAX_CODEC_VEC_LEN * 4
        {
            return Err(StorageError::CorruptedSnapshot("nullifier table limit reached"));
        }
        let mut enc = Encoder::new();
        enc.write_nullifier(&nullifier);
        self.append_wal(WAL_TAG_NULLIFIER, &enc.finish())?;
        self.state.nullifiers.insert(nullifier);
        self.maybe_checkpoint()?;
        Ok(())
    }

    fn has_nullifier(&self, nullifier: &Nullifier) -> bool {
        self.state.nullifiers.contains(nullifier)
    }

    fn put_witness(&mut self, leaf_index: u64, obj: StateObject) -> Result<(), StorageError> {
        if !self.state.witnesses.contains_key(&leaf_index)
            && self.state.witnesses.len() >= MAX_CODEC_VEC_LEN * 4
        {
            return Err(StorageError::CorruptedSnapshot("witness table limit reached"));
        }
        let mut enc = Encoder::new();
        enc.write_u64(leaf_index);
        enc.write_state_object(&obj);
        self.append_wal(WAL_TAG_WITNESS, &enc.finish())?;
        self.state.witnesses.insert(leaf_index, obj);
        self.maybe_checkpoint()?;
        Ok(())
    }

    fn put_folder(&mut self, record: PersistedFolderRecord) -> Result<(), StorageError> {
        if !self.state.folders.contains_key(&record.state.id)
            && self.state.folders.len() >= MAX_CODEC_VEC_LEN * 4
        {
            return Err(StorageError::CorruptedSnapshot("folder table limit reached"));
        }
        let mut enc = Encoder::new();
        record.encode(&mut enc);
        self.append_wal(WAL_TAG_FOLDER, &enc.finish())?;
        self.state.folders.insert(record.state.id, record);
        self.maybe_checkpoint()?;
        Ok(())
    }

    fn checkpoint(&mut self) -> Result<(), StorageError> {
        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        let snap = self.state.encode_snapshot();
        if (snap.len() as u64) > MAX_STORAGE_FILE_BYTES {
            return Err(StorageError::CorruptedSnapshot(
                "snapshot exceeds MAX_STORAGE_FILE_BYTES",
            ));
        }
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = self
            .dir
            .join(format!("state.db.tmp.{}.{nanos}.{seq}", std::process::id()));
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .map_err(|e| StorageError::Io(e.to_string()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
            }
            let write_res = (|| -> std::io::Result<()> {
                maybe_fail!(Failpoint::SnapTmpWrite)?;
                f.write_all(&snap)?;
                maybe_fail!(Failpoint::SnapTmpSync)?;
                f.sync_all()
            })();
            if let Err(e) = write_res {
                let _ = fs::remove_file(&tmp);
                return Err(StorageError::Io(e.to_string()));
            }
        }
        maybe_fail!(Failpoint::SnapRename)
            .and_then(|()| fs::rename(&tmp, &self.snapshot_path))
            .map_err(|e| {
                let _ = fs::remove_file(&tmp);
                StorageError::Io(e.to_string())
            })?;
        maybe_fail!(Failpoint::DirSync)
            .and_then(|()| File::open(&self.dir))
            .and_then(|dir_file| dir_file.sync_all())
            .map_err(|e| StorageError::Io(e.to_string()))?;
        let mut wal_opts = OpenOptions::new();
        wal_opts.create(true).read(true).append(true);
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::OpenOptionsExt;
            #[cfg(target_arch = "aarch64")]
            const O_NOFOLLOW: i32 = 0x8000;
            #[cfg(not(target_arch = "aarch64"))]
            const O_NOFOLLOW: i32 = 0x20000;
            const O_NONBLOCK: i32 = 0x800;
            wal_opts.custom_flags(O_NOFOLLOW | O_NONBLOCK);
        }
        let mut wal_file = wal_opts
            .open(&self.wal_path)
            .map_err(|e| StorageError::Io(e.to_string()))?;
        let wal_meta = wal_file
            .metadata()
            .map_err(|e| StorageError::Io(e.to_string()))?;
        if !wal_meta.file_type().is_file() {
            return Err(StorageError::CorruptedSnapshot(
                "wal.log is not a regular file",
            ));
        }
        maybe_fail!(Failpoint::WalTruncate)
            .and_then(|()| wal_file.set_len(0))
            .and_then(|()| wal_file.seek(SeekFrom::Start(0)))
            .map_err(|e| StorageError::Io(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.wal_path, fs::Permissions::from_mode(0o600));
        }
        wal_file
            .sync_all()
            .map_err(|e| StorageError::Io(e.to_string()))?;
        self.wal_file = wal_file;
        self.wal_entries_since_checkpoint = 0;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use mote_kernel::hash::domain_hash;

    fn temp_dir(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("mote_storage_test_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        p
    }

    #[test]
    fn persist_and_recover_across_restart_plus_torn_wal() {
        let dir = temp_dir("recover");
        let gen = domain_hash(b"GEN", &[b"0"]);
        let null = Nullifier(domain_hash(b"NULL", &[b"abc"]));
        let fid = domain_hash(b"FOLDER", &[b"1"]);
        let meta = ChainMeta::genesis("mote-testnet-0", gen);

        {
            let mut store = MoteStore::open(&dir, meta.clone()).unwrap();
            let mut m2 = meta.clone();
            m2.slot = 5;
            m2.state_root = domain_hash(b"ROOT", &[b"5"]);
            store.put_meta(m2).unwrap();
            store.insert_nullifier(null).unwrap();
            store
                .put_folder(PersistedFolderRecord {
                    state: FolderState::new(fid, 10_000_000, 250_000),
                    unbonding_amount: 500_000,
                    unlock_epoch: 2,
                })
                .unwrap();
            store
                .put_faucet_record(
                    "alice",
                    FaucetRecord {
                        tmote_balance: 1_000,
                        lp_bond_balance: 500,
                        last_claim_unix: 1_700_000_000,
                    },
                )
                .unwrap();
        }

        // Simulate a crash leaving torn garbage bytes appended to wal.log.
        {
            let mut wal = OpenOptions::new()
                .append(true)
                .open(dir.join("wal.log"))
                .unwrap();
            wal.write_all(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02]).unwrap();
        }

        let mut reopened = MoteStore::open(&dir, meta.clone()).unwrap();
        assert_eq!(reopened.meta().slot, 5);
        assert_eq!(reopened.meta().state_root, domain_hash(b"ROOT", &[b"5"]));
        assert!(reopened.has_nullifier(&null));
        let f = reopened.get_folder(&fid).unwrap();
        assert_eq!(f.state.lp_bond_b, 10_000_000);
        assert_eq!(f.state.burned_fee_f, 250_000);
        assert_eq!(f.unbonding_amount, 500_000);
        assert_eq!(reopened.get_faucet_record("alice").tmote_balance, 1_000);
        assert!(reopened.disk_usage_bytes() < 10_000);

        // Write a new entry after torn-WAL recovery and verify it survives a second reopen
        // (proves checkpoint truncated the trailing garbage bytes).
        let mut m3 = reopened.meta().clone();
        m3.slot = 6;
        m3.state_root = domain_hash(b"ROOT", &[b"6"]);
        reopened.put_meta(m3).unwrap();
        drop(reopened);

        let reopened_twice = MoteStore::open(&dir, meta).unwrap();
        assert_eq!(reopened_twice.meta().slot, 6);
        assert_eq!(
            reopened_twice.meta().state_root,
            domain_hash(b"ROOT", &[b"6"])
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupted_snapshot_checksum_is_rejected() {
        let dir = temp_dir("corrupt");
        let meta = ChainMeta::genesis("mote-testnet-0", domain_hash(b"G", &[b"1"]));
        {
            let _store = MoteStore::open(&dir, meta.clone()).unwrap();
        }
        let mut raw = fs::read(dir.join("state.db")).unwrap();
        let mid = raw.len() / 2;
        raw[mid] ^= 0xFF;
        fs::write(dir.join("state.db"), raw).unwrap();
        assert!(matches!(
            MoteStore::open(&dir, meta),
            Err(StorageError::CorruptedSnapshot(_))
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_oversized_faucet_recipient_and_symlink_wal() {
        let dir = temp_dir("sec");
        let meta = ChainMeta::genesis("mote-testnet-0", domain_hash(b"G", &[b"2"]));
        {
            let mut store = MoteStore::open(&dir, meta.clone()).unwrap();
            let huge = "a".repeat(200);
            assert!(store.put_faucet_record(&huge, FaucetRecord::default()).is_err());
        }
        #[cfg(unix)]
        {
            let wal = dir.join("wal.log");
            let _ = fs::remove_file(&wal);
            let target = dir.join("real.txt");
            fs::write(&target, b"secret").unwrap();
            std::os::unix::fs::symlink(&target, &wal).unwrap();
            assert!(matches!(
                MoteStore::open(&dir, meta),
                Err(StorageError::CorruptedSnapshot(_))
            ));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_checkpoint_preserves_64th_entry_and_prunes_faucet() {
        let dir = temp_dir("wal64");
        let meta = ChainMeta::genesis("mote-testnet-0", domain_hash(b"G", &[b"64"]));
        {
            let mut store = MoteStore::open(&dir, meta.clone()).unwrap();
            for i in 0u64..70 {
                let n = Nullifier(domain_hash(b"NULL64", &[&i.to_le_bytes()]));
                store.insert_nullifier(n).unwrap();
            }
            store
                .put_faucet_record(
                    "expired-user",
                    FaucetRecord {
                        tmote_balance: 100,
                        lp_bond_balance: 50,
                        last_claim_unix: 1_000,
                    },
                )
                .unwrap();
            store
                .put_faucet_record(
                    "active-user",
                    FaucetRecord {
                        tmote_balance: 100,
                        lp_bond_balance: 50,
                        last_claim_unix: 10_000,
                    },
                )
                .unwrap();
            assert_eq!(store.prune_expired_faucet(10_500, 3_600).unwrap(), 1);
        }
        let reopened = MoteStore::open(&dir, meta).unwrap();
        for i in 0u64..70 {
            let n = Nullifier(domain_hash(b"NULL64", &[&i.to_le_bytes()]));
            assert!(reopened.has_nullifier(&n), "nullifier {i} lost across checkpoint");
        }
        assert_eq!(reopened.get_faucet_record("expired-user").last_claim_unix, 0);
        assert_eq!(reopened.get_faucet_record("active-user").last_claim_unix, 10_000);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn persistent_signer_advances_leaf_across_restart_and_equivocation_persists() {
        let dir = temp_dir("signer_eq");
        let key_path = dir.join("validator_key.bin");
        let mut s1 = PersistentSigner::create_random(&key_path, 3).unwrap();
        let pk = s1.public_key();
        // Refusing to overwrite existing key file prevents accidental key destruction.
        assert!(PersistentSigner::create_random(&key_path, 3).is_err());
        let m1 = domain_hash(b"MSG", &[b"1"]);
        let sig1 = s1.sign(&m1).unwrap();
        assert_eq!(sig1.leaf_index, 0);
        assert_eq!(s1.next_leaf(), 1);
        assert!(pk.verify(&m1, &sig1).is_ok());
        drop(s1);

        // Reopening must resume strictly at leaf 1 (never reuse leaf 0).
        let mut s2 = PersistentSigner::open(&key_path).unwrap();
        assert_eq!(s2.public_key(), pk);
        assert_eq!(s2.next_leaf(), 1);
        let m2 = domain_hash(b"MSG", &[b"2"]);
        let sig2 = s2.sign(&m2).unwrap();
        assert_eq!(sig2.leaf_index, 1);
        assert!(pk.verify(&m2, &sig2).is_ok());

        // Equivocation replay-safety marker persists across reopen.
        let meta = ChainMeta::genesis("mote-testnet-0", domain_hash(b"G", &[b"eq"]));
        let fid = domain_hash(b"F", &[b"1"]);
        {
            let mut store = MoteStore::open(&dir, meta.clone()).unwrap();
            assert!(store.put_equivocation(3, fid).unwrap());
            assert!(!store.put_equivocation(3, fid).unwrap());
        }
        let reopened = MoteStore::open(&dir, meta).unwrap();
        assert!(reopened.has_equivocation(3, &fid));
        assert!(!reopened.has_equivocation(4, &fid));

        let _ = fs::remove_dir_all(&dir);
    }

    fn make_dummy_sig(kp: &mut PqKeypair, tag: &[u8]) -> PqSignature {
        kp.sign(&domain_hash(b"ST_TEST", &[tag])).unwrap()
    }

    fn make_dummy_qc(
        cid: Digest,
        height: u64,
        view: u64,
        phase: VotePhase,
        block_hash: Digest,
        state_root: Digest,
        kp: &mut PqKeypair,
    ) -> FoldedQuorumCert {
        let sig = make_dummy_sig(kp, &[phase.to_u8()]);
        FoldedQuorumCert {
            chain_id_hash: cid,
            block_height: height,
            view,
            phase,
            block_hash,
            state_root,
            validator_set_root: domain_hash(b"VS", &[b"1"]),
            signer_ids: vec![kp.key_hash()],
            vote_sigs: vec![(kp.key_hash(), sig)],
            total_weight: 100,
            signed_weight: 100,
            sigs_merkle_root: Digest::ZERO,
            fold_commitment: Digest::ZERO,
        }
    }

    fn make_dummy_block_proof(
        cid: Digest,
        gen: Digest,
        height: u64,
        prev_sr: Digest,
        sr: Digest,
        kp: &mut PqKeypair,
    ) -> BlockProof {
        use mote_kernel::hash::OwnershipMode;
        use mote_kernel::predicate::InvariantId;
        use mote_kernel::verifier::{
            Fp, FriLayerOpening, StarkProof, StarkPublicInputs, StarkQueryOpening, FRI_ROUNDS,
            NUM_QUERIES, TRACE_COLS, TRACE_LEN,
        };
        let qc = make_dummy_qc(cid, height, 0, VotePhase::Commit, domain_hash(b"BH", &[&height.to_le_bytes()]), sr, kp);
        let prop_sig = make_dummy_sig(kp, b"prop");
        let empty_fl = FriLayerOpening {
            value: Fp::ZERO,
            twin_value: Fp::ZERO,
            path: Vec::new(),
            twin_path: Vec::new(),
        };
        let empty_q = StarkQueryOpening {
            index: 0,
            trace_pos: [Fp::ZERO; TRACE_COLS],
            trace_neg: [Fp::ZERO; TRACE_COLS],
            quotient_pos: Fp::ZERO,
            quotient_neg: Fp::ZERO,
            trace_path_pos: Vec::new(),
            trace_path_neg: Vec::new(),
            quotient_path_pos: Vec::new(),
            quotient_path_neg: Vec::new(),
            fri_layers: vec![empty_fl; FRI_ROUNDS - 1],
        };
        let _ = OwnershipMode::Owned;
        let stark = StarkProof {
            public_inputs: StarkPublicInputs {
                invariant_id: InvariantId::TokenConservation,
                prior_commitment: prev_sr,
                next_commitment: sr,
                nullifier: Nullifier(Digest::ZERO),
                sig_commitment: Digest::ZERO,
                fee: 0,
                pub_col0: [Fp::ZERO; TRACE_LEN],
                pub_col1: [Fp::ZERO; TRACE_LEN],
                pub_col7: [Fp::ZERO; TRACE_LEN],
            },
            trace_root: Digest::ZERO,
            quotient_root: Digest::ZERO,
            ood_trace: [Fp::ZERO; TRACE_COLS],
            ood_t3_prev: Fp::ZERO,
            ood_quotient: Fp::ZERO,
            fri_roots: vec![Digest::ZERO; FRI_ROUNDS - 1],
            fri_final_constant: Fp::ZERO,
            queries: vec![empty_q; NUM_QUERIES],
        };
        BlockProof {
            chain_id_hash: cid,
            height,
            view: 0,
            proposer_id: kp.key_hash(),
            justify_qc_digest: Digest::ZERO,
            justify_tc: None,
            proposal_signature: prop_sig,
            genesis_root: gen,
            prev_state_root: prev_sr,
            state_root: sr,
            prev_block_proof_hash: Digest::ZERO,
            batch_merkle_root: Digest::ZERO,
            block_txs: 0,
            total_txs: 0,
            nullifier_accumulator_root: Digest::ZERO,
            quorum_cert: qc,
            folding_proof: stark,
        }
    }

    fn make_batch(
        gen: Digest,
        cid: Digest,
        height: u64,
        prev_sr: Digest,
        sr: Digest,
        kp: &mut PqKeypair,
    ) -> BlockCommitBatch {
        use mote_kernel::hash::OwnershipMode;
        let slot = height + 1;
        let mut meta = ChainMeta::genesis("mote-testnet-0", gen);
        meta.slot = slot;
        meta.epoch = slot / 10;
        meta.state_root = sr;
        let bp = make_dummy_block_proof(cid, gen, height, prev_sr, sr, kp);
        let obj = StateObject {
            id: domain_hash(b"OBJ", &[&height.to_le_bytes()]),
            owner: kp.key_hash(),
            counterparty: None,
            invariant_id: 1,
            ownership: OwnershipMode::Owned,
            version: height,
            payload: vec![height as u8; 4],
        };
        BlockCommitBatch {
            meta,
            block_proof: bp,
            transactions: Vec::new(),
            summary: SlotProofSummary {
                slot,
                epoch: slot / 10,
                prev_state_root: prev_sr,
                state_root: sr,
                batch_merkle_root: Digest::ZERO,
                nullifier_root: Digest::ZERO,
                quorum_cert_digest: Digest::ZERO,
                tx_count: 0,
                fee_burned: slot as u128 * 10,
                tip_proof_bytes: 1024,
                finality_ms: 5,
            },
            witnesses: vec![(height, obj)],
            nullifiers: vec![Nullifier(domain_hash(b"NULL_BLK", &[&height.to_le_bytes()]))],
            folders: vec![PersistedFolderRecord {
                state: FolderState::new(kp.key_hash(), 1_000_000 + slot as u128, slot as u128 * 7),
                unbonding_amount: 0,
                unlock_epoch: 0,
            }],
            equivocations: vec![(height, domain_hash(b"EQ", &[&height.to_le_bytes()]))],
        }
    }

    #[test]
    fn item2_vote_timeout_proposal_persisted_before_sign_and_blocks_restart_double_sign() {
        let dir = temp_dir("item2_consensus");
        let gen = domain_hash(b"G", &[b"item2"]);
        let cid = domain_hash(b"CID", &[b"mote-testnet-0"]);
        let meta0 = ChainMeta::genesis("mote-testnet-0", gen);
        let mut kp = PqKeypair::from_seed([0x55u8; 32], 5).unwrap();
        let bh1 = domain_hash(b"BH", &[b"1"]);
        let bh2 = domain_hash(b"BH", &[b"2"]);
        let sr1 = domain_hash(b"SR", &[b"1"]);

        let pqc_v0 = make_dummy_qc(cid, 5, 0, VotePhase::Prepare, bh1, sr1, &mut kp);
        let pqc_v1_bh2 = make_dummy_qc(cid, 5, 1, VotePhase::Prepare, bh2, sr1, &mut kp);
        let pd1 = domain_hash(b"PD", &[b"1"]);

        {
            let mut store = MoteStore::open(&dir, meta0.clone()).unwrap();
            // Failpoints on WalWrite/WalSync must reject BEFORE persisting so signer won't sign.
            NEXT_FAILPOINT.with(|c| c.set(Some(Failpoint::WalWrite)));
            assert!(store
                .record_vote_before_sign(5, 0, VotePhase::Prepare, bh1, None)
                .is_err());
            assert!(store.consensus_state().last_votes.is_empty());

            NEXT_FAILPOINT.with(|c| c.set(Some(Failpoint::WalSync)));
            assert!(store
                .record_vote_before_sign(5, 0, VotePhase::Prepare, bh1, None)
                .is_err());
            assert!(store.consensus_state().last_votes.is_empty());

            // Commit without PrepareQC lock must be rejected.
            assert!(matches!(
                store.record_vote_before_sign(5, 0, VotePhase::Commit, bh1, None),
                Err(StorageError::ConsensusViolation(_))
            ));

            // Persist proposal, Prepare, and Commit(with PrepareQC lock).
            store.record_proposal_before_sign(5, 0, pd1).unwrap();
            store
                .record_vote_before_sign(5, 0, VotePhase::Prepare, bh1, None)
                .unwrap();
            store
                .record_vote_before_sign(5, 0, VotePhase::Commit, bh1, Some(pqc_v0.clone()))
                .unwrap();
        }

        // Reopen across simulated crash/restart: safety records MUST survive.
        let mut reopened = MoteStore::open(&dir, meta0).unwrap();
        assert_eq!(reopened.consensus_state().locked_qc, Some(pqc_v0.clone()));
        assert!(matches!(
            reopened.record_proposal_before_sign(5, 0, pd1),
            Err(StorageError::ConsensusViolation(_))
        ));
        assert!(matches!(
            reopened.record_vote_before_sign(5, 0, VotePhase::Prepare, bh1, None),
            Err(StorageError::ConsensusViolation(_))
        ));
        // Conflicting block at higher view WITHOUT higher PrepareQC must be refused!
        assert!(matches!(
            reopened.record_vote_before_sign(5, 2, VotePhase::Prepare, bh2, None),
            Err(StorageError::ConsensusViolation(_))
        ));
        // Conflicting block at higher view WITH strictly higher PrepareQC (v1 > v0) IS allowed!
        reopened
            .record_vote_before_sign(5, 2, VotePhase::Prepare, bh2, Some(pqc_v1_bh2.clone()))
            .unwrap();
        assert_eq!(reopened.consensus_state().locked_qc, Some(pqc_v1_bh2.clone()));

        // Record timeout at (5, 2) -> voting at (5, 2) or (5, 1) must be refused, and dup timeout refused.
        reopened
            .record_timeout_before_sign(5, 2, Some(pqc_v1_bh2))
            .unwrap();
        assert!(matches!(
            reopened.record_vote_before_sign(5, 2, VotePhase::Commit, bh2, None),
            Err(StorageError::ConsensusViolation(_))
        ));
        assert!(matches!(
            reopened.record_timeout_before_sign(5, 2, None),
            Err(StorageError::ConsensusViolation(_))
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn item3_atomic_block_commit_survives_crash_at_every_step() {
        let dir = temp_dir("item3_atomic");
        let gen = domain_hash(b"G", &[b"item3"]);
        let cid = domain_hash(b"CID", &[b"mote-testnet-0"]);
        let meta0 = ChainMeta::genesis("mote-testnet-0", gen);
        let mut kp = PqKeypair::from_seed([0x66u8; 32], 5).unwrap();
        let sr0 = domain_hash(b"SR", &[b"0"]);
        let sr1 = domain_hash(b"SR", &[b"1"]);
        let sr2 = domain_hash(b"SR", &[b"2"]);

        let b0 = make_batch(gen, cid, 0, gen, sr0, &mut kp);
        let n0 = b0.nullifiers[0];
        let b1 = make_batch(gen, cid, 1, sr0, sr1, &mut kp);
        let n1 = b1.nullifiers[0];
        let b2 = make_batch(gen, cid, 2, sr1, sr2, &mut kp);
        let n2 = b2.nullifiers[0];

        // First commit block 0 normally, plus consensus state at height 0 that must be pruned.
        {
            let mut store = MoteStore::open(&dir, meta0.clone()).unwrap();
            store
                .record_vote_before_sign(0, 0, VotePhase::Prepare, domain_hash(b"BH", &[b"0"]), None)
                .unwrap();
            store.commit_block_atomic(b0).unwrap();
            assert!(store.consensus_state().last_votes.is_empty());
            assert_eq!(store.meta().slot, 1);
            assert!(store.has_nullifier(&n0));
            assert!(store.get_witness(0).is_some());
        }

        // Crash on WalWrite and WalSync during commit_block_atomic(b1): DB must stay entirely at slot 1!
        for fp in [Failpoint::WalWrite, Failpoint::WalSync] {
            let mut store = MoteStore::open(&dir, meta0.clone()).unwrap();
            NEXT_FAILPOINT.with(|c| c.set(Some(fp)));
            assert!(store.commit_block_atomic(b1.clone()).is_err());
            drop(store);

            let reopened = MoteStore::open(&dir, meta0.clone()).unwrap();
            assert_eq!(reopened.meta().slot, 1, "{fp:?} leaked slot!");
            assert_eq!(reopened.meta().state_root, sr0, "{fp:?} leaked state_root!");
            assert!(!reopened.has_nullifier(&n1), "{fp:?} leaked nullifier!");
            assert!(reopened.get_witness(1).is_none(), "{fp:?} leaked witness!");
            assert!(reopened.get_slot_summary(2).is_none(), "{fp:?} leaked summary!");
            assert!(!reopened.has_equivocation(1, &b1.equivocations[0].1), "{fp:?} leaked eq!");
        }

        // Commit b1 cleanly, then fail EVERY step of checkpoint(): DB must recover entirely at slot 2!
        {
            let mut store = MoteStore::open(&dir, meta0.clone()).unwrap();
            store.commit_block_atomic(b1.clone()).unwrap();
        }
        for fp in [
            Failpoint::SnapTmpWrite,
            Failpoint::SnapTmpSync,
            Failpoint::SnapRename,
            Failpoint::DirSync,
            Failpoint::WalTruncate,
        ] {
            let mut store = MoteStore::open(&dir, meta0.clone()).unwrap();
            NEXT_FAILPOINT.with(|c| c.set(Some(fp)));
            assert!(store.checkpoint().is_err(), "{fp:?} should fail checkpoint");
            drop(store);

            let reopened = MoteStore::open(&dir, meta0.clone()).unwrap();
            assert_eq!(reopened.meta().slot, 2, "{fp:?} broke slot!");
            assert_eq!(reopened.meta().state_root, sr1, "{fp:?} broke state_root!");
            assert!(reopened.has_nullifier(&n1), "{fp:?} lost nullifier!");
            assert!(reopened.get_witness(1).is_some(), "{fp:?} lost witness!");
            assert!(reopened.get_slot_summary(2).is_some(), "{fp:?} lost summary!");
            assert!(reopened.has_equivocation(1, &b1.equivocations[0].1), "{fp:?} lost eq!");
        }

        // Simulate hard mid-write crash: append a truncated WAL_TAG_COMMIT_BATCH frame for b2 directly.
        {
            let mut enc = Encoder::new();
            b2.encode(&mut enc);
            let payload = enc.finish();
            let mut wal = OpenOptions::new()
                .append(true)
                .open(dir.join("wal.log"))
                .unwrap();
            wal.write_all(&(payload.len() as u32).to_le_bytes()).unwrap();
            wal.write_all(&[WAL_TAG_COMMIT_BATCH]).unwrap();
            wal.write_all(&payload[..payload.len() / 2]).unwrap();
            wal.sync_all().unwrap();
        }
        let reopened = MoteStore::open(&dir, meta0).unwrap();
        assert_eq!(reopened.meta().slot, 2, "torn commit batch leaked slot 3!");
        assert_eq!(reopened.meta().state_root, sr1);
        assert!(!reopened.has_nullifier(&n2), "torn commit batch leaked nullifier 2!");
        assert!(reopened.get_witness(2).is_none(), "torn commit batch leaked witness 2!");
        assert!(reopened.get_slot_summary(3).is_none(), "torn commit batch leaked summary 3!");
        let _ = fs::remove_dir_all(&dir);
    }
}
