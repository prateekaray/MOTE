//! Wire message definitions, canonical binary codecs, and [`TransportBackend`] abstraction.

use std::fmt;

use mote_consensus::slashing::{
    EquivocationEvidence, GossipWitness, IncludedTxRecord, OmissionFraudProof,
};
use mote_kernel::codec::{CodecError, Decoder, Encoder, MAX_CODEC_VEC_LEN};
use mote_kernel::hash::{domain_hash, Digest, Nullifier, StateObject};
use mote_kernel::pq_sig::{PqPublicKey, PqSignature};
use mote_kernel::verifier::{
    BlockProof, FoldedQuorumCert, SignedTimeout, TimeoutCert, TransitionProof, VotePhase,
};
use mote_prover::folder::FolderVote;

use crate::{TOPIC_BLOCKS, TOPIC_INTENTS, TOPIC_VOTES};

/// Canonical GossipSub topics for Mote Testnet-0.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[repr(u8)]
pub enum GossipTopic {
    /// `/mote/intents/v1`: proof-carrying transitions, causal transfers, and high-fee intents.
    Intents = 1,
    /// `/mote/blocks/v1`: folded `BlockProof` envelopes and 32-byte `StateRoot` updates.
    Blocks = 2,
    /// `/mote/votes/v1`: PQ validator votes, quorum certificates, and slashing evidence.
    Votes = 3,
}

impl GossipTopic {
    /// Canonical GossipSub topic string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Intents => TOPIC_INTENTS,
            Self::Blocks => TOPIC_BLOCKS,
            Self::Votes => TOPIC_VOTES,
        }
    }

    /// Decodes a numeric topic tag.
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Intents),
            2 => Some(Self::Blocks),
            3 => Some(Self::Votes),
            _ => None,
        }
    }
}

/// Payload carried on `/mote/intents/v1`.
#[derive(Clone, Debug)]
pub enum IntentMessage {
    /// Full Proof-Carrying State Transition for shared or owned state.
    Transition(Box<TransitionProof>),
    /// 1-round causal broadcast transfer digest (fast-path notification with nullifier).
    CausalAnnouncement {
        /// Updated object identifier.
        object_id: Digest,
        /// Spent nullifier digest.
        nullifier: Nullifier,
        /// New committed object digest.
        next_commitment: Digest,
        /// Transfer value notification (for RPC/WebSocket indexing).
        amount: u128,
    },
    /// High-fee shared intent propagated for inclusion monitoring & omission fraud proofs.
    PendingIntent {
        /// Unique intent identifier.
        intent_id: Digest,
        /// Offered fee.
        intent_fee: u128,
        /// Slot when intent entered gossip.
        submitted_slot: u64,
        /// Target object snapshot committed to the intent.
        object_hint: StateObject,
        /// Sender PQ public key.
        sender_pk: PqPublicKey,
    },
}

impl IntentMessage {
    /// Encodes the intent message to canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut enc = Encoder::new();
        match self {
            Self::Transition(tx) => {
                enc.write_u8(1);
                enc.write_transition_proof(tx);
            }
            Self::CausalAnnouncement {
                object_id,
                nullifier,
                next_commitment,
                amount,
            } => {
                enc.write_u8(2);
                enc.write_digest(object_id);
                enc.write_nullifier(nullifier);
                enc.write_digest(next_commitment);
                enc.write_u128(*amount);
            }
            Self::PendingIntent {
                intent_id,
                intent_fee,
                submitted_slot,
                object_hint,
                sender_pk,
            } => {
                enc.write_u8(3);
                enc.write_digest(intent_id);
                enc.write_u128(*intent_fee);
                enc.write_u64(*submitted_slot);
                enc.write_state_object(object_hint);
                enc.write_pq_public_key(sender_pk);
            }
        }
        enc.finish()
    }

    /// Decodes an intent message strictly.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut dec = Decoder::new(bytes);
        let tag = dec.read_u8()?;
        let msg = match tag {
            1 => Self::Transition(Box::new(dec.read_transition_proof()?)),
            2 => Self::CausalAnnouncement {
                object_id: dec.read_digest()?,
                nullifier: dec.read_nullifier()?,
                next_commitment: dec.read_digest()?,
                amount: dec.read_u128()?,
            },
            3 => Self::PendingIntent {
                intent_id: dec.read_digest()?,
                intent_fee: dec.read_u128()?,
                submitted_slot: dec.read_u64()?,
                object_hint: dec.read_state_object()?,
                sender_pk: dec.read_pq_public_key()?,
            },
            other => return Err(CodecError::InvalidTag("IntentMessage", u32::from(other))),
        };
        dec.ensure_finished()?;
        Ok(msg)
    }
}

/// Maximum transitions carried inside a single v2 block proposal or finalized block message.
pub const MAX_BLOCK_TXS: usize = 64;
/// Maximum blocks returned inside a single v2 `/mote/sync/v1` catch-up response.
pub const MAX_SYNC_BLOCKS: usize = 64;

/// Payload carried on `/mote/blocks/v1` (wire version 3).
#[derive(Clone, Debug)]
pub enum BlockMessage {
    /// Leader-signed proposal awaiting independent validation and 2-phase PQ votes.
    Proposal {
        /// Domain-separated hash of `chain_id`.
        chain_id_hash: Digest,
        /// Proposed block height (`0` at genesis).
        height: u64,
        /// Proposed consensus view within `height`.
        view: u64,
        /// Expected leader identifier (`leader_for_height_view`).
        proposer_id: Digest,
        /// Expected parent `StateRoot`.
        prev_state_root: Digest,
        /// Expected parent `BlockProof::proof_hash()` (`Digest::ZERO` at height `0`).
        prev_block_proof_hash: Digest,
        /// Optional `PrepareQC` locking a candidate across view change (`justify_qc.view < view`).
        justify_qc: Option<Box<FoldedQuorumCert>>,
        /// Required when `view > 0`: `TimeoutCert` proving `2/3+` timed out at `view - 1`.
        justify_tc: Option<Box<TimeoutCert>>,
        /// Verified client-side v3 transactions included in this block.
        transactions: Vec<TransitionProof>,
        /// Leader's WOTS+/MSS signature over the canonical v3 proposal digest.
        signature: Box<PqSignature>,
    },
    /// Finalized block carrying its committee-verified `BlockProof` and full transactions for replay.
    Finalized {
        /// Finalized slot height (`height + 1`).
        slot: u64,
        /// Protocol epoch containing `slot`.
        epoch: u64,
        /// Measured finality latency in milliseconds.
        finality_ms: u64,
        /// Constant-size folded `BlockProof`.
        block_proof: Box<BlockProof>,
        /// Full v3 transactions so peers verify and apply state atomically.
        transactions: Vec<TransitionProof>,
    },
}

fn write_tx_vec(enc: &mut Encoder, txs: &[TransitionProof]) {
    enc.write_u32(txs.len() as u32);
    for tx in txs {
        enc.write_transition_proof(tx);
    }
}

fn read_tx_vec(dec: &mut Decoder<'_>) -> Result<Vec<TransitionProof>, CodecError> {
    let n = dec.read_u32()? as usize;
    if n > MAX_BLOCK_TXS {
        return Err(CodecError::LengthLimitExceeded("block_transactions", n));
    }
    let mut txs = Vec::with_capacity(n);
    for _ in 0..n {
        txs.push(dec.read_transition_proof()?);
    }
    Ok(txs)
}

impl BlockMessage {
    /// Encodes the v3 block message.
    pub fn encode(&self) -> Vec<u8> {
        let mut enc = Encoder::new();
        enc.write_u8(3);
        match self {
            Self::Proposal {
                chain_id_hash,
                height,
                view,
                proposer_id,
                prev_state_root,
                prev_block_proof_hash,
                justify_qc,
                justify_tc,
                transactions,
                signature,
            } => {
                enc.write_u8(1);
                enc.write_digest(chain_id_hash);
                enc.write_u64(*height);
                enc.write_u64(*view);
                enc.write_digest(proposer_id);
                enc.write_digest(prev_state_root);
                enc.write_digest(prev_block_proof_hash);
                match justify_qc {
                    Some(qc) => {
                        enc.write_bool(true);
                        enc.write_quorum_cert(qc);
                    }
                    None => enc.write_bool(false),
                }
                match justify_tc {
                    Some(tc) => {
                        enc.write_bool(true);
                        enc.write_timeout_cert(tc);
                    }
                    None => enc.write_bool(false),
                }
                write_tx_vec(&mut enc, transactions);
                enc.write_pq_signature(signature);
            }
            Self::Finalized {
                slot,
                epoch,
                finality_ms,
                block_proof,
                transactions,
            } => {
                enc.write_u8(2);
                enc.write_u64(*slot);
                enc.write_u64(*epoch);
                enc.write_u64(*finality_ms);
                enc.write_block_proof(block_proof);
                write_tx_vec(&mut enc, transactions);
            }
        }
        enc.finish()
    }

    /// Decodes a v3 block message strictly.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut dec = Decoder::new(bytes);
        let ver = dec.read_u8()?;
        if ver != 3 {
            return Err(CodecError::InvalidTag("BlockMessage_version", u32::from(ver)));
        }
        let tag = dec.read_u8()?;
        let msg = match tag {
            1 => {
                let chain_id_hash = dec.read_digest()?;
                let height = dec.read_u64()?;
                let view = dec.read_u64()?;
                let proposer_id = dec.read_digest()?;
                let prev_state_root = dec.read_digest()?;
                let prev_block_proof_hash = dec.read_digest()?;
                let justify_qc = if dec.read_bool()? {
                    Some(Box::new(dec.read_quorum_cert()?))
                } else {
                    None
                };
                let justify_tc = if dec.read_bool()? {
                    Some(Box::new(dec.read_timeout_cert()?))
                } else {
                    None
                };
                let transactions = read_tx_vec(&mut dec)?;
                let signature = Box::new(dec.read_pq_signature()?);
                Self::Proposal {
                    chain_id_hash,
                    height,
                    view,
                    proposer_id,
                    prev_state_root,
                    prev_block_proof_hash,
                    justify_qc,
                    justify_tc,
                    transactions,
                    signature,
                }
            }
            2 => Self::Finalized {
                slot: dec.read_u64()?,
                epoch: dec.read_u64()?,
                finality_ms: dec.read_u64()?,
                block_proof: Box::new(dec.read_block_proof()?),
                transactions: read_tx_vec(&mut dec)?,
            },
            other => return Err(CodecError::InvalidTag("BlockMessage", u32::from(other))),
        };
        dec.ensure_finished()?;
        Ok(msg)
    }
}

/// Payload carried on `/mote/votes/v1` (wire version 3).
#[derive(Clone, Debug)]
pub enum VoteMessage {
    /// Individual post-quantum Folder vote (`Prepare` or `Commit`).
    Vote(Box<FolderVote>),
    /// Aggregated folded `Commit` quorum certificate.
    QuorumCert(FoldedQuorumCert),
    /// Equivocation evidence proving double-signing at one `(chain_id, height, view, phase)`.
    Equivocation(Box<EquivocationEvidence>),
    /// Censorship omission fraud proof (reporting only; slashing disabled).
    OmissionProof(OmissionFraudProof),
    /// Signed view-change timeout message for `(height, view)`.
    Timeout(Box<SignedTimeout>),
    /// Aggregated `TimeoutCert` justifying advance to `view + 1`.
    TimeoutCert(Box<TimeoutCert>),
    /// Aggregated `PrepareQC` enabling validators to durably lock and emit `Commit` votes.
    PrepareQc(Box<FoldedQuorumCert>),
}

fn encode_folder_vote(enc: &mut Encoder, v: &FolderVote) {
    enc.write_digest(&v.chain_id_hash);
    enc.write_digest(&v.folder_id);
    enc.write_u64(v.block_height);
    enc.write_u64(v.view);
    enc.write_u8(v.phase.to_u8());
    enc.write_digest(&v.block_hash);
    enc.write_digest(&v.state_root);
    enc.write_pq_signature(&v.signature);
}

fn decode_folder_vote(dec: &mut Decoder<'_>) -> Result<FolderVote, CodecError> {
    let chain_id_hash = dec.read_digest()?;
    let folder_id = dec.read_digest()?;
    let block_height = dec.read_u64()?;
    let view = dec.read_u64()?;
    let phase_raw = dec.read_u8()?;
    let phase = VotePhase::from_u8(phase_raw)
        .ok_or(CodecError::InvalidTag("VotePhase", u32::from(phase_raw)))?;
    Ok(FolderVote {
        chain_id_hash,
        folder_id,
        block_height,
        view,
        phase,
        block_hash: dec.read_digest()?,
        state_root: dec.read_digest()?,
        signature: dec.read_pq_signature()?,
    })
}

impl VoteMessage {
    /// Encodes the v3 vote/evidence/timeout message.
    pub fn encode(&self) -> Vec<u8> {
        let mut enc = Encoder::new();
        enc.write_u8(3);
        match self {
            Self::Vote(v) => {
                enc.write_u8(1);
                encode_folder_vote(&mut enc, v);
            }
            Self::QuorumCert(qc) => {
                enc.write_u8(2);
                enc.write_quorum_cert(qc);
            }
            Self::Equivocation(ev) => {
                enc.write_u8(3);
                enc.write_digest(&ev.folder_id);
                enc.write_u64(ev.height);
                encode_folder_vote(&mut enc, &ev.vote_a);
                encode_folder_vote(&mut enc, &ev.vote_b);
            }
            Self::OmissionProof(op) => {
                enc.write_u8(4);
                enc.write_digest(&op.intent_id);
                enc.write_u128(op.intent_fee);
                enc.write_u32(op.omitted_slots.len() as u32);
                for &s in &op.omitted_slots {
                    enc.write_u64(s);
                }
                enc.write_u32(op.median_slot_fees.len() as u32);
                for &f in &op.median_slot_fees {
                    enc.write_u128(f);
                }
                enc.write_u32(op.lower_fee_included.len() as u32);
                for tx in &op.lower_fee_included {
                    enc.write_u64(tx.slot);
                    enc.write_u128(tx.fee_paid);
                    enc.write_digest(&tx.tx_hash);
                }
                enc.write_u32(op.gossip_witnesses.len() as u32);
                for w in &op.gossip_witnesses {
                    enc.write_pq_public_key(&w.witness_pk);
                    enc.write_u64(w.observed_slot);
                    enc.write_pq_signature(&w.signature);
                }
            }
            Self::Timeout(t) => {
                enc.write_u8(5);
                enc.write_signed_timeout(t);
            }
            Self::TimeoutCert(tc) => {
                enc.write_u8(6);
                enc.write_timeout_cert(tc);
            }
            Self::PrepareQc(qc) => {
                enc.write_u8(7);
                enc.write_quorum_cert(qc);
            }
        }
        enc.finish()
    }

    /// Decodes a v3 vote/evidence/timeout message strictly.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut dec = Decoder::new(bytes);
        let ver = dec.read_u8()?;
        if ver != 3 {
            return Err(CodecError::InvalidTag("VoteMessage_version", u32::from(ver)));
        }
        let tag = dec.read_u8()?;
        let msg = match tag {
            1 => Self::Vote(Box::new(decode_folder_vote(&mut dec)?)),
            2 => Self::QuorumCert(dec.read_quorum_cert()?),
            3 => Self::Equivocation(Box::new(EquivocationEvidence {
                folder_id: dec.read_digest()?,
                height: dec.read_u64()?,
                vote_a: decode_folder_vote(&mut dec)?,
                vote_b: decode_folder_vote(&mut dec)?,
            })),
            4 => {
                let intent_id = dec.read_digest()?;
                let intent_fee = dec.read_u128()?;
                let s_len = dec.read_u32()? as usize;
                if s_len > MAX_CODEC_VEC_LEN || s_len > bytes.len() / 8 {
                    return Err(CodecError::LengthLimitExceeded("omitted_slots", s_len));
                }
                let mut omitted_slots = Vec::with_capacity(s_len.min(64));
                for _ in 0..s_len {
                    omitted_slots.push(dec.read_u64()?);
                }
                let m_len = dec.read_u32()? as usize;
                if m_len > MAX_CODEC_VEC_LEN || m_len > bytes.len() / 16 {
                    return Err(CodecError::LengthLimitExceeded("median_slot_fees", m_len));
                }
                let mut median_slot_fees = Vec::with_capacity(m_len.min(64));
                for _ in 0..m_len {
                    median_slot_fees.push(dec.read_u128()?);
                }
                let l_len = dec.read_u32()? as usize;
                if l_len > MAX_CODEC_VEC_LEN || l_len > bytes.len() / 56 {
                    return Err(CodecError::LengthLimitExceeded("lower_fee_included", l_len));
                }
                let mut lower_fee_included = Vec::with_capacity(l_len.min(64));
                for _ in 0..l_len {
                    lower_fee_included.push(IncludedTxRecord {
                        slot: dec.read_u64()?,
                        fee_paid: dec.read_u128()?,
                        tx_hash: dec.read_digest()?,
                    });
                }
                let w_len = dec.read_u32()? as usize;
                if w_len > 16 || w_len > bytes.len() / 2200 {
                    return Err(CodecError::LengthLimitExceeded("gossip_witnesses", w_len));
                }
                let mut gossip_witnesses = Vec::with_capacity(w_len);
                for _ in 0..w_len {
                    gossip_witnesses.push(GossipWitness {
                        witness_pk: dec.read_pq_public_key()?,
                        observed_slot: dec.read_u64()?,
                        signature: dec.read_pq_signature()?,
                    });
                }
                Self::OmissionProof(OmissionFraudProof {
                    intent_id,
                    intent_fee,
                    omitted_slots,
                    median_slot_fees,
                    lower_fee_included,
                    gossip_witnesses,
                })
            }
            5 => Self::Timeout(Box::new(dec.read_signed_timeout()?)),
            6 => Self::TimeoutCert(Box::new(dec.read_timeout_cert()?)),
            7 => Self::PrepareQc(Box::new(dec.read_quorum_cert()?)),
            other => return Err(CodecError::InvalidTag("VoteMessage", u32::from(other))),
        };
        dec.ensure_finished()?;
        Ok(msg)
    }
}

/// Deduplicated, authenticated GossipSub frame relayed over P2P sockets.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct GossipFrame {
    /// Target gossip topic.
    pub topic: GossipTopic,
    /// Origin peer identifier.
    pub sender_id: Digest,
    /// Unique BLAKE3 message identifier used for mesh deduplication.
    pub msg_id: Digest,
    /// Raw encoded topic payload.
    pub payload: Vec<u8>,
}

impl GossipFrame {
    /// Constructs a new frame computing its canonical deduplication digest.
    pub fn new(topic: GossipTopic, sender_id: Digest, payload: Vec<u8>) -> Self {
        let msg_id = domain_hash(
            b"MOTE:GOSSIP_ID:V1",
            &[&[topic as u8], sender_id.as_bytes(), &payload],
        );
        Self {
            topic,
            sender_id,
            msg_id,
            payload,
        }
    }

    /// Encodes the frame for wire transport.
    pub fn encode(&self) -> Vec<u8> {
        let mut enc = Encoder::new();
        enc.write_u8(self.topic as u8);
        enc.write_digest(&self.sender_id);
        enc.write_digest(&self.msg_id);
        enc.write_bytes(&self.payload);
        enc.finish()
    }

    /// Decodes a gossip frame and verifies its canonical `msg_id`.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut dec = Decoder::new(bytes);
        let t = dec.read_u8()?;
        let topic =
            GossipTopic::from_u8(t).ok_or(CodecError::InvalidTag("GossipTopic", u32::from(t)))?;
        let sender_id = dec.read_digest()?;
        let msg_id = dec.read_digest()?;
        let payload = dec.read_bytes()?;
        dec.ensure_finished()?;
        let expected_id = domain_hash(
            b"MOTE:GOSSIP_ID:V1",
            &[&[topic as u8], sender_id.as_bytes(), &payload],
        );
        if msg_id != expected_id {
            return Err(CodecError::InvalidTag("GossipFrame_msg_id", 0));
        }
        Ok(Self {
            topic,
            sender_id,
            msg_id,
            payload,
        })
    }
}

/// Request sent on `/mote/sync/v1` (wire version 3) by a joining or catching-up node.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SyncRequest {
    /// Chain identifier (e.g., `"mote-testnet-0"`).
    pub chain_id: String,
    /// Expected genesis `StateRoot` digest.
    pub genesis_hash: Digest,
    /// Next block height the requester needs (`0` when syncing from genesis).
    pub from_height: u64,
}

impl SyncRequest {
    /// Encodes the v3 sync request.
    pub fn encode(&self) -> Vec<u8> {
        let mut enc = Encoder::new();
        enc.write_u8(3);
        enc.write_str(&self.chain_id);
        enc.write_digest(&self.genesis_hash);
        enc.write_u64(self.from_height);
        enc.finish()
    }

    /// Decodes a v3 sync request.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut dec = Decoder::new(bytes);
        let ver = dec.read_u8()?;
        if ver != 3 {
            return Err(CodecError::InvalidTag("SyncRequest_version", u32::from(ver)));
        }
        let chain_id = dec.read_str()?;
        let genesis_hash = dec.read_digest()?;
        let from_height = dec.read_u64()?;
        dec.ensure_finished()?;
        Ok(Self {
            chain_id,
            genesis_hash,
            from_height,
        })
    }
}

/// Response returned on `/mote/sync/v1` (wire version 3) carrying sequential blocks + txs
/// so peers verify exact parent linkage, committee QC signatures, and every state transition.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SyncResponse {
    /// Chain identifier.
    pub chain_id: String,
    /// Genesis 32-byte `StateRoot`.
    pub genesis_root: Digest,
    /// Current finalized slot height.
    pub slot: u64,
    /// Current protocol epoch.
    pub epoch: u64,
    /// Latest 32-byte global `StateRoot`.
    pub state_root: Digest,
    /// Sequential `(BlockProof, transactions)` starting from `req.from_height`.
    pub blocks: Vec<(BlockProof, Vec<TransitionProof>)>,
    /// Peer count reported by the serving Folder.
    pub peer_count: u32,
    /// Most recent finality latency in milliseconds.
    pub finality_ms: u64,
}

impl SyncResponse {
    /// Encodes the v3 sync response.
    pub fn encode(&self) -> Vec<u8> {
        let mut enc = Encoder::new();
        enc.write_u8(3);
        enc.write_str(&self.chain_id);
        enc.write_digest(&self.genesis_root);
        enc.write_u64(self.slot);
        enc.write_u64(self.epoch);
        enc.write_digest(&self.state_root);
        enc.write_u32(self.blocks.len() as u32);
        for (bp, txs) in &self.blocks {
            enc.write_block_proof(bp);
            write_tx_vec(&mut enc, txs);
        }
        enc.write_u32(self.peer_count);
        enc.write_u64(self.finality_ms);
        enc.finish()
    }

    /// Decodes a v3 sync response.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut dec = Decoder::new(bytes);
        let ver = dec.read_u8()?;
        if ver != 3 {
            return Err(CodecError::InvalidTag("SyncResponse_version", u32::from(ver)));
        }
        let chain_id = dec.read_str()?;
        let genesis_root = dec.read_digest()?;
        let slot = dec.read_u64()?;
        let epoch = dec.read_u64()?;
        let state_root = dec.read_digest()?;
        let blk_len = dec.read_u32()? as usize;
        if blk_len > MAX_SYNC_BLOCKS {
            return Err(CodecError::LengthLimitExceeded("sync_blocks", blk_len));
        }
        let mut blocks = Vec::with_capacity(blk_len);
        for _ in 0..blk_len {
            let bp = dec.read_block_proof()?;
            let txs = read_tx_vec(&mut dec)?;
            blocks.push((bp, txs));
        }
        let peer_count = dec.read_u32()?;
        let finality_ms = dec.read_u64()?;
        dec.ensure_finished()?;
        Ok(Self {
            chain_id,
            genesis_root,
            slot,
            epoch,
            state_root,
            blocks,
            peer_count,
            finality_ms,
        })
    }
}

/// Errors produced by P2P multiaddr parsing, socket transport, authentication, or sync.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkError {
    /// Multiaddr syntax was unsupported or invalid.
    InvalidMultiaddr(String),
    /// Underlying OS socket or I/O error.
    Io(String),
    /// Socket read timed out (benign during idle poll loops).
    Timeout,
    /// Frame exceeded safety bounds or failed integrity MAC check.
    InvalidFrame(&'static str),
    /// Binary payload decoding failed.
    Codec(CodecError),
    /// Remote peer rejected handshake (e.g., wrong chain ID or unauthorized key).
    HandshakeRejected(String),
    /// Stateless sync proof failed genesis-to-tip verification.
    SyncVerificationFailed(String),
}

impl fmt::Display for NetworkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMultiaddr(m) => write!(f, "invalid multiaddr: {m}"),
            Self::Io(m) => write!(f, "network I/O error: {m}"),
            Self::Timeout => write!(f, "network read timed out"),
            Self::InvalidFrame(m) => write!(f, "invalid P2P frame: {m}"),
            Self::Codec(e) => write!(f, "codec error: {e}"),
            Self::HandshakeRejected(m) => write!(f, "handshake rejected: {m}"),
            Self::SyncVerificationFailed(m) => write!(f, "sync verification failed: {m}"),
        }
    }
}

impl std::error::Error for NetworkError {}

impl From<CodecError> for NetworkError {
    fn from(value: CodecError) -> Self {
        Self::Codec(value)
    }
}

/// Modular transport abstraction allowing future drop-in replacement with `libp2p` QUIC+Noise+GossipSub.
pub trait TransportBackend {
    /// Human-readable transport backend name.
    fn backend_name(&self) -> &'static str;

    /// Broadcasts a payload onto one of the canonical GossipSub topics.
    fn publish(&self, topic: GossipTopic, payload: Vec<u8>) -> Result<Digest, NetworkError>;

    /// Number of currently connected peers.
    fn peer_count(&self) -> usize;
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn gossip_frame_rejects_spoofed_msg_id() {
        let sender = domain_hash(b"PEER", &[b"1"]);
        let mut frame = GossipFrame::new(GossipTopic::Intents, sender, b"hello".to_vec());
        let ok_bytes = frame.encode();
        assert!(GossipFrame::decode(&ok_bytes).is_ok());

        frame.msg_id.0[0] ^= 0xFF;
        let bad_bytes = frame.encode();
        assert!(GossipFrame::decode(&bad_bytes).is_err());
    }

    #[test]
    fn vote_message_rejects_oversized_omission_witness_count() {
        let mut enc = Encoder::new();
        enc.write_u8(3); // VoteMessage v3
        enc.write_u8(4); // OmissionProof tag
        enc.write_digest(&Digest::ZERO); // intent_id
        enc.write_u128(200); // intent_fee
        enc.write_u32(0); // omitted_slots
        enc.write_u32(0); // median_slot_fees
        enc.write_u32(0); // lower_fee_included
        enc.write_u32(4096); // forged huge gossip_witnesses count
        assert!(matches!(
            VoteMessage::decode(&enc.finish()),
            Err(CodecError::LengthLimitExceeded("gossip_witnesses", 4096))
        ));
    }

    #[test]
    fn vote_and_block_reject_legacy_v2_version() {
        let mut enc = Encoder::new();
        enc.write_u8(2);
        enc.write_u8(1);
        assert!(BlockMessage::decode(&enc.finish()).is_err());
        let mut enc2 = Encoder::new();
        enc2.write_u8(2);
        enc2.write_u8(1);
        assert!(VoteMessage::decode(&enc2.finish()).is_err());
    }
}
