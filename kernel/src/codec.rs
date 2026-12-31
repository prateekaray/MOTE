//! Canonical, bounds-checked little-endian binary codec for Mote wire and storage framing.
//!
//! Shared by `mote-network` (P2P gossip & `/mote/sync/v1`) and `mote-storage` (persistent WAL &
//! snapshots) with zero external dependencies and zero panics on untrusted input.

use std::fmt;

use crate::hash::{Digest, MerkleProof, Nullifier, OwnershipMode, StateObject};
use crate::pq_sig::{PqPublicKey, PqSignature, MAX_MSS_HEIGHT, WOTS_CHAINS};
use crate::predicate::{
    AmmPoolState, InvariantId, LpBondAction, LpBondState, TokenState, TransitionPayload,
};
use crate::verifier::{
    BlockProof, FoldedQuorumCert, Fp, FriLayerOpening, SignedTimeout, StarkProof,
    StarkPublicInputs, StarkQueryOpening, TimeoutCert, TransitionProof, VotePhase, DOMAIN_SIZE,
    FRI_ROUNDS, GOLDILOCKS_PRIME, NUM_QUERIES, TRACE_COLS, TRACE_LEN,
};

/// Maximum length allowed for a decoded vector field (defends against OOM on crafted frames).
pub const MAX_CODEC_VEC_LEN: usize = 4096;
/// Maximum byte slice length allowed inside a single codec field (`4 MiB`).
pub const MAX_CODEC_BYTES_LEN: usize = 4 * 1024 * 1024;

/// Errors returned when decoding malformed or truncated binary frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodecError {
    /// Input buffer ended before the requested field finished.
    UnexpectedEof,
    /// Trailing unconsumed bytes remained after decoding a root object.
    TrailingBytes(usize),
    /// Enum discriminant or boolean byte was out of range.
    InvalidTag(&'static str, u32),
    /// Decoded vector/slice exceeded configured safety limits.
    LengthLimitExceeded(&'static str, usize),
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof => write!(f, "unexpected end of binary frame"),
            Self::TrailingBytes(n) => write!(f, "trailing unconsumed bytes: {n}"),
            Self::InvalidTag(what, tag) => write!(f, "invalid {what} tag: {tag}"),
            Self::LengthLimitExceeded(what, n) => {
                write!(f, "{what} length {n} exceeds safety limit")
            }
        }
    }
}

impl std::error::Error for CodecError {}

/// Append-only canonical little-endian encoder.
#[derive(Clone, Default, Debug)]
pub struct Encoder {
    buf: Vec<u8>,
}

impl Encoder {
    /// Creates a new empty encoder.
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Consumes the encoder and returns the serialized bytes.
    pub fn finish(self) -> Vec<u8> {
        self.buf
    }

    /// Encodes a single byte.
    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    /// Encodes a boolean as `0` or `1`.
    pub fn write_bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }

    /// Encodes a `u16` in little-endian.
    pub fn write_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    /// Encodes a `u32` in little-endian.
    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    /// Encodes a `u64` in little-endian.
    pub fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    /// Encodes a `u128` in little-endian.
    pub fn write_u128(&mut self, v: u128) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    /// Encodes raw fixed bytes without length prefix.
    pub fn write_fixed(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Encodes a length-prefixed byte slice.
    pub fn write_bytes(&mut self, bytes: &[u8]) {
        self.write_u32(bytes.len() as u32);
        self.buf.extend_from_slice(bytes);
    }

    /// Encodes a UTF-8 string.
    pub fn write_str(&mut self, s: &str) {
        self.write_bytes(s.as_bytes());
    }

    /// Encodes a 32-byte [`Digest`].
    pub fn write_digest(&mut self, d: &Digest) {
        self.buf.extend_from_slice(d.as_bytes());
    }

    /// Encodes a [`Nullifier`].
    pub fn write_nullifier(&mut self, n: &Nullifier) {
        self.write_digest(&n.0);
    }

    /// Encodes an [`Fp`] field element.
    pub fn write_fp(&mut self, f: Fp) {
        self.write_u64(f.as_u64());
    }

    /// Encodes a [`MerkleProof`].
    pub fn write_merkle_proof(&mut self, p: &MerkleProof) {
        self.write_u64(p.leaf_index);
        self.write_u32(p.siblings.len() as u32);
        for s in &p.siblings {
            self.write_digest(s);
        }
    }

    /// Encodes a [`StateObject`].
    pub fn write_state_object(&mut self, obj: &StateObject) {
        self.write_digest(&obj.id);
        self.write_digest(&obj.owner);
        if let Some(cp) = &obj.counterparty {
            self.write_bool(true);
            self.write_digest(cp);
        } else {
            self.write_bool(false);
        }
        self.write_u32(obj.invariant_id);
        self.write_u8(obj.ownership.to_u8());
        self.write_u64(obj.version);
        self.write_bytes(&obj.payload);
    }

    /// Encodes a [`PqPublicKey`].
    pub fn write_pq_public_key(&mut self, pk: &PqPublicKey) {
        self.write_digest(&pk.root);
        self.write_digest(&pk.pub_seed);
        self.write_u8(pk.tree_height);
    }

    /// Encodes a [`PqSignature`].
    pub fn write_pq_signature(&mut self, sig: &PqSignature) {
        self.write_u32(sig.leaf_index);
        for elem in &sig.wots_sig {
            self.write_fixed(elem);
        }
        self.write_u32(sig.auth_path.len() as u32);
        for s in &sig.auth_path {
            self.write_digest(s);
        }
    }

    /// Encodes a [`TransitionPayload`].
    pub fn write_transition_payload(&mut self, payload: &TransitionPayload) {
        match payload {
            TransitionPayload::Token {
                prior,
                next,
                fee_burned,
            } => {
                self.write_u8(1);
                self.write_fixed(&prior.encode());
                self.write_fixed(&next.encode());
                self.write_u128(*fee_burned);
            }
            TransitionPayload::AmmSwap { prior, next, dx_in } => {
                self.write_u8(2);
                self.write_fixed(&prior.encode());
                self.write_fixed(&next.encode());
                self.write_u128(*dx_in);
            }
            TransitionPayload::LpBond {
                prior,
                next,
                action,
            } => {
                self.write_u8(3);
                self.write_fixed(&prior.encode());
                self.write_fixed(&next.encode());
                self.write_u8(action.tag() as u8);
                self.write_u128(action.amount());
            }
        }
    }

    /// Encodes [`StarkPublicInputs`].
    pub fn write_stark_public_inputs(&mut self, pi: &StarkPublicInputs) {
        self.write_u32(pi.invariant_id.as_u32());
        self.write_digest(&pi.prior_commitment);
        self.write_digest(&pi.next_commitment);
        self.write_nullifier(&pi.nullifier);
        self.write_digest(&pi.sig_commitment);
        self.write_u64(pi.fee);
        for &e in &pi.pub_col0 {
            self.write_fp(e);
        }
        for &e in &pi.pub_col1 {
            self.write_fp(e);
        }
        for &e in &pi.pub_col7 {
            self.write_fp(e);
        }
    }

    /// Encodes a [`StarkProof`].
    pub fn write_stark_proof(&mut self, proof: &StarkProof) {
        self.write_stark_public_inputs(&proof.public_inputs);
        self.write_digest(&proof.trace_root);
        self.write_digest(&proof.quotient_root);
        for &e in &proof.ood_trace {
            self.write_fp(e);
        }
        self.write_fp(proof.ood_t3_prev);
        self.write_fp(proof.ood_quotient);
        self.write_u32(proof.fri_roots.len() as u32);
        for r in &proof.fri_roots {
            self.write_digest(r);
        }
        self.write_fp(proof.fri_final_constant);
        self.write_u32(proof.queries.len() as u32);
        for q in &proof.queries {
            self.write_u32(q.index as u32);
            for &e in &q.trace_pos {
                self.write_fp(e);
            }
            for &e in &q.trace_neg {
                self.write_fp(e);
            }
            self.write_fp(q.quotient_pos);
            self.write_fp(q.quotient_neg);
            write_digest_vec(self, &q.trace_path_pos);
            write_digest_vec(self, &q.trace_path_neg);
            write_digest_vec(self, &q.quotient_path_pos);
            write_digest_vec(self, &q.quotient_path_neg);
            self.write_u32(q.fri_layers.len() as u32);
            for layer in &q.fri_layers {
                self.write_fp(layer.value);
                self.write_fp(layer.twin_value);
                write_digest_vec(self, &layer.path);
                write_digest_vec(self, &layer.twin_path);
            }
        }
    }

    /// Encodes a v3 [`TransitionProof`].
    pub fn write_transition_proof(&mut self, tx: &TransitionProof) {
        self.write_u8(3);
        self.write_u32(tx.invariant_id.as_u32());
        self.write_u8(tx.ownership.to_u8());
        self.write_digest(&tx.object_id);
        self.write_u64(tx.leaf_index);
        self.write_state_object(&tx.prior_object);
        self.write_state_object(&tx.next_object);
        self.write_digest(&tx.prior_commitment);
        self.write_digest(&tx.next_commitment);
        self.write_nullifier(&tx.nullifier);
        self.write_pq_public_key(&tx.signer_pk);
        self.write_pq_signature(&tx.signature);
        if let Some((cp_pk, cp_sig)) = &tx.counterparty {
            self.write_bool(true);
            self.write_pq_public_key(cp_pk);
            self.write_pq_signature(cp_sig);
        } else {
            self.write_bool(false);
        }
        self.write_digest(&tx.sig_commitment);
        self.write_u64(tx.fee);
        self.write_merkle_proof(&tx.merkle_proof);
        self.write_transition_payload(&tx.payload);
        self.write_stark_proof(&tx.stark_proof);
    }

    /// Encodes a v3 [`FoldedQuorumCert`].
    pub fn write_quorum_cert(&mut self, qc: &FoldedQuorumCert) {
        self.write_u8(3);
        self.write_digest(&qc.chain_id_hash);
        self.write_u64(qc.block_height);
        self.write_u64(qc.view);
        self.write_u8(qc.phase.to_u8());
        self.write_digest(&qc.block_hash);
        self.write_digest(&qc.state_root);
        self.write_digest(&qc.validator_set_root);
        write_digest_vec(self, &qc.signer_ids);
        self.write_u32(qc.vote_sigs.len() as u32);
        for (sid, sig) in &qc.vote_sigs {
            self.write_digest(sid);
            self.write_pq_signature(sig);
        }
        self.write_u128(qc.total_weight);
        self.write_u128(qc.signed_weight);
        self.write_digest(&qc.sigs_merkle_root);
        self.write_digest(&qc.fold_commitment);
    }

    /// Encodes a v3 [`SignedTimeout`].
    pub fn write_signed_timeout(&mut self, t: &SignedTimeout) {
        self.write_u8(3);
        self.write_digest(&t.chain_id_hash);
        self.write_u64(t.height);
        self.write_u64(t.view);
        self.write_digest(&t.folder_id);
        match &t.high_prepare_qc {
            Some(qc) => {
                self.write_bool(true);
                self.write_quorum_cert(qc);
            }
            None => self.write_bool(false),
        }
        self.write_pq_signature(&t.signature);
    }

    /// Encodes a v3 [`TimeoutCert`].
    pub fn write_timeout_cert(&mut self, tc: &TimeoutCert) {
        self.write_u8(3);
        self.write_digest(&tc.chain_id_hash);
        self.write_u64(tc.height);
        self.write_u64(tc.view);
        self.write_u32(tc.timeouts.len() as u32);
        for t in &tc.timeouts {
            self.write_signed_timeout(t);
        }
    }

    /// Encodes a v3 [`BlockProof`].
    pub fn write_block_proof(&mut self, block: &BlockProof) {
        self.write_u8(3);
        self.write_digest(&block.chain_id_hash);
        self.write_u64(block.height);
        self.write_u64(block.view);
        self.write_digest(&block.proposer_id);
        self.write_digest(&block.justify_qc_digest);
        match &block.justify_tc {
            Some(tc) => {
                self.write_bool(true);
                self.write_timeout_cert(tc);
            }
            None => self.write_bool(false),
        }
        self.write_pq_signature(&block.proposal_signature);
        self.write_digest(&block.genesis_root);
        self.write_digest(&block.prev_state_root);
        self.write_digest(&block.state_root);
        self.write_digest(&block.prev_block_proof_hash);
        self.write_digest(&block.batch_merkle_root);
        self.write_u64(block.block_txs);
        self.write_u64(block.total_txs);
        self.write_digest(&block.nullifier_accumulator_root);
        self.write_quorum_cert(&block.quorum_cert);
        self.write_stark_proof(&block.folding_proof);
    }
}

fn write_digest_vec(enc: &mut Encoder, items: &[Digest]) {
    enc.write_u32(items.len() as u32);
    for d in items {
        enc.write_digest(d);
    }
}

/// Bounds-checked little-endian decoder.
#[derive(Clone, Debug)]
pub struct Decoder<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    /// Creates a decoder over `src`.
    pub fn new(src: &'a [u8]) -> Self {
        Self { src, pos: 0 }
    }

    /// Asserts that all input bytes have been consumed.
    pub fn ensure_finished(&self) -> Result<(), CodecError> {
        if self.pos == self.src.len() {
            Ok(())
        } else {
            Err(CodecError::TrailingBytes(self.src.len() - self.pos))
        }
    }

    /// Reads an exact byte slice of length `n`.
    pub fn read_fixed(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        let end = self.pos.checked_add(n).ok_or(CodecError::UnexpectedEof)?;
        let slice = self.src.get(self.pos..end).ok_or(CodecError::UnexpectedEof)?;
        self.pos = end;
        Ok(slice)
    }

    /// Reads a single `u8`.
    pub fn read_u8(&mut self) -> Result<u8, CodecError> {
        Ok(self.read_fixed(1)?[0])
    }

    /// Reads a strict boolean (`0` or `1`).
    pub fn read_bool(&mut self) -> Result<bool, CodecError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(CodecError::InvalidTag("bool", u32::from(other))),
        }
    }

    /// Reads a little-endian `u16`.
    pub fn read_u16(&mut self) -> Result<u16, CodecError> {
        let b = self.read_fixed(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    /// Reads a little-endian `u32`.
    pub fn read_u32(&mut self) -> Result<u32, CodecError> {
        let b = self.read_fixed(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Reads a little-endian `u64`.
    pub fn read_u64(&mut self) -> Result<u64, CodecError> {
        let b = self.read_fixed(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    /// Reads a little-endian `u128`.
    pub fn read_u128(&mut self) -> Result<u128, CodecError> {
        let b = self.read_fixed(16)?;
        let arr: [u8; 16] = b.try_into().map_err(|_| CodecError::UnexpectedEof)?;
        Ok(u128::from_le_bytes(arr))
    }

    /// Reads a length-prefixed byte vector.
    pub fn read_bytes(&mut self) -> Result<Vec<u8>, CodecError> {
        let len = self.read_u32()? as usize;
        if len > MAX_CODEC_BYTES_LEN {
            return Err(CodecError::LengthLimitExceeded("bytes", len));
        }
        Ok(self.read_fixed(len)?.to_vec())
    }

    /// Reads a UTF-8 string.
    pub fn read_str(&mut self) -> Result<String, CodecError> {
        let bytes = self.read_bytes()?;
        String::from_utf8(bytes).map_err(|_| CodecError::InvalidTag("utf8", 0))
    }

    /// Reads a 32-byte [`Digest`].
    pub fn read_digest(&mut self) -> Result<Digest, CodecError> {
        let b = self.read_fixed(32)?;
        let arr: [u8; 32] = b.try_into().map_err(|_| CodecError::UnexpectedEof)?;
        Ok(Digest(arr))
    }

    /// Reads a [`Nullifier`].
    pub fn read_nullifier(&mut self) -> Result<Nullifier, CodecError> {
        Ok(Nullifier(self.read_digest()?))
    }

    /// Reads a strict canonical [`Fp`] field element (rejects values `>= p` to prevent malleability).
    pub fn read_fp(&mut self) -> Result<Fp, CodecError> {
        let raw = self.read_u64()?;
        if raw >= GOLDILOCKS_PRIME {
            return Err(CodecError::InvalidTag("Fp_non_canonical", 0));
        }
        Ok(Fp(raw))
    }

    /// Reads a [`MerkleProof`].
    pub fn read_merkle_proof(&mut self) -> Result<MerkleProof, CodecError> {
        let leaf_index = self.read_u64()?;
        let siblings = read_digest_vec_capped(self, "merkle_siblings", 63)?;
        Ok(MerkleProof {
            leaf_index,
            siblings,
        })
    }

    /// Reads a [`StateObject`].
    pub fn read_state_object(&mut self) -> Result<StateObject, CodecError> {
        let id = self.read_digest()?;
        let owner = self.read_digest()?;
        let counterparty = if self.read_bool()? {
            Some(self.read_digest()?)
        } else {
            None
        };
        let invariant_id = self.read_u32()?;
        InvariantId::from_u32(invariant_id)
            .ok_or(CodecError::InvalidTag("InvariantId", invariant_id))?;
        let mode_byte = self.read_u8()?;
        let ownership = OwnershipMode::from_u8(mode_byte)
            .ok_or(CodecError::InvalidTag("OwnershipMode", u32::from(mode_byte)))?;
        let version = self.read_u64()?;
        let payload = self.read_bytes()?;
        Ok(StateObject {
            id,
            owner,
            counterparty,
            invariant_id,
            ownership,
            version,
            payload,
        })
    }

    /// Reads a [`PqPublicKey`].
    pub fn read_pq_public_key(&mut self) -> Result<PqPublicKey, CodecError> {
        let root = self.read_digest()?;
        let pub_seed = self.read_digest()?;
        let tree_height = self.read_u8()?;
        if tree_height == 0 || tree_height > MAX_MSS_HEIGHT {
            return Err(CodecError::InvalidTag("tree_height", u32::from(tree_height)));
        }
        Ok(PqPublicKey {
            root,
            pub_seed,
            tree_height,
        })
    }

    /// Reads a [`PqSignature`].
    pub fn read_pq_signature(&mut self) -> Result<PqSignature, CodecError> {
        let leaf_index = self.read_u32()?;
        let mut wots_sig = [[0u8; 32]; WOTS_CHAINS];
        for elem in &mut wots_sig {
            let b = self.read_fixed(32)?;
            elem.copy_from_slice(b);
        }
        let auth_len = self.read_u32()? as usize;
        if auth_len > usize::from(MAX_MSS_HEIGHT) {
            return Err(CodecError::LengthLimitExceeded("auth_path", auth_len));
        }
        let mut auth_path = Vec::with_capacity(auth_len);
        for _ in 0..auth_len {
            auth_path.push(self.read_digest()?);
        }
        Ok(PqSignature {
            leaf_index,
            wots_sig,
            auth_path,
        })
    }

    /// Reads a [`TransitionPayload`].
    pub fn read_transition_payload(&mut self) -> Result<TransitionPayload, CodecError> {
        let tag = self.read_u8()?;
        match tag {
            1 => {
                let prior = TokenState::decode(self.read_fixed(TokenState::ENCODED_LEN)?)
                    .map_err(|_| CodecError::InvalidTag("TokenState", 1))?;
                let next = TokenState::decode(self.read_fixed(TokenState::ENCODED_LEN)?)
                    .map_err(|_| CodecError::InvalidTag("TokenState", 1))?;
                let fee_burned = self.read_u128()?;
                Ok(TransitionPayload::Token {
                    prior,
                    next,
                    fee_burned,
                })
            }
            2 => {
                let prior = AmmPoolState::decode(self.read_fixed(AmmPoolState::ENCODED_LEN)?)
                    .map_err(|_| CodecError::InvalidTag("AmmPoolState", 2))?;
                let next = AmmPoolState::decode(self.read_fixed(AmmPoolState::ENCODED_LEN)?)
                    .map_err(|_| CodecError::InvalidTag("AmmPoolState", 2))?;
                let dx_in = self.read_u128()?;
                Ok(TransitionPayload::AmmSwap { prior, next, dx_in })
            }
            3 => {
                let prior = LpBondState::decode(self.read_fixed(LpBondState::ENCODED_LEN)?)
                    .map_err(|_| CodecError::InvalidTag("LpBondState", 3))?;
                let next = LpBondState::decode(self.read_fixed(LpBondState::ENCODED_LEN)?)
                    .map_err(|_| CodecError::InvalidTag("LpBondState", 3))?;
                let action_tag = self.read_u8()?;
                let amount = self.read_u128()?;
                let action = match action_tag {
                    1 => LpBondAction::Deposit(amount),
                    2 => LpBondAction::RequestUnbond(amount),
                    3 => LpBondAction::FinalizeUnbond(amount),
                    4 => LpBondAction::Slash(amount),
                    other => {
                        return Err(CodecError::InvalidTag("LpBondAction", u32::from(other)));
                    }
                };
                Ok(TransitionPayload::LpBond {
                    prior,
                    next,
                    action,
                })
            }
            other => Err(CodecError::InvalidTag("TransitionPayload", u32::from(other))),
        }
    }

    /// Reads [`StarkPublicInputs`].
    pub fn read_stark_public_inputs(&mut self) -> Result<StarkPublicInputs, CodecError> {
        let inv_raw = self.read_u32()?;
        let invariant_id =
            InvariantId::from_u32(inv_raw).ok_or(CodecError::InvalidTag("InvariantId", inv_raw))?;
        let prior_commitment = self.read_digest()?;
        let next_commitment = self.read_digest()?;
        let nullifier = self.read_nullifier()?;
        let sig_commitment = self.read_digest()?;
        let fee = self.read_u64()?;
        let pub_col0 = read_fp_array::<TRACE_LEN>(self)?;
        let pub_col1 = read_fp_array::<TRACE_LEN>(self)?;
        let pub_col7 = read_fp_array::<TRACE_LEN>(self)?;
        Ok(StarkPublicInputs {
            invariant_id,
            prior_commitment,
            next_commitment,
            nullifier,
            sig_commitment,
            fee,
            pub_col0,
            pub_col1,
            pub_col7,
        })
    }

    /// Reads a [`StarkProof`].
    pub fn read_stark_proof(&mut self) -> Result<StarkProof, CodecError> {
        let public_inputs = self.read_stark_public_inputs()?;
        let trace_root = self.read_digest()?;
        let quotient_root = self.read_digest()?;
        let ood_trace = read_fp_array::<TRACE_COLS>(self)?;
        let ood_t3_prev = self.read_fp()?;
        let ood_quotient = self.read_fp()?;
        let fri_roots = read_digest_vec(self, "fri_roots")?;
        if fri_roots.len() != FRI_ROUNDS - 1 {
            return Err(CodecError::LengthLimitExceeded("fri_roots", fri_roots.len()));
        }
        let fri_final_constant = self.read_fp()?;
        let q_len = self.read_u32()? as usize;
        if q_len != NUM_QUERIES {
            return Err(CodecError::LengthLimitExceeded("queries", q_len));
        }
        let rem = self.src.len().saturating_sub(self.pos);
        // Each StarkQueryOpening requires at least 4 + (8+8+1+1)*8 + 4*4 + 4 bytes.
        if q_len.saturating_mul(168) > rem {
            return Err(CodecError::UnexpectedEof);
        }
        let mut queries = Vec::with_capacity(q_len.min(64));
        let base_half = DOMAIN_SIZE / 2;
        for _ in 0..q_len {
            let index = self.read_u32()? as usize;
            if index >= base_half {
                return Err(CodecError::InvalidTag("query_index", index as u32));
            }
            let trace_pos = read_fp_array::<TRACE_COLS>(self)?;
            let trace_neg = read_fp_array::<TRACE_COLS>(self)?;
            let quotient_pos = self.read_fp()?;
            let quotient_neg = self.read_fp()?;
            let base_depth = DOMAIN_SIZE.trailing_zeros() as usize;
            let trace_path_pos = read_digest_vec_capped(self, "trace_path_pos", base_depth)?;
            let trace_path_neg = read_digest_vec_capped(self, "trace_path_neg", base_depth)?;
            let quotient_path_pos = read_digest_vec_capped(self, "quotient_path_pos", base_depth)?;
            let quotient_path_neg = read_digest_vec_capped(self, "quotient_path_neg", base_depth)?;
            let fl_len = self.read_u32()? as usize;
            if fl_len != FRI_ROUNDS - 1 {
                return Err(CodecError::LengthLimitExceeded("fri_layers", fl_len));
            }
            let fl_rem = self.src.len().saturating_sub(self.pos);
            // Each FriLayerOpening requires at least 2*8 + 2*4 = 24 bytes.
            if fl_len.saturating_mul(24) > fl_rem {
                return Err(CodecError::UnexpectedEof);
            }
            let mut fri_layers = Vec::with_capacity(fl_len.min(16));
            for round in 0..fl_len {
                let fri_depth = (DOMAIN_SIZE >> (round + 1)).trailing_zeros() as usize;
                let value = self.read_fp()?;
                let twin_value = self.read_fp()?;
                let path = read_digest_vec_capped(self, "fri_path", fri_depth)?;
                let twin_path = read_digest_vec_capped(self, "fri_twin_path", fri_depth)?;
                fri_layers.push(FriLayerOpening {
                    value,
                    twin_value,
                    path,
                    twin_path,
                });
            }
            queries.push(StarkQueryOpening {
                index,
                trace_pos,
                trace_neg,
                quotient_pos,
                quotient_neg,
                trace_path_pos,
                trace_path_neg,
                quotient_path_pos,
                quotient_path_neg,
                fri_layers,
            });
        }
        Ok(StarkProof {
            public_inputs,
            trace_root,
            quotient_root,
            ood_trace,
            ood_t3_prev,
            ood_quotient,
            fri_roots,
            fri_final_constant,
            queries,
        })
    }

    /// Reads a v3 [`TransitionProof`].
    pub fn read_transition_proof(&mut self) -> Result<TransitionProof, CodecError> {
        let ver = self.read_u8()?;
        if ver != 3 {
            return Err(CodecError::InvalidTag("TransitionProof_version", u32::from(ver)));
        }
        let inv_raw = self.read_u32()?;
        let invariant_id =
            InvariantId::from_u32(inv_raw).ok_or(CodecError::InvalidTag("InvariantId", inv_raw))?;
        let mode_byte = self.read_u8()?;
        let ownership = OwnershipMode::from_u8(mode_byte)
            .ok_or(CodecError::InvalidTag("OwnershipMode", u32::from(mode_byte)))?;
        let object_id = self.read_digest()?;
        let leaf_index = self.read_u64()?;
        let prior_object = self.read_state_object()?;
        let next_object = self.read_state_object()?;
        let prior_commitment = self.read_digest()?;
        let next_commitment = self.read_digest()?;
        let nullifier = self.read_nullifier()?;
        let signer_pk = self.read_pq_public_key()?;
        let signature = self.read_pq_signature()?;
        let counterparty = if self.read_bool()? {
            let cp_pk = self.read_pq_public_key()?;
            let cp_sig = self.read_pq_signature()?;
            Some((cp_pk, cp_sig))
        } else {
            None
        };
        let sig_commitment = self.read_digest()?;
        let fee = self.read_u64()?;
        let merkle_proof = self.read_merkle_proof()?;
        let payload = self.read_transition_payload()?;
        let stark_proof = self.read_stark_proof()?;
        Ok(TransitionProof {
            invariant_id,
            ownership,
            object_id,
            leaf_index,
            prior_object,
            next_object,
            prior_commitment,
            next_commitment,
            nullifier,
            signer_pk,
            signature,
            counterparty,
            sig_commitment,
            fee,
            merkle_proof,
            payload,
            stark_proof,
        })
    }

    /// Reads a v3 [`FoldedQuorumCert`].
    pub fn read_quorum_cert(&mut self) -> Result<FoldedQuorumCert, CodecError> {
        let ver = self.read_u8()?;
        if ver != 3 {
            return Err(CodecError::InvalidTag("FoldedQuorumCert_version", u32::from(ver)));
        }
        let chain_id_hash = self.read_digest()?;
        let block_height = self.read_u64()?;
        let view = self.read_u64()?;
        let phase_raw = self.read_u8()?;
        let phase = VotePhase::from_u8(phase_raw)
            .ok_or(CodecError::InvalidTag("VotePhase", u32::from(phase_raw)))?;
        let block_hash = self.read_digest()?;
        let state_root = self.read_digest()?;
        let validator_set_root = self.read_digest()?;
        let signer_ids = read_digest_vec_capped(self, "signer_ids", 256)?;
        let sig_len = self.read_u32()? as usize;
        if sig_len > 256 || sig_len != signer_ids.len() {
            return Err(CodecError::LengthLimitExceeded("vote_sigs", sig_len));
        }
        let rem = self.src.len().saturating_sub(self.pos);
        // Minimum per entry: 32 (id) + 4 (leaf) + 67*32 (wots) + 4 (auth_len) = 2184 bytes.
        if sig_len.saturating_mul(2184) > rem {
            return Err(CodecError::UnexpectedEof);
        }
        let mut vote_sigs = Vec::with_capacity(sig_len);
        for _ in 0..sig_len {
            let sid = self.read_digest()?;
            let sig = self.read_pq_signature()?;
            vote_sigs.push((sid, sig));
        }
        let total_weight = self.read_u128()?;
        let signed_weight = self.read_u128()?;
        let sigs_merkle_root = self.read_digest()?;
        let fold_commitment = self.read_digest()?;
        Ok(FoldedQuorumCert {
            chain_id_hash,
            block_height,
            view,
            phase,
            block_hash,
            state_root,
            validator_set_root,
            signer_ids,
            vote_sigs,
            total_weight,
            signed_weight,
            sigs_merkle_root,
            fold_commitment,
        })
    }

    /// Reads a v3 [`SignedTimeout`].
    pub fn read_signed_timeout(&mut self) -> Result<SignedTimeout, CodecError> {
        let ver = self.read_u8()?;
        if ver != 3 {
            return Err(CodecError::InvalidTag("SignedTimeout_version", u32::from(ver)));
        }
        let chain_id_hash = self.read_digest()?;
        let height = self.read_u64()?;
        let view = self.read_u64()?;
        let folder_id = self.read_digest()?;
        let high_prepare_qc = if self.read_bool()? {
            Some(self.read_quorum_cert()?)
        } else {
            None
        };
        let signature = self.read_pq_signature()?;
        Ok(SignedTimeout {
            chain_id_hash,
            height,
            view,
            folder_id,
            high_prepare_qc,
            signature,
        })
    }

    /// Reads a v3 [`TimeoutCert`].
    pub fn read_timeout_cert(&mut self) -> Result<TimeoutCert, CodecError> {
        let ver = self.read_u8()?;
        if ver != 3 {
            return Err(CodecError::InvalidTag("TimeoutCert_version", u32::from(ver)));
        }
        let chain_id_hash = self.read_digest()?;
        let height = self.read_u64()?;
        let view = self.read_u64()?;
        let len = self.read_u32()? as usize;
        if len > 256 {
            return Err(CodecError::LengthLimitExceeded("timeouts", len));
        }
        let rem = self.src.len().saturating_sub(self.pos);
        // Minimum per SignedTimeout: 1+32+8+8+32+1+2152 = 2234 bytes.
        if len.saturating_mul(2234) > rem {
            return Err(CodecError::UnexpectedEof);
        }
        let mut timeouts = Vec::with_capacity(len);
        for _ in 0..len {
            timeouts.push(self.read_signed_timeout()?);
        }
        Ok(TimeoutCert {
            chain_id_hash,
            height,
            view,
            timeouts,
        })
    }

    /// Reads a v3 [`BlockProof`].
    pub fn read_block_proof(&mut self) -> Result<BlockProof, CodecError> {
        let ver = self.read_u8()?;
        if ver != 3 {
            return Err(CodecError::InvalidTag("BlockProof_version", u32::from(ver)));
        }
        let chain_id_hash = self.read_digest()?;
        let height = self.read_u64()?;
        let view = self.read_u64()?;
        let proposer_id = self.read_digest()?;
        let justify_qc_digest = self.read_digest()?;
        let justify_tc = if self.read_bool()? {
            Some(self.read_timeout_cert()?)
        } else {
            None
        };
        let proposal_signature = self.read_pq_signature()?;
        let genesis_root = self.read_digest()?;
        let prev_state_root = self.read_digest()?;
        let state_root = self.read_digest()?;
        let prev_block_proof_hash = self.read_digest()?;
        let batch_merkle_root = self.read_digest()?;
        let block_txs = self.read_u64()?;
        let total_txs = self.read_u64()?;
        let nullifier_accumulator_root = self.read_digest()?;
        let quorum_cert = self.read_quorum_cert()?;
        let folding_proof = self.read_stark_proof()?;
        Ok(BlockProof {
            chain_id_hash,
            height,
            view,
            proposer_id,
            justify_qc_digest,
            justify_tc,
            proposal_signature,
            genesis_root,
            prev_state_root,
            state_root,
            prev_block_proof_hash,
            batch_merkle_root,
            block_txs,
            total_txs,
            nullifier_accumulator_root,
            quorum_cert,
            folding_proof,
        })
    }
}

fn read_digest_vec(dec: &mut Decoder<'_>, label: &'static str) -> Result<Vec<Digest>, CodecError> {
    read_digest_vec_capped(dec, label, MAX_CODEC_VEC_LEN)
}

fn read_digest_vec_capped(
    dec: &mut Decoder<'_>,
    label: &'static str,
    max_len: usize,
) -> Result<Vec<Digest>, CodecError> {
    let len = dec.read_u32()? as usize;
    if len > max_len || len > MAX_CODEC_VEC_LEN {
        return Err(CodecError::LengthLimitExceeded(label, len));
    }
    let rem = dec.src.len().saturating_sub(dec.pos);
    if len.saturating_mul(32) > rem {
        return Err(CodecError::UnexpectedEof);
    }
    let mut out = Vec::with_capacity(len.min(64));
    for _ in 0..len {
        out.push(dec.read_digest()?);
    }
    Ok(out)
}

fn read_fp_array<const N: usize>(dec: &mut Decoder<'_>) -> Result<[Fp; N], CodecError> {
    let mut out = [Fp::ZERO; N];
    for slot in &mut out {
        *slot = dec.read_fp()?;
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::hash::domain_hash;
    use crate::pq_sig::PqKeypair;

    #[test]
    fn codec_roundtrips_and_rejects_truncation() {
        let mut kp = PqKeypair::from_seed([0x31u8; 32], 2).unwrap();
        let pk = kp.public_key();
        let msg = domain_hash(b"CODEC", &[b"hello"]);
        let sig = kp.sign(&msg).unwrap();
        let obj = StateObject {
            id: domain_hash(b"OBJ", &[b"1"]),
            owner: pk.key_hash(),
            counterparty: None,
            invariant_id: InvariantId::TokenConservation.as_u32(),
            ownership: OwnershipMode::Owned,
            version: 7,
            payload: TokenState {
                balance_a: 42,
                balance_b: 58,
                total_supply: 100,
            }
            .encode(),
        };

        let mut enc = Encoder::new();
        enc.write_pq_public_key(&pk);
        enc.write_pq_signature(&sig);
        enc.write_state_object(&obj);
        let bytes = enc.finish();

        let mut dec = Decoder::new(&bytes);
        assert_eq!(dec.read_pq_public_key().unwrap(), pk);
        assert_eq!(dec.read_pq_signature().unwrap(), sig);
        assert_eq!(dec.read_state_object().unwrap(), obj);
        assert!(dec.ensure_finished().is_ok());

        // Truncated input must fail cleanly without panicking.
        let mut bad = Decoder::new(&bytes[..bytes.len() - 3]);
        assert!(bad.read_pq_public_key().is_ok());
        assert!(bad.read_pq_signature().is_ok());
        assert_eq!(bad.read_state_object(), Err(CodecError::UnexpectedEof));
    }

    #[test]
    fn codec_rejects_non_canonical_fp_and_oversized_auth_path() {
        let mut enc = Encoder::new();
        enc.write_u64(GOLDILOCKS_PRIME);
        let bytes = enc.finish();
        let mut dec = Decoder::new(&bytes);
        assert_eq!(
            dec.read_fp(),
            Err(CodecError::InvalidTag("Fp_non_canonical", 0))
        );

        let mut enc2 = Encoder::new();
        enc2.write_u32(0); // leaf_index
        for _ in 0..crate::pq_sig::WOTS_CHAINS {
            enc2.write_digest(&Digest::ZERO);
        }
        enc2.write_u32((MAX_MSS_HEIGHT as u32) + 1); // oversized auth_path
        let bad_sig_bytes = enc2.finish();
        let mut dec2 = Decoder::new(&bad_sig_bytes);
        assert!(matches!(
            dec2.read_pq_signature(),
            Err(CodecError::LengthLimitExceeded(_, _))
        ));

        // Truncated StarkProof claiming 4096 queries must fail with UnexpectedEof immediately.
        let mut enc3 = Encoder::new();
        enc3.write_u32(0);
        enc3.write_u32(4096);
        let tiny = enc3.finish();
        let mut dec3 = Decoder::new(&tiny);
        assert!(dec3.read_stark_proof().is_err());
    }

    #[test]
    fn codec_rejects_non_v3_versions() {
        for bad_ver in [0u8, 1u8, 2u8, 4u8] {
            let mut enc = Encoder::new();
            enc.write_u8(bad_ver);
            let bytes = enc.finish();
            assert_eq!(
                Decoder::new(&bytes).read_transition_proof().err(),
                Some(CodecError::InvalidTag("TransitionProof_version", u32::from(bad_ver)))
            );
            assert_eq!(
                Decoder::new(&bytes).read_quorum_cert().err(),
                Some(CodecError::InvalidTag("FoldedQuorumCert_version", u32::from(bad_ver)))
            );
            assert_eq!(
                Decoder::new(&bytes).read_signed_timeout().err(),
                Some(CodecError::InvalidTag("SignedTimeout_version", u32::from(bad_ver)))
            );
            assert_eq!(
                Decoder::new(&bytes).read_timeout_cert().err(),
                Some(CodecError::InvalidTag("TimeoutCert_version", u32::from(bad_ver)))
            );
            assert_eq!(
                Decoder::new(&bytes).read_block_proof().err(),
                Some(CodecError::InvalidTag("BlockProof_version", u32::from(bad_ver)))
            );
        }
    }

    #[test]
    fn fuzz_decoder_never_panics_on_arbitrary_bytes() {
        let mut state: u64 = 0xDEAD_BEEF_CAFE_BABE;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut buf = Vec::new();
        for i in 0..2000usize {
            let len = (next_u64() as usize) % 256;
            buf.clear();
            if i % 4 == 0 && len > 0 {
                buf.push(3); // steer into v3 decoders
            }
            while buf.len() < len {
                buf.extend_from_slice(&next_u64().to_le_bytes());
            }
            buf.truncate(len);
            let _ = Decoder::new(&buf).read_state_object();
            let _ = Decoder::new(&buf).read_pq_public_key();
            let _ = Decoder::new(&buf).read_pq_signature();
            let _ = Decoder::new(&buf).read_transition_payload();
            let _ = Decoder::new(&buf).read_stark_proof();
            let _ = Decoder::new(&buf).read_transition_proof();
            let _ = Decoder::new(&buf).read_quorum_cert();
            let _ = Decoder::new(&buf).read_signed_timeout();
            let _ = Decoder::new(&buf).read_timeout_cert();
            let _ = Decoder::new(&buf).read_block_proof();
        }
    }
}
