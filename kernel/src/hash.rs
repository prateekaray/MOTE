//! Pure-Rust BLAKE3 hash function, domain-separated digests, nullifiers, and Merkle accumulator.
//!
//! Implements the exact BLAKE3 specification (IV, 7-round G compression, chunk/parent chaining,
//! keyed hashing, and root flag) with zero external dependencies and zero `unsafe` code.

use std::collections::BTreeMap;
use std::fmt;

const OUT_LEN: usize = 32;
const KEY_LEN: usize = 32;
const BLOCK_LEN: usize = 64;
const CHUNK_LEN: usize = 1024;

const CHUNK_START: u32 = 1;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;
const KEYED_HASH: u32 = 1 << 4;

const IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

#[inline]
fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

#[inline]
fn round(state: &mut [u32; 16], m: &[u32; 16]) {
    // Column step.
    g(state, 0, 4, 8, 12, m[0], m[1]);
    g(state, 1, 5, 9, 13, m[2], m[3]);
    g(state, 2, 6, 10, 14, m[4], m[5]);
    g(state, 3, 7, 11, 15, m[6], m[7]);
    // Diagonal step.
    g(state, 0, 5, 10, 15, m[8], m[9]);
    g(state, 1, 6, 11, 12, m[10], m[11]);
    g(state, 2, 7, 8, 13, m[12], m[13]);
    g(state, 3, 4, 9, 14, m[14], m[15]);
}

#[inline]
fn permute(m: &mut [u32; 16]) {
    let mut permuted = [0u32; 16];
    for (i, &p) in MSG_PERMUTATION.iter().enumerate() {
        permuted[i] = m[p];
    }
    *m = permuted;
}

fn words_from_le_bytes_32(bytes: &[u8; 32]) -> [u32; 8] {
    let mut out = [0u32; 8];
    for (i, word) in out.iter_mut().enumerate() {
        let base = i * 4;
        *word = u32::from_le_bytes([bytes[base], bytes[base + 1], bytes[base + 2], bytes[base + 3]]);
    }
    out
}

fn words_from_le_bytes_64(bytes: &[u8; 64]) -> [u32; 16] {
    let mut out = [0u32; 16];
    for (i, word) in out.iter_mut().enumerate() {
        let base = i * 4;
        *word = u32::from_le_bytes([bytes[base], bytes[base + 1], bytes[base + 2], bytes[base + 3]]);
    }
    out
}

fn compress(
    chaining_value: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut state = [
        chaining_value[0],
        chaining_value[1],
        chaining_value[2],
        chaining_value[3],
        chaining_value[4],
        chaining_value[5],
        chaining_value[6],
        chaining_value[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut block = *block_words;

    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);

    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= chaining_value[i];
    }
    state
}

fn first_8_words(compression_output: [u32; 16]) -> [u32; 8] {
    let mut out = [0u32; 8];
    out.copy_from_slice(&compression_output[..8]);
    out
}

fn words_to_bytes_32(words: [u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, w) in words.iter().enumerate() {
        let b = w.to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&b);
    }
    out
}

struct Output {
    input_chaining_value: [u32; 8],
    block_words: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl Output {
    fn chaining_value(&self) -> [u32; 8] {
        first_8_words(compress(
            &self.input_chaining_value,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags,
        ))
    }

    fn root_digest(&self) -> [u8; OUT_LEN] {
        let words = first_8_words(compress(
            &self.input_chaining_value,
            &self.block_words,
            0,
            self.block_len,
            self.flags | ROOT,
        ));
        words_to_bytes_32(words)
    }
}

struct ChunkState {
    chaining_value: [u32; 8],
    chunk_counter: u64,
    block: [u8; BLOCK_LEN],
    block_len: u8,
    blocks_compressed: u8,
    flags: u32,
}

impl ChunkState {
    fn new(key_words: [u32; 8], chunk_counter: u64, flags: u32) -> Self {
        Self {
            chaining_value: key_words,
            chunk_counter,
            block: [0; BLOCK_LEN],
            block_len: 0,
            blocks_compressed: 0,
            flags,
        }
    }

    fn len(&self) -> usize {
        BLOCK_LEN * (self.blocks_compressed as usize) + (self.block_len as usize)
    }

    fn start_flag(&self) -> u32 {
        if self.blocks_compressed == 0 {
            CHUNK_START
        } else {
            0
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if usize::from(self.block_len) == BLOCK_LEN {
                let block_words = words_from_le_bytes_64(&self.block);
                self.chaining_value = first_8_words(compress(
                    &self.chaining_value,
                    &block_words,
                    self.chunk_counter,
                    BLOCK_LEN as u32,
                    self.flags | self.start_flag(),
                ));
                self.blocks_compressed += 1;
                self.block = [0; BLOCK_LEN];
                self.block_len = 0;
            }
            let want = BLOCK_LEN - usize::from(self.block_len);
            let take = want.min(input.len());
            let start = usize::from(self.block_len);
            self.block[start..start + take].copy_from_slice(&input[..take]);
            self.block_len += take as u8;
            input = &input[take..];
        }
    }

    fn output(&self) -> Output {
        let block_words = words_from_le_bytes_64(&self.block);
        Output {
            input_chaining_value: self.chaining_value,
            block_words,
            counter: self.chunk_counter,
            block_len: u32::from(self.block_len),
            flags: self.flags | self.start_flag() | CHUNK_END,
        }
    }
}

fn parent_output(
    left_cv: [u32; 8],
    right_cv: [u32; 8],
    key_words: [u32; 8],
    flags: u32,
) -> Output {
    let mut block_words = [0u32; 16];
    block_words[..8].copy_from_slice(&left_cv);
    block_words[8..].copy_from_slice(&right_cv);
    Output {
        input_chaining_value: key_words,
        block_words,
        counter: 0,
        block_len: BLOCK_LEN as u32,
        flags: PARENT | flags,
    }
}

/// Incremental BLAKE3 hasher.
pub struct Blake3Hasher {
    chunk_state: ChunkState,
    key_words: [u32; 8],
    cv_stack: [[u32; 8]; 54],
    cv_stack_len: u8,
    flags: u32,
}

impl Default for Blake3Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Blake3Hasher {
    /// Creates a standard unkeyed BLAKE3 hasher.
    pub fn new() -> Self {
        Self::new_internal(IV, 0)
    }

    /// Creates a keyed BLAKE3 hasher using a 32-byte key.
    pub fn new_keyed(key: &[u8; KEY_LEN]) -> Self {
        Self::new_internal(words_from_le_bytes_32(key), KEYED_HASH)
    }

    fn new_internal(key_words: [u32; 8], flags: u32) -> Self {
        Self {
            chunk_state: ChunkState::new(key_words, 0, flags),
            key_words,
            cv_stack: [[0; 8]; 54],
            cv_stack_len: 0,
            flags,
        }
    }

    fn push_stack(&mut self, cv: [u32; 8]) {
        let idx = usize::from(self.cv_stack_len);
        if idx < self.cv_stack.len() {
            self.cv_stack[idx] = cv;
            self.cv_stack_len += 1;
        }
    }

    fn pop_stack(&mut self) -> [u32; 8] {
        self.cv_stack_len = self.cv_stack_len.saturating_sub(1);
        self.cv_stack[usize::from(self.cv_stack_len)]
    }

    fn add_chunk_chaining_value(&mut self, mut new_cv: [u32; 8], mut total_chunks: u64) {
        while total_chunks & 1 == 0 {
            let left = self.pop_stack();
            new_cv = parent_output(left, new_cv, self.key_words, self.flags).chaining_value();
            total_chunks >>= 1;
        }
        self.push_stack(new_cv);
    }

    /// Feeds bytes into the hasher.
    pub fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.chunk_state.len() == CHUNK_LEN {
                let chunk_cv = self.chunk_state.output().chaining_value();
                let total_chunks = self.chunk_state.chunk_counter + 1;
                self.add_chunk_chaining_value(chunk_cv, total_chunks);
                self.chunk_state = ChunkState::new(self.key_words, total_chunks, self.flags);
            }
            let want = CHUNK_LEN - self.chunk_state.len();
            let take = want.min(input.len());
            self.chunk_state.update(&input[..take]);
            input = &input[take..];
        }
    }

    /// Finalizes the hasher and returns a 32-byte [`Digest`].
    pub fn finalize(&self) -> Digest {
        let mut output = self.chunk_state.output();
        let mut parent_nodes_remaining = usize::from(self.cv_stack_len);
        while parent_nodes_remaining > 0 {
            parent_nodes_remaining -= 1;
            output = parent_output(
                self.cv_stack[parent_nodes_remaining],
                output.chaining_value(),
                self.key_words,
                self.flags,
            );
        }
        Digest(output.root_digest())
    }
}

/// Computes the BLAKE3 digest of `data`.
pub fn blake3_hash(data: &[u8]) -> Digest {
    let mut h = Blake3Hasher::new();
    h.update(data);
    h.finalize()
}

/// Computes the keyed BLAKE3 digest of `data`.
pub fn blake3_keyed_hash(key: &[u8; KEY_LEN], data: &[u8]) -> Digest {
    let mut h = Blake3Hasher::new_keyed(key);
    h.update(data);
    h.finalize()
}

/// Constant-time byte-slice equality comparison (defends against timing side-channels on MACs).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Domain-separated hash over an arbitrary list of byte slices.
///
/// Prefixes each part with its 8-byte little-endian length to avoid concatenation ambiguity.
pub fn domain_hash(domain: &[u8], parts: &[&[u8]]) -> Digest {
    let mut h = Blake3Hasher::new();
    h.update(&(domain.len() as u64).to_le_bytes());
    h.update(domain);
    h.update(&(parts.len() as u64).to_le_bytes());
    for part in parts {
        h.update(&(part.len() as u64).to_le_bytes());
        h.update(part);
    }
    h.finalize()
}

/// A 32-byte BLAKE3 cryptographic digest.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Digest(pub [u8; 32]);

impl Digest {
    /// All-zero sentinel digest.
    pub const ZERO: Self = Self([0u8; 32]);

    /// Returns the underlying byte slice.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Lowercase hex representation of the digest.
    pub fn to_hex(self) -> String {
        hex_encode(&self.0)
    }

    /// Parses a 64-character hex string into a [`Digest`].
    pub fn from_hex(s: &str) -> Result<Self, HashError> {
        let bytes = hex_decode(s)?;
        if bytes.len() != 32 {
            return Err(HashError::InvalidHexLength(bytes.len()));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Ok(Self(out))
    }

    /// Truncated 8-hex-char display prefix.
    pub fn short_hex(&self) -> String {
        let full = self.to_hex();
        full.chars().take(12).collect()
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest({})", self.short_hex())
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

/// Errors produced by hashing, hex decoding, or Merkle operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HashError {
    /// Hex string had odd length or invalid ASCII digit.
    InvalidHex,
    /// Hex digest did not decode to 32 bytes.
    InvalidHexLength(usize),
    /// Leaf index exceeded the tree's capacity (`2^depth`).
    IndexOutOfBounds {
        /// Requested leaf index.
        index: u64,
        /// Configured tree depth.
        depth: usize,
    },
    /// Merkle proof depth did not match tree depth or exceeded maximum.
    InvalidProofDepth(usize),
    /// Merkle witness did not reconstruct the expected root.
    RootMismatch,
}

impl fmt::Display for HashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHex => write!(f, "invalid hexadecimal string"),
            Self::InvalidHexLength(n) => write!(f, "expected 32-byte digest, got {n} bytes"),
            Self::IndexOutOfBounds { index, depth } => {
                write!(f, "leaf index {index} out of bounds for depth {depth}")
            }
            Self::InvalidProofDepth(d) => write!(f, "invalid Merkle proof depth {d}"),
            Self::RootMismatch => write!(f, "Merkle root mismatch"),
        }
    }
}

impl std::error::Error for HashError {}

/// Encodes arbitrary bytes as lowercase hexadecimal.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes a hexadecimal string into raw bytes.
pub fn hex_decode(s: &str) -> Result<Vec<u8>, HashError> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(HashError::InvalidHex);
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, HashError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(HashError::InvalidHex),
    }
}

/// Cryptographic nullifier preventing double-spends across causal and shared paths.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default)]
pub struct Nullifier(pub Digest);

impl Nullifier {
    /// Derives a deterministic v2 nullifier from ownership mode, owner public-key hash,
    /// object id, and monotonic object version.
    pub fn derive_v2(
        ownership: OwnershipMode,
        owner_pk_hash: &Digest,
        object_id: &Digest,
        version: u64,
    ) -> Self {
        let mode = [ownership.to_u8()];
        let ver = version.to_le_bytes();
        Self(domain_hash(
            b"MOTE:NULL:V2",
            &[&mode, owner_pk_hash.as_bytes(), object_id.as_bytes(), &ver],
        ))
    }

    /// Derives the canonical nullifier directly from a [`StateObject`].
    ///
    /// Uses `object.owner` (rather than an arbitrary caller key) so two different traders
    /// targeting the same shared object version always map to the same nullifier.
    pub fn derive_for_object(object: &StateObject) -> Self {
        Self::derive_v2(object.ownership, &object.owner, &object.id, object.version)
    }

    /// Legacy v2 helper defaulting to `Owned` mode (call [`Self::derive_for_object`] when available).
    pub fn derive(owner_pk_hash: &Digest, object_id: &Digest, version: u64) -> Self {
        Self::derive_v2(OwnershipMode::Owned, owner_pk_hash, object_id, version)
    }

    /// Returns the underlying digest.
    pub fn digest(&self) -> Digest {
        self.0
    }
}

/// Ownership domain determining whether a transition uses the causal fast-path or Folders.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum OwnershipMode {
    /// Single-owner object; settles in 1-round causal broadcast.
    Owned = 0,
    /// Two-party bilateral object; settles in 1-round causal broadcast.
    Bilateral = 1,
    /// Contended shared object (e.g., AMM pool); ordered by Folders.
    Shared = 2,
}

impl OwnershipMode {
    /// Returns `true` if this object bypasses global Folder consensus.
    pub fn uses_fast_path(self) -> bool {
        matches!(self, Self::Owned | Self::Bilateral)
    }

    /// Encodes mode as a single byte.
    pub fn to_u8(self) -> u8 {
        self as u8
    }

    /// Decodes mode from a single byte.
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Owned),
            1 => Some(Self::Bilateral),
            2 => Some(Self::Shared),
            _ => None,
        }
    }
}

/// Canonical default chain identifier (`mote-testnet-0`).
pub const DEFAULT_CHAIN_ID: &str = "mote-testnet-0";

/// Computes a canonical domain-separated 32-byte hash for a protocol `chain_id`.
pub fn chain_id_hash(chain_id: &str) -> Digest {
    domain_hash(b"MOTE:CHAIN_ID:V1", &[chain_id.as_bytes()])
}

/// A stateless object held locally by users/agents and committed inside `StateRoot`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StateObject {
    /// Stable object identifier.
    pub id: Digest,
    /// 32-byte hash of the owning post-quantum public key.
    pub owner: Digest,
    /// Required counterparty public-key hash (`Some` iff `ownership == Bilateral`).
    pub counterparty: Option<Digest>,
    /// Numeric identifier of the governing invariant predicate.
    pub invariant_id: u32,
    /// Consensus path classification.
    pub ownership: OwnershipMode,
    /// Monotonic object version counter.
    pub version: u64,
    /// Canonical encoded invariant payload bytes.
    pub payload: Vec<u8>,
}

impl StateObject {
    /// Computes the canonical 32-byte BLAKE3 commitment for this object (`MOTE:OBJ:V2`).
    pub fn commitment(&self) -> Digest {
        let inv = self.invariant_id.to_le_bytes();
        let mode = [self.ownership.to_u8()];
        let ver = self.version.to_le_bytes();
        let (cp_tag, cp_bytes): ([u8; 1], &[u8]) = match &self.counterparty {
            Some(cp) => ([1], cp.as_bytes()),
            None => ([0], &[]),
        };
        domain_hash(
            b"MOTE:OBJ:V2",
            &[
                self.id.as_bytes(),
                self.owner.as_bytes(),
                &cp_tag,
                cp_bytes,
                &inv,
                &mode,
                &ver,
                &self.payload,
            ],
        )
    }
}

/// Computes a Merkle leaf hash bound to its slot index.
pub fn merkle_leaf_hash(index: u64, value: &Digest) -> Digest {
    let idx = index.to_le_bytes();
    domain_hash(b"MOTE:LEAF:V1", &[&idx, value.as_bytes()])
}

/// Computes an internal Merkle node hash with domain separation.
pub fn merkle_node_hash(left: &Digest, right: &Digest) -> Digest {
    domain_hash(b"MOTE:NODE:V1", &[left.as_bytes(), right.as_bytes()])
}

/// Computes a Merkle root over a flat list of digests (used for batches and vote sets).
///
/// Empty slices hash to a domain-separated sentinel digest.
pub fn merkle_root_of_digests(leaves: &[Digest]) -> Digest {
    if leaves.is_empty() {
        return domain_hash(b"MOTE:EMPTY_BATCH:V1", &[]);
    }
    let mut layer: Vec<Digest> = leaves
        .iter()
        .enumerate()
        .map(|(i, d)| merkle_leaf_hash(i as u64, d))
        .collect();
    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        let mut i = 0;
        while i < layer.len() {
            let left = layer[i];
            let right = if i + 1 < layer.len() {
                layer[i + 1]
            } else {
                left
            };
            next.push(merkle_node_hash(&left, &right));
            i += 2;
        }
        layer = next;
    }
    layer[0]
}

/// Binary Merkle inclusion witness proving a leaf digest sits inside a `StateRoot`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MerkleProof {
    /// Leaf slot index inside the accumulator.
    pub leaf_index: u64,
    /// Sibling hashes ordered from leaf level (level 0) up to root level (`depth - 1`).
    pub siblings: Vec<Digest>,
}

impl MerkleProof {
    /// Recomputes the root from `leaf_value` and verifies equality with `expected_root`.
    pub fn verify(&self, leaf_value: &Digest, expected_root: &Digest) -> bool {
        let depth = self.siblings.len();
        if depth >= u64::BITS as usize || self.leaf_index >= (1u64 << depth) {
            return false;
        }
        let computed = self.compute_root(leaf_value);
        computed == *expected_root
    }

    /// Verifies equality with `expected_root` while pinning the exact tree depth.
    pub fn verify_with_depth(
        &self,
        expected_depth: usize,
        leaf_value: &Digest,
        expected_root: &Digest,
    ) -> bool {
        if self.siblings.len() != expected_depth {
            return false;
        }
        self.verify(leaf_value, expected_root)
    }

    /// Recomputes the Merkle root implied by `leaf_value` and this authentication path.
    pub fn compute_root(&self, leaf_value: &Digest) -> Digest {
        let mut cur = merkle_leaf_hash(self.leaf_index, leaf_value);
        let mut idx = self.leaf_index;
        for sibling in &self.siblings {
            if idx & 1 == 0 {
                cur = merkle_node_hash(&cur, sibling);
            } else {
                cur = merkle_node_hash(sibling, &cur);
            }
            idx >>= 1;
        }
        cur
    }
}

/// Precomputed empty-subtree digest table for height `0..=depth`.
fn build_empty_hashes(depth: usize) -> Vec<Digest> {
    let mut empties = Vec::with_capacity(depth + 1);
    empties.push(domain_hash(b"MOTE:EMPTY_LEAF:V1", &[]));
    for level in 0..depth {
        let prev = empties[level];
        empties.push(merkle_node_hash(&prev, &prev));
    }
    empties
}

/// Sparse indexed binary Merkle accumulator representing Mote's 32-byte global `StateRoot`.
///
/// Only populated nodes are stored in memory, allowing depth up to 32 (`2^32` state slots)
/// with `O(depth)` updates and witness generation.
#[derive(Clone, Debug)]
pub struct MerkleTree {
    depth: usize,
    empty_hashes: Vec<Digest>,
    leaves: BTreeMap<u64, Digest>,
    /// Internal nodes keyed by `(level, node_index)` where level 0 holds leaf hashes.
    nodes: BTreeMap<(usize, u64), Digest>,
}

impl MerkleTree {
    /// Maximum supported tree depth.
    pub const MAX_DEPTH: usize = 32;
    /// Default devnet accumulator depth (`65,536` slots).
    pub const DEFAULT_DEPTH: usize = 16;

    /// Creates a new empty Merkle accumulator of height `depth`.
    pub fn new(depth: usize) -> Result<Self, HashError> {
        if depth == 0 || depth > Self::MAX_DEPTH {
            return Err(HashError::InvalidProofDepth(depth));
        }
        Ok(Self {
            depth,
            empty_hashes: build_empty_hashes(depth),
            leaves: BTreeMap::new(),
            nodes: BTreeMap::new(),
        })
    }

    /// Returns the tree height.
    pub fn depth(&self) -> usize {
        self.depth
    }

    /// Returns the current 32-byte Merkle root (`StateRoot`).
    pub fn root(&self) -> Digest {
        self.node_at(self.depth, 0)
    }

    /// Returns the number of populated leaves.
    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    /// Returns `true` if no leaves have been inserted.
    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// Returns the raw leaf digest stored at `index`, if present.
    pub fn get_leaf(&self, index: u64) -> Option<Digest> {
        self.leaves.get(&index).copied()
    }

    fn node_at(&self, level: usize, index: u64) -> Digest {
        self.nodes
            .get(&(level, index))
            .copied()
            .unwrap_or(self.empty_hashes[level])
    }

    /// Inserts or updates the leaf at `index` with `value`, returning the new `StateRoot`.
    pub fn update(&mut self, index: u64, value: Digest) -> Result<Digest, HashError> {
        if self.depth < 64 && index >= (1u64 << self.depth) {
            return Err(HashError::IndexOutOfBounds {
                index,
                depth: self.depth,
            });
        }
        self.leaves.insert(index, value);
        let mut cur_hash = merkle_leaf_hash(index, &value);
        let mut cur_idx = index;
        self.nodes.insert((0, cur_idx), cur_hash);

        for level in 0..self.depth {
            let sibling_idx = cur_idx ^ 1;
            let sibling_hash = self.node_at(level, sibling_idx);
            let parent_hash = if cur_idx & 1 == 0 {
                merkle_node_hash(&cur_hash, &sibling_hash)
            } else {
                merkle_node_hash(&sibling_hash, &cur_hash)
            };
            cur_idx >>= 1;
            cur_hash = parent_hash;
            self.nodes.insert((level + 1, cur_idx), cur_hash);
        }
        Ok(cur_hash)
    }

    /// Generates a Merkle inclusion witness for the leaf at `index`.
    pub fn prove(&self, index: u64) -> Result<MerkleProof, HashError> {
        if self.depth < 64 && index >= (1u64 << self.depth) {
            return Err(HashError::IndexOutOfBounds {
                index,
                depth: self.depth,
            });
        }
        let mut siblings = Vec::with_capacity(self.depth);
        let mut cur_idx = index;
        for level in 0..self.depth {
            siblings.push(self.node_at(level, cur_idx ^ 1));
            cur_idx >>= 1;
        }
        Ok(MerkleProof {
            leaf_index: index,
            siblings,
        })
    }
}

/// Computes a flat power-of-two Merkle root over digests (used by the STARK/FRI prover & verifier).
///
/// Input length must be a non-zero power of two.
pub fn flat_merkle_tree(leaves: &[Digest]) -> Result<Vec<Vec<Digest>>, HashError> {
    if leaves.is_empty() || !leaves.len().is_power_of_two() {
        return Err(HashError::InvalidProofDepth(leaves.len()));
    }
    let mut layers: Vec<Vec<Digest>> = Vec::new();
    let base: Vec<Digest> = leaves
        .iter()
        .enumerate()
        .map(|(i, d)| merkle_leaf_hash(i as u64, d))
        .collect();
    layers.push(base);

    while let Some(last) = layers.last() {
        if last.len() == 1 {
            break;
        }
        let mut next = Vec::with_capacity(last.len() / 2);
        let mut i = 0;
        while i < last.len() {
            next.push(merkle_node_hash(&last[i], &last[i + 1]));
            i += 2;
        }
        layers.push(next);
    }
    Ok(layers)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn blake3_official_test_vectors() {
        // Official BLAKE3 vector for empty input "".
        assert_eq!(
            blake3_hash(b"").to_hex(),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );

        // Official BLAKE3 vector for "abc".
        assert_eq!(
            blake3_hash(b"abc").to_hex(),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );

        // Official BLAKE3 multi-chunk vector: 1025 bytes of (i % 251).
        let input_1025: Vec<u8> = (0..1025).map(|i| (i % 251) as u8).collect();
        assert_eq!(
            blake3_hash(&input_1025).to_hex(),
            "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"
        );

        // Official BLAKE3 3-byte vector "012" pattern (2049 bytes = 3 chunks).
        let input_2049: Vec<u8> = (0..2049).map(|i| (i % 251) as u8).collect();
        let h_full = blake3_hash(&input_2049);
        let mut h_stream = Blake3Hasher::new();
        h_stream.update(&input_2049[..17]);
        h_stream.update(&input_2049[17..1033]);
        h_stream.update(&input_2049[1033..]);
        assert_eq!(h_full, h_stream.finalize());
    }

    #[test]
    fn blake3_keyed_differs_from_unkeyed() {
        let key = [0x42u8; 32];
        let a = blake3_hash(b"mote");
        let b = blake3_keyed_hash(&key, b"mote");
        assert_ne!(a, b);
    }

    #[test]
    fn merkle_tree_update_and_verify() {
        let mut tree = MerkleTree::new(8).unwrap();
        let d0 = domain_hash(b"T", &[b"leaf0"]);
        let d5 = domain_hash(b"T", &[b"leaf5"]);
        let root1 = tree.update(0, d0).unwrap();
        let root2 = tree.update(5, d5).unwrap();
        assert_ne!(root1, root2);

        let p0 = tree.prove(0).unwrap();
        let p5 = tree.prove(5).unwrap();
        assert!(p0.verify(&d0, &root2));
        assert!(p5.verify(&d5, &root2));

        // Negative: tampered leaf or sibling must fail verification.
        let forged = domain_hash(b"T", &[b"forged"]);
        assert!(!p0.verify(&forged, &root2));

        let mut bad_proof = p5.clone();
        bad_proof.siblings[0].0[0] ^= 0x01;
        assert!(!bad_proof.verify(&d5, &root2));
    }
}
