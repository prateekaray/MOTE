//! Stateless hash-based signature scheme modeled on **SLH-DSA (FIPS 205)** (§4).
//!
//! # Security Disclaimer
//! Because this workspace uses zero external crates, this module implements a
//! pure-Rust **reduced-parameter research construction** using BLAKE3 with
//! 16-byte (`n = 16`) hash outputs:
//! - Randomizer `R = PRF_msg(sk_prf, opt_rand, msg)`
//! - Message digest `md = H_msg(R, pk_seed, pk_root, msg)`
//! - **FORS** few-time forest (`K = 8` trees of height `A = 4`, 16 leaves each)
//! - **Hypertree** (`D = 2` layers, subtree height `H_PRIME = 2`, 4 leaves each)
//! - **WOTS+** (`W = 16`, `LEN1 = 32`, `LEN2 = 3`, `LEN = 35` chains)
//!
//! **Crucial v0.3 property:** signing is **100% stateless**. There is no mutable
//! leaf counter anywhere in [`SlhSecretKey`], so restoring a wallet from backup
//! never reuses a one-time key. Parameters here are reduced for fast offline
//! testing and MUST be replaced with audited FIPS 205 (`SLH-DSA-SHAKE-128s/f`)
//! parameters before any production deployment.

use crate::hash::{ct_eq, domain_hash, Digest, HashError, hex_decode, hex_encode};

/// Output size in bytes for internal WOTS+/FORS nodes (`n = 16`, matching FIPS 205 `-128`).
pub const SLH_N: usize = 16;
/// Winternitz parameter (`w = 16`, 4-bit digits).
pub const WOTS_W: usize = 16;
/// Number of message digit chains (`2 * SLH_N`).
pub const WOTS_LEN1: usize = 32;
/// Number of checksum digit chains (`ceil(log_16(32 * 15)) + 1 = 3`).
pub const WOTS_LEN2: usize = 3;
/// Total WOTS+ chains per key.
pub const WOTS_LEN: usize = WOTS_LEN1 + WOTS_LEN2;
/// Number of FORS trees.
pub const FORS_K: usize = 8;
/// Height of each FORS tree (`2^FORS_A = 16` leaves).
pub const FORS_A: usize = 4;
/// Number of hypertree layers.
pub const HT_D: usize = 2;
/// Height of each XMSS subtree in the hypertree (`2^H_PRIME = 4` leaves).
pub const HT_H_PRIME: usize = 2;
/// Total hypertree height (`D * H_PRIME`).
pub const HT_H: usize = HT_D * HT_H_PRIME;

/// Errors produced by [`SlhKeypair`], [`SlhPublicKey`], or [`SlhSignature`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigError {
    /// Signature failed cryptographic verification against the message and public key.
    InvalidSignature,
    /// Serialized signature or public key bytes are malformed or truncated.
    MalformedEncoding(String),
    /// Operating-system randomness source failed.
    EntropyUnavailable(String),
}

impl core::fmt::Display for SigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidSignature => write!(f, "invalid SLH-DSA signature"),
            Self::MalformedEncoding(msg) => write!(f, "malformed SLH-DSA encoding: {msg}"),
            Self::EntropyUnavailable(msg) => write!(f, "CSPRNG unavailable: {msg}"),
        }
    }
}

impl std::error::Error for SigError {}

/// Address domain-separating every hash call inside FORS, WOTS+, and XMSS.
#[derive(Clone, Copy, Debug)]
struct Adrs {
    layer: u32,
    tree: u64,
    kind: u32,
    keypair: u32,
    chain_or_height: u32,
    hash_or_index: u32,
}

impl Adrs {
    fn to_bytes(self) -> [u8; 28] {
        let mut out = [0u8; 28];
        out[0..4].copy_from_slice(&self.layer.to_le_bytes());
        out[4..12].copy_from_slice(&self.tree.to_le_bytes());
        out[12..16].copy_from_slice(&self.kind.to_le_bytes());
        out[16..20].copy_from_slice(&self.keypair.to_le_bytes());
        out[20..24].copy_from_slice(&self.chain_or_height.to_le_bytes());
        out[24..28].copy_from_slice(&self.hash_or_index.to_le_bytes());
        out
    }
}

type Node = [u8; SLH_N];

fn trunc_n(d: Digest) -> Node {
    let mut out = [0u8; SLH_N];
    out.copy_from_slice(&d.0[..SLH_N]);
    out
}

fn prf_node(pk_seed: &Node, sk_seed: &Node, adrs: Adrs) -> Node {
    let ab = adrs.to_bytes();
    trunc_n(domain_hash(b"MOTE:SLH:PRF", &[pk_seed, sk_seed, &ab]))
}

fn f_hash(pk_seed: &Node, adrs: Adrs, input: &Node) -> Node {
    let ab = adrs.to_bytes();
    trunc_n(domain_hash(b"MOTE:SLH:F", &[pk_seed, &ab, input]))
}

fn h_node(pk_seed: &Node, adrs: Adrs, left: &Node, right: &Node) -> Node {
    let ab = adrs.to_bytes();
    trunc_n(domain_hash(b"MOTE:SLH:H", &[pk_seed, &ab, left, right]))
}

fn t_l(pk_seed: &Node, adrs: Adrs, parts: &[Node]) -> Node {
    let ab = adrs.to_bytes();
    let mut refs: Vec<&[u8]> = Vec::with_capacity(parts.len() + 2);
    refs.push(pk_seed);
    refs.push(&ab);
    for p in parts {
        refs.push(p);
    }
    trunc_n(domain_hash(b"MOTE:SLH:TL", &refs))
}

fn wots_chain(mut x: Node, start: usize, steps: usize, pk_seed: &Node, mut adrs: Adrs) -> Node {
    for i in start..start + steps {
        adrs.hash_or_index = i as u32;
        x = f_hash(pk_seed, adrs, &x);
    }
    x
}

fn base16_with_checksum(msg: &Node) -> [u8; WOTS_LEN] {
    let mut out = [0u8; WOTS_LEN];
    let mut csum: u32 = 0;
    for (i, &b) in msg.iter().enumerate() {
        let hi = b >> 4;
        let lo = b & 0x0f;
        out[2 * i] = hi;
        out[2 * i + 1] = lo;
        csum += (WOTS_W as u32 - 1) - u32::from(hi);
        csum += (WOTS_W as u32 - 1) - u32::from(lo);
    }
    out[WOTS_LEN1] = ((csum >> 8) & 0x0f) as u8;
    out[WOTS_LEN1 + 1] = ((csum >> 4) & 0x0f) as u8;
    out[WOTS_LEN1 + 2] = (csum & 0x0f) as u8;
    out
}

fn wots_pk_gen(sk_seed: &Node, pk_seed: &Node, layer: u32, tree: u64, kp: u32) -> Node {
    let mut ends = [Node::default(); WOTS_LEN];
    for (i, end) in ends.iter_mut().enumerate() {
        let adrs = Adrs {
            layer,
            tree,
            kind: 0,
            keypair: kp,
            chain_or_height: i as u32,
            hash_or_index: 0,
        };
        let sk_i = prf_node(pk_seed, sk_seed, adrs);
        *end = wots_chain(sk_i, 0, WOTS_W - 1, pk_seed, adrs);
    }
    let pk_adrs = Adrs {
        layer,
        tree,
        kind: 1,
        keypair: kp,
        chain_or_height: 0,
        hash_or_index: 0,
    };
    t_l(pk_seed, pk_adrs, &ends)
}

fn wots_sign(
    msg: &Node,
    sk_seed: &Node,
    pk_seed: &Node,
    layer: u32,
    tree: u64,
    kp: u32,
) -> [Node; WOTS_LEN] {
    let digits = base16_with_checksum(msg);
    let mut sig = [Node::default(); WOTS_LEN];
    for (i, s) in sig.iter_mut().enumerate() {
        let adrs = Adrs {
            layer,
            tree,
            kind: 0,
            keypair: kp,
            chain_or_height: i as u32,
            hash_or_index: 0,
        };
        let sk_i = prf_node(pk_seed, sk_seed, adrs);
        *s = wots_chain(sk_i, 0, usize::from(digits[i]), pk_seed, adrs);
    }
    sig
}

fn wots_pk_from_sig(
    sig: &[Node; WOTS_LEN],
    msg: &Node,
    pk_seed: &Node,
    layer: u32,
    tree: u64,
    kp: u32,
) -> Node {
    let digits = base16_with_checksum(msg);
    let mut ends = [Node::default(); WOTS_LEN];
    for i in 0..WOTS_LEN {
        let adrs = Adrs {
            layer,
            tree,
            kind: 0,
            keypair: kp,
            chain_or_height: i as u32,
            hash_or_index: 0,
        };
        let d = usize::from(digits[i]);
        ends[i] = wots_chain(sig[i], d, (WOTS_W - 1) - d, pk_seed, adrs);
    }
    let pk_adrs = Adrs {
        layer,
        tree,
        kind: 1,
        keypair: kp,
        chain_or_height: 0,
        hash_or_index: 0,
    };
    t_l(pk_seed, pk_adrs, &ends)
}

fn xmss_root(sk_seed: &Node, pk_seed: &Node, layer: u32, tree: u64) -> Node {
    let leaves = 1usize << HT_H_PRIME;
    let mut level: Vec<Node> = (0..leaves)
        .map(|idx| wots_pk_gen(sk_seed, pk_seed, layer, tree, idx as u32))
        .collect();
    for h in 0..HT_H_PRIME {
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in 0..(level.len() / 2) {
            let adrs = Adrs {
                layer,
                tree,
                kind: 2,
                keypair: 0,
                chain_or_height: (h + 1) as u32,
                hash_or_index: pair as u32,
            };
            next.push(h_node(pk_seed, adrs, &level[2 * pair], &level[2 * pair + 1]));
        }
        level = next;
    }
    level[0]
}

fn xmss_sign(
    msg: &Node,
    sk_seed: &Node,
    pk_seed: &Node,
    layer: u32,
    tree: u64,
    leaf_idx: u32,
) -> ([Node; WOTS_LEN], [Node; HT_H_PRIME], Node) {
    let wsig = wots_sign(msg, sk_seed, pk_seed, layer, tree, leaf_idx);
    let leaves = 1usize << HT_H_PRIME;
    let mut level: Vec<Node> = (0..leaves)
        .map(|idx| wots_pk_gen(sk_seed, pk_seed, layer, tree, idx as u32))
        .collect();
    let mut auth = [Node::default(); HT_H_PRIME];
    let mut cur = leaf_idx as usize;
    for (h, a) in auth.iter_mut().enumerate() {
        *a = level[cur ^ 1];
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in 0..(level.len() / 2) {
            let adrs = Adrs {
                layer,
                tree,
                kind: 2,
                keypair: 0,
                chain_or_height: (h + 1) as u32,
                hash_or_index: pair as u32,
            };
            next.push(h_node(pk_seed, adrs, &level[2 * pair], &level[2 * pair + 1]));
        }
        level = next;
        cur >>= 1;
    }
    (wsig, auth, level[0])
}

fn xmss_pk_from_sig(
    wsig: &[Node; WOTS_LEN],
    auth: &[Node; HT_H_PRIME],
    msg: &Node,
    pk_seed: &Node,
    layer: u32,
    tree: u64,
    leaf_idx: u32,
) -> Node {
    let mut node = wots_pk_from_sig(wsig, msg, pk_seed, layer, tree, leaf_idx);
    let mut cur = leaf_idx;
    for (h, sibling) in auth.iter().enumerate() {
        let parent_idx = cur >> 1;
        let adrs = Adrs {
            layer,
            tree,
            kind: 2,
            keypair: 0,
            chain_or_height: (h + 1) as u32,
            hash_or_index: parent_idx,
        };
        node = if cur & 1 == 0 {
            h_node(pk_seed, adrs, &node, sibling)
        } else {
            h_node(pk_seed, adrs, sibling, &node)
        };
        cur = parent_idx;
    }
    node
}

fn fors_tree_indices(md: &[u8; 32]) -> [usize; FORS_K] {
    let mask = (1usize << FORS_A) - 1;
    let mut idxs = [0usize; FORS_K];
    for (t, out) in idxs.iter_mut().enumerate() {
        let byte = md[t / 2];
        *out = if t & 1 == 0 {
            usize::from(byte >> 4) & mask
        } else {
            usize::from(byte) & mask
        };
    }
    idxs
}

fn fors_sign(
    md: &[u8; 32],
    sk_seed: &Node,
    pk_seed: &Node,
    tree: u64,
    kp: u32,
) -> (Vec<(Node, [Node; FORS_A])>, Node) {
    let idxs = fors_tree_indices(md);
    let leaves_per_tree = 1usize << FORS_A;
    let mut sig = Vec::with_capacity(FORS_K);
    let mut roots = Vec::with_capacity(FORS_K);
    for (t, &target) in idxs.iter().enumerate() {
        let sk_target = prf_node(
            pk_seed,
            sk_seed,
            Adrs {
                layer: 0,
                tree,
                kind: 3,
                keypair: kp,
                chain_or_height: t as u32,
                hash_or_index: target as u32,
            },
        );
        let mut level: Vec<Node> = (0..leaves_per_tree)
            .map(|i| {
                let adrs = Adrs {
                    layer: 0,
                    tree,
                    kind: 3,
                    keypair: kp,
                    chain_or_height: t as u32,
                    hash_or_index: i as u32,
                };
                let sk = prf_node(pk_seed, sk_seed, adrs);
                f_hash(pk_seed, adrs, &sk)
            })
            .collect();
        let mut auth = [Node::default(); FORS_A];
        let mut cur = target;
        for (h, a) in auth.iter_mut().enumerate() {
            *a = level[cur ^ 1];
            let mut next = Vec::with_capacity(level.len() / 2);
            for pair in 0..(level.len() / 2) {
                let adrs = Adrs {
                    layer: 0,
                    tree,
                    kind: 4,
                    keypair: kp,
                    chain_or_height: ((t as u32) << 8) | ((h + 1) as u32),
                    hash_or_index: pair as u32,
                };
                next.push(h_node(pk_seed, adrs, &level[2 * pair], &level[2 * pair + 1]));
            }
            level = next;
            cur >>= 1;
        }
        sig.push((sk_target, auth));
        roots.push(level[0]);
    }
    let pk_adrs = Adrs {
        layer: 0,
        tree,
        kind: 5,
        keypair: kp,
        chain_or_height: 0,
        hash_or_index: 0,
    };
    (sig, t_l(pk_seed, pk_adrs, &roots))
}

fn fors_pk_from_sig(
    sig: &[(Node, [Node; FORS_A])],
    md: &[u8; 32],
    pk_seed: &Node,
    tree: u64,
    kp: u32,
) -> Result<Node, SigError> {
    if sig.len() != FORS_K {
        return Err(SigError::InvalidSignature);
    }
    let idxs = fors_tree_indices(md);
    let mut roots = Vec::with_capacity(FORS_K);
    for (t, ((sk, auth), &target)) in sig.iter().zip(idxs.iter()).enumerate() {
        let leaf_adrs = Adrs {
            layer: 0,
            tree,
            kind: 3,
            keypair: kp,
            chain_or_height: t as u32,
            hash_or_index: target as u32,
        };
        let mut node = f_hash(pk_seed, leaf_adrs, sk);
        let mut cur = target as u32;
        for (h, sibling) in auth.iter().enumerate() {
            let parent_idx = cur >> 1;
            let adrs = Adrs {
                layer: 0,
                tree,
                kind: 4,
                keypair: kp,
                chain_or_height: ((t as u32) << 8) | ((h + 1) as u32),
                hash_or_index: parent_idx,
            };
            node = if cur & 1 == 0 {
                h_node(pk_seed, adrs, &node, sibling)
            } else {
                h_node(pk_seed, adrs, sibling, &node)
            };
            cur = parent_idx;
        }
        roots.push(node);
    }
    let pk_adrs = Adrs {
        layer: 0,
        tree,
        kind: 5,
        keypair: kp,
        chain_or_height: 0,
        hash_or_index: 0,
    };
    Ok(t_l(pk_seed, pk_adrs, &roots))
}

/// Public key for Mote's stateless hash-based signature scheme (`32` bytes).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct SlhPublicKey {
    /// Public seed domain-separating this keypair's hash evaluations.
    pub pk_seed: Node,
    /// Root of the top XMSS hypertree layer.
    pub pk_root: Node,
}

impl SlhPublicKey {
    /// Returns the canonical 32-byte key hash (used as account/validator ID).
    pub fn key_hash(&self) -> Digest {
        domain_hash(b"MOTE:V3:SLH_PK", &[&self.pk_seed, &self.pk_root])
    }

    /// Serializes to 32 bytes.
    pub fn to_bytes(&self) -> [u8; 2 * SLH_N] {
        let mut out = [0u8; 2 * SLH_N];
        out[..SLH_N].copy_from_slice(&self.pk_seed);
        out[SLH_N..].copy_from_slice(&self.pk_root);
        out
    }

    /// Deserializes from 32 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SigError> {
        if bytes.len() != 2 * SLH_N {
            return Err(SigError::MalformedEncoding(
                "public key must be 32 bytes".to_string(),
            ));
        }
        let mut pk_seed = [0u8; SLH_N];
        let mut pk_root = [0u8; SLH_N];
        pk_seed.copy_from_slice(&bytes[..SLH_N]);
        pk_root.copy_from_slice(&bytes[SLH_N..]);
        Ok(Self { pk_seed, pk_root })
    }

    /// Encodes as lowercase hex.
    pub fn to_hex(&self) -> String {
        hex_encode(&self.to_bytes())
    }

    /// Decodes from hex.
    pub fn from_hex(s: &str) -> Result<Self, SigError> {
        let raw = hex_decode(s).map_err(|e: HashError| SigError::MalformedEncoding(e.to_string()))?;
        Self::from_bytes(&raw)
    }
}

/// Stateless hash-based secret key — contains no mutable leaf counter.
#[derive(Clone)]
pub struct SlhSecretKey {
    sk_seed: Node,
    sk_prf: Node,
    pk_seed: Node,
    pk_root: Node,
}

impl core::fmt::Debug for SlhSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SlhSecretKey")
            .field("sk_seed", &"[REDACTED]")
            .field("sk_prf", &"[REDACTED]")
            .field("pk_seed", &hex_encode(&self.pk_seed))
            .field("pk_root", &hex_encode(&self.pk_root))
            .finish()
    }
}

impl Drop for SlhSecretKey {
    fn drop(&mut self) {
        self.sk_seed.fill(0);
        self.sk_prf.fill(0);
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        let _ = core::hint::black_box(&self.sk_seed);
        let _ = core::hint::black_box(&self.sk_prf);
    }
}

impl SlhSecretKey {
    /// Serializes the secret key to 64 bytes (`sk_seed || sk_prf || pk_seed || pk_root`).
    pub fn to_bytes(&self) -> [u8; 4 * SLH_N] {
        let mut out = [0u8; 4 * SLH_N];
        out[0..SLH_N].copy_from_slice(&self.sk_seed);
        out[SLH_N..2 * SLH_N].copy_from_slice(&self.sk_prf);
        out[2 * SLH_N..3 * SLH_N].copy_from_slice(&self.pk_seed);
        out[3 * SLH_N..4 * SLH_N].copy_from_slice(&self.pk_root);
        out
    }

    /// Deserializes a secret key from 64 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SigError> {
        if bytes.len() != 4 * SLH_N {
            return Err(SigError::MalformedEncoding(
                "secret key must be 64 bytes".to_string(),
            ));
        }
        let mut sk_seed = [0u8; SLH_N];
        let mut sk_prf = [0u8; SLH_N];
        let mut pk_seed = [0u8; SLH_N];
        let mut pk_root = [0u8; SLH_N];
        sk_seed.copy_from_slice(&bytes[0..SLH_N]);
        sk_prf.copy_from_slice(&bytes[SLH_N..2 * SLH_N]);
        pk_seed.copy_from_slice(&bytes[2 * SLH_N..3 * SLH_N]);
        pk_root.copy_from_slice(&bytes[3 * SLH_N..4 * SLH_N]);
        Ok(Self {
            sk_seed,
            sk_prf,
            pk_seed,
            pk_root,
        })
    }
}

/// Stateless hash-based signature containing randomizer `R`, FORS proof, and hypertree proof.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SlhSignature {
    /// Per-signature randomizer derived from `sk_prf` and message.
    pub randomizer: Node,
    /// FORS signature components (`FORS_K` `(secret_leaf, auth_path)` pairs).
    pub fors: Vec<(Node, [Node; FORS_A])>,
    /// Hypertree signatures (`HT_D` layers of `(wots_sig, xmss_auth_path)`).
    pub ht: Vec<([Node; WOTS_LEN], [Node; HT_H_PRIME])>,
}

impl SlhSignature {
    /// Byte length of the canonical binary encoding.
    pub const BYTE_LEN: usize =
        SLH_N + FORS_K * (1 + FORS_A) * SLH_N + HT_D * (WOTS_LEN + HT_H_PRIME) * SLH_N;

    /// Returns a 32-byte commitment digest over the signature bytes.
    pub fn commitment(&self) -> Digest {
        domain_hash(b"MOTE:V3:SLH_SIG_COMM", &[&self.to_bytes()])
    }

    /// Serializes to canonical bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::BYTE_LEN);
        out.extend_from_slice(&self.randomizer);
        for (sk, auth) in &self.fors {
            out.extend_from_slice(sk);
            for a in auth {
                out.extend_from_slice(a);
            }
        }
        for (wsig, auth) in &self.ht {
            for w in wsig {
                out.extend_from_slice(w);
            }
            for a in auth {
                out.extend_from_slice(a);
            }
        }
        out
    }

    /// Deserializes from canonical bytes, rejecting any wrong length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SigError> {
        if bytes.len() != Self::BYTE_LEN {
            return Err(SigError::MalformedEncoding(format!(
                "expected {} signature bytes, got {}",
                Self::BYTE_LEN,
                bytes.len()
            )));
        }
        let mut pos = 0usize;
        let read_node = |p: &mut usize| -> Node {
            let mut n = [0u8; SLH_N];
            n.copy_from_slice(&bytes[*p..*p + SLH_N]);
            *p += SLH_N;
            n
        };
        let randomizer = read_node(&mut pos);
        let mut fors = Vec::with_capacity(FORS_K);
        for _ in 0..FORS_K {
            let sk = read_node(&mut pos);
            let mut auth = [Node::default(); FORS_A];
            for a in &mut auth {
                *a = read_node(&mut pos);
            }
            fors.push((sk, auth));
        }
        let mut ht = Vec::with_capacity(HT_D);
        for _ in 0..HT_D {
            let mut wsig = [Node::default(); WOTS_LEN];
            for w in &mut wsig {
                *w = read_node(&mut pos);
            }
            let mut auth = [Node::default(); HT_H_PRIME];
            for a in &mut auth {
                *a = read_node(&mut pos);
            }
            ht.push((wsig, auth));
        }
        Ok(Self {
            randomizer,
            fors,
            ht,
        })
    }
}

/// Stateless SLH-DSA keypair (immutable during signing — safe after backup/restore).
#[derive(Clone, Debug)]
pub struct SlhKeypair {
    secret: SlhSecretKey,
}

fn h_msg(r: &Node, pk_seed: &Node, pk_root: &Node, msg: &[u8]) -> [u8; 32] {
    domain_hash(b"MOTE:SLH:H_MSG", &[r, pk_seed, pk_root, msg]).0
}

fn tree_and_leaf_from_digest(md: &[u8; 32]) -> (u64, u32) {
    let mut tb = [0u8; 8];
    tb.copy_from_slice(&md[8..16]);
    let full = u64::from_le_bytes(tb);
    let tree_mask = if HT_H - HT_H_PRIME >= 64 {
        u64::MAX
    } else {
        (1u64 << (HT_H - HT_H_PRIME)) - 1
    };
    let leaf_mask = (1u32 << HT_H_PRIME) - 1;
    let leaf = (full as u32) & leaf_mask;
    let tree = (full >> HT_H_PRIME) & tree_mask;
    (tree, leaf)
}

impl SlhKeypair {
    /// Derives a stateless keypair deterministically from a 32-byte seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let sk_seed = trunc_n(domain_hash(b"MOTE:SLH:SK_SEED", &[&seed]));
        let sk_prf = trunc_n(domain_hash(b"MOTE:SLH:SK_PRF", &[&seed]));
        let pk_seed = trunc_n(domain_hash(b"MOTE:SLH:PK_SEED", &[&seed]));
        let pk_root = xmss_root(&sk_seed, &pk_seed, (HT_D - 1) as u32, 0);
        Self {
            secret: SlhSecretKey {
                sk_seed,
                sk_prf,
                pk_seed,
                pk_root,
            },
        }
    }

    /// Generates a fresh stateless keypair using OS randomness (`/dev/urandom`).
    pub fn generate_random() -> Result<Self, SigError> {
        use std::io::Read;
        let mut f = std::fs::File::open("/dev/urandom")
            .map_err(|e| SigError::EntropyUnavailable(e.to_string()))?;
        let mut seed = [0u8; 32];
        f.read_exact(&mut seed)
            .map_err(|e| SigError::EntropyUnavailable(e.to_string()))?;
        Ok(Self::from_seed(seed))
    }

    /// Reconstructs a keypair from its serialized 64-byte secret key.
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self, SigError> {
        Ok(Self {
            secret: SlhSecretKey::from_bytes(bytes)?,
        })
    }

    /// Exports the 64-byte secret key.
    pub fn secret_bytes(&self) -> [u8; 4 * SLH_N] {
        self.secret.to_bytes()
    }

    /// Returns the public key.
    pub fn public_key(&self) -> SlhPublicKey {
        SlhPublicKey {
            pk_seed: self.secret.pk_seed,
            pk_root: self.secret.pk_root,
        }
    }

    /// Returns the 32-byte key hash.
    pub fn key_hash(&self) -> Digest {
        self.public_key().key_hash()
    }

    /// Signs `msg` **without mutating `self`** (deterministic hedged mode: `opt_rand = pk_seed`).
    pub fn sign(&self, msg: &[u8]) -> SlhSignature {
        self.sign_with_rand(msg, &self.secret.pk_seed)
    }

    /// Signs `msg` with caller-supplied randomness `opt_rand` without mutating `self`.
    pub fn sign_with_rand(&self, msg: &[u8], opt_rand: &Node) -> SlhSignature {
        let r = trunc_n(domain_hash(
            b"MOTE:SLH:PRF_MSG",
            &[&self.secret.sk_prf, opt_rand, msg],
        ));
        let md = h_msg(&r, &self.secret.pk_seed, &self.secret.pk_root, msg);
        let (mut tree, mut leaf) = tree_and_leaf_from_digest(&md);

        let (fors_sig, fors_pk) = fors_sign(&md, &self.secret.sk_seed, &self.secret.pk_seed, tree, leaf);
        let mut cur_msg = fors_pk;
        let mut ht = Vec::with_capacity(HT_D);
        for layer in 0..HT_D {
            let (wsig, auth, root) = xmss_sign(
                &cur_msg,
                &self.secret.sk_seed,
                &self.secret.pk_seed,
                layer as u32,
                tree,
                leaf,
            );
            ht.push((wsig, auth));
            cur_msg = root;
            leaf = (tree as u32) & ((1u32 << HT_H_PRIME) - 1);
            tree >>= HT_H_PRIME;
        }
        SlhSignature {
            randomizer: r,
            fors: fors_sig,
            ht,
        }
    }
}

/// Verifies a stateless SLH-DSA signature against `msg` and `pk`.
pub fn verify_slh(pk: &SlhPublicKey, msg: &[u8], sig: &SlhSignature) -> Result<(), SigError> {
    if sig.fors.len() != FORS_K || sig.ht.len() != HT_D {
        return Err(SigError::InvalidSignature);
    }
    let md = h_msg(&sig.randomizer, &pk.pk_seed, &pk.pk_root, msg);
    let (mut tree, mut leaf) = tree_and_leaf_from_digest(&md);
    let mut cur_msg = fors_pk_from_sig(&sig.fors, &md, &pk.pk_seed, tree, leaf)?;
    for (layer, (wsig, auth)) in sig.ht.iter().enumerate() {
        cur_msg = xmss_pk_from_sig(wsig, auth, &cur_msg, &pk.pk_seed, layer as u32, tree, leaf);
        leaf = (tree as u32) & ((1u32 << HT_H_PRIME) - 1);
        tree >>= HT_H_PRIME;
    }
    if ct_eq(&cur_msg, &pk.pk_root) {
        Ok(())
    } else {
        Err(SigError::InvalidSignature)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn stateless_sign_verify_and_backup_restore_roundtrip() {
        let kp = SlhKeypair::from_seed([0x42u8; 32]);
        let pk = kp.public_key();
        let restored = SlhKeypair::from_secret_bytes(&kp.secret_bytes()).unwrap();

        // Sign many messages from original and restored backup with no counter state.
        for i in 0u64..12 {
            let msg = format!("mote-v0.3-msg-{i}");
            let sig1 = kp.sign(msg.as_bytes());
            let sig2 = restored.sign(msg.as_bytes());
            verify_slh(&pk, msg.as_bytes(), &sig1).unwrap();
            verify_slh(&pk, msg.as_bytes(), &sig2).unwrap();
            assert_eq!(sig1, sig2);

            let bytes = sig1.to_bytes();
            let decoded = SlhSignature::from_bytes(&bytes).unwrap();
            verify_slh(&pk, msg.as_bytes(), &decoded).unwrap();
        }
    }

    #[test]
    fn rejects_wrong_message_wrong_key_and_tampered_sig() {
        let kp1 = SlhKeypair::from_seed([1u8; 32]);
        let kp2 = SlhKeypair::from_seed([2u8; 32]);
        let sig = kp1.sign(b"authentic");

        assert!(verify_slh(&kp1.public_key(), b"forged", &sig).is_err());
        assert!(verify_slh(&kp2.public_key(), b"authentic", &sig).is_err());

        let mut tampered = sig.to_bytes();
        tampered[SLH_N + 1] ^= 0x01;
        let bad_sig = SlhSignature::from_bytes(&tampered).unwrap();
        assert!(verify_slh(&kp1.public_key(), b"authentic", &bad_sig).is_err());

        assert!(SlhSignature::from_bytes(&tampered[..tampered.len() - 1]).is_err());
    }

    #[test]
    fn slh_secret_key_debug_is_redacted() {
        let kp = SlhKeypair::from_seed([0xabu8; 32]);
        let secret_bytes = kp.secret_bytes();
        let sk_seed_hex = hex_encode(&secret_bytes[..SLH_N]);
        let sk_prf_hex = hex_encode(&secret_bytes[SLH_N..2 * SLH_N]);
        let dbg = format!("{kp:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(&sk_seed_hex));
        assert!(!dbg.contains(&sk_prf_hex));
    }
}
