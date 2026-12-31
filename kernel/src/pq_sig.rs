//! Post-quantum hash-based signatures: WOTS+ wrapped in a Merkle Signature Scheme (MSS).
//!
//! Uses pure BLAKE3 domain-separated hash chains with Winternitz parameter `w = 16`
//! (`len1 = 64` message nibbles + `len2 = 3` base-16 checksum nibbles = `67` chains).
//! Each `PqKeypair` manages `2^height` one-time keys authenticated under a single
//! 32-byte Merkle root committed inside `PqPublicKey`.

use std::fmt;

use crate::hash::{domain_hash, merkle_leaf_hash, merkle_node_hash, Digest};

/// Winternitz parameter (`w = 16`, 4 bits per chain).
pub const WOTS_W: usize = 16;
/// Number of message digit chains for a 256-bit digest (`256 / 4 = 64`).
pub const WOTS_LEN1: usize = 64;
/// Number of base-16 checksum digit chains (`max csum = 64 * 15 = 960 < 16^3`).
pub const WOTS_LEN2: usize = 3;
/// Total number of WOTS+ chains per one-time key.
pub const WOTS_CHAINS: usize = WOTS_LEN1 + WOTS_LEN2;
/// Default MSS tree height (`2^3 = 8` one-time signatures per keypair for fast devnet ops).
pub const DEFAULT_MSS_HEIGHT: u8 = 3;
/// Maximum MSS tree height supported by the kernel.
pub const MAX_MSS_HEIGHT: u8 = 10;

/// Errors returned during post-quantum key generation, signing, or verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PqError {
    /// Requested MSS tree height exceeds [`MAX_MSS_HEIGHT`].
    InvalidTreeHeight(u8),
    /// All one-time WOTS+ keys under this Merkle public key have been consumed.
    KeyExhausted,
    /// Signature leaf index is out of bounds for the public key tree height.
    InvalidLeafIndex {
        /// Leaf index carried in the signature.
        leaf_index: u32,
        /// Maximum valid leaf count (`2^height`).
        max_leaves: u32,
    },
    /// Signature authentication path length does not match public key tree height.
    InvalidAuthPathLength {
        /// Provided path length.
        got: usize,
        /// Expected tree height.
        expected: usize,
    },
    /// Recomputed WOTS+ Merkle root did not match the expected public key root.
    InvalidSignature,
    /// Public key hash did not match the expected account/validator key hash.
    PublicKeyMismatch,
    /// Durable persistence of `next_leaf` failed; signature was withheld to prevent OTS reuse.
    PersistenceFailed,
    /// OS cryptographic randomness source was unavailable.
    EntropyUnavailable,
}

impl fmt::Display for PqError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTreeHeight(h) => write!(f, "invalid MSS tree height {h}"),
            Self::KeyExhausted => write!(f, "all WOTS+ one-time keys in this keypair are exhausted"),
            Self::InvalidLeafIndex {
                leaf_index,
                max_leaves,
            } => write!(f, "leaf index {leaf_index} >= {max_leaves}"),
            Self::InvalidAuthPathLength { got, expected } => {
                write!(f, "auth path length {got} != expected {expected}")
            }
            Self::InvalidSignature => write!(f, "post-quantum signature verification failed"),
            Self::PublicKeyMismatch => write!(f, "public key hash mismatch"),
            Self::PersistenceFailed => {
                write!(f, "failed to persist MSS next_leaf before signing")
            }
            Self::EntropyUnavailable => write!(f, "OS CSPRNG entropy unavailable"),
        }
    }
}

impl std::error::Error for PqError {}

/// Decomposes a 32-byte digest into `64` message nibbles + `3` base-16 checksum nibbles.
fn message_digits(msg: &Digest) -> [u8; WOTS_CHAINS] {
    let mut digits = [0u8; WOTS_CHAINS];
    let mut csum: u32 = 0;
    for (i, &byte) in msg.as_bytes().iter().enumerate() {
        let hi = (byte >> 4) & 0x0f;
        let lo = byte & 0x0f;
        digits[i * 2] = hi;
        digits[i * 2 + 1] = lo;
        csum += u32::from((WOTS_W - 1) as u8 - hi);
        csum += u32::from((WOTS_W - 1) as u8 - lo);
    }
    // Encode checksum big-endian across 3 base-16 digits (max 960 = 0x3c0).
    digits[WOTS_LEN1] = ((csum >> 8) & 0x0f) as u8;
    digits[WOTS_LEN1 + 1] = ((csum >> 4) & 0x0f) as u8;
    digits[WOTS_LEN1 + 2] = (csum & 0x0f) as u8;
    digits
}

/// Applies `steps` WOTS+ chained hashes starting at `start_step` with domain separation.
fn wots_chain(
    mut value: [u8; 32],
    start_step: u8,
    steps: u8,
    pub_seed: &Digest,
    leaf_index: u32,
    chain_index: u8,
) -> [u8; 32] {
    let leaf_bytes = leaf_index.to_le_bytes();
    let chain_bytes = [chain_index];
    for offset in 0..steps {
        let step_idx = [start_step + offset];
        let mask = domain_hash(
            b"MOTE:WOTS_MASK:V1",
            &[pub_seed.as_bytes(), &leaf_bytes, &chain_bytes, &step_idx],
        );
        let mut masked = [0u8; 32];
        for i in 0..32 {
            masked[i] = value[i] ^ mask.0[i];
        }
        value = domain_hash(
            b"MOTE:WOTS_CH:V1",
            &[
                pub_seed.as_bytes(),
                &leaf_bytes,
                &chain_bytes,
                &step_idx,
                &masked,
            ],
        )
        .0;
    }
    value
}

fn wots_secret_element(seed: &[u8; 32], leaf_index: u32, chain_index: u8) -> [u8; 32] {
    domain_hash(
        b"MOTE:WOTS_SK:V1",
        &[seed, &leaf_index.to_le_bytes(), &[chain_index]],
    )
    .0
}

fn wots_compress_pk(
    endpoints: &[[u8; 32]; WOTS_CHAINS],
    pub_seed: &Digest,
    leaf_index: u32,
) -> Digest {
    let mut flat = Vec::with_capacity(WOTS_CHAINS * 32);
    for ep in endpoints {
        flat.extend_from_slice(ep);
    }
    domain_hash(
        b"MOTE:WOTS_PK:V1",
        &[pub_seed.as_bytes(), &leaf_index.to_le_bytes(), &flat],
    )
}

fn wots_leaf_pk(seed: &[u8; 32], pub_seed: &Digest, leaf_index: u32) -> Digest {
    let mut endpoints = [[0u8; 32]; WOTS_CHAINS];
    for (chain_idx, ep) in endpoints.iter_mut().enumerate() {
        let sk = wots_secret_element(seed, leaf_index, chain_idx as u8);
        *ep = wots_chain(
            sk,
            0,
            (WOTS_W - 1) as u8,
            pub_seed,
            leaf_index,
            chain_idx as u8,
        );
    }
    wots_compress_pk(&endpoints, pub_seed, leaf_index)
}

/// Compact post-quantum Merkle Signature Scheme public key.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PqPublicKey {
    /// Merkle root authenticating `2^tree_height` WOTS+ public keys.
    pub root: Digest,
    /// Public randomization seed preventing multi-target hash chain attacks.
    pub pub_seed: Digest,
    /// Height of the WOTS+ Merkle tree (`1..=10`).
    pub tree_height: u8,
}

impl PqPublicKey {
    /// Returns the canonical 32-byte account/validator address digest.
    pub fn key_hash(&self) -> Digest {
        domain_hash(
            b"MOTE:PK:V1",
            &[
                &[self.tree_height],
                self.pub_seed.as_bytes(),
                self.root.as_bytes(),
            ],
        )
    }

    /// Verifies a post-quantum signature over `message`.
    pub fn verify(&self, message: &Digest, sig: &PqSignature) -> Result<(), PqError> {
        if self.tree_height == 0 || self.tree_height > MAX_MSS_HEIGHT {
            return Err(PqError::InvalidTreeHeight(self.tree_height));
        }
        let max_leaves = 1u32
            .checked_shl(u32::from(self.tree_height))
            .ok_or(PqError::InvalidTreeHeight(self.tree_height))?;
        if sig.leaf_index >= max_leaves {
            return Err(PqError::InvalidLeafIndex {
                leaf_index: sig.leaf_index,
                max_leaves,
            });
        }
        if sig.auth_path.len() != usize::from(self.tree_height) {
            return Err(PqError::InvalidAuthPathLength {
                got: sig.auth_path.len(),
                expected: usize::from(self.tree_height),
            });
        }

        // Complete each WOTS+ chain from the message digit to step (w - 1).
        let digits = message_digits(message);
        let mut endpoints = [[0u8; 32]; WOTS_CHAINS];
        for chain_idx in 0..WOTS_CHAINS {
            let d = digits[chain_idx];
            let remaining = ((WOTS_W - 1) as u8).saturating_sub(d);
            endpoints[chain_idx] = wots_chain(
                sig.wots_sig[chain_idx],
                d,
                remaining,
                &self.pub_seed,
                sig.leaf_index,
                chain_idx as u8,
            );
        }
        let leaf_pk = wots_compress_pk(&endpoints, &self.pub_seed, sig.leaf_index);

        // Authenticate leaf WOTS+ public key up to the MSS Merkle root.
        let mut node = merkle_leaf_hash(u64::from(sig.leaf_index), &leaf_pk);
        let mut idx = u64::from(sig.leaf_index);
        for sibling in &sig.auth_path {
            if idx & 1 == 0 {
                node = merkle_node_hash(&node, sibling);
            } else {
                node = merkle_node_hash(sibling, &node);
            }
            idx >>= 1;
        }
        if node != self.root {
            return Err(PqError::InvalidSignature);
        }
        Ok(())
    }
}

/// A single WOTS+ signature plus its MSS Merkle authentication path.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PqSignature {
    /// Index of the consumed WOTS+ one-time key inside the MSS tree.
    pub leaf_index: u32,
    /// `67` revealed WOTS+ chain elements (32 bytes each).
    pub wots_sig: [[u8; 32]; WOTS_CHAINS],
    /// Merkle sibling authentication path proving membership of the WOTS+ pk.
    pub auth_path: Vec<Digest>,
}

impl PqSignature {
    /// Computes the compact 32-byte commitment bound inside client STARK transition proofs
    /// so raw signatures (~2.2 KB) never need to be stored inside blocks.
    pub fn commitment(&self, pub_key_hash: &Digest, message: &Digest) -> Digest {
        let mut flat = Vec::with_capacity(4 + WOTS_CHAINS * 32 + self.auth_path.len() * 32);
        flat.extend_from_slice(&self.leaf_index.to_le_bytes());
        for elem in &self.wots_sig {
            flat.extend_from_slice(elem);
        }
        for s in &self.auth_path {
            flat.extend_from_slice(s.as_bytes());
        }
        domain_hash(
            b"MOTE:SIGC:V1",
            &[pub_key_hash.as_bytes(), message.as_bytes(), &flat],
        )
    }

    /// Serialized byte size of this raw signature.
    pub fn serialized_size(&self) -> usize {
        4 + WOTS_CHAINS * 32 + self.auth_path.len() * 32
    }
}

/// Post-quantum keypair managing `2^height` deterministic WOTS+ one-time keys.
///
/// Intentionally does not implement `Clone` to prevent accidental WOTS+ one-time leaf reuse.
pub struct PqKeypair {
    seed: [u8; 32],
    pub_key: PqPublicKey,
    tree_layers: Vec<Vec<Digest>>,
    next_leaf: u32,
}

impl Drop for PqKeypair {
    fn drop(&mut self) {
        self.seed.fill(0);
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        let _ = core::hint::black_box(&self.seed);
    }
}

/// Reads 32 bytes from the OS CSPRNG (`/dev/urandom`), failing closed if unavailable.
#[cfg(unix)]
pub fn os_random_seed_32() -> Result<[u8; 32], PqError> {
    use std::io::Read;
    let mut f = std::fs::File::open("/dev/urandom").map_err(|_| PqError::EntropyUnavailable)?;
    let mut seed = [0u8; 32];
    f.read_exact(&mut seed)
        .map_err(|_| PqError::EntropyUnavailable)?;
    if seed == [0u8; 32] {
        return Err(PqError::EntropyUnavailable);
    }
    Ok(seed)
}

/// Non-Unix fallback fails closed so weak seeds are never silently generated.
#[cfg(not(unix))]
pub fn os_random_seed_32() -> Result<[u8; 32], PqError> {
    Err(PqError::EntropyUnavailable)
}

/// Signed certificate rotating a retiring MSS public key to a successor key before exhaustion.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct KeyRotationCert {
    /// Hash of the retiring MSS public key.
    pub old_pk_hash: Digest,
    /// Successor MSS public key.
    pub new_public_key: PqPublicKey,
    /// Epoch at which the successor key becomes active.
    pub effective_epoch: u64,
    /// WOTS+/MSS signature produced by the retiring key over the canonical rotation message.
    pub signature: PqSignature,
}

impl KeyRotationCert {
    /// Canonical signing message for a key rotation certificate.
    pub fn sign_message(
        old_pk_hash: &Digest,
        new_public_key: &PqPublicKey,
        effective_epoch: u64,
    ) -> Digest {
        domain_hash(
            b"MOTE:KEY_ROT:V1",
            &[
                old_pk_hash.as_bytes(),
                &new_public_key.key_hash().0,
                &effective_epoch.to_le_bytes(),
            ],
        )
    }

    /// Verifies that `old_public_key` authorized rotation to `self.new_public_key`.
    pub fn verify(&self, old_public_key: &PqPublicKey) -> Result<(), PqError> {
        if old_public_key.key_hash() != self.old_pk_hash {
            return Err(PqError::PublicKeyMismatch);
        }
        if self.new_public_key.key_hash() == self.old_pk_hash {
            return Err(PqError::InvalidSignature);
        }
        let msg = Self::sign_message(&self.old_pk_hash, &self.new_public_key, self.effective_epoch);
        old_public_key.verify(&msg, &self.signature)
    }
}

impl PqKeypair {
    /// Generates a fresh random MSS keypair using OS CSPRNG entropy.
    pub fn generate_random(tree_height: u8) -> Result<Self, PqError> {
        let mut seed = os_random_seed_32()?;
        let res = Self::from_seed(seed, tree_height);
        seed.fill(0);
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        let _ = core::hint::black_box(&seed);
        res
    }

    /// Deterministically derives an MSS keypair starting at leaf `0` from a 32-byte secret seed.
    pub fn from_seed(seed: [u8; 32], tree_height: u8) -> Result<Self, PqError> {
        Self::from_seed_at_leaf(seed, tree_height, 0)
    }

    /// Restores an MSS keypair resuming strictly at `next_leaf` to prevent OTS leaf reuse.
    pub fn from_seed_at_leaf(
        seed: [u8; 32],
        tree_height: u8,
        next_leaf: u32,
    ) -> Result<Self, PqError> {
        if tree_height == 0 || tree_height > MAX_MSS_HEIGHT {
            return Err(PqError::InvalidTreeHeight(tree_height));
        }
        let leaf_count = 1u32 << tree_height;
        if next_leaf > leaf_count {
            return Err(PqError::InvalidLeafIndex {
                leaf_index: next_leaf,
                max_leaves: leaf_count,
            });
        }
        let pub_seed = domain_hash(b"MOTE:MSS_PUBSEED:V1", &[&seed, &[tree_height]]);
        let mut leaves = Vec::with_capacity(leaf_count as usize);
        for i in 0..leaf_count {
            let pk = wots_leaf_pk(&seed, &pub_seed, i);
            leaves.push(merkle_leaf_hash(u64::from(i), &pk));
        }
        let mut tree_layers = vec![leaves];
        while let Some(last) = tree_layers.last() {
            if last.len() == 1 {
                break;
            }
            let mut next = Vec::with_capacity(last.len() / 2);
            let mut i = 0;
            while i < last.len() {
                next.push(merkle_node_hash(&last[i], &last[i + 1]));
                i += 2;
            }
            tree_layers.push(next);
        }
        let root = tree_layers
            .last()
            .and_then(|l| l.first())
            .copied()
            .unwrap_or(Digest::ZERO);
        Ok(Self {
            seed,
            pub_key: PqPublicKey {
                root,
                pub_seed,
                tree_height,
            },
            tree_layers,
            next_leaf,
        })
    }

    /// Returns the public key.
    pub fn public_key(&self) -> PqPublicKey {
        self.pub_key
    }

    /// Returns the 32-byte public-key hash used as owner/validator identifier.
    pub fn key_hash(&self) -> Digest {
        self.pub_key.key_hash()
    }

    /// Returns the next unused WOTS+ leaf index.
    pub fn next_leaf(&self) -> u32 {
        self.next_leaf
    }

    /// Returns how many unused WOTS+ one-time signatures remain.
    pub fn remaining_signatures(&self) -> u32 {
        let total = 1u32 << self.pub_key.tree_height;
        total.saturating_sub(self.next_leaf)
    }

    /// Signs `message` using the next unused WOTS+ leaf key, persisting `new_next_leaf`
    /// durably via `persist_next_leaf` **before** releasing the signature.
    pub fn sign_with_persist<F>(
        &mut self,
        message: &Digest,
        mut persist_next_leaf: F,
    ) -> Result<PqSignature, PqError>
    where
        F: FnMut(u32) -> Result<(), String>,
    {
        let max_leaves = 1u32 << self.pub_key.tree_height;
        if self.next_leaf >= max_leaves {
            return Err(PqError::KeyExhausted);
        }
        let leaf_index = self.next_leaf;
        let updated_next = leaf_index
            .checked_add(1)
            .ok_or(PqError::KeyExhausted)?;
        // Persist updated leaf counter BEFORE computing/releasing the OTS signature so a crash
        // or disk failure can never cause two different messages to be signed with the same leaf.
        persist_next_leaf(updated_next).map_err(|_| PqError::PersistenceFailed)?;
        self.next_leaf = updated_next;

        let digits = message_digits(message);
        let mut wots_sig = [[0u8; 32]; WOTS_CHAINS];
        for (chain_idx, out) in wots_sig.iter_mut().enumerate() {
            let sk = wots_secret_element(&self.seed, leaf_index, chain_idx as u8);
            *out = wots_chain(
                sk,
                0,
                digits[chain_idx],
                &self.pub_key.pub_seed,
                leaf_index,
                chain_idx as u8,
            );
        }
        let mut auth_path = Vec::with_capacity(usize::from(self.pub_key.tree_height));
        let mut idx = leaf_index as usize;
        for layer in self
            .tree_layers
            .iter()
            .take(usize::from(self.pub_key.tree_height))
        {
            auth_path.push(layer[idx ^ 1]);
            idx >>= 1;
        }
        Ok(PqSignature {
            leaf_index,
            wots_sig,
            auth_path,
        })
    }

    /// Signs `message` in memory (for ephemeral tests/demos only; persistent validators must use
    /// [`Self::sign_with_persist`]).
    pub fn sign(&mut self, message: &Digest) -> Result<PqSignature, PqError> {
        self.sign_with_persist(message, |_| Ok(()))
    }

    /// Signs a [`KeyRotationCert`] committing `new_public_key` before this key is exhausted.
    pub fn sign_rotation_cert<F>(
        &mut self,
        new_public_key: PqPublicKey,
        effective_epoch: u64,
        persist_next_leaf: F,
    ) -> Result<KeyRotationCert, PqError>
    where
        F: FnMut(u32) -> Result<(), String>,
    {
        let old_pk_hash = self.key_hash();
        let msg = KeyRotationCert::sign_message(&old_pk_hash, &new_public_key, effective_epoch);
        let signature = self.sign_with_persist(&msg, persist_next_leaf)?;
        Ok(KeyRotationCert {
            old_pk_hash,
            new_public_key,
            effective_epoch,
            signature,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn pq_sign_and_verify_roundtrip() {
        let mut kp = PqKeypair::from_seed([0x11u8; 32], 3).unwrap();
        let pk = kp.public_key();
        let msg = domain_hash(b"TEST", &[b"hello post-quantum world"]);
        let sig = kp.sign(&msg).unwrap();
        assert!(pk.verify(&msg, &sig).is_ok());
        assert_eq!(kp.remaining_signatures(), 7);
    }

    #[test]
    fn pq_rejects_forged_message_and_tampered_sig() {
        let mut kp = PqKeypair::from_seed([0x22u8; 32], 2).unwrap();
        let pk = kp.public_key();
        let msg = domain_hash(b"TEST", &[b"authentic message"]);
        let forged_msg = domain_hash(b"TEST", &[b"forged message"]);
        let sig = kp.sign(&msg).unwrap();

        assert_eq!(pk.verify(&forged_msg, &sig), Err(PqError::InvalidSignature));

        let mut bad_sig = sig.clone();
        bad_sig.wots_sig[0][0] ^= 0x80;
        assert_eq!(pk.verify(&msg, &bad_sig), Err(PqError::InvalidSignature));

        let mut bad_path = sig.clone();
        bad_path.auth_path[0].0[0] ^= 0x01;
        assert_eq!(pk.verify(&msg, &bad_path), Err(PqError::InvalidSignature));

        // Wrong public key must reject.
        let other_pk = PqKeypair::from_seed([0x33u8; 32], 2).unwrap().public_key();
        assert_eq!(other_pk.verify(&msg, &sig), Err(PqError::InvalidSignature));
    }

    #[test]
    fn pq_keypair_enforces_ots_exhaustion() {
        let mut kp = PqKeypair::from_seed([0x44u8; 32], 1).unwrap();
        let msg1 = domain_hash(b"T", &[b"1"]);
        let msg2 = domain_hash(b"T", &[b"2"]);
        let msg3 = domain_hash(b"T", &[b"3"]);
        assert!(kp.sign(&msg1).is_ok());
        assert!(kp.sign(&msg2).is_ok());
        assert_eq!(kp.sign(&msg3), Err(PqError::KeyExhausted));
    }

    #[test]
    fn persistent_ots_never_reuses_or_releases_on_persist_failure() {
        let seed = [0x55u8; 32];
        let mut kp = PqKeypair::from_seed_at_leaf(seed, 2, 0).unwrap();
        let pk = kp.public_key();
        let m1 = domain_hash(b"T", &[b"m1"]);
        let m2 = domain_hash(b"T", &[b"m2"]);

        // If persisting next_leaf fails, signing must fail closed without advancing next_leaf.
        let err = kp.sign_with_persist(&m1, |_next| Err("disk full".to_string()));
        assert_eq!(err, Err(PqError::PersistenceFailed));
        assert_eq!(kp.next_leaf(), 0);

        // When persistence succeeds, persisted value is leaf_index + 1 BEFORE signature release.
        let mut persisted = 0u32;
        let sig1 = kp
            .sign_with_persist(&m1, |next| {
                persisted = next;
                Ok(())
            })
            .unwrap();
        assert_eq!(sig1.leaf_index, 0);
        assert_eq!(persisted, 1);
        assert_eq!(kp.next_leaf(), 1);
        assert!(pk.verify(&m1, &sig1).is_ok());

        // Simulate restart reloading from persisted next_leaf = 1.
        let mut restarted = PqKeypair::from_seed_at_leaf(seed, 2, persisted).unwrap();
        let sig2 = restarted
            .sign_with_persist(&m2, |next| {
                persisted = next;
                Ok(())
            })
            .unwrap();
        assert_eq!(sig2.leaf_index, 1);
        assert_eq!(persisted, 2);
        assert_ne!(sig1.leaf_index, sig2.leaf_index);
        assert!(pk.verify(&m2, &sig2).is_ok());

        // Key rotation certificate signed by retiring key verifies cleanly.
        let new_pk = PqKeypair::from_seed([0x66u8; 32], 2).unwrap().public_key();
        let cert = restarted
            .sign_rotation_cert(new_pk, 5, |next| {
                persisted = next;
                Ok(())
            })
            .unwrap();
        assert_eq!(persisted, 3);
        assert!(cert.verify(&pk).is_ok());
        assert!(cert.verify(&new_pk).is_err());
    }
}
