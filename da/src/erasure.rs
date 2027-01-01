//! Systematic Reed-Solomon erasure coding over `GF(2^8)` (polynomial `0x11d`).
//!
//! Splits block state changes into `data_shards` + `parity_shards` such that ANY
//! `data_shards` surviving shards recover the exact original data (§5).

/// Irreducible polynomial for `GF(2^8)`: `x^8 + x^4 + x^3 + x^2 + 1`.
const GF_POLY: u16 = 0x11d;

/// Errors returned by erasure encoding/decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaError {
    /// Invalid shard configuration (`k == 0`, `k + m > 255`, etc.).
    InvalidParams(&'static str),
    /// Fewer than `data_shards` valid shards supplied for reconstruction.
    InsufficientShards,
    /// Shard length mismatch.
    ShardLenMismatch,
    /// Matrix inversion failed (duplicate shard index).
    SingularMatrix,
    /// Data availability sample failed Merkle inclusion verification.
    InvalidSample,
    /// Sample count below minimum threshold required before voting.
    InsufficientSamples,
}

impl core::fmt::Display for DaError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidParams(s) => write!(f, "invalid DA params: {s}"),
            Self::InsufficientShards => write!(f, "insufficient shards for reconstruction"),
            Self::ShardLenMismatch => write!(f, "mismatched shard lengths"),
            Self::SingularMatrix => write!(f, "duplicate or singular shard indices"),
            Self::InvalidSample => write!(f, "DA sample failed Merkle verification"),
            Self::InsufficientSamples => write!(f, "insufficient verified DA samples"),
        }
    }
}

impl std::error::Error for DaError {}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p: u8 = 0;
    for _ in 0..8 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= (GF_POLY & 0xff) as u8;
        }
        b >>= 1;
    }
    p
}

fn gf_pow(mut base: u8, mut exp: u32) -> u8 {
    let mut res = 1u8;
    while exp > 0 {
        if exp & 1 != 0 {
            res = gf_mul(res, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    res
}

fn gf_inv(a: u8) -> Result<u8, DaError> {
    if a == 0 {
        return Err(DaError::SingularMatrix);
    }
    Ok(gf_pow(a, 254))
}

/// Evaluates the Cauchy encoding matrix row `i` (`0..k+m`) at column `j` (`0..k`):
/// identity for systematic rows `0..k`, and `1 / (x_i ^ y_j)` for parity rows.
fn encode_coeff(row: usize, col: usize, k: usize) -> Result<u8, DaError> {
    if row < k {
        Ok(if row == col { 1 } else { 0 })
    } else {
        let x = row as u8;
        let y = col as u8;
        gf_inv(x ^ y)
    }
}

/// Encodes `data` into `data_shards + parity_shards` equal-length shards
/// (with an 8-byte little-endian original length prefix in the systematic data stream).
pub fn erasure_encode(
    data: &[u8],
    data_shards: usize,
    parity_shards: usize,
) -> Result<Vec<Vec<u8>>, DaError> {
    if data_shards == 0 || parity_shards == 0 || data_shards + parity_shards > 255 {
        return Err(DaError::InvalidParams("require k>=1, m>=1, k+m<=255"));
    }
    let framed_len = data
        .len()
        .checked_add(8)
        .ok_or(DaError::InvalidParams("input length overflow"))?;
    let shard_len = framed_len.div_ceil(data_shards);
    let mut framed = Vec::with_capacity(shard_len * data_shards);
    framed.extend_from_slice(&(data.len() as u64).to_le_bytes());
    framed.extend_from_slice(data);
    framed.resize(shard_len * data_shards, 0u8);

    let mut shards: Vec<Vec<u8>> = Vec::with_capacity(data_shards + parity_shards);
    for i in 0..data_shards {
        shards.push(framed[i * shard_len..(i + 1) * shard_len].to_vec());
    }
    for r in data_shards..(data_shards + parity_shards) {
        let mut p = vec![0u8; shard_len];
        for (c, data_shard) in shards.iter().take(data_shards).enumerate() {
            let coeff = encode_coeff(r, c, data_shards)?;
            for (dst, &src) in p.iter_mut().zip(data_shard.iter()) {
                *dst ^= gf_mul(coeff, src);
            }
        }
        shards.push(p);
    }
    Ok(shards)
}

/// Inverts a `k x k` matrix over `GF(2^8)` using Gauss-Jordan elimination.
fn invert_matrix(mut a: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>, DaError> {
    let k = a.len();
    let mut inv = vec![vec![0u8; k]; k];
    for (i, row) in inv.iter_mut().enumerate() {
        row[i] = 1;
    }
    for col in 0..k {
        let pivot = (col..k)
            .find(|&r| a[r][col] != 0)
            .ok_or(DaError::SingularMatrix)?;
        a.swap(col, pivot);
        inv.swap(col, pivot);
        let pv_inv = gf_inv(a[col][col])?;
        for c in 0..k {
            a[col][c] = gf_mul(a[col][c], pv_inv);
            inv[col][c] = gf_mul(inv[col][c], pv_inv);
        }
        for r in 0..k {
            if r != col && a[r][col] != 0 {
                let factor = a[r][col];
                for c in 0..k {
                    a[r][c] ^= gf_mul(factor, a[col][c]);
                    inv[r][c] ^= gf_mul(factor, inv[col][c]);
                }
            }
        }
    }
    Ok(inv)
}

/// Reconstructs the original bytes from any `data_shards` `(shard_index, shard_bytes)` pairs.
pub fn erasure_decode(
    available: &[(usize, Vec<u8>)],
    data_shards: usize,
    parity_shards: usize,
) -> Result<Vec<u8>, DaError> {
    if data_shards == 0 || parity_shards == 0 || data_shards + parity_shards > 255 {
        return Err(DaError::InvalidParams("require k>=1, m>=1, k+m<=255"));
    }
    let mut unique: Vec<&(usize, Vec<u8>)> = Vec::with_capacity(data_shards);
    let mut seen_idx = std::collections::BTreeSet::new();
    for entry in available {
        if entry.0 >= data_shards + parity_shards {
            return Err(DaError::InvalidParams("shard index out of range"));
        }
        if seen_idx.insert(entry.0) {
            unique.push(entry);
            if unique.len() == data_shards {
                break;
            }
        }
    }
    if unique.len() < data_shards {
        return Err(DaError::InsufficientShards);
    }
    let shard_len = unique[0].1.len();
    for (_, s) in &unique {
        if s.len() != shard_len {
            return Err(DaError::ShardLenMismatch);
        }
    }

    let mut mat = vec![vec![0u8; data_shards]; data_shards];
    for (r, (shard_idx, _)) in unique.iter().enumerate() {
        for (c, cell) in mat[r].iter_mut().enumerate().take(data_shards) {
            *cell = encode_coeff(*shard_idx, c, data_shards)?;
        }
    }
    let inv = invert_matrix(mat)?;
    let mut out = Vec::with_capacity(data_shards * shard_len);
    for row in &inv {
        let mut decoded_shard = vec![0u8; shard_len];
        for (c, &coeff) in row.iter().enumerate() {
            for (dst, &src) in decoded_shard.iter_mut().zip(unique[c].1.iter()) {
                *dst ^= gf_mul(coeff, src);
            }
        }
        out.extend_from_slice(&decoded_shard);
    }
    if out.len() < 8 {
        return Err(DaError::InsufficientShards);
    }
    let mut len_b = [0u8; 8];
    len_b.copy_from_slice(&out[..8]);
    let orig_len = u64::from_le_bytes(len_b) as usize;
    let end = orig_len.checked_add(8).ok_or(DaError::InsufficientShards)?;
    if end > out.len() {
        return Err(DaError::InsufficientShards);
    }
    Ok(out[8..end].to_vec())
}
