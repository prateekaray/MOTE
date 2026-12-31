# Stateful MSS Key Rotation Policy (`v0.2.0-testnet`)

## 1. Why Rotation Is Mandatory

Mote uses a stateful Merkle Signature Scheme (**MSS**) built from **WOTS+**
one-time signatures (`kernel/src/pq_sig.rs`). Each leaf index `0 .. 2^H - 1`
may sign **at most one** message digest. Signing two distinct messages with the
same leaf leaks WOTS+ chain preimages and permits signature forgery.

## 2. Persist-Before-Release Rule

`storage::PersistentSigner` enforces monotonic leaf consumption:
1. Key files (`MOTE_KY1`, version `1`, `0o600`, opened with `O_NOFOLLOW`) store
   `(height, next_leaf, seed, blake3_checksum)`.
2. `PersistentSigner::sign(msg)` invokes `PqKeypair::sign_with_persist`, which
   **atomically writes, `fsync`s, renames, and directory-`fsync`s** the
   incremented `next_leaf` **before** returning the signature bytes.
3. If persistence fails, no signature is returned and the caller fails closed.

## 3. Rotation Procedure (`KeyRotationCert`)

1. Generate a successor keypair via `mote keygen --out <next_key.bin> --height <H>`.
   Reserve the final leaf (`2^H - 1`) exclusively for rotation.
2. Call `PqKeypair::sign_rotation_cert(old_kp, new_pk, effective_epoch)` to
   produce a domain-separated certificate signed under `MOTE:KEY_ROTATE:V1`
   binding `(old_pk_hash, new_pk, effective_epoch)`.
3. **Warning — Current Gap:** While `KeyRotationCert` is implemented and unit-
   tested in `kernel/src/pq_sig.rs`, live on-chain rotation transactions and
   epoch-delayed validator-set swaps in `cli/src/node_runtime.rs` are **not yet
   wired**. Rotating a live validator key today requires updating the committee
   at genesis/coordinated restart.
4. **Mainnet Target:** For long-lived validators, migrate to a stateless PQ
   signature scheme (e.g., SLH-DSA / SPHINCS+ or ML-DSA) or reserve MSS strictly
   for short-lived session keys backed by epoch-bounded rotation transactions.
