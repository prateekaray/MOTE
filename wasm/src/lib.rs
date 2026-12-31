//! Pure-Rust WebAssembly bindings for the Mote `v0.2.0-testnet` protocol.
//!
//! Wraps `mote-kernel`, `mote-prover`, and `mote-consensus` with zero external crates
//! and compiles cleanly to `wasm32-unknown-unknown` as `web/pkg/mote_wasm_bg.wasm`.
//!
//! Exported JS functions (via `web/pkg/mote_wasm.js`):
//! - `init_genesis(genesis_json)`
//! - `create_pq_wallet()`
//! - `prove_and_submit_transition(invariant, payload_json)`
//! - `verify_transition(transition_json)`
//! - `verify_genesis_to_tip(block_proof_json)`
//! - `compute_folder_weight(bond_usd, fee_burn_90d)`

mod json;

use json::{escape_json, parse_json, JsonValue};
use mote_consensus::weights::{compute_fee_split, compute_weight, DEFAULT_KAPPA};
use mote_kernel::codec::{Decoder, Encoder};
use mote_kernel::hash::{
    chain_id_hash, domain_hash, Digest, Nullifier, OwnershipMode, StateObject, DEFAULT_CHAIN_ID,
};
use mote_kernel::pq_sig::{PqKeypair, DEFAULT_MSS_HEIGHT};
use mote_kernel::predicate::{
    AmmPoolState, InvariantId, LpBondAction, LpBondState, TokenState, TransitionPayload,
};
use mote_kernel::verifier::{
    leader_for_height_view, verify_block_proof, verify_transition as kernel_verify_transition,
    BlockProof, TransitionProof, VotePhase,
};
use mote_prover::folder::{fold_block, FolderVote, ValidatorEntry};
use mote_prover::stark::{prove_transition, HashStarkBackend};
use mote_prover::witness::LocalStateStore;

/// Encodes bytes as lowercase hexadecimal.
pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes lowercase/uppercase hexadecimal into bytes.
pub fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    let clean = s.trim();
    if !clean.len().is_multiple_of(2) {
        return Err("hex string must have even length".to_string());
    }
    let bytes = clean.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let hex_val = |b: u8| -> Result<u8, String> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(format!("invalid hex digit '{}'", b as char)),
        }
    };
    let mut i = 0usize;
    while i < bytes.len() {
        let hi = hex_val(bytes[i])?;
        let lo = hex_val(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

/// Encodes a 32-byte digest into a compact `mote1...` bech32-style identifier.
fn format_mote_address(pk_hash: &Digest) -> String {
    let hex = pk_hash.to_hex();
    format!("mote1{}", &hex[..38])
}

/// Builds the canonical `mote-testnet-0` genesis state matching `testnet/genesis.json`
/// (leaf 0: shared `TokenConservation`, leaf 1: `AmmConstantProduct` — swaps disabled).
fn build_canonical_genesis() -> Result<(LocalStateStore, Digest, StateObject, AmmPoolState), String> {
    let mut store = LocalStateStore::new_default().map_err(|e| e.to_string())?;
    let pool_owner_pk_hash = domain_hash(b"MOTE:TESTNET0:POOL_OWNER_PUB", &[b"mote-testnet-0"]);
    let tok_state = TokenState {
        balance_a: 1_000_000_000,
        balance_b: 0,
        total_supply: 1_000_000_000,
    };
    let tok_obj = StateObject {
        id: domain_hash(b"MOTE:TESTNET0:TOKEN", &[b"shared-treasury"]),
        owner: pool_owner_pk_hash,
        counterparty: None,
        invariant_id: InvariantId::TokenConservation.as_u32(),
        ownership: OwnershipMode::Shared,
        version: 0,
        payload: tok_state.encode(),
    };
    let amm_state = AmmPoolState {
        reserve_x: 10_000_000,
        reserve_y: 20_000_000,
        fee_bps: 30,
        lp_shares: 1_000_000,
    };
    let amm_obj = StateObject {
        id: domain_hash(b"MOTE:TESTNET0:POOL", &[b"tMOTE-tUSDC"]),
        owner: pool_owner_pk_hash,
        counterparty: None,
        invariant_id: InvariantId::AmmConstantProduct.as_u32(),
        ownership: OwnershipMode::Shared,
        version: 0,
        payload: amm_state.encode(),
    };
    store.put_object(0, tok_obj.clone()).map_err(|e| e.to_string())?;
    let root = store.put_object(1, amm_obj).map_err(|e| e.to_string())?;
    Ok((store, root, tok_obj, amm_state))
}

/// DEMO SANDBOX ONLY: deterministic owner keypair used solely for the browser
/// `token_block` interactive demo. Never used by `mote-node` or `testnet/genesis.json`.
fn demo_sandbox_owner_keypair() -> Result<PqKeypair, String> {
    let seed = domain_hash(b"MOTE:WASM:DEMO_SANDBOX_OWNER_SK", &[b"mote-wasm-demo"]).0;
    PqKeypair::from_seed(seed, 4).map_err(|e| e.to_string())
}

/// DEMO SANDBOX ONLY: builds a separate sandbox genesis store where leaf 0 is owned by
/// `demo_sandbox_owner_keypair()` so `token_block` passes `mote-kernel`'s strict owner check.
fn build_demo_sandbox_genesis() -> Result<(LocalStateStore, Digest, StateObject), String> {
    let owner_kp = demo_sandbox_owner_keypair()?;
    let owner_pk_hash = owner_kp.key_hash();
    let mut store = LocalStateStore::new_default().map_err(|e| e.to_string())?;
    let tok_state = TokenState {
        balance_a: 1_000_000_000,
        balance_b: 0,
        total_supply: 1_000_000_000,
    };
    let tok_obj = StateObject {
        id: domain_hash(b"MOTE:WASM:DEMO_TOKEN", &[b"sandbox-treasury"]),
        owner: owner_pk_hash,
        counterparty: None,
        invariant_id: InvariantId::TokenConservation.as_u32(),
        ownership: OwnershipMode::Shared,
        version: 0,
        payload: tok_state.encode(),
    };
    let root = store.put_object(0, tok_obj.clone()).map_err(|e| e.to_string())?;
    Ok((store, root, tok_obj))
}

fn folder_id_for_name(name: &str) -> Digest {
    domain_hash(b"MOTE:TESTNET0:FOLDER", &[name.as_bytes()])
}

fn folder_keypair_for_name(name: &str, window: u64) -> Result<PqKeypair, String> {
    let seed = domain_hash(
        b"MOTE:TESTNET0:FOLDER_SK",
        &[name.as_bytes(), &window.to_le_bytes()],
    )
    .0;
    PqKeypair::from_seed(seed, 4).map_err(|e| e.to_string())
}

#[allow(clippy::too_many_arguments)]
fn sign_tx_msg(
    kp: &mut PqKeypair,
    inv: InvariantId,
    ownership: OwnershipMode,
    obj_id: &Digest,
    prior_comm: &Digest,
    next_comm: &Digest,
    nullifier: &Nullifier,
    fee: u64,
) -> Result<mote_kernel::pq_sig::PqSignature, String> {
    let cid_hash = chain_id_hash(DEFAULT_CHAIN_ID);
    let msg = TransitionProof::sign_message(&cid_hash, inv, ownership, obj_id, prior_comm, next_comm, nullifier, fee);
    kp.sign(&msg).map_err(|e| e.to_string())
}

/// Validates genesis JSON and returns `{ chain_id, version, state_root, slot, epoch, kappa, ... }`.
pub fn init_genesis_impl(genesis_json: &str) -> Result<String, String> {
    let val = parse_json(genesis_json).map_err(|e| format!("invalid genesis JSON: {e}"))?;
    let chain_id = val.get_str_or("chain_id", "mote-testnet-0")?;
    let version = val.get_str_or("version", "0.2.0-testnet")?;
    let kappa = val.get_u128_or("kappa", DEFAULT_KAPPA)?;
    let epoch_length_slots = val.get_u64_or("epoch_length_slots", 10)?;
    if chain_id != "mote-testnet-0" {
        return Err(format!("unexpected chain_id '{chain_id}' (expected 'mote-testnet-0')"));
    }
    if kappa != DEFAULT_KAPPA {
        return Err(format!("unexpected kappa {kappa} (expected {DEFAULT_KAPPA})"));
    }
    if epoch_length_slots == 0 {
        return Err("epoch_length_slots must be >= 1".to_string());
    }

    let (_store, canonical_root, _amm_obj, amm_state) = build_canonical_genesis()?;
    let expected_hex = val.get_str("genesis_state_root")?;
    let expected =
        Digest::from_hex(expected_hex).map_err(|e| format!("invalid genesis_state_root: {e}"))?;
    if expected != canonical_root {
        return Err(format!(
            "genesis_state_root mismatch: JSON has {expected}, kernel derived {canonical_root}"
        ));
    }

    let invs = match val.as_object()?.get("whitelisted_invariants") {
        Some(JsonValue::Object(map)) => map,
        _ => return Err("missing or invalid 'whitelisted_invariants' object".to_string()),
    };
    for inv in [
        InvariantId::TokenConservation,
        InvariantId::AmmConstantProduct,
        InvariantId::LpCooldownBond,
    ] {
        let Some(JsonValue::Str(expected_hex)) = invs.get(inv.name()) else {
            return Err(format!(
                "missing or non-string whitelisted_invariants entry '{}'",
                inv.name()
            ));
        };
        let actual = inv.digest().to_hex();
        if expected_hex != &actual {
            return Err(format!(
                "invariant '{}' digest mismatch: expected {expected_hex}, kernel has {actual}",
                inv.name()
            ));
        }
    }

    Ok(format!(
        "{{\"chain_id\":\"{}\",\"version\":\"{}\",\"state_root\":\"{}\",\"slot\":0,\"epoch\":0,\"kappa\":{},\"epoch_length_slots\":{},\"reserve_x\":\"{}\",\"reserve_y\":\"{}\",\"fee_bps\":{},\"lp_shares\":\"{}\",\"invariants\":{{\"TokenConservation\":\"{}\",\"AmmConstantProduct\":\"{}\",\"LpCooldownBond\":\"{}\"}}}}",
        escape_json(chain_id),
        escape_json(version),
        canonical_root,
        kappa,
        epoch_length_slots,
        amm_state.reserve_x,
        amm_state.reserve_y,
        amm_state.fee_bps,
        amm_state.lp_shares,
        InvariantId::TokenConservation.digest(),
        InvariantId::AmmConstantProduct.digest(),
        InvariantId::LpCooldownBond.digest(),
    ))
}

/// Generates a fresh post-quantum WOTS+/MSS wallet from 32 bytes of CSPRNG entropy.
pub fn create_pq_wallet_impl(seed_bytes: &[u8]) -> Result<String, String> {
    if seed_bytes.len() != 32 {
        return Err("expected 32-byte CSPRNG seed".to_string());
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(seed_bytes);
    let kp = PqKeypair::from_seed(seed, DEFAULT_MSS_HEIGHT).map_err(|e| e.to_string())?;
    let pk = kp.public_key();
    let pk_hash = pk.key_hash();
    let addr = format_mote_address(&pk_hash);
    Ok(format!(
        "{{\"address\":\"{}\",\"pubkey_hash\":\"{}\",\"mss_root\":\"{}\",\"pub_seed\":\"{}\",\"tree_height\":{},\"ots_remaining\":{},\"seed_hex\":\"{}\"}}",
        addr,
        pk_hash,
        pk.root,
        pk.pub_seed,
        pk.tree_height,
        kp.remaining_signatures(),
        to_hex(&seed),
    ))
}

/// Generates a real client-side Proof-Carrying State Transition (`mote-prover`) and optionally
/// folds an updated `BlockProof` for shared AMM transitions.
pub fn prove_and_submit_transition_impl(
    invariant: &str,
    payload_json: &str,
    entropy: &[u8],
) -> Result<String, String> {
    let val = parse_json(payload_json).map_err(|e| format!("invalid payload JSON: {e}"))?;
    let seed = match val.as_object()?.get("seed_hex") {
        Some(JsonValue::Str(hex)) => {
            let mut raw = from_hex(hex)?;
            if raw.len() != 32 {
                raw.fill(0);
                return Err("seed_hex must decode to 32 bytes".to_string());
            }
            let mut s = [0u8; 32];
            s.copy_from_slice(&raw);
            raw.fill(0);
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
            let _ = core::hint::black_box(raw.as_slice());
            s
        }
        Some(JsonValue::Null) | None => {
            if entropy.len() == 32 {
                let mut s = [0u8; 32];
                s.copy_from_slice(entropy);
                s
            } else {
                return Err("missing 32-byte CSPRNG entropy or seed_hex".to_string());
            }
        }
        Some(_) => return Err("field 'seed_hex' must be a hex string".to_string()),
    };

    let fee = val.get_u64_or("fee", 100)?;
    let slot = val.get_u64_or("slot", 0)?;
    let prev_slot_txs = val.get_u64_or("total_txs", slot)?;
    let ots_index = val.get_u64_or("ots_index", 0)?;
    let max_leaves = 1u64 << DEFAULT_MSS_HEIGHT;
    if ots_index >= max_leaves {
        return Err("OTS keypair exhausted; rotate PQ wallet key".to_string());
    }
    let mut user_kp = PqKeypair::from_seed(seed, DEFAULT_MSS_HEIGHT).map_err(|e| e.to_string())?;
    // Advance stateful MSS cursor to requested leaf index to prevent WOTS+ leaf reuse.
    for i in 0..ots_index {
        let skip_msg = domain_hash(b"MOTE:WASM:OTS_SKIP", &[&i.to_le_bytes()]);
        user_kp.sign(&skip_msg).map_err(|e| e.to_string())?;
    }
    let pk = user_kp.public_key();
    let backend = HashStarkBackend;

    let inv_lower = invariant.trim().to_ascii_lowercase();
    match inv_lower.as_str() {
        "token" | "tokenconservation" | "causal" => {
            let balance_a = val.get_u128_or("prior_balance_a", 100)?;
            let balance_b = val.get_u128_or("prior_balance_b", 0)?;
            let amount = val.get_u128_or("amount", 10)?;
            let total_supply = val.get_u128_or(
                "total_supply",
                balance_a
                    .checked_add(balance_b)
                    .ok_or_else(|| "token total_supply overflow".to_string())?,
            )?;
            if amount > balance_a {
                return Err("insufficient balance_a for causal transfer".to_string());
            }
            let prior = TokenState {
                balance_a,
                balance_b,
                total_supply,
            };
            let next_b = balance_b
                .checked_add(amount)
                .ok_or_else(|| "balance_b overflow".to_string())?;
            let next = TokenState {
                balance_a: balance_a - amount,
                balance_b: next_b,
                total_supply,
            };
            let obj_label = val.get_str_or("object_id", "browser-causal")?;
            let obj_id = domain_hash(b"MOTE:WASM:OBJ", &[obj_label.as_bytes(), pk.key_hash().as_bytes()]);
            let version = val.get_u64_or("version", 0)?;
            let prior_obj = StateObject {
                id: obj_id,
                owner: pk.key_hash(),
                counterparty: None,
                invariant_id: InvariantId::TokenConservation.as_u32(),
                ownership: OwnershipMode::Owned,
                version,
                payload: prior.encode(),
            };
            let next_obj = StateObject {
                version: version.saturating_add(1),
                payload: next.encode(),
                ..prior_obj.clone()
            };
            let mut store = LocalStateStore::new_default().map_err(|e| e.to_string())?;
            let prior_root = store.put_object(0, prior_obj.clone()).map_err(|e| e.to_string())?;
            let witness = store.build_witness(0).map_err(|e| e.to_string())?;
            let nullifier = Nullifier::derive_for_object(&prior_obj);
            let sig = sign_tx_msg(
                &mut user_kp,
                InvariantId::TokenConservation,
                OwnershipMode::Owned,
                &obj_id,
                &prior_obj.commitment(),
                &next_obj.commitment(),
                &nullifier,
                fee,
            )?;
            let tx = prove_transition(
                &witness,
                next_obj.clone(),
                TransitionPayload::Token {
                    prior,
                    next,
                    fee_burned: 0,
                },
                OwnershipMode::Owned,
                fee,
                &pk,
                &sig,
            )
            .map_err(|e| e.to_string())?;
            kernel_verify_transition(&tx, &prior_root, &backend).map_err(|e| e.to_string())?;
            let next_root = store
                .put_object(0, next_obj.clone())
                .map_err(|e| e.to_string())?;
            let mut enc = Encoder::new();
            enc.write_transition_proof(&tx);
            let tx_bytes = enc.finish();
            let tx_hex = to_hex(&tx_bytes);
            let raw_sig_bytes = sig.serialized_size();
            let envelope_bytes = tx.stark_proof.folded_envelope_size();
            let stark_bytes = tx.stark_proof.serialized_size();
            let inner_tx_json = format!(
                "{{\"invariant\":\"TokenConservation\",\"state_root\":\"{}\",\"next_state_root\":\"{}\",\"tx_hex\":\"{}\"}}",
                prior_root, next_root, tx_hex
            );
            Ok(format!(
                "{{\"ok\":true,\"invariant\":\"TokenConservation\",\"ownership\":\"Owned\",\"slot\":{},\"prior_state_root\":\"{}\",\"state_root\":\"{}\",\"prior_commitment\":\"{}\",\"next_commitment\":\"{}\",\"nullifier\":\"{}\",\"sig_commitment\":\"{}\",\"fee\":{},\"amount\":\"{}\",\"raw_sig_bytes\":{},\"stark_size_bytes\":{},\"folded_envelope_bytes\":{},\"transition_hex\":\"{}\",\"transition_json\":{{\"invariant\":\"TokenConservation\",\"state_root\":\"{}\",\"next_state_root\":\"{}\",\"tx_hex\":\"{}\"}},\"serialized_inner_len\":{}}}",
                slot,
                prior_root,
                next_root,
                tx.prior_commitment,
                tx.next_commitment,
                tx.nullifier.digest(),
                tx.sig_commitment,
                fee,
                amount,
                raw_sig_bytes,
                stark_bytes,
                envelope_bytes,
                tx_hex,
                prior_root,
                next_root,
                tx_hex,
                inner_tx_json.len(),
            ))
        }
        "amm" | "ammconstantproduct" => {
            Err("AMM swaps are disabled until input and output assets move atomically (Item 5)".to_string())
        }
        "token_block" | "block" => {
            let (client_store, sandbox_genesis_root, tok_obj) = build_demo_sandbox_genesis()?;
            let mut owner_kp = demo_sandbox_owner_keypair()?;
            let owner_pk = owner_kp.public_key();
            let mut node_store = client_store.clone();
            let prior = TokenState::decode(&tok_obj.payload).map_err(|e| e.to_string())?;
            let amount = val.get_u128_or("amount", 10_000)?;
            let fee_u128 = u128::from(fee);
            let total_debit = amount
                .checked_add(fee_u128)
                .ok_or_else(|| "token debit overflow".to_string())?;
            if total_debit > prior.balance_a {
                return Err("insufficient genesis balance_a".to_string());
            }
            let next = TokenState {
                balance_a: prior.balance_a - total_debit,
                balance_b: prior
                    .balance_b
                    .checked_add(amount)
                    .ok_or_else(|| "balance_b overflow".to_string())?,
                total_supply: prior.total_supply - fee_u128,
            };
            let next_obj = StateObject {
                version: tok_obj.version + 1,
                payload: next.encode(),
                ..tok_obj.clone()
            };
            let witness = client_store.build_witness(0).map_err(|e| e.to_string())?;
            let nullifier = Nullifier::derive_for_object(&tok_obj);
            let sig = sign_tx_msg(
                &mut owner_kp,
                InvariantId::TokenConservation,
                OwnershipMode::Shared,
                &tok_obj.id,
                &tok_obj.commitment(),
                &next_obj.commitment(),
                &nullifier,
                fee,
            )?;
            let tx = prove_transition(
                &witness,
                next_obj.clone(),
                TransitionPayload::Token {
                    prior,
                    next,
                    fee_burned: fee_u128,
                },
                OwnershipMode::Shared,
                fee,
                &owner_pk,
                &sig,
            )
            .map_err(|e| e.to_string())?;
            kernel_verify_transition(&tx, &sandbox_genesis_root, &backend)
                .map_err(|e| e.to_string())?;

            let genesis_root = sandbox_genesis_root;

            let cid_hash = chain_id_hash(DEFAULT_CHAIN_ID);
            let mut val_entries = Vec::new();
            let mut val_kps = Vec::new();
            for name in ["folder-1", "folder-2", "folder-3"] {
                let id = folder_id_for_name(name);
                let kp = folder_keypair_for_name(name, 0)?;
                let w = compute_weight(34_000_000, 600_000, DEFAULT_KAPPA);
                val_entries.push(ValidatorEntry {
                    id,
                    public_key: kp.public_key(),
                    weight: w,
                });
                val_kps.push((id, kp));
            }
            let leader_id = leader_for_height_view(0, 0, &val_entries)
                .ok_or_else(|| "empty demo committee".to_string())?;
            let kps_cell = std::cell::RefCell::new(&mut val_kps);
            let block = fold_block(
                genesis_root,
                None,
                &mut node_store,
                std::slice::from_ref(&tx),
                &val_entries,
                &backend,
                |prop_msg| {
                    let mut kps = kps_cell.borrow_mut();
                    let (_, kp) = kps
                        .iter_mut()
                        .find(|(id, _)| *id == leader_id)
                        .ok_or(mote_prover::folder::FolderError::UnknownValidator(leader_id))?;
                    let p_sig = kp
                        .sign(&prop_msg)
                        .map_err(|_| mote_prover::folder::FolderError::StateUpdateFailed)?;
                    Ok((leader_id, p_sig))
                },
                |h, v, bh, sr| {
                    let msg = FolderVote::sign_message(&cid_hash, h, v, VotePhase::Commit, &bh, &sr);
                    let mut kps = kps_cell.borrow_mut();
                    kps.iter_mut()
                        .filter_map(|(id, kp)| {
                            kp.sign(&msg).ok().map(|s| FolderVote {
                                chain_id_hash: cid_hash,
                                folder_id: *id,
                                block_height: h,
                                view: v,
                                phase: VotePhase::Commit,
                                block_hash: bh,
                                state_root: sr,
                                signature: s,
                            })
                        })
                        .collect()
                },
            )
            .map_err(|e| e.to_string())?;

            let mut tx_enc = Encoder::new();
            tx_enc.write_transition_proof(&tx);
            let tx_hex = to_hex(&tx_enc.finish());
            let mut blk_enc = Encoder::new();
            blk_enc.write_block_proof(&block);
            let blk_hex = to_hex(&blk_enc.finish());
            let split = compute_fee_split(fee_u128);
            let new_slot = slot.saturating_add(1);
            let new_epoch = new_slot / 10;

            Ok(format!(
                "{{\"ok\":true,\"invariant\":\"TokenConservation\",\"ownership\":\"Shared\",\"slot\":{},\"epoch\":{},\"total_txs\":{},\"genesis_root\":\"{}\",\"prior_state_root\":\"{}\",\"state_root\":\"{}\",\"prior_commitment\":\"{}\",\"next_commitment\":\"{}\",\"nullifier\":\"{}\",\"sig_commitment\":\"{}\",\"fee\":{},\"fee_burned\":{},\"lp_tip\":{},\"folder_tip\":{},\"raw_sig_bytes\":{},\"stark_size_bytes\":{},\"folded_envelope_bytes\":{},\"tip_size_bytes\":{},\"full_block_bytes\":{},\"quorum_signed\":\"{}\",\"quorum_total\":\"{}\",\"transition_hex\":\"{}\",\"block_proof_hex\":\"{}\",\"transition_json\":{{\"invariant\":\"TokenConservation\",\"state_root\":\"{}\",\"next_state_root\":\"{}\",\"tx_hex\":\"{}\"}},\"block_proof_json\":{{\"genesis_root\":\"{}\",\"slot\":{},\"epoch\":{},\"state_root\":\"{}\",\"block_hex\":\"{}\"}}}}",
                new_slot,
                new_epoch,
                prev_slot_txs.saturating_add(1),
                genesis_root,
                genesis_root,
                block.state_root,
                tx.prior_commitment,
                tx.next_commitment,
                tx.nullifier.digest(),
                tx.sig_commitment,
                fee,
                split.burned,
                split.lp_tip,
                split.folder_tip,
                sig.serialized_size(),
                tx.stark_proof.serialized_size(),
                tx.stark_proof.folded_envelope_size(),
                block.tip_size_bytes(),
                block.full_proof_size_bytes(),
                block.quorum_cert.signed_weight,
                block.quorum_cert.total_weight,
                tx_hex,
                blk_hex,
                genesis_root,
                block.state_root,
                tx_hex,
                genesis_root,
                new_slot,
                new_epoch,
                block.state_root,
                blk_hex,
            ))
        }
        "lp" | "lpcooldownbond" => {
            let amount = val.get_u128_or("amount", 4_200)?;
            let prior_active = val.get_u128_or("prior_active", 0)?;
            let cur_epoch = val.get_u64_or("current_epoch", 1)?;
            let prior = LpBondState {
                active_bond: prior_active,
                unbonding_amount: 0,
                unlock_epoch: 0,
                current_epoch: cur_epoch,
                is_slashed: false,
            };
            let next_active = prior_active
                .checked_add(amount)
                .ok_or_else(|| "LP bond active_bond overflow".to_string())?;
            let next = LpBondState {
                active_bond: next_active,
                unbonding_amount: 0,
                unlock_epoch: 0,
                current_epoch: cur_epoch,
                is_slashed: false,
            };
            let obj_id = domain_hash(b"MOTE:WASM:LP", &[pk.key_hash().as_bytes()]);
            let prior_obj = StateObject {
                id: obj_id,
                owner: pk.key_hash(),
                counterparty: None,
                invariant_id: InvariantId::LpCooldownBond.as_u32(),
                ownership: OwnershipMode::Shared,
                version: 0,
                payload: prior.encode(),
            };
            let next_obj = StateObject {
                version: 1,
                payload: next.encode(),
                ..prior_obj.clone()
            };
            let mut store = LocalStateStore::new_default().map_err(|e| e.to_string())?;
            let prior_root = store.put_object(0, prior_obj.clone()).map_err(|e| e.to_string())?;
            let witness = store.build_witness(0).map_err(|e| e.to_string())?;
            let nullifier = Nullifier::derive_for_object(&prior_obj);
            let sig = sign_tx_msg(
                &mut user_kp,
                InvariantId::LpCooldownBond,
                OwnershipMode::Shared,
                &obj_id,
                &prior_obj.commitment(),
                &next_obj.commitment(),
                &nullifier,
                fee,
            )?;
            let tx = prove_transition(
                &witness,
                next_obj.clone(),
                TransitionPayload::LpBond {
                    prior,
                    next,
                    action: LpBondAction::Deposit(amount),
                },
                OwnershipMode::Shared,
                fee,
                &pk,
                &sig,
            )
            .map_err(|e| e.to_string())?;
            kernel_verify_transition(&tx, &prior_root, &backend).map_err(|e| e.to_string())?;
            let next_root = store.put_object(0, next_obj).map_err(|e| e.to_string())?;
            let mut enc = Encoder::new();
            enc.write_transition_proof(&tx);
            let tx_hex = to_hex(&enc.finish());
            Ok(format!(
                "{{\"ok\":true,\"invariant\":\"LpCooldownBond\",\"ownership\":\"Shared\",\"slot\":{},\"prior_state_root\":\"{}\",\"state_root\":\"{}\",\"prior_commitment\":\"{}\",\"next_commitment\":\"{}\",\"nullifier\":\"{}\",\"sig_commitment\":\"{}\",\"fee\":{},\"amount\":\"{}\",\"raw_sig_bytes\":{},\"stark_size_bytes\":{},\"folded_envelope_bytes\":{},\"transition_hex\":\"{}\",\"transition_json\":{{\"invariant\":\"LpCooldownBond\",\"state_root\":\"{}\",\"next_state_root\":\"{}\",\"tx_hex\":\"{}\"}}}}",
                slot,
                prior_root,
                next_root,
                tx.prior_commitment,
                tx.next_commitment,
                tx.nullifier.digest(),
                tx.sig_commitment,
                fee,
                amount,
                sig.serialized_size(),
                tx.stark_proof.serialized_size(),
                tx.stark_proof.folded_envelope_size(),
                tx_hex,
                prior_root,
                next_root,
                tx_hex,
            ))
        }
        other => Err(format!(
            "unsupported invariant '{other}' (expected token, amm, or lp)"
        )),
    }
}

/// Maximum raw input size accepted across the WASM boundary (`2 MiB`).
const MAX_WASM_INPUT_BYTES: usize = 2 * 1024 * 1024;
/// Maximum hex-encoded proof string length accepted (`4 MiB`).
const MAX_WASM_HEX_LEN: usize = 4 * 1024 * 1024;

/// Runs the real `mote-kernel` transition verifier on a serialized transition payload.
pub fn verify_transition_impl(transition_json: &str) -> Result<String, String> {
    if transition_json.len() > MAX_WASM_INPUT_BYTES {
        return Err("transition JSON exceeds max allowed size".to_string());
    }
    let val = parse_json(transition_json).map_err(|e| format!("invalid transition JSON: {e}"))?;
    let tx_hex = val.get_str("tx_hex")?;
    if tx_hex.len() > MAX_WASM_HEX_LEN {
        return Err("tx_hex exceeds max allowed size".to_string());
    }
    let state_root_hex = val.get_str("state_root")?;
    let expected_root =
        Digest::from_hex(state_root_hex).map_err(|e| format!("invalid state_root: {e}"))?;
    let raw = from_hex(tx_hex)?;
    let mut dec = Decoder::new(&raw);
    let tx: TransitionProof = dec
        .read_transition_proof()
        .map_err(|e| format!("decode transition failed: {e}"))?;
    dec.ensure_finished()
        .map_err(|e| format!("trailing transition bytes: {e}"))?;

    let backend = HashStarkBackend;
    let size_bytes = raw.len();
    let size_kb = (size_bytes as f64) / 1024.0;
    match kernel_verify_transition(&tx, &expected_root, &backend) {
        Ok(()) => Ok(format!(
            "{{\"valid\":true,\"state_root\":\"{}\",\"invariant\":\"{}\",\"nullifier\":\"{}\",\"sig_commitment\":\"{}\",\"size_bytes\":{},\"size_kb\":{:.2}}}",
            expected_root,
            tx.invariant_id.name(),
            tx.nullifier.digest(),
            tx.sig_commitment,
            size_bytes,
            size_kb,
        )),
        Err(e) => Ok(format!(
            "{{\"valid\":false,\"state_root\":\"{}\",\"invariant\":\"{}\",\"size_bytes\":{},\"size_kb\":{:.2},\"error\":\"{}\"}}",
            expected_root,
            tx.invariant_id.name(),
            size_bytes,
            size_kb,
            escape_json(&e.to_string()),
        )),
    }
}

/// Verifies a folded `BlockProof` pinned strictly against the WASM demo sandbox genesis root.
pub fn verify_genesis_to_tip_impl(block_proof_json: &str) -> Result<String, String> {
    if block_proof_json.len() > MAX_WASM_INPUT_BYTES {
        return Err("block_proof JSON exceeds max allowed size".to_string());
    }
    let val = parse_json(block_proof_json).map_err(|e| format!("invalid block_proof JSON: {e}"))?;
    let blk_hex = val.get_str("block_hex")?;
    if blk_hex.len() > MAX_WASM_HEX_LEN {
        return Err("block_hex exceeds max allowed size".to_string());
    }
    let canonical_genesis = build_demo_sandbox_genesis()?.1;
    match val.as_object()?.get("genesis_root") {
        Some(JsonValue::Str(g_hex)) => {
            let supplied =
                Digest::from_hex(g_hex).map_err(|e| format!("invalid genesis_root: {e}"))?;
            if supplied != canonical_genesis {
                return Err("genesis_root does not match WASM demo sandbox genesis".to_string());
            }
        }
        Some(JsonValue::Null) | None => {}
        Some(_) => return Err("field 'genesis_root' must be a hex string".to_string()),
    }
    let raw = from_hex(blk_hex)?;
    let mut dec = Decoder::new(&raw);
    let block: BlockProof = dec
        .read_block_proof()
        .map_err(|e| format!("decode BlockProof failed: {e}"))?;
    dec.ensure_finished()
        .map_err(|e| format!("trailing BlockProof bytes: {e}"))?;

    let mut demo_committee = Vec::new();
    for name in ["folder-1", "folder-2", "folder-3"] {
        let id = folder_id_for_name(name);
        let kp = folder_keypair_for_name(name, 0)?;
        let w = compute_weight(34_000_000, 600_000, DEFAULT_KAPPA);
        demo_committee.push(ValidatorEntry {
            id,
            public_key: kp.public_key(),
            weight: w,
        });
    }
    let backend = HashStarkBackend;
    let cid_hash = chain_id_hash(DEFAULT_CHAIN_ID);
    let tip_kb = block.tip_size_bytes() as f64 / 1024.0;
    let full_kb = block.full_proof_size_bytes() as f64 / 1024.0;
    match verify_block_proof(&block, &cid_hash, &canonical_genesis, None, &demo_committee, &backend) {
        Ok(()) => {
            // Derive slot and epoch strictly from the verified block height (never trust caller slot_hint).
            let verified_slot = block.height.saturating_add(1);
            let verified_epoch = verified_slot / 10;
            Ok(format!(
                "{{\"valid\":true,\"demo_sandbox\":true,\"genesis_root\":\"{}\",\"state_root\":\"{}\",\"height\":{},\"slot\":{},\"epoch\":{},\"block_txs\":{},\"total_txs\":{},\"nullifier_root\":\"{}\",\"qc_digest\":\"{}\",\"tip_size_kb\":{:.2},\"full_size_kb\":{:.2},\"quorum_signed\":\"{}\",\"quorum_total\":\"{}\"}}",
                block.genesis_root,
                block.state_root,
                block.height,
                verified_slot,
                verified_epoch,
                block.block_txs,
                block.total_txs,
                block.nullifier_accumulator_root,
                block.quorum_cert.digest(),
                tip_kb,
                full_kb,
                block.quorum_cert.signed_weight,
                block.quorum_cert.total_weight,
            ))
        }
        Err(e) => Ok(format!(
            "{{\"valid\":false,\"demo_sandbox\":true,\"genesis_root\":\"{}\",\"state_root\":\"{}\",\"tip_size_kb\":{:.2},\"full_size_kb\":{:.2},\"error\":\"{}\"}}",
            block.genesis_root,
            block.state_root,
            tip_kb,
            full_kb,
            escape_json(&e.to_string()),
        )),
    }
}

/// Computes exact Sybil-neutral Folder weight `W_i = min(B_i, 70 * F_i)` and cap status.
pub fn compute_folder_weight_impl(bond_usd: f64, fee_burn_90d: f64) -> String {
    let b = if bond_usd.is_finite() && bond_usd > 0.0 {
        bond_usd.round() as u128
    } else {
        0
    };
    let f = if fee_burn_90d.is_finite() && fee_burn_90d > 0.0 {
        fee_burn_90d.round() as u128
    } else {
        0
    };
    let fee_cap = f.saturating_mul(DEFAULT_KAPPA);
    let weight = compute_weight(b, f, DEFAULT_KAPPA);
    let cap_status = if b < fee_cap {
        "BOND-CAPPED"
    } else if fee_cap < b {
        "FOLD-CAPPED"
    } else {
        "BALANCED"
    };
    let ratio = if fee_cap > 0 {
        ((b as f64) / (fee_cap as f64)).min(1.0) * 100.0
    } else {
        0.0
    };
    let split = compute_fee_split(f);
    format!(
        "{{\"bond_usd\":{},\"fee_burn_90d\":{},\"kappa\":{},\"fee_cap\":{},\"effective_weight\":{},\"cap_status\":\"{}\",\"bond_coverage_pct\":{:.1},\"fee_split_70_20_10\":[{},{},{}]}}",
        b, f, DEFAULT_KAPPA, fee_cap, weight, cap_status, ratio, split.burned, split.lp_tip, split.folder_tip
    )
}

// =============================================================================
// Minimal wasm32-unknown-unknown C-ABI exports (no wasm-bindgen/crates.io needed)
// =============================================================================

#[cfg(target_arch = "wasm32")]
mod wasm_abi {
    use super::*;
    use std::cell::RefCell;

    thread_local! {
        static RESULT_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    }

    fn store_result(json: String) -> i32 {
        let Ok(len) = i32::try_from(json.len()) else {
            let fallback = "{\"__error\":\"result exceeds i32::MAX\"}".to_string();
            RESULT_BUF.with(|buf| {
                let mut guard = buf.borrow_mut();
                guard.fill(0);
                std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
                std::hint::black_box(&guard);
                *guard = fallback.into_bytes();
            });
            return -1;
        };
        RESULT_BUF.with(|buf| {
            let mut guard = buf.borrow_mut();
            guard.fill(0);
            std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
            std::hint::black_box(&guard);
            *guard = json.into_bytes();
        });
        len
    }

    fn store_err(err: String) -> i32 {
        let payload = format!("{{\"__error\":\"{}\"}}", escape_json(&err));
        let _ = store_result(payload);
        -1
    }

    #[no_mangle]
    pub extern "C" fn mote_alloc(len: usize) -> *mut u8 {
        if len == 0 || len > MAX_WASM_INPUT_BYTES {
            return std::ptr::null_mut();
        }
        let mut buf = Vec::<u8>::with_capacity(len);
        let ptr = buf.as_mut_ptr();
        std::mem::forget(buf);
        ptr
    }

    #[no_mangle]
    pub unsafe extern "C" fn mote_dealloc(ptr: *mut u8, len: usize) {
        if !ptr.is_null() && len > 0 && len <= MAX_WASM_INPUT_BYTES {
            drop(Vec::from_raw_parts(ptr, 0, len));
        }
    }

    #[no_mangle]
    pub extern "C" fn mote_result_ptr() -> *const u8 {
        RESULT_BUF.with(|buf| buf.borrow().as_ptr())
    }

    #[no_mangle]
    pub extern "C" fn mote_result_len() -> usize {
        RESULT_BUF.with(|buf| buf.borrow().len())
    }

    #[no_mangle]
    pub extern "C" fn mote_clear_result() {
        RESULT_BUF.with(|buf| {
            let mut b = buf.borrow_mut();
            b.fill(0);
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
            let _ = core::hint::black_box(b.as_slice());
            b.clear();
        });
    }

    unsafe fn read_utf8<'a>(ptr: *const u8, len: usize) -> Result<&'a str, String> {
        if len == 0 {
            return Ok("");
        }
        if ptr.is_null() || len > MAX_WASM_INPUT_BYTES {
            return Err("invalid input pointer or length".to_string());
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        std::str::from_utf8(slice).map_err(|_| "input is not valid UTF-8".to_string())
    }

    #[no_mangle]
    pub unsafe extern "C" fn mote_init_genesis(ptr: *const u8, len: usize) -> i32 {
        let s = match read_utf8(ptr, len) {
            Ok(v) => v,
            Err(e) => return store_err(e),
        };
        match init_genesis_impl(s) {
            Ok(json) => store_result(json),
            Err(e) => store_err(e),
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn mote_create_pq_wallet(seed_ptr: *const u8, seed_len: usize) -> i32 {
        if seed_ptr.is_null() || seed_len != 32 {
            return store_err("expected 32-byte seed".to_string());
        }
        let seed = std::slice::from_raw_parts(seed_ptr, seed_len);
        match create_pq_wallet_impl(seed) {
            Ok(json) => store_result(json),
            Err(e) => store_err(e),
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn mote_prove_and_submit_transition(
        inv_ptr: *const u8,
        inv_len: usize,
        payload_ptr: *const u8,
        payload_len: usize,
        ent_ptr: *const u8,
        ent_len: usize,
    ) -> i32 {
        let inv = match read_utf8(inv_ptr, inv_len) {
            Ok(v) => v,
            Err(e) => return store_err(e),
        };
        let payload = match read_utf8(payload_ptr, payload_len) {
            Ok(v) => v,
            Err(e) => return store_err(e),
        };
        if ent_ptr.is_null() || ent_len != 32 {
            return store_err("expected 32-byte CSPRNG entropy".to_string());
        }
        let entropy = std::slice::from_raw_parts(ent_ptr, ent_len);
        match prove_and_submit_transition_impl(inv, payload, entropy) {
            Ok(json) => store_result(json),
            Err(e) => store_err(e),
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn mote_verify_transition(ptr: *const u8, len: usize) -> i32 {
        let s = match read_utf8(ptr, len) {
            Ok(v) => v,
            Err(e) => return store_err(e),
        };
        match verify_transition_impl(s) {
            Ok(json) => store_result(json),
            Err(e) => store_err(e),
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn mote_verify_genesis_to_tip(ptr: *const u8, len: usize) -> i32 {
        let s = match read_utf8(ptr, len) {
            Ok(v) => v,
            Err(e) => return store_err(e),
        };
        match verify_genesis_to_tip_impl(s) {
            Ok(json) => store_result(json),
            Err(e) => store_err(e),
        }
    }

    #[no_mangle]
    pub extern "C" fn mote_compute_folder_weight(bond_usd: f64, fee_burn_90d: f64) -> i32 {
        store_result(compute_folder_weight_impl(bond_usd, fee_burn_90d))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn wasm_genesis_matches_canonical_testnet0_root() {
        let genesis_json = include_str!("../../testnet/genesis.json");
        let expected_root = build_canonical_genesis().unwrap().1.to_hex();
        let out = init_genesis_impl(genesis_json).unwrap();
        assert!(out.contains(&expected_root));
        assert!(out.contains("\"chain_id\":\"mote-testnet-0\""));
    }

    #[test]
    fn wasm_wallet_and_transition_prove_verify_and_block_roundtrip() {
        let seed = [0x42u8; 32];
        let wallet = create_pq_wallet_impl(&seed).unwrap();
        assert!(wallet.contains("\"address\":\"mote1"));

        // Causal TokenConservation transition.
        let tok_res = prove_and_submit_transition_impl(
            "token",
            "{\"amount\":25,\"prior_balance_a\":100}",
            &seed,
        )
        .unwrap();
        let tok_val = parse_json(&tok_res).unwrap();
        assert!(tok_val.get_bool_or("ok", false).unwrap());
        let tx_hex = tok_val.get_str("transition_hex").unwrap();
        let prior_root = tok_val.get_str("prior_state_root").unwrap();
        let verify_in = format!(
            "{{\"state_root\":\"{prior_root}\",\"tx_hex\":\"{tx_hex}\"}}"
        );
        let v_out = verify_transition_impl(&verify_in).unwrap();
        assert!(v_out.contains("\"valid\":true"));

        // Item 5: AMM swaps must be disabled in WASM too.
        assert!(
            prove_and_submit_transition_impl("amm", "{\"dx_in\":10000,\"slot\":0}", &seed).is_err()
        );

        // Shared TokenConservation transition + folded v3 BlockProof genesis-to-tip verification.
        let blk_res =
            prove_and_submit_transition_impl("token_block", "{\"amount\":10000,\"slot\":0}", &seed)
                .unwrap();
        let blk_val = parse_json(&blk_res).unwrap();
        let blk_hex = blk_val.get_str("block_proof_hex").unwrap();
        let g_root = blk_val.get_str("genesis_root").unwrap();
        let blk_in = format!(
            "{{\"genesis_root\":\"{g_root}\",\"slot\":1,\"block_hex\":\"{blk_hex}\"}}"
        );
        let b_out = verify_genesis_to_tip_impl(&blk_in).unwrap();
        assert!(b_out.contains("\"valid\":true"));
    }

    #[test]
    fn wasm_folder_weight_cap_status() {
        let bond_capped = compute_folder_weight_impl(50_000.0, 1_000.0);
        assert!(bond_capped.contains("\"cap_status\":\"BOND-CAPPED\""));
        assert!(bond_capped.contains("\"effective_weight\":50000"));

        let fold_capped = compute_folder_weight_impl(100_000.0, 1_000.0);
        assert!(fold_capped.contains("\"cap_status\":\"FOLD-CAPPED\""));
        assert!(fold_capped.contains("\"effective_weight\":70000"));
    }

    #[test]
    fn wasm_blocks_genesis_override_slot_spoof_missing_entropy_and_ots_exhaustion() {
        let seed = [0x55u8; 32];

        // 1. Missing genesis_state_root or whitelisted_invariants must fail closed.
        assert!(init_genesis_impl("{\"chain_id\":\"mote-testnet-0\"}").is_err());

        // 2. Missing 32-byte entropy and no seed_hex must fail closed (no static fallback key).
        assert!(prove_and_submit_transition_impl("token", "{\"amount\":5}", &[]).is_err());

        // 3. Exhausted OTS leaf index must fail closed.
        assert!(prove_and_submit_transition_impl(
            "token",
            "{\"amount\":5,\"ots_index\":8}",
            &seed
        )
        .is_err());

        // 4. Non-canonical genesis_root override and spoofed slot_hint must be rejected/ignored.
        let blk_res =
            prove_and_submit_transition_impl("token_block", "{\"amount\":10000,\"slot\":0}", &seed)
                .unwrap();
        let blk_val = parse_json(&blk_res).unwrap();
        let blk_hex = blk_val.get_str("block_proof_hex").unwrap();

        let fake_gen = format!(
            "{{\"genesis_root\":\"{}\",\"slot\":999999,\"block_hex\":\"{blk_hex}\"}}",
            "aa".repeat(32)
        );
        assert!(verify_genesis_to_tip_impl(&fake_gen).is_err());

        let spoof_slot = format!("{{\"slot\":999999,\"block_hex\":\"{blk_hex}\"}}");
        let verified = verify_genesis_to_tip_impl(&spoof_slot).unwrap();
        assert!(verified.contains("\"slot\":1,"));
    }
}
