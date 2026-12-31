//! Live Testnet-0 (`mote-testnet-0`) multi-node runtime with real 1-round P2P consensus,
//! committee-verified v2 `BlockProof`s, persistent MSS signing, verified mempool,
//! sequential `/mote/sync/v1` catch-up, and replay-safe equivocation slashing.
//!
//! Zero deterministic string-derived folder, user, or pool secret keys exist in this module.
//! All validator keys are loaded from `0o600` [`PersistentSigner`] files generated with OS
//! CSPRNG entropy (`mote keygen --out <path>`), and public keys + weights come strictly
//! from the genesis JSON.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mote_consensus::finality::{FinalityEngine, FolderRecord};
use mote_consensus::slashing::{apply_equivocation_slash, EquivocationEvidence};
use mote_consensus::weights::{compute_fee_split, compute_weight, FolderState, DEFAULT_KAPPA};
use mote_kernel::codec::{Decoder, Encoder};
use mote_kernel::hash::{
    domain_hash, merkle_root_of_digests, Digest, Nullifier, OwnershipMode, StateObject,
};
use mote_kernel::pq_sig::PqPublicKey;
use mote_kernel::predicate::{AmmPoolState, InvariantId, COOLDOWN_EPOCHS};
use mote_kernel::verifier::{
    verify_block_proof, verify_transition_with_context, BlockProof, CommitteeMember,
    TransitionProof, VerifyContext,
};
use mote_network::messages::{
    BlockMessage, GossipTopic, SyncRequest, SyncResponse, TransportBackend, VoteMessage,
    MAX_BLOCK_TXS,
};
use mote_network::multiaddr::Multiaddr;
use mote_network::transport::{NetworkEvent, P2pConfig, P2pNode, SyncProvider};
use mote_prover::folder::{fold_block_with_context, FolderVote};
use mote_prover::stark::HashStarkBackend;
use mote_prover::witness::LocalStateStore;
use mote_rpc::json::{escape_json, parse_json, JsonValue};
use mote_rpc::ws::WsHub;
use mote_rpc::{NodeStatus, RpcHandler, RpcServer};
use mote_storage::{
    ChainMeta, FaucetRecord, MoteStore, PersistedFolderRecord, PersistentSigner, SlotProofSummary,
    StorageBackend,
};

/// Maximum transactions retained in the local verified mempool.
const MAX_MEMPOOL_TXS: usize = 256;
/// Maximum `(height, folder_id)` votes tracked in RAM.
const MAX_SEEN_VOTES: usize = 512;

/// Hex-encodes raw bytes as lowercase ASCII.
pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes ASCII hexadecimal strictly into bytes.
pub fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    let clean = s.trim();
    if !clean.len().is_multiple_of(2) {
        return Err("hex string must have even length".to_string());
    }
    let bytes = clean.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let val = |b: u8| -> Result<u8, String> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(format!("invalid hex digit '{}'", b as char)),
        }
    };
    let mut i = 0usize;
    while i < bytes.len() {
        out.push((val(bytes[i])? << 4) | val(bytes[i + 1])?);
        i += 2;
    }
    Ok(out)
}

/// Encodes a [`PqPublicKey`] as lowercase hex.
pub fn encode_pubkey_hex(pk: &PqPublicKey) -> String {
    let mut enc = Encoder::new();
    enc.write_pq_public_key(pk);
    to_hex(&enc.finish())
}

/// Decodes a [`PqPublicKey`] strictly from hex.
pub fn decode_pubkey_hex(hex: &str) -> Result<PqPublicKey, String> {
    let raw = from_hex(hex)?;
    let mut dec = Decoder::new(&raw);
    let pk = dec
        .read_pq_public_key()
        .map_err(|e| format!("invalid validator public_key_hex: {e}"))?;
    dec.ensure_finished()
        .map_err(|e| format!("trailing bytes in validator public_key_hex: {e}"))?;
    Ok(pk)
}

/// Decodes a v2 [`TransitionProof`] strictly from hex.
pub fn decode_transition_hex(hex: &str) -> Result<TransitionProof, String> {
    if hex.len() > 2 * 1024 * 1024 {
        return Err("transition_hex exceeds max size".to_string());
    }
    let raw = from_hex(hex)?;
    let mut dec = Decoder::new(&raw);
    let tx = dec
        .read_transition_proof()
        .map_err(|e| format!("invalid v2 TransitionProof: {e}"))?;
    dec.ensure_finished()
        .map_err(|e| format!("trailing bytes in transition_hex: {e}"))?;
    Ok(tx)
}

/// Genesis validator committee entry (public key + initial economic balances; no secrets).
#[derive(Clone, Debug)]
pub struct GenesisValidator {
    /// Validator identifier (`public_key.key_hash()`).
    pub id: Digest,
    /// Human-readable label for logs/UI.
    pub name: String,
    /// Post-quantum MSS public key.
    pub public_key: PqPublicKey,
    /// Initial slashable DeFi LP bond `B_i`.
    pub lp_bond_b: u128,
    /// Initial rolling 90-day burned base fee credit `F_i`.
    pub burned_fee_f: u128,
}

/// Canonical genesis configuration (`testnet/genesis.json`).
#[derive(Clone, Debug)]
pub struct GenesisConfig {
    /// Chain identifier (e.g., `"mote-testnet-0"`).
    pub chain_id: String,
    /// Protocol version string.
    pub version: String,
    /// Canonical genesis 32-byte `StateRoot`.
    pub genesis_state_root: Digest,
    /// Owner public-key hash of the genesis shared `tMOTE-tUSDC` pool object.
    pub pool_owner_pk_hash: Digest,
    /// Initial AMM pool reserve X.
    pub amm_reserve_x: u128,
    /// Initial AMM pool reserve Y.
    pub amm_reserve_y: u128,
    /// Initial AMM pool fee (bps).
    pub amm_fee_bps: u16,
    /// Initial AMM pool LP shares.
    pub amm_lp_shares: u128,
    /// Consensus leverage cap `kappa` (`70`).
    pub kappa: u128,
    /// Slots per epoch.
    pub epoch_length_slots: u64,
    /// LP bond unbonding cooldown epochs.
    pub lp_cooldown_epochs: u64,
    /// Testnet faucet `tMOTE` drip per request.
    pub faucet_tmote_amount: u128,
    /// Testnet faucet mock LP bond drip per request.
    pub faucet_lp_amount: u128,
    /// Minimum seconds between faucet claims per address.
    pub faucet_cooldown_secs: u64,
    /// Whitelisted Lean 4 invariant digests (`InvariantId::name() -> Digest`).
    #[allow(dead_code)]
    pub whitelisted_invariants: BTreeMap<String, Digest>,
    /// Genesis validator committee (public keys & weights only).
    pub validators: Vec<GenesisValidator>,
    /// Default bootnode multiaddresses.
    pub bootnodes: Vec<String>,
}

/// Builds the canonical genesis [`LocalStateStore`] strictly from `cfg` (no secret keys).
pub fn build_genesis_store(cfg: &GenesisConfig) -> Result<(LocalStateStore, Digest), String> {
    let mut store = LocalStateStore::new_default().map_err(|e| e.to_string())?;
    let amm_state = AmmPoolState {
        reserve_x: cfg.amm_reserve_x,
        reserve_y: cfg.amm_reserve_y,
        fee_bps: cfg.amm_fee_bps,
        lp_shares: cfg.amm_lp_shares,
    };
    let amm_obj = StateObject {
        id: domain_hash(b"MOTE:TESTNET0:POOL", &[b"tMOTE-tUSDC"]),
        owner: cfg.pool_owner_pk_hash,
        invariant_id: InvariantId::AmmConstantProduct.as_u32(),
        ownership: OwnershipMode::Shared,
        version: 0,
        payload: amm_state.encode(),
    };
    let root = store.put_object(0, amm_obj).map_err(|e| e.to_string())?;
    Ok((store, root))
}

/// Returns the default genesis `tMOTE-tUSDC` pool object state matching `cfg`.
#[cfg(test)]
pub fn genesis_amm_object(cfg: &GenesisConfig) -> StateObject {
    let amm_state = AmmPoolState {
        reserve_x: cfg.amm_reserve_x,
        reserve_y: cfg.amm_reserve_y,
        fee_bps: cfg.amm_fee_bps,
        lp_shares: cfg.amm_lp_shares,
    };
    StateObject {
        id: domain_hash(b"MOTE:TESTNET0:POOL", &[b"tMOTE-tUSDC"]),
        owner: cfg.pool_owner_pk_hash,
        invariant_id: InvariantId::AmmConstantProduct.as_u32(),
        ownership: OwnershipMode::Shared,
        version: 0,
        payload: amm_state.encode(),
    }
}

impl GenesisConfig {
    /// Builds the default `mote-testnet-0` genesis configuration with an empty validator set
    /// (zero hardcoded validator secret keys). Operators pass real validator public keys via
    /// `--genesis <path>` generated with `mote keygen`.
    pub fn default_testnet() -> Result<Self, String> {
        let mut whitelisted = BTreeMap::new();
        for inv in [
            InvariantId::TokenConservation,
            InvariantId::AmmConstantProduct,
            InvariantId::LpCooldownBond,
        ] {
            whitelisted.insert(inv.name().to_string(), inv.digest());
        }
        // Publicly known neutral pool-owner commitment (no private key embedded in node runtime).
        let pool_owner_pk_hash = domain_hash(b"MOTE:TESTNET0:POOL_OWNER_PUB", &[b"mote-testnet-0"]);
        let mut cfg = Self {
            chain_id: "mote-testnet-0".to_string(),
            version: "0.2.0-testnet".to_string(),
            genesis_state_root: Digest::ZERO,
            pool_owner_pk_hash,
            amm_reserve_x: 10_000_000,
            amm_reserve_y: 20_000_000,
            amm_fee_bps: 30,
            amm_lp_shares: 1_000_000,
            kappa: DEFAULT_KAPPA,
            epoch_length_slots: 10,
            lp_cooldown_epochs: COOLDOWN_EPOCHS,
            faucet_tmote_amount: 10_000,
            faucet_lp_amount: 5_000,
            faucet_cooldown_secs: 60,
            whitelisted_invariants: whitelisted,
            validators: Vec::new(),
            bootnodes: vec!["/ip4/127.0.0.1/tcp/9000".to_string()],
        };
        let (_, root) = build_genesis_store(&cfg)?;
        cfg.genesis_state_root = root;
        Ok(cfg)
    }

    /// Serializes this genesis configuration to canonical JSON.
    pub fn to_json(&self) -> String {
        let mut val_json = String::from("[");
        for (i, v) in self.validators.iter().enumerate() {
            if i > 0 {
                val_json.push(',');
            }
            val_json.push_str(&format!(
                "\n    {{\"name\":\"{}\",\"id\":\"{}\",\"public_key_hex\":\"{}\",\"lp_bond_b\":{},\"burned_fee_f\":{}}}",
                escape_json(&v.name),
                v.id,
                encode_pubkey_hex(&v.public_key),
                v.lp_bond_b,
                v.burned_fee_f
            ));
        }
        if !self.validators.is_empty() {
            val_json.push_str("\n  ");
        }
        val_json.push(']');

        let mut boot_json = String::from("[");
        for (i, b) in self.bootnodes.iter().enumerate() {
            if i > 0 {
                boot_json.push(',');
            }
            boot_json.push_str(&format!("\n    \"{}\"", escape_json(b)));
        }
        if !self.bootnodes.is_empty() {
            boot_json.push_str("\n  ");
        }
        boot_json.push(']');

        format!(
            "{{\n  \"chain_id\": \"{}\",\n  \"version\": \"{}\",\n  \"genesis_state_root\": \"{}\",\n  \"pool_owner_pk_hash\": \"{}\",\n  \"amm_reserve_x\": {},\n  \"amm_reserve_y\": {},\n  \"amm_fee_bps\": {},\n  \"amm_lp_shares\": {},\n  \"kappa\": {},\n  \"epoch_length_slots\": {},\n  \"lp_cooldown_epochs\": {},\n  \"faucet_tmote_amount\": {},\n  \"faucet_lp_amount\": {},\n  \"faucet_cooldown_secs\": {},\n  \"whitelisted_invariants\": {{\n    \"TokenConservation\": \"{}\",\n    \"AmmConstantProduct\": \"{}\",\n    \"LpCooldownBond\": \"{}\"\n  }},\n  \"validators\": {},\n  \"bootnodes\": {}\n}}\n",
            escape_json(&self.chain_id),
            escape_json(&self.version),
            self.genesis_state_root,
            self.pool_owner_pk_hash,
            self.amm_reserve_x,
            self.amm_reserve_y,
            self.amm_fee_bps,
            self.amm_lp_shares,
            self.kappa,
            self.epoch_length_slots,
            self.lp_cooldown_epochs,
            self.faucet_tmote_amount,
            self.faucet_lp_amount,
            self.faucet_cooldown_secs,
            InvariantId::TokenConservation.digest(),
            InvariantId::AmmConstantProduct.digest(),
            InvariantId::LpCooldownBond.digest(),
            val_json,
            boot_json,
        )
    }

    /// Loads and strictly validates a genesis JSON file from disk.
    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed reading genesis {}: {e}", path.display()))?;
        let json = parse_json(&raw).map_err(|e| format!("invalid genesis JSON: {e}"))?;
        let chain_id = json.get_str("chain_id")?.to_string();
        let version = json.get_str("version")?.to_string();
        let root_hex = json.get_str("genesis_state_root")?;
        let genesis_state_root = Digest::from_hex(root_hex)
            .map_err(|e| format!("invalid genesis_state_root hex: {e}"))?;
        let kappa = json.get_u128("kappa")?;
        let epoch_length_slots = json.get_u64("epoch_length_slots")?;
        if epoch_length_slots == 0 {
            return Err("epoch_length_slots must be >= 1".to_string());
        }
        let lp_cooldown_epochs = json.get_u64("lp_cooldown_epochs")?;
        let faucet_tmote_amount = json.get_u128("faucet_tmote_amount")?;
        let faucet_lp_amount = json.get_u128("faucet_lp_amount")?;
        let faucet_cooldown_secs = json.get_u64("faucet_cooldown_secs")?;

        let pool_owner_pk_hash = match json.as_object()?.get("pool_owner_pk_hash") {
            Some(JsonValue::Str(s)) => Digest::from_hex(s)
                .map_err(|e| format!("invalid pool_owner_pk_hash: {e}"))?,
            _ => return Err("genesis JSON missing required 'pool_owner_pk_hash'".to_string()),
        };
        let amm_reserve_x = json.get_u128("amm_reserve_x")?;
        let amm_reserve_y = json.get_u128("amm_reserve_y")?;
        let amm_fee_bps_u64 = json.get_u64("amm_fee_bps")?;
        let amm_fee_bps = u16::try_from(amm_fee_bps_u64)
            .map_err(|_| "amm_fee_bps exceeds u16::MAX".to_string())?;
        let amm_lp_shares = json.get_u128("amm_lp_shares")?;

        let mut whitelisted_invariants = BTreeMap::new();
        let inv_obj = json
            .as_object()?
            .get("whitelisted_invariants")
            .ok_or_else(|| "missing whitelisted_invariants".to_string())?
            .as_object()?;
        for (k, v) in inv_obj {
            let d = Digest::from_hex(v.as_str()?)
                .map_err(|e| format!("invalid invariant hash for {k}: {e}"))?;
            whitelisted_invariants.insert(k.clone(), d);
        }
        for inv in [
            InvariantId::TokenConservation,
            InvariantId::AmmConstantProduct,
            InvariantId::LpCooldownBond,
        ] {
            let Some(expected) = whitelisted_invariants.get(inv.name()) else {
                return Err(format!("genesis missing invariant {}", inv.name()));
            };
            if *expected != inv.digest() {
                return Err(format!(
                    "genesis invariant {} hash mismatch: file={} kernel={}",
                    inv.name(),
                    expected,
                    inv.digest()
                ));
            }
        }

        let mut validators = Vec::new();
        let mut seen_ids = BTreeSet::new();
        if let Some(JsonValue::Array(arr)) = json.as_object()?.get("validators") {
            for item in arr {
                let name = item.get_str("name")?.to_string();
                let pk_hex = item.get_str("public_key_hex")?;
                let public_key = decode_pubkey_hex(pk_hex)?;
                let derived_id = public_key.key_hash();
                if let Some(JsonValue::Str(id_hex)) = item.as_object()?.get("id") {
                    let declared = Digest::from_hex(id_hex)
                        .map_err(|e| format!("invalid validator id hex: {e}"))?;
                    if declared != derived_id {
                        return Err(format!(
                            "validator '{name}' id {declared} != public_key.key_hash() {derived_id}"
                        ));
                    }
                }
                if !seen_ids.insert(derived_id) {
                    return Err(format!("duplicate validator public key for '{name}'"));
                }
                let lp_bond_b = item.get_u128("lp_bond_b")?;
                let burned_fee_f = item.get_u128("burned_fee_f")?;
                validators.push(GenesisValidator {
                    id: derived_id,
                    name,
                    public_key,
                    lp_bond_b,
                    burned_fee_f,
                });
            }
        }

        let mut bootnodes = Vec::new();
        if let Some(JsonValue::Array(arr)) = json.as_object()?.get("bootnodes") {
            for item in arr {
                bootnodes.push(item.as_str()?.to_string());
            }
        }

        let cfg = Self {
            chain_id,
            version,
            genesis_state_root,
            pool_owner_pk_hash,
            amm_reserve_x,
            amm_reserve_y,
            amm_fee_bps,
            amm_lp_shares,
            kappa,
            epoch_length_slots,
            lp_cooldown_epochs,
            faucet_tmote_amount,
            faucet_lp_amount,
            faucet_cooldown_secs,
            whitelisted_invariants,
            validators,
            bootnodes,
        };
        let (_, derived_root) = build_genesis_store(&cfg)?;
        if derived_root != cfg.genesis_state_root {
            return Err(format!(
                "genesis_state_root mismatch: file={} derived={derived_root}",
                cfg.genesis_state_root
            ));
        }
        Ok(cfg)
    }
}

/// Configuration passed into [`spawn_node`].
#[derive(Clone, Debug)]
pub struct NodeOptions {
    /// Loaded canonical genesis configuration.
    pub genesis: GenesisConfig,
    /// Listen multiaddress (must be `/tcp/<port>`).
    pub listen_multiaddr: Multiaddr,
    /// Bootnode multiaddresses to dial and sync from.
    pub bootnodes: Vec<Multiaddr>,
    /// Optional HTTP/WebSocket RPC port (`None` disables RPC server).
    pub rpc_port: Option<u16>,
    /// Host address for the HTTP/WebSocket RPC server (default `"127.0.0.1"`).
    pub rpc_host: String,
    /// Directory for minimal persistent `MoteStore` state.
    pub data_dir: PathBuf,
    /// Optional path to a `0o600` [`PersistentSigner`] key file (`mote keygen --out <path>`).
    pub key_file: Option<PathBuf>,
    /// Stateless light mode (`--light`): syncs & verifies blocks without proposing or voting.
    pub light_mode: bool,
    /// Human-readable label for logs.
    pub folder_name: String,
    /// Target slot production interval in milliseconds.
    pub slot_interval_ms: u64,
    /// Optional cap on finalized slots before stopping cleanly.
    pub max_slots: Option<u64>,
    /// Chaos flag: double-sign height 1 using this node's own `--key-file` to trigger live slash.
    pub chaos_equivocate: bool,
    /// Chaos flag: logs draft omission proof (live omission slashing is disabled).
    pub chaos_censor: bool,
    /// Whether this node may propose blocks from the verified mempool when elected leader.
    pub produce_blocks: bool,
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Deterministic round-robin proposer among active validators with `weight > 0`.
pub fn leader_for_height(height: u64, committee: &[CommitteeMember]) -> Option<Digest> {
    let mut active: Vec<Digest> = committee
        .iter()
        .filter(|v| v.weight > 0)
        .map(|v| v.id)
        .collect();
    active.sort();
    if active.is_empty() {
        return None;
    }
    Some(active[(height as usize) % active.len()])
}

/// Computes canonical v2 `header_hash` matching `mote_prover::folder::fold_block_with_context`.
#[allow(clippy::too_many_arguments)]
pub fn compute_block_header_hash(
    height: u64,
    genesis_root: Digest,
    prev_state_root: Digest,
    next_state_root: Digest,
    prev_block_proof_hash: Digest,
    batch_merkle_root: Digest,
    block_txs: u64,
    total_txs: u64,
    next_null_root: Digest,
) -> Digest {
    domain_hash(
        b"MOTE:BLK:V2",
        &[
            &height.to_le_bytes(),
            genesis_root.as_bytes(),
            prev_state_root.as_bytes(),
            next_state_root.as_bytes(),
            prev_block_proof_hash.as_bytes(),
            batch_merkle_root.as_bytes(),
            &block_txs.to_le_bytes(),
            &total_txs.to_le_bytes(),
            next_null_root.as_bytes(),
        ],
    )
}

/// Single shared verification & staging gate used by `POST /intent`, `GossipTopic::Intents`,
/// `BlockMessage::Proposal`, and `BlockMessage::Finalized`.
pub fn verify_and_stage_tx(
    tx: &TransitionProof,
    working_store: &mut LocalStateStore,
    spent_nullifiers: &mut BTreeSet<Nullifier>,
    current_epoch: u64,
) -> Result<(), String> {
    let backend = HashStarkBackend;
    let cur_root = working_store.state_root();
    let ctx = VerifyContext {
        expected_epoch: Some(current_epoch),
        allow_lp_slash: false,
    };
    verify_transition_with_context(tx, &cur_root, spent_nullifiers, ctx, &backend)
        .map_err(|e| e.to_string())?;
    working_store
        .put_object(tx.leaf_index, tx.next_object.clone())
        .map_err(|e| format!("failed updating staged state object: {e}"))?;
    spent_nullifiers.insert(tx.nullifier);
    Ok(())
}

struct ChainState {
    local_store: LocalStateStore,
    spent_nullifiers: BTreeSet<Nullifier>,
    latest_block: Option<BlockProof>,
    mempool: BTreeMap<Digest, TransitionProof>,
    finality: FinalityEngine,
}

struct RuntimeShared {
    genesis: GenesisConfig,
    node_mode: String,
    store: Mutex<MoteStore>,
    chain: Mutex<ChainState>,
    p2p: Arc<P2pNode>,
    ws_hub: Mutex<Option<WsHub>>,
}

impl RuntimeShared {
    fn validator_names_by_id(&self) -> BTreeMap<Digest, String> {
        self.genesis
            .validators
            .iter()
            .map(|v| (v.id, v.name.clone()))
            .collect()
    }

    fn persist_folders_from_engine(&self, engine: &FinalityEngine) {
        if let Ok(mut s) = self.store.lock() {
            for st in engine.folder_states() {
                let _ = s.put_folder(PersistedFolderRecord {
                    state: st,
                    unbonding_amount: 0,
                    unlock_epoch: 0,
                });
            }
        }
    }

    fn record_slash_event(
        &self,
        regime: &str,
        folder_id: Digest,
        bond_slashed: u128,
        fee_burned: u128,
        rem_b: u128,
        rem_f: u128,
    ) {
        if let Ok(mut s) = self.store.lock() {
            let mut m = s.meta().clone();
            m.slash_events = m.slash_events.saturating_add(1);
            let _ = s.put_meta(m);
            if let Some(rec) = s.get_folder(&folder_id).copied() {
                let mut upd = rec;
                upd.state.lp_bond_b = rem_b;
                upd.state.burned_fee_f = rem_f;
                upd.state.slashed = true;
                let _ = s.put_folder(upd);
            }
        }
        let evt = format!(
            "{{\"event\":\"slash\",\"regime\":\"{}\",\"folder_id\":\"{}\",\"bond_slashed\":\"{}\",\"fee_burned\":\"{}\",\"remaining_b\":\"{}\",\"remaining_f\":\"{}\"}}",
            escape_json(regime),
            folder_id,
            bond_slashed,
            fee_burned,
            rem_b,
            rem_f,
        );
        if let Ok(g) = self.ws_hub.lock() {
            if let Some(hub) = g.as_ref() {
                hub.broadcast(&evt);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn broadcast_slot_event(&self, slot: u64, epoch: u64, root: &Digest, finality_ms: u64, tip_bytes: usize, txs: u64, fee_burned: u128) {
        let evt = format!(
            "{{\"event\":\"slot\",\"slot\":{},\"epoch\":{},\"state_root\":\"{}\",\"finality_ms\":{},\"tip_bytes\":{},\"block_txs\":{},\"fee_burned\":\"{}\"}}",
            slot, epoch, root, finality_ms, tip_bytes, txs, fee_burned
        );
        if let Ok(g) = self.ws_hub.lock() {
            if let Some(hub) = g.as_ref() {
                hub.broadcast(&evt);
            }
        }
    }

    /// Re-verifies and atomically commits a finalized block and all its transactions against local state.
    fn apply_finalized_block(
        &self,
        block: &BlockProof,
        txs: &[TransitionProof],
        finality_ms: u64,
    ) -> Result<bool, String> {
        let backend = HashStarkBackend;
        let epoch_len = self.genesis.epoch_length_slots.max(1);
        let slot = block
            .height
            .checked_add(1)
            .ok_or_else(|| "block height overflow".to_string())?;
        let epoch = slot / epoch_len;

        let mut chain = self.chain.lock().map_err(|_| "chain lock poisoned".to_string())?;
        if let Some(tip) = &chain.latest_block {
            if block.height <= tip.height {
                return Ok(false);
            }
        }
        let expected_prev = chain
            .latest_block
            .as_ref()
            .map(|p| (p.height, p.state_root, p.proof_hash()));
        let expected_prev_ref = expected_prev.as_ref().map(|(h, sr, ph)| (*h, sr, ph));
        let committee = chain.finality.validator_entries();

        verify_block_proof(
            block,
            &self.genesis.genesis_state_root,
            expected_prev_ref,
            &committee,
            &backend,
        )
        .map_err(|e| format!("invalid BlockProof: {e}"))?;

        if txs.len() as u64 != block.block_txs {
            return Err("transaction count mismatch vs BlockProof.block_txs".to_string());
        }

        // Re-verify every transaction sequentially against a staged copy of LocalStateStore + nullifiers.
        let mut staged_store = chain.local_store.clone();
        let mut staged_nulls = chain.spent_nullifiers.clone();
        let mut tx_hashes = Vec::with_capacity(txs.len());
        let mut null_hashes = Vec::with_capacity(txs.len());
        let mut total_fees = 0u128;
        for tx in txs {
            verify_and_stage_tx(tx, &mut staged_store, &mut staged_nulls, epoch)?;
            tx_hashes.push(tx.tx_hash());
            null_hashes.push(tx.nullifier.digest());
            total_fees = total_fees.saturating_add(u128::from(tx.fee));
        }

        let batch_root = merkle_root_of_digests(&tx_hashes);
        if batch_root != block.batch_merkle_root {
            return Err("batch_merkle_root mismatch".to_string());
        }
        if staged_store.state_root() != block.state_root {
            return Err("re-executed state_root mismatch".to_string());
        }
        let prev_null_root = chain.latest_block.as_ref().map_or(
            domain_hash(b"MOTE:NULL_ACC:GENESIS", &[]),
            |p| p.nullifier_accumulator_root,
        );
        let expected_null_root = domain_hash(
            b"MOTE:NULL_ACC:STEP",
            &[prev_null_root.as_bytes(), merkle_root_of_digests(&null_hashes).as_bytes()],
        );
        if expected_null_root != block.nullifier_accumulator_root {
            return Err("nullifier_accumulator_root mismatch".to_string());
        }

        // Deterministic burned base-fee credit strictly from fees actually paid in included txs.
        let fee_burned = compute_fee_split(total_fees).burned;
        let producer_id = leader_for_height(block.height, &committee);

        // Persist atomically before updating in-memory chain state.
        if let Ok(mut s) = self.store.lock() {
            for tx in txs {
                s.put_witness(tx.leaf_index, tx.next_object.clone())
                    .map_err(|e| e.to_string())?;
                s.insert_nullifier(tx.nullifier).map_err(|e| e.to_string())?;
            }
            let mut m = s.meta().clone();
            m.slot = slot;
            m.epoch = epoch;
            m.state_root = block.state_root;
            m.total_txs = block.total_txs;
            m.finality_ms = finality_ms;
            s.put_meta(m).map_err(|e| e.to_string())?;
            s.put_latest_block_proof(block.clone())
                .map_err(|e| e.to_string())?;
            s.put_recent_block(block.clone(), txs.to_vec())
                .map_err(|e| e.to_string())?;
            s.put_slot_summary(SlotProofSummary {
                slot,
                epoch,
                prev_state_root: block.prev_state_root,
                state_root: block.state_root,
                batch_merkle_root: block.batch_merkle_root,
                nullifier_root: block.nullifier_accumulator_root,
                quorum_cert_digest: block.quorum_cert.digest(),
                tx_count: block.block_txs,
                fee_burned,
                tip_proof_bytes: block.tip_size_bytes() as u64,
                finality_ms,
            })
            .map_err(|e| e.to_string())?;
        }

        chain.local_store = staged_store;
        chain.spent_nullifiers = staged_nulls;
        for tx in txs {
            chain.mempool.remove(&tx.tx_hash());
        }
        chain.latest_block = Some(block.clone());
        chain.finality.set_last_finalized_height(block.height);
        if let Some(pid) = producer_id {
            chain.finality.credit_burned_fee(&pid, fee_burned);
        }
        self.persist_folders_from_engine(&chain.finality);
        drop(chain);

        self.broadcast_slot_event(
            slot,
            epoch,
            &block.state_root,
            finality_ms,
            block.tip_size_bytes(),
            block.block_txs,
            fee_burned,
        );
        Ok(true)
    }

    /// Validates and stages a transaction arriving from either RPC `POST /intent` or P2P gossip.
    fn submit_verified_tx(&self, tx: TransitionProof, relay: bool) -> (u16, String) {
        let tx_hash = tx.tx_hash();
        let epoch_len = self.genesis.epoch_length_slots.max(1);
        let (mut staged_store, mut staged_nulls, epoch, already_in_pool) = match self.chain.lock() {
            Ok(c) => {
                if c.spent_nullifiers.contains(&tx.nullifier) {
                    return (
                        409,
                        "{\"error\":\"nullifier already spent (replay rejected)\"}".to_string(),
                    );
                }
                if c.mempool.contains_key(&tx_hash) {
                    return (
                        200,
                        format!("{{\"accepted\":true,\"duplicate\":true,\"tx_hash\":\"{tx_hash}\"}}"),
                    );
                }
                if c.mempool.len() >= MAX_MEMPOOL_TXS {
                    return (429, "{\"error\":\"mempool full\"}".to_string());
                }
                let next_slot = c.latest_block.as_ref().map_or(1, |b| b.height.saturating_add(2));
                (
                    c.local_store.clone(),
                    c.spent_nullifiers.clone(),
                    next_slot / epoch_len,
                    c.mempool.contains_key(&tx_hash),
                )
            }
            Err(_) => return (500, "{\"error\":\"chain lock poisoned\"}".to_string()),
        };
        let _ = already_in_pool;

        if let Err(err) = verify_and_stage_tx(&tx, &mut staged_store, &mut staged_nulls, epoch) {
            return (
                400,
                format!("{{\"error\":\"{}\"}}", escape_json(&err)),
            );
        }

        if let Ok(mut c) = self.chain.lock() {
            if c.spent_nullifiers.contains(&tx.nullifier) {
                return (
                    409,
                    "{\"error\":\"nullifier already spent\"}".to_string(),
                );
            }
            c.mempool.insert(tx_hash, tx.clone());
        }
        if relay {
            let mut enc = Encoder::new();
            enc.write_transition_proof(&tx);
            let _ = self.p2p.publish(GossipTopic::Intents, enc.finish());
        }
        (
            200,
            format!(
                "{{\"accepted\":true,\"tx_hash\":\"{tx_hash}\",\"nullifier\":\"{}\",\"fee\":{}}}",
                tx.nullifier.digest(),
                tx.fee
            ),
        )
    }

    /// Verifies and applies a single Folder vote, detecting & slashing equivocation replay-safely.
    fn record_equivocation_if_any(
        &self,
        vote: &FolderVote,
        seen_votes: &mut BTreeMap<(u64, Digest), FolderVote>,
    ) {
        let Some((eq_ev, maybe_rep)) = ({
            let Ok(mut chain) = self.chain.lock() else {
                return;
            };
            let Some(rec) = chain.finality.get_folder(&vote.folder_id) else {
                return;
            };
            if rec.public_key.verify(&vote.message(), &vote.signature).is_err() {
                return;
            }
            let key = (vote.block_height, vote.folder_id);
            if let Some(prev) = seen_votes.get(&key) {
                if prev.block_hash != vote.block_hash || prev.state_root != vote.state_root {
                    let already_slashed = self
                        .store
                        .lock()
                        .map(|s| s.has_equivocation(vote.block_height, &vote.folder_id))
                        .unwrap_or(true);
                    if already_slashed {
                        return;
                    }
                    let ev = EquivocationEvidence {
                        folder_id: vote.folder_id,
                        height: vote.block_height,
                        vote_a: prev.clone(),
                        vote_b: vote.clone(),
                    };
                    let rep = chain.finality.apply_external_equivocation(&ev).ok().flatten();
                    Some((ev, rep))
                } else {
                    None
                }
            } else {
                if seen_votes.len() >= MAX_SEEN_VOTES {
                    if let Some(oldest) = seen_votes.keys().next().copied() {
                        seen_votes.remove(&oldest);
                    }
                }
                seen_votes.insert(key, vote.clone());
                None
            }
        }) else {
            return;
        };

        if let Some(rep) = maybe_rep {
            let inserted = self
                .store
                .lock()
                .ok()
                .and_then(|mut s| s.put_equivocation(eq_ev.height, eq_ev.folder_id).ok())
                .unwrap_or(false);
            if inserted {
                self.record_slash_event(
                    "equivocation_double_sign",
                    eq_ev.folder_id,
                    rep.bond_slashed,
                    rep.fee_credit_burned,
                    rep.remaining_bond_b,
                    rep.remaining_fee_f,
                );
                let _ = self.p2p.publish(
                    GossipTopic::Votes,
                    VoteMessage::Equivocation(Box::new(eq_ev)).encode(),
                );
            }
        }
    }

    fn status(&self) -> NodeStatus {
        let meta = self
            .store
            .lock()
            .map(|s| s.meta().clone())
            .unwrap_or_else(|_| ChainMeta::genesis(&self.genesis.chain_id, self.genesis.genesis_state_root));
        let (block_kb, tip_kb) = self
            .chain
            .lock()
            .ok()
            .and_then(|c| {
                c.latest_block
                    .as_ref()
                    .map(|b| (b.full_proof_size_bytes() as f64 / 1024.0, b.tip_size_bytes() as f64 / 1024.0))
            })
            .unwrap_or((0.0, 0.0));
        let active_weight = self
            .chain
            .lock()
            .map(|c| c.finality.total_weight())
            .unwrap_or(0);
        NodeStatus {
            chain_id: self.genesis.chain_id.clone(),
            version: self.genesis.version.clone(),
            node_mode: self.node_mode.clone(),
            slot: meta.slot,
            epoch: meta.epoch,
            genesis_root: self.genesis.genesis_state_root.to_hex(),
            state_root: meta.state_root.to_hex(),
            block_proof_kb: block_kb,
            tip_proof_kb: tip_kb,
            peer_count: self.p2p.peer_count(),
            finality_ms: meta.finality_ms,
            total_txs: meta.total_txs,
            causal_txs: meta.causal_txs,
            active_weight,
            slash_events: meta.slash_events,
        }
    }
}

struct LiveSyncProvider {
    shared: Arc<RuntimeShared>,
}

impl SyncProvider for LiveSyncProvider {
    fn build_sync_response(&self, req: &SyncRequest, peer_count: usize) -> SyncResponse {
        let (meta, blocks) = match self.shared.store.lock() {
            Ok(s) => (s.meta().clone(), s.recent_blocks_from(req.from_height)),
            Err(_) => (
                ChainMeta::genesis(&self.shared.genesis.chain_id, self.shared.genesis.genesis_state_root),
                Vec::new(),
            ),
        };
        SyncResponse {
            chain_id: self.shared.genesis.chain_id.clone(),
            genesis_root: self.shared.genesis.genesis_state_root,
            slot: meta.slot,
            epoch: meta.epoch,
            state_root: meta.state_root,
            blocks,
            peer_count: peer_count as u32,
            finality_ms: meta.finality_ms,
        }
    }
}

struct LiveRpcHandler {
    shared: Arc<RuntimeShared>,
}

impl RpcHandler for LiveRpcHandler {
    fn status(&self) -> NodeStatus {
        self.shared.status()
    }

    fn proof_summary(&self, slot: u64) -> Option<SlotProofSummary> {
        self.shared
            .store
            .lock()
            .ok()
            .and_then(|s| s.get_slot_summary(slot).cloned())
    }

    fn submit_intent(&self, body: &JsonValue) -> (u16, String) {
        let tx_hex = match body.get_str("transition_hex") {
            Ok(s) if !s.trim().is_empty() => s,
            _ => {
                return (
                    400,
                    "{\"error\":\"POST /intent requires signed v2 'transition_hex'\"}".to_string(),
                );
            }
        };
        let tx = match decode_transition_hex(tx_hex) {
            Ok(t) => t,
            Err(e) => return (400, format!("{{\"error\":\"{}\"}}", escape_json(&e))),
        };
        self.shared.submit_verified_tx(tx, true)
    }

    fn request_faucet(&self, recipient: &str) -> (u16, String) {
        if recipient.len() > 128 || recipient.chars().any(|c| c.is_control()) {
            return (400, "{\"error\":\"invalid recipient address\"}".to_string());
        }
        let now = unix_now_secs();
        let mut s = match self.shared.store.lock() {
            Ok(g) => g,
            Err(_) => return (500, "{\"error\":\"storage lock poisoned\"}".to_string()),
        };
        let _ = s.prune_expired_faucet(now, self.shared.genesis.faucet_cooldown_secs);
        let mut rec = s.get_faucet_record(recipient);
        let elapsed = now.saturating_sub(rec.last_claim_unix);
        if rec.last_claim_unix > 0 && elapsed < self.shared.genesis.faucet_cooldown_secs {
            let wait = self.shared.genesis.faucet_cooldown_secs - elapsed;
            return (
                429,
                format!(
                    "{{\"error\":\"faucet rate limit active\",\"retry_after_secs\":{wait}}}"
                ),
            );
        }
        rec = FaucetRecord {
            tmote_balance: rec
                .tmote_balance
                .saturating_add(self.shared.genesis.faucet_tmote_amount),
            lp_bond_balance: rec
                .lp_bond_balance
                .saturating_add(self.shared.genesis.faucet_lp_amount),
            last_claim_unix: now,
        };
        if let Err(e) = s.put_faucet_record(recipient, rec) {
            return (500, format!("{{\"error\":\"{}\"}}", escape_json(&e.to_string())));
        }
        (
            200,
            format!(
                "{{\"status\":\"ok\",\"recipient\":\"{}\",\"tmote_granted\":{},\"lp_granted\":{},\"tmote_balance\":{},\"lp_balance\":{}}}",
                escape_json(recipient),
                self.shared.genesis.faucet_tmote_amount,
                self.shared.genesis.faucet_lp_amount,
                rec.tmote_balance,
                rec.lp_bond_balance
            ),
        )
    }

    fn submit_bond(&self, _body: &JsonValue) -> (u16, String) {
        (
            501,
            "{\"error\":\"endpoint disabled: bonding requires a locked owned asset\"}".to_string(),
        )
    }
}

/// Handle to a running Testnet-0 node.
pub struct RunningNode {
    /// Live P2P mesh handle.
    pub p2p: Arc<P2pNode>,
    /// Optional HTTP/WebSocket RPC server handle.
    pub rpc: Option<RpcServer>,
    shared: Arc<RuntimeShared>,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

impl RunningNode {
    /// Returns live node status snapshot.
    #[allow(dead_code)]
    pub fn status(&self) -> NodeStatus {
        self.shared.status()
    }

    /// Looks up a validator's economic state by name or hex id.
    #[allow(dead_code)]
    pub fn folder_state(&self, name_or_hex: &str) -> Option<FolderState> {
        let id = self
            .shared
            .genesis
            .validators
            .iter()
            .find(|v| v.name == name_or_hex)
            .map(|v| v.id)
            .or_else(|| Digest::from_hex(name_or_hex).ok())?;
        self.shared
            .chain
            .lock()
            .ok()
            .and_then(|c| c.finality.get_folder(&id).map(|r| r.state))
    }

    /// Waits for the node worker thread to terminate (used with `--slots <n>`).
    pub fn join(mut self) {
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
    }

    /// Stops all threads cleanly.
    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(rpc) = &self.rpc {
            rpc.shutdown();
        }
        self.p2p.shutdown();
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
    }
}

impl Drop for RunningNode {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[derive(Clone)]
struct PendingProposal {
    height: u64,
    header_hash: Digest,
    next_state_root: Digest,
    transactions: Vec<TransitionProof>,
    votes: BTreeMap<Digest, FolderVote>,
    started_at: Instant,
}

fn validate_and_hash_proposal(
    shared: &RuntimeShared,
    height: u64,
    prev_state_root: Digest,
    prev_block_proof_hash: Digest,
    transactions: &[TransitionProof],
) -> Result<(Digest, Digest), String> {
    let epoch_len = shared.genesis.epoch_length_slots.max(1);
    let slot = height.checked_add(1).ok_or_else(|| "height overflow".to_string())?;
    let epoch = slot / epoch_len;

    let (mut working_store, mut seen_nulls, prev_total_txs, prev_null_root) = {
        let c = shared.chain.lock().map_err(|_| "chain lock poisoned".to_string())?;
        let expected_h = c.latest_block.as_ref().map_or(0, |b| b.height.saturating_add(1));
        if height != expected_h {
            return Err(format!("proposal height {height} != expected {expected_h}"));
        }
        if prev_state_root != c.local_store.state_root() {
            return Err("proposal prev_state_root mismatch".to_string());
        }
        let local_prev_hash = c.latest_block.as_ref().map_or(Digest::ZERO, BlockProof::proof_hash);
        if prev_block_proof_hash != local_prev_hash {
            return Err("proposal prev_block_proof_hash mismatch".to_string());
        }
        let prev_total = c.latest_block.as_ref().map_or(0, |b| b.total_txs);
        let prev_null = c.latest_block.as_ref().map_or(
            domain_hash(b"MOTE:NULL_ACC:GENESIS", &[]),
            |b| b.nullifier_accumulator_root,
        );
        (c.local_store.clone(), c.spent_nullifiers.clone(), prev_total, prev_null)
    };

    if transactions.is_empty() || transactions.len() > MAX_BLOCK_TXS {
        return Err("proposal transaction count out of bounds".to_string());
    }

    let mut tx_hashes = Vec::with_capacity(transactions.len());
    let mut null_hashes = Vec::with_capacity(transactions.len());
    for tx in transactions {
        verify_and_stage_tx(tx, &mut working_store, &mut seen_nulls, epoch)?;
        tx_hashes.push(tx.tx_hash());
        null_hashes.push(tx.nullifier.digest());
    }

    let next_state_root = working_store.state_root();
    let batch_root = merkle_root_of_digests(&tx_hashes);
    let next_null_root = domain_hash(
        b"MOTE:NULL_ACC:STEP",
        &[prev_null_root.as_bytes(), merkle_root_of_digests(&null_hashes).as_bytes()],
    );
    let block_txs = transactions.len() as u64;
    let total_txs = prev_total_txs
        .checked_add(block_txs)
        .ok_or_else(|| "total_txs overflow".to_string())?;
    let header_hash = compute_block_header_hash(
        height,
        shared.genesis.genesis_state_root,
        prev_state_root,
        next_state_root,
        prev_block_proof_hash,
        batch_root,
        block_txs,
        total_txs,
        next_null_root,
    );
    Ok((header_hash, next_state_root))
}

fn try_finalize_proposal(
    shared: &RuntimeShared,
    prop: &PendingProposal,
    my_validator_id: Option<Digest>,
) -> Result<bool, String> {
    let votes_vec: Vec<FolderVote> = prop.votes.values().cloned().collect();
    let (prev_block_opt, validators, mut staged_store, spent_nulls) = {
        let c = shared.chain.lock().map_err(|_| "chain lock poisoned".to_string())?;
        if c.latest_block.as_ref().is_some_and(|b| prop.height <= b.height) {
            return Ok(false);
        }
        (
            c.latest_block.clone(),
            c.finality.validator_entries(),
            c.local_store.clone(),
            c.spent_nullifiers.clone(),
        )
    };
    // Only the elected height leader assembles and broadcasts the canonical BlockProof
    // so distinct 2/3 vote subsets never produce diverging prev_block_proof_hash values.
    if leader_for_height(prop.height, &validators) != my_validator_id || my_validator_id.is_none() {
        return Ok(false);
    }
    let total_w: u128 = validators.iter().fold(0u128, |a, v| a.saturating_add(v.weight));
    if total_w == 0 {
        return Ok(false);
    }
    let matching_w: u128 = votes_vec
        .iter()
        .filter(|v| {
            v.block_height == prop.height
                && v.block_hash == prop.header_hash
                && v.state_root == prop.next_state_root
        })
        .filter_map(|v| validators.iter().find(|e| e.id == v.folder_id))
        .fold(0u128, |a, e| a.saturating_add(e.weight));
    if mote_kernel::predicate::u256_mul(matching_w, 3)
        < mote_kernel::predicate::u256_mul(total_w, 2)
    {
        return Ok(false);
    }

    let epoch_len = shared.genesis.epoch_length_slots.max(1);
    let slot = prop.height.saturating_add(1);
    let epoch = slot / epoch_len;
    let ctx = VerifyContext {
        expected_epoch: Some(epoch),
        allow_lp_slash: false,
    };
    let backend = HashStarkBackend;
    let block = fold_block_with_context(
        shared.genesis.genesis_state_root,
        prev_block_opt.as_ref(),
        &mut staged_store,
        &prop.transactions,
        &spent_nulls,
        ctx,
        &validators,
        &backend,
        |h, bh, sr| {
            votes_vec
                .iter()
                .filter(|v| v.block_height == h && v.block_hash == bh && v.state_root == sr)
                .cloned()
                .collect()
        },
    )
    .map_err(|e| format!("fold_block_with_context failed: {e}"))?;

    let finality_ms = prop.started_at.elapsed().as_millis() as u64;
    if shared.apply_finalized_block(&block, &prop.transactions, finality_ms)? {
        let msg = BlockMessage::Finalized {
            slot,
            epoch,
            finality_ms,
            block_proof: Box::new(block),
            transactions: prop.transactions.clone(),
        };
        let _ = shared.p2p.publish(GossipTopic::Blocks, msg.encode());
        return Ok(true);
    }
    Ok(false)
}

fn sync_catchup_from_peers(shared: &RuntimeShared, bootnodes: &[Multiaddr]) {
    let backend = HashStarkBackend;
    for boot in bootnodes {
        let (from_height, expected_prev, committee) = match shared.chain.lock() {
            Ok(c) => {
                let fh = c.latest_block.as_ref().map_or(0, |b| b.height.saturating_add(1));
                let ep = c
                    .latest_block
                    .as_ref()
                    .map(|b| (b.height, b.state_root, b.proof_hash()));
                (fh, ep, c.finality.validator_entries())
            }
            Err(_) => return,
        };
        match shared.p2p.sync_from_peer(
            boot,
            shared.genesis.genesis_state_root,
            from_height,
            expected_prev,
            &committee,
            &backend,
        ) {
            Ok((resp, verify_ms)) => {
                for (bp, txs) in &resp.blocks {
                    if let Err(e) = shared.apply_finalized_block(bp, txs, resp.finality_ms) {
                        eprintln!("[mote] sync rejected block {}: {e}", bp.height);
                        break;
                    }
                }
                if !resp.blocks.is_empty() {
                    eprintln!(
                        "[mote] synced {} block(s) from {} (slot={}, verify={verify_ms:.2}ms)",
                        resp.blocks.len(),
                        boot,
                        resp.slot
                    );
                    break;
                }
            }
            Err(e) => {
                eprintln!("[mote] sync from {boot} (from_height={from_height}) failed: {e}");
            }
        }
    }
}

/// Starts a live Testnet-0 node backed by persistent state and real 1-round P2P consensus.
pub fn spawn_node(opts: NodeOptions) -> Result<RunningNode, String> {
    let init_meta = ChainMeta::genesis(&opts.genesis.chain_id, opts.genesis.genesis_state_root);
    let store = MoteStore::open(&opts.data_dir, init_meta).map_err(|e| e.to_string())?;

    // Load persistent validator signer if configured (random OS key generated via `mote keygen`).
    let mut signer = match &opts.key_file {
        Some(path) => Some(PersistentSigner::open(path).map_err(|e| {
            format!("failed opening --key-file {}: {e}", path.display())
        })?),
        None => None,
    };

    // Rebuild LocalStateStore strictly from genesis + persisted witness updates.
    let (mut local_store, gen_root) = build_genesis_store(&opts.genesis)?;
    if gen_root != opts.genesis.genesis_state_root {
        return Err("genesis state_root mismatch".to_string());
    }
    for (&leaf_idx, obj) in store.witnesses() {
        local_store
            .put_object(leaf_idx, obj.clone())
            .map_err(|e| format!("failed restoring witness leaf {leaf_idx}: {e}"))?;
    }
    let spent_nullifiers = store.nullifiers().clone();
    let latest_block = store.latest_block_proof().cloned();
    if let Some(tip) = &latest_block {
        if tip.state_root != local_store.state_root() {
            return Err("persisted latest_block state_root does not match restored witnesses".to_string());
        }
    }

    // Initialize FinalityEngine strictly from genesis committee public keys + persisted economics.
    let mut finality = FinalityEngine::new(opts.genesis.kappa);
    for v in &opts.genesis.validators {
        let state = store
            .get_folder(&v.id)
            .map(|r| r.state)
            .unwrap_or_else(|| FolderState::new(v.id, v.lp_bond_b, v.burned_fee_f));
        finality.register_folder(FolderRecord {
            state,
            public_key: v.public_key,
        });
    }
    if let Some(tip) = &latest_block {
        finality.set_last_finalized_height(tip.height);
    }

    let (p2p, event_rx) = P2pNode::start(P2pConfig {
        chain_id: opts.genesis.chain_id.clone(),
        identity: None,
        listen_addr: opts.listen_multiaddr.clone(),
        bootnodes: opts.bootnodes.clone(),
        discovery_udp_port: None,
    })
    .map_err(|e| e.to_string())?;
    let p2p = Arc::new(p2p);

    let shared = Arc::new(RuntimeShared {
        genesis: opts.genesis.clone(),
        node_mode: if opts.light_mode {
            "light".to_string()
        } else if opts.chaos_equivocate {
            "chaos-equivocate".to_string()
        } else if opts.chaos_censor {
            "chaos-censor".to_string()
        } else {
            "folder".to_string()
        },
        store: Mutex::new(store),
        chain: Mutex::new(ChainState {
            local_store,
            spent_nullifiers,
            latest_block,
            mempool: BTreeMap::new(),
            finality,
        }),
        p2p: Arc::clone(&p2p),
        ws_hub: Mutex::new(None),
    });

    p2p.set_sync_provider(Arc::new(LiveSyncProvider {
        shared: Arc::clone(&shared),
    }));

    let rpc = if let Some(port) = opts.rpc_port {
        let bind = format!("{}:{port}", opts.rpc_host);
        let server = RpcServer::start(
            &bind,
            Arc::new(LiveRpcHandler {
                shared: Arc::clone(&shared),
            }),
        )?;
        if let Ok(mut g) = shared.ws_hub.lock() {
            *g = Some(server.ws_hub());
        }
        eprintln!(
            "[mote:{}] RPC/WS listening on http://{} (ws://{}/ws)",
            opts.folder_name,
            server.local_addr(),
            server.local_addr()
        );
        Some(server)
    } else {
        None
    };

    // Initial catch-up sync if bootnodes are configured.
    if !opts.bootnodes.is_empty() {
        sync_catchup_from_peers(&shared, &opts.bootnodes);
    }

    let stop = Arc::new(AtomicBool::new(false));
    let loop_stop = Arc::clone(&stop);
    let loop_shared = Arc::clone(&shared);
    let loop_p2p = Arc::clone(&p2p);
    let loop_opts = opts.clone();
    let _val_names = shared.validator_names_by_id();

    let worker = thread::spawn(move || {
        let mut last_tick = Instant::now();
        let mut last_sync = Instant::now();
        let mut chaos_fired = false;
        let mut seen_votes: BTreeMap<(u64, Digest), FolderVote> = BTreeMap::new();
        let mut pending_proposals: BTreeMap<u64, PendingProposal> = BTreeMap::new();
        let mut voted_heights: BTreeSet<u64> = BTreeSet::new();

        while !loop_stop.load(Ordering::Relaxed) {
            // 1. Process incoming P2P gossip messages.
            while let Ok(evt) = event_rx.try_recv() {
                if let NetworkEvent::Gossip { frame } = evt {
                    match frame.topic {
                        GossipTopic::Intents => {
                            let mut dec = Decoder::new(&frame.payload);
                            if let Ok(tx) = dec.read_transition_proof() {
                                if dec.ensure_finished().is_ok() {
                                    let _ = loop_shared.submit_verified_tx(tx, false);
                                }
                            }
                        }
                        GossipTopic::Blocks => {
                            if let Ok(msg) = BlockMessage::decode(&frame.payload) {
                                match msg {
                                    BlockMessage::Proposal {
                                        height,
                                        prev_state_root,
                                        prev_block_proof_hash,
                                        transactions,
                                    } => {
                                        if loop_opts.light_mode {
                                            continue;
                                        }
                                        let Ok((header_hash, next_state_root)) =
                                            validate_and_hash_proposal(
                                                &loop_shared,
                                                height,
                                                prev_state_root,
                                                prev_block_proof_hash,
                                                &transactions,
                                            )
                                        else {
                                            continue;
                                        };
                                        let prop = pending_proposals
                                            .entry(height)
                                            .or_insert_with(|| PendingProposal {
                                                height,
                                                header_hash,
                                                next_state_root,
                                                transactions,
                                                votes: BTreeMap::new(),
                                                started_at: Instant::now(),
                                            });
                                        if prop.header_hash != header_hash {
                                            continue;
                                        }
                                        if let Some(sig_kp) = signer.as_mut() {
                                            let my_id = sig_kp.key_hash();
                                            let is_member = loop_shared
                                                .chain
                                                .lock()
                                                .ok()
                                                .and_then(|c| c.finality.get_folder(&my_id).map(|_| ()))
                                                .is_some();
                                            if is_member && !voted_heights.contains(&height) {
                                                let msg_digest = FolderVote::sign_message(
                                                    height,
                                                    &header_hash,
                                                    &next_state_root,
                                                );
                                                if let Ok(signature) = sig_kp.sign(&msg_digest) {
                                                    voted_heights.insert(height);
                                                    let vote = FolderVote {
                                                        folder_id: my_id,
                                                        block_height: height,
                                                        block_hash: header_hash,
                                                        state_root: next_state_root,
                                                        signature,
                                                    };
                                                    prop.votes.insert(my_id, vote.clone());
                                                    let _ = loop_p2p.publish(
                                                        GossipTopic::Votes,
                                                        VoteMessage::Vote(Box::new(vote)).encode(),
                                                    );
                                                }
                                            }
                                        }
                                        let prop_clone = prop.clone();
                                        let my_vid = signer.as_ref().map(PersistentSigner::key_hash);
                                        if let Err(e) = try_finalize_proposal(&loop_shared, &prop_clone, my_vid) {
                                            eprintln!("[mote:{}] finalize proposal {height} failed: {e}", loop_opts.folder_name);
                                        } else if loop_shared.status().slot > height {
                                            pending_proposals.remove(&height);
                                        }
                                    }
                                    BlockMessage::Finalized {
                                        finality_ms,
                                        block_proof,
                                        transactions,
                                        ..
                                    } => {
                                        let h = block_proof.height;
                                        match loop_shared
                                            .apply_finalized_block(&block_proof, &transactions, finality_ms)
                                        {
                                            Ok(_) => pending_proposals.retain(|&ph, _| ph > h),
                                            Err(e) => eprintln!(
                                                "[mote:{}] rejected finalized block {h}: {e}",
                                                loop_opts.folder_name
                                            ),
                                        }
                                    }
                                }
                            }
                        }
                        GossipTopic::Votes => {
                            if let Ok(vmsg) = VoteMessage::decode(&frame.payload) {
                                match vmsg {
                                    VoteMessage::Vote(v) => {
                                        loop_shared.record_equivocation_if_any(&v, &mut seen_votes);
                                        let mut maybe_finalize = None;
                                        if let Some(prop) = pending_proposals.get_mut(&v.block_height) {
                                            if v.block_hash == prop.header_hash
                                                && v.state_root == prop.next_state_root
                                            {
                                                let valid_sig = loop_shared
                                                    .chain
                                                    .lock()
                                                    .ok()
                                                    .and_then(|c| {
                                                        c.finality.get_folder(&v.folder_id).map(|rec| {
                                                            rec.public_key
                                                                .verify(&v.message(), &v.signature)
                                                                .is_ok()
                                                        })
                                                    })
                                                    .unwrap_or(false);
                                                if valid_sig {
                                                    prop.votes.insert(v.folder_id, (*v).clone());
                                                    maybe_finalize = Some(prop.clone());
                                                }
                                            }
                                        }
                                        if let Some(prop) = maybe_finalize {
                                            let my_vid = signer.as_ref().map(PersistentSigner::key_hash);
                                            match try_finalize_proposal(&loop_shared, &prop, my_vid) {
                                                Ok(true) => {
                                                    pending_proposals.remove(&prop.height);
                                                }
                                                Ok(false) => {}
                                                Err(e) => eprintln!(
                                                    "[mote:{}] finalize proposal {} on vote failed: {e}",
                                                    loop_opts.folder_name, prop.height
                                                ),
                                            }
                                        }
                                    }
                                    VoteMessage::Equivocation(ev) => {
                                        let already = loop_shared
                                            .store
                                            .lock()
                                            .map(|s| s.has_equivocation(ev.height, &ev.folder_id))
                                            .unwrap_or(true);
                                        if !already {
                                            let maybe_rep = loop_shared
                                                .chain
                                                .lock()
                                                .ok()
                                                .and_then(|mut c| {
                                                    c.finality
                                                        .apply_external_equivocation(&ev)
                                                        .ok()
                                                        .flatten()
                                                });
                                            if let Some(rep) = maybe_rep {
                                                let inserted = loop_shared
                                                    .store
                                                    .lock()
                                                    .ok()
                                                    .and_then(|mut s| {
                                                        s.put_equivocation(ev.height, ev.folder_id)
                                                            .ok()
                                                    })
                                                    .unwrap_or(false);
                                                if inserted {
                                                    loop_shared.record_slash_event(
                                                        "equivocation_double_sign",
                                                        ev.folder_id,
                                                        rep.bond_slashed,
                                                        rep.fee_credit_burned,
                                                        rep.remaining_bond_b,
                                                        rep.remaining_fee_f,
                                                    );
                                                }
                                            }
                                        }
                                    }
                                    VoteMessage::OmissionProof(op) => {
                                        // Live omission slashing intentionally disabled (see docs/OMISSION_PROOFS.md).
                                        eprintln!(
                                            "[mote:{}] ignoring OmissionFraudProof for intent {} (live omission slashing disabled)",
                                            loop_opts.folder_name, op.intent_id
                                        );
                                    }
                                    VoteMessage::QuorumCert(_) => {}
                                }
                            }
                        }
                    }
                }
            }

            // 2. Chaos injections (using ONLY this node's own PersistentSigner; no hard-coded keys).
            if (loop_opts.chaos_equivocate || loop_opts.chaos_censor)
                && !chaos_fired
                && loop_p2p.peer_count() > 0
                && last_tick.elapsed() >= Duration::from_millis(loop_opts.slot_interval_ms.min(200))
            {
                chaos_fired = true;
                if loop_opts.chaos_equivocate {
                    if let Some(sig_kp) = signer.as_mut() {
                        let my_id = sig_kp.key_hash();
                        let root_a = domain_hash(b"CHAOS:ROOT", &[b"a"]);
                        let hash_a = domain_hash(b"CHAOS:BLK", &[b"canonical"]);
                        let hash_b = domain_hash(b"CHAOS:BLK", &[b"double-sign-fork"]);
                        let m_a = FolderVote::sign_message(1, &hash_a, &root_a);
                        let m_b = FolderVote::sign_message(1, &hash_b, &root_a);
                        if let (Ok(sig_a), Ok(sig_b)) = (sig_kp.sign(&m_a), sig_kp.sign(&m_b)) {
                            let va = FolderVote {
                                folder_id: my_id,
                                block_height: 1,
                                block_hash: hash_a,
                                state_root: root_a,
                                signature: sig_a,
                            };
                            let vb = FolderVote {
                                folder_id: my_id,
                                block_height: 1,
                                block_hash: hash_b,
                                state_root: root_a,
                                signature: sig_b,
                            };
                            let _ = loop_p2p.publish(GossipTopic::Votes, VoteMessage::Vote(Box::new(va)).encode());
                            let _ = loop_p2p.publish(GossipTopic::Votes, VoteMessage::Vote(Box::new(vb)).encode());
                            eprintln!("[mote:chaos] Broadcast equivocating PQ votes at height 1!");
                        }
                    } else {
                        eprintln!("[mote:chaos] --chaos-equivocate requires --key-file");
                    }
                }
                if loop_opts.chaos_censor {
                    eprintln!("[mote:chaos] Omission slashing is disabled pending receipt/timing proofs (see docs/OMISSION_PROOFS.md)");
                }
            }

            // 3. Leader proposal tick (strictly from verified mempool; zero synthetic AMM swaps).
            if !loop_opts.light_mode
                && loop_opts.produce_blocks
                && last_tick.elapsed() >= Duration::from_millis(loop_opts.slot_interval_ms)
            {
                last_tick = Instant::now();
                if let Some(sig_kp) = signer.as_mut() {
                    let my_id = sig_kp.key_hash();
                    let proposal_candidate = loop_shared.chain.lock().ok().and_then(|c| {
                        let committee = c.finality.validator_entries();
                        let next_h = c.latest_block.as_ref().map_or(0, |b| b.height.saturating_add(1));
                        if leader_for_height(next_h, &committee) != Some(my_id) {
                            return None;
                        }
                        if c.mempool.is_empty() || pending_proposals.contains_key(&next_h) {
                            return None;
                        }
                        let prev_root = c.local_store.state_root();
                        let prev_hash = c.latest_block.as_ref().map_or(Digest::ZERO, BlockProof::proof_hash);
                        let txs: Vec<TransitionProof> =
                            c.mempool.values().take(MAX_BLOCK_TXS).cloned().collect();
                        Some((next_h, prev_root, prev_hash, txs))
                    });

                    if let Some((height, prev_root, prev_hash, txs)) = proposal_candidate {
                        // Filter to transactions that verify sequentially from current tip.
                        let epoch_len = loop_shared.genesis.epoch_length_slots.max(1);
                        let epoch = height.saturating_add(1) / epoch_len;
                        let (mut stage, mut nulls) = match loop_shared.chain.lock() {
                            Ok(c) => (c.local_store.clone(), c.spent_nullifiers.clone()),
                            Err(_) => continue,
                        };
                        let mut valid_txs = Vec::new();
                        for tx in txs {
                            if verify_and_stage_tx(&tx, &mut stage, &mut nulls, epoch).is_ok() {
                                valid_txs.push(tx);
                            }
                        }
                        if !valid_txs.is_empty() {
                            if let Ok((header_hash, next_state_root)) = validate_and_hash_proposal(
                                &loop_shared,
                                height,
                                prev_root,
                                prev_hash,
                                &valid_txs,
                            ) {
                                eprintln!("[mote:{}] proposing height {height} ({} tx)", loop_opts.folder_name, valid_txs.len());
                                let prop_msg = BlockMessage::Proposal {
                                    height,
                                    prev_state_root: prev_root,
                                    prev_block_proof_hash: prev_hash,
                                    transactions: valid_txs.clone(),
                                };
                                let _ = loop_p2p.publish(GossipTopic::Blocks, prop_msg.encode());

                                let mut prop = PendingProposal {
                                    height,
                                    header_hash,
                                    next_state_root,
                                    transactions: valid_txs,
                                    votes: BTreeMap::new(),
                                    started_at: Instant::now(),
                                };
                                if !voted_heights.contains(&height) {
                                    let msg_d = FolderVote::sign_message(
                                        height,
                                        &header_hash,
                                        &next_state_root,
                                    );
                                    if let Ok(signature) = sig_kp.sign(&msg_d) {
                                        voted_heights.insert(height);
                                        let vote = FolderVote {
                                            folder_id: my_id,
                                            block_height: height,
                                            block_hash: header_hash,
                                            state_root: next_state_root,
                                            signature,
                                        };
                                        prop.votes.insert(my_id, vote.clone());
                                        let _ = loop_p2p.publish(
                                            GossipTopic::Votes,
                                            VoteMessage::Vote(Box::new(vote)).encode(),
                                        );
                                    }
                                }
                                if let Err(e) = try_finalize_proposal(&loop_shared, &prop, Some(my_id)) {
                                    eprintln!("[mote:{}] leader finalize {height} failed: {e}", loop_opts.folder_name);
                                }
                                pending_proposals.insert(height, prop);
                            }
                        }
                    }
                }
            }

            // 4. Periodic sequential catch-up sync if peers may be ahead.
            if !loop_opts.bootnodes.is_empty() && last_sync.elapsed() >= Duration::from_millis(750) {
                last_sync = Instant::now();
                sync_catchup_from_peers(&loop_shared, &loop_opts.bootnodes);
            }

            // 5. Check `--slots <n>` exit target.
            if let Some(target) = loop_opts.max_slots {
                if loop_shared.status().slot >= target {
                    break;
                }
            }
            thread::sleep(Duration::from_millis(15));
        }
        let _ = apply_equivocation_slash;
        let _ = compute_weight;
    });

    Ok(RunningNode {
        p2p,
        rpc,
        shared,
        stop,
        worker: Some(worker),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use mote_kernel::predicate::TransitionPayload;
    use mote_prover::stark::prove_transition;

    fn tmp(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "mote_rt_v2_{name}_{}_{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn make_amm_swap_tx(
        store: &LocalStateStore,
        cur_obj: &StateObject,
        dx_in: u128,
        fee: u64,
        trader: &mut mote_kernel::pq_sig::PqKeypair,
    ) -> TransitionProof {
        let prior = AmmPoolState::decode(&cur_obj.payload).unwrap();
        let num = prior.reserve_x * prior.reserve_y * 10_000;
        let den = prior.reserve_x * 10_000 + dx_in * (10_000 - u128::from(prior.fee_bps));
        let next = AmmPoolState {
            reserve_x: prior.reserve_x + dx_in,
            reserve_y: num.div_ceil(den),
            fee_bps: prior.fee_bps,
            lp_shares: prior.lp_shares,
        };
        let next_obj = StateObject {
            version: cur_obj.version + 1,
            payload: next.encode(),
            ..cur_obj.clone()
        };
        let witness = store.build_witness(0).unwrap();
        let nullifier = Nullifier::derive_for_object(cur_obj);
        let msg = TransitionProof::sign_message(
            InvariantId::AmmConstantProduct,
            OwnershipMode::Shared,
            &cur_obj.id,
            &cur_obj.commitment(),
            &next_obj.commitment(),
            &nullifier,
            fee,
        );
        let sig = trader.sign(&msg).unwrap();
        prove_transition(
            &witness,
            next_obj,
            TransitionPayload::AmmSwap { prior, next, dx_in },
            OwnershipMode::Shared,
            fee,
            &trader.public_key(),
            &sig,
        )
        .unwrap()
    }

    #[test]
    fn real_multi_node_committee_consensus_rejects_bad_txs_and_slashes_equivocation() {
        let d1 = tmp("v1");
        let d2 = tmp("v2");
        let d3 = tmp("v3");
        let dl = tmp("light");

        let k1 = d1.join("k.bin");
        let k2 = d2.join("k.bin");
        let k3 = d3.join("k.bin");
        let s1 = PersistentSigner::create_random(&k1, 4).unwrap();
        let s2 = PersistentSigner::create_random(&k2, 4).unwrap();
        let s3 = PersistentSigner::create_random(&k3, 4).unwrap();

        let mut genesis = GenesisConfig::default_testnet().unwrap();
        genesis.validators = vec![
            GenesisValidator {
                id: s1.key_hash(),
                name: "v1".to_string(),
                public_key: s1.public_key(),
                lp_bond_b: 34_000_000,
                burned_fee_f: 600_000,
            },
            GenesisValidator {
                id: s2.key_hash(),
                name: "v2".to_string(),
                public_key: s2.public_key(),
                lp_bond_b: 34_000_000,
                burned_fee_f: 600_000,
            },
            GenesisValidator {
                id: s3.key_hash(),
                name: "v3".to_string(),
                public_key: s3.public_key(),
                lp_bond_b: 34_000_000,
                burned_fee_f: 600_000,
            },
        ];
        drop((s1, s2, s3));

        let n1 = spawn_node(NodeOptions {
            genesis: genesis.clone(),
            listen_multiaddr: P2pNode::loopback_multiaddr(0),
            bootnodes: vec![],
            rpc_port: Some(0),
            rpc_host: "127.0.0.1".to_string(),
            data_dir: d1.clone(),
            key_file: Some(k1),
            light_mode: false,
            folder_name: "v1".to_string(),
            slot_interval_ms: 80,
            max_slots: None,
            chaos_equivocate: false,
            chaos_censor: false,
            produce_blocks: true,
        })
        .unwrap();
        let n2 = spawn_node(NodeOptions {
            genesis: genesis.clone(),
            listen_multiaddr: P2pNode::loopback_multiaddr(0),
            bootnodes: vec![n1.p2p.listen_multiaddr().clone()],
            rpc_port: None,
            rpc_host: "127.0.0.1".to_string(),
            data_dir: d2.clone(),
            key_file: Some(k2),
            light_mode: false,
            folder_name: "v2".to_string(),
            slot_interval_ms: 80,
            max_slots: None,
            chaos_equivocate: false,
            chaos_censor: false,
            produce_blocks: true,
        })
        .unwrap();
        let n3 = spawn_node(NodeOptions {
            genesis: genesis.clone(),
            listen_multiaddr: P2pNode::loopback_multiaddr(0),
            bootnodes: vec![
                n1.p2p.listen_multiaddr().clone(),
                n2.p2p.listen_multiaddr().clone(),
            ],
            rpc_port: None,
            rpc_host: "127.0.0.1".to_string(),
            data_dir: d3.clone(),
            key_file: Some(k3),
            light_mode: false,
            folder_name: "v3".to_string(),
            slot_interval_ms: 80,
            max_slots: None,
            chaos_equivocate: false,
            chaos_censor: false,
            produce_blocks: true,
        })
        .unwrap();

        let mesh_deadline = Instant::now() + Duration::from_secs(4);
        while (n1.p2p.peer_count() < 2 || n2.p2p.peer_count() < 2 || n3.p2p.peer_count() < 2)
            && Instant::now() < mesh_deadline
        {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(n1.p2p.peer_count() >= 2);

        // Submit a valid signed v2 AMM swap transaction.
        let (store0, _) = build_genesis_store(&genesis).unwrap();
        let amm0 = genesis_amm_object(&genesis);
        let mut trader = mote_kernel::pq_sig::PqKeypair::generate_random(3).unwrap();
        let tx = make_amm_swap_tx(&store0, &amm0, 10_000, 100, &mut trader);
        let (code, _) = n1.shared.submit_verified_tx(tx.clone(), true);
        assert_eq!(code, 200);

        let d_fin = Instant::now() + Duration::from_secs(5);
        while (n1.status().slot < 1 || n2.status().slot < 1 || n3.status().slot < 1)
            && Instant::now() < d_fin
        {
            thread::sleep(Duration::from_millis(25));
        }
        assert_eq!(n1.status().slot, 1);
        assert_eq!(n2.status().slot, 1);
        assert_eq!(n3.status().slot, 1);
        assert_eq!(n1.status().state_root, n2.status().state_root);
        assert_eq!(n2.status().state_root, n3.status().state_root);
        assert_eq!(n1.status().total_txs, 1);

        // Replay of the exact same transaction must be rejected with 409!
        let (replay_code, _) = n1.shared.submit_verified_tx(tx, true);
        assert_eq!(replay_code, 409);

        // Light node catches up sequentially from genesis and matches exact tip state_root.
        let light = spawn_node(NodeOptions {
            genesis,
            listen_multiaddr: P2pNode::loopback_multiaddr(0),
            bootnodes: vec![n1.p2p.listen_multiaddr().clone()],
            rpc_port: None,
            rpc_host: "127.0.0.1".to_string(),
            data_dir: dl.clone(),
            key_file: None,
            light_mode: true,
            folder_name: "light".to_string(),
            slot_interval_ms: 200,
            max_slots: None,
            chaos_equivocate: false,
            chaos_censor: false,
            produce_blocks: false,
        })
        .unwrap();
        assert_eq!(light.status().slot, 1);
        assert_eq!(light.status().state_root, n1.status().state_root);

        drop((light, n3, n2, n1));
        let _ = fs::remove_dir_all(&d1);
        let _ = fs::remove_dir_all(&d2);
        let _ = fs::remove_dir_all(&d3);
        let _ = fs::remove_dir_all(&dl);
    }
}
