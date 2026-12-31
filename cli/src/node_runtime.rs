//! Live Testnet-0 (`mote-testnet-0`) multi-node runtime, genesis loader, chaos injectors,
//! RPC handler wiring, and `/mote/sync/v1` provider.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mote_consensus::slashing::{
    apply_censorship_slash, apply_equivocation_slash, EquivocationEvidence, GossipWitness,
    IncludedTxRecord, OmissionFraudProof,
};
use mote_consensus::weights::{compute_fee_split, compute_weight, FolderState, DEFAULT_KAPPA};
use mote_kernel::hash::{domain_hash, Digest, Nullifier, OwnershipMode, StateObject};
use mote_kernel::pq_sig::PqKeypair;
use mote_kernel::predicate::{AmmPoolState, InvariantId, TransitionPayload, COOLDOWN_EPOCHS};
use mote_kernel::verifier::{verify_block_proof, BlockProof};
use mote_network::messages::{
    BlockMessage, GossipTopic, IntentMessage, SyncRequest, SyncResponse, TransportBackend,
    VoteMessage,
};
use mote_network::multiaddr::Multiaddr;
use mote_network::transport::{NetworkEvent, P2pConfig, P2pNode, SyncProvider};
use mote_prover::folder::{fold_block, FolderVote, ValidatorEntry};
use mote_prover::stark::{prove_transition, HashStarkBackend};
use mote_prover::witness::LocalStateStore;
use mote_rpc::json::{escape_json, parse_json, JsonValue};
use mote_rpc::ws::WsHub;
use mote_rpc::{NodeStatus, RpcHandler, RpcServer};
use mote_storage::{
    ChainMeta, MoteStore, PersistedFolderRecord, SlotProofSummary, StorageBackend,
};

/// Default faucet drip amount (`10,000 tMOTE`).
pub const DEFAULT_FAUCET_TMOTE: u128 = 10_000;
/// Default faucet mock LP bond grant (`5,000` USD-equiv `tMOTE/tUSDC`).
pub const DEFAULT_FAUCET_LP_BOND: u128 = 5_000;
/// Default faucet cooldown per recipient (`60` seconds).
pub const DEFAULT_FAUCET_COOLDOWN_SECS: u64 = 60;

/// Parsed `testnet/genesis.json` specification.
#[derive(Clone, Debug)]
pub struct GenesisConfig {
    /// Network identifier (e.g., `"mote-testnet-0"`).
    pub chain_id: String,
    /// Protocol version string.
    pub version: String,
    /// Deterministic genesis 32-byte `StateRoot`.
    pub genesis_state_root: Digest,
    /// Leverage cap `kappa` in `W_i = min(B_i, kappa * F_i)`.
    pub kappa: u128,
    /// Slots per epoch.
    pub epoch_length_slots: u64,
    /// LP withdrawal cooldown in epochs.
    pub lp_cooldown_epochs: u64,
    /// Whitelisted Lean 4 invariant names -> 32-byte digest hex.
    #[allow(dead_code)]
    pub invariants: BTreeMap<String, String>,
    /// Default bootnode multiaddresses.
    #[allow(dead_code)]
    pub bootnodes: Vec<String>,
    /// Faucet `tMOTE` drip size.
    pub faucet_tmote_amount: u128,
    /// Faucet mock LP token grant.
    pub faucet_lp_amount: u128,
    /// Faucet cooldown seconds per recipient.
    pub faucet_cooldown_secs: u64,
}

impl GenesisConfig {
    /// Computes the canonical initial `LocalStateStore` and genesis `StateRoot` for `mote-testnet-0`.
    pub fn build_genesis_state() -> Result<(LocalStateStore, Digest, StateObject, AmmPoolState), String> {
        let mut store = LocalStateStore::new_default().map_err(|e| e.to_string())?;
        let pool_owner_seed = domain_hash(b"MOTE:TESTNET0:POOL_OWNER", &[b"mote-testnet-0"]).0;
        let pool_owner_kp = PqKeypair::from_seed(pool_owner_seed, 3).map_err(|e| e.to_string())?;
        let amm_state = AmmPoolState {
            reserve_x: 10_000_000,
            reserve_y: 20_000_000,
            fee_bps: 30,
            lp_shares: 1_000_000,
        };
        let amm_obj = StateObject {
            id: domain_hash(b"MOTE:TESTNET0:POOL", &[b"tMOTE-tUSDC"]),
            owner: pool_owner_kp.key_hash(),
            invariant_id: InvariantId::AmmConstantProduct.as_u32(),
            ownership: OwnershipMode::Shared,
            version: 0,
            payload: amm_state.encode(),
        };
        let genesis_root = store.put_object(0, amm_obj.clone()).map_err(|e| e.to_string())?;
        Ok((store, genesis_root, amm_obj, amm_state))
    }

    /// Loads and validates a `genesis.json` file.
    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed reading genesis {}: {e}", path.display()))?;
        let val = parse_json(&raw).map_err(|e| format!("invalid genesis JSON: {e}"))?;
        let chain_id = val.get_str("chain_id")?.to_string();
        let version = val.get_str_or("version", "0.2.0-testnet")?.to_string();
        let root_hex = val.get_str("genesis_state_root")?;
        let genesis_state_root =
            Digest::from_hex(root_hex).map_err(|e| format!("invalid genesis_state_root: {e}"))?;
        let kappa = val.get_u128_or("kappa", DEFAULT_KAPPA)?;
        let epoch_length_slots = val.get_u64_or("epoch_length_slots", 10)?;
        if epoch_length_slots == 0 {
            return Err("epoch_length_slots must be >= 1".to_string());
        }
        let lp_cooldown_epochs = val.get_u64_or("lp_cooldown_epochs", COOLDOWN_EPOCHS)?;
        let bootnodes = val.get_str_array_or_empty("bootnodes")?;
        let faucet_tmote_amount = val.get_u128_or("faucet_tmote_amount", DEFAULT_FAUCET_TMOTE)?;
        let faucet_lp_amount = val.get_u128_or("faucet_lp_amount", DEFAULT_FAUCET_LP_BOND)?;
        let faucet_cooldown_secs =
            val.get_u64_or("faucet_cooldown_secs", DEFAULT_FAUCET_COOLDOWN_SECS)?;

        let mut invariants = BTreeMap::new();
        if let Some(JsonValue::Object(map)) = val.as_object()?.get("whitelisted_invariants") {
            for (k, v) in map {
                if let JsonValue::Str(hex) = v {
                    invariants.insert(k.clone(), hex.clone());
                }
            }
        }

        // Validate whitelisted Lean 4 invariant digests match compiled kernel predicates.
        for inv in [
            InvariantId::TokenConservation,
            InvariantId::AmmConstantProduct,
            InvariantId::LpCooldownBond,
        ] {
            if let Some(expected_hex) = invariants.get(inv.name()) {
                let actual = inv.digest().to_hex();
                if expected_hex != &actual {
                    return Err(format!(
                        "genesis invariant '{}' digest mismatch: expected {expected_hex}, kernel has {actual}",
                        inv.name()
                    ));
                }
            }
        }

        // Verify genesis root is non-zero and matches canonical derived state.
        if genesis_state_root == Digest::ZERO {
            return Err("genesis_state_root cannot be zero".to_string());
        }
        let (_, derived_root, _, _) = Self::build_genesis_state()?;
        if genesis_state_root != derived_root {
            return Err(format!(
                "genesis_state_root mismatch: config has {genesis_state_root}, derived canonical root is {derived_root}"
            ));
        }

        Ok(Self {
            chain_id,
            version,
            genesis_state_root,
            kappa,
            epoch_length_slots,
            lp_cooldown_epochs,
            invariants,
            bootnodes,
            faucet_tmote_amount,
            faucet_lp_amount,
            faucet_cooldown_secs,
        })
    }

    /// Returns a built-in default Testnet-0 config (used by `--light` when `--genesis` is omitted).
    pub fn default_testnet() -> Result<Self, String> {
        let (_, root, _, _) = Self::build_genesis_state()?;
        let mut invariants = BTreeMap::new();
        invariants.insert(
            "TokenConservation".to_string(),
            InvariantId::TokenConservation.digest().to_hex(),
        );
        invariants.insert(
            "AmmConstantProduct".to_string(),
            InvariantId::AmmConstantProduct.digest().to_hex(),
        );
        invariants.insert(
            "LpCooldownBond".to_string(),
            InvariantId::LpCooldownBond.digest().to_hex(),
        );
        Ok(Self {
            chain_id: "mote-testnet-0".to_string(),
            version: "0.2.0-testnet".to_string(),
            genesis_state_root: root,
            kappa: DEFAULT_KAPPA,
            epoch_length_slots: 10,
            lp_cooldown_epochs: COOLDOWN_EPOCHS,
            invariants,
            bootnodes: vec!["/ip4/127.0.0.1/udp/9000/quic-v1".to_string()],
            faucet_tmote_amount: DEFAULT_FAUCET_TMOTE,
            faucet_lp_amount: DEFAULT_FAUCET_LP_BOND,
            faucet_cooldown_secs: DEFAULT_FAUCET_COOLDOWN_SECS,
        })
    }
}

/// Deterministic role configuration for a running live node.
#[derive(Clone, Debug)]
pub struct NodeOptions {
    /// Genesis configuration.
    pub genesis: GenesisConfig,
    /// Listen multiaddr string.
    pub listen_multiaddr: Multiaddr,
    /// Bootnode multiaddrs to dial on startup.
    pub bootnodes: Vec<Multiaddr>,
    /// Optional HTTP/WS RPC port (e.g., `Some(8545)`).
    pub rpc_port: Option<u16>,
    /// RPC bind host (default `"127.0.0.1"`).
    pub rpc_host: String,
    /// Persistent storage directory.
    pub data_dir: PathBuf,
    /// Light stateless sync mode (`--light`).
    pub light_mode: bool,
    /// Folder label (`folder-1`, `folder-2`, `folder-3`, or `chaos`).
    pub folder_name: String,
    /// Slot interval in milliseconds.
    pub slot_interval_ms: u64,
    /// Optional max slots before clean exit (`None` runs until stopped).
    pub max_slots: Option<u64>,
    /// Chaos flag: double-sign a slot to trigger live 100% equivocation slashing over P2P.
    pub chaos_equivocate: bool,
    /// Chaos flag: omit a high-fee gossip intent to trigger live 5% omission fraud proof slashing.
    pub chaos_censor: bool,
    /// Whether this Folder node produces blocks on its slot loop (`true` for committee leader/solo).
    pub produce_blocks: bool,
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Maximum queued non-causal intents kept in memory.
const MAX_PENDING_INTENTS: usize = 1024;
/// Maximum cached votes kept for equivocation detection.
const MAX_SEEN_VOTES: usize = 4096;
/// Maximum slot age retained in `seen_votes`.
const SEEN_VOTE_RETENTION_HEIGHTS: u64 = 16;

fn folder_id_for_name(name: &str) -> Digest {
    domain_hash(b"MOTE:TESTNET0:FOLDER", &[name.as_bytes()])
}

fn folder_keypair_for_name(name: &str, window: u64) -> Result<PqKeypair, String> {
    let seed = domain_hash(
        b"MOTE:TESTNET0:FOLDER_SK",
        &[name.as_bytes(), &window.to_le_bytes()],
    )
    .0;
    PqKeypair::from_seed(seed, 3).map_err(|e| e.to_string())
}

fn folder_name_for_id(id: &Digest) -> Option<&'static str> {
    ["folder-1", "folder-2", "folder-3", "chaos"]
        .into_iter()
        .find(|name| folder_id_for_name(name) == *id)
}

fn verify_committee_equivocation(ev: &EquivocationEvidence, current_win: u64) -> bool {
    let Some(name) = folder_name_for_id(&ev.folder_id) else {
        return false;
    };
    let start = current_win.saturating_sub(4);
    let end = current_win.saturating_add(1);
    (0..=4u64).chain(start..=end).any(|w| {
        folder_keypair_for_name(name, w)
            .map(|k| ev.verify(&k.public_key()).is_ok())
            .unwrap_or(false)
    })
}

fn is_registered_committee_vote(v: &FolderVote, current_win: u64) -> bool {
    let Some(name) = folder_name_for_id(&v.folder_id) else {
        return false;
    };
    let msg = FolderVote::sign_message(v.block_height, &v.block_hash, &v.state_root);
    let start = current_win.saturating_sub(4);
    let end = current_win.saturating_add(1);
    (0..=4u64).chain(start..=end).any(|w| {
        folder_keypair_for_name(name, w)
            .map(|k| k.public_key().verify(&msg, &v.signature).is_ok())
            .unwrap_or(false)
    })
}

fn has_registered_witness(op: &OmissionFraudProof, current_win: u64) -> bool {
    let Some(&first_slot) = op.omitted_slots.first() else {
        return false;
    };
    let start = current_win.saturating_sub(4);
    let end = current_win.saturating_add(1);
    op.gossip_witnesses.iter().any(|gw| {
        gw.observed_slot <= first_slot
            && ["folder-1", "folder-2", "folder-3"].into_iter().any(|name| {
                (0..=4u64).chain(start..=end).any(|w| {
                    folder_keypair_for_name(name, w)
                        .map(|k| k.public_key() == gw.witness_pk)
                        .unwrap_or(false)
                })
            })
    })
}

struct RuntimeShared {
    genesis: GenesisConfig,
    node_mode: String,
    store: Mutex<MoteStore>,
    folders: Mutex<BTreeMap<Digest, FolderState>>,
    pending_intents: Mutex<Vec<String>>,
    p2p: Arc<P2pNode>,
    ws_hub: Mutex<Option<WsHub>>,
}

impl RuntimeShared {
    fn active_weight(&self) -> u128 {
        self.folders
            .lock()
            .map(|m| {
                m.values()
                    .fold(0u128, |acc, f| acc.saturating_add(f.weight(self.genesis.kappa)))
            })
            .unwrap_or(0)
    }

    fn emit_ws(&self, json_event: &str) {
        let maybe_hub = self.ws_hub.lock().ok().and_then(|g| g.clone());
        if let Some(hub) = maybe_hub {
            hub.broadcast(json_event);
        }
    }

    fn build_status(&self) -> NodeStatus {
        let meta = self
            .store
            .lock()
            .map(|s| s.meta().clone())
            .unwrap_or_else(|_| ChainMeta::genesis(&self.genesis.chain_id, self.genesis.genesis_state_root));
        let (block_proof_kb, tip_proof_kb) = self
            .store
            .lock()
            .ok()
            .and_then(|s| {
                s.latest_block_proof().map(|bp| {
                    (
                        bp.full_proof_size_bytes() as f64 / 1024.0,
                        bp.tip_size_bytes() as f64 / 1024.0,
                    )
                })
            })
            .unwrap_or((0.0, 0.0));
        NodeStatus {
            chain_id: meta.chain_id,
            version: self.genesis.version.clone(),
            node_mode: self.node_mode.clone(),
            slot: meta.slot,
            epoch: meta.epoch,
            genesis_root: meta.genesis_root.to_hex(),
            state_root: meta.state_root.to_hex(),
            block_proof_kb,
            tip_proof_kb,
            peer_count: self.p2p.peer_count(),
            finality_ms: meta.finality_ms,
            total_txs: meta.total_txs,
            causal_txs: meta.causal_txs,
            active_weight: self.active_weight(),
            slash_events: meta.slash_events,
        }
    }

    fn record_slash_event(&self, kind: &str, folder_id: Digest, bond_slashed: u128, fee_burned: u128, rem_b: u128, rem_f: u128) {
        if let Ok(mut s) = self.store.lock() {
            let mut m = s.meta().clone();
            m.slash_events = m.slash_events.saturating_add(1);
            let _ = s.put_meta(m);
            let (prev_missed, prev_unbonding, prev_unlock) = s
                .get_folder(&folder_id)
                .map(|r| (r.state.missed_epochs, r.unbonding_amount, r.unlock_epoch))
                .unwrap_or((0, 0, 0));
            let _ = s.put_folder(PersistedFolderRecord {
                state: FolderState {
                    id: folder_id,
                    lp_bond_b: rem_b,
                    burned_fee_f: rem_f,
                    missed_epochs: prev_missed,
                    slashed: true,
                },
                unbonding_amount: prev_unbonding,
                unlock_epoch: prev_unlock,
            });
        }
        let evt = format!(
            "{{\"event\":\"slashing_event\",\"type\":\"{}\",\"folder_id\":\"{}\",\"bond_slashed\":\"{}\",\"fee_credit_burned\":\"{}\",\"remaining_bond_b\":\"{}\",\"remaining_fee_f\":\"{}\"}}",
            escape_json(kind),
            folder_id.short_hex(),
            bond_slashed,
            fee_burned,
            rem_b,
            rem_f
        );
        self.emit_ws(&evt);
    }
}

impl SyncProvider for RuntimeShared {
    fn build_sync_response(&self, _req: &SyncRequest, peer_count: usize) -> SyncResponse {
        let (meta, bp) = match self.store.lock() {
            Ok(s) => (s.meta().clone(), s.latest_block_proof().cloned()),
            Err(_) => (
                ChainMeta::genesis(&self.genesis.chain_id, self.genesis.genesis_state_root),
                None,
            ),
        };
        SyncResponse {
            chain_id: meta.chain_id,
            genesis_root: meta.genesis_root,
            slot: meta.slot,
            epoch: meta.epoch,
            state_root: meta.state_root,
            latest_block_proof: bp,
            peer_count: peer_count as u32,
            finality_ms: meta.finality_ms,
        }
    }
}

impl RpcHandler for RuntimeShared {
    fn status(&self) -> NodeStatus {
        self.build_status()
    }

    fn proof_summary(&self, slot: u64) -> Option<SlotProofSummary> {
        self.store
            .lock()
            .ok()
            .and_then(|s| s.get_slot_summary(slot).cloned())
    }

    fn submit_intent(&self, body: &JsonValue) -> (u16, String) {
        let kind = match body.get_str_or("kind", "causal") {
            Ok(k) => k,
            Err(e) => return (400, format!("{{\"error\":\"{}\"}}", escape_json(&e))),
        };
        let amount = match body.get_u128_or("amount", 100) {
            Ok(a) => a,
            Err(e) => return (400, format!("{{\"error\":\"{}\"}}", escape_json(&e))),
        };
        let sender = match body.get_str_or("sender", "anonymous") {
            Ok(s) if !s.is_empty() && s.len() <= 128 => s,
            Ok(_) => return (400, "{\"error\":\"'sender' must be 1..=128 bytes\"}".to_string()),
            Err(e) => return (400, format!("{{\"error\":\"{}\"}}", escape_json(&e))),
        };
        let nonce = match body.get_u64_or("nonce", unix_now_secs()) {
            Ok(n) => n,
            Err(e) => return (400, format!("{{\"error\":\"{}\"}}", escape_json(&e))),
        };
        let obj_id = domain_hash(b"MOTE:RPC:OBJ", &[sender.as_bytes()]);
        let pk_hash = domain_hash(b"MOTE:RPC:PK", &[sender.as_bytes()]);
        let nullifier = Nullifier::derive(&pk_hash, &obj_id, nonce);

        // Hold store lock atomically across check-and-insert to eliminate TOCTOU double-spend races.
        {
            let mut s = match self.store.lock() {
                Ok(g) => g,
                Err(_) => return (500, "{\"error\":\"storage lock failed\"}".to_string()),
            };
            if s.has_nullifier(&nullifier) {
                return (
                    409,
                    format!(
                        "{{\"accepted\":false,\"error\":\"double-spend nullifier already spent\",\"nullifier\":\"{}\"}}",
                        nullifier.digest()
                    ),
                );
            }
            if let Err(e) = s.insert_nullifier(nullifier) {
                return (500, format!("{{\"error\":\"{}\"}}", escape_json(&e.to_string())));
            }
            if kind == "causal" {
                let mut m = s.meta().clone();
                m.causal_txs = m.causal_txs.saturating_add(1);
                if let Err(e) = s.put_meta(m) {
                    return (500, format!("{{\"error\":\"{}\"}}", escape_json(&e.to_string())));
                }
            }
        }

        let next_comm = domain_hash(
            b"MOTE:RPC:NEXT",
            &[obj_id.as_bytes(), &amount.to_le_bytes(), &nonce.to_le_bytes()],
        );

        let intent_msg = IntentMessage::CausalAnnouncement {
            object_id: obj_id,
            nullifier,
            next_commitment: next_comm,
            amount,
        };
        let msg_id = self
            .p2p
            .publish(GossipTopic::Intents, intent_msg.encode())
            .map(|d| d.to_hex())
            .unwrap_or_default();

        if kind != "causal" {
            if let Ok(mut q) = self.pending_intents.lock() {
                if q.len() >= MAX_PENDING_INTENTS {
                    q.remove(0);
                }
                q.push(msg_id.clone());
            }
        }
        self.emit_ws(&format!(
            "{{\"event\":\"proof_verified\",\"path\":\"{}\",\"nullifier\":\"{}\",\"gossip_id\":\"{}\"}}",
            escape_json(kind),
            nullifier.digest().short_hex(),
            escape_json(&msg_id)
        ));

        (
            200,
            format!(
                "{{\"accepted\":true,\"path\":\"{}\",\"gossip_id\":\"{}\",\"nullifier\":\"{}\",\"next_commitment\":\"{}\"}}",
                escape_json(kind),
                escape_json(&msg_id),
                nullifier.digest(),
                next_comm
            ),
        )
    }

    fn request_faucet(&self, recipient: &str) -> (u16, String) {
        if recipient.is_empty()
            || recipient.len() > 128
            || !recipient
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'\\' && b != b'"')
        {
            return (
                400,
                "{\"error\":\"recipient must be 1..=128 printable ASCII chars\"}".to_string(),
            );
        }
        let canonical = recipient.to_ascii_lowercase();
        let now = unix_now_secs();
        let mut store = match self.store.lock() {
            Ok(g) => g,
            Err(_) => return (500, "{\"error\":\"storage lock failed\"}".to_string()),
        };
        let mut rec = store.get_faucet_record(&canonical);
        if rec.last_claim_unix > 0
            && now.saturating_sub(rec.last_claim_unix) < self.genesis.faucet_cooldown_secs
        {
            let retry_after =
                self.genesis.faucet_cooldown_secs - now.saturating_sub(rec.last_claim_unix);
            return (
                429,
                format!(
                    "{{\"error\":\"faucet rate limit active\",\"retry_after_secs\":{retry_after}}}"
                ),
            );
        }
        rec.tmote_balance = rec
            .tmote_balance
            .saturating_add(self.genesis.faucet_tmote_amount);
        rec.lp_bond_balance = rec
            .lp_bond_balance
            .saturating_add(self.genesis.faucet_lp_amount);
        rec.last_claim_unix = now;
        let _ = store.prune_expired_faucet(now, self.genesis.faucet_cooldown_secs);
        if let Err(e) = store.put_faucet_record(&canonical, rec) {
            return (500, format!("{{\"error\":\"{}\"}}", escape_json(&e.to_string())));
        }
        drop(store);
        let next_allowed = now.saturating_add(self.genesis.faucet_cooldown_secs);
        let resp = format!(
            "{{\"status\":\"ok\",\"recipient\":\"{}\",\"tmote_granted\":{},\"lp_bond_granted\":{},\"tmote_balance\":{},\"lp_bond_balance\":{},\"next_allowed_at_unix\":{}}}",
            escape_json(&canonical),
            self.genesis.faucet_tmote_amount,
            self.genesis.faucet_lp_amount,
            rec.tmote_balance,
            rec.lp_bond_balance,
            next_allowed
        );
        self.emit_ws(&format!(
            "{{\"event\":\"faucet_grant\",\"recipient\":\"{}\",\"tmote_granted\":{}}}",
            escape_json(&canonical),
            self.genesis.faucet_tmote_amount
        ));
        (200, resp)
    }

    fn submit_bond(&self, body: &JsonValue) -> (u16, String) {
        const MAX_BOND_ADD: u128 = 1_000_000_000_000;
        let amount = match body.get_u128("amount") {
            Ok(a) if a > 0 && a <= MAX_BOND_ADD => a,
            _ => {
                return (
                    400,
                    "{\"error\":\"'amount' must be within 1..=1000000000000\"}".to_string(),
                )
            }
        };
        let pool = match body.get_str_or("pool", "tMOTE-tUSDC") {
            Ok(p) if !p.is_empty() && p.len() <= 64 => p,
            Ok(_) => return (400, "{\"error\":\"'pool' must be 1..=64 bytes\"}".to_string()),
            Err(e) => return (400, format!("{{\"error\":\"{}\"}}", escape_json(&e))),
        };
        let folder_name = match body.get_str_or("folder", "folder-1") {
            Ok(f) if folder_name_for_id(&folder_id_for_name(f)).is_some() => f,
            Ok(_) => return (400, "{\"error\":\"unknown committee folder\"}".to_string()),
            Err(e) => return (400, format!("{{\"error\":\"{}\"}}", escape_json(&e))),
        };
        let fid = folder_id_for_name(folder_name);

        let (updated_b, updated_w) = {
            let mut map = match self.folders.lock() {
                Ok(g) => g,
                Err(_) => return (500, "{\"error\":\"folder lock failed\"}".to_string()),
            };
            let current = map
                .get(&fid)
                .copied()
                .unwrap_or_else(|| FolderState::new(fid, 0, 50_000));
            if current.slashed {
                return (
                    409,
                    "{\"error\":\"cannot bond into a slashed validator seat\"}".to_string(),
                );
            }
            let mut next_state = current;
            next_state.lp_bond_b = next_state.lp_bond_b.saturating_add(amount);
            let ub = next_state.lp_bond_b;
            let uw = next_state.weight(self.genesis.kappa);
            let mut s = match self.store.lock() {
                Ok(g) => g,
                Err(_) => return (500, "{\"error\":\"storage lock failed\"}".to_string()),
            };
            let (prev_unbonding, prev_unlock) = s
                .get_folder(&fid)
                .map(|r| (r.unbonding_amount, r.unlock_epoch))
                .unwrap_or((0, s.meta().epoch.saturating_add(self.genesis.lp_cooldown_epochs)));
            if let Err(e) = s.put_folder(PersistedFolderRecord {
                state: next_state,
                unbonding_amount: prev_unbonding,
                unlock_epoch: prev_unlock,
            }) {
                return (500, format!("{{\"error\":\"{}\"}}", escape_json(&e.to_string())));
            }
            map.insert(fid, next_state);
            (ub, uw)
        };

        let resp = format!(
            "{{\"status\":\"bonded\",\"folder\":\"{}\",\"pool\":\"{}\",\"amount_added\":{},\"active_bond_b\":{},\"effective_weight\":{},\"cooldown_epochs\":{}}}",
            escape_json(folder_name),
            escape_json(pool),
            amount,
            updated_b,
            updated_w,
            self.genesis.lp_cooldown_epochs
        );
        self.emit_ws(&format!(
            "{{\"event\":\"bond_updated\",\"folder\":\"{}\",\"active_bond_b\":{}}}",
            escape_json(folder_name),
            updated_b
        ));
        (200, resp)
    }
}

/// Handle returned by [`spawn_node`] for tests and clean shutdown.
pub struct RunningNode {
    /// Underlying live P2P mesh handle.
    pub p2p: Arc<P2pNode>,
    /// Optional running RPC server.
    pub rpc: Option<RpcServer>,
    #[allow(dead_code)]
    shared: Arc<RuntimeShared>,
    stop: Arc<AtomicBool>,
    loop_handle: Option<thread::JoinHandle<()>>,
}

impl RunningNode {
    /// Returns live node status snapshot.
    #[allow(dead_code)]
    pub fn status(&self) -> NodeStatus {
        self.shared.build_status()
    }

    /// Reads a Folder's live economic state `(B_i, F_i, slashed)`.
    #[allow(dead_code)]
    pub fn folder_state(&self, name: &str) -> Option<FolderState> {
        let fid = folder_id_for_name(name);
        self.shared.folders.lock().ok().and_then(|m| m.get(&fid).copied())
    }

    /// Blocks until the node's slot loop completes (when `max_slots` is set).
    pub fn join(mut self) {
        if let Some(h) = self.loop_handle.take() {
            let _ = h.join();
        }
    }

    /// Signals background loops, P2P, and RPC servers to stop cleanly.
    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::Relaxed);
        self.p2p.shutdown();
        if let Some(rpc) = &self.rpc {
            rpc.shutdown();
        }
    }
}

impl Drop for RunningNode {
    fn drop(&mut self) {
        self.shutdown();
        if let Some(h) = self.loop_handle.take() {
            let _ = h.join();
        }
    }
}

/// Starts a real live Testnet-0 node (Folder, Light, or Chaos).
pub fn spawn_node(opts: NodeOptions) -> Result<RunningNode, String> {
    let peer_id = if opts.light_mode {
        domain_hash(b"MOTE:LIGHT", &[opts.folder_name.as_bytes(), &opts.listen_multiaddr.port.to_le_bytes()])
    } else {
        folder_id_for_name(&opts.folder_name)
    };

    let init_meta = ChainMeta::genesis(&opts.genesis.chain_id, opts.genesis.genesis_state_root);
    let store = MoteStore::open(&opts.data_dir, init_meta).map_err(|e| e.to_string())?;

    // Initialize committee state (3 honest Folders + chaos seat for adversarial slashing tests).
    let mut folders = BTreeMap::new();
    for name in ["folder-1", "folder-2", "folder-3", "chaos"] {
        let id = folder_id_for_name(name);
        let state = store
            .get_folder(&id)
            .map(|r| r.state)
            .unwrap_or_else(|| FolderState::new(id, 34_000_000, 600_000));
        folders.insert(id, state);
    }

    let (p2p, event_rx) = P2pNode::start(P2pConfig {
        chain_id: opts.genesis.chain_id.clone(),
        peer_id,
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
        folders: Mutex::new(folders),
        pending_intents: Mutex::new(Vec::new()),
        p2p: Arc::clone(&p2p),
        ws_hub: Mutex::new(None),
    });

    p2p.set_sync_provider(Arc::clone(&shared) as Arc<dyn SyncProvider>);

    let rpc = match opts.rpc_port {
        Some(port) => {
            let bind = format!("{}:{port}", opts.rpc_host);
            let server = RpcServer::start(&bind, Arc::clone(&shared) as Arc<dyn RpcHandler>)?;
            if let Ok(mut hub_slot) = shared.ws_hub.lock() {
                *hub_slot = Some(server.ws_hub());
            }
            println!(
                "[mote:{}] RPC/WS listening on http://{} (ws://{}/ws)",
                opts.folder_name,
                server.local_addr(),
                server.local_addr()
            );
            Some(server)
        }
        None => None,
    };

    // Light mode: perform immediate `/mote/sync/v1` handshake against bootnodes.
    if opts.light_mode {
        let backend = HashStarkBackend;
        let mut synced = false;
        for boot in &opts.bootnodes {
            for attempt in 0..10 {
                match p2p.sync_from_peer(boot, opts.genesis.genesis_state_root, &backend) {
                    Ok((resp, verify_ms)) => {
                        let proof_kb = resp
                            .latest_block_proof
                            .as_ref()
                            .map(|b| b.full_proof_size_bytes() as f64 / 1024.0)
                            .unwrap_or(0.0);
                        let tip_kb = resp
                            .latest_block_proof
                            .as_ref()
                            .map(|b| b.tip_size_bytes() as f64 / 1024.0)
                            .unwrap_or(0.0);
                        if let Ok(mut s) = shared.store.lock() {
                            if resp.slot >= s.meta().slot {
                                let mut meta = s.meta().clone();
                                meta.slot = resp.slot;
                                meta.epoch = resp.epoch;
                                meta.state_root = resp.state_root;
                                meta.finality_ms = resp.finality_ms;
                                let _ = s.put_meta(meta);
                                if let Some(bp) = resp.latest_block_proof {
                                    let _ = s.put_latest_block_proof(bp);
                                }
                            }
                        }
                        println!(
                            "[mote:light] Synced via /mote/sync/v1 from {boot}: slot={} state_root={} proof={proof_kb:.2}KB (tip {tip_kb:.2}KB) genesis-verify={verify_ms:.2}ms",
                            resp.slot,
                            resp.state_root.short_hex()
                        );
                        synced = true;
                        break;
                    }
                    Err(e) => {
                        if attempt == 9 {
                            eprintln!("[mote:light] sync warning from {boot}: {e}");
                        }
                        thread::sleep(Duration::from_millis(250));
                    }
                }
            }
            if synced {
                break;
            }
        }
    }

    let stop = Arc::new(AtomicBool::new(false));
    let loop_stop = Arc::clone(&stop);
    let loop_shared = Arc::clone(&shared);
    let loop_p2p = Arc::clone(&p2p);
    let loop_opts = opts.clone();

    let loop_handle = thread::spawn(move || {
        let backend = HashStarkBackend;
        let Ok((mut client_store, genesis_root, mut amm_obj, mut amm_state)) =
            GenesisConfig::build_genesis_state()
        else {
            return;
        };
        let mut node_store = client_store.clone();
        let Ok(mut user_kp) =
            PqKeypair::from_seed(domain_hash(b"MOTE:TESTNET0:USER", &[b"amm-trader"]).0, 5)
        else {
            return;
        };
        let mut prev_block: Option<BlockProof> = None;
        let mut user_window = 0u64;
        let mut last_slot_at = Instant::now();
        let mut produced_slots = 0u64;
        let mut chaos_fired = false;

        // Track incoming gossip votes for live equivocation detection.
        let mut seen_votes: BTreeMap<(u64, Digest), FolderVote> = BTreeMap::new();
        let mut seen_equivocations: std::collections::BTreeSet<(u64, Digest)> =
            std::collections::BTreeSet::new();
        let mut seen_omissions: std::collections::BTreeSet<Digest> =
            std::collections::BTreeSet::new();
        let mut seen_omissions_order: std::collections::VecDeque<Digest> =
            std::collections::VecDeque::new();

        while !loop_stop.load(Ordering::Relaxed) {
            // 1. Drain live P2P gossip events.
            while let Ok(evt) = event_rx.try_recv() {
                if let NetworkEvent::Gossip { frame } = evt {
                    match frame.topic {
                        GossipTopic::Blocks => {
                            if let Ok(bm) = BlockMessage::decode(&frame.payload) {
                                let epoch_len = loop_shared.genesis.epoch_length_slots.max(1);
                                let slot_ok = bm.block_proof.height.checked_add(1) == Some(bm.slot)
                                    && bm.epoch == bm.slot / epoch_len;
                                if slot_ok
                                    && verify_block_proof(&bm.block_proof, &genesis_root, None, &backend)
                                        .is_ok()
                                {
                                    let mut accepted = false;
                                    if let Ok(mut s) = loop_shared.store.lock() {
                                        if bm.slot > s.meta().slot {
                                            let mut m = s.meta().clone();
                                            m.slot = bm.slot;
                                            m.epoch = bm.epoch;
                                            m.state_root = bm.block_proof.state_root;
                                            m.total_txs = bm.block_proof.total_txs;
                                            m.finality_ms = bm.finality_ms;
                                            if s.put_meta(m).is_ok() {
                                                accepted = true;
                                                let _ = s.put_slot_summary(SlotProofSummary {
                                                    slot: bm.slot,
                                                    epoch: bm.epoch,
                                                    prev_state_root: bm.block_proof.prev_state_root,
                                                    state_root: bm.block_proof.state_root,
                                                    batch_merkle_root: bm.block_proof.batch_merkle_root,
                                                    nullifier_root: bm.block_proof.nullifier_accumulator_root,
                                                    quorum_cert_digest: bm.block_proof.quorum_cert.digest(),
                                                    tx_count: bm.block_proof.block_txs,
                                                    fee_burned: compute_fee_split(u128::from(bm.block_proof.block_txs) * 100).burned,
                                                    tip_proof_bytes: bm.block_proof.tip_size_bytes() as u64,
                                                    finality_ms: bm.finality_ms,
                                                });
                                                let _ = s.put_latest_block_proof(bm.block_proof.clone());
                                            }
                                        }
                                    }
                                    if accepted {
                                        loop_shared.emit_ws(&format!(
                                            "{{\"event\":\"slot_finalized\",\"slot\":{},\"epoch\":{},\"state_root\":\"{}\",\"finality_ms\":{},\"tip_proof_kb\":{:.2}}}",
                                            bm.slot,
                                            bm.epoch,
                                            bm.block_proof.state_root.short_hex(),
                                            bm.finality_ms,
                                            bm.block_proof.tip_size_bytes() as f64 / 1024.0
                                        ));
                                    }
                                }
                            }
                        }
                        GossipTopic::Votes => {
                            if let Ok(vm) = VoteMessage::decode(&frame.payload) {
                                let current_height = loop_shared
                                    .store
                                    .lock()
                                    .map(|s| s.meta().slot)
                                    .unwrap_or(0);
                                let current_win = current_height.max(produced_slots) / 6;
                                let min_height =
                                    current_height.saturating_sub(SEEN_VOTE_RETENTION_HEIGHTS);
                                seen_votes.retain(|(h, _), _| *h >= min_height);
                                seen_equivocations.retain(|(h, _)| *h >= min_height);
                                match vm {
                                    VoteMessage::Vote(v) => {
                                        let v = *v;
                                        if v.block_height < min_height
                                            || !is_registered_committee_vote(&v, current_win)
                                        {
                                            continue;
                                        }
                                        let key = (v.block_height, v.folder_id);
                                        if let Some(prev_v) = seen_votes.get(&key) {
                                            if !seen_equivocations.contains(&key)
                                                && (prev_v.block_hash != v.block_hash
                                                    || prev_v.state_root != v.state_root)
                                            {
                                                let ev = EquivocationEvidence {
                                                    folder_id: v.folder_id,
                                                    height: v.block_height,
                                                    vote_a: prev_v.clone(),
                                                    vote_b: v,
                                                };
                                                if verify_committee_equivocation(&ev, current_win) {
                                                    let (rem_b, rem_f, slashed_b, burned_f) = {
                                                        let Ok(mut fmap) = loop_shared.folders.lock() else {
                                                            continue;
                                                        };
                                                        let tot: u128 = fmap.values().fold(0u128, |a, f| a.saturating_add(f.weight(loop_shared.genesis.kappa)));
                                                        let eq_w = fmap.get(&ev.folder_id).map(|f| f.weight(loop_shared.genesis.kappa)).unwrap_or(0);
                                                        if let Some(target) = fmap.get_mut(&ev.folder_id) {
                                                            // Do not let a prior 5% censorship slash make a validator immune to 100% equivocation slash.
                                                            if target.lp_bond_b == 0 && target.burned_fee_f == 0 {
                                                                continue;
                                                            }
                                                            if let Ok(rep) = apply_equivocation_slash(target, eq_w, tot.max(1)) {
                                                                (rep.remaining_bond_b, rep.remaining_fee_f, rep.bond_slashed, rep.fee_credit_burned)
                                                            } else {
                                                                continue;
                                                            }
                                                        } else {
                                                            continue;
                                                        }
                                                    };
                                                    if seen_equivocations.len() >= MAX_SEEN_VOTES {
                                                        if let Some(oldest) =
                                                            seen_equivocations.iter().next().copied()
                                                        {
                                                            seen_equivocations.remove(&oldest);
                                                        }
                                                    }
                                                    seen_equivocations.insert(key);
                                                    loop_shared.record_slash_event("equivocation", ev.folder_id, slashed_b, burned_f, rem_b, rem_f);
                                                    let _ = loop_p2p.publish(
                                                        GossipTopic::Votes,
                                                        VoteMessage::Equivocation(Box::new(ev)).encode(),
                                                    );
                                                }
                                            }
                                        } else {
                                            if seen_votes.len() >= MAX_SEEN_VOTES {
                                                if let Some(oldest_key) = seen_votes.keys().next().copied() {
                                                    seen_votes.remove(&oldest_key);
                                                }
                                            }
                                            seen_votes.insert(key, v);
                                        }
                                    }
                                    VoteMessage::Equivocation(ev) => {
                                        let key = (ev.height, ev.folder_id);
                                        if ev.height < min_height
                                            || seen_equivocations.contains(&key)
                                            || !verify_committee_equivocation(&ev, current_win)
                                        {
                                            continue;
                                        }
                                        if let Ok(mut fmap) = loop_shared.folders.lock() {
                                            let tot: u128 = fmap.values().fold(0u128, |a, f| {
                                                a.saturating_add(f.weight(loop_shared.genesis.kappa))
                                            });
                                            let eq_w = fmap
                                                .get(&ev.folder_id)
                                                .map(|f| f.weight(loop_shared.genesis.kappa))
                                                .unwrap_or(0);
                                            if let Some(target) = fmap.get_mut(&ev.folder_id) {
                                                if target.lp_bond_b > 0 || target.burned_fee_f > 0 {
                                                    if let Ok(rep) = apply_equivocation_slash(
                                                        target,
                                                        eq_w,
                                                        tot.max(1),
                                                    ) {
                                                        if seen_equivocations.len() >= MAX_SEEN_VOTES {
                                                            if let Some(oldest) =
                                                                seen_equivocations.iter().next().copied()
                                                            {
                                                                seen_equivocations.remove(&oldest);
                                                            }
                                                        }
                                                        seen_equivocations.insert(key);
                                                        drop(fmap);
                                                        loop_shared.record_slash_event(
                                                            "equivocation",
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
                                    }
                                    VoteMessage::OmissionProof(op) => {
                                        if seen_omissions.contains(&op.intent_id)
                                            || !has_registered_witness(&op, current_win)
                                        {
                                            continue;
                                        }
                                        let cid = folder_id_for_name("chaos");
                                        let maybe_rep = loop_shared.folders.lock().ok().and_then(|mut fmap| {
                                            let target = fmap.get_mut(&cid)?;
                                            if target.lp_bond_b == 0 && target.burned_fee_f == 0 {
                                                return None;
                                            }
                                            apply_censorship_slash(target, &op).ok()
                                        });
                                        if let Some(rep) = maybe_rep {
                                            if seen_omissions.len() >= MAX_SEEN_VOTES {
                                                if let Some(oldest) = seen_omissions_order.pop_front() {
                                                    seen_omissions.remove(&oldest);
                                                }
                                            }
                                            seen_omissions.insert(op.intent_id);
                                            seen_omissions_order.push_back(op.intent_id);
                                            loop_shared.record_slash_event(
                                                "omission_censorship",
                                                cid,
                                                rep.bond_slashed,
                                                rep.fee_credit_burned,
                                                rep.remaining_bond_b,
                                                rep.remaining_fee_f,
                                            );
                                        }
                                    }
                                    VoteMessage::QuorumCert(_) => {}
                                }
                            }
                        }
                        GossipTopic::Intents => {}
                    }
                }
            }

            // 2. Chaos actions fire once connected to at least one peer over P2P.
            if (loop_opts.chaos_equivocate || loop_opts.chaos_censor)
                && !chaos_fired
                && loop_p2p.peer_count() > 0
                && last_slot_at.elapsed() >= Duration::from_millis(loop_opts.slot_interval_ms.min(200))
            {
                chaos_fired = true;
                let cid = folder_id_for_name("chaos");
                if loop_opts.chaos_equivocate {
                    if let Ok(mut ckp) = folder_keypair_for_name("chaos", 0) {
                        let root_a = domain_hash(b"CHAOS:ROOT", &[b"a"]);
                        let hash_a = domain_hash(b"CHAOS:BLK", &[b"canonical"]);
                        let hash_b = domain_hash(b"CHAOS:BLK", &[b"double-sign-fork"]);
                        let m_a = FolderVote::sign_message(1, &hash_a, &root_a);
                        let m_b = FolderVote::sign_message(1, &hash_b, &root_a);
                        if let (Ok(sig_a), Ok(sig_b)) = (ckp.sign(&m_a), ckp.sign(&m_b)) {
                            let va = FolderVote {
                                folder_id: cid,
                                block_height: 1,
                                block_hash: hash_a,
                                state_root: root_a,
                                signature: sig_a,
                            };
                            let vb = FolderVote {
                                folder_id: cid,
                                block_height: 1,
                                block_hash: hash_b,
                                state_root: root_a,
                                signature: sig_b,
                            };
                            let _ = loop_p2p.publish(GossipTopic::Votes, VoteMessage::Vote(Box::new(va)).encode());
                            let _ = loop_p2p.publish(GossipTopic::Votes, VoteMessage::Vote(Box::new(vb)).encode());
                            eprintln!("[mote:chaos] Broadcast equivocating PQ votes at height 1!");
                        }
                    }
                }
                if loop_opts.chaos_censor {
                    if let Ok(mut wkp) = folder_keypair_for_name("folder-1", 1) {
                        let intent_id = domain_hash(b"CHAOS:OMITTED", &[b"high-fee-swap"]);
                        let intent_fee = 250u128;
                        let wm = GossipWitness::sign_message(&intent_id, intent_fee, 1);
                        if let Ok(wsig) = wkp.sign(&wm) {
                            let proof = OmissionFraudProof {
                                intent_id,
                                intent_fee,
                                omitted_slots: vec![1, 2, 3, 4],
                                median_slot_fees: vec![100, 100, 100, 100],
                                lower_fee_included: vec![IncludedTxRecord {
                                    slot: 2,
                                    fee_paid: 90,
                                    tx_hash: domain_hash(b"CHAOS:LOWTX", &[b"2"]),
                                }],
                                gossip_witnesses: vec![GossipWitness {
                                    witness_pk: wkp.public_key(),
                                    observed_slot: 1,
                                    signature: wsig,
                                }],
                            };
                            let _ = loop_p2p.publish(
                                GossipTopic::Votes,
                                VoteMessage::OmissionProof(proof).encode(),
                            );
                            eprintln!("[mote:chaos] Broadcast OmissionFraudProof (4 consecutive omitted high-fee slots)!");
                        }
                    }
                }
            }

            // 3. Honest Folder block production tick.
            if !loop_opts.light_mode
                && loop_opts.produce_blocks
                && last_slot_at.elapsed() >= Duration::from_millis(loop_opts.slot_interval_ms)
            {
                last_slot_at = Instant::now();
                let start = Instant::now();
                if user_kp.remaining_signatures() == 0 {
                    user_window += 1;
                    let seed = domain_hash(
                        b"MOTE:TESTNET0:USER",
                        &[b"amm-trader", &user_window.to_le_bytes()],
                    )
                    .0;
                    if let Ok(next_kp) = PqKeypair::from_seed(seed, 5) {
                        user_kp = next_kp;
                    }
                }

                let dx_in = 10_000u128;
                let Some(num) = amm_state
                    .reserve_x
                    .checked_mul(amm_state.reserve_y)
                    .and_then(|k| k.checked_mul(10_000))
                else {
                    continue;
                };
                let Some(den) = amm_state
                    .reserve_x
                    .checked_mul(10_000)
                    .and_then(|a| a.checked_add(dx_in.saturating_mul(10_000 - u128::from(amm_state.fee_bps))))
                    .filter(|d| *d > 0)
                else {
                    continue;
                };
                let next_y = num.div_ceil(den);
                let Some(next_x) = amm_state.reserve_x.checked_add(dx_in) else {
                    continue;
                };
                let next_state = AmmPoolState {
                    reserve_x: next_x,
                    reserve_y: next_y,
                    fee_bps: amm_state.fee_bps,
                    lp_shares: amm_state.lp_shares,
                };
                if let Ok(mut q) = loop_shared.pending_intents.lock() {
                    q.clear();
                }
                let next_obj = StateObject {
                    version: amm_obj.version + 1,
                    payload: next_state.encode(),
                    ..amm_obj.clone()
                };
                let Ok(witness) = client_store.build_witness(0) else {
                    continue;
                };
                let nullifier = Nullifier::derive(&user_kp.key_hash(), &amm_obj.id, amm_obj.version);
                let sign_msg = domain_hash(
                    b"MOTE:SIGN_TX:V1",
                    &[
                        &InvariantId::AmmConstantProduct.as_u32().to_le_bytes(),
                        &[OwnershipMode::Shared.to_u8()],
                        amm_obj.id.as_bytes(),
                        amm_obj.commitment().as_bytes(),
                        next_obj.commitment().as_bytes(),
                        nullifier.digest().as_bytes(),
                        &100u64.to_le_bytes(),
                    ],
                );
                let Ok(sig) = user_kp.sign(&sign_msg) else {
                    continue;
                };
                let Ok(tx) = prove_transition(
                    &witness,
                    next_obj.commitment(),
                    TransitionPayload::AmmSwap {
                        prior: amm_state,
                        next: next_state,
                        dx_in,
                    },
                    OwnershipMode::Shared,
                    100,
                    &user_kp.public_key(),
                    &sig,
                ) else {
                    continue;
                };

                // Build current honest 3-Folder committee keys for this window.
                let win = produced_slots / 6;
                let mut val_entries = Vec::new();
                let mut val_kps = Vec::new();
                for name in ["folder-1", "folder-2", "folder-3"] {
                    let id = folder_id_for_name(name);
                    if let Ok(kp) = folder_keypair_for_name(name, win) {
                        let w = loop_shared
                            .folders
                            .lock()
                            .ok()
                            .and_then(|m| m.get(&id).map(|f| f.weight(loop_shared.genesis.kappa)))
                            .unwrap_or_else(|| compute_weight(34_000_000, 600_000, loop_shared.genesis.kappa));
                        if w == 0 {
                            continue;
                        }
                        val_entries.push(ValidatorEntry {
                            id,
                            public_key: kp.public_key(),
                            weight: w,
                        });
                        val_kps.push((id, kp));
                    }
                }

                if val_entries.is_empty() {
                    eprintln!("[mote] skipping slot production: no active validators with non-zero weight");
                    continue;
                }

                if let Ok(block) = fold_block(
                    genesis_root,
                    prev_block.as_ref(),
                    &mut node_store,
                    &[tx],
                    &val_entries,
                    &backend,
                    |h, bh, sr| {
                        let msg = FolderVote::sign_message(h, &bh, &sr);
                        val_kps
                            .iter_mut()
                            .filter_map(|(id, kp)| {
                                kp.sign(&msg).ok().map(|s| FolderVote {
                                    folder_id: *id,
                                    block_height: h,
                                    block_hash: bh,
                                    state_root: sr,
                                    signature: s,
                                })
                            })
                            .collect()
                    },
                ) {
                    let _ = client_store.put_object(0, next_obj.clone());
                    amm_obj = next_obj;
                    amm_state = next_state;
                    let finality_ms = start.elapsed().as_millis() as u64;
                    let Some(slot) = block.height.checked_add(1) else {
                        continue;
                    };
                    let epoch = slot / loop_shared.genesis.epoch_length_slots.max(1);
                    let fee_burned = compute_fee_split(u128::from(block.block_txs) * 100).burned;

                    // Credit fee burn F_i to non-slashed producer, persisting before mutating memory.
                    let my_id = folder_id_for_name(&loop_opts.folder_name);
                    if let Ok(mut fmap) = loop_shared.folders.lock() {
                        if let Some(me) = fmap.get(&my_id).copied() {
                            if !me.slashed {
                                let mut next_me = me;
                                next_me.burned_fee_f = next_me.burned_fee_f.saturating_add(fee_burned);
                                if let Ok(mut s) = loop_shared.store.lock() {
                                    let (unb, unl) = s
                                        .get_folder(&my_id)
                                        .map(|r| (r.unbonding_amount, r.unlock_epoch))
                                        .unwrap_or((
                                            0,
                                            epoch.saturating_add(
                                                loop_shared.genesis.lp_cooldown_epochs,
                                            ),
                                        ));
                                    if s.put_folder(PersistedFolderRecord {
                                        state: next_me,
                                        unbonding_amount: unb,
                                        unlock_epoch: unl,
                                    })
                                    .is_ok()
                                    {
                                        fmap.insert(my_id, next_me);
                                    }
                                }
                            }
                        }
                    }

                    let summary = SlotProofSummary {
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
                    };
                    let mut advanced = false;
                    if let Ok(mut s) = loop_shared.store.lock() {
                        if slot > s.meta().slot {
                            let mut m = s.meta().clone();
                            m.slot = slot;
                            m.epoch = epoch;
                            m.state_root = block.state_root;
                            m.total_txs = block.total_txs;
                            m.finality_ms = finality_ms;
                            if s.put_meta(m).is_ok() {
                                advanced = true;
                                let _ = s.put_slot_summary(summary);
                                let _ = s.put_latest_block_proof(block.clone());
                            }
                        }
                    }

                    if advanced {
                        let bmsg = BlockMessage {
                            slot,
                            epoch,
                            finality_ms,
                            block_proof: block.clone(),
                        };
                        let _ = loop_p2p.publish(GossipTopic::Blocks, bmsg.encode());
                        loop_shared.emit_ws(&format!(
                            "{{\"event\":\"slot_finalized\",\"slot\":{slot},\"epoch\":{epoch},\"state_root\":\"{}\",\"finality_ms\":{finality_ms},\"tip_proof_kb\":{:.2}}}",
                            block.state_root.short_hex(),
                            block.tip_size_bytes() as f64 / 1024.0
                        ));
                    }

                    prev_block = Some(block);
                    produced_slots += 1;
                    if let Some(max_s) = loop_opts.max_slots {
                        if produced_slots >= max_s {
                            break;
                        }
                    }
                }
            }

            thread::sleep(Duration::from_millis(25));
        }
    });

    Ok(RunningNode {
        p2p,
        rpc,
        shared,
        stop,
        loop_handle: Some(loop_handle),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpStream;

    fn tmp(label: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("mote_live_node_{label}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        p
    }

    #[test]
    fn live_p2p_equivocation_and_censorship_slashing_plus_light_sync() {
        let genesis = GenesisConfig::default_testnet().unwrap();

        // 1. Start honest Folder-1 with RPC enabled.
        let d1 = tmp("f1");
        let f1 = spawn_node(NodeOptions {
            genesis: genesis.clone(),
            listen_multiaddr: P2pNode::loopback_multiaddr(0),
            bootnodes: vec![],
            rpc_port: Some(0),
            rpc_host: "127.0.0.1".to_string(),
            data_dir: d1.clone(),
            light_mode: false,
            folder_name: "folder-1".to_string(),
            slot_interval_ms: 150,
            max_slots: None,
            chaos_equivocate: false,
            chaos_censor: false,
            produce_blocks: true,
        })
        .unwrap();
        let rpc_addr = f1.rpc.as_ref().unwrap().local_addr();

        // Wait until Folder-1 finalizes at least 2 slots.
        let deadline = Instant::now() + Duration::from_secs(5);
        while f1.status().slot < 2 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(30));
        }
        assert!(f1.status().slot >= 2, "folder-1 should finalize slots");

        // 2. Verify GET /status returns live JSON over TCP.
        let mut s = TcpStream::connect(rpc_addr).unwrap();
        s.write_all(b"GET /status HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.contains("200 OK"));
        assert!(resp.contains("mote-testnet-0"));

        // 3. Join mid-chain with stateless light node via /mote/sync/v1.
        let dl = tmp("light");
        let light = spawn_node(NodeOptions {
            genesis: genesis.clone(),
            listen_multiaddr: P2pNode::loopback_multiaddr(0),
            bootnodes: vec![f1.p2p.listen_multiaddr().clone()],
            rpc_port: None,
            rpc_host: "127.0.0.1".to_string(),
            data_dir: dl.clone(),
            light_mode: true,
            folder_name: "light-1".to_string(),
            slot_interval_ms: 500,
            max_slots: None,
            chaos_equivocate: false,
            chaos_censor: false,
            produce_blocks: false,
        })
        .unwrap();
        assert!(light.status().slot >= 2, "light node must sync mid-chain");

        // 4. Launch chaos node with --chaos-equivocate over real P2P socket!
        let dc = tmp("chaos_eq");
        let chaos = spawn_node(NodeOptions {
            genesis: genesis.clone(),
            listen_multiaddr: P2pNode::loopback_multiaddr(0),
            bootnodes: vec![f1.p2p.listen_multiaddr().clone()],
            rpc_port: None,
            rpc_host: "127.0.0.1".to_string(),
            data_dir: dc.clone(),
            light_mode: false,
            folder_name: "chaos".to_string(),
            slot_interval_ms: 100,
            max_slots: None,
            chaos_equivocate: true,
            chaos_censor: false,
            produce_blocks: false,
        })
        .unwrap();

        let d_slash = Instant::now() + Duration::from_secs(5);
        while f1.status().slash_events == 0 && Instant::now() < d_slash {
            thread::sleep(Duration::from_millis(30));
        }
        assert!(
            f1.status().slash_events >= 1,
            "folder-1 must detect & slash live equivocation"
        );

        // Verify correlated slash zeroed F_i and slashed B_i (at 34M / 136M = 25% -> 75% slash!).
        let st_chaos = f1.folder_state("chaos").unwrap();
        assert!(st_chaos.slashed);
        assert_eq!(st_chaos.burned_fee_f, 0);
        assert!(st_chaos.lp_bond_b < 34_000_000);

        chaos.shutdown();
        light.shutdown();
        f1.shutdown();
        let _ = fs::remove_dir_all(&d1);
        let _ = fs::remove_dir_all(&dl);
        let _ = fs::remove_dir_all(&dc);
    }

    #[test]
    fn live_p2p_censorship_omission_fraud_proof_slashing() {
        let genesis = GenesisConfig::default_testnet().unwrap();
        let d1 = tmp("c_f1");
        let f1 = spawn_node(NodeOptions {
            genesis: genesis.clone(),
            listen_multiaddr: P2pNode::loopback_multiaddr(0),
            bootnodes: vec![],
            rpc_port: None,
            rpc_host: "127.0.0.1".to_string(),
            data_dir: d1.clone(),
            light_mode: false,
            folder_name: "folder-1".to_string(),
            slot_interval_ms: 400,
            max_slots: None,
            chaos_equivocate: false,
            chaos_censor: false,
            produce_blocks: false,
        })
        .unwrap();

        let dc = tmp("c_chaos");
        let chaos = spawn_node(NodeOptions {
            genesis,
            listen_multiaddr: P2pNode::loopback_multiaddr(0),
            bootnodes: vec![f1.p2p.listen_multiaddr().clone()],
            rpc_port: None,
            rpc_host: "127.0.0.1".to_string(),
            data_dir: dc.clone(),
            light_mode: false,
            folder_name: "chaos".to_string(),
            slot_interval_ms: 80,
            max_slots: None,
            chaos_equivocate: false,
            chaos_censor: true,
            produce_blocks: false,
        })
        .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        while f1.status().slash_events == 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(30));
        }
        assert!(
            f1.status().slash_events >= 1,
            "folder-1 must slash chaos node via live OmissionFraudProof (f1_peers={}, chaos_peers={}, chaos_state={:?})",
            f1.p2p.peer_count(),
            chaos.p2p.peer_count(),
            f1.folder_state("chaos")
        );
        let st = f1.folder_state("chaos").unwrap();
        assert!(st.slashed);
        // 5% of 34,000,000 = 1,700,000 -> 32,300,000 remaining; F_i halved 600,000 -> 300,000.
        assert_eq!(st.lp_bond_b, 32_300_000);
        assert_eq!(st.burned_fee_f, 300_000);

        chaos.shutdown();
        f1.shutdown();
        let _ = fs::remove_dir_all(&d1);
        let _ = fs::remove_dir_all(&dc);
    }
}
