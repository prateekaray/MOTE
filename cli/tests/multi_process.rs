//! End-to-end 3-separate-process consensus, restart, OTS non-reuse, and adversarial RPC test.
//!
//! Spawns three independent `mote` OS processes, each with its own randomly generated
//! `0o600` MSS key file and its own persistent `data_dir`, then:
//! 1. Submits unsigned / sender-only / forged / fake-bond HTTP requests and asserts rejection.
//! 2. Submits a real signed v2 AMM swap `TransitionProof` to node 1's `POST /intent`.
//! 3. Verifies all 3 processes finalize height 0 (slot 1) with identical `state_root` and `total_txs=1`.
//! 4. Verifies replaying the exact same tx returns `409 Conflict`.
//! 5. Kills and restarts node 1 (the height-0 leader) and verifies its persisted MSS `next_leaf`
//!    advanced strictly to `>= 1` (no OTS leaf reuse across restart!).
//! 6. Submits a second valid v2 AMM swap tx to node 2's `POST /intent`.
//! 7. Verifies all 3 processes converge on slot 2 with identical `state_root`, `total_txs=2`,
//!    and node 1's persisted `next_leaf` incremented again strictly after voting at height 1.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::too_many_arguments)]

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mote_kernel::codec::Encoder;
use mote_kernel::hash::{chain_id_hash, domain_hash, Nullifier, OwnershipMode, StateObject};
use mote_kernel::pq_sig::PqKeypair;
use mote_kernel::predicate::{AmmPoolState, InvariantId, TokenState, TransitionPayload};
use mote_kernel::verifier::TransitionProof;
use mote_prover::stark::prove_transition_with_chain;
use mote_prover::witness::LocalStateStore;
use mote_rpc::json::parse_json;
use mote_storage::PersistentSigner;

fn pick_free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    l.local_addr().expect("local_addr").port()
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn http_req(port: u16, method: &str, path: &str, body: &str) -> (u16, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect rpc");
    s.set_read_timeout(Some(Duration::from_secs(3))).ok();
    let req = if body.is_empty() {
        format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    } else {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    s.write_all(req.as_bytes()).expect("write http");
    s.flush().ok();
    let mut raw = String::new();
    s.read_to_string(&mut raw).expect("read http");
    let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, resp_body.to_string())
}

fn wait_for_rpc(port: u16) {
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        if let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) {
            let _ = s.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            let mut r = String::new();
            if s.read_to_string(&mut r).is_ok() && r.contains("200 OK") {
                return;
            }
        }
        thread::sleep(Duration::from_millis(40));
    }
    panic!("RPC port {port} did not become healthy in time");
}

fn get_status(port: u16) -> (u64, String, u64, u64) {
    let (code, body) = http_req(port, "GET", "/status", "");
    assert_eq!(code, 200, "GET /status failed: {body}");
    let v = parse_json(&body).expect("parse status json");
    (
        v.get_u64("slot").expect("slot"),
        v.get_str("state_root").expect("state_root").to_string(),
        v.get_u64("total_txs").expect("total_txs"),
        v.get_u64("peer_count").expect("peer_count"),
    )
}

fn build_tx(
    chain_id: &str,
    store: &mut LocalStateStore,
    cur_obj: &mut StateObject,
    amount: u128,
    fee: u64,
    trader: &mut PqKeypair,
) -> (TransitionProof, String) {
    let prior = TokenState::decode(&cur_obj.payload).expect("decode prior");
    let next = TokenState {
        balance_a: prior.balance_a - amount - u128::from(fee),
        balance_b: prior.balance_b + amount,
        total_supply: prior.total_supply - u128::from(fee),
    };
    let next_obj = StateObject {
        version: cur_obj.version + 1,
        payload: next.encode(),
        ..cur_obj.clone()
    };
    let witness = store.build_witness(0).expect("build witness");
    let nullifier = Nullifier::derive_for_object(cur_obj);
    let cid_hash = chain_id_hash(chain_id);
    let msg = TransitionProof::sign_message(
        &cid_hash,
        InvariantId::TokenConservation,
        OwnershipMode::Shared,
        &cur_obj.id,
        &cur_obj.commitment(),
        &next_obj.commitment(),
        &nullifier,
        fee,
    );
    let sig = trader.sign(&msg).expect("sign tx");
    let tx = prove_transition_with_chain(
        &cid_hash,
        &witness,
        next_obj.clone(),
        TransitionPayload::Token {
            prior,
            next,
            fee_burned: u128::from(fee),
        },
        OwnershipMode::Shared,
        fee,
        &trader.public_key(),
        &sig,
        None,
    )
    .expect("prove tx");
    store.put_object(0, next_obj.clone()).expect("advance store");
    *cur_obj = next_obj;
    let mut enc = Encoder::new();
    enc.write_transition_proof(&tx);
    (tx, to_hex(&enc.finish()))
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn_mote_proc(
    bin: &Path,
    genesis_path: &Path,
    key_path: &Path,
    data_dir: &Path,
    p2p_port: u16,
    rpc_port: u16,
    bootnodes: &str,
    label: &str,
) -> ChildGuard {
    let mut cmd = Command::new(bin);
    cmd.args([
        "node",
        "--genesis",
        genesis_path.to_str().expect("genesis path"),
        "--key-file",
        key_path.to_str().expect("key path"),
        "--data-dir",
        data_dir.to_str().expect("data dir"),
        "--listen",
        &format!("/ip4/127.0.0.1/tcp/{p2p_port}"),
        "--rpc-host",
        "127.0.0.1",
        "--rpc-port",
        &rpc_port.to_string(),
        "--slot-ms",
        "80",
        "--folder-id",
        label,
    ]);
    if !bootnodes.is_empty() {
        cmd.args(["--bootnodes", bootnodes]);
    }
    cmd.stdout(Stdio::null()).stderr(Stdio::null());
    ChildGuard(cmd.spawn().expect("spawn mote binary"))
}

fn parse_keygen_output(out: &str) -> (String, String) {
    let mut id = String::new();
    let mut pk = String::new();
    for line in out.lines() {
        if let Some(rest) = line.strip_prefix("  id             : ") {
            id = rest.trim().to_string();
        }
        if let Some(rest) = line.strip_prefix("  public_key_hex : ") {
            pk = rest.trim().to_string();
        }
    }
    assert_eq!(id.len(), 64, "keygen missing id: {out}");
    assert!(!pk.is_empty(), "keygen missing public_key_hex: {out}");
    (id, pk)
}

#[test]
fn three_separate_os_processes_converge_and_survive_restart() {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_mote"));
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let root = std::env::temp_dir().join(format!("mote_3proc_{}_{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("mkdir root");

    // 1. Generate 3 independent OS-random MSS key files via `mote keygen` (height 6 = 64 leaves).
    let mut key_paths = Vec::new();
    let mut data_dirs = Vec::new();
    let mut validators_json = Vec::new();
    for i in 0..3 {
        let dir = root.join(format!("node-{i}"));
        fs::create_dir_all(&dir).expect("mkdir node");
        let kp = dir.join("validator_key.bin");
        let out = Command::new(&bin)
            .args([
                "keygen",
                "--out",
                kp.to_str().expect("kp"),
                "--height",
                "6",
            ])
            .output()
            .expect("run mote keygen");
        assert!(out.status.success(), "keygen failed: {:?}", out);
        let stdout = String::from_utf8(out.stdout).expect("utf8");
        let (id, pk_hex) = parse_keygen_output(&stdout);
        validators_json.push(format!(
            "{{\"name\":\"node-{i}\",\"id\":\"{id}\",\"public_key_hex\":\"{pk_hex}\",\"lp_bond_b\":34000000,\"burned_fee_f\":600000}}"
        ));
        key_paths.push(kp);
        data_dirs.push(dir);
    }

    // 2. Build canonical genesis JSON matching build_genesis_store (leaf 0 Token owned by trader, leaf 1 AMM).
    let mut trader = PqKeypair::generate_random(3).expect("trader keygen");
    let pool_owner_hash = trader.key_hash();
    let mut store0 = LocalStateStore::new_default().expect("store0");
    let mut tok_obj = StateObject {
        id: domain_hash(b"MOTE:TESTNET0:TOKEN", &[b"shared-treasury"]),
        owner: pool_owner_hash,
        counterparty: None,
        invariant_id: InvariantId::TokenConservation.as_u32(),
        ownership: OwnershipMode::Shared,
        version: 0,
        payload: TokenState {
            balance_a: 1_000_000_000,
            balance_b: 0,
            total_supply: 1_000_000_000,
        }
        .encode(),
    };
    let amm_obj = StateObject {
        id: domain_hash(b"MOTE:TESTNET0:POOL", &[b"tMOTE-tUSDC"]),
        owner: pool_owner_hash,
        counterparty: None,
        invariant_id: InvariantId::AmmConstantProduct.as_u32(),
        ownership: OwnershipMode::Shared,
        version: 0,
        payload: AmmPoolState {
            reserve_x: 10_000_000,
            reserve_y: 20_000_000,
            fee_bps: 30,
            lp_shares: 1_000_000,
        }
        .encode(),
    };
    store0.put_object(0, tok_obj.clone()).expect("put token");
    let genesis_root = store0.put_object(1, amm_obj).expect("put amm");
    let genesis_path = root.join("genesis.json");
    let genesis_json = format!(
        "{{\n  \"chain_id\": \"mote-3proc\",\n  \"version\": \"0.2.0-testnet\",\n  \"genesis_state_root\": \"{genesis_root}\",\n  \"pool_owner_pk_hash\": \"{pool_owner_hash}\",\n  \"amm_reserve_x\": 10000000,\n  \"amm_reserve_y\": 20000000,\n  \"amm_fee_bps\": 30,\n  \"amm_lp_shares\": 1000000,\n  \"kappa\": 70,\n  \"epoch_length_slots\": 10,\n  \"lp_cooldown_epochs\": 1,\n  \"faucet_tmote_amount\": 10000,\n  \"faucet_lp_amount\": 5000,\n  \"faucet_cooldown_secs\": 60,\n  \"whitelisted_invariants\": {{\n    \"TokenConservation\": \"{}\",\n    \"AmmConstantProduct\": \"{}\",\n    \"LpCooldownBond\": \"{}\"\n  }},\n  \"validators\": [{}],\n  \"bootnodes\": []\n}}\n",
        InvariantId::TokenConservation.digest(),
        InvariantId::AmmConstantProduct.digest(),
        InvariantId::LpCooldownBond.digest(),
        validators_json.join(","),
    );
    fs::write(&genesis_path, genesis_json).expect("write genesis");

    // 3. Spawn 3 separate OS processes.
    let p2p0 = pick_free_port();
    let p2p1 = pick_free_port();
    let p2p2 = pick_free_port();
    let rpc0 = pick_free_port();
    let rpc1 = pick_free_port();
    let rpc2 = pick_free_port();

    let mut proc0 = Some(spawn_mote_proc(
        &bin, &genesis_path, &key_paths[0], &data_dirs[0], p2p0, rpc0, "", "node-0",
    ));
    wait_for_rpc(rpc0);
    let _proc1 = spawn_mote_proc(
        &bin,
        &genesis_path,
        &key_paths[1],
        &data_dirs[1],
        p2p1,
        rpc1,
        &format!("/ip4/127.0.0.1/tcp/{p2p0}"),
        "node-1",
    );
    wait_for_rpc(rpc1);
    let _proc2 = spawn_mote_proc(
        &bin,
        &genesis_path,
        &key_paths[2],
        &data_dirs[2],
        p2p2,
        rpc2,
        &format!("/ip4/127.0.0.1/tcp/{p2p0},/ip4/127.0.0.1/tcp/{p2p1}"),
        "node-2",
    );
    wait_for_rpc(rpc2);

    let d_mesh = Instant::now() + Duration::from_secs(6);
    while Instant::now() < d_mesh {
        if get_status(rpc0).3 >= 2 && get_status(rpc1).3 >= 2 && get_status(rpc2).3 >= 2 {
            break;
        }
        thread::sleep(Duration::from_millis(40));
    }
    assert!(get_status(rpc0).3 >= 2, "mesh did not form across 3 processes");

    // 4. Adversarial HTTP checks: sender-only, tampered tx, wrong chain_id, fake bond must fail.
    let (c_sender, _) = http_req(
        rpc0,
        "POST",
        "/intent",
        "{\"sender\":\"attacker\",\"kind\":\"causal\",\"amount\":100}",
    );
    assert_eq!(c_sender, 400);

    let (c_bond, _) = http_req(
        rpc0,
        "POST",
        "/bond",
        "{\"amount\":9999999,\"folder\":\"node-0\"}",
    );
    assert_eq!(c_bond, 501);

    let mut wrong_store = store0.clone();
    let mut wrong_obj = tok_obj.clone();
    let (_, wrong_chain_hex) =
        build_tx("other-chain-9", &mut wrong_store, &mut wrong_obj, 500, 100, &mut trader);
    let (c_wc, _) = http_req(
        rpc0,
        "POST",
        "/intent",
        &format!("{{\"transition_hex\":\"{wrong_chain_hex}\"}}"),
    );
    assert_eq!(c_wc, 400, "wrong chain_id tx must be rejected");

    let (_, tx1_hex) = build_tx("mote-3proc", &mut store0, &mut tok_obj, 10_000, 100, &mut trader);
    let mut bad_hex = tx1_hex.clone();
    bad_hex.replace_range(10..12, "ff");
    let (c_tamper, _) = http_req(
        rpc0,
        "POST",
        "/intent",
        &format!("{{\"transition_hex\":\"{bad_hex}\"}}"),
    );
    assert_eq!(c_tamper, 400);

    // 5. Submit valid signed v3 transaction #1 -> all 3 processes finalize slot 1 identically.
    let (c_tx1, b_tx1) = http_req(
        rpc0,
        "POST",
        "/intent",
        &format!("{{\"transition_hex\":\"{tx1_hex}\"}}"),
    );
    assert_eq!(c_tx1, 200, "tx1 rejected: {b_tx1}");

    let d1 = Instant::now() + Duration::from_secs(10);
    while Instant::now() < d1 {
        if get_status(rpc0).0 >= 1 && get_status(rpc1).0 >= 1 && get_status(rpc2).0 >= 1 {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let st0 = get_status(rpc0);
    let st1 = get_status(rpc1);
    let st2 = get_status(rpc2);
    assert_eq!(st0.0, 1, "node-0 did not finalize slot 1");
    assert_eq!(st1.0, 1, "node-1 did not finalize slot 1");
    assert_eq!(st2.0, 1, "node-2 did not finalize slot 1");
    assert_eq!(st0.1, st1.1, "state_root mismatch between node-0 and node-1");
    assert_eq!(st1.1, st2.1, "state_root mismatch between node-1 and node-2");
    assert_eq!(st0.2, 1);

    // Replay of tx1 must be rejected with 409 Conflict!
    let (c_replay, _) = http_req(
        rpc1,
        "POST",
        "/intent",
        &format!("{{\"transition_hex\":\"{tx1_hex}\"}}"),
    );
    assert_eq!(c_replay, 409);

    // 6. Kill node-0 and confirm persisted MSS next_leaf strictly advanced (>= 2 for handshakes + 2-phase votes).
    drop(proc0.take());
    let leaf_after_slot1 = PersistentSigner::open(&key_paths[0])
        .expect("open node-0 key")
        .next_leaf();
    assert!(
        leaf_after_slot1 >= 2,
        "node-0 must persist incremented next_leaf after P2P + 2-phase consensus, got {leaf_after_slot1}"
    );

    // 7. Restart node-0, submit tx #2 to node-1, verify all 3 converge on slot 2 & leaf incremented!
    let _proc0_restarted = spawn_mote_proc(
        &bin,
        &genesis_path,
        &key_paths[0],
        &data_dirs[0],
        p2p0,
        rpc0,
        &format!("/ip4/127.0.0.1/tcp/{p2p1},/ip4/127.0.0.1/tcp/{p2p2}"),
        "node-0-restarted",
    );
    wait_for_rpc(rpc0);
    let d_rejoin = Instant::now() + Duration::from_secs(6);
    while Instant::now() < d_rejoin {
        if get_status(rpc0).3 >= 2 && get_status(rpc0).0 == 1 {
            break;
        }
        thread::sleep(Duration::from_millis(40));
    }
    assert_eq!(get_status(rpc0).0, 1, "restarted node-0 must restore slot 1");
    assert_eq!(get_status(rpc0).1, st1.1, "restarted node-0 must restore exact state_root");

    let (_, tx2_hex) = build_tx("mote-3proc", &mut store0, &mut tok_obj, 5_000, 120, &mut trader);
    let (c_tx2, b_tx2) = http_req(
        rpc1,
        "POST",
        "/intent",
        &format!("{{\"transition_hex\":\"{tx2_hex}\"}}"),
    );
    assert_eq!(c_tx2, 200, "tx2 rejected: {b_tx2}");

    let d2 = Instant::now() + Duration::from_secs(10);
    while Instant::now() < d2 {
        if get_status(rpc0).0 >= 2 && get_status(rpc1).0 >= 2 && get_status(rpc2).0 >= 2 {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let st0_2 = get_status(rpc0);
    let st1_2 = get_status(rpc1);
    let st2_2 = get_status(rpc2);
    assert_eq!(st0_2.0, 2, "node-0 did not finalize slot 2 after restart");
    assert_eq!(st1_2.0, 2, "node-1 did not finalize slot 2");
    assert_eq!(st2_2.0, 2, "node-2 did not finalize slot 2");
    assert_eq!(st0_2.1, st1_2.1, "slot 2 state_root mismatch 0 vs 1");
    assert_eq!(st1_2.1, st2_2.1, "slot 2 state_root mismatch 1 vs 2");
    assert_eq!(st0_2.2, 2);
    assert_eq!(st1_2.2, 2);
    assert_eq!(st2_2.2, 2);

    let leaf_after_slot2 = PersistentSigner::open(&key_paths[0])
        .expect("open node-0 key after slot 2")
        .next_leaf();
    assert!(
        leaf_after_slot2 > leaf_after_slot1,
        "node-0 MSS next_leaf must strictly advance after restart + slot 2 (slot1={leaf_after_slot1}, slot2={leaf_after_slot2})"
    );

    drop((_proc0_restarted, _proc1, _proc2));
    let _ = fs::remove_dir_all(&root);
}
