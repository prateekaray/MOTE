//! End-to-end Docker Compose devnet block-production test (`#[ignore]` by default).
//!
//! Run explicitly with:
//! `cargo test -p mote-cli --test docker_e2e -- --ignored --nocapture`

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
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

fn wait_for_rpc(port: u16, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) {
            let _ = s.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            let mut r = String::new();
            if s.read_to_string(&mut r).is_ok() && r.contains("200 OK") {
                return;
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
    panic!("Docker RPC port {port} did not become healthy in time");
}

fn get_status(port: u16) -> (u64, String, u64, u64) {
    let (code, body) = http_req(port, "GET", "/status", "");
    assert_eq!(code, 200, "GET /status on {port} failed: {body}");
    let v = parse_json(&body).expect("parse status json");
    (
        v.get_u64("slot").expect("slot"),
        v.get_str("state_root").expect("state_root").to_string(),
        v.get_u64("total_txs").expect("total_txs"),
        v.get_u64("peer_count").expect("peer_count"),
    )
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

fn build_tx(
    chain_id: &str,
    store: &mut LocalStateStore,
    cur_obj: &mut StateObject,
    amount: u128,
    fee: u64,
    trader: &mut PqKeypair,
) -> String {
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
    to_hex(&enc.finish())
}

fn cmd_stdout(prog: &str, args: &[&str]) -> String {
    let out = Command::new(prog).args(args).output().expect("spawn helper");
    assert!(out.status.success(), "{prog} {:?} failed: {:?}", args, out);
    String::from_utf8(out.stdout).expect("utf8").trim().to_string()
}

fn mkdir_0700(p: &Path) {
    fs::create_dir_all(p).expect("mkdir");
    fs::set_permissions(p, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
}

struct ComposeGuard {
    repo_root: PathBuf,
    devnet_dir: PathBuf,
    light_id: String,
    uid: String,
    gid: String,
}

impl Drop for ComposeGuard {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .current_dir(&self.repo_root)
            .env("MOTE_DEVNET_DIR", &self.devnet_dir)
            .env("MOTE_LIGHT_PEER_ID", &self.light_id)
            .env("MOTE_UID", &self.uid)
            .env("MOTE_GID", &self.gid)
            .args([
                "compose",
                "-f",
                "docker-compose.testnet.yml",
                "down",
                "-v",
                "--remove-orphans",
            ])
            .status();
        let _ = fs::remove_dir_all(&self.devnet_dir);
    }
}

#[test]
#[ignore = "requires Docker daemon and Compose; run with --ignored --nocapture"]
fn docker_compose_devnet_produces_and_syncs_blocks() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir.parent().expect("repo root").to_path_buf();
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_mote"));

    let uid = cmd_stdout("id", &["-u"]);
    let gid = cmd_stdout("id", &["-g"]);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let devnet_dir = repo_root
        .join(".mote")
        .join(format!("docker_e2e_{}_{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&devnet_dir);
    mkdir_0700(&devnet_dir);

    let chain_id = "mote-docker-e2e";
    let mut validators_json = Vec::new();
    for name in ["folder-1", "folder-2", "folder-3"] {
        let d = devnet_dir.join(name);
        mkdir_0700(&d);
        let kp = d.join("validator_key.bin");
        let out = Command::new(&bin)
            .args(["keygen", "--out", kp.to_str().expect("kp"), "--height", "6"])
            .output()
            .expect("mote keygen");
        assert!(out.status.success(), "keygen failed: {:?}", out);
        let (id, pk_hex) = parse_keygen_output(&String::from_utf8(out.stdout).expect("utf8"));
        validators_json.push(format!(
            "{{\"name\":\"{name}\",\"id\":\"{id}\",\"public_key_hex\":\"{pk_hex}\",\"lp_bond_b\":34000000,\"burned_fee_f\":600000}}"
        ));
    }

    let light_dir = devnet_dir.join("light");
    mkdir_0700(&light_dir);
    let light_kp = light_dir.join("validator_key.bin");
    let light_out = Command::new(&bin)
        .args([
            "keygen",
            "--out",
            light_kp.to_str().expect("light kp"),
            "--height",
            "6",
        ])
        .output()
        .expect("light keygen");
    assert!(light_out.status.success(), "light keygen failed");
    let (light_id, _) = parse_keygen_output(&String::from_utf8(light_out.stdout).expect("utf8"));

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

    let genesis_json = format!(
        "{{\n  \"chain_id\": \"{chain_id}\",\n  \"version\": \"0.2.0-testnet\",\n  \"genesis_state_root\": \"{genesis_root}\",\n  \"pool_owner_pk_hash\": \"{pool_owner_hash}\",\n  \"amm_reserve_x\": 10000000,\n  \"amm_reserve_y\": 20000000,\n  \"amm_fee_bps\": 30,\n  \"amm_lp_shares\": 1000000,\n  \"kappa\": 70,\n  \"epoch_length_slots\": 10,\n  \"lp_cooldown_epochs\": 1,\n  \"faucet_tmote_amount\": 10000,\n  \"faucet_lp_amount\": 5000,\n  \"faucet_cooldown_secs\": 60,\n  \"whitelisted_invariants\": {{\n    \"TokenConservation\": \"{}\",\n    \"AmmConstantProduct\": \"{}\",\n    \"LpCooldownBond\": \"{}\"\n  }},\n  \"validators\": [{}],\n  \"bootnodes\": [\"/dns4/folder-1/tcp/9000\",\"/dns4/folder-2/tcp/9001\",\"/dns4/folder-3/tcp/9002\"]\n}}\n",
        InvariantId::TokenConservation.digest(),
        InvariantId::AmmConstantProduct.digest(),
        InvariantId::LpCooldownBond.digest(),
        validators_json.join(","),
    );
    let genesis_path = devnet_dir.join("genesis.json");
    fs::write(&genesis_path, genesis_json).expect("write genesis");
    fs::set_permissions(&genesis_path, fs::Permissions::from_mode(0o644)).expect("chmod genesis");

    let _guard = ComposeGuard {
        repo_root: repo_root.clone(),
        devnet_dir: devnet_dir.clone(),
        light_id: light_id.clone(),
        uid: uid.clone(),
        gid: gid.clone(),
    };

    let up_status = Command::new("docker")
        .current_dir(&repo_root)
        .env("MOTE_DEVNET_DIR", &devnet_dir)
        .env("MOTE_LIGHT_PEER_ID", &light_id)
        .env("MOTE_UID", &uid)
        .env("MOTE_GID", &gid)
        .env("MOTE_P2P_HOST", "0.0.0.0")
        .env("MOTE_RPC_HOST", "0.0.0.0")
        .env("MOTE_SLOT_MS", "250")
        .args([
            "compose",
            "-f",
            "docker-compose.testnet.yml",
            "up",
            "--build",
            "-d",
        ])
        .status()
        .expect("docker compose up");
    if !up_status.success() {
        let logs = Command::new("docker")
            .current_dir(&repo_root)
            .env("MOTE_DEVNET_DIR", &devnet_dir)
            .env("MOTE_LIGHT_PEER_ID", &light_id)
            .env("MOTE_UID", &uid)
            .env("MOTE_GID", &gid)
            .args(["compose", "-f", "docker-compose.testnet.yml", "logs"])
            .output();
        if let Ok(o) = logs {
            eprintln!(
                "=== compose logs ===\n{}\n{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
        }
        panic!("docker compose up failed");
    }

    for port in [8545, 8546, 8547, 8548] {
        wait_for_rpc(port, Duration::from_secs(30));
    }

    let d_mesh = Instant::now() + Duration::from_secs(15);
    while Instant::now() < d_mesh {
        if get_status(8545).3 >= 2
            && get_status(8546).3 >= 2
            && get_status(8547).3 >= 2
            && get_status(8548).3 >= 1
        {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    let s1 = get_status(8545);
    let s2 = get_status(8546);
    let s3 = get_status(8547);
    let sl = get_status(8548);
    assert!(
        s1.3 >= 2 && s2.3 >= 2 && s3.3 >= 2 && sl.3 >= 1,
        "Docker mesh failed to connect: f1={s1:?} f2={s2:?} f3={s3:?} light={sl:?}"
    );

    // Submit valid signed v3 tx #1 to folder-1.
    let tx1_hex = build_tx(chain_id, &mut store0, &mut tok_obj, 10_000, 100, &mut trader);
    let (c1, b1) = http_req(
        8545,
        "POST",
        "/intent",
        &format!("{{\"transition_hex\":\"{tx1_hex}\"}}"),
    );
    assert_eq!(c1, 200, "Docker tx1 rejected: {b1}");

    let d1 = Instant::now() + Duration::from_secs(20);
    while Instant::now() < d1 {
        if get_status(8545).0 >= 1
            && get_status(8546).0 >= 1
            && get_status(8547).0 >= 1
            && get_status(8548).0 >= 1
        {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    let f1 = get_status(8545);
    let f2 = get_status(8546);
    let f3 = get_status(8547);
    let lt = get_status(8548);
    println!("Slot 1 converged: f1={f1:?} f2={f2:?} f3={f3:?} light={lt:?}");
    assert_eq!((f1.0, f2.0, f3.0, lt.0), (1, 1, 1, 1));
    assert_eq!(f1.1, f2.1);
    assert_eq!(f2.1, f3.1);
    assert_eq!(f3.1, lt.1);
    assert_eq!(f1.2, 1);

    // Replay must return 409 Conflict.
    let (c_rep, _) = http_req(
        8546,
        "POST",
        "/intent",
        &format!("{{\"transition_hex\":\"{tx1_hex}\"}}"),
    );
    assert_eq!(c_rep, 409);

    // Submit valid signed v3 tx #2 to folder-2 (rotates proposer!).
    let tx2_hex = build_tx(chain_id, &mut store0, &mut tok_obj, 5_000, 120, &mut trader);
    let (c2, b2) = http_req(
        8546,
        "POST",
        "/intent",
        &format!("{{\"transition_hex\":\"{tx2_hex}\"}}"),
    );
    assert_eq!(c2, 200, "Docker tx2 rejected: {b2}");

    let d2 = Instant::now() + Duration::from_secs(20);
    while Instant::now() < d2 {
        if get_status(8545).0 >= 2
            && get_status(8546).0 >= 2
            && get_status(8547).0 >= 2
            && get_status(8548).0 >= 2
        {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    let f1_2 = get_status(8545);
    let f2_2 = get_status(8546);
    let f3_2 = get_status(8547);
    let lt_2 = get_status(8548);
    println!("Slot 2 converged: f1={f1_2:?} f2={f2_2:?} f3={f3_2:?} light={lt_2:?}");
    assert_eq!((f1_2.0, f2_2.0, f3_2.0, lt_2.0), (2, 2, 2, 2));
    assert_eq!(f1_2.1, f2_2.1);
    assert_eq!(f2_2.1, f3_2.1);
    assert_eq!(f3_2.1, lt_2.1);
    assert_eq!(f1_2.2, 2);
}
