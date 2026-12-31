//! `mote` developer & Testnet-0 multi-node CLI (`v0.2.0-testnet`).
//!
//! Commands:
//! - `mote init [--out <dir>]`
//! - `mote check <file.lean>`
//! - `mote prove --invariant <token|amm|lp> --witness <json>`
//! - `mote fold [--blocks <n>] [--txs-per-block <m>]`
//! - `mote node --genesis <path> --listen <multiaddr> --bootnodes <csv> --rpc-port <port> [...]`
//! - `mote node --light --bootnodes <csv> [...]`
//! - `mote node --verify-from-genesis [--slots <n>]`
//! - `mote faucet --rpc <url> --to <pubkey>`
//! - `mote bond --amount <usd_equiv> --pool <name> [--rpc <url>] [--folder <name>]`
//! - `mote simulate-attack --type <equivocation|censorship>`

mod node_runtime;

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant};

use mote_consensus::causal::{CausalFastPath, CausalTransfer};
use mote_consensus::slashing::{
    apply_censorship_slash, apply_equivocation_slash, GossipWitness, IncludedTxRecord,
    OmissionFraudProof, PPM_DENOM,
};
use mote_consensus::weights::{compute_fee_split, compute_weight, FolderState, DEFAULT_KAPPA};
use mote_kernel::hash::{
    chain_id_hash, domain_hash, Digest, MerkleTree, Nullifier, OwnershipMode, StateObject,
    DEFAULT_CHAIN_ID,
};
use mote_kernel::pq_sig::{PqKeypair, PqSignature, DEFAULT_MSS_HEIGHT};
use mote_kernel::predicate::{
    AmmPoolState, InvariantId, LpBondAction, LpBondState, TokenState, TransitionPayload,
};
use mote_kernel::verifier::{
    verify_block_proof, verify_transition, BlockProof, ProofBackend, VotePhase,
};
use mote_network::multiaddr::Multiaddr;
use mote_prover::folder::{fold_block, FolderVote, ValidatorEntry};
use mote_prover::stark::{prove_transition, HashStarkBackend};
use mote_prover::witness::LocalStateStore;
use mote_rpc::json::{escape_json, parse_json};
use node_runtime::{spawn_node, GenesisConfig, NodeOptions};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_usage();
        return ExitCode::SUCCESS;
    }

    let result = match args[0].as_str() {
        "init" => cmd_init(&args[1..]),
        "keygen" => cmd_keygen(&args[1..]),
        "check" => cmd_check(&args[1..]),
        "prove" => cmd_prove(&args[1..]),
        "fold" => cmd_fold(&args[1..]),
        "node" => cmd_node(&args[1..]),
        "faucet" => cmd_faucet(&args[1..]),
        "bond" => cmd_bond(&args[1..]),
        "simulate-attack" => cmd_simulate_attack(&args[1..]),
        "genesis-export" => cmd_genesis_export(&args[1..]),
        other => Err(format!(
            "unknown command '{other}'\nRun `mote --help` for usage."
        )),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    println!("mote v0.2.0-testnet — Post-quantum, stateless, invariant-first PoF blockchain CLI");
    println!();
    println!("USAGE:");
    println!("  mote init [--out <dir>]");
    println!("  mote keygen --out <path> [--height <H>]");
    println!("  mote check <file.lean>");
    println!("  mote prove --invariant <token|amm|lp> --witness <json>");
    println!("  mote fold [--blocks <n>] [--txs-per-block <m>]");
    println!("  mote node --help");
    println!("  mote node --genesis testnet/genesis.json --key-file <path> --listen /ip4/127.0.0.1/tcp/9000 --bootnodes <csv> --rpc-port 8545");
    println!("  mote node --light --bootnodes <multiaddr> [--rpc-port 8546]");
    println!("  mote node --verify-from-genesis [--slots <n>]");
    println!("  mote faucet --rpc http://127.0.0.1:8545 --to <pubkey>");
    println!("  mote bond --amount <usd_equiv> --pool tMOTE-tUSDC [--rpc http://127.0.0.1:8545]");
    println!("  mote simulate-attack --type <equivocation|censorship>");
    println!("  mote genesis-export [--out testnet/genesis.json]");
}

fn print_node_help() {
    println!("mote node — Run a Mote Testnet-0 Folder, stateless light node, or local verifier");
    println!();
    println!("MODES:");
    println!("  --genesis <path>           Load canonical genesis JSON and run a live P2P Folder node");
    println!("  --light                    Join mid-chain and sync sequentially via /mote/sync/v1");
    println!("  --verify-from-genesis      Run the fast in-process multi-slot genesis-to-tip verifier");
    println!();
    println!("NETWORK & RPC FLAGS:");
    println!("  --listen <multiaddr>       Listen address (default: /ip4/127.0.0.1/tcp/9000)");
    println!("  --bootnodes <csv>          Comma-separated bootnode multiaddresses");
    println!("  --key-file <path>          Persistent 0o600 MSS validator key file (from `mote keygen`)");
    println!("  --allow-peers <csv_hex>    Additional non-validator peer key hashes allowed to connect");
    println!("  --rpc-port <port>          Enable HTTP/1.1 + CORS + WebSocket RPC server");
    println!("  --rpc-host <host>          RPC bind host (default: 127.0.0.1)");
    println!("  --data-dir <dir>           Persistent storage directory (default: .mote/testnet-0)");
    println!("  --folder-id <name>         Human-readable log label for this node");
    println!("  --slot-ms <ms>             Slot duration in ms (default: 2000)");
    println!("  --slots <n>                Slot count for --verify-from-genesis (or max live slots)");
    println!("  --no-produce               Run as a validating/relaying peer without proposing blocks");
    println!();
    println!("ADVERSARIAL / CHAOS FLAGS:");
    println!("  --chaos-equivocate         Double-sign height 1 with --key-file (triggers correlated slash)");
    println!("  --chaos-censor             Disabled pending provable receipt/timing (see docs/OMISSION_PROOFS.md)");
}

fn flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    let prefix = format!("{flag}=");
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            let val = args.get(i + 1).map(String::as_str)?;
            if val.starts_with("--") {
                return None;
            }
            return Some(val);
        }
        if let Some(val) = args[i].strip_prefix(&prefix) {
            return if val.is_empty() { None } else { Some(val) };
        }
        i += 1;
    }
    None
}

fn has_flag(args: &[String], flag: &str) -> bool {
    let value_flags = [
        "--genesis",
        "--listen",
        "--bootnodes",
        "--key-file",
        "--allow-peers",
        "--height",
        "--rpc-port",
        "--rpc-host",
        "--data-dir",
        "--folder-id",
        "--slot-ms",
        "--slots",
        "--out",
        "--invariant",
        "--witness",
        "--type",
        "--rpc",
        "--to",
        "--amount",
        "--pool",
        "--folder",
    ];
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            return true;
        }
        if value_flags.contains(&args[i].as_str()) {
            if let Some(next) = args.get(i + 1) {
                if !next.starts_with("--") {
                    i += 2;
                    continue;
                }
            }
        }
        i += 1;
    }
    false
}

fn http_post_json(rpc_url: &str, path: &str, body: &str) -> Result<(u16, String), String> {
    if rpc_url.contains('\r')
        || rpc_url.contains('\n')
        || path.contains('\r')
        || path.contains('\n')
    {
        return Err("CRLF characters are forbidden in RPC URL or path".to_string());
    }
    let trimmed = rpc_url.trim();
    let (scheme_ok, stripped) = if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://")
    {
        (true, &trimmed[7..])
    } else if trimmed.contains("://") {
        (false, "")
    } else {
        (true, trimmed)
    };
    if !scheme_ok {
        return Err("only http:// RPC endpoints are supported by the pure-Rust CLI client (refusing non-http scheme or plaintext downgrade)".to_string());
    }
    let (authority, base_path) = match stripped.split_once('/') {
        Some((a, p)) => (a, format!("/{}", p.trim_end_matches('/'))),
        None => (stripped, String::new()),
    };
    let full_path = if base_path.is_empty() || base_path == "/" {
        path.to_string()
    } else if path.starts_with('/') {
        format!("{base_path}{path}")
    } else {
        format!("{base_path}/{path}")
    };
    let addr = if authority.starts_with('[') {
        if let Some(close) = authority.find(']') {
            let rest = &authority[close + 1..];
            if rest.starts_with(':') {
                authority.to_string()
            } else if rest.is_empty() {
                format!("{authority}:80")
            } else {
                return Err(format!("invalid IPv6 RPC authority: {authority}"));
            }
        } else {
            return Err(format!("unclosed IPv6 bracket in RPC URL: {authority}"));
        }
    } else if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{authority}:80")
    };
    let mut stream = TcpStream::connect(&addr)
        .map_err(|e| format!("failed connecting to RPC {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let req = format!(
        "POST {full_path} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|e| format!("failed sending RPC request: {e}"))?;
    let mut raw = String::new();
    stream
        .take(1024 * 1024)
        .read_to_string(&mut raw)
        .map_err(|e| format!("failed reading RPC response: {e}"))?;
    let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(500);
    let is_chunked = head.lines().skip(1).any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });
    if is_chunked {
        return Err("chunked HTTP RPC responses are not supported by the CLI client".to_string());
    }
    Ok((status, resp_body.to_string()))
}

fn cmd_keygen(args: &[String]) -> Result<(), String> {
    let out_path = PathBuf::from(
        flag_value(args, "--out").ok_or_else(|| "missing required --out <path>".to_string())?,
    );
    let height = flag_value(args, "--height")
        .unwrap_or("8")
        .parse::<u8>()
        .map_err(|_| "invalid --height integer".to_string())?;
    if height == 0 || height > 10 {
        return Err("--height must be between 1 and 10 (MAX_MSS_HEIGHT)".to_string());
    }
    let signer = mote_storage::PersistentSigner::create_random(&out_path, height)
        .map_err(|e| format!("keygen failed: {e}"))?;
    let pk = signer.public_key();
    println!("Generated persistent MSS validator keypair (0o600, no secret printed)");
    println!("  key_file       : {}", out_path.display());
    println!("  id             : {}", signer.key_hash());
    println!("  tree_height    : {height} ({} OTS leaves)", signer.remaining_signatures());
    println!("  public_key_hex : {}", node_runtime::encode_pubkey_hex(&pk));
    Ok(())
}

fn cmd_genesis_export(args: &[String]) -> Result<(), String> {
    let out_path = PathBuf::from(flag_value(args, "--out").unwrap_or("testnet/genesis.json"));
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir failed: {e}"))?;
        }
    }
    let gen = GenesisConfig::default_testnet()?;
    let json = gen.to_json();
    fs::write(&out_path, json).map_err(|e| format!("failed writing {}: {e}", out_path.display()))?;
    println!("Wrote canonical genesis config to {}", out_path.display());
    println!("  chain_id           : {}", gen.chain_id);
    println!("  genesis_state_root : {}", gen.genesis_state_root);
    Ok(())
}

fn cmd_faucet(args: &[String]) -> Result<(), String> {
    let rpc = flag_value(args, "--rpc").unwrap_or("http://127.0.0.1:8545");
    let to = flag_value(args, "--to")
        .ok_or_else(|| "usage: mote faucet --rpc <url> --to <pubkey>".to_string())?;
    let body = format!("{{\"to\":\"{}\"}}", escape_json(to));
    let (status, resp) = http_post_json(rpc, "/faucet", &body)?;
    println!("HTTP {status}: {resp}");
    if status >= 400 {
        return Err(format!("faucet request returned HTTP {status}"));
    }
    Ok(())
}

fn cmd_bond(args: &[String]) -> Result<(), String> {
    let amount = flag_value(args, "--amount")
        .ok_or_else(|| "usage: mote bond --amount <usd_equiv> --pool tMOTE-tUSDC [--rpc <url>] [--folder <name>]".to_string())?
        .parse::<u128>()
        .map_err(|_| "invalid --amount integer".to_string())?;
    let pool = flag_value(args, "--pool").unwrap_or("tMOTE-tUSDC");
    let rpc = flag_value(args, "--rpc").unwrap_or("http://127.0.0.1:8545");
    let folder = flag_value(args, "--folder").unwrap_or("folder-1");
    let body = format!(
        "{{\"amount\":{amount},\"pool\":\"{}\",\"folder\":\"{}\"}}",
        escape_json(pool),
        escape_json(folder)
    );
    let (status, resp) = http_post_json(rpc, "/bond", &body)?;
    println!("HTTP {status}: {resp}");
    if status >= 400 {
        return Err(format!("bond request returned HTTP {status}"));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn sign_transition_digest(
    kp: &mut PqKeypair,
    inv: InvariantId,
    ownership: OwnershipMode,
    obj_id: &Digest,
    prior_comm: &Digest,
    next_comm: &Digest,
    nullifier: &Nullifier,
    fee: u64,
) -> Result<PqSignature, String> {
    use mote_kernel::verifier::TransitionProof;
    let cid = chain_id_hash(DEFAULT_CHAIN_ID);
    let msg = TransitionProof::sign_message(&cid, inv, ownership, obj_id, prior_comm, next_comm, nullifier, fee);
    kp.sign(&msg).map_err(|e| e.to_string())
}

fn cmd_init(args: &[String]) -> Result<(), String> {
    let out_dir = PathBuf::from(flag_value(args, "--out").unwrap_or(".mote"));
    fs::create_dir_all(&out_dir)
        .map_err(|e| format!("failed creating {}: {e}", out_dir.display()))?;

    let seed = domain_hash(b"MOTE:GENESIS_KEY:V1", &[b"devnet-operator-0"]).0;
    let kp = PqKeypair::from_seed(seed, DEFAULT_MSS_HEIGHT).map_err(|e| e.to_string())?;
    let pk = kp.public_key();
    let pk_hash = pk.key_hash();

    let mut store = LocalStateStore::new_default().map_err(|e| e.to_string())?;
    let genesis_token = StateObject {
        id: domain_hash(b"MOTE:OBJ:GENESIS", &[b"treasury"]),
        owner: pk_hash,
        counterparty: None,
        invariant_id: InvariantId::TokenConservation.as_u32(),
        ownership: OwnershipMode::Owned,
        version: 0,
        payload: TokenState {
            balance_a: 1_000_000_000,
            balance_b: 0,
            total_supply: 1_000_000_000,
        }
        .encode(),
    };
    let genesis_amm = StateObject {
        id: domain_hash(b"MOTE:OBJ:GENESIS", &[b"amm-mote-usdc"]),
        owner: pk_hash,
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
    store.put_object(0, genesis_token).map_err(|e| e.to_string())?;
    let genesis_root = store.put_object(1, genesis_amm).map_err(|e| e.to_string())?;

    let manifest = format!(
        "{{\n  \"version\": \"0.2.0-testnet\",\n  \"merkle_depth\": {},\n  \"genesis_state_root\": \"{}\",\n  \"operator_pk_hash\": \"{}\",\n  \"mss_tree_height\": {},\n  \"mss_root\": \"{}\",\n  \"mss_pub_seed\": \"{}\",\n  \"kappa\": {}\n}}\n",
        MerkleTree::DEFAULT_DEPTH,
        genesis_root,
        pk_hash,
        pk.tree_height,
        pk.root,
        pk.pub_seed,
        DEFAULT_KAPPA,
    );
    let genesis_path = out_dir.join("genesis.json");
    fs::write(&genesis_path, &manifest)
        .map_err(|e| format!("failed writing {}: {e}", genesis_path.display()))?;

    println!("Initialized Mote devnet genesis at {}", genesis_path.display());
    println!("  StateRoot        : {genesis_root}");
    println!("  Operator PQ Hash : {pk_hash}");
    println!(
        "  MSS Height / Keys: {} ({} WOTS+ OTS keys)",
        pk.tree_height,
        1u32 << pk.tree_height
    );
    println!("  Leverage Cap (κ) : {DEFAULT_KAPPA}");
    Ok(())
}

fn strip_lean_comments(source: &str) -> Vec<(usize, String)> {
    let bytes = source.as_bytes();
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut line_no = 1usize;
    let mut block_depth = 0usize;
    let mut in_line_comment = false;
    let mut in_string = false;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        let next = bytes.get(i + 1).copied();

        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
                out.push((line_no, std::mem::take(&mut cur)));
                line_no += 1;
            }
            i += 1;
            continue;
        }

        if block_depth > 0 {
            if b == b'/' && next == Some(b'-') {
                block_depth += 1;
                i += 2;
                continue;
            }
            if b == b'-' && next == Some(b'/') {
                block_depth -= 1;
                cur.push(' ');
                i += 2;
                continue;
            }
            if b == b'\n' {
                out.push((line_no, std::mem::take(&mut cur)));
                line_no += 1;
            }
            i += 1;
            continue;
        }

        if in_string {
            if b == b'\\' && i + 1 < bytes.len() {
                if bytes[i + 1] == b'\n' {
                    out.push((line_no, std::mem::take(&mut cur)));
                    line_no += 1;
                }
                i += 2;
                continue;
            }
            if b == b'"' {
                in_string = false;
                cur.push(' ');
            } else if b == b'\n' {
                out.push((line_no, std::mem::take(&mut cur)));
                line_no += 1;
            }
            i += 1;
            continue;
        }

        if b == b'-' && next == Some(b'-') {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if b == b'/' && next == Some(b'-') {
            block_depth = 1;
            cur.push(' ');
            i += 2;
            continue;
        }
        if b == b'\'' {
            // Skip Lean char literal (e.g., '"', '\'', '\n') without entering string mode.
            if i + 2 < bytes.len() && bytes[i + 1] == b'\\' && bytes.get(i + 3) == Some(&b'\'') {
                cur.push(' ');
                i += 4;
                continue;
            }
            if i + 2 < bytes.len() && bytes[i + 2] == b'\'' {
                cur.push(' ');
                i += 3;
                continue;
            }
        }
        if b == b'"' {
            in_string = true;
            cur.push(' ');
            i += 1;
            continue;
        }
        if b == b'\n' {
            out.push((line_no, std::mem::take(&mut cur)));
            line_no += 1;
            i += 1;
            continue;
        }

        if let Some(ch) = source[i..].chars().next() {
            cur.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    if !cur.is_empty() {
        out.push((line_no, cur));
    }
    out
}

fn has_special_lean_string(source: &str) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut i = 0;
    let mut line_no = 1usize;
    let mut in_line_comment = false;
    let mut block_depth = 0usize;
    let mut in_string = false;

    while i < bytes.len() {
        let b = bytes[i];
        let next = bytes.get(i + 1).copied();

        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
                line_no += 1;
            }
            i += 1;
            continue;
        }
        if block_depth > 0 {
            if b == b'/' && next == Some(b'-') {
                block_depth += 1;
                i += 2;
                continue;
            }
            if b == b'-' && next == Some(b'/') {
                block_depth -= 1;
                i += 2;
                continue;
            }
            if b == b'\n' {
                line_no += 1;
            }
            i += 1;
            continue;
        }
        if in_string {
            if b == b'\\' && i + 1 < bytes.len() {
                if bytes[i + 1] == b'\n' {
                    line_no += 1;
                }
                i += 2;
                continue;
            }
            if b == b'"' {
                in_string = false;
            } else if b == b'\n' {
                line_no += 1;
            }
            i += 1;
            continue;
        }
        if b == b'-' && next == Some(b'-') {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if b == b'/' && next == Some(b'-') {
            block_depth = 1;
            i += 2;
            continue;
        }
        if b == b'\'' {
            if i + 2 < bytes.len() && bytes[i + 1] == b'\\' && bytes.get(i + 3) == Some(&b'\'') {
                i += 4;
                continue;
            }
            if i + 2 < bytes.len() && bytes[i + 2] == b'\'' {
                i += 3;
                continue;
            }
        }
        let is_boundary = i == 0
            || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_');
        if is_boundary {
            if b == b's' && next == Some(b'!') && bytes.get(i + 2) == Some(&b'"') {
                return Some(line_no);
            }
            if b == b'r' {
                let mut j = i + 1;
                while bytes.get(j) == Some(&b'#') {
                    j += 1;
                }
                if bytes.get(j) == Some(&b'"') {
                    return Some(line_no);
                }
            }
        }
        if b == b'"' {
            in_string = true;
        } else if b == b'\n' {
            line_no += 1;
        }
        i += 1;
    }
    None
}

fn audit_lean_source(source: &str) -> (Vec<String>, Vec<String>) {
    let forbidden = [
        "sorryAx",
        "sorry",
        "admit",
        "axiom",
        "unsafe",
        "extern",
        "implemented_by",
        "native_decide",
        "ofReduceBool",
        "ofReduceNat",
        "trustCompiler",
        "opaque",
        "partial",
        "run_cmd",
        "addDecl",
        "#eval",
    ];
    let mut violations = Vec::new();
    let mut theorems = Vec::new();
    let mut ns_stack: Vec<String> = Vec::new();

    for (line_no, code) in strip_lean_comments(source) {
        let trimmed = code.trim_start();
        if let Some(ns_rest) = trimmed.strip_prefix("namespace ") {
            let ns_name: String = ns_rest
                .trim_start()
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
                .collect();
            if !ns_name.is_empty() {
                ns_stack.push(ns_name);
            }
        } else if let Some(end_rest) = trimmed.strip_prefix("end") {
            if end_rest.is_empty() || end_rest.starts_with(char::is_whitespace) {
                let end_name: String = end_rest
                    .trim_start()
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
                    .collect();
                if end_name.is_empty() {
                    let _ = ns_stack.pop();
                } else if let Some(pos) = ns_stack.iter().rposition(|n| n == &end_name) {
                    ns_stack.truncate(pos);
                }
            }
        }
        if let Some(t) = extract_theorem_name(&code) {
            if ns_stack.is_empty() || t.contains('.') {
                theorems.push(t);
            } else {
                theorems.push(format!("{}.{t}", ns_stack.join(".")));
            }
        }
        for tok in &forbidden {
            if contains_word(&code, tok) {
                violations.push(format!("line {line_no}: forbidden token '{tok}'"));
            }
        }
    }
    if let Some(line_no) = has_special_lean_string(source) {
        violations.push(format!(
            "line {line_no}: interpolated or raw string literals require manual Lean kernel review"
        ));
    }
    (theorems, violations)
}

fn check_print_axioms_output(text: &str) -> Result<(), String> {
    let mut in_list = false;
    let mut accum = String::new();
    for line in text.lines() {
        let mut cursor = line;
        loop {
            if !in_list {
                if let Some((_, rest)) = cursor.split_once("depends on axioms: [") {
                    in_list = true;
                    accum.clear();
                    cursor = rest;
                } else {
                    break;
                }
            }
            if let Some((part, after)) = cursor.split_once(']') {
                accum.push_str(part);
                for ax in accum.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    if !matches!(ax, "propext" | "Classical.choice" | "Quot.sound") {
                        return Err(format!(
                            "Lean 4 `#print axioms` reported non-standard axiom: {ax}"
                        ));
                    }
                }
                in_list = false;
                accum.clear();
                cursor = after;
            } else {
                accum.push_str(cursor);
                accum.push(' ');
                break;
            }
        }
    }
    if text.contains("sorryAx") {
        return Err("Lean 4 `#print axioms` reported sorryAx!".to_string());
    }
    Ok(())
}

fn cmd_check(args: &[String]) -> Result<(), String> {
    const MAX_LEAN_FILE_BYTES: u64 = 1024 * 1024;
    let path_str = args
        .first()
        .ok_or_else(|| "usage: mote check <file.lean>".to_string())?;
    let path = Path::new(path_str);
    let meta = fs::metadata(path)
        .map_err(|e| format!("failed reading metadata for {}: {e}", path.display()))?;
    if !meta.is_file() || meta.len() > MAX_LEAN_FILE_BYTES {
        return Err(format!("refusing non-regular or oversized Lean file: {}", path.display()));
    }
    let source = fs::read_to_string(path)
        .map_err(|e| format!("failed reading {}: {e}", path.display()))?;

    let (theorems, violations) = audit_lean_source(&source);

    if !violations.is_empty() {
        return Err(format!(
            "axiom audit failed for {}:\n  {}",
            path.display(),
            violations.join("\n  ")
        ));
    }

    println!("Static axiom audit passed: {}", path.display());
    println!(
        "  Theorems found ({}): {}",
        theorems.len(),
        if theorems.is_empty() {
            "none".to_string()
        } else {
            theorems.join(", ")
        }
    );
    println!("  Forbidden axioms/sorry: 0");

    if Command::new("lean").arg("--version").output().is_ok() {
        let mut temp_src = source.clone();
        temp_src.push('\n');
        for thm in &theorems {
            temp_src.push_str(&format!("#print axioms {thm}\n"));
        }
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_path = env::temp_dir().join(format!(
            "mote_axiom_check_{}_{nanos}.lean",
            std::process::id()
        ));
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| format!("failed creating temp lean file: {e}"))?;
        if let Err(e) = f.write_all(temp_src.as_bytes()).and_then(|()| f.flush()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("failed writing temp lean file: {e}"));
        }
        drop(f);
        let output = Command::new("lean").arg(&tmp_path).output();
        let _ = fs::remove_file(&tmp_path);
        let output = output.map_err(|e| format!("failed executing lean: {e}"))?;

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !output.status.success() {
            return Err(format!("Lean 4 verification failed:\n{stdout}\n{stderr}"));
        }
        check_print_axioms_output(&stdout)?;
        check_print_axioms_output(&stderr)?;
        println!("  Lean 4 kernel check : PASSED (only standard axioms in #print axioms)");
    } else {
        println!("  Lean 4 kernel check : SKIPPED (`lean` binary not installed in this environment)");
    }
    Ok(())
}

fn contains_word(haystack: &str, needle: &str) -> bool {
    let trimmed = needle.trim();
    if needle.ends_with(' ') {
        return haystack.contains(needle);
    }
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(trimmed) {
        let abs = start + pos;
        let before_ok = abs == 0
            || !haystack.as_bytes()[abs - 1].is_ascii_alphanumeric()
                && haystack.as_bytes()[abs - 1] != b'_';
        let end = abs + trimmed.len();
        let after_ok = end == haystack.len()
            || !haystack.as_bytes()[end].is_ascii_alphanumeric()
                && haystack.as_bytes()[end] != b'_';
        if before_ok && after_ok {
            return true;
        }
        start = end;
    }
    false
}

fn extract_theorem_name(line: &str) -> Option<String> {
    let mut rest = line.trim_start();
    while let Some(next) = rest
        .strip_prefix("private ")
        .or_else(|| rest.strip_prefix("protected "))
        .or_else(|| rest.strip_prefix("noncomputable "))
    {
        rest = next.trim_start();
    }
    let rest = rest
        .strip_prefix("theorem ")
        .or_else(|| rest.strip_prefix("lemma "))?;
    let name: String = rest
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
        .collect();
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

fn cmd_prove(args: &[String]) -> Result<(), String> {
    let inv_name = flag_value(args, "--invariant")
        .ok_or_else(|| "usage: mote prove --invariant <token|amm|lp> --witness <json>".to_string())?;
    let witness_path = flag_value(args, "--witness")
        .ok_or_else(|| "usage: mote prove --invariant <token|amm|lp> --witness <json>".to_string())?;
    let raw = fs::read_to_string(witness_path)
        .map_err(|e| format!("failed reading witness {witness_path}: {e}"))?;
    let json = parse_json(&raw).map_err(|e| format!("invalid witness JSON: {e}"))?;

    let seed = domain_hash(b"MOTE:PROVE_KEY:V1", &[inv_name.as_bytes()]).0;
    let mut kp = PqKeypair::from_seed(seed, DEFAULT_MSS_HEIGHT).map_err(|e| e.to_string())?;
    let pk = kp.public_key();
    let fee = json.get_u64_or("fee", 100)?;
    let obj_label = json.get_str_or("object_id", "default-object")?;
    let obj_id = domain_hash(b"MOTE:OBJ:CLI", &[obj_label.as_bytes()]);

    let (prior_payload, next_payload, payload, ownership) = match inv_name {
        "token" | "TokenConservation" => {
            let prior = TokenState {
                balance_a: json.get_u128("prior_balance_a")?,
                balance_b: json.get_u128("prior_balance_b")?,
                total_supply: json.get_u128("prior_total_supply")?,
            };
            let next = TokenState {
                balance_a: json.get_u128("next_balance_a")?,
                balance_b: json.get_u128("next_balance_b")?,
                total_supply: json.get_u128("next_total_supply")?,
            };
            let fee_burned = json.get_u128_or("fee_burned", 0)?;
            (
                prior.encode(),
                next.encode(),
                TransitionPayload::Token {
                    prior,
                    next,
                    fee_burned,
                },
                OwnershipMode::Owned,
            )
        }
        "amm" | "AmmConstantProduct" => {
            return Err("AMM swaps are disabled until input and output assets move atomically (Item 5)".to_string());
        }
        "lp" | "LpCooldownBond" => {
            let prior = LpBondState {
                active_bond: json.get_u128("prior_active")?,
                unbonding_amount: json.get_u128("prior_unbonding")?,
                unlock_epoch: json.get_u64_or("prior_unlock_epoch", 0)?,
                current_epoch: json.get_u64_or("prior_current_epoch", 1)?,
                is_slashed: json.get_bool_or("prior_is_slashed", false)?,
            };
            let next = LpBondState {
                active_bond: json.get_u128("next_active")?,
                unbonding_amount: json.get_u128("next_unbonding")?,
                unlock_epoch: json.get_u64_or("next_unlock_epoch", 2)?,
                current_epoch: json.get_u64_or("next_current_epoch", 1)?,
                is_slashed: json.get_bool_or("next_is_slashed", false)?,
            };
            let amount = json.get_u128("amount")?;
            let action = match json.get_str_or("action", "request_unbond")? {
                "deposit" => LpBondAction::Deposit(amount),
                "request_unbond" => LpBondAction::RequestUnbond(amount),
                "finalize_unbond" => LpBondAction::FinalizeUnbond(amount),
                "slash" => LpBondAction::Slash(amount),
                other => return Err(format!("unknown lp bond action '{other}'")),
            };
            (
                prior.encode(),
                next.encode(),
                TransitionPayload::LpBond {
                    prior,
                    next,
                    action,
                },
                OwnershipMode::Shared,
            )
        }
        other => {
            return Err(format!(
                "unknown invariant '{other}'; expected token, amm, or lp"
            ));
        }
    };

    let inv_id = payload.invariant_id();
    let prior_obj = StateObject {
        id: obj_id,
        owner: pk.key_hash(),
        counterparty: None,
        invariant_id: inv_id.as_u32(),
        ownership,
        version: 0,
        payload: prior_payload,
    };
    let next_obj = StateObject {
        version: 1,
        payload: next_payload,
        ..prior_obj.clone()
    };

    let mut store = LocalStateStore::new_default().map_err(|e| e.to_string())?;
    let state_root = store.put_object(0, prior_obj.clone()).map_err(|e| e.to_string())?;
    let witness = store.build_witness(0).map_err(|e| e.to_string())?;
    let nullifier = Nullifier::derive_for_object(&prior_obj);
    let sig = sign_transition_digest(
        &mut kp,
        inv_id,
        ownership,
        &obj_id,
        &prior_obj.commitment(),
        &next_obj.commitment(),
        &nullifier,
        fee,
    )?;

    let prove_start = Instant::now();
    let tx = prove_transition(
        &witness,
        next_obj.clone(),
        payload,
        ownership,
        fee,
        &pk,
        &sig,
    )
    .map_err(|e| e.to_string())?;
    let prove_ms = prove_start.elapsed().as_secs_f64() * 1000.0;

    let backend = HashStarkBackend;
    let verify_start = Instant::now();
    verify_transition(&tx, &state_root, &backend).map_err(|e| e.to_string())?;
    let verify_ms = verify_start.elapsed().as_secs_f64() * 1000.0;

    println!("Transition Proof Verified [{}]", backend.name());
    println!("  Invariant        : {} (id={})", inv_id.name(), inv_id.as_u32());
    println!("  Prior StateRoot  : {state_root}");
    println!("  Prior Commitment : {}", tx.prior_commitment);
    println!("  Next Commitment  : {}", tx.next_commitment);
    println!("  Nullifier        : {}", tx.nullifier.digest());
    println!(
        "  Sig Commitment   : {} (raw {} B WOTS+/MSS sig kept OFF-CHAIN)",
        tx.sig_commitment,
        sig.serialized_size()
    );
    println!(
        "  STARK Proof Size : {} bytes ({:.2} KB full, {} B folded envelope)",
        tx.stark_proof.serialized_size(),
        tx.stark_proof.serialized_size() as f64 / 1024.0,
        tx.stark_proof.folded_envelope_size()
    );
    println!("  Prove / Verify   : {prove_ms:.2} ms / {verify_ms:.2} ms");
    Ok(())
}

fn run_devnet_folding(blocks: usize, txs_per_block: usize) -> Result<(BlockProof, Digest, u64, f64, usize), String> {
    let backend = HashStarkBackend;
    let mut store = LocalStateStore::new_default().map_err(|e| e.to_string())?;
    let cid_hash = chain_id_hash(DEFAULT_CHAIN_ID);

    let mut folder_kps: Vec<PqKeypair> = Vec::new();
    let mut validators: Vec<ValidatorEntry> = Vec::new();
    for i in 0..4u8 {
        let mut seed = [0u8; 32];
        seed[0] = 0xA0 + i;
        let kp = PqKeypair::from_seed(seed, 6).map_err(|e| e.to_string())?;
        let id = domain_hash(b"MOTE:FOLDER", &[&[i]]);
        let w = compute_weight(5_000_000, 100_000, DEFAULT_KAPPA);
        validators.push(ValidatorEntry {
            id,
            public_key: kp.public_key(),
            weight: w,
        });
        folder_kps.push(kp);
    }

    let mut accounts: Vec<(u64, StateObject, TokenState, PqKeypair)> = Vec::new();
    for i in 0..txs_per_block {
        let mut seed = [0u8; 32];
        seed[0] = 0x30;
        seed[1..9].copy_from_slice(&(i as u64).to_le_bytes());
        let kp = PqKeypair::from_seed(seed, 6).map_err(|e| e.to_string())?;
        let state = TokenState {
            balance_a: 1_000_000 + (i as u128) * 10_000,
            balance_b: 0,
            total_supply: 1_000_000 + (i as u128) * 10_000,
        };
        let obj = StateObject {
            id: domain_hash(b"MOTE:TOK", &[&(i as u64).to_le_bytes()]),
            owner: kp.key_hash(),
            counterparty: None,
            invariant_id: InvariantId::TokenConservation.as_u32(),
            ownership: OwnershipMode::Owned,
            version: 0,
            payload: state.encode(),
        };
        store.put_object(i as u64, obj.clone()).map_err(|e| e.to_string())?;
        accounts.push((i as u64, obj, state, kp));
    }
    let genesis_root = store.state_root();
    let mut client_store = store.clone();
    let mut chain: Vec<BlockProof> = Vec::with_capacity(blocks);
    let mut raw_tx_bytes: usize = 0;

    for _b in 0..blocks {
        let mut batch = Vec::with_capacity(txs_per_block);
        for (leaf_idx, obj, cur_state, kp) in &mut accounts {
            let amount = 1_000u128;
            let fee_burned = 100u128;
            let next_state = TokenState {
                balance_a: cur_state.balance_a - amount - fee_burned,
                balance_b: cur_state.balance_b + amount,
                total_supply: cur_state.total_supply - fee_burned,
            };
            let next_obj = StateObject {
                version: obj.version + 1,
                payload: next_state.encode(),
                ..obj.clone()
            };
            let witness = client_store.build_witness(*leaf_idx).map_err(|e| e.to_string())?;
            let nullifier = Nullifier::derive_for_object(obj);
            let sig = sign_transition_digest(
                kp,
                InvariantId::TokenConservation,
                OwnershipMode::Owned,
                &obj.id,
                &obj.commitment(),
                &next_obj.commitment(),
                &nullifier,
                100,
            )?;
            let tx = prove_transition(
                &witness,
                next_obj.clone(),
                TransitionPayload::Token {
                    prior: *cur_state,
                    next: next_state,
                    fee_burned,
                },
                OwnershipMode::Owned,
                100,
                &kp.public_key(),
                &sig,
            )
            .map_err(|e| e.to_string())?;
            raw_tx_bytes += tx.stark_proof.serialized_size() + sig.serialized_size();
            client_store
                .put_object(*leaf_idx, next_obj.clone())
                .map_err(|e| e.to_string())?;
            *obj = next_obj;
            *cur_state = next_state;
            batch.push(tx);
        }

        let prev_ref = chain.last();
        let next_h = prev_ref.map_or(0, |p| p.height.saturating_add(1));
        let leader_id = mote_kernel::verifier::leader_for_height_view(next_h, 0, &validators)
            .ok_or_else(|| "empty validator set".to_string())?;
        let val_ids: Vec<Digest> = validators.iter().map(|v| v.id).collect();
        let leader_idx = val_ids
            .iter()
            .position(|id| *id == leader_id)
            .ok_or_else(|| "leader index missing".to_string())?;
        let kps_cell = std::cell::RefCell::new(&mut folder_kps);
        let block = fold_block(
            genesis_root,
            prev_ref,
            &mut store,
            &batch,
            &validators,
            &backend,
            |prop_msg| {
                let mut kps = kps_cell.borrow_mut();
                let sig = kps[leader_idx]
                    .sign(&prop_msg)
                    .map_err(|_| mote_prover::folder::FolderError::StateUpdateFailed)?;
                Ok((leader_id, sig))
            },
            |height, view, block_hash, state_root| {
                let mut kps = kps_cell.borrow_mut();
                let mut votes = Vec::with_capacity(kps.len());
                for (i, kp) in kps.iter_mut().enumerate() {
                    let msg = FolderVote::sign_message(
                        &cid_hash,
                        height,
                        view,
                        VotePhase::Commit,
                        &block_hash,
                        &state_root,
                    );
                    if let Ok(sig) = kp.sign(&msg) {
                        votes.push(FolderVote {
                            chain_id_hash: cid_hash,
                            folder_id: val_ids[i],
                            block_height: height,
                            view,
                            phase: VotePhase::Commit,
                            block_hash,
                            state_root,
                            signature: sig,
                        });
                    }
                }
                votes
            },
        )
        .map_err(|e| e.to_string())?;
        chain.push(block);
    }

    let verify_start = Instant::now();
    let mut prev_link: Option<(u64, Digest, Digest)> = None;
    for blk in &chain {
        let p_ref = prev_link.as_ref().map(|(h, r, ph)| (*h, r, ph));
        verify_block_proof(blk, &cid_hash, &genesis_root, p_ref, &validators, &backend)
            .map_err(|e| e.to_string())?;
        prev_link = Some((blk.height, blk.state_root, blk.proof_hash()));
    }
    let sync_ms = verify_start.elapsed().as_secs_f64() * 1000.0;

    let tip = chain.pop().ok_or_else(|| "no blocks were produced".to_string())?;
    let total_txs = tip.total_txs;
    Ok((tip, genesis_root, total_txs, sync_ms, raw_tx_bytes))
}

fn cmd_fold(args: &[String]) -> Result<(), String> {
    let blocks = flag_value(args, "--blocks")
        .unwrap_or("4")
        .parse::<usize>()
        .map_err(|_| "invalid --blocks integer".to_string())?;
    let txs_per_block = flag_value(args, "--txs-per-block")
        .unwrap_or("3")
        .parse::<usize>()
        .map_err(|_| "invalid --txs-per-block integer".to_string())?;
    if blocks == 0 || blocks > 24 {
        return Err("--blocks must be between 1 and 24 for devnet MSS key budget".to_string());
    }
    if txs_per_block == 0 || txs_per_block > 256 {
        return Err("--txs-per-block must be between 1 and 256".to_string());
    }

    let (tip, genesis_root, total_txs, sync_ms, raw_bytes) =
        run_devnet_folding(blocks, txs_per_block)?;
    let tip_kb = tip.tip_size_bytes() as f64 / 1024.0;
    let raw_kb = raw_bytes as f64 / 1024.0;
    let fee_split = compute_fee_split(u128::from(total_txs) * 100);

    println!("Folded {blocks} blocks ({total_txs} TokenConservation transitions) into v3 BlockProof");
    println!("  Genesis StateRoot  : {genesis_root}");
    println!("  Tip StateRoot      : {}", tip.state_root);
    println!("  Tip Block Height   : {}", tip.height);
    println!("  Raw Tx + PQ Sigs   : {raw_kb:.2} KB");
    println!(
        "  Folded Tip Proof   : {tip_kb:.2} KB (compression ratio {:.1}x)",
        raw_kb / tip_kb.max(0.01)
    );
    println!("  Genesis-to-Tip Sync: {sync_ms:.2} ms");
    println!(
        "  Base Fee Split     : {} burned (F_i) | {} LP tip | {} Folder tip",
        fee_split.burned, fee_split.lp_tip, fee_split.folder_tip
    );
    Ok(())
}

fn cmd_node(args: &[String]) -> Result<(), String> {
    if has_flag(args, "-h") || has_flag(args, "--help") {
        print_node_help();
        return Ok(());
    }

    // Preserve legacy v0.1 in-process verifier mode.
    if has_flag(args, "--verify-from-genesis") {
        let slots = flag_value(args, "--slots")
            .unwrap_or("6")
            .parse::<usize>()
            .map_err(|_| "invalid --slots integer".to_string())?;
        if slots == 0 || slots > 24 {
            return Err("--slots must be between 1 and 24".to_string());
        }
        return run_verify_from_genesis(slots);
    }

    // Live Testnet-0 multi-node mode.
    let light_mode = has_flag(args, "--light");
    let genesis = match flag_value(args, "--genesis") {
        Some(path) => GenesisConfig::load(Path::new(path))?,
        None => GenesisConfig::default_testnet()?,
    };
    let listen_str = flag_value(args, "--listen").unwrap_or("/ip4/127.0.0.1/tcp/9000");
    let listen_multiaddr = Multiaddr::parse(listen_str).map_err(|e| e.to_string())?;
    let bootnodes_csv = flag_value(args, "--bootnodes").unwrap_or("");
    let bootnodes = Multiaddr::parse_list(bootnodes_csv).map_err(|e| e.to_string())?;
    let mut allowed_peers = BTreeSet::new();
    if let Some(csv) = flag_value(args, "--allow-peers") {
        for part in csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let d = Digest::from_hex(part)
                .map_err(|e| format!("invalid --allow-peers digest '{part}': {e}"))?;
            allowed_peers.insert(d);
        }
    }
    let rpc_port = match flag_value(args, "--rpc-port") {
        Some(p) => Some(p.parse::<u16>().map_err(|_| "invalid --rpc-port".to_string())?),
        None => None,
    };
    let rpc_host = flag_value(args, "--rpc-host").unwrap_or("127.0.0.1").to_string();
    let data_dir = PathBuf::from(flag_value(args, "--data-dir").unwrap_or(".mote/testnet-0"));
    let key_file = flag_value(args, "--key-file").map(PathBuf::from);
    let folder_name = flag_value(args, "--folder-id")
        .unwrap_or(if light_mode { "light-node" } else { "folder-1" })
        .to_string();
    let slot_interval_ms = flag_value(args, "--slot-ms")
        .unwrap_or("2000")
        .parse::<u64>()
        .map_err(|_| "invalid --slot-ms".to_string())?;
    let max_slots = match flag_value(args, "--slots") {
        Some(s) => Some(s.parse::<u64>().map_err(|_| "invalid --slots".to_string())?),
        None => None,
    };
    let chaos_equivocate = has_flag(args, "--chaos-equivocate");
    let chaos_censor = has_flag(args, "--chaos-censor");
    let produce_blocks = !light_mode && !has_flag(args, "--no-produce") && !chaos_equivocate && !chaos_censor;

    let node = spawn_node(NodeOptions {
        genesis: genesis.clone(),
        listen_multiaddr,
        bootnodes,
        rpc_port,
        rpc_host,
        data_dir,
        key_file,
        allowed_peers,
        light_mode,
        folder_name: folder_name.clone(),
        slot_interval_ms,
        max_slots,
        chaos_equivocate,
        chaos_censor,
        produce_blocks,
    })?;

    println!(
        "[mote:{folder_name}] Started {} node on {} (chain_id={}, p2p={})",
        if light_mode {
            "stateless light"
        } else if chaos_equivocate {
            "chaos-equivocate"
        } else if chaos_censor {
            "chaos-censor"
        } else {
            "Folder"
        },
        node.p2p.listen_multiaddr(),
        genesis.chain_id,
        node.p2p.peer_id().short_hex()
    );

    if max_slots.is_some() {
        node.join();
    } else {
        loop {
            std::thread::sleep(Duration::from_secs(1));
        }
    }
    Ok(())
}

fn run_verify_from_genesis(slots: usize) -> Result<(), String> {
    let mut causal = CausalFastPath::new();
    let mut user_kp = PqKeypair::from_seed([0x21u8; 32], 5).map_err(|e| e.to_string())?;
    let user_pk = user_kp.public_key();
    let mut tok_state = TokenState {
        balance_a: 1_000_000,
        balance_b: 0,
        total_supply: 1_000_000,
    };
    let mut tok_obj = StateObject {
        id: domain_hash(b"MOTE:CAUSAL:USER", &[b"alice"]),
        owner: user_pk.key_hash(),
        counterparty: None,
        invariant_id: InvariantId::TokenConservation.as_u32(),
        ownership: OwnershipMode::Owned,
        version: 0,
        payload: tok_state.encode(),
    };
    let cid_hash = chain_id_hash(DEFAULT_CHAIN_ID);
    causal.register_object(&tok_obj).map_err(|e| e.to_string())?;
    for _ in 0..slots {
        let next_state = TokenState {
            balance_a: tok_state.balance_a - 1_000,
            balance_b: tok_state.balance_b + 1_000,
            total_supply: tok_state.total_supply,
        };
        let next_obj = StateObject {
            version: tok_obj.version + 1,
            payload: next_state.encode(),
            ..tok_obj.clone()
        };
        let nullifier = Nullifier::derive_for_object(&tok_obj);
        let sig = user_kp
            .sign(&CausalTransfer::sign_message_for_chain(&cid_hash, &tok_obj, &next_obj, &nullifier))
            .map_err(|e| e.to_string())?;
        let tx = CausalTransfer {
            prior_object: tok_obj,
            next_object: next_obj.clone(),
            payload: TransitionPayload::Token {
                prior: tok_state,
                next: next_state,
                fee_burned: 0,
            },
            nullifier,
            owner_pk: user_pk,
            owner_sig: sig,
            counterparty: None,
        };
        causal.process_transfer(&tx).map_err(|e| e.to_string())?;
        tok_obj = next_obj;
        tok_state = next_state;
    }

    let (tip, genesis_root, total_txs, sync_ms, _raw_bytes) = run_devnet_folding(slots, 2)?;
    let tip_kb = tip.tip_size_bytes() as f64 / 1024.0;
    let full_kb = tip.full_proof_size_bytes() as f64 / 1024.0;

    println!("Mote Stateless Node — Verified Genesis-to-Tip");
    println!("  Slots Finalized    : {slots} (height 0..={})", tip.height);
    println!("  Genesis StateRoot  : {genesis_root}");
    println!("  Verified StateRoot : {}", tip.state_root);
    println!("  Shared Batch Txs   : {total_txs} (folded into BlockProof)");
    println!(
        "  Causal Owned Txs   : {} (1-round fast-path, 0 Folder overhead)",
        causal.settled_count()
    );
    println!(
        "  Quorum Weight      : {}/{}",
        tip.quorum_cert.signed_weight, tip.quorum_cert.total_weight
    );
    println!(
        "  BlockProof Size    : {tip_kb:.2} KB tip envelope ({full_kb:.2} KB incl. FRI queries, << 100 KB budget)"
    );
    println!("  Genesis Sync Time  : {sync_ms:.2} ms");
    Ok(())
}

fn cmd_simulate_attack(args: &[String]) -> Result<(), String> {
    let attack_type = flag_value(args, "--type")
        .ok_or_else(|| "usage: mote simulate-attack --type <equivocation|censorship>".to_string())?;
    match attack_type {
        "equivocation" => simulate_equivocation(),
        "censorship" => simulate_censorship(),
        other => Err(format!(
            "unknown attack type '{other}'; expected 'equivocation' or 'censorship'"
        )),
    }
}

fn simulate_equivocation() -> Result<(), String> {
    let total_b = 100_000_000u128;
    let attacker_b = 34_000_000u128;
    let attacker_f = 500_000u128;
    let total_w = 100_000_000u128;
    let attacker_w = compute_weight(attacker_b, attacker_f, DEFAULT_KAPPA);

    let mut attacker = FolderState::new(
        domain_hash(b"MOTE:ATTACKER", &[b"equivocator-34pct"]),
        attacker_b,
        attacker_f,
    );
    let report = apply_equivocation_slash(&mut attacker, attacker_w, total_w)
        .map_err(|e| e.to_string())?;

    println!("=== Adversarial Simulation: 34% Equivocation (Double-Finality) ===");
    println!("Initial Attacker State : B_i = {attacker_b} (34% of {total_b}), F_i = {attacker_f}");
    println!("Slash Formula          : min(1.0, 3.0 * p) * B_i, F_i = 0");
    println!();
    println!("Mote Proof-of-Folding (PoF):");
    println!(
        "  Correlated Slash %   : {:.1}% ({}/{} ppm)",
        report.slash_ppm as f64 / 10_000.0,
        report.slash_ppm,
        PPM_DENOM
    );
    println!(
        "  LP Bond Slashed (B_i): {} (remaining: {})",
        report.bond_slashed, report.remaining_bond_b
    );
    println!(
        "  Fee Capital (F_i)    : {} burned (remaining: {})",
        report.fee_credit_burned, report.remaining_fee_f
    );
    println!("  Settlement Speed     : Immediate automated proof-based slash");
    println!();
    println!("Ethereum PoS Comparison:");
    println!("  Slash Magnitude      : Up to 100% correlated slash over 36-day exit queue");
    println!("  Burned Work Capital  : None (no F_i fee-history forfeiture)");
    println!("  Capital Efficiency   : Staked ETH is dead capital vs. Mote productive DeFi LP");
    Ok(())
}

fn simulate_censorship() -> Result<(), String> {
    let mut attacker = FolderState::new(
        domain_hash(b"MOTE:ATTACKER", &[b"censor-51pct"]),
        51_000_000,
        750_000,
    );
    let mut witness_kp = PqKeypair::from_seed([0xE1u8; 32], 5).map_err(|e| e.to_string())?;
    let mut causal = CausalFastPath::new();
    let mut user_kp = PqKeypair::from_seed([0xF1u8; 32], 5).map_err(|e| e.to_string())?;
    let user_pk = user_kp.public_key();
    let mut state = TokenState {
        balance_a: 1_000_000,
        balance_b: 0,
        total_supply: 1_000_000,
    };
    let mut obj = StateObject {
        id: domain_hash(b"MOTE:USER", &[b"p2p-during-censorship"]),
        owner: user_pk.key_hash(),
        counterparty: None,
        invariant_id: InvariantId::TokenConservation.as_u32(),
        ownership: OwnershipMode::Owned,
        version: 0,
        payload: state.encode(),
    };
    let cid_hash = chain_id_hash(DEFAULT_CHAIN_ID);
    causal.register_object(&obj).map_err(|e| e.to_string())?;

    println!("=== Adversarial Simulation: 51% Censorship (Omission Fraud Proofs) ===");
    println!(
        "Initial Cartel State   : B_i = {}, F_i = {}",
        attacker.lp_bond_b, attacker.burned_fee_f
    );
    println!("Epochs | Bond Slashed | Remaining B_i | Remaining F_i | Causal P2P Live");
    println!("-------+--------------+---------------+---------------+----------------");

    let epochs = 10u64;
    let mut p2p_ok = 0u64;
    for epoch in 1..=epochs {
        let base_slot = epoch * 10;
        let intent_id = domain_hash(b"MOTE:INTENT", &[&epoch.to_le_bytes()]);
        let intent_fee = 250u128;
        let wit_sig = witness_kp
            .sign(&GossipWitness::sign_message(&intent_id, intent_fee, base_slot))
            .map_err(|e| e.to_string())?;
        let fraud_proof = OmissionFraudProof {
            intent_id,
            intent_fee,
            omitted_slots: vec![base_slot, base_slot + 1, base_slot + 2, base_slot + 3],
            median_slot_fees: vec![100, 100, 100, 100],
            lower_fee_included: vec![IncludedTxRecord {
                slot: base_slot + 2,
                fee_paid: 95,
                tx_hash: domain_hash(b"MOTE:LOWTX", &[&epoch.to_le_bytes()]),
            }],
            gossip_witnesses: vec![GossipWitness {
                witness_pk: witness_kp.public_key(),
                observed_slot: base_slot,
                signature: wit_sig,
            }],
        };
        let rep = apply_censorship_slash(&mut attacker, &fraud_proof).map_err(|e| e.to_string())?;

        let next_state = TokenState {
            balance_a: state.balance_a - 500,
            balance_b: state.balance_b + 500,
            total_supply: state.total_supply,
        };
        let next_obj = StateObject {
            version: obj.version + 1,
            payload: next_state.encode(),
            ..obj.clone()
        };
        let nullifier = Nullifier::derive_for_object(&obj);
        let sig = user_kp
            .sign(&CausalTransfer::sign_message_for_chain(&cid_hash, &obj, &next_obj, &nullifier))
            .map_err(|e| e.to_string())?;
        causal
            .process_transfer(&CausalTransfer {
                prior_object: obj,
                next_object: next_obj.clone(),
                payload: TransitionPayload::Token {
                    prior: state,
                    next: next_state,
                    fee_burned: 0,
                },
                nullifier,
                owner_pk: user_pk,
                owner_sig: sig,
                counterparty: None,
            })
            .map_err(|e| e.to_string())?;
        obj = next_obj;
        state = next_state;
        p2p_ok += 1;

        println!(
            "  {:>2}   | {:>12} | {:>13} | {:>13} | {}/{} (100%)",
            epoch, rep.bond_slashed, rep.remaining_bond_b, rep.remaining_fee_f, p2p_ok, epoch
        );
    }

    let pct_b_lost = (51_000_000u128 - attacker.lp_bond_b) as f64 / 510_000.0;
    let pct_f_lost = (750_000u128 - attacker.burned_fee_f) as f64 / 7_500.0;
    println!();
    println!("Summary After {epochs} Censorship Epochs:");
    println!(
        "  Mote PoF             : -{pct_b_lost:.1}% B_i slashed, -{pct_f_lost:.2}% F_i burned automatically (no UASF needed!)"
    );
    println!(
        "  Owned P2P Transfers  : {p2p_ok}/{epochs} settled (100.0% censorship-resistant via causal fast-path)"
    );
    println!(
        "  Ethereum PoS         : 0% automated slash (requires social-layer UASF recovery; all tx types impacted)"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_lean_source_catches_line_comment_bypass_and_nested_comments() {
        // `-- /-` must NOT open a block comment that hides `sorry` on the next line.
        let bypass = "-- /-\ntheorem sneaky : True := by\n  sorry\n-/\n";
        let (thms, viols) = audit_lean_source(bypass);
        assert_eq!(thms, vec!["sneaky".to_string()]);
        assert_eq!(viols.len(), 1);
        assert!(viols[0].contains("sorry"));

        // Nested block comments must close cleanly at matching depth.
        let nested = "/- outer /- inner -/ still comment sorry -/\ntheorem ok_thm : True := trivial\n";
        let (thms2, viols2) = audit_lean_source(nested);
        assert_eq!(thms2, vec!["ok_thm".to_string()]);
        assert!(viols2.is_empty());

        // Code after closing a nested comment is still audited.
        let after_nested = "/- /- inner -/ -/\naxiom bad : False\n";
        let (_thms3, viols3) = audit_lean_source(after_nested);
        assert_eq!(viols3.len(), 1);
        assert!(viols3[0].contains("axiom"));

        // Char literal `'"'` must NOT enter string mode and hide following `sorry` / `axiom\t` / `native_decide`.
        let char_bypass = "def q : Char := '\"'\naxiom\tfoo : False\ntheorem t : True := by native_decide\n";
        let (_thms4, viols4) = audit_lean_source(char_bypass);
        assert!(viols4.iter().any(|v| v.contains("axiom")));
        assert!(viols4.iter().any(|v| v.contains("native_decide")));

        // CLI RPC client must refuse silently downgrading https:// to plaintext HTTP.
        assert!(http_post_json("https://example.com", "/faucet", "{}").is_err());
    }

    #[test]
    fn cli_audit_and_flag_parser_regressions() {
        // Normal string literals ending in `r` must not trigger raw-string false positives.
        let normal = "namespace Mote.Sub\ndef msg : String := \"error folder transfer user\"\nprivate lemma ok_lem : True := trivial\nend Mote.Sub\n";
        let (thms, viols) = audit_lean_source(normal);
        assert!(viols.is_empty(), "unexpected violations: {viols:?}");
        assert_eq!(thms, vec!["Mote.Sub.ok_lem".to_string()]);

        // Real raw/interpolated string literals must still be flagged.
        let raw_lit = "def x : String := r#\"hello\"#\n";
        let (_, raw_viols) = audit_lean_source(raw_lit);
        assert_eq!(raw_viols.len(), 1);

        let interp_lit = "def y : String := s!\"hi {x}\"\n";
        let (_, interp_viols) = audit_lean_source(interp_lit);
        assert_eq!(interp_viols.len(), 1);

        // Multi-line `#print axioms` output must reject non-standard axioms.
        assert!(check_print_axioms_output(
            "'T' depends on axioms: [propext,\n  Quot.sound]"
        )
        .is_ok());
        assert!(check_print_axioms_output(
            "'T' depends on axioms: [propext,\n  Lean.ofReduceBool]"
        )
        .is_err());

        // Flag parsing supports `--flag=value` and never swallows following boolean flags.
        let args: Vec<String> = [
            "--rpc-port",
            "--no-produce",
            "--slots=5",
            "--data-dir=/tmp/mote",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(flag_value(&args, "--rpc-port"), None);
        assert!(has_flag(&args, "--no-produce"));
        assert_eq!(flag_value(&args, "--slots"), Some("5"));
        assert_eq!(flag_value(&args, "--data-dir"), Some("/tmp/mote"));

        // Case-insensitive scheme rejection in HTTP client.
        assert!(http_post_json("HTTPS://example.com", "/faucet", "{}").is_err());
        assert!(http_post_json("ftp://example.com", "/faucet", "{}").is_err());
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn defaults_bind_to_localhost() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let repo_root = manifest_dir.parent().unwrap();
        let dockerfile = fs::read_to_string(repo_root.join("Dockerfile")).unwrap();
        let compose = fs::read_to_string(repo_root.join("docker-compose.testnet.yml")).unwrap();
        let join_sh = fs::read_to_string(repo_root.join("scripts/join-testnet.sh")).unwrap();
        let main_rs = fs::read_to_string(manifest_dir.join("src/main.rs")).unwrap();

        assert!(
            !dockerfile.contains("/ip4/0.0.0.0/") && !dockerfile.contains("\"0.0.0.0\""),
            "Dockerfile defaults must bind to localhost, not 0.0.0.0"
        );
        assert!(
            !compose.contains("/ip4/0.0.0.0/") && !compose.contains("\n      - 0.0.0.0\n"),
            "docker-compose.testnet.yml defaults must bind to localhost, not 0.0.0.0"
        );
        assert!(
            !join_sh.contains("/ip4/0.0.0.0/"),
            "scripts/join-testnet.sh must default to localhost, not 0.0.0.0"
        );
        assert!(
            main_rs.contains("unwrap_or(\"/ip4/127.0.0.1/tcp/9000\")"),
            "CLI --listen default must be /ip4/127.0.0.1/tcp/9000"
        );
        assert!(
            main_rs.contains("unwrap_or(\"127.0.0.1\")"),
            "CLI --rpc-host default must be 127.0.0.1"
        );
    }
}
