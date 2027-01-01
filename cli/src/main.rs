//! `mote` — CLI for the Mote v0.3 (Draft) Invariant-First, Post-Quantum Settlement Protocol.
//!
//! Commands:
//! - `mote keygen` — generate a stateless SLH-DSA research keypair (no mutable counter)
//! - `mote init` — print canonical v0.3 genesis parameters, §10 allocation table, and invariant digests
//! - `mote check <file.lean>` — audit a Lean 4 invariant for `sorry`/`admit`/`axiom` (and run `lake build` if installed)
//! - `mote demo` — run a full end-to-end v0.3 block cycle
//! - `mote simulate --attack <equivocation|inactivity|lp-cap|economic>` — simulate v0.3 slashing and economic bounds

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use mote_consensus::bft::{run_bft_round, select_leader};
use mote_consensus::bonds::{
    compute_effective_weights, LpValuation, ValidatorBond, DEFAULT_LP_HAIRCUT_BPS,
    EVIDENCE_WINDOW_DAYS, UNBONDING_DAYS,
};
use mote_consensus::economics::{
    distribute_fees, genesis_allocations, outsider_attack_cost, sustainable_bond_value,
    ServiceFeeSplit, SUPPLY_CAP_MOTE,
};
use mote_consensus::fast_path::{fast_path_checkpoint_root, FastPathCert, FastPathState};
use mote_consensus::inclusion_list::{
    block_honors_inclusion_lists, inclusion_lists_root, sample_il_committee, InclusionList,
};
use mote_consensus::slashing::{apply_inactivity_leak, slash_equivocators};
use mote_da::das::{select_sample_indices, verify_das_samples, DaBlob};
use mote_kernel::hash::{chain_id_hash, domain_hash, Digest, DEFAULT_CHAIN_ID};
use mote_kernel::invariant::{
    AssetId, InvariantKind, PoolState, TokenPayload, MAX_SUPPLY_MOTE, ONE_MOTE,
};
use mote_kernel::object::{
    verify_transition, DeclaredFee, InputAuth, Ownership, ResourceLimits, Transition,
    VerifyContext, VersionedObject,
};
use mote_kernel::proof::{
    committee_root, verify_light_client, BftPhase, CommitteeMember, ResearchHashBackend,
    TrustedCheckpoint,
};
use mote_kernel::slh_dsa::SlhKeypair;
use mote_prover::{
    compress_certificate, fold_chain_proof, prove_transition, verify_proved_transition,
    FoldingAuction, FoldingBid,
};
use mote_storage::{NodeStore, SnapshotData};

fn usage() {
    println!("Mote v0.3.0-draft CLI (Research prototype — see docs/Mote_v0.3_Invariant-First_Post-Quantum_Settlement.pdf)");
    println!("Usage:");
    println!("  mote keygen");
    println!("  mote init");
    println!("  mote check <file.lean>");
    println!("  mote demo");
    println!("  mote simulate --attack <equivocation|inactivity|lp-cap|economic>");
}

fn cmd_keygen() -> Result<(), String> {
    let kp = SlhKeypair::generate_random().map_err(|e| e.to_string())?;
    let pk = kp.public_key();
    println!("Generated stateless SLH-DSA (reduced research params) keypair:");
    println!("  key_hash       : {}", pk.key_hash());
    println!("  public_key_hex : {}", pk.to_hex());
    println!("  note           : stateless — safe across backup/restore (no mutable leaf counter)");
    Ok(())
}

fn cmd_init() {
    let cid = chain_id_hash(DEFAULT_CHAIN_ID);
    println!("Mote v0.3.0-draft Genesis Summary");
    println!("  chain_id       : {DEFAULT_CHAIN_ID} ({cid})");
    println!("  supply_cap     : {SUPPLY_CAP_MOTE} MOTE (10^6 base units/MOTE)");
    println!("  bond_windows   : unbonding={UNBONDING_DAYS}d > evidence={EVIDENCE_WINDOW_DAYS}d");
    println!(
        "  lp_cap         : <= 1/3 of total bonded weight (MOTE side only, haircut={DEFAULT_LP_HAIRCUT_BPS} bps)"
    );
    println!("  invariants (Lean-source-bound digests):");
    for kind in [
        InvariantKind::Token,
        InvariantKind::Pool,
        InvariantKind::Vesting,
        InvariantKind::Bond,
    ] {
        println!("    {:18} : {}", kind.name(), kind.digest());
    }
    println!("  genesis allocations (§10):");
    for row in genesis_allocations() {
        println!(
            "    {:42} {:2}%  vote_at_genesis={}",
            row.name, row.share_pct, row.can_vote_at_genesis
        );
    }
}

/// Strips Lean 4 line comments (`-- ...`) and nested block comments (`/- ... -/`),
/// preserving line numbers with newlines so violation line numbers stay exact.
fn strip_lean_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut block_depth = 0usize;
    let mut in_line_comment = false;

    while i < bytes.len() {
        if in_line_comment {
            if bytes[i] == b'\n' {
                in_line_comment = false;
                out.push('\n');
            }
            i += 1;
            continue;
        }
        if block_depth > 0 {
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'-' {
                block_depth += 1;
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i] == b'-' && bytes[i + 1] == b'/' {
                block_depth -= 1;
                i += 2;
            } else {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'-' {
            block_depth = 1;
            i += 2;
        } else if i + 1 < bytes.len() && bytes[i] == b'-' && bytes[i + 1] == b'-' {
            in_line_comment = true;
            i += 2;
        } else {
            let ch = src[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn audit_lean_source(src: &str) -> Vec<(usize, &'static str)> {
    let stripped = strip_lean_comments(src);
    let mut violations = Vec::new();
    for (idx, line) in stripped.lines().enumerate() {
        for token in line.split(|c: char| !c.is_alphanumeric() && c != '_') {
            match token {
                "sorry" => violations.push((idx + 1, "sorry")),
                "admit" => violations.push((idx + 1, "admit")),
                "axiom" => violations.push((idx + 1, "axiom")),
                _ => {}
            }
        }
    }
    violations
}

fn find_lakefile_dir(file_path: &Path) -> Option<PathBuf> {
    let abs = if file_path.is_absolute() {
        file_path.to_path_buf()
    } else {
        env::current_dir().ok()?.join(file_path)
    };
    let mut cur = abs.parent();
    while let Some(dir) = cur {
        if dir.join("lakefile.lean").exists() || dir.join("lakefile.toml").exists() {
            return Some(dir.to_path_buf());
        }
        cur = dir.parent();
    }
    None
}

fn cmd_check(path_str: &str) -> Result<(), String> {
    let path = Path::new(path_str);
    let src = fs::read_to_string(path)
        .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    let viols = audit_lean_source(&src);
    if !viols.is_empty() {
        for (ln, tok) in &viols {
            eprintln!("  {path_str}:{ln}: forbidden token '{tok}'");
        }
        return Err(format!("Lean audit failed with {} violation(s)", viols.len()));
    }
    println!("Static Lean audit passed: {path_str} (0 sorry/admit/axiom tokens)");

    if Command::new("lake").arg("--version").output().is_ok() {
        let Some(lake_dir) = find_lakefile_dir(path) else {
            return Err(format!("no lakefile.lean found above {}", path.display()));
        };
        let build = Command::new("lake")
            .current_dir(&lake_dir)
            .arg("build")
            .status()
            .map_err(|e| format!("failed running lake build: {e}"))?;
        if !build.success() {
            return Err("lake build failed".to_string());
        }
        println!("lake build succeeded in {}.", lake_dir.display());
    } else {
        println!("note: Lean 4 (`lake`) is not installed in this environment; static check only.");
    }
    Ok(())
}

fn cmd_demo() -> Result<(), String> {
    let cid = chain_id_hash(DEFAULT_CHAIN_ID);
    let backend = ResearchHashBackend;
    let lp_val = LpValuation {
        min_twap_mote_per_share_micro: ONE_MOTE,
        haircut_bps: DEFAULT_LP_HAIRCUT_BPS,
    };

    // 1. Create 3 validator committee (stateless SLH-DSA keys, bond-only weights).
    let val_kps: Vec<SlhKeypair> = (0..3)
        .map(|i| SlhKeypair::from_seed([i + 10; 32]))
        .collect();
    let bonds: Vec<ValidatorBond> = val_kps
        .iter()
        .map(|kp| {
            ValidatorBond::new(
                kp.key_hash(),
                1_000 * ONE_MOTE,
                9_000 * ONE_MOTE,
                0,
                &lp_val,
                false,
            )
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    let eff_weights = compute_effective_weights(&bonds, &lp_val);
    let committee: Vec<CommitteeMember> = val_kps
        .iter()
        .zip(eff_weights.iter())
        .map(|(kp, &(_, w))| CommitteeMember {
            id: kp.key_hash(),
            public_key: kp.public_key(),
            weight: w,
        })
        .collect();
    let croot = committee_root(&committee);

    // 2. Build atomic multi-object §3 PoolInvariant swap (assets bound inside PoolState).
    let trader = SlhKeypair::from_seed([77u8; 32]);
    let trader_id = trader.key_hash();
    let pool_id = domain_hash(b"MOTE:V3:POOL", &[b"MOTE-USDC"]);
    let pool_prev = PoolState {
        asset_x: AssetId::mote(),
        asset_y: AssetId::usdc(),
        reserve_x: 1_000_000,
        reserve_y: 2_000_000,
        total_lp: 1_000_000,
    };
    let in_x: u128 = 10_000;
    let out_y: u128 = 19_743;
    let pool_next = PoolState {
        reserve_x: pool_prev.reserve_x + in_x,
        reserve_y: pool_prev.reserve_y - out_y,
        ..pool_prev
    };
    let pool_in = VersionedObject {
        id: pool_id,
        version: 0,
        invariant_id: InvariantKind::Pool.digest(),
        ownership: Ownership::Shared,
        asset: None,
        payload: pool_prev.encode(),
    };
    let pool_out = VersionedObject {
        version: 1,
        payload: pool_next.encode(),
        ..pool_in.clone()
    };
    let fee = DeclaredFee {
        base_fee: 600,
        service_fee: 400,
    };
    let mote_in = VersionedObject {
        id: domain_hash(b"MOTE:V3:COIN", &[b"trader-mote"]),
        version: 0,
        invariant_id: InvariantKind::Token.digest(),
        ownership: Ownership::Owned(trader_id),
        asset: Some(AssetId::mote()),
        payload: TokenPayload { amount: in_x + 1_000 }.encode(),
    };
    let usdc_out = VersionedObject {
        id: domain_hash(b"MOTE:V3:COIN", &[b"trader-usdc"]),
        version: 0,
        invariant_id: InvariantKind::Token.digest(),
        ownership: Ownership::Owned(trader_id),
        asset: Some(AssetId::usdc()),
        payload: TokenPayload { amount: out_y }.encode(),
    };
    let mut tx = Transition {
        chain_id_hash: cid,
        inputs: vec![pool_in.clone(), mote_in.clone()],
        outputs: vec![pool_out.clone(), usdc_out.clone()],
        fee,
        expiry_height: 10,
        authorizations: BTreeMap::new(),
    };
    let sign_msg = tx.signing_message();
    tx.authorizations.insert(
        trader_id,
        InputAuth {
            public_key: trader.public_key(),
            signature: trader.sign(sign_msg.as_bytes()),
        },
    );
    let spent = BTreeSet::new();
    let limits = ResourceLimits::default();
    let ctx = VerifyContext {
        chain_id_hash: &cid,
        current_height: 1,
        current_day: 0,
        spent_versions: &spent,
        limits: &limits,
        proof_bytes: 128,
    };
    verify_transition(&tx, &ctx).map_err(|e| e.to_string())?;
    let proved = prove_transition(&tx, &ctx).map_err(|e| e.to_string())?;
    verify_proved_transition(&proved, &backend).map_err(|e| e.to_string())?;

    // 3. Two-part fee distribution (§9).
    let fee_dist =
        distribute_fees(fee.base_fee, fee.service_fee, ServiceFeeSplit::default())
            .map_err(|e| e.to_string())?;

    // 4. FastPay owned-object spend certificate (§6, bound to epoch & committee_root).
    let owned_obj_id = domain_hash(b"MOTE:V3:OWNED", &[b"alice-coin"]);
    let owned_tx_id = domain_hash(b"MOTE:V3:FP_TX", &[b"1"]);
    let mut fp_states = [
        FastPathState::default(),
        FastPathState::default(),
        FastPathState::default(),
    ];
    let fp_votes = val_kps
        .iter()
        .zip(fp_states.iter_mut())
        .map(|(kp, st)| {
            st.approve_spend(&cid, &croot, kp, owned_obj_id, 0, owned_tx_id, 0)
                .map(|sig| (kp.key_hash(), sig))
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{e:?}"))?;
    let total_w: u128 = committee.iter().map(|m| m.weight).sum();
    let fp_cert = FastPathCert {
        chain_id_hash: cid,
        epoch: 0,
        object_id: owned_obj_id,
        version: 0,
        tx_id: owned_tx_id,
        committee_root: croot,
        votes: fp_votes,
        total_weight: total_w,
        signed_weight: total_w,
    };
    if !fp_cert.verify(&cid, 0, &committee) {
        return Err("fast-path cert verification failed".to_string());
    }
    let fp_root = fast_path_checkpoint_root(std::slice::from_ref(&fp_cert));

    // 5. Signed FOCIL-style inclusion list (§7.4).
    let epoch_rand = domain_hash(b"MOTE:V3:RAND", &[b"epoch-0"]);
    let il_authors = sample_il_committee(&epoch_rand, 1, &committee, 2);
    let author_kp = val_kps
        .iter()
        .find(|kp| kp.key_hash() == il_authors[0])
        .ok_or_else(|| "missing sampled IL author key".to_string())?;
    let il = InclusionList::signed(cid, 1, vec![proved.tx_id, fp_cert.digest()], author_kp);
    let mut block_tx_ids = BTreeSet::new();
    block_tx_ids.insert(proved.tx_id);
    block_tx_ids.insert(fp_cert.digest());
    if !block_honors_inclusion_lists(
        std::slice::from_ref(&il),
        &cid,
        1,
        &committee,
        &il_authors,
        &block_tx_ids,
        64,
    ) {
        return Err("block failed inclusion list check".to_string());
    }
    let il_root = inclusion_lists_root(&[il]);

    // 6. Erasure-coded DA publication + exact-index & depth-pinned DAS verification (§5).
    let state_changes = [pool_out.payload.as_slice(), usdc_out.payload.as_slice()].concat();
    let da_blob = DaBlob::publish(&state_changes, 4, 4).map_err(|e| e.to_string())?;
    let sample_idxs = select_sample_indices(&committee[0].id, &da_blob.da_root, 8, 3);
    let samples = sample_idxs
        .iter()
        .map(|&i| da_blob.sample(i))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    verify_das_samples(&da_blob.da_root, da_blob.tree_depth, &sample_idxs, &samples)
        .map_err(|e| e.to_string())?;
    let parity_only: Vec<(usize, Vec<u8>)> = (4..8)
        .map(|i| (i, da_blob.shards[i].clone()))
        .collect();
    let recovered = DaBlob::reconstruct(&parity_only, 4, 4).map_err(|e| e.to_string())?;
    if recovered != state_changes {
        return Err("erasure recovery mismatch".to_string());
    }

    // 7. Open folding auction (§8) & chain proof folding.
    let gen_root = domain_hash(b"MOTE:V3:GENESIS", &[DEFAULT_CHAIN_ID.as_bytes()]);
    let state_root = domain_hash(
        b"MOTE:V3:STATE",
        &[pool_out.commitment().as_bytes(), usdc_out.commitment().as_bytes()],
    );
    let chain_proof = fold_chain_proof(
        gen_root,
        1,
        0,
        gen_root,
        state_root,
        da_blob.da_root,
        fp_root,
        il_root,
        std::slice::from_ref(&proved),
        &backend,
    )
    .map_err(|e| e.to_string())?;
    let folder_id = domain_hash(b"MOTE:V3:FOLDER", &[b"open-prover-1"]);
    let mut auction = FoldingAuction::new(1, 10);
    if !auction.submit_bid(
        FoldingBid {
            folder: folder_id,
            height: 1,
            fee_bid: fee_dist.to_folders,
        },
        1,
    ) {
        return Err("folding bid rejected".to_string());
    }
    auction
        .submit_proof(folder_id, &chain_proof, &backend)
        .map_err(|e| e.to_string())?;

    // 8. Two-round BFT: Notarize -> Finalize with unpredictable weight-proportional leader (§6).
    let leader = select_leader(&epoch_rand, 1, 0, &committee)
        .ok_or_else(|| "empty committee".to_string())?;
    let hdr = chain_proof.header_hash();
    let kp_refs: Vec<&SlhKeypair> = val_kps.iter().collect();
    let notarize = run_bft_round(&cid, 1, 0, BftPhase::Notarize, hdr, state_root, &committee, &kp_refs);
    notarize
        .verify(&cid, BftPhase::Notarize, &committee)
        .map_err(|e| e.to_string())?;
    let finalize = run_bft_round(&cid, 1, 0, BftPhase::Finalize, hdr, state_root, &committee, &kp_refs);
    let compressed = compress_certificate(&finalize);

    // 9. Light-client check against recent trusted checkpoint (§4).
    let checkpoint = TrustedCheckpoint {
        epoch: 0,
        committee,
        max_epoch_age: 2,
    };
    verify_light_client(&cid, &chain_proof, &finalize, &checkpoint, &backend)
        .map_err(|e| e.to_string())?;

    // 10. Atomic persistent storage commit + decoupled vote WAL (§5, §6).
    let tmp_dir = std::env::temp_dir().join(format!("mote_v3_demo_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    let mut store = NodeStore::open(&tmp_dir, SnapshotData::genesis(DEFAULT_CHAIN_ID, gen_root))
        .map_err(|e| e.to_string())?;
    store
        .record_bft_vote_before_sign(1, 0, BftPhase::Finalize, hdr)
        .map_err(|e| e.to_string())?;
    store
        .record_fast_path_before_sign(owned_obj_id, 0, owned_tx_id)
        .map_err(|e| e.to_string())?;
    store
        .commit_block_atomic(
            1,
            0,
            state_root,
            hdr,
            &[pool_in.version_key(), mote_in.version_key()],
            &[pool_out, usdc_out],
        )
        .map_err(|e| e.to_string())?;
    let _ = fs::remove_dir_all(&tmp_dir);

    // 11. Local challenge-nonce allowlisted handshake + keyed MAC frame check.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?.to_string();
    let allow: BTreeSet<Digest> = val_kps.iter().map(SlhKeypair::key_hash).collect();
    let srv_kp = val_kps[0].clone();
    let srv_allow = allow.clone();
    let srv_handle = std::thread::spawn(move || {
        let mut conn = mote_network::accept_authenticated(&listener, &cid, &srv_kp, Some(&srv_allow))?;
        let msg = mote_network::read_mac_frame(&mut conn.stream, &conn.session_key)?;
        if msg != b"sync-ok" {
            return Err(mote_network::NetError::BadHandshake);
        }
        Ok(conn.peer_id)
    });
    let mut cli_conn =
        mote_network::dial_authenticated(&addr, &cid, &val_kps[1], Some(&allow))
            .map_err(|e| e.to_string())?;
    mote_network::write_mac_frame(&mut cli_conn.stream, &cli_conn.session_key, b"sync-ok")
        .map_err(|e| e.to_string())?;
    let seen = srv_handle
        .join()
        .map_err(|_| "server thread panicked".to_string())?
        .map_err(|e| e.to_string())?;
    if cli_conn.peer_id != val_kps[0].key_hash() || seen != val_kps[1].key_hash() {
        return Err("handshake identity mismatch".to_string());
    }

    println!("Mote v0.3.0-draft end-to-end demo PASSED (research backend; NOT production ZK/TLS):");
    println!("  leader         : {leader}");
    println!("  pool swap      : +{in_x} MOTE / -{out_y} USDC (0.3% fee, assets bound in PoolState)");
    println!(
        "  fees           : base_burned={}, bonders={}, folders={}, storage={}",
        fee_dist.base_burned, fee_dist.to_bonders, fee_dist.to_folders, fee_dist.to_storage
    );
    println!("  DA & DAS       : 4+4 GF(256) RS shards, recovered from parity-only, 3 samples depth-verified");
    println!("  FastPay cert   : verified ({}/{})", fp_cert.signed_weight, fp_cert.total_weight);
    println!("  BFT finality   : 2 rounds (Notarize + Finalize), compressed signers={}", compressed.signer_count);
    println!("  light client   : verified against trusted checkpoint epoch 0 -> root {state_root}");
    Ok(())
}

fn cmd_simulate(attack: &str) -> Result<(), String> {
    let lp_val = LpValuation {
        min_twap_mote_per_share_micro: ONE_MOTE,
        haircut_bps: DEFAULT_LP_HAIRCUT_BPS,
    };
    match attack {
        "equivocation" => {
            let ids: Vec<Digest> = (0..3).map(|i| domain_hash(b"V", &[&[i]])).collect();
            let mut bonds: Vec<ValidatorBond> = ids
                .iter()
                .map(|&id| ValidatorBond::new(id, 100, 900, 0, &lp_val, false))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())?;
            let burned = slash_equivocators(&mut bonds, &[ids[0]], 1_000, 3_000);
            println!(
                "Equivocation (p = 1/3): offender bond 1000 -> mote_burned={}, lp_burned={}, remaining={}",
                burned.mote_burned,
                burned.lp_shares_burned,
                bonds[0].total_slashable_mote()
            );
        }
        "inactivity" => {
            let ids: Vec<Digest> = (0..3).map(|i| domain_hash(b"V", &[&[i]])).collect();
            let mut bonds = vec![
                ValidatorBond::new(ids[0], 100, 900, 0, &lp_val, false).map_err(|e| e.to_string())?,
                ValidatorBond::new(ids[1], 100, 900, 0, &lp_val, false).map_err(|e| e.to_string())?,
                ValidatorBond::new(ids[2], 200, 0, 1_000, &lp_val, false).map_err(|e| e.to_string())?,
            ];
            let leaked = apply_inactivity_leak(&mut bonds, &lp_val, &ids[..2], 500);
            let w = compute_effective_weights(&bonds, &lp_val);
            let total: u128 = w.iter().map(|&(_, x)| x).sum();
            let active: u128 = w[..2].iter().map(|&(_, x)| x).sum();
            println!(
                "Inactivity leak (1/3 offline, LP-backed): mote_leaked={}, lp_leaked={}, active={active}/{total} (>2/3 restored)",
                leaked.mote_burned, leaked.lp_shares_burned
            );
        }
        "lp-cap" => {
            let b1 = ValidatorBond::new(domain_hash(b"V", &[b"1"]), 100, 900, 0, &lp_val, false)
                .map_err(|e| e.to_string())?;
            let b2 = ValidatorBond::new(domain_hash(b"V", &[b"2"]), 450, 0, 5_000, &lp_val, false)
                .map_err(|e| e.to_string())?;
            let w = compute_effective_weights(&[b1, b2], &lp_val);
            let lp_eff = w[1].1 - 450;
            println!(
                "LP 1/3 cap: MOTE validator={}, LP validator={} (450 MOTE + {lp_eff} LP capped <= 1/3 of {})",
                w[0].1,
                w[1].1,
                w[0].1 + w[1].1
            );
        }
        "economic" => {
            let b = sustainable_bond_value(100_000_000, 250);
            let (stall, control) = outsider_attack_cost(b);
            println!("Economics (§9, illustrative): cap={MAX_SUPPLY_MOTE} MOTE, F=$100M, r=2.5% -> B=${b}, stall=${stall}, control=${control}");
        }
        other => {
            return Err(format!("unknown attack '{other}' (expected equivocation|inactivity|lp-cap|economic)"));
        }
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let res = match args.get(1).map(String::as_str) {
        Some("keygen") => cmd_keygen(),
        Some("init") => {
            cmd_init();
            Ok(())
        }
        Some("check") => match args.get(2) {
            Some(p) => cmd_check(p),
            None => Err("usage: mote check <file.lean>".to_string()),
        },
        Some("demo") => cmd_demo(),
        Some("simulate") => {
            let atk = args
                .windows(2)
                .find(|w| w[0] == "--attack")
                .map(|w| w[1].as_str())
                .unwrap_or("equivocation");
            cmd_simulate(atk)
        }
        Some("-h") | Some("--help") | None => {
            usage();
            Ok(())
        }
        Some(other) => Err(format!("unknown command '{other}' (run `mote --help`)")),
    };
    if let Err(err) = res {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn audit_lean_source_strips_nested_block_comments_and_finds_lakefile() {
        let safe = "/- outer /- sorry -/ admit axiom -/\n-- sorry\ntheorem ok : True := trivial\n";
        assert!(audit_lean_source(safe).is_empty());

        let unsafe_src = "/- ok -/\ntheorem bad : False := by\n  sorry\n";
        assert_eq!(audit_lean_source(unsafe_src), vec![(3, "sorry")]);

        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let dir = find_lakefile_dir(&root.join("invariants/Mote/PoolInvariant.lean")).unwrap();
        assert!(dir.ends_with("invariants"));
    }
}
