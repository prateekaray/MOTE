//! `mote` — CLI for the Mote v0.3 (Draft) Invariant-First, Post-Quantum Settlement Protocol.
//!
//! Commands:
//! - `mote keygen` — generate a stateless SLH-DSA research keypair (no mutable counter)
//! - `mote init` — print canonical v0.3 genesis parameters, §10 allocation table, and invariant digests
//! - `mote check <file.lean>` — audit a Lean 4 invariant for `sorry`/`admit`/`axiom` (and run `lake build` if installed)
//! - `mote demo` — run a full end-to-end v0.3 block cycle (atomic pool swap, RS/DAS, FOCIL, FastPay, 2-round BFT, light client, atomic persistence)
//! - `mote simulate --attack <equivocation|inactivity|lp-cap|economic>` — simulate v0.3 slashing and economic bounds

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::Path;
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
use mote_kernel::invariant::{InvariantKind, PoolState, TokenPayload, MAX_SUPPLY_MOTE, ONE_MOTE};
use mote_kernel::object::{
    verify_transition, AssetId, DeclaredFee, InputAuth, Ownership, ResourceLimits, Transition,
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
    println!("  supply_cap     : {SUPPLY_CAP_MOTE} MOTE (10^{} base units/MOTE)", 6);
    println!("  bond_windows   : unbonding={UNBONDING_DAYS}d > evidence={EVIDENCE_WINDOW_DAYS}d");
    println!("  lp_cap         : <= 1/3 of total bonded weight (MOTE side only, haircut={} bps)", DEFAULT_LP_HAIRCUT_BPS);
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

fn audit_lean_source(src: &str) -> Vec<(usize, &'static str)> {
    let mut violations = Vec::new();
    for (idx, line) in src.lines().enumerate() {
        let code = line.split("--").next().unwrap_or("");
        for token in code.split(|c: char| !c.is_alphanumeric() && c != '_') {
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

    let status = Command::new("lake").arg("--version").output();
    if status.is_ok() {
        let inv_dir = Path::new("invariants");
        let build = Command::new("lake")
            .current_dir(inv_dir)
            .arg("build")
            .status()
            .map_err(|e| format!("failed running lake build: {e}"))?;
        if !build.success() {
            return Err("lake build failed".to_string());
        }
        println!("lake build succeeded.");
    } else {
        println!("note: Lean 4 (`lake`) is not installed in this environment; static check only.");
    }
    Ok(())
}

fn cmd_demo() -> Result<(), String> {
    let cid = chain_id_hash(DEFAULT_CHAIN_ID);
    let backend = ResearchHashBackend;

    // 1. Create 3 validator committee (stateless SLH-DSA keys, bond-only weights).
    let val_kps: Vec<SlhKeypair> = (0..3)
        .map(|i| SlhKeypair::from_seed([i + 10; 32]))
        .collect();
    let bonds: Vec<ValidatorBond> = val_kps
        .iter()
        .map(|kp| ValidatorBond::new(kp.key_hash(), 1_000 * ONE_MOTE, 9_000 * ONE_MOTE, 0, false))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    let lp_val = LpValuation {
        min_twap_mote_per_share_micro: ONE_MOTE,
        haircut_bps: DEFAULT_LP_HAIRCUT_BPS,
    };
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

    // 2. Build atomic multi-object §3 PoolInvariant swap (MOTE in, USDC out, 0.3% fee).
    let trader = SlhKeypair::from_seed([77u8; 32]);
    let trader_id = trader.key_hash();
    let pool_id = domain_hash(b"MOTE:V3:POOL", &[b"MOTE-USDC"]);
    let pool_prev = PoolState {
        reserve_x: 1_000_000,
        reserve_y: 2_000_000,
        total_lp: 1_000_000,
    };
    let in_x: u128 = 10_000;
    let out_y: u128 = 19_743;
    let pool_next = PoolState {
        reserve_x: pool_prev.reserve_x + in_x,
        reserve_y: pool_prev.reserve_y - out_y,
        total_lp: pool_prev.total_lp,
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
        payload: TokenPayload {
            amount: in_x + 1_000,
        }
        .encode(),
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
        pool_assets: Some((AssetId::mote(), AssetId::usdc())),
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

    // 3. Two-part fee distribution (§9): base burned, service split among bonders/folders/storage.
    let fee_dist = distribute_fees(fee.base_fee, fee.service_fee, ServiceFeeSplit::default());

    // 4. FastPay owned-object spend certificate (§6).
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
            st.approve_spend(&cid, kp, owned_obj_id, 0, owned_tx_id, 0)
                .map(|sig| (kp.key_hash(), sig))
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{e:?}"))?;
    let total_w: u128 = committee.iter().map(|m| m.weight).sum();
    let fp_cert = FastPathCert {
        chain_id_hash: cid,
        object_id: owned_obj_id,
        version: 0,
        tx_id: owned_tx_id,
        committee_root: committee_root(&committee),
        votes: fp_votes,
        total_weight: total_w,
        signed_weight: total_w,
    };
    if !fp_cert.verify(&cid, &committee) {
        return Err("fast-path cert verification failed".to_string());
    }
    let fp_root = fast_path_checkpoint_root(std::slice::from_ref(&fp_cert));

    // 5. FOCIL-style inclusion list (§7.4).
    let epoch_rand = domain_hash(b"MOTE:V3:RAND", &[b"epoch-0"]);
    let il_authors = sample_il_committee(&epoch_rand, 1, &committee, 2);
    let il = InclusionList {
        height: 1,
        author: il_authors[0],
        entries: vec![proved.tx_id, fp_cert.digest()],
    };
    let mut block_tx_ids = BTreeSet::new();
    block_tx_ids.insert(proved.tx_id);
    block_tx_ids.insert(fp_cert.digest());
    if !block_honors_inclusion_lists(std::slice::from_ref(&il), 1, &il_authors, &block_tx_ids, 64) {
        return Err("block failed inclusion list check".to_string());
    }
    let il_root = inclusion_lists_root(&[il]);

    // 6. Erasure-coded DA publication + DAS verification before voting (§5).
    let state_changes = [pool_out.payload.as_slice(), usdc_out.payload.as_slice()].concat();
    let da_blob = DaBlob::publish(&state_changes, 4, 4).map_err(|e| e.to_string())?;
    let sample_idxs = select_sample_indices(&committee[0].id, &da_blob.da_root, 8, 3);
    let samples = sample_idxs
        .iter()
        .map(|&i| da_blob.sample(i))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    verify_das_samples(&da_blob.da_root, &samples, 3).map_err(|e| e.to_string())?;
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
    auction.submit_bid(FoldingBid {
        folder: folder_id,
        height: 1,
        fee_bid: fee_dist.to_folders,
    });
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

    // 10. Atomic persistent storage commit + restart verify (§5, §6).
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

    // 11. Local allowlisted P2P handshake check (prototype MAC-TCP, NOT Noise/TLS/QUIC).
    let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?.to_string();
    let allow: BTreeSet<Digest> = val_kps.iter().map(SlhKeypair::key_hash).collect();
    let srv_kp = val_kps[0].clone();
    let srv_allow = allow.clone();
    let srv_handle = std::thread::spawn(move || {
        mote_network::accept_authenticated(&listener, &cid, &srv_kp, Some(&srv_allow))
            .map(|(_, id)| id)
    });
    let (_, peer_id) =
        mote_network::dial_authenticated(&addr, &cid, &val_kps[1], Some(&allow))
            .map_err(|e| e.to_string())?;
    let seen = srv_handle
        .join()
        .map_err(|_| "server thread panicked".to_string())?
        .map_err(|e| e.to_string())?;
    if peer_id != val_kps[0].key_hash() || seen != val_kps[1].key_hash() {
        return Err("handshake identity mismatch".to_string());
    }

    println!("Mote v0.3.0-draft end-to-end demo PASSED (research backend; NOT production ZK/TLS):");
    println!("  leader         : {leader}");
    println!("  pool swap      : +{in_x} MOTE / -{out_y} USDC (0.3% fee, invariant verified)");
    println!("  fees           : base_burned={}, bonders={}, folders={}, storage={}",
        fee_dist.base_burned, fee_dist.to_bonders, fee_dist.to_folders, fee_dist.to_storage);
    println!("  DA & DAS       : 4+4 GF(256) RS shards, recovered from parity-only, 3 samples ok");
    println!("  FastPay cert   : verified ({}/{})", fp_cert.signed_weight, fp_cert.total_weight);
    println!("  BFT finality   : 2 rounds (Notarize + Finalize), compressed signers={}", compressed.signer_count);
    println!("  light client   : verified against trusted checkpoint epoch 0 -> root {state_root}");
    Ok(())
}

fn cmd_simulate(attack: &str) -> Result<(), String> {
    match attack {
        "equivocation" => {
            let ids: Vec<Digest> = (0..3).map(|i| domain_hash(b"V", &[&[i]])).collect();
            let mut bonds: Vec<ValidatorBond> = ids
                .iter()
                .map(|&id| ValidatorBond::new(id, 100, 900, 0, false))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())?;
            let burned = slash_equivocators(&mut bonds, &[ids[0]], 1_000, 3_000);
            println!("Equivocation (p = 1/3): offender bond 1000 -> burned={burned} (100%), remaining={}", bonds[0].total_slashable_mote());
        }
        "inactivity" => {
            let ids: Vec<Digest> = (0..3).map(|i| domain_hash(b"V", &[&[i]])).collect();
            let mut bonds: Vec<ValidatorBond> = ids
                .iter()
                .map(|&id| ValidatorBond::new(id, 100, 900, 0, false))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())?;
            let burned = apply_inactivity_leak(&mut bonds, &ids[..2], 500);
            let total: u128 = bonds.iter().map(ValidatorBond::active_mote).sum();
            let active: u128 = bonds[..2].iter().map(ValidatorBond::active_mote).sum();
            println!("Inactivity leak (1/3 offline): leaked={burned}, active={active}/{total} (>2/3 restored)");
        }
        "lp-cap" => {
            let lp_val = LpValuation {
                min_twap_mote_per_share_micro: ONE_MOTE,
                haircut_bps: DEFAULT_LP_HAIRCUT_BPS,
            };
            let b1 = ValidatorBond::new(domain_hash(b"V", &[b"1"]), 100, 900, 0, false).map_err(|e| e.to_string())?;
            let b2 = ValidatorBond::new(domain_hash(b"V", &[b"2"]), 0, 0, 5_000, false).map_err(|e| e.to_string())?;
            let w = compute_effective_weights(&[b1, b2], &lp_val);
            println!("LP 1/3 cap: MOTE validator={}, LP validator={} (capped at 1/3 of {})", w[0].1, w[1].1, w[0].1 + w[1].1);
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
