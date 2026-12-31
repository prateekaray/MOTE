import initWasm, {
  init_genesis,
  create_pq_wallet,
  prove_and_submit_transition,
  verify_transition,
  verify_genesis_to_tip,
  compute_folder_weight,
} from "./pkg/mote_wasm.js";
import { MoteMesh } from "./p2p.js";

const STORAGE_KEY = "mote-testnet-0-state-v2";
const MAX_PROOFS = 40;
const MAX_LATENCY_PTS = 32;
const HEX_64_RE = /^[0-9a-f]{64}$/i;
const ALLOWED_INVARIANTS = new Set([
  "TokenConservation",
  "AmmConstantProduct",
  "LpCooldownBond",
  "token",
  "token_block",
  "amm",
  "lp",
  "causal",
]);

const appState = {
  genesis: null,
  wallet: null, // Ephemeral in-memory PQ keypair (seed_hex is NEVER written to localStorage)
  otsIndex: 0,
  tmoteBalance: 0,
  bondUsd: 0,
  feeBurnF: 0,
  txVersion: 0,
  slot: 0,
  epoch: 0,
  totalTxs: 0,
  stateRoot: "",
  tipSizeKb: 0,
  latestBlockProofJson: null,
  proofs: [],
  latencies: [],
  lastVerifyMs: null,
  peers: [],
  meshStatus: "solo",
  relayInfo: "Initializing",
};

let mesh = null;
let lastPeerRenderAt = 0;

function isSafeHex64(s) {
  return typeof s === "string" && HEX_64_RE.test(s);
}

function isSafeNonNegInt(n) {
  return typeof n === "number" && Number.isSafeInteger(n) && n >= 0;
}

function sanitizeShortText(s, maxLen = 64) {
  if (typeof s !== "string") return "--";
  return s.slice(0, maxLen).replace(/[\u0000-\u001f\u007f]/g, "");
}

function shortHex(h) {
  if (typeof h !== "string" || h.length === 0) return "--";
  if (h.length < 18) return sanitizeShortText(h, 18);
  return `${h.slice(0, 10)}...${h.slice(-8)}`;
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = String(text);
  return node;
}

function safeLoadStorage() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw || raw.length > 262_144) return null;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    return parsed;
  } catch {
    return null;
  }
}

function sanitizeProofEntry(p) {
  return {
    kind: sanitizeShortText(p.kind, 20),
    summary: sanitizeShortText(p.summary, 120),
    origin: sanitizeShortText(p.origin, 48),
    valid: true,
    verifyMs: Number.isFinite(p.verifyMs) ? p.verifyMs : 0,
    sizeKb: Number.isFinite(p.sizeKb) ? p.sizeKb : 0,
    root: isSafeHex64(p.root) ? p.root : "",
    nullifier: isSafeHex64(p.nullifier) ? p.nullifier : "",
    sigCommit: isSafeHex64(p.sigCommit) ? p.sigCommit : "",
    raw: {
      invariant: sanitizeShortText(p.raw?.invariant || p.kind, 32),
      state_root: isSafeHex64(p.raw?.state_root) ? p.raw.state_root : "",
    },
  };
}

function safeSaveStorage() {
  try {
    // SECURITY: Never persist plaintext secret seed_hex in localStorage.
    let proofs = appState.proofs
      .filter((p) => p && typeof p === "object" && p.valid === true)
      .slice(0, 16)
      .map(sanitizeProofEntry);
    const build = (list) =>
      JSON.stringify({
        tmoteBalance: appState.tmoteBalance,
        bondUsd: appState.bondUsd,
        feeBurnF: appState.feeBurnF,
        txVersion: appState.txVersion,
        slot: appState.slot,
        epoch: appState.epoch,
        totalTxs: appState.totalTxs,
        stateRoot: appState.stateRoot,
        tipSizeKb: appState.tipSizeKb,
        latestBlockProofJson: appState.latestBlockProofJson,
        proofs: list,
      });
    let payload = build(proofs);
    while (payload.length > 240_000 && proofs.length > 0) {
      proofs = proofs.slice(0, -1);
      payload = build(proofs);
    }
    if (payload.length <= 262_144) {
      localStorage.setItem(STORAGE_KEY, payload);
    }
  } catch {
    // Ignore quota / restricted storage errors.
  }
}

function consumeWalletKey() {
  if (!appState.wallet) {
    appState.wallet = create_pq_wallet();
    appState.otsIndex = 0;
    appState.txVersion = 0;
  }
  const maxLeaves = 1 << (appState.wallet.tree_height || 3);
  if (appState.otsIndex >= maxLeaves) {
    appState.wallet = create_pq_wallet();
    appState.otsIndex = 0;
    appState.txVersion = 0;
  }
  const used = appState.otsIndex;
  appState.otsIndex += 1;
  return { seedHex: appState.wallet.seed_hex, otsIndex: used };
}

function pushLatency(ms) {
  if (!Number.isFinite(ms) || ms < 0) return;
  appState.lastVerifyMs = ms;
  appState.latencies.push(ms);
  if (appState.latencies.length > MAX_LATENCY_PTS) {
    appState.latencies.shift();
  }
  drawLatencyChart();
}

function recordProof(entry) {
  if (!entry || entry.valid !== true) return;
  appState.proofs.unshift(entry);
  if (appState.proofs.length > MAX_PROOFS) {
    appState.proofs.pop();
  }
  renderProofLog();
  safeSaveStorage();
}

function drawLatencyChart() {
  const canvas = document.getElementById("latencyChart");
  if (!canvas) return;
  const rect = canvas.getBoundingClientRect();
  const dpr = Math.max(window.devicePixelRatio || 1, 1);
  const w = Math.max(Math.floor(rect.width), 280);
  const h = Math.max(Math.floor(rect.height), 100);
  if (canvas.width !== w * dpr || canvas.height !== h * dpr) {
    canvas.width = w * dpr;
    canvas.height = h * dpr;
  }
  const ctx = canvas.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, w, h);

  ctx.fillStyle = "#0A0A0C";
  ctx.fillRect(0, 0, w, h);

  ctx.strokeStyle = "#1E1E24";
  ctx.lineWidth = 1;
  for (let i = 1; i <= 3; i++) {
    const y = Math.round((h / 4) * i) + 0.5;
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(w, y);
    ctx.stroke();
  }

  const pts = appState.latencies;
  document.getElementById("traceSummary").textContent =
    pts.length === 0
      ? "0 samples"
      : `avg ${(pts.reduce((a, b) => a + b, 0) / pts.length).toFixed(2)} ms (${pts.length})`;

  if (pts.length === 0) {
    ctx.fillStyle = "#5C5C66";
    ctx.font = "10px ui-monospace, monospace";
    ctx.fillText("awaiting WASM verification samples", 12, Math.round(h / 2) + 3);
    return;
  }

  const maxVal = Math.max(...pts, 5) * 1.2;
  const padX = 12;
  const padY = 14;
  const plotW = w - padX * 2;
  const plotH = h - padY * 2;
  const step = pts.length > 1 ? plotW / (pts.length - 1) : 0;

  ctx.strokeStyle = "#22C55E";
  ctx.lineWidth = 1.5;
  ctx.beginPath();
  pts.forEach((v, i) => {
    const x = padX + i * step;
    const y = padY + plotH - (v / maxVal) * plotH;
    if (i === 0) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
  });
  ctx.stroke();

  ctx.fillStyle = "#22C55E";
  pts.forEach((v, i) => {
    const x = padX + i * step;
    const y = padY + plotH - (v / maxVal) * plotH;
    ctx.fillRect(x - 2, y - 2, 4, 4);
  });

  ctx.fillStyle = "#8E8E98";
  ctx.font = "10px ui-monospace, monospace";
  ctx.fillText(`${maxVal.toFixed(1)} ms`, 8, 11);
  ctx.fillText("0 ms", 8, h - 4);
}

function renderMetrics() {
  document.getElementById("metricSlot").textContent = `${appState.slot} / ${appState.epoch}`;
  document.getElementById("metricLatency").textContent =
    appState.lastVerifyMs === null ? "-- ms" : `${appState.lastVerifyMs.toFixed(2)} ms`;
  document.getElementById("metricTipSize").textContent = `${appState.tipSizeKb.toFixed(2)} KB`;
  document.getElementById("metricStateRoot").textContent = appState.stateRoot
    ? shortHex(appState.stateRoot)
    : "pending...";
  document.getElementById("metricPeers").textContent =
    appState.peers.length > 0
      ? `${appState.peers.length} online (WebRTC mesh)`
      : "0 (solo folding)";

  document.getElementById("stateTmote").textContent = String(appState.tmoteBalance);
  document.getElementById("stateBond").textContent = `$${appState.bondUsd.toLocaleString()}`;
  document.getElementById("stateFeeF").textContent = String(appState.feeBurnF);

  if (appState.wallet) {
    const maxLeaves = 1 << (appState.wallet.tree_height || 3);
    const remaining = Math.max(0, maxLeaves - appState.otsIndex);
    document.getElementById("walletAddr").textContent = appState.wallet.address;
    document.getElementById("walletPkHash").textContent = shortHex(appState.wallet.pubkey_hash);
    document.getElementById("walletMssRoot").textContent = shortHex(appState.wallet.mss_root);
    document.getElementById("walletOts").textContent =
      `${remaining} / ${maxLeaves} WOTS+ keys (ephemeral session)`;
  }

  if (appState.genesis) {
    document.getElementById("genChainId").textContent = appState.genesis.chain_id;
    document.getElementById("genRoot").textContent = appState.genesis.state_root;
    document.getElementById("invToken").textContent = shortHex(
      appState.genesis.invariants.TokenConservation
    );
    document.getElementById("invAmm").textContent = shortHex(
      appState.genesis.invariants.AmmConstantProduct
    );
    document.getElementById("invLp").textContent = shortHex(
      appState.genesis.invariants.LpCooldownBond
    );
  }

  const dot = document.getElementById("statusDot");
  const statusText = document.getElementById("statusText");
  if (appState.genesis) {
    dot.classList.add("live");
    statusText.textContent = appState.peers.length > 0 ? "MESH (DEMO)" : "DEMO SOLO";
  } else {
    dot.classList.remove("live");
    statusText.textContent = "BOOTING";
  }
}

function renderProofLog() {
  const container = document.getElementById("proofLog");
  document.getElementById("logCount").textContent = `${appState.proofs.length} proofs`;
  container.replaceChildren();
  if (appState.proofs.length === 0) {
    container.appendChild(
      el("div", "empty", "No proofs generated yet. Run Faucet, Causal Transfer, or Fold Token Block.")
    );
    return;
  }
  appState.proofs.forEach((p) => {
    const row = el("div", "log-row");
    row.appendChild(el("span", p.valid ? "tag ok" : "tag", sanitizeShortText(p.kind, 20)));

    const mid = el("span", "");
    mid.appendChild(document.createTextNode(sanitizeShortText(p.summary, 120)));
    mid.appendChild(document.createElement("br"));
    const sub = el("span", "");
    sub.style.color = "#5C5C66";
    sub.style.fontSize = "10px";
    sub.textContent = `${sanitizeShortText(p.origin, 48)} // ${shortHex(p.root)}`;
    mid.appendChild(sub);
    row.appendChild(mid);

    const right = el("span", "");
    right.style.textAlign = "right";
    right.style.fontSize = "10px";
    right.style.color = "#8E8E98";
    right.appendChild(document.createTextNode(`${Number(p.verifyMs || 0).toFixed(2)} ms`));
    right.appendChild(document.createElement("br"));
    right.appendChild(document.createTextNode(`${Number(p.sizeKb || 0).toFixed(2)} KB`));
    row.appendChild(right);

    row.addEventListener("click", () => openProofDrawer(p));
    container.appendChild(row);
  });
}

function renderPeers(force = false) {
  const now = Date.now();
  if (!force && now - lastPeerRenderAt < 150) return;
  lastPeerRenderAt = now;

  const peers = appState.peers;
  document.getElementById("peerTabCount").textContent = `${peers.length} online`;
  document.getElementById("meshStatusText").textContent = sanitizeShortText(appState.relayInfo, 120);
  const list = document.getElementById("peerList");
  list.replaceChildren();
  if (peers.length === 0) {
    list.appendChild(
      el(
        "div",
        "empty",
        "Solo folding mode active. Open another browser tab or device to form a live WebRTC mesh."
      )
    );
    return;
  }
  peers.forEach((p) => {
    const row = el("div", "log-row");
    row.style.cursor = "default";
    row.appendChild(el("span", "tag ok", sanitizeShortText(p.transport, 12)));

    const mid = el("span", "");
    mid.appendChild(document.createTextNode(sanitizeShortText(p.id, 64)));
    mid.appendChild(document.createElement("br"));
    const sub = el("span", "");
    sub.style.color = "#5C5C66";
    sub.style.fontSize = "10px";
    sub.textContent = `root: ${shortHex(p.stateRoot)}`;
    mid.appendChild(sub);
    row.appendChild(mid);

    const slotLabel = el("span", "");
    slotLabel.style.fontSize = "10px";
    slotLabel.style.color = "#8E8E98";
    slotLabel.textContent = `slot ${isSafeNonNegInt(p.slot) ? p.slot : "--"}`;
    row.appendChild(slotLabel);

    list.appendChild(row);
  });
}

function appendKvRow(container, keyLabel, valueText, valueColor = null) {
  const kv = el("div", "kv");
  kv.appendChild(el("span", "k", keyLabel));
  const v = el("span", "v", valueText);
  if (valueColor) v.style.color = valueColor;
  kv.appendChild(v);
  container.appendChild(kv);
}

function renderWeight() {
  const bond = Number(document.getElementById("inputBond").value || 0);
  const fee = Number(document.getElementById("inputFee").value || 0);
  const res = compute_folder_weight(bond, fee);
  document.getElementById("weightEffective").textContent = `$${Number(res.effective_weight).toLocaleString()}`;
  document.getElementById("weightFeeCap").textContent = `$${Number(res.fee_cap).toLocaleString()}`;
  document.getElementById("weightCoverage").textContent = `${Number(res.bond_coverage_pct).toFixed(1)}%`;
  document.getElementById("weightBar").style.width = `${Math.min(100, Math.max(0, Number(res.bond_coverage_pct)))}%`;
  const badge = document.getElementById("weightCapBadge");
  badge.textContent = res.cap_status;
  badge.className = res.cap_status === "BALANCED" ? "tag ok" : "tag";
  document.getElementById("weightSplit").textContent =
    `${res.fee_split_70_20_10[0]} burned (F_i) / ${res.fee_split_70_20_10[1]} LP tip / ${res.fee_split_70_20_10[2]} Folder tip`;
}

function openProofDrawer(proof) {
  document.getElementById("drawerTitle").textContent = `PROOF // ${sanitizeShortText(proof.kind, 20)}`;
  const fields = document.getElementById("drawerFields");
  fields.replaceChildren();
  appendKvRow(
    fields,
    "Status",
    proof.valid ? "CHECKED BY DEMO WASM (TOY STARK)" : "REJECTED",
    proof.valid ? "#22C55E" : "#ECECEF"
  );
  appendKvRow(fields, "Origin", sanitizeShortText(proof.origin, 64));
  appendKvRow(fields, "Verify Time", `${Number(proof.verifyMs || 0).toFixed(2)} ms`);
  appendKvRow(fields, "Proof Size", `${Number(proof.sizeKb || 0).toFixed(2)} KB`);
  appendKvRow(fields, "StateRoot", sanitizeShortText(proof.root, 66));
  appendKvRow(fields, "Nullifier", sanitizeShortText(proof.nullifier || "--", 66));
  appendKvRow(fields, "Sig Commit", sanitizeShortText(proof.sigCommit || "--", 66));

  const previewObj = { ...(proof.raw || {}) };
  if (typeof previewObj.transition_hex === "string") {
    previewObj.transition_hex = `${previewObj.transition_hex.slice(0, 96)}... (${previewObj.transition_hex.length / 2} bytes)`;
  }
  if (typeof previewObj.block_proof_hex === "string") {
    previewObj.block_proof_hex = `${previewObj.block_proof_hex.slice(0, 96)}... (${previewObj.block_proof_hex.length / 2} bytes)`;
  }
  document.getElementById("drawerRaw").textContent = JSON.stringify(previewObj, null, 2);
  document.getElementById("proofDrawer").classList.add("open");
  document.getElementById("proofDrawer").setAttribute("aria-hidden", "false");
}

function closeProofDrawer() {
  document.getElementById("proofDrawer").classList.remove("open");
  document.getElementById("proofDrawer").setAttribute("aria-hidden", "true");
}

function syncWeightInputs() {
  document.getElementById("inputBond").value = String(appState.bondUsd);
  document.getElementById("rangeBond").value = String(Math.min(100000, appState.bondUsd));
  document.getElementById("inputFee").value = String(appState.feeBurnF);
  document.getElementById("rangeFee").value = String(Math.min(2000, appState.feeBurnF));
  renderWeight();
}

function handleFaucet() {
  if (!appState.wallet || !appState.genesis) return false;
  try {
    const { seedHex, otsIndex } = consumeWalletKey();
    const proved = prove_and_submit_transition("lp", {
      amount: 4200,
      prior_active: appState.bondUsd,
      current_epoch: appState.epoch + 1,
      slot: appState.slot,
      seed_hex: seedHex,
      ots_index: otsIndex,
    });
    const verified = verify_transition(proved.transition_json);
    if (!verified.valid) return false;

    appState.tmoteBalance += 100;
    appState.bondUsd += 4200;
    appState.feeBurnF += 70;
    pushLatency(verified.verify_ms);
    recordProof({
      kind: "FAUCET-LP",
      summary: "Minted 100 tMOTE + $4,200 LP cooldown bond",
      origin: "local-wasm",
      valid: true,
      verifyMs: verified.verify_ms,
      sizeKb: verified.size_kb,
      root: proved.state_root,
      nullifier: verified.nullifier || proved.nullifier,
      sigCommit: verified.sig_commitment || proved.sig_commitment,
      raw: proved,
    });
    renderMetrics();
    syncWeightInputs();
    return true;
  } catch {
    return false;
  }
}

function handleCausalTransfer() {
  if (!appState.wallet || !appState.genesis) return;
  if (appState.tmoteBalance < 10 && !handleFaucet()) {
    return;
  }
  try {
    const sendAmt = 10;
    const { seedHex, otsIndex } = consumeWalletKey();
    const proved = prove_and_submit_transition("token", {
      prior_balance_a: appState.tmoteBalance,
      prior_balance_b: 0,
      amount: sendAmt,
      version: appState.txVersion,
      slot: appState.slot,
      seed_hex: seedHex,
      ots_index: otsIndex,
    });
    const verified = verify_transition(proved.transition_json);
    if (!verified.valid) return;

    appState.tmoteBalance = Math.max(0, appState.tmoteBalance - sendAmt);
    appState.txVersion += 1;
    appState.feeBurnF += 10;
    pushLatency(verified.verify_ms);

    recordProof({
      kind: "CAUSAL",
      summary: `Sent ${sendAmt} tMOTE (1-round PQ nullifier)`,
      origin: "local-wasm",
      valid: true,
      verifyMs: verified.verify_ms,
      sizeKb: verified.size_kb,
      root: proved.state_root,
      nullifier: verified.nullifier || proved.nullifier,
      sigCommit: verified.sig_commitment || proved.sig_commitment,
      raw: proved,
    });

    if (mesh) {
      mesh.broadcastIntent({
        kind: "causal",
        invariant: "TokenConservation",
        amount: sendAmt,
        transition_json: proved.transition_json,
      });
    }
    renderMetrics();
    syncWeightInputs();
  } catch {
    // Fail closed without mutating balances or state.
  }
}

function handleFoldBlock() {
  if (!appState.wallet || !appState.genesis) return;
  try {
    const { seedHex, otsIndex } = consumeWalletKey();
    const proved = prove_and_submit_transition("token_block", {
      amount: 10000,
      slot: appState.slot,
      total_txs: appState.totalTxs,
      fee: 100,
      seed_hex: seedHex,
      ots_index: otsIndex,
    });
    const verified = verify_genesis_to_tip(proved.block_proof_json);
    if (!verified.valid) return;

    appState.slot = Math.max(appState.slot + 1, verified.slot);
    appState.epoch = Math.floor(appState.slot / 10);
    appState.totalTxs = appState.totalTxs + 1;
    appState.stateRoot = verified.state_root;
    appState.tipSizeKb = verified.tip_size_kb;
    appState.latestBlockProofJson = proved.block_proof_json;
    appState.feeBurnF += Number(proved.fee_burned || 70);
    pushLatency(verified.verify_ms);

    recordProof({
      kind: "BLOCK",
      summary: `Folded demo Token block -> Slot ${appState.slot} (sandbox QC 3/3)`,
      origin: "local-sandbox",
      valid: true,
      verifyMs: verified.verify_ms,
      sizeKb: verified.tip_size_kb,
      root: verified.state_root,
      nullifier: verified.nullifier_root || "",
      sigCommit: verified.qc_digest || "",
      raw: proved,
    });

    if (mesh) {
      mesh.broadcastBlock({
        slot: verified.slot,
        epoch: verified.epoch,
        total_txs: verified.total_txs,
        state_root: verified.state_root,
        block_proof_json: proved.block_proof_json,
      });
    }
    renderMetrics();
    syncWeightInputs();
  } catch {
    // Fail closed without mutating tip state.
  }
}

const seenRemoteProofs = new Set();
const MAX_SEEN_REMOTE = 256;
function normalizeJsonPayload(v) {
  if (typeof v === "string") return v;
  if (v && typeof v === "object" && !Array.isArray(v)) {
    try {
      return JSON.stringify(v);
    } catch {
      return null;
    }
  }
  return null;
}
function hashProofKey(prefix, s) {
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193;
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ (c + i), 0x85ebca6b) >>> 0;
  }
  return `${prefix}:${s.length}:${h1.toString(16)}:${h2.toString(16)}`;
}
function rememberRemoteProof(prefix, s) {
  const key = hashProofKey(prefix, s);
  if (seenRemoteProofs.has(key)) return false;
  if (seenRemoteProofs.size >= MAX_SEEN_REMOTE) {
    const oldest = seenRemoteProofs.values().next().value;
    if (oldest !== undefined) seenRemoteProofs.delete(oldest);
  }
  seenRemoteProofs.add(key);
  return true;
}

function handleRemoteIntent(data, peerId, transport) {
  if (!data || typeof data !== "object") return;
  const rawTx = normalizeJsonPayload(data.transition_json);
  if (!rawTx) return;
  if (typeof data.invariant !== "undefined" && !ALLOWED_INVARIANTS.has(data.invariant)) return;
  const key = hashProofKey("tx", rawTx);
  if (seenRemoteProofs.has(key)) return;
  let verified;
  try {
    verified = verify_transition(rawTx);
  } catch {
    return;
  }
  if (!verified || verified.valid !== true) return;
  rememberRemoteProof("tx", rawTx);
  pushLatency(verified.verify_ms);
  recordProof({
    kind: "PEER-TX",
    summary: `Verified ${sanitizeShortText(verified.invariant, 24)} from ${sanitizeShortText(peerId.slice(0, 8), 8)}`,
    origin: `${sanitizeShortText(transport, 10)}:${sanitizeShortText(peerId.slice(0, 8), 8)}`,
    valid: true,
    verifyMs: verified.verify_ms,
    sizeKb: verified.size_kb,
    root: isSafeHex64(verified.state_root) ? verified.state_root : "",
    nullifier: isSafeHex64(verified.nullifier) ? verified.nullifier : "",
    sigCommit: isSafeHex64(verified.sig_commitment) ? verified.sig_commitment : "",
    raw: {
      invariant: verified.invariant,
      state_root: verified.state_root,
      nullifier: verified.nullifier,
      sig_commitment: verified.sig_commitment,
      size_kb: verified.size_kb,
      from: sanitizeShortText(peerId, 64),
      transport: sanitizeShortText(transport, 12),
    },
  });
  renderMetrics();
}

function handleRemoteBlock(data, peerId, transport) {
  if (!data || typeof data !== "object") return;
  const rawBlk = normalizeJsonPayload(data.block_proof_json);
  if (!rawBlk) return;
  const key = hashProofKey("blk", rawBlk);
  if (seenRemoteProofs.has(key)) return;
  let verified;
  try {
    verified = verify_genesis_to_tip(rawBlk);
  } catch {
    return;
  }
  if (!verified || verified.valid !== true) return;
  if (!isSafeNonNegInt(verified.slot) || !isSafeHex64(verified.state_root)) return;
  rememberRemoteProof("blk", rawBlk);

  if (mesh && typeof mesh.recordVerifiedPeerState === "function") {
    mesh.recordVerifiedPeerState(peerId, verified.slot, verified.state_root);
  }
  pushLatency(verified.verify_ms);
  // Strictly trust WASM-verified fields (never untrusted peer envelope slot/epoch/total_txs).
  if (verified.slot > appState.slot) {
    appState.slot = verified.slot;
    appState.epoch = isSafeNonNegInt(verified.epoch) ? verified.epoch : Math.floor(verified.slot / 10);
    appState.totalTxs = isSafeNonNegInt(verified.total_txs) ? verified.total_txs : appState.totalTxs;
    appState.stateRoot = verified.state_root;
    appState.tipSizeKb = verified.tip_size_kb;
    appState.latestBlockProofJson = data.block_proof_json;
  }
  recordProof({
    kind: "SYNC-BLK",
    summary: `Verified Slot ${verified.slot} from ${sanitizeShortText(peerId.slice(0, 8), 8)}`,
    origin: `${sanitizeShortText(transport, 10)}:${sanitizeShortText(peerId.slice(0, 8), 8)}`,
    valid: true,
    verifyMs: verified.verify_ms,
    sizeKb: verified.tip_size_kb,
    root: verified.state_root,
    nullifier: isSafeHex64(verified.nullifier_root) ? verified.nullifier_root : "",
    sigCommit: isSafeHex64(verified.qc_digest) ? verified.qc_digest : "",
    raw: {
      genesis_root: verified.genesis_root,
      state_root: verified.state_root,
      height: verified.height,
      slot: verified.slot,
      epoch: verified.epoch,
      total_txs: verified.total_txs,
      nullifier_root: verified.nullifier_root,
      qc_digest: verified.qc_digest,
      tip_size_kb: verified.tip_size_kb,
      from: sanitizeShortText(peerId, 64),
      transport: sanitizeShortText(transport, 12),
    },
  });
  renderMetrics();
}

function bindUiEvents() {
  document.querySelectorAll("nav.tabs button").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("nav.tabs button").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll("section.panel").forEach((s) => s.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
      if (btn.dataset.tab === "fold") drawLatencyChart();
      if (btn.dataset.tab === "peers") renderPeers(true);
    });
  });

  document.getElementById("btnFaucet").addEventListener("click", handleFaucet);
  document.getElementById("btnCausal").addEventListener("click", handleCausalTransfer);
  document.getElementById("btnFoldBlock").addEventListener("click", handleFoldBlock);
  document.getElementById("btnCloseDrawer").addEventListener("click", closeProofDrawer);
  document.getElementById("proofDrawer").addEventListener("click", (e) => {
    if (e.target.id === "proofDrawer") closeProofDrawer();
  });

  document.getElementById("btnNewWallet").addEventListener("click", () => {
    if (!appState.genesis) return;
    try {
      appState.wallet = create_pq_wallet();
      appState.otsIndex = 0;
      appState.txVersion = 0;
      renderMetrics();
    } catch {
      // Ignore pre-init or poisoned WASM state.
    }
  });

  document.getElementById("btnSyncNow").addEventListener("click", () => {
    if (mesh) mesh.requestSync();
  });

  const syncWeightInputs = (srcId, dstId) => {
    document.getElementById(srcId).addEventListener("input", (e) => {
      document.getElementById(dstId).value = e.target.value;
      if (appState.genesis) renderWeight();
    });
  };
  syncWeightInputs("inputBond", "rangeBond");
  syncWeightInputs("rangeBond", "inputBond");
  syncWeightInputs("inputFee", "rangeFee");
  syncWeightInputs("rangeFee", "inputFee");

  window.addEventListener("resize", drawLatencyChart);
}

async function boot() {
  bindUiEvents();
  await initWasm("./pkg/mote_wasm_bg.wasm");
  const genesisResp = await fetch("./genesis.json");
  if (!genesisResp.ok) {
    throw new Error(`Failed loading genesis.json (HTTP ${genesisResp.status})`);
  }
  const genesisRaw = await genesisResp.text();
  if (genesisRaw.length > 65_536) {
    throw new Error("genesis.json exceeds expected size limit");
  }
  appState.genesis = init_genesis(genesisRaw);
  appState.stateRoot = appState.genesis.state_root;
  document.getElementById("footerWasmInfo").textContent = "mote_wasm_bg.wasm ready";

  // Always generate an ephemeral CSPRNG PQ wallet in memory (never persist seed_hex in localStorage).
  appState.wallet = create_pq_wallet();
  appState.otsIndex = 0;

  const saved = safeLoadStorage();
  if (saved) {
    appState.tmoteBalance = isSafeNonNegInt(saved.tmoteBalance) ? saved.tmoteBalance : 0;
    appState.bondUsd = isSafeNonNegInt(saved.bondUsd) ? saved.bondUsd : 0;
    appState.feeBurnF = isSafeNonNegInt(saved.feeBurnF) ? saved.feeBurnF : 0;
    appState.txVersion = isSafeNonNegInt(saved.txVersion) ? saved.txVersion : 0;
    if (saved.latestBlockProofJson) {
      try {
        const recheck = verify_genesis_to_tip(saved.latestBlockProofJson);
        if (recheck && recheck.valid === true && isSafeNonNegInt(recheck.slot)) {
          appState.slot = recheck.slot;
          appState.epoch = isSafeNonNegInt(recheck.epoch) ? recheck.epoch : Math.floor(recheck.slot / 10);
          appState.totalTxs = isSafeNonNegInt(recheck.total_txs) ? recheck.total_txs : 0;
          appState.stateRoot = recheck.state_root;
          appState.tipSizeKb = recheck.tip_size_kb;
          appState.latestBlockProofJson = saved.latestBlockProofJson;
          pushLatency(recheck.verify_ms);
        }
      } catch {
        // Ignore corrupted persisted BlockProof and fall back cleanly to canonical genesis.
        appState.latestBlockProofJson = null;
      }
    }
    if (Array.isArray(saved.proofs)) {
      appState.proofs = saved.proofs
        .filter((p) => p && typeof p === "object" && p.valid === true)
        .slice(0, MAX_PROOFS)
        .map(sanitizeProofEntry);
    }
  }

  document.getElementById("btnFaucet").disabled = false;
  document.getElementById("btnCausal").disabled = false;
  document.getElementById("btnFoldBlock").disabled = false;

  renderMetrics();
  renderProofLog();
  syncWeightInputs();
  drawLatencyChart();
  safeSaveStorage();

  mesh = new MoteMesh({
    onIntent: handleRemoteIntent,
    onBlock: handleRemoteBlock,
    onSync: handleRemoteBlock,
    onStatus: ({ status, relayInfo }) => {
      appState.meshStatus = status;
      appState.relayInfo = relayInfo;
      renderPeers(true);
      renderMetrics();
    },
    onPeers: (peers) => {
      appState.peers = peers;
      renderPeers(false);
      renderMetrics();
    },
  });
  document.getElementById("localPeerId").textContent = mesh.localId;
  mesh
    .connect(() =>
      appState.latestBlockProofJson
        ? {
            slot: appState.slot,
            epoch: appState.epoch,
            total_txs: appState.totalTxs,
            state_root: appState.stateRoot,
            block_proof_json: appState.latestBlockProofJson,
          }
        : null
    )
    .catch(() => {
      appState.relayInfo = "Solo folding mode (mesh connect error)";
      renderPeers(true);
    });
}

boot().catch((err) => {
  document.getElementById("statusText").textContent = "INIT ERROR";
  document.getElementById("footerWasmInfo").textContent = sanitizeShortText(String(err), 120);
});
