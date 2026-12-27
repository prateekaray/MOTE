// Pure ES module wrapper for Mote's zero-dependency `mote_wasm_bg.wasm`.
// Mirrors the wasm-bindgen `--target web` interface with zero external dependencies.

let wasmExports = null;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function ensureReady() {
  if (!wasmExports) {
    throw new Error("mote-wasm not initialized; call `await init()` first");
  }
  return wasmExports;
}

function getEntropy32() {
  const bytes = new Uint8Array(32);
  if (globalThis.crypto && typeof globalThis.crypto.getRandomValues === "function") {
    globalThis.crypto.getRandomValues(bytes);
  } else {
    throw new Error("CSPRNG crypto.getRandomValues is unavailable");
  }
  return bytes;
}

function writeBytes(exports, bytes) {
  const len = bytes.length;
  const ptr = len === 0 ? 0 : exports.mote_alloc(len);
  if (len > 0) {
    new Uint8Array(exports.memory.buffer, ptr, len).set(bytes);
  }
  return { ptr, len };
}

function readResult(exports, status) {
  const rPtr = exports.mote_result_ptr();
  const rLen = exports.mote_result_len();
  const text = decoder.decode(new Uint8Array(exports.memory.buffer, rPtr, rLen));
  const parsed = JSON.parse(text);
  if (status < 0) {
    throw new Error(parsed.__error || "mote-wasm call failed");
  }
  return parsed;
}

/**
 * Loads and instantiates `mote_wasm_bg.wasm`.
 * @param {string | URL | Response | BufferSource} [moduleOrPath]
 */
export default async function init(moduleOrPath) {
  if (wasmExports) return wasmExports;
  const url = moduleOrPath ?? new URL("./mote_wasm_bg.wasm", import.meta.url);
  let instance;
  if (moduleOrPath instanceof ArrayBuffer || ArrayBuffer.isView(moduleOrPath)) {
    const res = await WebAssembly.instantiate(moduleOrPath, {});
    instance = res.instance;
  } else if (typeof Response !== "undefined" && url instanceof Response) {
    instance = await instantiateResponse(url);
  } else {
    const res = await fetch(url);
    if (!res.ok) {
      throw new Error(`Failed to fetch WASM (${res.status}): ${url}`);
    }
    instance = await instantiateResponse(res);
  }
  wasmExports = instance.exports;
  return wasmExports;
}

async function instantiateResponse(res) {
  if (typeof WebAssembly.instantiateStreaming === "function") {
    try {
      const cloned = res.clone();
      const { instance } = await WebAssembly.instantiateStreaming(cloned, {});
      return instance;
    } catch {
      // Fallback when server omits application/wasm MIME type.
    }
  }
  const buf = await res.arrayBuffer();
  const { instance } = await WebAssembly.instantiate(buf, {});
  return instance;
}

/** Validates canonical genesis JSON and returns `{ chain_id, state_root, slot, epoch, ... }`. */
export function init_genesis(genesisJson) {
  const exports = ensureReady();
  const raw = typeof genesisJson === "string" ? genesisJson : JSON.stringify(genesisJson);
  const { ptr, len } = writeBytes(exports, encoder.encode(raw));
  try {
    const status = exports.mote_init_genesis(ptr, len);
    return readResult(exports, status);
  } finally {
    if (ptr) exports.mote_dealloc(ptr, len);
  }
}

/** Generates a post-quantum WOTS+/MSS keypair and 32-byte Blake3 `mote1...` address. */
export function create_pq_wallet() {
  const exports = ensureReady();
  const seed = getEntropy32();
  const { ptr, len } = writeBytes(exports, seed);
  try {
    const status = exports.mote_create_pq_wallet(ptr, len);
    return readResult(exports, status);
  } finally {
    if (ptr) exports.mote_dealloc(ptr, len);
  }
}

/**
 * Generates a real client-side Proof-Carrying State Transition using `mote-prover`.
 * For `amm` transitions, also folds a real `BlockProof` with a 3-Folder PQ quorum cert.
 */
export function prove_and_submit_transition(invariant, payloadJson) {
  const exports = ensureReady();
  const payloadStr = typeof payloadJson === "string" ? payloadJson : JSON.stringify(payloadJson);
  const invBuf = writeBytes(exports, encoder.encode(invariant));
  const payBuf = writeBytes(exports, encoder.encode(payloadStr));
  const entBuf = writeBytes(exports, getEntropy32());
  const t0 = performance.now();
  try {
    const status = exports.mote_prove_and_submit_transition(
      invBuf.ptr,
      invBuf.len,
      payBuf.ptr,
      payBuf.len,
      entBuf.ptr,
      entBuf.len
    );
    const out = readResult(exports, status);
    out.prove_ms = Number((performance.now() - t0).toFixed(2));
    return out;
  } finally {
    if (invBuf.ptr) exports.mote_dealloc(invBuf.ptr, invBuf.len);
    if (payBuf.ptr) exports.mote_dealloc(payBuf.ptr, payBuf.len);
    if (entBuf.ptr) exports.mote_dealloc(entBuf.ptr, entBuf.len);
  }
}

/** Runs the real `mote-kernel` transition verifier and returns `{ valid, verify_ms, state_root, size_kb }`. */
export function verify_transition(transitionJson) {
  const exports = ensureReady();
  const raw = typeof transitionJson === "string" ? transitionJson : JSON.stringify(transitionJson);
  const { ptr, len } = writeBytes(exports, encoder.encode(raw));
  const t0 = performance.now();
  try {
    const status = exports.mote_verify_transition(ptr, len);
    const out = readResult(exports, status);
    out.verify_ms = Number((performance.now() - t0).toFixed(2));
    return out;
  } finally {
    if (ptr) exports.mote_dealloc(ptr, len);
  }
}

/** Verifies the latest folded `BlockProof` from canonical genesis. */
export function verify_genesis_to_tip(blockProofJson) {
  const exports = ensureReady();
  const raw = typeof blockProofJson === "string" ? blockProofJson : JSON.stringify(blockProofJson);
  const { ptr, len } = writeBytes(exports, encoder.encode(raw));
  const t0 = performance.now();
  try {
    const status = exports.mote_verify_genesis_to_tip(ptr, len);
    const out = readResult(exports, status);
    out.verify_ms = Number((performance.now() - t0).toFixed(2));
    return out;
  } finally {
    if (ptr) exports.mote_dealloc(ptr, len);
  }
}

/** Returns exact `W_i = min(B_i, 70 * F_i)` and cap status (`BOND-CAPPED` vs `FOLD-CAPPED`). */
export function compute_folder_weight(bondUsd, feeBurn90d) {
  const exports = ensureReady();
  const status = exports.mote_compute_folder_weight(Number(bondUsd), Number(feeBurn90d));
  return readResult(exports, status);
}
