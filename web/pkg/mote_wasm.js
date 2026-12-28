// Pure ES module wrapper for Mote's zero-dependency `mote_wasm_bg.wasm`.
// Hardened with allocation bounds checks, leak-free try/finally cleanup, and secret zeroization.

let wasmExports = null;
let initPromise = null;
let wasmPoisoned = false;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function ensureReady() {
  if (wasmPoisoned) {
    throw new Error("mote-wasm instance poisoned after trap; reload page");
  }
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
  const len = bytes.length >>> 0;
  if (len === 0) return { ptr: 0, len: 0 };
  const ptr = exports.mote_alloc(len) >>> 0;
  if (!ptr) {
    throw new Error(`mote-wasm allocation failed for ${len} bytes`);
  }
  new Uint8Array(exports.memory.buffer, ptr, len).set(bytes);
  return { ptr, len };
}

function freeBytes(exports, buf, zeroize = false) {
  if (wasmPoisoned || !buf || !buf.ptr || !buf.len) return;
  try {
    if (zeroize) {
      new Uint8Array(exports.memory.buffer, buf.ptr, buf.len).fill(0);
    }
    exports.mote_dealloc(buf.ptr, buf.len);
  } catch {
    wasmPoisoned = true;
  }
}

function readResult(exports, status) {
  const rPtr = exports.mote_result_ptr() >>> 0;
  const rLen = exports.mote_result_len() >>> 0;
  let text = "";
  try {
    text = decoder.decode(new Uint8Array(exports.memory.buffer, rPtr, rLen));
  } finally {
    if (typeof exports.mote_clear_result === "function") {
      try {
        exports.mote_clear_result();
      } catch {
        wasmPoisoned = true;
      }
    }
  }
  const parsed = JSON.parse(text);
  if (status < 0) {
    throw new Error(parsed.__error || "mote-wasm call failed");
  }
  return parsed;
}

function runGuarded(fn) {
  try {
    return fn();
  } catch (err) {
    if (err instanceof WebAssembly.RuntimeError) {
      wasmPoisoned = true;
    }
    throw err;
  }
}

/**
 * Loads and instantiates `mote_wasm_bg.wasm`.
 * @param {string | URL | Response | BufferSource} [moduleOrPath]
 */
export default async function init(moduleOrPath) {
  if (wasmExports && !wasmPoisoned) return wasmExports;
  if (initPromise) return initPromise;
  initPromise = (async () => {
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
    wasmPoisoned = false;
    return wasmExports;
  })().finally(() => {
    initPromise = null;
  });
  return initPromise;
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
  let buf = null;
  try {
    return runGuarded(() => {
      buf = writeBytes(exports, encoder.encode(raw));
      const status = exports.mote_init_genesis(buf.ptr, buf.len);
      return readResult(exports, status);
    });
  } finally {
    freeBytes(exports, buf, false);
  }
}

/** Generates a post-quantum WOTS+/MSS keypair and 32-byte Blake3 `mote1...` address. */
export function create_pq_wallet() {
  const exports = ensureReady();
  const seed = getEntropy32();
  let buf = null;
  try {
    return runGuarded(() => {
      buf = writeBytes(exports, seed);
      const status = exports.mote_create_pq_wallet(buf.ptr, buf.len);
      return readResult(exports, status);
    });
  } finally {
    seed.fill(0);
    freeBytes(exports, buf, true);
  }
}

/**
 * Generates a real client-side Proof-Carrying State Transition using `mote-prover`.
 * For `amm` transitions, also folds a real `BlockProof` with a 3-Folder PQ quorum cert.
 */
export function prove_and_submit_transition(invariant, payloadJson) {
  const exports = ensureReady();
  const payloadStr = typeof payloadJson === "string" ? payloadJson : JSON.stringify(payloadJson);
  const entBytes = getEntropy32();
  let invBuf = null;
  let payBuf = null;
  let entBuf = null;
  const t0 = performance.now();
  try {
    return runGuarded(() => {
      invBuf = writeBytes(exports, encoder.encode(invariant));
      payBuf = writeBytes(exports, encoder.encode(payloadStr));
      entBuf = writeBytes(exports, entBytes);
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
    });
  } finally {
    entBytes.fill(0);
    freeBytes(exports, invBuf, false);
    freeBytes(exports, payBuf, true);
    freeBytes(exports, entBuf, true);
  }
}

/** Runs the real `mote-kernel` transition verifier and returns `{ valid, verify_ms, state_root, size_kb }`. */
export function verify_transition(transitionJson) {
  const exports = ensureReady();
  const raw = typeof transitionJson === "string" ? transitionJson : JSON.stringify(transitionJson);
  let buf = null;
  const t0 = performance.now();
  try {
    return runGuarded(() => {
      buf = writeBytes(exports, encoder.encode(raw));
      const status = exports.mote_verify_transition(buf.ptr, buf.len);
      const out = readResult(exports, status);
      out.verify_ms = Number((performance.now() - t0).toFixed(2));
      return out;
    });
  } finally {
    freeBytes(exports, buf, false);
  }
}

/** Verifies the latest folded `BlockProof` pinned to canonical genesis. */
export function verify_genesis_to_tip(blockProofJson) {
  const exports = ensureReady();
  const raw = typeof blockProofJson === "string" ? blockProofJson : JSON.stringify(blockProofJson);
  let buf = null;
  const t0 = performance.now();
  try {
    return runGuarded(() => {
      buf = writeBytes(exports, encoder.encode(raw));
      const status = exports.mote_verify_genesis_to_tip(buf.ptr, buf.len);
      const out = readResult(exports, status);
      out.verify_ms = Number((performance.now() - t0).toFixed(2));
      return out;
    });
  } finally {
    freeBytes(exports, buf, false);
  }
}

/** Returns exact `W_i = min(B_i, 70 * F_i)` and cap status (`BOND-CAPPED` vs `FOLD-CAPPED`). */
export function compute_folder_weight(bondUsd, feeBurn90d) {
  const exports = ensureReady();
  return runGuarded(() => {
    const status = exports.mote_compute_folder_weight(Number(bondUsd), Number(feeBurn90d));
    return readResult(exports, status);
  });
}
