// Serverless Browser-to-Browser P2P Mesh for Mote Testnet-0
// Uses Trystero (Nostr signaling + encrypted WebRTC DataChannels) with graceful solo-folding
// fallback, strict schema/size checks, peer caps, sync rate limits, and CSPRNG peer IDs.

export const ROOM_ID = "mote-testnet-0-mesh";
export const NOSTR_RELAYS = [
  "wss://relay.damus.io",
  "wss://nos.lol",
  "wss://relay.snort.social",
  "wss://nostr.mom",
];

const TRYSTERO_URL = "https://esm.sh/trystero@0.20.1/nostr";
const MAX_PEERS = 64;
const PEER_TTL_MS = 120_000;
const WEBRTC_TTL_MS = 300_000;
const MAX_PAYLOAD_BYTES = 192_000;
const SYNC_COOLDOWN_MS = 2_000;
const MAX_SYNC_WINDOW_MS = 15_000;
const KNOWN_BC_CHANNELS = new Set(["sync-req", "sync-res", "intent", "block"]);
const HEX_64_RE = /^[0-9a-f]{64}$/i;
const utf8Encoder = new TextEncoder();

function makeLocalId() {
  const bytes = new Uint8Array(12);
  if (globalThis.crypto && typeof globalThis.crypto.getRandomValues === "function") {
    globalThis.crypto.getRandomValues(bytes);
    return `node-${Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")}`;
  }
  throw new Error("CSPRNG crypto.getRandomValues is unavailable");
}

function isValidPeerId(id) {
  return typeof id === "string" && id.length > 0 && id.length <= 128 && /^[\w.:-]+$/.test(id);
}

function withinPayloadBudget(data) {
  if (!data || typeof data !== "object" || Array.isArray(data)) return false;
  try {
    const serialized = JSON.stringify(data);
    return utf8Encoder.encode(serialized).byteLength <= MAX_PAYLOAD_BYTES;
  } catch {
    return false;
  }
}

export class MoteMesh {
  constructor(handlers = {}) {
    this.handlers = handlers;
    this.peers = new Map();
    this.lastSyncSent = new Map(); // peerId -> ms timestamp
    this.pendingSyncPeers = new Map(); // peerId -> request ms timestamp
    this.lastGlobalSyncRespAt = 0;
    this.lastSyncReqSentAt = 0;
    this.room = null;
    this.sendIntentFn = null;
    this.sendBlockFn = null;
    this.sendSyncFn = null;
    this.bc = null;
    this.localId = makeLocalId();
    this.status = "solo";
    this.relayInfo = "Initializing transport";
  }

  async connect(getLocalSyncSnapshot) {
    this.getLocalSyncSnapshot = getLocalSyncSnapshot;
    this.#initBroadcastChannel();
    this.status = "connecting";
    this.relayInfo = `Joining ${ROOM_ID} via ${NOSTR_RELAYS.length} Nostr relays`;
    this.#emitStatus();

    let timer = null;
    try {
      const mod = await Promise.race([
        import(/* @vite-ignore */ TRYSTERO_URL),
        new Promise((_, reject) => {
          timer = setTimeout(() => reject(new Error("relay module timeout")), 6000);
        }),
      ]);
      if (timer) clearTimeout(timer);
      if (!mod || typeof mod.joinRoom !== "function") {
        throw new Error("Trystero joinRoom unavailable");
      }

      const room = mod.joinRoom(
        { appId: "mote-testnet-0", relayUrls: NOSTR_RELAYS },
        ROOM_ID
      );
      this.room = room;

      const [sendIntent, onIntent] = room.makeAction("intent");
      const [sendBlock, onBlock] = room.makeAction("block");
      const [sendSync, onSync] = room.makeAction("sync");

      this.sendIntentFn = sendIntent;
      this.sendBlockFn = sendBlock;
      this.sendSyncFn = sendSync;

      onIntent((data, peerId) => {
        if (!isValidPeerId(peerId) || !withinPayloadBudget(data)) return;
        this.#touchPeer(peerId, "webrtc");
        if (this.handlers.onIntent) this.handlers.onIntent(data, peerId, "webrtc");
      });

      onBlock((data, peerId) => {
        if (!isValidPeerId(peerId) || !withinPayloadBudget(data)) return;
        this.#touchPeer(peerId, "webrtc");
        if (this.handlers.onBlock) this.handlers.onBlock(data, peerId, "webrtc");
      });

      onSync((data, peerId) => {
        if (!isValidPeerId(peerId) || !withinPayloadBudget(data)) return;
        this.#touchPeer(peerId, "webrtc");
        if (data.kind === "request") {
          this.#respondSync(peerId, (payload) => {
            sendSync({ kind: "response", ...payload }, peerId);
          });
          return;
        }
        const reqAt = this.pendingSyncPeers.get(peerId) || this.pendingSyncPeers.get("*");
        if (data.kind === "response" && reqAt && Date.now() - reqAt <= MAX_SYNC_WINDOW_MS) {
          this.pendingSyncPeers.delete(peerId);
          if (this.handlers.onSync) this.handlers.onSync(data, peerId, "webrtc");
        }
      });

      room.onPeerJoin((peerId) => {
        if (!isValidPeerId(peerId)) return;
        this.#touchPeer(peerId, "webrtc");
        this.status = "mesh";
        this.relayInfo = `WebRTC mesh active (${this.peers.size} peer${this.peers.size === 1 ? "" : "s"})`;
        this.#emitStatus();
        this.#recordSyncPending(peerId);
        try {
          sendSync({ kind: "request", from: this.localId }, peerId);
        } catch {
          // Ignore send race during channel setup.
        }
      });

      room.onPeerLeave((peerId) => {
        this.peers.delete(peerId);
        this.pendingSyncPeers.delete(peerId);
        this.status = this.peers.size > 0 ? "mesh" : "solo";
        this.relayInfo =
          this.peers.size > 0
            ? `WebRTC mesh active (${this.peers.size} peer${this.peers.size === 1 ? "" : "s"})`
            : "Solo folding mode (listening on Nostr relays)";
        this.#emitStatus();
      });

      this.status = this.peers.size > 0 ? "mesh" : "solo";
      this.relayInfo = `Listening on ${NOSTR_RELAYS.length} Nostr relays (solo folding until peer joins)`;
      this.#emitStatus();
    } catch {
      if (timer) clearTimeout(timer);
      this.status = this.peers.size > 0 ? "mesh" : "solo";
      this.relayInfo = "Solo folding mode (Nostr/WebRTC offline; BroadcastChannel active)";
      this.#emitStatus();
    }
  }

  #recordSyncPending(peerId) {
    const now = Date.now();
    for (const [k, t] of this.pendingSyncPeers.entries()) {
      if (now - t > MAX_SYNC_WINDOW_MS) this.pendingSyncPeers.delete(k);
    }
    if (this.pendingSyncPeers.size >= MAX_PEERS) {
      const oldest = this.pendingSyncPeers.keys().next().value;
      if (oldest !== undefined) this.pendingSyncPeers.delete(oldest);
    }
    this.pendingSyncPeers.set(peerId, now);
  }

  #respondSync(peerId, sendFn) {
    const now = Date.now();
    if (now - this.lastGlobalSyncRespAt < 250) return;
    const prev = this.lastSyncSent.get(peerId) || 0;
    if (now - prev < SYNC_COOLDOWN_MS) return;
    const snap = this.getLocalSyncSnapshot ? this.getLocalSyncSnapshot() : null;
    if (!snap || !withinPayloadBudget(snap)) return;
    if (this.lastSyncSent.size >= MAX_PEERS * 2) {
      const oldest = this.lastSyncSent.keys().next().value;
      if (oldest !== undefined) this.lastSyncSent.delete(oldest);
    }
    this.lastSyncSent.delete(peerId);
    this.lastSyncSent.set(peerId, now);
    this.lastGlobalSyncRespAt = now;
    try {
      sendFn(snap);
    } catch {
      // Ignore disconnected peer send failure.
    }
  }

  #initBroadcastChannel() {
    if (typeof BroadcastChannel === "undefined") return;
    try {
      const bc = new BroadcastChannel(ROOM_ID);
      this.bc = bc;
      bc.onmessage = (evt) => {
        const msg = evt.data;
        if (!msg || typeof msg !== "object" || Array.isArray(msg)) return;
        const peerId = msg.from;
        if (!isValidPeerId(peerId) || peerId === this.localId) return;
        if (!KNOWN_BC_CHANNELS.has(msg.channel)) return;
        if (msg.channel !== "sync-req" && !withinPayloadBudget(msg.payload)) return;
        this.#touchPeer(peerId, "tab-bc");
        if (msg.channel === "sync-req") {
          this.#respondSync(peerId, (payload) => {
            bc.postMessage({ from: this.localId, channel: "sync-res", payload });
          });
        } else if (msg.channel === "sync-res") {
          const reqAt = this.pendingSyncPeers.get(peerId) || this.pendingSyncPeers.get("*");
          if (reqAt && Date.now() - reqAt <= MAX_SYNC_WINDOW_MS) {
            if (this.handlers.onSync) this.handlers.onSync(msg.payload, peerId, "tab-bc");
          }
        } else if (msg.channel === "intent") {
          if (this.handlers.onIntent) this.handlers.onIntent(msg.payload, peerId, "tab-bc");
        } else if (msg.channel === "block") {
          if (this.handlers.onBlock) this.handlers.onBlock(msg.payload, peerId, "tab-bc");
        }
      };
      this.#recordSyncPending("*");
      bc.postMessage({ from: this.localId, channel: "sync-req" });
    } catch {
      // BroadcastChannel unsupported or blocked by privacy settings.
    }
  }

  #prunePeers(now) {
    for (const [pid, info] of this.peers.entries()) {
      const ttl = info.transport === "webrtc" ? WEBRTC_TTL_MS : PEER_TTL_MS;
      if (now - info.lastSeen > ttl) {
        this.peers.delete(pid);
      }
    }
    while (this.peers.size >= MAX_PEERS) {
      const oldestKey = this.peers.keys().next().value;
      if (oldestKey === undefined) break;
      this.peers.delete(oldestKey);
    }
  }

  #touchPeer(peerId, transport) {
    const now = Date.now();
    const existing = this.peers.get(peerId);
    if (existing) {
      existing.lastSeen = now;
      // Never let a BroadcastChannel spoof downgrade a live WebRTC peer entry.
      if (existing.transport !== "webrtc" && transport === "webrtc") {
        existing.transport = "webrtc";
      }
      // Re-insert to maintain true LRU ordering.
      this.peers.delete(peerId);
      this.peers.set(peerId, existing);
      return;
    }
    this.#prunePeers(now);
    this.peers.set(peerId, {
      id: peerId,
      transport,
      joinedAt: now,
      lastSeen: now,
      slot: null,
      stateRoot: null,
    });
    this.status = "mesh";
    this.#emitPeers();
  }

  /** Updates displayed peer slot/stateRoot strictly after WASM proof verification succeeds. */
  recordVerifiedPeerState(peerId, slot, stateRoot) {
    const p = this.peers.get(peerId);
    if (!p) return;
    if (Number.isSafeInteger(slot) && slot >= 0) p.slot = slot;
    if (typeof stateRoot === "string" && HEX_64_RE.test(stateRoot)) p.stateRoot = stateRoot;
    this.#emitPeers();
  }

  broadcastIntent(payload) {
    if (!withinPayloadBudget(payload)) return;
    if (this.sendIntentFn) {
      try {
        this.sendIntentFn(payload);
      } catch {
        // Ignore transient channel errors.
      }
    }
    if (this.bc) {
      try {
        this.bc.postMessage({ from: this.localId, channel: "intent", payload });
      } catch {
        // Ignore closed channel.
      }
    }
  }

  broadcastBlock(payload) {
    if (!withinPayloadBudget(payload)) return;
    if (this.sendBlockFn) {
      try {
        this.sendBlockFn(payload);
      } catch {
        // Ignore transient channel errors.
      }
    }
    if (this.bc) {
      try {
        this.bc.postMessage({ from: this.localId, channel: "block", payload });
      } catch {
        // Ignore closed channel.
      }
    }
  }

  requestSync() {
    const now = Date.now();
    if (now - this.lastSyncReqSentAt < SYNC_COOLDOWN_MS) return;
    this.lastSyncReqSentAt = now;
    this.#recordSyncPending("*");
    if (this.sendSyncFn) {
      try {
        this.sendSyncFn({ kind: "request", from: this.localId });
      } catch {
        // Ignore when no WebRTC peers connected.
      }
    }
    if (this.bc) {
      try {
        this.bc.postMessage({ from: this.localId, channel: "sync-req" });
      } catch {
        // Ignore closed channel.
      }
    }
  }

  getPeers() {
    return Array.from(this.peers.values());
  }

  #emitStatus() {
    if (this.handlers.onStatus) {
      this.handlers.onStatus({
        status: this.status,
        relayInfo: this.relayInfo,
        peerCount: this.peers.size,
      });
    }
    this.#emitPeers();
  }

  #emitPeers() {
    if (this.handlers.onPeers) {
      this.handlers.onPeers(this.getPeers());
    }
  }

  close() {
    if (this.bc) {
      try {
        this.bc.close();
      } catch {
        // Ignore.
      }
    }
    if (this.room && typeof this.room.leave === "function") {
      try {
        this.room.leave();
      } catch {
        // Ignore.
      }
    }
  }
}
