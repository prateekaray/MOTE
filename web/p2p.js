// Serverless Browser-to-Browser P2P Mesh for Mote Testnet-0
// Uses Trystero (Nostr signaling + encrypted WebRTC DataChannels) with graceful solo-folding
// fallback when relays are blocked or a device is behind strict carrier NAT.

export const ROOM_ID = "mote-testnet-0-mesh";
export const NOSTR_RELAYS = [
  "wss://relay.damus.io",
  "wss://nos.lol",
  "wss://relay.snort.social",
  "wss://nostr.mom",
];

const TRYSTERO_URL = "https://esm.sh/trystero@0.20.1/nostr";

export class MoteMesh {
  constructor(handlers = {}) {
    this.handlers = handlers;
    this.peers = new Map(); // peerId -> { id, transport, joinedAt, lastSeen, slot, stateRoot }
    this.room = null;
    this.sendIntentFn = null;
    this.sendBlockFn = null;
    this.sendSyncFn = null;
    this.bc = null;
    this.localId = `local-${Math.random().toString(16).slice(2, 10)}`;
    this.status = "solo"; // "connecting" | "mesh" | "solo"
    this.relayInfo = "Initializing transport";
  }

  async connect(getLocalSyncSnapshot) {
    this.getLocalSyncSnapshot = getLocalSyncSnapshot;
    this.#initBroadcastChannel();
    this.status = "connecting";
    this.relayInfo = `Joining ${ROOM_ID} via ${NOSTR_RELAYS.length} Nostr relays`;
    this.#emitStatus();

    try {
      const mod = await Promise.race([
        import(/* @vite-ignore */ TRYSTERO_URL),
        new Promise((_, reject) => setTimeout(() => reject(new Error("relay module timeout")), 6000)),
      ]);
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
        this.#touchPeer(peerId, "webrtc");
        if (this.handlers.onIntent) this.handlers.onIntent(data, peerId, "webrtc");
      });

      onBlock((data, peerId) => {
        this.#touchPeer(peerId, "webrtc");
        if (this.handlers.onBlock) this.handlers.onBlock(data, peerId, "webrtc");
      });

      onSync((data, peerId) => {
        this.#touchPeer(peerId, "webrtc");
        if (data && data.kind === "request") {
          const snap = this.getLocalSyncSnapshot ? this.getLocalSyncSnapshot() : null;
          if (snap) {
            try {
              sendSync({ kind: "response", ...snap }, peerId);
            } catch {
              // Ignore disconnected peer send failure.
            }
          }
          return;
        }
        if (data && data.kind === "response" && this.handlers.onSync) {
          this.#updatePeerMeta(peerId, data.slot, data.state_root);
          this.handlers.onSync(data, peerId, "webrtc");
        }
      });

      room.onPeerJoin((peerId) => {
        this.#touchPeer(peerId, "webrtc");
        this.status = "mesh";
        this.relayInfo = `WebRTC mesh active (${this.peers.size} peer${this.peers.size === 1 ? "" : "s"})`;
        this.#emitStatus();
        try {
          sendSync({ kind: "request", from: this.localId }, peerId);
        } catch {
          // Ignore send race during channel setup.
        }
      });

      room.onPeerLeave((peerId) => {
        this.peers.delete(peerId);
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
      this.status = this.peers.size > 0 ? "mesh" : "solo";
      this.relayInfo = "Solo folding mode (Nostr/WebRTC offline; BroadcastChannel active)";
      this.#emitStatus();
    }
  }

  #initBroadcastChannel() {
    if (typeof BroadcastChannel === "undefined") return;
    try {
      const bc = new BroadcastChannel(ROOM_ID);
      this.bc = bc;
      bc.onmessage = (evt) => {
        const msg = evt.data;
        if (!msg || msg.from === this.localId) return;
        const peerId = msg.from;
        this.#touchPeer(peerId, "tab-bc");
        if (msg.channel === "sync-req") {
          const snap = this.getLocalSyncSnapshot ? this.getLocalSyncSnapshot() : null;
          if (snap) {
            bc.postMessage({ from: this.localId, channel: "sync-res", payload: snap });
          }
        } else if (msg.channel === "sync-res") {
          this.#updatePeerMeta(peerId, msg.payload?.slot, msg.payload?.state_root);
          if (this.handlers.onSync) this.handlers.onSync(msg.payload, peerId, "tab-bc");
        } else if (msg.channel === "intent") {
          if (this.handlers.onIntent) this.handlers.onIntent(msg.payload, peerId, "tab-bc");
        } else if (msg.channel === "block") {
          this.#updatePeerMeta(peerId, msg.payload?.slot, msg.payload?.state_root);
          if (this.handlers.onBlock) this.handlers.onBlock(msg.payload, peerId, "tab-bc");
        }
      };
      bc.postMessage({ from: this.localId, channel: "sync-req" });
    } catch {
      // BroadcastChannel unsupported or blocked by privacy settings.
    }
  }

  #touchPeer(peerId, transport) {
    const now = Date.now();
    const existing = this.peers.get(peerId);
    if (existing) {
      existing.lastSeen = now;
      existing.transport = transport;
    } else {
      this.peers.set(peerId, {
        id: peerId,
        transport,
        joinedAt: now,
        lastSeen: now,
        slot: null,
        stateRoot: null,
      });
    }
    this.status = "mesh";
    this.#emitPeers();
  }

  #updatePeerMeta(peerId, slot, stateRoot) {
    const p = this.peers.get(peerId);
    if (!p) return;
    if (typeof slot === "number") p.slot = slot;
    if (typeof stateRoot === "string") p.stateRoot = stateRoot;
    this.#emitPeers();
  }

  broadcastIntent(payload) {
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
