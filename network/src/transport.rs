//! Live multi-node P2P mesh transport using OS TCP sockets, BLAKE3-authenticated framed channels,
//! UDP peer-discovery beacons, GossipSub deduplication, and `/mote/sync/v1` request-response.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use mote_kernel::codec::{Decoder, Encoder};
use mote_kernel::hash::{blake3_keyed_hash, ct_eq, domain_hash, Digest};
use mote_kernel::verifier::{verify_block_proof, CommitteeMember, ProofBackend};

use crate::messages::{
    GossipFrame, GossipTopic, NetworkError, SyncRequest, SyncResponse, TransportBackend,
};
use crate::multiaddr::{Multiaddr, TransportProto};

/// Multiplexed stream channel identifier for session handshake.
const CH_HANDSHAKE: u8 = 0;
/// Multiplexed stream channel identifier for GossipSub frames.
const CH_GOSSIP: u8 = 1;
/// Multiplexed stream channel identifier for `/mote/sync/v1` request-response.
const CH_SYNC_REQ: u8 = 2;
/// Multiplexed stream channel identifier for `/mote/sync/v1` response.
const CH_SYNC_RESP: u8 = 3;

/// Maximum wire frame payload (`4 MiB`).
const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// Tight cap on unauthenticated handshake frames (`1 KiB`).
const MAX_HANDSHAKE_BYTES: usize = 1024;
/// Maximum concurrent peer handler threads (prevents FD/thread exhaustion DoS).
const MAX_CONNECTIONS: usize = 128;
/// Bounded deduplication cache size preventing memory growth on long-lived nodes.
const MAX_SEEN_IDS: usize = 4096;

static NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);
static CONN_ID_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Callback trait allowing [`P2pNode`] to serve `/mote/sync/v1` from live node state.
pub trait SyncProvider: Send + Sync + 'static {
    /// Builds a minimal stateless [`SyncResponse`] for an incoming `/mote/sync/v1` request.
    fn build_sync_response(&self, req: &SyncRequest, peer_count: usize) -> SyncResponse;
}

/// Configuration for a live [`P2pNode`].
#[derive(Clone, Debug)]
pub struct P2pConfig {
    /// Chain identifier (e.g., `"mote-testnet-0"`).
    pub chain_id: String,
    /// Stable node/peer identifier.
    pub peer_id: Digest,
    /// Listen multiaddress (binds `host:port`; port `0` selects an ephemeral OS port).
    pub listen_addr: Multiaddr,
    /// Bootnode multiaddresses to dial on startup.
    pub bootnodes: Vec<Multiaddr>,
    /// Optional UDP port for LAN peer-discovery beacons.
    pub discovery_udp_port: Option<u16>,
}

/// Verified event delivered from the P2P mesh to the node runtime.
#[derive(Clone, Debug)]
pub enum NetworkEvent {
    /// Peer joined the mesh.
    PeerConnected {
        /// Remote peer id.
        peer_id: Digest,
        /// Remote socket address.
        addr: String,
    },
    /// Deduplicated GossipSub frame received.
    Gossip {
        /// Frame metadata and encoded payload.
        frame: GossipFrame,
    },
}

struct SeenCache {
    set: HashSet<Digest>,
    order: VecDeque<Digest>,
}

impl SeenCache {
    fn new() -> Self {
        Self {
            set: HashSet::new(),
            order: VecDeque::new(),
        }
    }

    /// Inserts `id`, returning `true` if newly seen or `false` if duplicate.
    fn insert(&mut self, id: Digest) -> bool {
        if !self.set.insert(id) {
            return false;
        }
        self.order.push_back(id);
        if self.order.len() > MAX_SEEN_IDS {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
        true
    }
}

struct PeerConn {
    conn_id: u64,
    writer: Arc<Mutex<TcpStream>>,
    session_key: [u8; 32],
}

struct SharedState {
    chain_id: String,
    peer_id: Digest,
    peers: Mutex<BTreeMap<Digest, PeerConn>>,
    seen: Mutex<SeenCache>,
    event_tx: mpsc::SyncSender<NetworkEvent>,
    sync_provider: Mutex<Option<Arc<dyn SyncProvider>>>,
    active_conns: AtomicUsize,
    shutdown: AtomicBool,
}

struct ConnGuard(Arc<SharedState>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.active_conns.fetch_sub(1, Ordering::Relaxed);
    }
}

fn try_acquire_conn(shared: &Arc<SharedState>) -> Option<ConnGuard> {
    let mut cur = shared.active_conns.load(Ordering::Relaxed);
    loop {
        if cur >= MAX_CONNECTIONS {
            return None;
        }
        match shared.active_conns.compare_exchange_weak(
            cur,
            cur + 1,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return Some(ConnGuard(Arc::clone(shared))),
            Err(next) => cur = next,
        }
    }
}

fn write_raw_frame(stream: &mut TcpStream, channel: u8, payload: &[u8]) -> Result<(), NetworkError> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(NetworkError::InvalidFrame("payload exceeds max frame size"));
    }
    let total_len = 1 + payload.len();
    stream
        .write_all(&(total_len as u32).to_le_bytes())
        .map_err(|e| NetworkError::Io(e.to_string()))?;
    stream
        .write_all(&[channel])
        .map_err(|e| NetworkError::Io(e.to_string()))?;
    stream
        .write_all(payload)
        .map_err(|e| NetworkError::Io(e.to_string()))?;
    stream.flush().map_err(|e| NetworkError::Io(e.to_string()))
}

fn map_io_err(e: std::io::Error) -> NetworkError {
    if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) {
        NetworkError::Timeout
    } else {
        NetworkError::Io(e.to_string())
    }
}

fn read_exact_with_deadline(
    stream: &mut TcpStream,
    buf: &mut [u8],
    deadline: std::time::Instant,
) -> Result<(), NetworkError> {
    let mut read = 0usize;
    while read < buf.len() {
        let now = std::time::Instant::now();
        if now >= deadline {
            return Err(NetworkError::Timeout);
        }
        let rem = deadline.duration_since(now).min(Duration::from_millis(500));
        let _ = stream.set_read_timeout(Some(rem));
        match stream.read(&mut buf[read..]) {
            Ok(0) => return Err(NetworkError::Io("unexpected EOF".to_string())),
            Ok(n) => read += n,
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                if std::time::Instant::now() >= deadline {
                    return Err(NetworkError::Timeout);
                }
            }
            Err(e) => return Err(map_io_err(e)),
        }
    }
    Ok(())
}

fn gossip_content_id(topic: GossipTopic, payload: &[u8]) -> Digest {
    domain_hash(
        b"MOTE:GOSSIP_DEDUP:V1",
        &[topic.as_str().as_bytes(), payload],
    )
}

fn read_raw_frame_capped(stream: &mut TcpStream, max_payload: usize) -> Result<(u8, Vec<u8>), NetworkError> {
    let saved_timeout = stream.read_timeout().ok().flatten();
    let mut len_buf = [0u8; 4];
    let mut len_read = 0usize;
    while len_read < 4 {
        match stream.read(&mut len_buf[len_read..]) {
            Ok(0) => return Err(NetworkError::Io("unexpected EOF".to_string())),
            Ok(n) => len_read += n,
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                if len_read == 0 {
                    return Err(NetworkError::Timeout);
                }
                // Partial header timed out mid-frame: close connection instead of desyncing stream.
                return Err(NetworkError::InvalidFrame("timeout mid-header"));
            }
            Err(e) => return Err(map_io_err(e)),
        }
    }
    let total_len = u32::from_le_bytes(len_buf) as usize;
    if total_len == 0 || total_len > max_payload + 1 {
        return Err(NetworkError::InvalidFrame("invalid frame length"));
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut ch_buf = [0u8; 1];
    read_exact_with_deadline(stream, &mut ch_buf, deadline)?;
    let payload_len = total_len - 1;
    let mut payload = Vec::with_capacity(payload_len.min(65_536));
    let mut chunk = [0u8; 8192];
    while payload.len() < payload_len {
        let need = (payload_len - payload.len()).min(chunk.len());
        read_exact_with_deadline(stream, &mut chunk[..need], deadline)?;
        payload.extend_from_slice(&chunk[..need]);
    }
    let _ = stream.set_read_timeout(saved_timeout);
    Ok((ch_buf[0], payload))
}

fn read_raw_frame(stream: &mut TcpStream) -> Result<(u8, Vec<u8>), NetworkError> {
    read_raw_frame_capped(stream, MAX_FRAME_BYTES)
}

fn derive_session_key(local_id: &Digest, remote_id: &Digest, nonce_a: &Digest, nonce_b: &Digest) -> [u8; 32] {
    let (first_id, second_id) = if local_id < remote_id {
        (local_id, remote_id)
    } else {
        (remote_id, local_id)
    };
    let (first_n, second_n) = if nonce_a < nonce_b {
        (nonce_a, nonce_b)
    } else {
        (nonce_b, nonce_a)
    };
    domain_hash(
        b"MOTE:P2P_SESSION:V1",
        &[
            first_id.as_bytes(),
            second_id.as_bytes(),
            first_n.as_bytes(),
            second_n.as_bytes(),
        ],
    )
    .0
}

fn write_authed_gossip(
    stream: &mut TcpStream,
    session_key: &[u8; 32],
    frame_bytes: &[u8],
) -> Result<(), NetworkError> {
    let mac = blake3_keyed_hash(session_key, frame_bytes);
    let mut wrapped = Vec::with_capacity(32 + frame_bytes.len());
    wrapped.extend_from_slice(mac.as_bytes());
    wrapped.extend_from_slice(frame_bytes);
    write_raw_frame(stream, CH_GOSSIP, &wrapped)
}

fn verify_authed_gossip(session_key: &[u8; 32], wrapped: &[u8]) -> Result<GossipFrame, NetworkError> {
    if wrapped.len() < 32 {
        return Err(NetworkError::InvalidFrame("missing BLAKE3 session MAC"));
    }
    let (mac_bytes, frame_bytes) = wrapped.split_at(32);
    let expected = blake3_keyed_hash(session_key, frame_bytes);
    if !ct_eq(expected.as_bytes(), mac_bytes) {
        return Err(NetworkError::InvalidFrame("BLAKE3 session MAC mismatch"));
    }
    Ok(GossipFrame::decode(frame_bytes)?)
}

fn encode_handshake(chain_id: &str, peer_id: &Digest, nonce: &Digest) -> Vec<u8> {
    let mut enc = Encoder::new();
    enc.write_str(chain_id);
    enc.write_digest(peer_id);
    enc.write_digest(nonce);
    enc.finish()
}

fn decode_handshake(bytes: &[u8]) -> Result<(String, Digest, Digest), NetworkError> {
    let mut dec = Decoder::new(bytes);
    let chain_id = dec.read_str()?;
    let peer_id = dec.read_digest()?;
    let nonce = dec.read_digest()?;
    dec.ensure_finished()?;
    Ok((chain_id, peer_id, nonce))
}

fn make_nonce(peer_id: &Digest, salt: u64) -> Digest {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let ctr = NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let mut entropy = [0u8; 32];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut entropy);
    }
    domain_hash(
        b"MOTE:P2P_NONCE:V1",
        &[
            peer_id.as_bytes(),
            &now.to_le_bytes(),
            &salt.to_le_bytes(),
            &ctr.to_le_bytes(),
            &pid.to_le_bytes(),
            &entropy,
        ],
    )
}

fn broadcast_raw(shared: &SharedState, frame_bytes: &[u8], exclude: Option<Digest>) {
    type BroadcastTarget = (Digest, u64, Arc<Mutex<TcpStream>>, [u8; 32]);
    let targets: Vec<BroadcastTarget> = match shared.peers.lock() {
        Ok(guard) => guard
            .iter()
            .filter(|(&pid, _)| Some(pid) != exclude)
            .map(|(&pid, p)| (pid, p.conn_id, Arc::clone(&p.writer), p.session_key))
            .collect(),
        Err(_) => return,
    };
    let mut dead = Vec::new();
    for (pid, cid, writer, key) in targets {
        if let Ok(mut stream) = writer.lock() {
            if write_authed_gossip(&mut stream, &key, frame_bytes).is_err() {
                dead.push((pid, cid));
            }
        }
    }
    if !dead.is_empty() {
        if let Ok(mut guard) = shared.peers.lock() {
            for (pid, cid) in dead {
                if guard.get(&pid).map(|c| c.conn_id == cid).unwrap_or(false) {
                    guard.remove(&pid);
                }
            }
        }
    }
}

fn handle_connection(
    shared: Arc<SharedState>,
    mut stream: TcpStream,
    addr_label: String,
    is_outbound: bool,
    _guard: ConnGuard,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let local_nonce = make_nonce(&shared.peer_id, u64::from(is_outbound));

    let hs_result = (|| -> Result<(Digest, [u8; 32]), NetworkError> {
        if is_outbound {
            let out_hs = encode_handshake(&shared.chain_id, &shared.peer_id, &local_nonce);
            write_raw_frame(&mut stream, CH_HANDSHAKE, &out_hs)?;
            let (ch, payload) = read_raw_frame_capped(&mut stream, MAX_HANDSHAKE_BYTES)?;
            if ch != CH_HANDSHAKE {
                return Err(NetworkError::HandshakeRejected("expected handshake".to_string()));
            }
            let (remote_chain, remote_id, remote_nonce) = decode_handshake(&payload)?;
            if remote_chain != shared.chain_id {
                return Err(NetworkError::HandshakeRejected(format!(
                    "chain mismatch: {remote_chain} != {}",
                    shared.chain_id
                )));
            }
            Ok((
                remote_id,
                derive_session_key(&shared.peer_id, &remote_id, &local_nonce, &remote_nonce),
            ))
        } else {
            let (ch, payload) = read_raw_frame_capped(&mut stream, MAX_HANDSHAKE_BYTES)?;
            if ch != CH_HANDSHAKE {
                return Err(NetworkError::HandshakeRejected("expected handshake".to_string()));
            }
            let (remote_chain, remote_id, remote_nonce) = decode_handshake(&payload)?;
            if remote_chain != shared.chain_id {
                return Err(NetworkError::HandshakeRejected(format!(
                    "chain mismatch: {remote_chain} != {}",
                    shared.chain_id
                )));
            }
            let out_hs = encode_handshake(&shared.chain_id, &shared.peer_id, &local_nonce);
            write_raw_frame(&mut stream, CH_HANDSHAKE, &out_hs)?;
            Ok((
                remote_id,
                derive_session_key(&shared.peer_id, &remote_id, &local_nonce, &remote_nonce),
            ))
        }
    })();

    let (remote_id, session_key) = match hs_result {
        Ok(res) => res,
        Err(_) => return,
    };
    if remote_id == shared.peer_id {
        return;
    }

    let writer = match stream.try_clone() {
        Ok(w) => Arc::new(Mutex::new(w)),
        Err(_) => return,
    };
    let my_conn_id = CONN_ID_COUNTER.fetch_add(1, Ordering::Relaxed);

    if let Ok(mut guard) = shared.peers.lock() {
        if guard.contains_key(&remote_id) {
            return;
        }
        guard.insert(
            remote_id,
            PeerConn {
                conn_id: my_conn_id,
                writer: Arc::clone(&writer),
                session_key,
            },
        );
    }
    let _ = shared.event_tx.try_send(NetworkEvent::PeerConnected {
        peer_id: remote_id,
        addr: addr_label,
    });

    let mut gossip_win_start = Instant::now();
    let mut gossip_win_count = 0u32;
    let mut last_sync_req: Option<Instant> = None;

    while !shared.shutdown.load(Ordering::Relaxed) {
        match read_raw_frame(&mut stream) {
            Ok((CH_GOSSIP, wrapped)) => {
                if gossip_win_start.elapsed() >= Duration::from_secs(1) {
                    gossip_win_start = Instant::now();
                    gossip_win_count = 0;
                }
                gossip_win_count = gossip_win_count.saturating_add(1);
                if gossip_win_count > 64 {
                    continue;
                }
                if let Ok(frame) = verify_authed_gossip(&session_key, &wrapped) {
                    // Dedup on topic + payload content so rotating unauthenticated sender_id cannot bypass SeenCache.
                    let content_id = gossip_content_id(frame.topic, &frame.payload);
                    let is_new = shared
                        .seen
                        .lock()
                        .map(|mut s| s.insert(content_id))
                        .unwrap_or(false);
                    if is_new {
                        let encoded = frame.encode();
                        let _ = shared.event_tx.try_send(NetworkEvent::Gossip { frame });
                        // Relay to all other peers in the mesh.
                        broadcast_raw(&shared, &encoded, Some(remote_id));
                    }
                }
            }
            Ok((CH_SYNC_REQ, payload)) => {
                if last_sync_req.is_some_and(|t| t.elapsed() < Duration::from_secs(1)) {
                    continue;
                }
                last_sync_req = Some(Instant::now());
                if let Ok(req) = SyncRequest::decode(&payload) {
                    if req.chain_id != shared.chain_id {
                        continue;
                    }
                    let peer_count = shared.peers.lock().map(|p| p.len()).unwrap_or(0);
                    let provider = shared
                        .sync_provider
                        .lock()
                        .ok()
                        .and_then(|g| g.clone());
                    if let Some(prov) = provider {
                        let resp = prov.build_sync_response(&req, peer_count);
                        if let Ok(mut w) = writer.lock() {
                            let _ = write_raw_frame(&mut w, CH_SYNC_RESP, &resp.encode());
                        }
                    }
                }
            }
            Ok(_) => {}
            Err(NetworkError::Timeout) => continue,
            Err(_) => break,
        }
    }

    if let Ok(mut guard) = shared.peers.lock() {
        if guard
            .get(&remote_id)
            .map(|c| c.conn_id == my_conn_id)
            .unwrap_or(false)
        {
            guard.remove(&remote_id);
        }
    }
}

/// Live multi-node P2P networking handle with GossipSub relay and `/mote/sync/v1` sync.
pub struct P2pNode {
    shared: Arc<SharedState>,
    local_addr: SocketAddr,
    listen_multiaddr: Multiaddr,
    _accept_handle: Option<thread::JoinHandle<()>>,
}

impl P2pNode {
    /// Starts a live P2P listener, optionally binds a UDP discovery beacon, and returns
    /// `(node, event_receiver)`.
    pub fn start(config: P2pConfig) -> Result<(Self, Receiver<NetworkEvent>), NetworkError> {
        let listener = TcpListener::bind(config.listen_addr.bind_addr())
            .map_err(|e| NetworkError::Io(format!("bind {}: {e}", config.listen_addr.bind_addr())))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| NetworkError::Io(e.to_string()))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| NetworkError::Io(e.to_string()))?;
        let listen_multiaddr = Multiaddr::from_socket_addr(local_addr, config.listen_addr.proto);

        let (event_tx, event_rx) = mpsc::sync_channel(1024);
        let shared = Arc::new(SharedState {
            chain_id: config.chain_id.clone(),
            peer_id: config.peer_id,
            peers: Mutex::new(BTreeMap::new()),
            seen: Mutex::new(SeenCache::new()),
            event_tx,
            sync_provider: Mutex::new(None),
            active_conns: AtomicUsize::new(0),
            shutdown: AtomicBool::new(false),
        });

        let accept_shared = Arc::clone(&shared);
        let accept_handle = thread::spawn(move || {
            while !accept_shared.shutdown.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, addr)) => {
                        if let Some(guard) = try_acquire_conn(&accept_shared) {
                            let s = Arc::clone(&accept_shared);
                            thread::spawn(move || {
                                handle_connection(s, stream, addr.to_string(), false, guard);
                            });
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(25));
                    }
                }
            }
        });

        // Optional lightweight UDP discovery beacon (mDNS-style LAN advertisement).
        if let Some(udp_port) = config.discovery_udp_port {
            if let Ok(sock) = UdpSocket::bind(format!("0.0.0.0:{udp_port}")) {
                let _ = sock.set_broadcast(true);
                let beacon_shared = Arc::clone(&shared);
                let beacon_addr = listen_multiaddr.to_string();
                thread::spawn(move || {
                    let payload = format!("MOTE_BEACON|{}|{beacon_addr}", beacon_shared.chain_id);
                    while !beacon_shared.shutdown.load(Ordering::Relaxed) {
                        let _ = sock.send_to(payload.as_bytes(), ("255.255.255.255", udp_port));
                        thread::sleep(Duration::from_secs(5));
                    }
                });
            }
        }

        let node = Self {
            shared,
            local_addr,
            listen_multiaddr,
            _accept_handle: Some(accept_handle),
        };

        // Dial configured bootnodes (best-effort so nodes starting out-of-order still boot).
        for boot in &config.bootnodes {
            let _ = node.dial(boot);
        }

        Ok((node, event_rx))
    }

    /// Installs the [`SyncProvider`] answering `/mote/sync/v1` requests.
    pub fn set_sync_provider(&self, provider: Arc<dyn SyncProvider>) {
        if let Ok(mut guard) = self.shared.sync_provider.lock() {
            *guard = Some(provider);
        }
    }

    /// Actual bound OS socket address.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Canonical multiaddress of this node (preserving `quic-v1` or `tcp` label).
    pub fn listen_multiaddr(&self) -> &Multiaddr {
        &self.listen_multiaddr
    }

    /// Stable peer identifier.
    pub fn peer_id(&self) -> Digest {
        self.shared.peer_id
    }

    /// Dials a peer by multiaddress and attaches it to the GossipSub mesh.
    pub fn dial(&self, addr: &Multiaddr) -> Result<(), NetworkError> {
        let targets = addr.resolve_socket_addrs()?;
        let mut last_err = None;
        for target in targets {
            match TcpStream::connect_timeout(&target, Duration::from_secs(2)) {
                Ok(stream) => {
                    let Some(guard) = try_acquire_conn(&self.shared) else {
                        return Err(NetworkError::InvalidFrame("max peer connections reached"));
                    };
                    let s = Arc::clone(&self.shared);
                    let label = addr.to_string();
                    thread::spawn(move || {
                        handle_connection(s, stream, label, true, guard);
                    });
                    return Ok(());
                }
                Err(e) => last_err = Some(e.to_string()),
            }
        }
        Err(NetworkError::Io(
            last_err.unwrap_or_else(|| "unable to connect to peer".to_string()),
        ))
    }

    /// Lists currently connected peer identifiers.
    pub fn connected_peers(&self) -> Vec<Digest> {
        self.shared
            .peers
            .lock()
            .map(|g| g.keys().copied().collect())
            .unwrap_or_default()
    }

    /// Performs a direct `/mote/sync/v1` request-response handshake against `peer_addr`,
    /// returning `(SyncResponse, verify_time_ms)`.
    ///
    /// If `latest_block_proof` is present, cryptographically verifies it against `genesis_hash`
    /// using `backend` before returning!
    pub fn sync_from_peer<B: ProofBackend>(
        &self,
        peer_addr: &Multiaddr,
        genesis_hash: Digest,
        committee: &[CommitteeMember],
        backend: &B,
    ) -> Result<(SyncResponse, f64), NetworkError> {
        let target = peer_addr
            .resolve_socket_addrs()?
            .into_iter()
            .next()
            .ok_or_else(|| NetworkError::InvalidMultiaddr(peer_addr.to_string()))?;

        let mut stream = TcpStream::connect_timeout(&target, Duration::from_secs(3))
            .map_err(|e| NetworkError::Io(format!("sync dial {target}: {e}")))?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

        // Handshake first.
        let nonce = make_nonce(&self.shared.peer_id, 42);
        let sync_ephemeral_id = domain_hash(b"MOTE:SYNC_CLIENT", &[self.shared.peer_id.as_bytes()]);
        let out_hs = encode_handshake(&self.shared.chain_id, &sync_ephemeral_id, &nonce);
        write_raw_frame(&mut stream, CH_HANDSHAKE, &out_hs)?;
        let (ch, hs_payload) = read_raw_frame_capped(&mut stream, MAX_HANDSHAKE_BYTES)?;
        if ch != CH_HANDSHAKE {
            return Err(NetworkError::HandshakeRejected("sync expected handshake".to_string()));
        }
        let (remote_chain, _, _) = decode_handshake(&hs_payload)?;
        if remote_chain != self.shared.chain_id {
            return Err(NetworkError::HandshakeRejected(format!(
                "sync chain mismatch: {remote_chain}"
            )));
        }

        // Send /mote/sync/v1 request.
        let req = SyncRequest {
            chain_id: self.shared.chain_id.clone(),
            genesis_hash,
        };
        write_raw_frame(&mut stream, CH_SYNC_REQ, &req.encode())?;

        // Read /mote/sync/v1 response (skipping any interleaved CH_GOSSIP broadcasts).
        let sync_deadline = Instant::now() + Duration::from_secs(5);
        let resp_payload = loop {
            let now = Instant::now();
            if now >= sync_deadline {
                return Err(NetworkError::Timeout);
            }
            let _ = stream.set_read_timeout(Some(sync_deadline.duration_since(now)));
            let (resp_ch, payload) = read_raw_frame(&mut stream)?;
            if resp_ch == CH_SYNC_RESP {
                break payload;
            }
            if resp_ch == CH_GOSSIP {
                continue;
            }
            return Err(NetworkError::InvalidFrame("expected CH_SYNC_RESP"));
        };
        let resp = SyncResponse::decode(&resp_payload)?;
        if resp.chain_id != self.shared.chain_id {
            return Err(NetworkError::SyncVerificationFailed(
                "peer returned mismatched chain_id".to_string(),
            ));
        }
        if resp.genesis_root != genesis_hash {
            return Err(NetworkError::SyncVerificationFailed(
                "peer returned mismatched genesis_root".to_string(),
            ));
        }
        if resp.epoch > resp.slot {
            return Err(NetworkError::SyncVerificationFailed(
                "peer returned epoch > slot".to_string(),
            ));
        }

        let verify_start = Instant::now();
        if let Some(bp) = &resp.latest_block_proof {
            verify_block_proof(bp, &genesis_hash, None, committee, backend)
                .map_err(|e| NetworkError::SyncVerificationFailed(e.to_string()))?;
            if bp.state_root != resp.state_root {
                return Err(NetworkError::SyncVerificationFailed(
                    "block_proof state_root != response state_root".to_string(),
                ));
            }
            if bp.height.checked_add(1) != Some(resp.slot) {
                return Err(NetworkError::SyncVerificationFailed(
                    "block_proof height + 1 != response slot".to_string(),
                ));
            }
        } else if resp.slot != 0 || resp.epoch != 0 || resp.state_root != genesis_hash {
            return Err(NetworkError::SyncVerificationFailed(
                "non-genesis sync response missing BlockProof".to_string(),
            ));
        }
        let verify_ms = verify_start.elapsed().as_secs_f64() * 1000.0;

        Ok((resp, verify_ms))
    }

    /// Signals all background accept/peer threads to shut down cleanly.
    pub fn shutdown(&self) {
        self.shared.shutdown.store(true, Ordering::Relaxed);
    }

    /// Convenience helper creating a local loopback multiaddr with `QuicV1` label.
    pub fn loopback_multiaddr(port: u16) -> Multiaddr {
        Multiaddr {
            host: "127.0.0.1".to_string(),
            is_dns: false,
            port,
            proto: TransportProto::QuicV1,
            peer_id: None,
        }
    }
}

impl TransportBackend for P2pNode {
    fn backend_name(&self) -> &'static str {
        "mote-p2p-framed-tcp-blake3-v0.2"
    }

    fn publish(&self, topic: GossipTopic, payload: Vec<u8>) -> Result<Digest, NetworkError> {
        let frame = GossipFrame::new(topic, self.shared.peer_id, payload);
        let content_id = gossip_content_id(frame.topic, &frame.payload);
        if let Ok(mut seen) = self.shared.seen.lock() {
            seen.insert(content_id);
        }
        let encoded = frame.encode();
        broadcast_raw(&self.shared, &encoded, None);
        Ok(frame.msg_id)
    }

    fn peer_count(&self) -> usize {
        self.shared.peers.lock().map(|g| g.len()).unwrap_or(0)
    }
}

impl Drop for P2pNode {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::messages::IntentMessage;
    use mote_consensus::weights::{compute_weight, DEFAULT_KAPPA};
    use mote_kernel::hash::{Nullifier, OwnershipMode, StateObject};
    use mote_kernel::pq_sig::PqKeypair;
    use mote_kernel::predicate::{AmmPoolState, InvariantId, TransitionPayload};
    use mote_prover::folder::{fold_block, FolderVote, ValidatorEntry};
    use mote_prover::stark::{prove_transition, HashStarkBackend};
    use mote_prover::witness::LocalStateStore;

    struct StaticSyncProvider {
        resp: SyncResponse,
    }

    impl SyncProvider for StaticSyncProvider {
        fn build_sync_response(&self, _req: &SyncRequest, peer_count: usize) -> SyncResponse {
            let mut r = self.resp.clone();
            r.peer_count = peer_count as u32;
            r
        }
    }

    #[test]
    fn three_node_gossip_mesh_relay_and_dedup() {
        let cfg_a = P2pConfig {
            chain_id: "mote-testnet-0".to_string(),
            peer_id: domain_hash(b"PEER", &[b"A"]),
            listen_addr: P2pNode::loopback_multiaddr(0),
            bootnodes: vec![],
            discovery_udp_port: None,
        };
        let (node_a, _rx_a) = P2pNode::start(cfg_a).unwrap();

        let cfg_b = P2pConfig {
            chain_id: "mote-testnet-0".to_string(),
            peer_id: domain_hash(b"PEER", &[b"B"]),
            listen_addr: P2pNode::loopback_multiaddr(0),
            bootnodes: vec![node_a.listen_multiaddr().clone()],
            discovery_udp_port: None,
        };
        let (node_b, rx_b) = P2pNode::start(cfg_b).unwrap();

        let cfg_c = P2pConfig {
            chain_id: "mote-testnet-0".to_string(),
            peer_id: domain_hash(b"PEER", &[b"C"]),
            listen_addr: P2pNode::loopback_multiaddr(0),
            bootnodes: vec![node_b.listen_multiaddr().clone()],
            discovery_udp_port: None,
        };
        let (node_c, rx_c) = P2pNode::start(cfg_c).unwrap();

        // Wait for mesh connections A <-> B <-> C to finish handshakes.
        let deadline = Instant::now() + Duration::from_secs(3);
        while (node_a.peer_count() < 1 || node_b.peer_count() < 2 || node_c.peer_count() < 1)
            && Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(node_b.peer_count() >= 2, "B should connect to A and C");

        // Publish a causal announcement on A; verify it relays through B to C!
        let intent = IntentMessage::CausalAnnouncement {
            object_id: domain_hash(b"OBJ", &[b"alice"]),
            nullifier: Nullifier(domain_hash(b"NULL", &[b"1"])),
            next_commitment: domain_hash(b"COMM", &[b"next"]),
            amount: 500,
        };
        let msg_id = node_a.publish(GossipTopic::Intents, intent.encode()).unwrap();

        let mut got_on_b = false;
        let mut got_on_c = false;
        let d2 = Instant::now() + Duration::from_secs(3);
        while (!got_on_b || !got_on_c) && Instant::now() < d2 {
            if let Ok(NetworkEvent::Gossip { frame }) = rx_b.try_recv() {
                if frame.msg_id == msg_id && frame.topic == GossipTopic::Intents {
                    got_on_b = true;
                }
            }
            if let Ok(NetworkEvent::Gossip { frame }) = rx_c.try_recv() {
                if frame.msg_id == msg_id && frame.topic == GossipTopic::Intents {
                    let decoded = IntentMessage::decode(&frame.payload).unwrap();
                    if matches!(decoded, IntentMessage::CausalAnnouncement { amount: 500, .. }) {
                        got_on_c = true;
                    }
                }
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(got_on_b, "node B did not receive gossip from A");
        assert!(got_on_c, "node C did not receive relayed gossip from A via B");

        node_a.shutdown();
        node_b.shutdown();
        node_c.shutdown();
    }

    #[test]
    fn stateless_light_node_syncs_and_verifies_block_proof_over_socket() {
        let backend = HashStarkBackend;
        let mut store = LocalStateStore::new_default().unwrap();
        let mut val_kp = PqKeypair::from_seed([0x41u8; 32], 3).unwrap();
        let val_id = domain_hash(b"VAL", &[b"folder-1"]);
        let validators = vec![ValidatorEntry {
            id: val_id,
            public_key: val_kp.public_key(),
            weight: compute_weight(5_000_000, 100_000, DEFAULT_KAPPA),
        }];

        let mut user_kp = PqKeypair::from_seed([0x42u8; 32], 3).unwrap();
        let prior = AmmPoolState {
            reserve_x: 1_000_000,
            reserve_y: 2_000_000,
            fee_bps: 30,
            lp_shares: 100_000,
        };
        let next = AmmPoolState {
            reserve_x: 1_100_000,
            reserve_y: 1_818_678,
            fee_bps: 30,
            lp_shares: 100_000,
        };
        let obj = StateObject {
            id: domain_hash(b"POOL", &[b"0"]),
            owner: user_kp.key_hash(),
            invariant_id: InvariantId::AmmConstantProduct.as_u32(),
            ownership: OwnershipMode::Shared,
            version: 0,
            payload: prior.encode(),
        };
        let next_obj = StateObject {
            version: 1,
            payload: next.encode(),
            ..obj.clone()
        };
        store.put_object(0, obj.clone()).unwrap();
        let genesis_root = store.state_root();
        let witness = store.build_witness(0).unwrap();
        let nullifier = Nullifier::derive_for_object(&obj);
        let sign_msg = mote_kernel::verifier::TransitionProof::sign_message(
            InvariantId::AmmConstantProduct,
            OwnershipMode::Shared,
            &obj.id,
            &obj.commitment(),
            &next_obj.commitment(),
            &nullifier,
            100,
        );
        let sig = user_kp.sign(&sign_msg).unwrap();
        let tx = prove_transition(
            &witness,
            next_obj.clone(),
            TransitionPayload::AmmSwap {
                prior,
                next,
                dx_in: 100_000,
            },
            OwnershipMode::Shared,
            100,
            &user_kp.public_key(),
            &sig,
        )
        .unwrap();

        let block = fold_block(
            genesis_root,
            None,
            &mut store,
            &[tx],
            &validators,
            &backend,
            |h, bh, sr| {
                let m = FolderVote::sign_message(h, &bh, &sr);
                vec![FolderVote {
                    folder_id: val_id,
                    block_height: h,
                    block_hash: bh,
                    state_root: sr,
                    signature: val_kp.sign(&m).unwrap(),
                }]
            },
        )
        .unwrap();

        let (folder, _rx_f) = P2pNode::start(P2pConfig {
            chain_id: "mote-testnet-0".to_string(),
            peer_id: val_id,
            listen_addr: P2pNode::loopback_multiaddr(0),
            bootnodes: vec![],
            discovery_udp_port: None,
        })
        .unwrap();
        folder.set_sync_provider(Arc::new(StaticSyncProvider {
            resp: SyncResponse {
                chain_id: "mote-testnet-0".to_string(),
                genesis_root,
                slot: 1,
                epoch: 0,
                state_root: block.state_root,
                latest_block_proof: Some(block.clone()),
                peer_count: 1,
                finality_ms: 12,
            },
        }));

        let (light, _rx_l) = P2pNode::start(P2pConfig {
            chain_id: "mote-testnet-0".to_string(),
            peer_id: domain_hash(b"LIGHT", &[b"1"]),
            listen_addr: P2pNode::loopback_multiaddr(0),
            bootnodes: vec![],
            discovery_udp_port: None,
        })
        .unwrap();

        let (resp, verify_ms) = light
            .sync_from_peer(folder.listen_multiaddr(), genesis_root, &validators, &backend)
            .unwrap();
        assert_eq!(resp.slot, 1);
        assert_eq!(resp.state_root, block.state_root);
        assert!(resp.latest_block_proof.is_some());
        assert!(verify_ms < 1000.0);

        // Wrong genesis hash must be rejected!
        let bad_gen = domain_hash(b"BAD", &[b"genesis"]);
        assert!(light
            .sync_from_peer(folder.listen_multiaddr(), bad_gen, &validators, &backend)
            .is_err());
        // Wrong committee must be rejected!
        assert!(light
            .sync_from_peer(folder.listen_multiaddr(), genesis_root, &[], &backend)
            .is_err());

        folder.shutdown();
        light.shutdown();
    }

    #[test]
    fn gossip_content_id_is_deterministic_and_independent_of_msg_id() {
        let a = gossip_content_id(GossipTopic::Blocks, b"payload-1");
        let b = gossip_content_id(GossipTopic::Blocks, b"payload-1");
        let c = gossip_content_id(GossipTopic::Votes, b"payload-1");
        assert_eq!(a, b);
        assert_ne!(a, c);
    }
}
