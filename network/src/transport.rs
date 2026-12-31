//! Live multi-node P2P mesh transport using OS TCP sockets, BLAKE3-authenticated framed channels,
//! UDP peer-discovery beacons, GossipSub deduplication, and `/mote/sync/v1` request-response.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use mote_kernel::codec::{Decoder, Encoder};
use mote_kernel::hash::{blake3_keyed_hash, chain_id_hash, ct_eq, domain_hash, Digest};
use mote_kernel::pq_sig::{PqKeypair, PqPublicKey, PqSignature};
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
/// Multiplexed stream channel identifier for initiator PQ handshake signature confirmation.
const CH_HANDSHAKE_ACK: u8 = 4;

/// Handshake wire protocol version.
const HANDSHAKE_VERSION: u8 = 2;
/// Default MSS tree height for ephemeral P2P transport keys (`2^7 = 128` handshakes).
const TRANSPORT_MSS_HEIGHT: u8 = 7;

/// Maximum wire frame payload (`4 MiB`).
const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// Cap on unauthenticated PQ handshake frames (`4 KiB`, fits `PqPublicKey` + height-<=8 `PqSignature`).
const MAX_HANDSHAKE_BYTES: usize = 4096;
/// Maximum concurrent peer handler threads (prevents FD/thread exhaustion DoS).
const MAX_CONNECTIONS: usize = 128;
/// Maximum concurrent peer connections allowed from a single source IP.
const MAX_CONNS_PER_IP: usize = 16;
/// Bounded deduplication cache size preventing memory growth on long-lived nodes.
const MAX_SEEN_IDS: usize = 4096;

static NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);
static CONN_ID_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Callback trait allowing [`P2pNode`] to serve `/mote/sync/v1` from live node state.
pub trait SyncProvider: Send + Sync + 'static {
    /// Builds a minimal stateless [`SyncResponse`] for an incoming `/mote/sync/v1` request.
    fn build_sync_response(&self, req: &SyncRequest, peer_count: usize) -> SyncResponse;
}

/// Signer trait allowing callers (such as `mote-storage::PersistentSigner`) to plug a
/// crash-safe, leaf-persisted PQ identity key directly into the P2P transport handshake.
pub trait TransportSigner: Send + Sync + 'static {
    /// Returns the transport identity public key (`peer_id = public_key().key_hash()`).
    fn public_key(&self) -> PqPublicKey;
    /// Durably advances the signer state and signs `msg`.
    fn sign(&self, msg: &Digest) -> Result<PqSignature, String>;
}

struct EphemeralTransportSigner(Mutex<PqKeypair>);

impl TransportSigner for EphemeralTransportSigner {
    fn public_key(&self) -> PqPublicKey {
        match self.0.lock() {
            Ok(kp) => kp.public_key(),
            Err(poisoned) => poisoned.into_inner().public_key(),
        }
    }

    fn sign(&self, msg: &Digest) -> Result<PqSignature, String> {
        let mut kp = self
            .0
            .lock()
            .map_err(|_| "identity key lock poisoned".to_string())?;
        kp.sign(msg).map_err(|e| e.to_string())
    }
}

/// Configuration for a live [`P2pNode`].
///
/// **Transport Security Note:** This pure-std TCP transport authenticates peer
/// identities (`peer_id = pk.key_hash()`) using post-quantum WOTS+/MSS
/// signatures and MACs gossip frames with BLAKE3, but payload bytes are **NOT
/// encrypted**. Do not transmit confidential data or expose to untrusted
/// networks until replaced with an audited TLS 1.3 / Noise / QUIC stack.
pub struct P2pConfig {
    /// Chain identifier (e.g., `"mote-testnet-0"`).
    pub chain_id: String,
    /// Optional PQ transport identity keypair; if `None` (and `identity_signer` is `None`),
    /// generates a fresh OS-random ephemeral keypair.
    /// `peer_id` is always derived from `public_key().key_hash()` (never self-declared).
    pub identity: Option<PqKeypair>,
    /// Optional external persistent signer overriding `identity` (used by validators so P2P
    /// peer ID matches the committed genesis committee key and MSS leaves persist on disk).
    pub identity_signer: Option<Arc<dyn TransportSigner>>,
    /// Listen multiaddress (must use `/tcp/<port>`; `/udp/.../quic-v1` is rejected).
    pub listen_addr: Multiaddr,
    /// Bootnode multiaddresses to dial on startup (must use `/tcp/<port>`).
    pub bootnodes: Vec<Multiaddr>,
    /// Optional UDP port for LAN peer-discovery beacons.
    pub discovery_udp_port: Option<u16>,
    /// Optional peer-key allowlist (`pk.key_hash()`). When `Some`, only listed peer IDs are permitted.
    pub allowed_peer_ids: Option<BTreeSet<Digest>>,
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
    sync_waiter: Arc<Mutex<Option<mpsc::SyncSender<Vec<u8>>>>>,
}

struct SharedState {
    chain_id: String,
    peer_id: Digest,
    identity_pk: PqPublicKey,
    identity_signer: Arc<dyn TransportSigner>,
    peers: Mutex<BTreeMap<Digest, PeerConn>>,
    seen: Mutex<SeenCache>,
    event_tx: mpsc::SyncSender<NetworkEvent>,
    sync_provider: Mutex<Option<Arc<dyn SyncProvider>>>,
    allowed_peer_ids: Option<BTreeSet<Digest>>,
    active_conns: AtomicUsize,
    conns_per_ip: Mutex<BTreeMap<IpAddr, usize>>,
    shutdown: AtomicBool,
}

struct ConnGuard {
    shared: Arc<SharedState>,
    ip: IpAddr,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.shared.active_conns.fetch_sub(1, Ordering::Relaxed);
        if let Ok(mut map) = self.shared.conns_per_ip.lock() {
            if let Some(cnt) = map.get_mut(&self.ip) {
                if *cnt <= 1 {
                    map.remove(&self.ip);
                } else {
                    *cnt -= 1;
                }
            }
        }
    }
}

fn try_acquire_conn(shared: &Arc<SharedState>, ip: IpAddr) -> Option<ConnGuard> {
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
            Ok(_) => break,
            Err(next) => cur = next,
        }
    }
    let allowed = match shared.conns_per_ip.lock() {
        Ok(mut map) => {
            let cnt = map.entry(ip).or_insert(0);
            if *cnt >= MAX_CONNS_PER_IP {
                false
            } else {
                *cnt += 1;
                true
            }
        }
        Err(_) => false,
    };
    if !allowed {
        shared.active_conns.fetch_sub(1, Ordering::Relaxed);
        return None;
    }
    Some(ConnGuard {
        shared: Arc::clone(shared),
        ip,
    })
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

fn handshake_transcript(
    chain_id: &str,
    init_id: &Digest,
    resp_id: &Digest,
    nonce_a: &Digest,
    nonce_b: &Digest,
) -> Digest {
    domain_hash(
        b"MOTE:P2P_HS_AUTH:V2",
        &[
            chain_id.as_bytes(),
            init_id.as_bytes(),
            resp_id.as_bytes(),
            nonce_a.as_bytes(),
            nonce_b.as_bytes(),
        ],
    )
}

fn derive_session_mac_key(
    local_id: &Digest,
    remote_id: &Digest,
    nonce_a: &Digest,
    nonce_b: &Digest,
    init_sig: &PqSignature,
    resp_sig: &PqSignature,
) -> [u8; 32] {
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
    let mut enc_i = Encoder::new();
    enc_i.write_pq_signature(init_sig);
    let init_sig_hash = domain_hash(b"MOTE:HS_SIG:V2", &[&enc_i.finish()]);
    let mut enc_r = Encoder::new();
    enc_r.write_pq_signature(resp_sig);
    let resp_sig_hash = domain_hash(b"MOTE:HS_SIG:V2", &[&enc_r.finish()]);
    domain_hash(
        b"MOTE:P2P_MAC:V2",
        &[
            first_id.as_bytes(),
            second_id.as_bytes(),
            first_n.as_bytes(),
            second_n.as_bytes(),
            init_sig_hash.as_bytes(),
            resp_sig_hash.as_bytes(),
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

fn encode_init_handshake(
    chain_id: &str,
    peer_id: &Digest,
    pk: &PqPublicKey,
    nonce: &Digest,
) -> Vec<u8> {
    let mut enc = Encoder::new();
    enc.write_u8(HANDSHAKE_VERSION);
    enc.write_str(chain_id);
    enc.write_digest(peer_id);
    enc.write_pq_public_key(pk);
    enc.write_digest(nonce);
    enc.finish()
}

fn decode_init_handshake(bytes: &[u8]) -> Result<(String, Digest, PqPublicKey, Digest), NetworkError> {
    let mut dec = Decoder::new(bytes);
    let ver = dec.read_u8()?;
    if ver != HANDSHAKE_VERSION {
        return Err(NetworkError::HandshakeRejected(format!(
            "unsupported handshake version {ver}"
        )));
    }
    let chain_id = dec.read_str()?;
    let peer_id = dec.read_digest()?;
    let pk = dec.read_pq_public_key()?;
    let nonce = dec.read_digest()?;
    dec.ensure_finished()?;
    if pk.key_hash() != peer_id {
        return Err(NetworkError::HandshakeRejected(
            "claimed peer_id does not match PQ public key hash".to_string(),
        ));
    }
    Ok((chain_id, peer_id, pk, nonce))
}

fn encode_resp_handshake(
    chain_id: &str,
    peer_id: &Digest,
    pk: &PqPublicKey,
    nonce: &Digest,
    sig: &PqSignature,
) -> Vec<u8> {
    let mut enc = Encoder::new();
    enc.write_u8(HANDSHAKE_VERSION);
    enc.write_str(chain_id);
    enc.write_digest(peer_id);
    enc.write_pq_public_key(pk);
    enc.write_digest(nonce);
    enc.write_pq_signature(sig);
    enc.finish()
}

fn decode_resp_handshake(
    bytes: &[u8],
) -> Result<(String, Digest, PqPublicKey, Digest, PqSignature), NetworkError> {
    let mut dec = Decoder::new(bytes);
    let ver = dec.read_u8()?;
    if ver != HANDSHAKE_VERSION {
        return Err(NetworkError::HandshakeRejected(format!(
            "unsupported handshake version {ver}"
        )));
    }
    let chain_id = dec.read_str()?;
    let peer_id = dec.read_digest()?;
    let pk = dec.read_pq_public_key()?;
    let nonce = dec.read_digest()?;
    let sig = dec.read_pq_signature()?;
    dec.ensure_finished()?;
    if pk.key_hash() != peer_id {
        return Err(NetworkError::HandshakeRejected(
            "claimed peer_id does not match PQ public key hash".to_string(),
        ));
    }
    Ok((chain_id, peer_id, pk, nonce, sig))
}

fn encode_handshake_ack(sig: &PqSignature) -> Vec<u8> {
    let mut enc = Encoder::new();
    enc.write_u8(HANDSHAKE_VERSION);
    enc.write_pq_signature(sig);
    enc.finish()
}

fn decode_handshake_ack(bytes: &[u8]) -> Result<PqSignature, NetworkError> {
    let mut dec = Decoder::new(bytes);
    let ver = dec.read_u8()?;
    if ver != HANDSHAKE_VERSION {
        return Err(NetworkError::HandshakeRejected(format!(
            "unsupported handshake ack version {ver}"
        )));
    }
    let sig = dec.read_pq_signature()?;
    dec.ensure_finished()?;
    Ok(sig)
}

fn sign_with_identity(shared: &SharedState, msg: &Digest) -> Result<PqSignature, NetworkError> {
    shared
        .identity_signer
        .sign(msg)
        .map_err(|e| NetworkError::HandshakeRejected(format!("transport sign failed: {e}")))
}

fn perform_outbound_handshake(
    shared: &SharedState,
    stream: &mut TcpStream,
    expected_peer_id: Option<&str>,
) -> Result<(Digest, [u8; 32]), NetworkError> {
    let local_nonce = make_nonce(&shared.peer_id, 1);
    let init_bytes = encode_init_handshake(
        &shared.chain_id,
        &shared.peer_id,
        &shared.identity_pk,
        &local_nonce,
    );
    write_raw_frame(stream, CH_HANDSHAKE, &init_bytes)?;
    let (ch, payload) = read_raw_frame_capped(stream, MAX_HANDSHAKE_BYTES)?;
    if ch != CH_HANDSHAKE {
        return Err(NetworkError::HandshakeRejected("expected handshake response".to_string()));
    }
    let (remote_chain, remote_id, remote_pk, remote_nonce, resp_sig) =
        decode_resp_handshake(&payload)?;
    if remote_chain != shared.chain_id {
        return Err(NetworkError::HandshakeRejected(format!(
            "chain mismatch: {remote_chain} != {}",
            shared.chain_id
        )));
    }
    if let Some(allow) = &shared.allowed_peer_ids {
        if !allow.contains(&remote_id) {
            return Err(NetworkError::HandshakeRejected(
                "remote peer_id is not in allowed_peer_ids".to_string(),
            ));
        }
    }
    if let Some(pin) = expected_peer_id {
        if remote_id.to_hex() != pin.to_ascii_lowercase() {
            return Err(NetworkError::HandshakeRejected(
                "remote peer_id does not match pinned multiaddr /p2p/ id".to_string(),
            ));
        }
    }
    let transcript = handshake_transcript(
        &shared.chain_id,
        &shared.peer_id,
        &remote_id,
        &local_nonce,
        &remote_nonce,
    );
    remote_pk
        .verify(&transcript, &resp_sig)
        .map_err(|e| NetworkError::HandshakeRejected(format!("invalid remote PQ sig: {e}")))?;
    let init_sig = sign_with_identity(shared, &transcript)?;
    write_raw_frame(stream, CH_HANDSHAKE_ACK, &encode_handshake_ack(&init_sig))?;
    let mac_key = derive_session_mac_key(
        &shared.peer_id,
        &remote_id,
        &local_nonce,
        &remote_nonce,
        &init_sig,
        &resp_sig,
    );
    Ok((remote_id, mac_key))
}

fn perform_inbound_handshake(
    shared: &SharedState,
    stream: &mut TcpStream,
) -> Result<(Digest, [u8; 32]), NetworkError> {
    let (ch, payload) = read_raw_frame_capped(stream, MAX_HANDSHAKE_BYTES)?;
    if ch != CH_HANDSHAKE {
        return Err(NetworkError::HandshakeRejected("expected handshake".to_string()));
    }
    let (remote_chain, remote_id, remote_pk, remote_nonce) = decode_init_handshake(&payload)?;
    if remote_chain != shared.chain_id {
        return Err(NetworkError::HandshakeRejected(format!(
            "chain mismatch: {remote_chain} != {}",
            shared.chain_id
        )));
    }
    // Check allowlist BEFORE signing so unauthorized peers cannot burn one-time MSS leaves.
    if let Some(allow) = &shared.allowed_peer_ids {
        if !allow.contains(&remote_id) {
            return Err(NetworkError::HandshakeRejected(
                "remote peer_id is not in allowed_peer_ids".to_string(),
            ));
        }
    }
    let local_nonce = make_nonce(&shared.peer_id, 0);
    let transcript = handshake_transcript(
        &shared.chain_id,
        &remote_id,
        &shared.peer_id,
        &remote_nonce,
        &local_nonce,
    );
    let resp_sig = sign_with_identity(shared, &transcript)?;
    let out_hs = encode_resp_handshake(
        &shared.chain_id,
        &shared.peer_id,
        &shared.identity_pk,
        &local_nonce,
        &resp_sig,
    );
    write_raw_frame(stream, CH_HANDSHAKE, &out_hs)?;
    let (ack_ch, ack_payload) = read_raw_frame_capped(stream, MAX_HANDSHAKE_BYTES)?;
    if ack_ch != CH_HANDSHAKE_ACK {
        return Err(NetworkError::HandshakeRejected("expected handshake ack".to_string()));
    }
    let init_sig = decode_handshake_ack(&ack_payload)?;
    remote_pk
        .verify(&transcript, &init_sig)
        .map_err(|e| NetworkError::HandshakeRejected(format!("invalid initiator PQ sig: {e}")))?;
    let mac_key = derive_session_mac_key(
        &shared.peer_id,
        &remote_id,
        &local_nonce,
        &remote_nonce,
        &init_sig,
        &resp_sig,
    );
    Ok((remote_id, mac_key))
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
    expected_peer_id: Option<String>,
    _guard: ConnGuard,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    let hs_result = if is_outbound {
        perform_outbound_handshake(&shared, &mut stream, expected_peer_id.as_deref())
    } else {
        perform_inbound_handshake(&shared, &mut stream)
    };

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
    let sync_waiter = Arc::new(Mutex::new(None));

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
                sync_waiter: Arc::clone(&sync_waiter),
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
            Ok((CH_SYNC_RESP, payload)) => {
                if let Ok(mut w) = sync_waiter.lock() {
                    if let Some(tx) = w.take() {
                        let _ = tx.try_send(payload);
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
        if config.listen_addr.proto != TransportProto::Tcp {
            return Err(NetworkError::InvalidMultiaddr(format!(
                "TCP transport refuses '{}' (use /tcp/<port>; QUIC is not implemented)",
                config.listen_addr
            )));
        }
        let identity_signer: Arc<dyn TransportSigner> = match config.identity_signer {
            Some(s) => s,
            None => {
                let kp = match config.identity {
                    Some(kp) => kp,
                    None => PqKeypair::generate_random(TRANSPORT_MSS_HEIGHT).map_err(|e| {
                        NetworkError::HandshakeRejected(format!("transport keygen failed: {e}"))
                    })?,
                };
                Arc::new(EphemeralTransportSigner(Mutex::new(kp)))
            }
        };
        let identity_pk = identity_signer.public_key();
        let peer_id = identity_pk.key_hash();

        let listener = TcpListener::bind(config.listen_addr.bind_addr())
            .map_err(|e| NetworkError::Io(format!("bind {}: {e}", config.listen_addr.bind_addr())))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| NetworkError::Io(e.to_string()))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| NetworkError::Io(e.to_string()))?;
        let listen_multiaddr = Multiaddr::from_socket_addr(local_addr, TransportProto::Tcp);

        let (event_tx, event_rx) = mpsc::sync_channel(1024);
        let shared = Arc::new(SharedState {
            chain_id: config.chain_id.clone(),
            peer_id,
            identity_pk,
            identity_signer,
            peers: Mutex::new(BTreeMap::new()),
            seen: Mutex::new(SeenCache::new()),
            event_tx,
            sync_provider: Mutex::new(None),
            allowed_peer_ids: config.allowed_peer_ids,
            active_conns: AtomicUsize::new(0),
            conns_per_ip: Mutex::new(BTreeMap::new()),
            shutdown: AtomicBool::new(false),
        });

        let accept_shared = Arc::clone(&shared);
        let accept_handle = thread::spawn(move || {
            while !accept_shared.shutdown.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, addr)) => {
                        if let Some(guard) = try_acquire_conn(&accept_shared, addr.ip()) {
                            let s = Arc::clone(&accept_shared);
                            thread::spawn(move || {
                                handle_connection(s, stream, addr.to_string(), false, None, guard);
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

    /// Canonical TCP multiaddress of this node.
    pub fn listen_multiaddr(&self) -> &Multiaddr {
        &self.listen_multiaddr
    }

    /// Cryptographically bound peer identifier (`identity_pk.key_hash()`).
    pub fn peer_id(&self) -> Digest {
        self.shared.peer_id
    }

    /// Dials a peer by `/tcp/<port>` multiaddress and attaches it to the GossipSub mesh.
    pub fn dial(&self, addr: &Multiaddr) -> Result<(), NetworkError> {
        if addr.proto != TransportProto::Tcp {
            return Err(NetworkError::InvalidMultiaddr(format!(
                "TCP transport refuses '{}' (use /tcp/<port>)",
                addr
            )));
        }
        let targets = addr.resolve_socket_addrs()?;
        let mut last_err = None;
        for target in targets {
            match TcpStream::connect_timeout(&target, Duration::from_secs(2)) {
                Ok(stream) => {
                    let Some(guard) = try_acquire_conn(&self.shared, target.ip()) else {
                        return Err(NetworkError::InvalidFrame("max peer connections reached"));
                    };
                    let s = Arc::clone(&self.shared);
                    let label = addr.to_string();
                    let pin = addr.peer_id.clone();
                    thread::spawn(move || {
                        handle_connection(s, stream, label, true, pin, guard);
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

    /// Returns the number of currently active connection handler threads.
    pub fn active_connection_count(&self) -> usize {
        self.shared.active_conns.load(Ordering::Relaxed)
    }

    /// Lists currently connected peer identifiers.
    pub fn connected_peers(&self) -> Vec<Digest> {
        self.shared
            .peers
            .lock()
            .map(|g| g.keys().copied().collect())
            .unwrap_or_default()
    }

    /// Performs a direct `/mote/sync/v1` (v2) request-response handshake against `peer_addr`,
    /// returning `(SyncResponse, verify_time_ms)`.
    ///
    /// Authenticates the remote peer using PQ WOTS+/MSS handshake signatures and sequentially
    /// verifies every returned `BlockProof` against `genesis_hash`, exact `expected_prev`
    /// linkage, and `committee` before returning. Callers must additionally re-verify every
    /// transaction inside each block against local state before applying atomically.
    pub fn sync_from_peer<B: ProofBackend>(
        &self,
        peer_addr: &Multiaddr,
        genesis_hash: Digest,
        from_height: u64,
        expected_prev: Option<(u64, Digest, Digest)>,
        committee: &[CommitteeMember],
        backend: &B,
    ) -> Result<(SyncResponse, f64), NetworkError> {
        if peer_addr.proto != TransportProto::Tcp {
            return Err(NetworkError::InvalidMultiaddr(format!(
                "TCP transport refuses '{}' (use /tcp/<port>)",
                peer_addr
            )));
        }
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

        // PQ-authenticated 3-message handshake using this node's transport identity keypair.
        let local_nonce = make_nonce(&self.shared.peer_id, 42);
        let init_bytes = encode_init_handshake(
            &self.shared.chain_id,
            &self.shared.peer_id,
            &self.shared.identity_pk,
            &local_nonce,
        );
        write_raw_frame(&mut stream, CH_HANDSHAKE, &init_bytes)?;
        let (ch, hs_payload) = read_raw_frame_capped(&mut stream, MAX_HANDSHAKE_BYTES)?;
        if ch != CH_HANDSHAKE {
            return Err(NetworkError::HandshakeRejected("sync expected handshake".to_string()));
        }
        let (remote_chain, remote_id, remote_pk, remote_nonce, resp_sig) =
            decode_resp_handshake(&hs_payload)?;
        if remote_chain != self.shared.chain_id {
            return Err(NetworkError::HandshakeRejected(format!(
                "sync chain mismatch: {remote_chain}"
            )));
        }
        if let Some(allow) = &self.shared.allowed_peer_ids {
            if !allow.contains(&remote_id) {
                return Err(NetworkError::HandshakeRejected(
                    "sync remote peer_id is not in allowed_peer_ids".to_string(),
                ));
            }
        }
        if let Some(pin) = peer_addr.peer_id.as_deref() {
            if remote_id.to_hex() != pin.to_ascii_lowercase() {
                return Err(NetworkError::HandshakeRejected(
                    "sync peer_id does not match pinned /p2p/ id".to_string(),
                ));
            }
        }
        let transcript = handshake_transcript(
            &self.shared.chain_id,
            &self.shared.peer_id,
            &remote_id,
            &local_nonce,
            &remote_nonce,
        );
        remote_pk
            .verify(&transcript, &resp_sig)
            .map_err(|e| NetworkError::HandshakeRejected(format!("sync remote PQ sig invalid: {e}")))?;
        let init_sig = sign_with_identity(&self.shared, &transcript)?;
        write_raw_frame(&mut stream, CH_HANDSHAKE_ACK, &encode_handshake_ack(&init_sig))?;

        // Send v3 /mote/sync/v1 request.
        let req = SyncRequest {
            chain_id: self.shared.chain_id.clone(),
            genesis_hash,
            from_height,
        };
        write_raw_frame(&mut stream, CH_SYNC_REQ, &req.encode())?;

        // Read v3 /mote/sync/v1 response (skipping any interleaved CH_GOSSIP broadcasts).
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
        self.verify_sync_response(
            &resp_payload,
            genesis_hash,
            from_height,
            expected_prev,
            committee,
            backend,
        )
    }

    fn verify_sync_response<B: ProofBackend>(
        &self,
        resp_payload: &[u8],
        genesis_hash: Digest,
        from_height: u64,
        expected_prev: Option<(u64, Digest, Digest)>,
        committee: &[CommitteeMember],
        backend: &B,
    ) -> Result<(SyncResponse, f64), NetworkError> {
        let resp = SyncResponse::decode(resp_payload)?;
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

        let cid_hash = chain_id_hash(&self.shared.chain_id);
        let verify_start = Instant::now();
        let mut link = expected_prev;
        let mut next_h = from_height;
        for (bp, txs) in &resp.blocks {
            if bp.height != next_h {
                return Err(NetworkError::SyncVerificationFailed(format!(
                    "expected block height {next_h}, got {}",
                    bp.height
                )));
            }
            let prev_ref = link.as_ref().map(|(h, sr, ph)| (*h, sr, ph));
            verify_block_proof(bp, &cid_hash, &genesis_hash, prev_ref, committee, backend)
                .map_err(|e| NetworkError::SyncVerificationFailed(e.to_string()))?;
            if bp.block_txs != txs.len() as u64 {
                return Err(NetworkError::SyncVerificationFailed(
                    "block_txs does not match supplied transaction count".to_string(),
                ));
            }
            link = Some((bp.height, bp.state_root, bp.proof_hash()));
            next_h = next_h
                .checked_add(1)
                .ok_or_else(|| NetworkError::SyncVerificationFailed("height overflow".to_string()))?;
        }
        if let Some((last_bp, _)) = resp.blocks.last() {
            if last_bp.state_root != resp.state_root {
                return Err(NetworkError::SyncVerificationFailed(
                    "tip block state_root != response state_root".to_string(),
                ));
            }
            if last_bp.height.checked_add(1) != Some(resp.slot) {
                return Err(NetworkError::SyncVerificationFailed(
                    "tip block height + 1 != response slot".to_string(),
                ));
            }
        } else if from_height == 0 && (resp.slot != 0 || resp.epoch != 0 || resp.state_root != genesis_hash) {
            return Err(NetworkError::SyncVerificationFailed(
                "non-genesis sync response missing sequential blocks".to_string(),
            ));
        }
        let verify_ms = verify_start.elapsed().as_secs_f64() * 1000.0;

        Ok((resp, verify_ms))
    }

    /// Sends a `/mote/sync/v1` (v3) request over an already-authenticated peer connection
    /// (zero extra handshakes, zero extra MSS leaves consumed).
    pub fn sync_from_connected_peer<B: ProofBackend>(
        &self,
        genesis_hash: Digest,
        from_height: u64,
        expected_prev: Option<(u64, Digest, Digest)>,
        committee: &[CommitteeMember],
        backend: &B,
    ) -> Result<(SyncResponse, f64), NetworkError> {
        let target = self
            .shared
            .peers
            .lock()
            .ok()
            .and_then(|g| {
                g.values()
                    .next()
                    .map(|p| (Arc::clone(&p.writer), Arc::clone(&p.sync_waiter)))
            })
            .ok_or_else(|| NetworkError::Io("no connected peers for sync".to_string()))?;
        let (writer, waiter_slot) = target;
        let (tx, rx) = mpsc::sync_channel(1);
        {
            let mut slot = waiter_slot
                .lock()
                .map_err(|_| NetworkError::Io("sync waiter lock poisoned".to_string()))?;
            *slot = Some(tx);
        }
        let req = SyncRequest {
            chain_id: self.shared.chain_id.clone(),
            genesis_hash,
            from_height,
        };
        let send_res = writer
            .lock()
            .map_err(|_| NetworkError::Io("peer writer lock poisoned".to_string()))
            .and_then(|mut w| write_raw_frame(&mut w, CH_SYNC_REQ, &req.encode()));
        if let Err(e) = send_res {
            if let Ok(mut slot) = waiter_slot.lock() {
                let _ = slot.take();
            }
            return Err(e);
        }
        let payload = rx
            .recv_timeout(Duration::from_millis(500))
            .map_err(|_| {
                if let Ok(mut slot) = waiter_slot.lock() {
                    let _ = slot.take();
                }
                NetworkError::Timeout
            })?;
        self.verify_sync_response(
            &payload,
            genesis_hash,
            from_height,
            expected_prev,
            committee,
            backend,
        )
    }

    /// Signals all background accept/peer threads to shut down cleanly.
    pub fn shutdown(&self) {
        self.shared.shutdown.store(true, Ordering::Relaxed);
    }

    /// Convenience helper creating a local loopback `/ip4/127.0.0.1/tcp/<port>` multiaddr.
    pub fn loopback_multiaddr(port: u16) -> Multiaddr {
        Multiaddr {
            host: "127.0.0.1".to_string(),
            is_dns: false,
            port,
            proto: TransportProto::Tcp,
            peer_id: None,
        }
    }
}

impl TransportBackend for P2pNode {
    fn backend_name(&self) -> &'static str {
        "mote-p2p-pq-authed-plaintext-tcp-v2"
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
    use mote_kernel::hash::{Nullifier, OwnershipMode, StateObject, DEFAULT_CHAIN_ID};
    use mote_kernel::pq_sig::PqKeypair;
    use mote_kernel::predicate::{InvariantId, TokenState, TransitionPayload};
    use mote_kernel::verifier::VotePhase;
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
            identity: Some(PqKeypair::from_seed([0xA1u8; 32], 4).unwrap()),
            listen_addr: P2pNode::loopback_multiaddr(0),
            bootnodes: vec![],
            discovery_udp_port: None,
            identity_signer: None,
            allowed_peer_ids: None,
        };
        let (node_a, _rx_a) = P2pNode::start(cfg_a).unwrap();

        let cfg_b = P2pConfig {
            chain_id: "mote-testnet-0".to_string(),
            identity: Some(PqKeypair::from_seed([0xB2u8; 32], 4).unwrap()),
            listen_addr: P2pNode::loopback_multiaddr(0),
            bootnodes: vec![node_a.listen_multiaddr().clone()],
            discovery_udp_port: None,
            identity_signer: None,
            allowed_peer_ids: None,
        };
        let (node_b, rx_b) = P2pNode::start(cfg_b).unwrap();

        let cfg_c = P2pConfig {
            chain_id: "mote-testnet-0".to_string(),
            identity: Some(PqKeypair::from_seed([0xC3u8; 32], 4).unwrap()),
            listen_addr: P2pNode::loopback_multiaddr(0),
            bootnodes: vec![node_b.listen_multiaddr().clone()],
            discovery_udp_port: None,
            identity_signer: None,
            allowed_peer_ids: None,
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
        let val_kp = PqKeypair::from_seed([0x41u8; 32], 4).unwrap();
        let val_id = domain_hash(b"VAL", &[b"folder-1"]);
        let validators = vec![ValidatorEntry {
            id: val_id,
            public_key: val_kp.public_key(),
            weight: compute_weight(5_000_000, 100_000, DEFAULT_KAPPA),
        }];

        let mut user_kp = PqKeypair::from_seed([0x42u8; 32], 3).unwrap();
        let prior = TokenState {
            balance_a: 1_000,
            balance_b: 200,
            total_supply: 1_200,
        };
        let next = TokenState {
            balance_a: 750,
            balance_b: 350,
            total_supply: 1_100,
        };
        let obj = StateObject {
            id: domain_hash(b"TOK", &[b"0"]),
            owner: user_kp.key_hash(),
            counterparty: None,
            invariant_id: InvariantId::TokenConservation.as_u32(),
            ownership: OwnershipMode::Owned,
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
        let cid_hash = chain_id_hash(DEFAULT_CHAIN_ID);
        let sign_msg = mote_kernel::verifier::TransitionProof::sign_message(
            &cid_hash,
            InvariantId::TokenConservation,
            OwnershipMode::Owned,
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
            TransitionPayload::Token {
                prior,
                next,
                fee_burned: 100,
            },
            OwnershipMode::Owned,
            100,
            &user_kp.public_key(),
            &sig,
        )
        .unwrap();

        let val_kp_cell = std::cell::RefCell::new(val_kp);
        let block = fold_block(
            genesis_root,
            None,
            &mut store,
            std::slice::from_ref(&tx),
            &validators,
            &backend,
            |prop_msg| Ok((val_id, val_kp_cell.borrow_mut().sign(&prop_msg).unwrap())),
            |h, v, bh, sr| {
                let m = FolderVote::sign_message(&cid_hash, h, v, VotePhase::Commit, &bh, &sr);
                vec![FolderVote {
                    chain_id_hash: cid_hash,
                    folder_id: val_id,
                    block_height: h,
                    view: v,
                    phase: VotePhase::Commit,
                    block_hash: bh,
                    state_root: sr,
                    signature: val_kp_cell.borrow_mut().sign(&m).unwrap(),
                }]
            },
        )
        .unwrap();

        let (folder, _rx_f) = P2pNode::start(P2pConfig {
            chain_id: DEFAULT_CHAIN_ID.to_string(),
            identity: Some(PqKeypair::from_seed([0xD4u8; 32], 4).unwrap()),
            listen_addr: P2pNode::loopback_multiaddr(0),
            bootnodes: vec![],
            discovery_udp_port: None,
            identity_signer: None,
            allowed_peer_ids: None,
        })
        .unwrap();
        folder.set_sync_provider(Arc::new(StaticSyncProvider {
            resp: SyncResponse {
                chain_id: DEFAULT_CHAIN_ID.to_string(),
                genesis_root,
                slot: 1,
                epoch: 0,
                state_root: block.state_root,
                blocks: vec![(block.clone(), vec![tx])],
                peer_count: 1,
                finality_ms: 12,
            },
        }));

        let (light, _rx_l) = P2pNode::start(P2pConfig {
            chain_id: DEFAULT_CHAIN_ID.to_string(),
            identity: Some(PqKeypair::from_seed([0xE5u8; 32], 4).unwrap()),
            listen_addr: P2pNode::loopback_multiaddr(0),
            bootnodes: vec![],
            discovery_udp_port: None,
            identity_signer: None,
            allowed_peer_ids: None,
        })
        .unwrap();

        let (resp, verify_ms) = light
            .sync_from_peer(
                folder.listen_multiaddr(),
                genesis_root,
                0,
                None,
                &validators,
                &backend,
            )
            .unwrap();
        assert_eq!(resp.slot, 1);
        assert_eq!(resp.state_root, block.state_root);
        assert_eq!(resp.blocks.len(), 1);
        assert!(verify_ms < 1000.0);

        // Wrong genesis hash must be rejected!
        let bad_gen = domain_hash(b"BAD", &[b"genesis"]);
        assert!(light
            .sync_from_peer(
                folder.listen_multiaddr(),
                bad_gen,
                0,
                None,
                &validators,
                &backend
            )
            .is_err());
        // Wrong committee must be rejected!
        assert!(light
            .sync_from_peer(
                folder.listen_multiaddr(),
                genesis_root,
                0,
                None,
                &[],
                &backend
            )
            .is_err());
        // Wrong expected_prev height/parent must be rejected!
        assert!(light
            .sync_from_peer(
                folder.listen_multiaddr(),
                genesis_root,
                0,
                Some((0, domain_hash(b"WRONG", &[b"p"]), Digest::ZERO)),
                &validators,
                &backend
            )
            .is_err());
        // Wrong pinned /p2p/ id must be rejected!
        let mut wrong_pin = folder.listen_multiaddr().clone();
        wrong_pin.peer_id = Some(domain_hash(b"WRONG", &[b"pin"]).to_hex());
        assert!(light
            .sync_from_peer(&wrong_pin, genesis_root, 0, None, &validators, &backend)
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

    #[test]
    fn quic_v1_label_is_rejected_by_tcp_transport() {
        let quic_addr = Multiaddr::parse("/ip4/127.0.0.1/udp/0/quic-v1").unwrap();
        let res = P2pNode::start(P2pConfig {
            chain_id: "mote-testnet-0".to_string(),
            identity: Some(PqKeypair::from_seed([0xF1u8; 32], 3).unwrap()),
            listen_addr: quic_addr,
            bootnodes: vec![],
            discovery_udp_port: None,
            identity_signer: None,
            allowed_peer_ids: None,
        });
        assert!(
            res.is_err(),
            "TCP transport must refuse /udp/.../quic-v1 multiaddr label"
        );
    }

    #[test]
    fn spoofed_peer_id_handshake_is_rejected() {
        let (server, _rx) = P2pNode::start(P2pConfig {
            chain_id: "mote-testnet-0".to_string(),
            identity: Some(PqKeypair::from_seed([0xF2u8; 32], 4).unwrap()),
            listen_addr: Multiaddr::parse("/ip4/127.0.0.1/tcp/0").unwrap(),
            bootnodes: vec![],
            discovery_udp_port: None,
            identity_signer: None,
            allowed_peer_ids: None,
        })
        .unwrap();

        // 1. Mismatched peer_id vs PQ public key must be rejected immediately.
        let mut stream = TcpStream::connect(server.local_addr()).unwrap();
        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
        let attacker_kp = PqKeypair::from_seed([0x99u8; 32], 3).unwrap();
        let spoof_id = domain_hash(b"SPOOF", &[b"attacker"]);
        let nonce = domain_hash(b"NONCE", &[b"1"]);
        let hs = encode_init_handshake(
            "mote-testnet-0",
            &spoof_id,
            &attacker_kp.public_key(),
            &nonce,
        );
        let _ = write_raw_frame(&mut stream, CH_HANDSHAKE, &hs);
        thread::sleep(Duration::from_millis(120));
        assert_eq!(server.peer_count(), 0);

        // 2. Valid key_hash but forged ack signature must be rejected.
        let mut stream2 = TcpStream::connect(server.local_addr()).unwrap();
        let _ = stream2.set_read_timeout(Some(Duration::from_millis(500)));
        let mut atk2 = PqKeypair::from_seed([0x98u8; 32], 3).unwrap();
        let atk2_pk = atk2.public_key();
        let atk2_id = atk2_pk.key_hash();
        let hs2 = encode_init_handshake("mote-testnet-0", &atk2_id, &atk2_pk, &nonce);
        write_raw_frame(&mut stream2, CH_HANDSHAKE, &hs2).unwrap();
        let (ch, resp_bytes) = read_raw_frame_capped(&mut stream2, MAX_HANDSHAKE_BYTES).unwrap();
        assert_eq!(ch, CH_HANDSHAKE);
        assert!(decode_resp_handshake(&resp_bytes).is_ok());
        let bad_sig = atk2.sign(&domain_hash(b"WRONG", &[b"msg"])).unwrap();
        let _ = write_raw_frame(&mut stream2, CH_HANDSHAKE_ACK, &encode_handshake_ack(&bad_sig));
        thread::sleep(Duration::from_millis(120));
        assert_eq!(
            server.peer_count(),
            0,
            "server must reject invalid handshake ACK PQ signature"
        );
        server.shutdown();
    }

    #[test]
    fn item7_validator_rejects_unknown_peer_keys() {
        let kp_val = PqKeypair::from_seed([0x71u8; 32], 4).unwrap();
        let kp_peer = PqKeypair::from_seed([0x72u8; 32], 4).unwrap();
        let kp_stranger = PqKeypair::from_seed([0x73u8; 32], 4).unwrap();

        let id_val = kp_val.key_hash();
        let id_peer = kp_peer.key_hash();

        let mut val_allow = BTreeSet::new();
        val_allow.insert(id_peer);

        let (val, _rx_v) = P2pNode::start(P2pConfig {
            chain_id: DEFAULT_CHAIN_ID.to_string(),
            identity: Some(kp_val),
            listen_addr: P2pNode::loopback_multiaddr(0),
            bootnodes: vec![],
            discovery_udp_port: None,
            identity_signer: None,
            allowed_peer_ids: Some(val_allow),
        })
        .unwrap();

        let (stranger, _rx_s) = P2pNode::start(P2pConfig {
            chain_id: DEFAULT_CHAIN_ID.to_string(),
            identity: Some(kp_stranger),
            listen_addr: P2pNode::loopback_multiaddr(0),
            bootnodes: vec![],
            discovery_udp_port: None,
            identity_signer: None,
            allowed_peer_ids: None,
        })
        .unwrap();

        // Stranger tries inbound handshake into validator -> must be rejected!
        let _ = stranger.dial(val.listen_multiaddr());
        thread::sleep(Duration::from_millis(200));
        assert_eq!(
            val.peer_count(),
            0,
            "validator accepted inbound connection from unknown peer key!"
        );

        // Validator tries outbound dial to stranger -> must also be rejected!
        let _ = val.dial(stranger.listen_multiaddr());
        thread::sleep(Duration::from_millis(200));
        assert_eq!(
            val.peer_count(),
            0,
            "validator completed outbound handshake with unknown peer key!"
        );

        // Known peer IS allowed!
        let mut peer_allow = BTreeSet::new();
        peer_allow.insert(id_val);
        let (peer, _rx_p) = P2pNode::start(P2pConfig {
            chain_id: DEFAULT_CHAIN_ID.to_string(),
            identity: Some(kp_peer),
            listen_addr: P2pNode::loopback_multiaddr(0),
            bootnodes: vec![val.listen_multiaddr().clone()],
            discovery_udp_port: None,
            identity_signer: None,
            allowed_peer_ids: Some(peer_allow),
        })
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while (val.peer_count() < 1 || peer.peer_count() < 1) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(val.peer_count(), 1, "validator must accept allowlisted peer");
        assert_eq!(peer.peer_count(), 1, "peer must accept allowlisted validator");

        // Stranger trying sync_from_peer must be rejected!
        let sync_res = stranger.sync_from_peer(
            val.listen_multiaddr(),
            Digest::ZERO,
            0,
            None,
            &[],
            &HashStarkBackend,
        );
        assert!(sync_res.is_err(), "validator must reject sync from unknown peer key");

        val.shutdown();
        peer.shutdown();
        stranger.shutdown();
    }

    #[test]
    fn per_ip_conn_limit_blocks_single_ip_flood() {
        let (server, _rx) = P2pNode::start(P2pConfig {
            chain_id: "mote-testnet-0".to_string(),
            identity: Some(PqKeypair::from_seed([0xF3u8; 32], 4).unwrap()),
            listen_addr: Multiaddr::parse("/ip4/127.0.0.1/tcp/0").unwrap(),
            bootnodes: vec![],
            discovery_udp_port: None,
            identity_signer: None,
            allowed_peer_ids: None,
        })
        .unwrap();
        let addr = server.local_addr();
        let mut conns = Vec::new();
        for _ in 0..24 {
            if let Ok(s) = TcpStream::connect(addr) {
                conns.push(s);
            }
        }
        thread::sleep(Duration::from_millis(120));
        assert!(
            server.active_connection_count() <= 16,
            "single IP must be capped at 16 concurrent P2P connections, got {}",
            server.active_connection_count()
        );
        drop(conns);
        server.shutdown();
    }

    #[test]
    fn fuzz_wire_decoders_never_panic() {
        use crate::messages::{BlockMessage, VoteMessage};
        let mut state: u64 = 0x517C_C1B7_2722_0A95;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut buf = Vec::new();
        for i in 0..2000usize {
            let len = (next_u64() as usize) % 256;
            buf.clear();
            if i % 4 == 0 && len > 0 {
                buf.push(HANDSHAKE_VERSION);
            }
            if i % 5 == 0 && len > 0 {
                buf.push(3);
            }
            while buf.len() < len {
                buf.extend_from_slice(&next_u64().to_le_bytes());
            }
            buf.truncate(len);
            let _ = GossipFrame::decode(&buf);
            let _ = BlockMessage::decode(&buf);
            let _ = VoteMessage::decode(&buf);
            let _ = SyncRequest::decode(&buf);
            let _ = SyncResponse::decode(&buf);
            let _ = decode_init_handshake(&buf);
            let _ = decode_resp_handshake(&buf);
            let _ = decode_handshake_ack(&buf);
        }
    }
}
