//! Bounded v0.3 wire framing and allowlisted TCP message exchange.
//!
//! # Security Disclaimer
//! This prototype transport runs over **unencrypted TCP** for local multi-node testing:
//! - Handshake exchanges fresh 32-byte per-connection challenge nonces signed by both peers
//!   (`chain_id_hash || pk || peer_nonce`) to defeat `HELLO` replay.
//! - Post-handshake frames carry a `blake3_keyed_hash` MAC derived from the mutually exchanged
//!   nonces and public keys (handshake frames carry an unkeyed BLAKE3 integrity checksum).
//! - Traffic is **not encrypted** — production requires Noise/TLS 1.3 over QUIC.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

use mote_kernel::hash::{blake3_keyed_hash, ct_eq, domain_hash, Digest};
use mote_kernel::slh_dsa::{verify_slh, SlhKeypair, SlhPublicKey, SlhSignature};

/// Current wire protocol version byte.
pub const WIRE_VERSION: u8 = 3;
/// Maximum allowed frame payload size (`256 KiB`).
pub const MAX_FRAME_BYTES: usize = 256 * 1024;

/// Errors returned by wire framing or allowlisted handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetError {
    /// I/O error on socket.
    Io(String),
    /// Frame exceeded [`MAX_FRAME_BYTES`] or was truncated.
    InvalidFrame(&'static str),
    /// Wire version byte mismatch.
    BadVersion(u8),
    /// Peer public key is not on the configured validator/peer allowlist.
    UnauthorizedPeer(Digest),
    /// Handshake authentication or challenge-nonce verification failed.
    BadHandshake,
    /// OS entropy source unavailable for connection nonce.
    EntropyUnavailable(String),
}

impl core::fmt::Display for NetError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(s) => write!(f, "network I/O: {s}"),
            Self::InvalidFrame(s) => write!(f, "invalid frame: {s}"),
            Self::BadVersion(v) => write!(f, "unsupported wire version {v}"),
            Self::UnauthorizedPeer(id) => write!(f, "peer not on allowlist: {id}"),
            Self::BadHandshake => write!(f, "handshake authentication failed"),
            Self::EntropyUnavailable(s) => write!(f, "CSPRNG unavailable: {s}"),
        }
    }
}

impl std::error::Error for NetError {}

fn random_nonce_32() -> Result<[u8; 32], NetError> {
    let mut f = std::fs::File::open("/dev/urandom")
        .map_err(|e| NetError::EntropyUnavailable(e.to_string()))?;
    let mut out = [0u8; 32];
    f.read_exact(&mut out)
        .map_err(|e| NetError::EntropyUnavailable(e.to_string()))?;
    Ok(out)
}

fn frame_trailer(header: &[u8; 5], payload: &[u8], session_key: Option<&[u8; 32]>) -> Digest {
    match session_key {
        Some(key) => {
            let mut buf = Vec::with_capacity(5 + payload.len());
            buf.extend_from_slice(header);
            buf.extend_from_slice(payload);
            blake3_keyed_hash(key, &buf)
        }
        None => domain_hash(b"MOTE:V3:FRAME_CHECKSUM", &[header, payload]),
    }
}

/// Writes a versioned, length-prefixed frame with an unkeyed integrity checksum (handshake).
pub fn write_frame(stream: &mut impl Write, payload: &[u8]) -> Result<(), NetError> {
    write_frame_inner(stream, payload, None)
}

/// Reads a versioned frame verifying its unkeyed integrity checksum (handshake).
pub fn read_frame(stream: &mut impl Read) -> Result<Vec<u8>, NetError> {
    read_frame_inner(stream, None)
}

/// Writes a versioned frame authenticated with a per-session `blake3_keyed_hash` MAC.
pub fn write_mac_frame(
    stream: &mut impl Write,
    session_key: &[u8; 32],
    payload: &[u8],
) -> Result<(), NetError> {
    write_frame_inner(stream, payload, Some(session_key))
}

/// Reads a versioned frame verifying its per-session `blake3_keyed_hash` MAC.
pub fn read_mac_frame(stream: &mut impl Read, session_key: &[u8; 32]) -> Result<Vec<u8>, NetError> {
    read_frame_inner(stream, Some(session_key))
}

fn write_frame_inner(
    stream: &mut impl Write,
    payload: &[u8],
    session_key: Option<&[u8; 32]>,
) -> Result<(), NetError> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(NetError::InvalidFrame("payload exceeds MAX_FRAME_BYTES"));
    }
    let mut header = [0u8; 5];
    header[0] = WIRE_VERSION;
    header[1..5].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    let tag = frame_trailer(&header, payload, session_key);
    stream.write_all(&header).map_err(|e| NetError::Io(e.to_string()))?;
    stream.write_all(payload).map_err(|e| NetError::Io(e.to_string()))?;
    stream.write_all(tag.as_bytes()).map_err(|e| NetError::Io(e.to_string()))?;
    stream.flush().map_err(|e| NetError::Io(e.to_string()))?;
    Ok(())
}

fn read_frame_inner(
    stream: &mut impl Read,
    session_key: Option<&[u8; 32]>,
) -> Result<Vec<u8>, NetError> {
    let mut header = [0u8; 5];
    stream.read_exact(&mut header).map_err(|e| NetError::Io(e.to_string()))?;
    if header[0] != WIRE_VERSION {
        return Err(NetError::BadVersion(header[0]));
    }
    let mut lb = [0u8; 4];
    lb.copy_from_slice(&header[1..5]);
    let len = u32::from_le_bytes(lb) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(NetError::InvalidFrame("incoming frame too large"));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).map_err(|e| NetError::Io(e.to_string()))?;
    let mut tag = [0u8; 32];
    stream.read_exact(&mut tag).map_err(|e| NetError::Io(e.to_string()))?;
    let expected = frame_trailer(&header, &payload, session_key);
    if !ct_eq(&tag, expected.as_bytes()) {
        return Err(NetError::InvalidFrame("frame integrity/MAC tag mismatch"));
    }
    Ok(payload)
}

fn handshake_msg(chain_id_hash: &Digest, pk: &SlhPublicKey, peer_nonce: &[u8; 32]) -> Digest {
    domain_hash(
        b"MOTE:V3:HELLO",
        &[chain_id_hash.as_bytes(), &pk.to_bytes(), peer_nonce],
    )
}

fn derive_session_key(
    chain_id_hash: &Digest,
    pk_a: &SlhPublicKey,
    nonce_a: &[u8; 32],
    pk_b: &SlhPublicKey,
    nonce_b: &[u8; 32],
) -> [u8; 32] {
    let (p1, n1, p2, n2) = if pk_a.to_bytes() <= pk_b.to_bytes() {
        (pk_a.to_bytes(), nonce_a, pk_b.to_bytes(), nonce_b)
    } else {
        (pk_b.to_bytes(), nonce_b, pk_a.to_bytes(), nonce_a)
    };
    domain_hash(
        b"MOTE:V3:SESSION_KEY",
        &[chain_id_hash.as_bytes(), &p1, n1, &p2, n2],
    )
    .0
}

fn send_signed_hello(
    stream: &mut TcpStream,
    chain_id_hash: &Digest,
    local: &SlhKeypair,
    peer_nonce: &[u8; 32],
) -> Result<(), NetError> {
    let pk = local.public_key();
    let msg = handshake_msg(chain_id_hash, &pk, peer_nonce);
    let sig = local.sign(msg.as_bytes());
    let mut buf = Vec::with_capacity(32 + SlhSignature::BYTE_LEN);
    buf.extend_from_slice(&pk.to_bytes());
    buf.extend_from_slice(&sig.to_bytes());
    write_frame(stream, &buf)
}

fn recv_signed_hello(
    stream: &mut TcpStream,
    chain_id_hash: &Digest,
    expected_nonce: &[u8; 32],
    allowlist: Option<&BTreeSet<Digest>>,
) -> Result<SlhPublicKey, NetError> {
    let raw = read_frame(stream)?;
    if raw.len() != 32 + SlhSignature::BYTE_LEN {
        return Err(NetError::BadHandshake);
    }
    let pk = SlhPublicKey::from_bytes(&raw[..32]).map_err(|_| NetError::BadHandshake)?;
    let id = pk.key_hash();
    if let Some(allowed) = allowlist {
        if !allowed.contains(&id) {
            return Err(NetError::UnauthorizedPeer(id));
        }
    }
    let sig = SlhSignature::from_bytes(&raw[32..]).map_err(|_| NetError::BadHandshake)?;
    let msg = handshake_msg(chain_id_hash, &pk, expected_nonce);
    verify_slh(&pk, msg.as_bytes(), &sig).map_err(|_| NetError::BadHandshake)?;
    Ok(pk)
}

/// Authenticated peer connection carrying a derived per-session MAC key.
pub struct AuthenticatedConn {
    /// Underlying TCP stream.
    pub stream: TcpStream,
    /// Verified remote peer key hash.
    pub peer_id: Digest,
    /// Per-session BLAKE3 MAC key derived from exchanged nonces + public keys.
    pub session_key: [u8; 32],
}

/// Performs a challenge-response handshake verifying the remote peer against `allowlist`.
/// Returns an [`AuthenticatedConn`] for MAC-authenticated framing.
pub fn dial_authenticated(
    addr: &str,
    chain_id_hash: &Digest,
    local: &SlhKeypair,
    allowlist: Option<&BTreeSet<Digest>>,
) -> Result<AuthenticatedConn, NetError> {
    let mut stream = TcpStream::connect(addr).map_err(|e| NetError::Io(e.to_string()))?;
    stream.set_read_timeout(Some(Duration::from_secs(3))).ok();

    let client_nonce = random_nonce_32()?;
    write_frame(&mut stream, &client_nonce)?;
    let srv_nonce_raw = read_frame(&mut stream)?;
    if srv_nonce_raw.len() != 32 {
        return Err(NetError::BadHandshake);
    }
    let mut server_nonce = [0u8; 32];
    server_nonce.copy_from_slice(&srv_nonce_raw);

    send_signed_hello(&mut stream, chain_id_hash, local, &server_nonce)?;
    let remote_pk = recv_signed_hello(&mut stream, chain_id_hash, &client_nonce, allowlist)?;
    let session_key = derive_session_key(
        chain_id_hash,
        &local.public_key(),
        &client_nonce,
        &remote_pk,
        &server_nonce,
    );
    Ok(AuthenticatedConn {
        stream,
        peer_id: remote_pk.key_hash(),
        session_key,
    })
}

/// Accepts an incoming connection with fresh challenge nonce, verifies the peer against
/// `allowlist` **before** signing a reply, and derives the per-session MAC key.
pub fn accept_authenticated(
    listener: &TcpListener,
    chain_id_hash: &Digest,
    local: &SlhKeypair,
    allowlist: Option<&BTreeSet<Digest>>,
) -> Result<AuthenticatedConn, NetError> {
    let (mut stream, _) = listener.accept().map_err(|e| NetError::Io(e.to_string()))?;
    stream.set_read_timeout(Some(Duration::from_secs(3))).ok();

    let cli_nonce_raw = read_frame(&mut stream)?;
    if cli_nonce_raw.len() != 32 {
        return Err(NetError::BadHandshake);
    }
    let mut client_nonce = [0u8; 32];
    client_nonce.copy_from_slice(&cli_nonce_raw);

    let server_nonce = random_nonce_32()?;
    write_frame(&mut stream, &server_nonce)?;

    let remote_pk = recv_signed_hello(&mut stream, chain_id_hash, &server_nonce, allowlist)?;
    send_signed_hello(&mut stream, chain_id_hash, local, &client_nonce)?;
    let session_key = derive_session_key(
        chain_id_hash,
        &remote_pk,
        &client_nonce,
        &local.public_key(),
        &server_nonce,
    );
    Ok(AuthenticatedConn {
        stream,
        peer_id: remote_pk.key_hash(),
        session_key,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use mote_kernel::hash::chain_id_hash;

    #[test]
    fn challenge_nonce_blocks_replay_and_mac_frames_verify() {
        let cid = chain_id_hash("mote-v0.3-devnet");
        let server_kp = SlhKeypair::from_seed([1u8; 32]);
        let known_kp = SlhKeypair::from_seed([2u8; 32]);
        let stranger_kp = SlhKeypair::from_seed([3u8; 32]);

        let mut allow = BTreeSet::new();
        allow.insert(server_kp.key_hash());
        allow.insert(known_kp.key_hash());

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let allow_srv = allow.clone();
        let srv_kp = server_kp.clone();
        let stale_nonce = [0x99u8; 32];
        let replay_hello = {
            let pk = known_kp.public_key();
            let msg = handshake_msg(&cid, &pk, &stale_nonce);
            let sig = known_kp.sign(msg.as_bytes());
            let mut b = Vec::new();
            b.extend_from_slice(&pk.to_bytes());
            b.extend_from_slice(&sig.to_bytes());
            b
        };

        let handle = std::thread::spawn(move || {
            let mut conn = accept_authenticated(&listener, &cid, &srv_kp, Some(&allow_srv)).unwrap();
            let msg = read_mac_frame(&mut conn.stream, &conn.session_key).unwrap();
            assert_eq!(msg, b"ping-v0.3");
            write_mac_frame(&mut conn.stream, &conn.session_key, b"pong-v0.3").unwrap();
            let stranger_err = accept_authenticated(&listener, &cid, &srv_kp, Some(&allow_srv)).is_err();
            let replay_err = accept_authenticated(&listener, &cid, &srv_kp, Some(&allow_srv)).is_err();
            (conn.peer_id, stranger_err, replay_err)
        });

        let mut cli = dial_authenticated(&addr, &cid, &known_kp, Some(&allow)).unwrap();
        assert_eq!(cli.peer_id, server_kp.key_hash());
        write_mac_frame(&mut cli.stream, &cli.session_key, b"ping-v0.3").unwrap();
        assert_eq!(read_mac_frame(&mut cli.stream, &cli.session_key).unwrap(), b"pong-v0.3");
        // Wrong MAC key rejected.
        assert!(read_frame_inner(&mut std::io::Cursor::new({
            let mut buf = Vec::new();
            write_mac_frame(&mut buf, &cli.session_key, b"secret").unwrap();
            buf
        }), Some(&[0u8; 32])).is_err());

        // Stranger rejected before reply.
        assert!(dial_authenticated(&addr, &cid, &stranger_kp, None).is_err());

        // Captured HELLO frame signed over an old nonce fails challenge verification.
        let mut replay_stream = TcpStream::connect(&addr).unwrap();
        write_frame(&mut replay_stream, &[0x11u8; 32]).unwrap();
        let _srv_nonce = read_frame(&mut replay_stream).unwrap();
        write_frame(&mut replay_stream, &replay_hello).unwrap();
        assert!(read_frame(&mut replay_stream).is_err());

        let (seen_id, stranger_err, replay_err) = handle.join().unwrap();
        assert_eq!(seen_id, known_kp.key_hash());
        assert!(stranger_err);
        assert!(replay_err);
    }
}
