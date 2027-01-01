//! Bounded v0.3 wire framing and allowlisted TCP message exchange.
//!
//! # Security Disclaimer
//! This prototype transport uses BLAKE3-MAC-authenticated framing over **unencrypted TCP**
//! for local multi-node testing. Production requires an encrypted, mutually authenticated
//! transport (Noise/TLS 1.3 over QUIC) with DoS protection and peer reputation.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

use mote_kernel::hash::{ct_eq, domain_hash, Digest};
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
    /// Handshake signature verification failed.
    BadHandshake,
}

impl core::fmt::Display for NetError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(s) => write!(f, "network I/O: {s}"),
            Self::InvalidFrame(s) => write!(f, "invalid frame: {s}"),
            Self::BadVersion(v) => write!(f, "unsupported wire version {v}"),
            Self::UnauthorizedPeer(id) => write!(f, "peer not on allowlist: {id}"),
            Self::BadHandshake => write!(f, "handshake authentication failed"),
        }
    }
}

impl std::error::Error for NetError {}

/// Writes a versioned, length-prefixed, BLAKE3-integrity-checked frame.
pub fn write_frame(stream: &mut impl Write, payload: &[u8]) -> Result<(), NetError> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(NetError::InvalidFrame("payload exceeds MAX_FRAME_BYTES"));
    }
    let mut header = [0u8; 5];
    header[0] = WIRE_VERSION;
    header[1..5].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    let tag = domain_hash(b"MOTE:V3:FRAME", &[&header, payload]);
    stream.write_all(&header).map_err(|e| NetError::Io(e.to_string()))?;
    stream.write_all(payload).map_err(|e| NetError::Io(e.to_string()))?;
    stream.write_all(tag.as_bytes()).map_err(|e| NetError::Io(e.to_string()))?;
    stream.flush().map_err(|e| NetError::Io(e.to_string()))?;
    Ok(())
}

/// Reads and verifies a single versioned frame.
pub fn read_frame(stream: &mut impl Read) -> Result<Vec<u8>, NetError> {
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
    let expected = domain_hash(b"MOTE:V3:FRAME", &[&header, &payload]);
    if !ct_eq(&tag, expected.as_bytes()) {
        return Err(NetError::InvalidFrame("frame integrity tag mismatch"));
    }
    Ok(payload)
}

fn handshake_msg(chain_id_hash: &Digest, pk: &SlhPublicKey) -> Digest {
    domain_hash(b"MOTE:V3:HELLO", &[chain_id_hash.as_bytes(), &pk.to_bytes()])
}

/// Performs an authenticated client handshake verifying the remote peer's key against `allowlist`.
pub fn dial_authenticated(
    addr: &str,
    chain_id_hash: &Digest,
    local: &SlhKeypair,
    allowlist: Option<&BTreeSet<Digest>>,
) -> Result<(TcpStream, Digest), NetError> {
    let mut stream = TcpStream::connect(addr).map_err(|e| NetError::Io(e.to_string()))?;
    stream.set_read_timeout(Some(Duration::from_secs(3))).ok();
    send_hello(&mut stream, chain_id_hash, local)?;
    let remote_id = recv_and_verify_hello(&mut stream, chain_id_hash, allowlist)?;
    Ok((stream, remote_id))
}

/// Accepts an incoming connection, verifies the peer against `allowlist` **before** replying,
/// and sends the local signed hello.
pub fn accept_authenticated(
    listener: &TcpListener,
    chain_id_hash: &Digest,
    local: &SlhKeypair,
    allowlist: Option<&BTreeSet<Digest>>,
) -> Result<(TcpStream, Digest), NetError> {
    let (mut stream, _) = listener.accept().map_err(|e| NetError::Io(e.to_string()))?;
    stream.set_read_timeout(Some(Duration::from_secs(3))).ok();
    let remote_id = recv_and_verify_hello(&mut stream, chain_id_hash, allowlist)?;
    send_hello(&mut stream, chain_id_hash, local)?;
    Ok((stream, remote_id))
}

fn send_hello(stream: &mut TcpStream, chain_id_hash: &Digest, local: &SlhKeypair) -> Result<(), NetError> {
    let pk = local.public_key();
    let msg = handshake_msg(chain_id_hash, &pk);
    let sig = local.sign(msg.as_bytes());
    let mut buf = Vec::with_capacity(32 + SlhSignature::BYTE_LEN);
    buf.extend_from_slice(&pk.to_bytes());
    buf.extend_from_slice(&sig.to_bytes());
    write_frame(stream, &buf)
}

fn recv_and_verify_hello(
    stream: &mut TcpStream,
    chain_id_hash: &Digest,
    allowlist: Option<&BTreeSet<Digest>>,
) -> Result<Digest, NetError> {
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
    let msg = handshake_msg(chain_id_hash, &pk);
    verify_slh(&pk, msg.as_bytes(), &sig).map_err(|_| NetError::BadHandshake)?;
    Ok(id)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use mote_kernel::hash::chain_id_hash;

    #[test]
    fn allowlisted_handshake_accepts_known_and_rejects_stranger() {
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
        let handle = std::thread::spawn(move || {
            let (mut conn, id) = accept_authenticated(&listener, &cid, &srv_kp, Some(&allow_srv)).unwrap();
            let msg = read_frame(&mut conn).unwrap();
            assert_eq!(msg, b"ping-v0.3");
            write_frame(&mut conn, b"pong-v0.3").unwrap();
            let err = accept_authenticated(&listener, &cid, &srv_kp, Some(&allow_srv));
            (id, err.is_err())
        });

        let (mut cli, srv_id) = dial_authenticated(&addr, &cid, &known_kp, Some(&allow)).unwrap();
        assert_eq!(srv_id, server_kp.key_hash());
        write_frame(&mut cli, b"ping-v0.3").unwrap();
        assert_eq!(read_frame(&mut cli).unwrap(), b"pong-v0.3");

        // Stranger rejected by server before reply.
        let stranger_res = dial_authenticated(&addr, &cid, &stranger_kp, None);
        assert!(stranger_res.is_err());

        let (seen_id, rejected) = handle.join().unwrap();
        assert_eq!(seen_id, known_kp.key_hash());
        assert!(rejected);
    }
}
