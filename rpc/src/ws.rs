//! Pure-Rust RFC 6455 WebSocket upgrade, framing, SHA-1 (RFC 3174), Base64 (RFC 4648),
//! and thread-safe broadcast hub for real-time Testnet-0 event streaming (`GET /ws`).

use std::io::Write;
use std::net::TcpStream;
use std::sync::{Arc, Mutex};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Computes RFC 3174 SHA-1 digest (used strictly for the RFC 6455 `Sec-WebSocket-Accept` header).
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64) * 8;
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, slot) in w.iter_mut().enumerate().take(16) {
            let b = i * 4;
            *slot = u32::from_be_bytes([chunk[b], chunk[b + 1], chunk[b + 2], chunk[b + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// Encodes bytes using standard RFC 4648 Base64 alphabet.
pub fn base64_encode(input: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 { u32::from(chunk[1]) } else { 0 };
        let b2 = if chunk.len() > 2 { u32::from(chunk[2]) } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[((n >> 18) & 0x3f) as usize] as char);
        out.push(TBL[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TBL[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TBL[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Computes the exact RFC 6455 `Sec-WebSocket-Accept` response header value.
pub fn compute_accept_key(client_key: &str) -> String {
    let mut combined = String::with_capacity(client_key.len() + WS_GUID.len());
    combined.push_str(client_key.trim());
    combined.push_str(WS_GUID);
    base64_encode(&sha1(combined.as_bytes()))
}

/// Encodes an unmasked server-to-client RFC 6455 text frame (`FIN=1, opcode=0x1`).
pub fn encode_text_frame(text: &str) -> Vec<u8> {
    let payload = text.as_bytes();
    let len = payload.len();
    let mut frame = Vec::with_capacity(10 + len);
    frame.push(0x81);
    if len <= 125 {
        frame.push(len as u8);
    } else if len <= 65_535 {
        frame.push(126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    frame.extend_from_slice(payload);
    frame
}

/// Maximum concurrent WebSocket subscribers held in memory.
pub const MAX_WS_CLIENTS: usize = 256;

/// Thread-safe WebSocket subscriber hub pushing real-time JSON events to connected clients.
#[derive(Clone, Default)]
pub struct WsHub {
    state: Arc<Mutex<(Vec<TcpStream>, usize)>>,
    broadcast_lock: Arc<Mutex<()>>,
}

impl WsHub {
    /// Creates an empty WebSocket broadcast hub.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an upgraded WebSocket client socket with a short write timeout.
    /// Returns `false` if [`MAX_WS_CLIENTS`] (including in-flight broadcast clients) is reached.
    pub fn register(&self, stream: TcpStream) -> bool {
        let _ = stream.set_write_timeout(Some(std::time::Duration::from_millis(100)));
        if let Ok(mut guard) = self.state.lock() {
            if guard.0.len().saturating_add(guard.1) >= MAX_WS_CLIENTS {
                return false;
            }
            guard.0.push(stream);
            return true;
        }
        false
    }

    /// Returns the number of active WebSocket clients (including in-flight broadcast clients).
    pub fn client_count(&self) -> usize {
        self.state
            .lock()
            .map(|g| g.0.len().saturating_add(g.1))
            .unwrap_or(0)
    }

    /// Broadcasts a JSON event string to all connected WebSocket clients without holding
    /// the subscriber mutex across blocking socket writes. Slow/disconnected clients are dropped.
    pub fn broadcast(&self, json_event: &str) {
        let Ok(_b_guard) = self.broadcast_lock.lock() else {
            return;
        };
        let frame = encode_text_frame(json_event);
        let mut snapshot = match self.state.lock() {
            Ok(mut guard) => {
                let s = std::mem::take(&mut guard.0);
                guard.1 = s.len();
                s
            }
            Err(_) => return,
        };
        snapshot.retain_mut(|stream| stream.write_all(&frame).and_then(|()| stream.flush()).is_ok());
        if let Ok(mut guard) = self.state.lock() {
            guard.1 = 0;
            let mut merged = std::mem::take(&mut guard.0);
            let room = MAX_WS_CLIENTS.saturating_sub(merged.len());
            merged.extend(snapshot.into_iter().take(room));
            guard.0 = merged;
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn rfc6455_accept_key_matches_official_spec_vector() {
        // Official RFC 6455 Section 1.3 example key & accept header.
        let accept = compute_accept_key("dGhlIHNhbXBsZSBub25jZQ==");
        assert_eq!(accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[test]
    fn text_frame_encoding_small_and_medium() {
        let small = encode_text_frame("hi");
        assert_eq!(small, vec![0x81, 0x02, b'h', b'i']);

        let med = "x".repeat(200);
        let frame = encode_text_frame(&med);
        assert_eq!(frame[0], 0x81);
        assert_eq!(frame[1], 126);
        assert_eq!(u16::from_be_bytes([frame[2], frame[3]]), 200);
        assert_eq!(frame.len(), 4 + 200);
    }

    #[test]
    fn hub_caps_clients_at_max_and_tracks_in_flight() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let hub = WsHub::new();
        let mut peers = Vec::new();
        for _ in 0..MAX_WS_CLIENTS {
            let client = TcpStream::connect(addr).unwrap();
            let (server, _) = listener.accept().unwrap();
            peers.push(client);
            assert!(hub.register(server));
        }
        assert_eq!(hub.client_count(), MAX_WS_CLIENTS);
        let extra_client = TcpStream::connect(addr).unwrap();
        let (extra_server, _) = listener.accept().unwrap();
        peers.push(extra_client);
        assert!(!hub.register(extra_server));

        // Simulate in-flight broadcast state: client_count and register must still reflect total capacity.
        {
            let mut guard = hub.state.lock().unwrap();
            let half = guard.0.split_off(MAX_WS_CLIENTS / 2);
            guard.1 = half.len();
            assert_eq!(guard.0.len() + guard.1, MAX_WS_CLIENTS);
            drop(guard);
            assert_eq!(hub.client_count(), MAX_WS_CLIENTS);
            let extra2_client = TcpStream::connect(addr).unwrap();
            let (extra2_server, _) = listener.accept().unwrap();
            peers.push(extra2_client);
            assert!(!hub.register(extra2_server));
            let mut guard = hub.state.lock().unwrap();
            guard.0.extend(half);
            guard.1 = 0;
        }
        assert_eq!(hub.client_count(), MAX_WS_CLIENTS);
    }
}
