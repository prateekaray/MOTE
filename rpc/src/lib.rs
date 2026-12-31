//! CORS-enabled HTTP/1.1 JSON-RPC, rate-limited Testnet-0 faucet, and live WebSocket server.
//!
//! Designed behind [`RpcHandler`] so the server integrates cleanly with any full Folder or
//! stateless light node while staying 100% pure-Rust and zero-dependency (drop-in ready for
//! `axum` when crates.io is enabled).
//!
//! Endpoints:
//! - `GET /health`
//! - `GET /status`
//! - `GET /proof/:slot`
//! - `POST /intent`
//! - `POST /faucet`
//! - `POST /bond`
//! - `GET /ws` (RFC 6455 WebSocket event push)

pub mod json;
pub mod ws;

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use json::{escape_json, parse_json, JsonValue};
use mote_storage::SlotProofSummary;
use ws::{compute_accept_key, WsHub};

/// Maximum HTTP request body accepted by the RPC server (`1 MiB`).
const MAX_HTTP_BYTES: usize = 1024 * 1024;
/// Maximum concurrent HTTP request handler threads.
const MAX_CONCURRENT_RPC: usize = 128;
/// Maximum concurrent HTTP connections allowed per source IP.
const MAX_RPC_CONNS_PER_IP: usize = 16;
/// Maximum HTTP requests allowed per source IP per second.
const MAX_RPC_REQS_PER_IP_PER_SEC: u32 = 32;
/// Bounded number of tracked source IPs in the rate-limit table.
const MAX_TRACKED_RPC_IPS: usize = 1024;

struct RpcLimits {
    active: AtomicUsize,
    conns_per_ip: Mutex<BTreeMap<IpAddr, usize>>,
    reqs_per_ip: Mutex<BTreeMap<IpAddr, (Instant, u32)>>,
}

impl RpcLimits {
    fn new() -> Self {
        Self {
            active: AtomicUsize::new(0),
            conns_per_ip: Mutex::new(BTreeMap::new()),
            reqs_per_ip: Mutex::new(BTreeMap::new()),
        }
    }

    fn allow_request(&self, ip: IpAddr) -> bool {
        let Ok(mut map) = self.reqs_per_ip.lock() else {
            return false;
        };
        let now = Instant::now();
        if map.len() >= MAX_TRACKED_RPC_IPS && !map.contains_key(&ip) {
            map.retain(|_, (win_start, _)| now.duration_since(*win_start) < Duration::from_secs(1));
            if map.len() >= MAX_TRACKED_RPC_IPS {
                return false;
            }
        }
        let entry = map.entry(ip).or_insert((now, 0));
        if now.duration_since(entry.0) >= Duration::from_secs(1) {
            *entry = (now, 1);
            true
        } else {
            entry.1 = entry.1.saturating_add(1);
            entry.1 <= MAX_RPC_REQS_PER_IP_PER_SEC
        }
    }
}

struct RpcConnGuard {
    limits: Arc<RpcLimits>,
    ip: IpAddr,
}

impl Drop for RpcConnGuard {
    fn drop(&mut self) {
        self.limits.active.fetch_sub(1, Ordering::Relaxed);
        if let Ok(mut map) = self.limits.conns_per_ip.lock() {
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

fn try_acquire_rpc(limits: &Arc<RpcLimits>, ip: IpAddr) -> Option<RpcConnGuard> {
    let mut cur = limits.active.load(Ordering::Relaxed);
    loop {
        if cur >= MAX_CONCURRENT_RPC {
            return None;
        }
        match limits
            .active
            .compare_exchange_weak(cur, cur + 1, Ordering::Relaxed, Ordering::Relaxed)
        {
            Ok(_) => break,
            Err(next) => cur = next,
        }
    }
    let allowed = match limits.conns_per_ip.lock() {
        Ok(mut map) => {
            let cnt = map.entry(ip).or_insert(0);
            if *cnt >= MAX_RPC_CONNS_PER_IP {
                false
            } else {
                *cnt += 1;
                true
            }
        }
        Err(_) => false,
    };
    if !allowed {
        limits.active.fetch_sub(1, Ordering::Relaxed);
        return None;
    }
    Some(RpcConnGuard {
        limits: Arc::clone(limits),
        ip,
    })
}

/// Snapshot served by `GET /status`.
#[derive(Clone, Debug)]
pub struct NodeStatus {
    /// Network identifier (`"mote-testnet-0"`).
    pub chain_id: String,
    /// Protocol version string.
    pub version: String,
    /// Node role (`"folder"` or `"light"`).
    pub node_mode: String,
    /// Latest finalized slot height.
    pub slot: u64,
    /// Current protocol epoch.
    pub epoch: u64,
    /// Genesis 32-byte `StateRoot` hex.
    pub genesis_root: String,
    /// Current 32-byte `StateRoot` hex.
    pub state_root: String,
    /// Full tip `BlockProof` size in KB (including FRI query openings).
    pub block_proof_kb: f64,
    /// Compact folded tip envelope size in KB.
    pub tip_proof_kb: f64,
    /// Connected P2P peer count.
    pub peer_count: usize,
    /// Latest measured finality latency in ms.
    pub finality_ms: u64,
    /// Cumulative shared transactions folded since genesis.
    pub total_txs: u64,
    /// Cumulative causal fast-path transactions settled.
    pub causal_txs: u64,
    /// Total active Sybil-neutral consensus weight.
    pub active_weight: u128,
    /// Cumulative slashing events observed.
    pub slash_events: u64,
}

impl NodeStatus {
    /// Renders JSON body for `GET /status`.
    pub fn to_json(&self) -> String {
        format!(
            "{{\"chain_id\":\"{}\",\"version\":\"{}\",\"node_mode\":\"{}\",\"slot\":{},\"epoch\":{},\"genesis_root\":\"{}\",\"state_root\":\"{}\",\"block_proof_kb\":{:.2},\"tip_proof_kb\":{:.2},\"peer_count\":{},\"finality_ms\":{},\"total_txs\":{},\"causal_txs\":{},\"active_weight\":\"{}\",\"slash_events\":{}}}",
            escape_json(&self.chain_id),
            escape_json(&self.version),
            escape_json(&self.node_mode),
            self.slot,
            self.epoch,
            escape_json(&self.genesis_root),
            escape_json(&self.state_root),
            self.block_proof_kb,
            self.tip_proof_kb,
            self.peer_count,
            self.finality_ms,
            self.total_txs,
            self.causal_txs,
            self.active_weight,
            self.slash_events,
        )
    }
}

/// Callback interface connecting [`RpcServer`] to the live node runtime.
pub trait RpcHandler: Send + Sync + 'static {
    /// Returns live node status snapshot for `GET /status`.
    fn status(&self) -> NodeStatus;

    /// Looks up a verified slot proof summary for `GET /proof/:slot`.
    fn proof_summary(&self, slot: u64) -> Option<SlotProofSummary>;

    /// Submits a JSON intent/transition/causal transfer (`POST /intent`).
    /// Returns `(http_status_code, json_body)`.
    fn submit_intent(&self, body: &JsonValue) -> (u16, String);

    /// Dispenses rate-limited testnet `tMOTE` and mock `tMOTE/tUSDC` LP bond tokens (`POST /faucet`).
    /// Returns `(http_status_code, json_body)`.
    fn request_faucet(&self, recipient: &str) -> (u16, String);

    /// Opts active liquidity into a Folder's 1-epoch cooldown LP bond (`POST /bond`).
    /// Returns `(http_status_code, json_body)`.
    fn submit_bond(&self, body: &JsonValue) -> (u16, String);
}

/// Live CORS-enabled HTTP/1.1 + WebSocket RPC server.
pub struct RpcServer {
    local_addr: SocketAddr,
    ws_hub: WsHub,
    shutdown: Arc<AtomicBool>,
    _accept_handle: Option<thread::JoinHandle<()>>,
}

impl RpcServer {
    /// Starts the RPC server bound to `bind_addr` (e.g., `"0.0.0.0:8545"` or `"127.0.0.1:0"`).
    pub fn start(bind_addr: &str, handler: Arc<dyn RpcHandler>) -> Result<Self, String> {
        let listener =
            TcpListener::bind(bind_addr).map_err(|e| format!("failed binding RPC {bind_addr}: {e}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("failed setting RPC nonblocking: {e}"))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("failed reading RPC local_addr: {e}"))?;

        let ws_hub = WsHub::new();
        let shutdown = Arc::new(AtomicBool::new(false));
        let limits = Arc::new(RpcLimits::new());
        let accept_shutdown = Arc::clone(&shutdown);
        let accept_hub = ws_hub.clone();

        let handle = thread::spawn(move || {
            while !accept_shutdown.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, peer_addr)) => {
                        let ip = peer_addr.ip();
                        if !limits.allow_request(ip) {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_millis(5)));
                            let mut discard = [0u8; 1024];
                            let _ = stream.read(&mut discard);
                            send_http_response(
                                &mut stream,
                                429,
                                "{\"error\":\"per-IP rate limit exceeded\"}",
                            );
                            let _ = stream.shutdown(std::net::Shutdown::Write);
                            continue;
                        }
                        if let Some(guard) = try_acquire_rpc(&limits, ip) {
                            let h = Arc::clone(&handler);
                            let hub = accept_hub.clone();
                            thread::spawn(move || {
                                handle_http_client(stream, h, hub, guard);
                            });
                        } else {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_millis(5)));
                            let mut discard = [0u8; 1024];
                            let _ = stream.read(&mut discard);
                            send_http_response(
                                &mut stream,
                                429,
                                "{\"error\":\"connection limit exceeded\"}",
                            );
                            let _ = stream.shutdown(std::net::Shutdown::Write);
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

        Ok(Self {
            local_addr,
            ws_hub,
            shutdown,
            _accept_handle: Some(handle),
        })
    }

    /// Actual bound socket address.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns a clonable handle to the WebSocket broadcast hub.
    pub fn ws_hub(&self) -> WsHub {
        self.ws_hub.clone()
    }

    /// Signals the accept loop to stop.
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

impl Drop for RpcServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

enum ReadHttpResult {
    Ok(String, String, BTreeMap<String, String>, String),
    PayloadTooLarge,
    BadRequest(&'static str),
    Closed,
}

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_HEADER_COUNT: usize = 64;

fn read_http_request(stream: &mut TcpStream) -> ReadHttpResult {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    let mut scan_from = 0usize;
    let header_end;

    loop {
        let now = Instant::now();
        if now >= deadline {
            return ReadHttpResult::Closed;
        }
        let _ = stream.set_read_timeout(Some(deadline.duration_since(now).min(Duration::from_secs(3))));
        let Ok(n) = stream.read(&mut tmp) else {
            return ReadHttpResult::Closed;
        };
        if n == 0 {
            return ReadHttpResult::Closed;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(rel) = buf[scan_from..].windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = scan_from + rel + 4;
            if header_end > MAX_HEADER_BYTES {
                return ReadHttpResult::PayloadTooLarge;
            }
            break;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return ReadHttpResult::PayloadTooLarge;
        }
        scan_from = buf.len().saturating_sub(3);
    }

    let Ok(header_str) = std::str::from_utf8(&buf[..header_end - 4]) else {
        return ReadHttpResult::BadRequest("invalid UTF-8 in headers");
    };
    let mut lines = header_str.split("\r\n");
    let Some(req_line) = lines.next() else {
        return ReadHttpResult::BadRequest("missing request line");
    };
    let mut parts = req_line.split(' ');
    let (Some(method), Some(path), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return ReadHttpResult::BadRequest("malformed request line");
    };
    if method.is_empty() || path.is_empty() || !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return ReadHttpResult::BadRequest("unsupported HTTP request line");
    }
    let method = method.to_string();
    let path = path.to_string();

    let mut headers = BTreeMap::new();
    for line in lines {
        if headers.len() >= MAX_HEADER_COUNT {
            return ReadHttpResult::BadRequest("too many HTTP headers");
        }
        if line.is_empty() || line.starts_with(' ') || line.starts_with('\t') {
            return ReadHttpResult::BadRequest("malformed or folded HTTP header");
        }
        let Some((k, v)) = line.split_once(':') else {
            return ReadHttpResult::BadRequest("missing colon in HTTP header");
        };
        if k.is_empty() || k.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()) {
            return ReadHttpResult::BadRequest("invalid HTTP header name");
        }
        let key = k.to_ascii_lowercase();
        let val = v.trim().to_string();
        if matches!(
            key.as_str(),
            "content-length"
                | "host"
                | "connection"
                | "upgrade"
                | "sec-websocket-key"
                | "sec-websocket-version"
        ) && headers.contains_key(&key)
        {
            return ReadHttpResult::BadRequest("duplicate sensitive HTTP header");
        }
        if key == "transfer-encoding" {
            return ReadHttpResult::BadRequest("Transfer-Encoding not supported");
        }
        headers.insert(key, val);
    }

    let content_len = match headers.get("content-length") {
        None => 0usize,
        Some(v) if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) => {
            match v.parse::<usize>() {
                Ok(n) if n <= MAX_HTTP_BYTES => n,
                Ok(_) => return ReadHttpResult::PayloadTooLarge,
                Err(_) => return ReadHttpResult::BadRequest("invalid Content-Length"),
            }
        }
        Some(_) => return ReadHttpResult::BadRequest("invalid Content-Length"),
    };

    let max_read_total = header_end
        .saturating_add(content_len)
        .saturating_add(tmp.len());
    while buf.len().saturating_sub(header_end) < content_len {
        let now = Instant::now();
        if now >= deadline {
            return ReadHttpResult::Closed;
        }
        let _ = stream.set_read_timeout(Some(deadline.duration_since(now).min(Duration::from_secs(3))));
        let Ok(n) = stream.read(&mut tmp) else {
            return ReadHttpResult::Closed;
        };
        if n == 0 {
            return ReadHttpResult::BadRequest("truncated request body");
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > max_read_total {
            return ReadHttpResult::PayloadTooLarge;
        }
    }

    let body_end = header_end.saturating_add(content_len).min(buf.len());
    let Ok(body_str) = std::str::from_utf8(&buf[header_end..body_end]) else {
        return ReadHttpResult::BadRequest("invalid UTF-8 in request body");
    };
    let body = body_str.to_string();
    ReadHttpResult::Ok(method, path, headers, body)
}

fn send_http_response(stream: &mut TcpStream, status: u16, json_body: &str) {
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
        json_body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn format_summary_json(s: &SlotProofSummary) -> String {
    format!(
        "{{\"slot\":{},\"epoch\":{},\"prev_state_root\":\"{}\",\"state_root\":\"{}\",\"batch_merkle_root\":\"{}\",\"nullifier_root\":\"{}\",\"quorum_cert_digest\":\"{}\",\"tx_count\":{},\"fee_burned\":\"{}\",\"tip_proof_bytes\":{},\"finality_ms\":{}}}",
        s.slot,
        s.epoch,
        s.prev_state_root,
        s.state_root,
        s.batch_merkle_root,
        s.nullifier_root,
        s.quorum_cert_digest,
        s.tx_count,
        s.fee_burned,
        s.tip_proof_bytes,
        s.finality_ms,
    )
}

fn handle_http_client(
    mut stream: TcpStream,
    handler: Arc<dyn RpcHandler>,
    ws_hub: WsHub,
    _guard: RpcConnGuard,
) {
    let (method, raw_path, headers, body) = match read_http_request(&mut stream) {
        ReadHttpResult::Ok(m, p, h, b) => (m, p, h, b),
        ReadHttpResult::PayloadTooLarge => {
            send_http_response(&mut stream, 413, "{\"error\":\"payload too large\"}");
            return;
        }
        ReadHttpResult::BadRequest(msg) => {
            send_http_response(
                &mut stream,
                400,
                &format!("{{\"error\":\"{}\"}}", escape_json(msg)),
            );
            return;
        }
        ReadHttpResult::Closed => return,
    };
    let path = raw_path.split('?').next().unwrap_or(&raw_path);

    if method == "OPTIONS" {
        send_http_response(&mut stream, 204, "");
        return;
    }

    if method == "GET" && path == "/ws" {
        let is_ws_upgrade = headers
            .get("upgrade")
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
        let has_conn_upgrade = headers.get("connection").is_some_and(|v| {
            v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        });
        let version_ok = headers
            .get("sec-websocket-version")
            .is_some_and(|v| v == "13");
        if let Some(ws_key) = headers.get("sec-websocket-key") {
            let key_ok = ws_key.len() == 24
                && ws_key.ends_with("==")
                && ws_key[..22]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/');
            if !is_ws_upgrade || !has_conn_upgrade || !version_ok || !key_ok {
                send_http_response(
                    &mut stream,
                    400,
                    "{\"error\":\"invalid WebSocket upgrade headers\"}",
                );
                return;
            }
            if ws_hub.client_count() >= ws::MAX_WS_CLIENTS {
                send_http_response(
                    &mut stream,
                    503,
                    "{\"error\":\"max WebSocket clients reached\"}",
                );
                return;
            }
            let accept = compute_accept_key(ws_key);
            let upgrade = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            let _ = stream.set_write_timeout(Some(Duration::from_millis(100)));
            let status_json = format!(
                "{{\"event\":\"connected\",\"status\":{}}}",
                handler.status().to_json()
            );
            if stream
                .write_all(upgrade.as_bytes())
                .and_then(|()| stream.flush())
                .and_then(|()| stream.write_all(&ws::encode_text_frame(&status_json)))
                .and_then(|()| stream.flush())
                .is_ok()
            {
                let _ = ws_hub.register(stream);
            }
            return;
        }
        send_http_response(
            &mut stream,
            400,
            "{\"error\":\"missing Sec-WebSocket-Key header\"}",
        );
        return;
    }

    match (method.as_str(), path) {
        ("GET", "/health") => {
            let st = handler.status();
            let body = format!(
                "{{\"status\":\"ok\",\"chain_id\":\"{}\",\"version\":\"{}\"}}",
                escape_json(&st.chain_id),
                escape_json(&st.version)
            );
            send_http_response(&mut stream, 200, &body);
        }
        ("GET", "/status") => {
            send_http_response(&mut stream, 200, &handler.status().to_json());
        }
        ("GET", p) if p.starts_with("/proof/") => {
            let slot_str = &p["/proof/".len()..];
            match slot_str.parse::<u64>() {
                Ok(slot) => match handler.proof_summary(slot) {
                    Some(summary) => {
                        send_http_response(&mut stream, 200, &format_summary_json(&summary));
                    }
                    None => {
                        send_http_response(
                            &mut stream,
                            404,
                            &format!("{{\"error\":\"proof summary for slot {slot} not found\"}}"),
                        );
                    }
                },
                Err(_) => {
                    send_http_response(&mut stream, 400, "{\"error\":\"invalid slot number\"}");
                }
            }
        }
        ("POST", "/intent") => match parse_json(&body) {
            Ok(val) => {
                let (code, resp) = handler.submit_intent(&val);
                send_http_response(&mut stream, code, &resp);
            }
            Err(e) => {
                send_http_response(
                    &mut stream,
                    400,
                    &format!("{{\"error\":\"{}\"}}", escape_json(&e)),
                );
            }
        },
        ("POST", "/bond") => {
            send_http_response(
                &mut stream,
                501,
                "{\"error\":\"endpoint disabled: bonding requires a locked owned asset\"}",
            );
        }
        ("POST", "/faucet") => match parse_json(&body) {
            Ok(val) => match val.get_str("to") {
                Ok(recipient) if !recipient.trim().is_empty() => {
                    let (code, resp) = handler.request_faucet(recipient.trim());
                    send_http_response(&mut stream, code, &resp);
                }
                _ => send_http_response(
                    &mut stream,
                    400,
                    "{\"error\":\"missing non-empty 'to' recipient pubkey\"}",
                ),
            },
            Err(e) => {
                send_http_response(
                    &mut stream,
                    400,
                    &format!("{{\"error\":\"{}\"}}", escape_json(&e)),
                );
            }
        },
        _ => {
            send_http_response(&mut stream, 404, "{\"error\":\"endpoint not found\"}");
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct MockHandler {
        claimed: Mutex<bool>,
    }

    impl RpcHandler for MockHandler {
        fn status(&self) -> NodeStatus {
            NodeStatus {
                chain_id: "mote-testnet-0".to_string(),
                version: "0.2.0-testnet".to_string(),
                node_mode: "folder".to_string(),
                slot: 7,
                epoch: 0,
                genesis_root: "00".repeat(32),
                state_root: "11".repeat(32),
                block_proof_kb: 21.13,
                tip_proof_kb: 1.07,
                peer_count: 2,
                finality_ms: 14,
                total_txs: 14,
                causal_txs: 7,
                active_weight: 15_000_000,
                slash_events: 0,
            }
        }

        fn proof_summary(&self, slot: u64) -> Option<SlotProofSummary> {
            if slot == 7 {
                Some(SlotProofSummary {
                    slot: 7,
                    epoch: 0,
                    prev_state_root: mote_kernel::hash::Digest([0xAA; 32]),
                    state_root: mote_kernel::hash::Digest([0xBB; 32]),
                    batch_merkle_root: mote_kernel::hash::Digest([0xCC; 32]),
                    nullifier_root: mote_kernel::hash::Digest([0xDD; 32]),
                    quorum_cert_digest: mote_kernel::hash::Digest([0xEE; 32]),
                    tx_count: 2,
                    fee_burned: 140,
                    tip_proof_bytes: 1096,
                    finality_ms: 14,
                })
            } else {
                None
            }
        }

        fn submit_intent(&self, body: &JsonValue) -> (u16, String) {
            match body.get_str("transition_hex") {
                Ok(h) if !h.trim().is_empty() => (200, "{\"accepted\":true}".to_string()),
                _ => (400, "{\"error\":\"missing v2 transition_hex\"}".to_string()),
            }
        }

        fn request_faucet(&self, recipient: &str) -> (u16, String) {
            let mut g = self.claimed.lock().unwrap();
            if *g {
                return (429, "{\"error\":\"rate limit active\"}".to_string());
            }
            *g = true;
            (
                200,
                format!("{{\"status\":\"ok\",\"recipient\":\"{}\",\"tmote_granted\":10000}}", escape_json(recipient)),
            )
        }

        fn submit_bond(&self, _body: &JsonValue) -> (u16, String) {
            (200, "{\"status\":\"bonded\",\"cooldown_epochs\":1}".to_string())
        }
    }

    fn raw_http(addr: SocketAddr, req: &str) -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        s.flush().unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    }

    #[test]
    fn rpc_endpoints_cors_faucet_and_websocket_upgrade() {
        let server = RpcServer::start(
            "127.0.0.1:0",
            Arc::new(MockHandler {
                claimed: Mutex::new(false),
            }),
        )
        .unwrap();
        let addr = server.local_addr();

        // GET /health + CORS.
        let r_health = raw_http(addr, "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(r_health.contains("200 OK"));
        assert!(r_health.contains("Access-Control-Allow-Origin: *"));
        assert!(r_health.contains("mote-testnet-0"));

        // GET /status.
        let r_status = raw_http(addr, "GET /status HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(r_status.contains("\"slot\":7"));
        assert!(r_status.contains("\"tip_proof_kb\":1.07"));

        // GET /proof/7 and 404.
        let r_proof = raw_http(addr, "GET /proof/7 HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(r_proof.contains("200 OK"));
        assert!(r_proof.contains("\"fee_burned\":\"140\""));
        let r_404 = raw_http(addr, "GET /proof/99 HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(r_404.contains("404 Not Found"));

        // POST /faucet succeeds once, then 429 rate-limited.
        let body = "{\"to\":\"0xalice\"}";
        let req = format!(
            "POST /faucet HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let r1 = raw_http(addr, &req);
        assert!(r1.contains("200 OK"));
        let r2 = raw_http(addr, &req);
        assert!(r2.contains("429 Too Many Requests"));

        // GET /ws real RFC 6455 handshake + live push.
        let mut ws = TcpStream::connect(addr).unwrap();
        ws.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        ws.write_all(b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").unwrap();
        let mut buf = [0u8; 4096];
        let mut collected = String::new();
        let n = ws.read(&mut buf).unwrap();
        collected.push_str(&String::from_utf8_lossy(&buf[..n]));
        assert!(collected.contains("101 Switching Protocols"));
        assert!(collected.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));

        // Wait until the server thread registers the upgraded socket.
        let ws_deadline = Instant::now() + Duration::from_secs(2);
        while server.ws_hub().client_count() == 0 && Instant::now() < ws_deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(server.ws_hub().client_count(), 1);

        // Broadcast a live slashing event and read frames until slashing_event arrives
        // (the initial `connected` frame may arrive in a separate read).
        server
            .ws_hub()
            .broadcast("{\"event\":\"slashing_event\",\"type\":\"equivocation\"}");
        while !collected.contains("slashing_event") {
            let n2 = ws.read(&mut buf).unwrap();
            assert!(n2 > 0);
            collected.push_str(&String::from_utf8_lossy(&buf[..n2]));
        }
        assert!(collected.contains("slashing_event"));

        // Reject oversized Content-Length with 413 instead of truncating.
        let too_big = format!(
            "POST /intent HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
            MAX_HTTP_BYTES + 1
        );
        let r_413 = raw_http(addr, &too_big);
        assert!(r_413.contains("413 Payload Too Large"));

        // Reject GET /ws missing Upgrade: websocket header.
        let r_ws_bad = raw_http(
            addr,
            "GET /ws HTTP/1.1\r\nHost: localhost\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        );
        assert!(r_ws_bad.contains("400 Bad Request"));

        // Reject duplicate Content-Length and unsupported Transfer-Encoding.
        let r_dup_cl = raw_http(
            addr,
            "POST /intent HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
        );
        assert!(r_dup_cl.contains("400 Bad Request"));
        let r_te = raw_http(
            addr,
            "POST /intent HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        );
        assert!(r_te.contains("400 Bad Request"));

        // Verify nosniff + no-store security headers on responses.
        assert!(r_health.contains("X-Content-Type-Options: nosniff"));
        assert!(r_health.contains("Cache-Control: no-store"));

        server.shutdown();
    }

    #[test]
    fn unauthenticated_intent_and_bond_are_disabled() {
        let server = RpcServer::start(
            "127.0.0.1:0",
            Arc::new(MockHandler {
                claimed: Mutex::new(false),
            }),
        )
        .unwrap();
        let addr = server.local_addr();

        let intent_body = "{\"sender\":\"attacker\",\"kind\":\"causal\",\"amount\":100}";
        let intent_req = format!(
            "POST /intent HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{intent_body}",
            intent_body.len()
        );
        let r_intent = raw_http(addr, &intent_req);
        assert!(
            r_intent.contains("400 Bad Request"),
            "expected sender-only /intent to be rejected with 400, got: {r_intent}"
        );

        let bond_body = "{\"amount\":999999,\"folder\":\"folder-1\"}";
        let bond_req = format!(
            "POST /bond HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{bond_body}",
            bond_body.len()
        );
        let r_bond = raw_http(addr, &bond_req);
        assert!(
            r_bond.contains("501 Not Implemented"),
            "expected /bond to be disabled with 501, got: {r_bond}"
        );

        server.shutdown();
    }

    #[test]
    fn per_ip_rate_limit_blocks_flood() {
        let server = RpcServer::start(
            "127.0.0.1:0",
            Arc::new(MockHandler {
                claimed: Mutex::new(false),
            }),
        )
        .unwrap();
        let addr = server.local_addr();
        let mut got_429 = false;
        for _ in 0..45 {
            let r = raw_http(addr, "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n");
            if r.contains("429 Too Many Requests") {
                got_429 = true;
                break;
            }
        }
        assert!(got_429, "RPC server must rate-limit repeated requests from one IP with 429");
        server.shutdown();
    }

    #[test]
    fn fuzz_json_and_ws_never_panic() {
        let alphabet = b"{}[]:,\"\\0123456789truefalsn+-eE.uAbCdEf/ \t\r\n";
        let mut state: u64 = 0xCAFE_BABE_1234_5678;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut s = String::new();
        for _ in 0..2000 {
            let len = (next_u64() as usize) % 160;
            s.clear();
            for _ in 0..len {
                s.push(alphabet[(next_u64() as usize) % alphabet.len()] as char);
            }
            let _ = parse_json(&s);
            let _ = escape_json(&s);
            let _ = compute_accept_key(&s);
            let frame = ws::encode_text_frame(&s);
            assert!(frame.len() >= 2 + s.len());
        }
    }
}
