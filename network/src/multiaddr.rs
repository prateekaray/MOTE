//! Strict parser and formatter for Mote libp2p-style multiaddresses.
//!
//! Supports:
//! - `/ip4/<ipv4>/udp/<port>/quic-v1`
//! - `/ip4/<ipv4>/tcp/<port>`
//! - `/dns4/<host>/udp/<port>/quic-v1`
//! - `/dns4/<host>/tcp/<port>`
//! - Optional trailing `/p2p/<peer_id>` suffix.

use std::fmt;
use std::net::{SocketAddr, ToSocketAddrs};

use crate::messages::NetworkError;

/// Transport flavor encoded in a multiaddress.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TransportProto {
    /// QUIC over UDP (`quic-v1`, canonical Testnet-0 address format).
    QuicV1,
    /// Framed TCP fallback transport.
    Tcp,
}

/// Parsed multiaddress pointing to a Mote P2P peer.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Multiaddr {
    /// IPv4 address or DNS hostname.
    pub host: String,
    /// Whether `host` is a DNS name (`dns4`) rather than a literal IPv4 (`ip4`).
    pub is_dns: bool,
    /// Listening port.
    pub port: u16,
    /// Transport protocol label.
    pub proto: TransportProto,
    /// Optional peer identifier suffix (`/p2p/<id>`).
    pub peer_id: Option<String>,
}

impl Multiaddr {
    /// Parses a multiaddress string.
    pub fn parse(input: &str) -> Result<Self, NetworkError> {
        let trimmed = input.trim();
        let parts: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() < 4 {
            return Err(NetworkError::InvalidMultiaddr(format!(
                "expected at least 4 segments in '{trimmed}'"
            )));
        }
        let is_dns = match parts[0] {
            "ip4" => false,
            "dns4" => true,
            other => {
                return Err(NetworkError::InvalidMultiaddr(format!(
                    "unsupported network prefix '/{other}'"
                )));
            }
        };
        let host = parts[1].to_string();
        if host.is_empty() || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(NetworkError::InvalidMultiaddr("invalid host".to_string()));
        }
        let port = parts[3].parse::<u16>().map_err(|_| {
            NetworkError::InvalidMultiaddr(format!("invalid port '{}'", parts[3]))
        })?;
        let (proto, next_idx) = match parts[2] {
            "tcp" => (TransportProto::Tcp, 4usize),
            "udp" => {
                if parts.get(4).copied() != Some("quic-v1") {
                    return Err(NetworkError::InvalidMultiaddr(
                        "udp multiaddr must specify '/quic-v1'".to_string(),
                    ));
                }
                (TransportProto::QuicV1, 5usize)
            }
            other => {
                return Err(NetworkError::InvalidMultiaddr(format!(
                    "unsupported transport '/{other}'"
                )));
            }
        };

        let peer_id = if next_idx == parts.len() {
            None
        } else if next_idx + 2 == parts.len() && parts[next_idx] == "p2p" {
            let pid = parts[next_idx + 1];
            if pid.is_empty() || pid.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(NetworkError::InvalidMultiaddr("invalid peer_id".to_string()));
            }
            Some(pid.to_string())
        } else {
            return Err(NetworkError::InvalidMultiaddr(format!(
                "unexpected trailing segments in '{trimmed}'"
            )));
        };

        Ok(Self {
            host,
            is_dns,
            port,
            proto,
            peer_id,
        })
    }

    /// Parses a comma-separated list of multiaddresses, skipping empty segments.
    pub fn parse_list(csv: &str) -> Result<Vec<Self>, NetworkError> {
        let mut out = Vec::new();
        for item in csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            out.push(Self::parse(item)?);
        }
        Ok(out)
    }

    /// Constructs a canonical `/ip4/<addr>/udp/<port>/quic-v1` multiaddr from a `SocketAddr`.
    pub fn from_socket_addr(addr: SocketAddr, proto: TransportProto) -> Self {
        Self {
            host: addr.ip().to_string(),
            is_dns: false,
            port: addr.port(),
            proto,
            peer_id: None,
        }
    }

    /// Resolves this multiaddress into concrete OS [`SocketAddr`] targets.
    pub fn resolve_socket_addrs(&self) -> Result<Vec<SocketAddr>, NetworkError> {
        let pair = format!("{}:{}", self.host, self.port);
        let addrs: Vec<SocketAddr> = pair
            .to_socket_addrs()
            .map_err(|e| NetworkError::Io(format!("failed resolving {pair}: {e}")))?
            .collect();
        if addrs.is_empty() {
            return Err(NetworkError::InvalidMultiaddr(format!(
                "no addresses resolved for '{self}'"
            )));
        }
        Ok(addrs)
    }

    /// Returns a bind address suitable for local sockets.
    pub fn bind_addr(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

impl fmt::Display for Multiaddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let net = if self.is_dns { "dns4" } else { "ip4" };
        match self.proto {
            TransportProto::QuicV1 => write!(f, "/{net}/{}/udp/{}/quic-v1", self.host, self.port)?,
            TransportProto::Tcp => write!(f, "/{net}/{}/tcp/{}", self.host, self.port)?,
        }
        if let Some(pid) = &self.peer_id {
            write!(f, "/p2p/{pid}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn multiaddr_parse_and_format_roundtrip() {
        let q = Multiaddr::parse("/ip4/0.0.0.0/udp/9000/quic-v1").unwrap();
        assert_eq!(q.to_string(), "/ip4/0.0.0.0/udp/9000/quic-v1");
        assert_eq!(q.proto, TransportProto::QuicV1);
        assert_eq!(q.port, 9000);

        let d = Multiaddr::parse("/dns4/folder-1/udp/9000/quic-v1/p2p/abc123").unwrap();
        assert!(d.is_dns);
        assert_eq!(d.host, "folder-1");
        assert_eq!(d.peer_id.as_deref(), Some("abc123"));
        assert_eq!(d.to_string(), "/dns4/folder-1/udp/9000/quic-v1/p2p/abc123");

        let t = Multiaddr::parse("/ip4/127.0.0.1/tcp/9100").unwrap();
        assert_eq!(t.proto, TransportProto::Tcp);
        assert_eq!(t.bind_addr(), "127.0.0.1:9100");

        assert!(Multiaddr::parse("/ip6/::1/tcp/9000").is_err());
        assert!(Multiaddr::parse("/ip4/127.0.0.1/udp/9000").is_err());
    }
}
