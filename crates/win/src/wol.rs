//! Wake-on-LAN sending (SPEC.md §1.2 `wol`).
//!
//! The magic packet itself (6 × `0xFF` + 16 × MAC) is built by
//! `lanring-core::proto::wol`; this module only broadcasts the bytes from
//! an unbound UDP socket with `SO_BROADCAST` (implicit ephemeral bind on
//! the first `sendto`, nothing listens).

use std::io;
use std::net::Ipv4Addr;
use std::time::Duration;

/// The conventional Wake-on-LAN port (discard).
pub const WOL_PORT: u16 = 9;
/// SPEC.md defaults: three sends, 100 ms apart.
pub const DEFAULT_REPEATS: u32 = 3;
/// See [`DEFAULT_REPEATS`].
pub const DEFAULT_GAP_MS: u64 = 100;
/// Upper bounds so a caller mistake cannot turn into a flood.
pub const MAX_REPEATS: u32 = 10;

/// Sends `payload` to `broadcast:port` `repeats` times (clamped to
/// 1..=[`MAX_REPEATS`]), `gap_ms` apart, from one unbound UDP socket with
/// `SO_BROADCAST`. `broadcast` is the directed broadcast of the target's
/// subnet (`x.y.z.255` for a /24) or `255.255.255.255`; any address works
/// (a unicast target needs no `SO_BROADCAST`, which is harmless). Returns
/// the first send error.
pub fn send_broadcast(
    payload: &[u8],
    broadcast: Ipv4Addr,
    port: u16,
    repeats: u32,
    gap_ms: u64,
) -> io::Result<()> {
    if payload.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty Wake-on-LAN payload",
        ));
    }
    #[cfg(windows)]
    {
        let sock = crate::wsa::udp_socket()?;
        crate::wsa::set_broadcast(&sock, true)?;
        let to = std::net::SocketAddrV4::new(broadcast, port);
        let n = repeats.clamp(1, MAX_REPEATS);
        for i in 0..n {
            if i > 0 {
                std::thread::sleep(Duration::from_millis(gap_ms.min(1000)));
            }
            sock.send_to(payload, to)?;
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (broadcast, port, repeats, Duration::from_millis(gap_ms));
        Err(crate::wsa::unsupported())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_payload_rejected() {
        let e = send_broadcast(&[], Ipv4Addr::BROADCAST, WOL_PORT, 1, 0).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
    }
}
