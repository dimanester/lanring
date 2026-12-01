//! Wake-on-LAN magic packet (SPEC.md §1.1): six `0xFF` bytes followed by
//! the target MAC sixteen times, 102 bytes. `lanring-win` sends it as a UDP
//! broadcast to port 9.

use crate::mac::Mac;

/// Length of a magic packet.
pub const MAGIC_LEN: usize = 102;

/// The UDP port magic packets are sent to (discard).
pub const PORT: u16 = 9;

/// The magic packet that wakes `mac`.
pub fn magic_packet(mac: Mac) -> [u8; MAGIC_LEN] {
    let mut out = [0xFFu8; MAGIC_LEN];
    let mac = mac.bytes();
    // The first chunk is the 6 x 0xFF sync stream; the other 16 get the MAC.
    let (chunks, _) = out.as_chunks_mut::<6>();
    for chunk in chunks.iter_mut().skip(1) {
        *chunk = mac;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden() {
        let mac = Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        let p = magic_packet(mac);
        let mut want = vec![0xFFu8; 6];
        for _ in 0..16 {
            want.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        }
        assert_eq!(want.len(), 102);
        assert_eq!(p.to_vec(), want);
    }
}
