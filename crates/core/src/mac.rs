//! MAC (EUI-48) addresses.
//!
//! [`Mac`] parses the usual spellings (`aa:bb:cc:dd:ee:ff`,
//! `AA-BB-CC-DD-EE-FF`, `aabb.ccdd.eeff`, `aabbccddeeff`) and prints the
//! colon form in upper case. [`Mac::is_local_admin`] tells a locally
//! administered address, which is what phones and Windows use as a private
//! (randomized) Wi-Fi address; such an address has no vendor.

use std::fmt;
use std::str::FromStr;

/// A 48-bit MAC address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Mac(pub [u8; 6]);

impl Mac {
    /// The all-zero address, which Windows reports for incomplete neighbors.
    pub const ZERO: Mac = Mac([0; 6]);
    /// The broadcast address.
    pub const BROADCAST: Mac = Mac([0xFF; 6]);

    /// The raw bytes.
    pub const fn bytes(self) -> [u8; 6] {
        self.0
    }

    /// Locally administered (U/L bit set): private or randomized addresses,
    /// virtual machines, containers.
    pub const fn is_local_admin(self) -> bool {
        self.0[0] & 0x02 != 0
    }

    /// Group (multicast) address (I/G bit set); includes broadcast.
    pub const fn is_multicast(self) -> bool {
        self.0[0] & 0x01 != 0
    }

    /// All zeros or all ones: not the address of a device.
    pub fn is_null_or_bcast(self) -> bool {
        self == Mac::ZERO || self == Mac::BROADCAST
    }

    /// A unicast address that can belong to a device.
    pub fn is_device(self) -> bool {
        !self.is_null_or_bcast() && !self.is_multicast()
    }

    /// The first three bytes (the MA-L / OUI prefix) as a number.
    pub const fn oui24(self) -> u32 {
        (self.0[0] as u32) << 16 | (self.0[1] as u32) << 8 | self.0[2] as u32
    }

    /// The whole address as a number (for sorting and prefix lookups).
    pub const fn to_u64(self) -> u64 {
        let b = self.0;
        (b[0] as u64) << 40
            | (b[1] as u64) << 32
            | (b[2] as u64) << 24
            | (b[3] as u64) << 16
            | (b[4] as u64) << 8
            | b[5] as u64
    }

    /// The address with the given separator (`':'` or `'-'`), upper case.
    pub fn format_with(self, sep: char) -> String {
        let b = self.0;
        format!(
            "{:02X}{sep}{:02X}{sep}{:02X}{sep}{:02X}{sep}{:02X}{sep}{:02X}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        )
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_with(':'))
    }
}

/// Why a string is not a MAC address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseMacError;

impl fmt::Display for ParseMacError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a MAC address")
    }
}

impl std::error::Error for ParseMacError {}

impl FromStr for Mac {
    type Err = ParseMacError;

    /// Accepts 12 hex digits, optionally separated into six pairs by `:` or
    /// `-`, or into three quads by `.` (Cisco). Separators must be
    /// consistent; surrounding whitespace is ignored.
    fn from_str(s: &str) -> Result<Mac, ParseMacError> {
        let s = s.trim();
        let digits: String = match s.len() {
            12 => s.to_string(),
            17 => {
                let sep = s.as_bytes().get(2).copied().ok_or(ParseMacError)?;
                if sep != b':' && sep != b'-' {
                    return Err(ParseMacError);
                }
                let parts: Vec<&str> = s.split(sep as char).collect();
                if parts.len() != 6 || parts.iter().any(|p| p.len() != 2) {
                    return Err(ParseMacError);
                }
                parts.concat()
            }
            14 => {
                let parts: Vec<&str> = s.split('.').collect();
                if parts.len() != 3 || parts.iter().any(|p| p.len() != 4) {
                    return Err(ParseMacError);
                }
                parts.concat()
            }
            _ => return Err(ParseMacError),
        };
        if digits.len() != 12 || !digits.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(ParseMacError);
        }
        let mut out = [0u8; 6];
        for (i, byte) in out.iter_mut().enumerate() {
            let pair = digits.get(i * 2..i * 2 + 2).ok_or(ParseMacError)?;
            *byte = u8::from_str_radix(pair, 16).map_err(|_| ParseMacError)?;
        }
        Ok(Mac(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_format() {
        let want = Mac([0xB8, 0x27, 0xEB, 0x01, 0x02, 0x0A]);
        for s in [
            "b8:27:eb:01:02:0a",
            "B8-27-EB-01-02-0A",
            "b827.eb01.020a",
            "B827EB01020A",
            "  b8:27:eb:01:02:0a ",
        ] {
            assert_eq!(s.parse::<Mac>(), Ok(want), "{s}");
        }
        assert_eq!(want.to_string(), "B8:27:EB:01:02:0A");
        assert_eq!(want.format_with('-'), "B8-27-EB-01-02-0A");
        for bad in [
            "",
            "b8:27:eb:01:02",
            "b8:27-eb:01:02:0a",
            "g8:27:eb:01:02:0a",
            "b827eb01020",
            "b8:27:eb:01:02:0a:00",
            "b8.27.eb.01.02.0a",
            "+8:27:eb:01:02:0a",
        ] {
            assert!(bad.parse::<Mac>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn bits() {
        let private = Mac([0x02, 0, 0, 0, 0, 1]);
        assert!(private.is_local_admin());
        assert!(private.is_device());
        assert!(!Mac([0xB8, 0x27, 0xEB, 0, 0, 1]).is_local_admin());
        assert!(Mac([0x01, 0x00, 0x5E, 0, 0, 0xFB]).is_multicast());
        assert!(!Mac::BROADCAST.is_device());
        assert!(!Mac::ZERO.is_device());
        assert_eq!(Mac([0xB8, 0x27, 0xEB, 1, 2, 3]).oui24(), 0xB827EB);
        assert_eq!(Mac([0xB8, 0x27, 0xEB, 1, 2, 3]).to_u64(), 0xB827_EB01_0203);
    }
}
