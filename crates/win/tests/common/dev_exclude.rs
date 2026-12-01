//! The local dev exclude list: `LANRING_EXCLUDE`, honored by the win
//! crate's measurement examples and LAN-level tests.
//!
//! `LANRING_EXCLUDE` names the hosts of the developer's own network that
//! must receive nothing from a dev tool or test. Syntax: the address part
//! of the app's exclude list (`--exclude`), i.e. IPv4 addresses, CIDR
//! networks and ranges (`a.b.c.d`, `a.b.c.0/24`, `a.b.c.d-e`,
//! `a.b.c.d-w.x.y.z`) separated by commas, semicolons or whitespace. MAC
//! entries are refused: these tools check a target before anything is
//! sent, and a MAC is only known afterwards.
//!
//! The list lives in the developer's environment only and is never
//! committed; `scripts/winrun.sh` forwards it to Windows like every
//! `LANRING_*` variable.
//!
//! * Code that sends to a LAN address (anything but loopback and this
//!   PC's own address) calls [`required`]: it refuses to run unless the
//!   variable is set to a non-empty, valid list, and it never sends to a
//!   listed address.
//! * Code that stays on loopback and the own address calls [`optional`]:
//!   the variable may be absent, but an invalid value is still an error
//!   and a listed own address is still refused.
//!
//! Included by path (`#[path = ...] mod dev_exclude;`) from the examples
//! and the tests, so there is one parser for both.

#![allow(dead_code)]

use std::net::Ipv4Addr;

use lanring_core::Mac;
use lanring_core::addr::RangeSpec;

/// The environment variable.
pub const VAR: &str = "LANRING_EXCLUDE";

/// A parsed dev exclude list.
#[derive(Clone, Debug, Default)]
pub struct DevExclude {
    ranges: Vec<RangeSpec>,
}

impl DevExclude {
    /// Parses the list (see the module docs).
    pub fn parse(s: &str) -> Result<DevExclude, String> {
        let mut ranges = Vec::new();
        for tok in s
            .split([',', ';', ' ', '\t', '\n', '\r'])
            .filter(|t| !t.is_empty())
        {
            if let Ok(r) = tok.parse::<RangeSpec>() {
                ranges.push(r);
            } else if tok.parse::<Mac>().is_ok() {
                return Err(format!(
                    "{VAR}: MAC entries are not supported by the dev tools, list IP addresses"
                ));
            } else {
                let shown: String = tok.chars().take(40).collect();
                return Err(format!(
                    "{VAR}: not an IPv4 address, CIDR network or range: {shown}"
                ));
            }
        }
        Ok(DevExclude { ranges })
    }

    /// Whether the list has no entries.
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Whether `ip` is listed.
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        self.ranges.iter().any(|r| r.contains(ip))
    }
}

/// The list, mandatory: an error unless `LANRING_EXCLUDE` is set to a
/// non-empty, valid list. For anything that sends to LAN addresses.
pub fn required() -> Result<DevExclude, String> {
    let raw = std::env::var(VAR).map_err(|_| {
        format!("{VAR} is required for anything that sends to LAN addresses (see the module docs)")
    })?;
    let list = DevExclude::parse(&raw)?;
    if list.is_empty() {
        return Err(format!("{VAR} is empty"));
    }
    Ok(list)
}

/// The list if `LANRING_EXCLUDE` is set (an invalid value is an error),
/// else an empty one. For loopback / own-address code.
pub fn optional() -> Result<DevExclude, String> {
    match std::env::var(VAR) {
        Ok(raw) => DevExclude::parse(&raw),
        Err(std::env::VarError::NotPresent) => Ok(DevExclude::default()),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!("{VAR} is not valid Unicode")),
    }
}
