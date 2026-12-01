//! # lanring-win
//!
//! Thin, safe wrappers over the Windows APIs LanRing needs (SPEC.md §1.2):
//!
//! * [`adapters`]: network adapters with their IPv4 networks, gateway,
//!   DNS servers, metric and medium;
//! * [`neighbors`]: the neighbor (ARP) table;
//! * [`icmp`]: asynchronous ICMP echo from one alertable thread;
//! * [`dns`]: asynchronous DNS PTR queries to chosen servers;
//! * [`wsa`], [`udp`], [`tcp`]: Winsock setup, UDP from ephemeral ports,
//!   non-blocking TCP connect probes;
//! * [`http`]: bounded HTTP GETs (std) and HTTPS GETs (WinHTTP);
//! * [`wol`]: Wake-on-LAN magic packets;
//! * [`console`]: the Ctrl+C handler of the command line;
//! * [`shell`]: open a LAN web page or `\\host`, start SSH / ping /
//!   Remote Desktop, the clipboard (the GUI's launchers);
//! * [`process`]: elevation, UI language, error dialogs.
//!
//! The crate deals in raw data only: IPv4 addresses are
//! [`std::net::Ipv4Addr`] and MAC addresses `[u8; 6]`; protocol meaning
//! lives in `lanring-core`.
//!
//! Conventions (as in RingScan's `ringscan-win`):
//!
//! * **Portable surface, Windows body.** Every public item exists on every
//!   target. The real code sits behind `#[cfg(windows)]`; elsewhere
//!   functions return [`std::io::ErrorKind::Unsupported`], an empty list or
//!   `false`, so the workspace type-checks and its pure logic is tested on
//!   Linux.
//! * **windows-sys only**, no `windows` crate. Every `unsafe` block has a
//!   `// SAFETY:` comment.
//! * **Standard user only.** Nothing here needs administrator rights, and
//!   nothing listens or binds a fixed port (`scripts/check-net-rules.sh`).

pub mod adapters;
pub mod console;
pub mod dns;
pub mod http;
pub mod icmp;
pub mod neighbors;
pub mod process;
pub mod shell;
pub mod tcp;
pub mod udp;
pub mod wol;
pub mod wsa;

#[cfg(windows)]
mod com;
#[cfg(windows)]
mod sys;
#[cfg(all(test, windows))]
mod test_util;

pub use process::{disable_error_dialogs, is_elevated, ui_lang_ukrainian};
