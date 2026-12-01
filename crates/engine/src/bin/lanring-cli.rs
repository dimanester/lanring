//! Console build of LanRing's headless scanner (`lanring.exe --cli ...`
//! runs the same code from the GUI binary).
//!
//! ```text
//! lanring-cli [TARGET] [--json|--csv] [--no-ports] [--exclude <list>] ...
//! lanring-cli --list-adapters
//! lanring-cli --wake <MAC> [--broadcast <ip>]
//! ```
//!
//! See `lanring-cli --help` and SPEC.md §6.

fn main() {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    std::process::exit(lanring_engine::run_cli(&args));
}
