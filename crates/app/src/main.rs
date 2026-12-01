//! LanRing: a fast LAN scanner that draws the network as a ring (GUI entry
//! point).
//!
//! ```text
//! lanring.exe                    the GUI (scans the current network on start)
//! lanring.exe --cli [TARGET] [options]
//!                                headless scan (lanring-engine's CLI)
//! lanring.exe --demo[=wide]      the synthetic demo network (no network traffic)
//! lanring.exe --script "CMDS"    UI test harness (see harness.rs)
//! lanring.exe --script-file F    same, commands read from a file
//! lanring.exe --live --script …  a scripted run that may scan the real
//!                                network (dev only; see crates/app/README.md)
//! ```
//!
//! Module map: [`app`] (state, frame loop, actions, scans), [`model`] (the
//! network view), [`ring`] (the ring map), [`hosts_table`], [`panels`],
//! [`dialogs`], [`widgets`] (UI), [`theme`] and [`colors`] (look),
//! [`i18n`] (all strings), [`settings`] (persisted), [`harness`] (scripted
//! tests), [`console`] (console for `--cli`), [`support`], and the seam
//! to the OS: [`platform`] (launchers and shell calls through
//! `lanring-win`).
//!
//! `--cli` is routed to `lanring_engine::run_cli` before any window is
//! created; everything else starts the GUI.

#![cfg_attr(not(test), windows_subsystem = "windows")]

mod actions;
mod app;
mod colors;
mod console;
mod dialogs;
mod harness;
mod hosts_table;
mod i18n;
mod icon_art;
mod jobs;
mod model;
mod panels;
mod platform;
mod ring;
mod settings;
mod support;
mod theme;
mod widgets;

use std::path::PathBuf;
use std::sync::Arc;

use eframe::egui;

#[derive(Debug, Default)]
struct Args {
    opts: app::Options,
    help: bool,
}

fn parse_args(args: impl Iterator<Item = std::ffi::OsString>) -> Result<Args, String> {
    let mut out = Args::default();
    let mut it = args.peekable();
    while let Some(a) = it.next() {
        let s = a.to_string_lossy().to_string();
        match s.as_str() {
            "--help" | "-h" | "/?" => out.help = true,
            "--demo" => out.opts.demo = Some(false),
            "--demo=wide" => out.opts.demo = Some(true),
            "--script" => {
                let v = it.next().ok_or("--script needs a command list")?;
                out.opts.script = Some(v.to_string_lossy().into_owned());
            }
            "--script-file" => {
                let f = it.next().ok_or("--script-file needs a path")?;
                let text = std::fs::read_to_string(&f)
                    .map_err(|e| format!("{}: {e}", f.to_string_lossy()))?;
                out.opts.script = Some(text);
            }
            "--live" => out.opts.live = true,
            _ if s.starts_with("--demo=") => {
                return Err(format!("--demo takes no value but \"wide\": {s}"));
            }
            _ if s.starts_with('-') => return Err(format!("unknown option {s}")),
            _ => return Err(format!("unexpected argument {s}")),
        }
    }
    if out.opts.live && (out.opts.script.is_none() || out.opts.demo.is_some()) {
        return Err("--live is for scripted runs on the real network: \
            it needs --script or --script-file and no --demo"
            .into());
    }
    Ok(out)
}

const HELP: &str = "LanRing - a fast LAN scanner that draws your network as a ring

usage: lanring.exe                     the window (scans the current network)
       lanring.exe --cli [TARGET] ...  headless scan; lanring.exe --cli --help
       lanring.exe --demo[=wide]       the synthetic demo network (no traffic)
       lanring.exe --script \"CMDS\" | --script-file FILE
                                       UI test harness (with --demo)
       lanring.exe --live --script ...  a scripted run on the real network
                                       (development; needs an exclude list)";

/// GPU setup, as in RingScan: a 2D view needs no discrete GPU, so prefer the
/// low-power adapter and ask wgpu's allocator for small memory blocks.
/// `WGPU_POWER_PREF` still overrides the adapter choice. On Windows only
/// the DX12 backend is compiled in; DX12 falls back to the WARP software
/// adapter on machines without a usable GPU.
fn wgpu_options() -> eframe::egui_wgpu::WgpuConfiguration {
    use eframe::egui_wgpu::{WgpuConfiguration, WgpuSetup, WgpuSetupCreateNew};
    use eframe::wgpu;
    let mut setup = WgpuSetupCreateNew::without_display_handle();
    setup.power_preference =
        wgpu::PowerPreference::from_env().unwrap_or(wgpu::PowerPreference::LowPower);
    let base = Arc::clone(&setup.device_descriptor);
    setup.device_descriptor = Arc::new(move |adapter| wgpu::DeviceDescriptor {
        memory_hints: wgpu::MemoryHints::MemoryUsage,
        ..base(adapter)
    });
    WgpuConfiguration {
        wgpu_setup: WgpuSetup::CreateNew(setup),
        ..Default::default()
    }
}

/// `%TEMP%\lanring-dev\script-state.ron`: scripted runs keep their
/// settings and window state there instead of the user's real profile
/// (eframe's `persistence_path` is the RON file itself).
fn script_state_file() -> PathBuf {
    std::env::temp_dir()
        .join("lanring-dev")
        .join("script-state.ron")
}

/// `%TEMP%\lanring-crash.txt`: where the panic hook writes its note.
fn crash_file() -> PathBuf {
    std::env::temp_dir().join("lanring-crash.txt")
}

/// The text of a crash note: version, thread, location and message only
/// (no paths beyond the source file, nothing from the network).
fn crash_note(info: &std::panic::PanicHookInfo<'_>) -> String {
    let msg = info
        .payload()
        .downcast_ref::<&str>()
        .map(|s| s.to_string())
        .or_else(|| info.payload().downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "(no message)".into());
    let loc = info
        .location()
        .map(|l| format!("{}:{}", l.file(), l.line()))
        .unwrap_or_default();
    let thread = std::thread::current()
        .name()
        .unwrap_or("unnamed")
        .to_string();
    format!(
        "LanRing {} crashed (thread {thread}) at {loc}:\n{msg}\n",
        env!("CARGO_PKG_VERSION")
    )
}

/// The release build aborts on a panic (`panic = "abort"`): leave a short
/// note in `%TEMP%` first (local only, never sent anywhere), then let the
/// default hook print to stderr.
fn install_panic_hook() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = std::fs::write(crash_file(), crash_note(info));
        default(info);
    }));
}

fn main() -> eframe::Result {
    install_panic_hook();
    lanring_win::disable_error_dialogs();
    let raw: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if raw.iter().any(|a| a == "--cli") {
        let console = console::attach();
        let args: Vec<String> = raw
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let code = lanring_engine::run_cli(&args);
        console.finish();
        std::process::exit(code);
    }
    let args = match parse_args(raw.into_iter()) {
        Ok(a) => a,
        Err(e) => {
            let console = console::attach();
            eprintln!("lanring: {e}\n\n{HELP}");
            console.finish();
            std::process::exit(2);
        }
    };
    if args.help {
        let console = console::attach();
        println!("{HELP}");
        console.finish();
        return Ok(());
    }
    let scripted = args.opts.script.is_some();
    // LANRING_KEEP_STATE=1 keeps the scripted runs' state file between
    // runs (and loads/saves settings there) to test persistence.
    let keep_state = scripted && std::env::var_os("LANRING_KEEP_STATE").is_some();
    let icon = egui::IconData {
        rgba: icon_art::render(64),
        width: 64,
        height: 64,
    };
    let viewport = egui::ViewportBuilder::default()
        .with_title("LanRing")
        .with_app_id("LanRing")
        .with_inner_size([1360.0, 840.0])
        .with_min_inner_size([820.0, 560.0])
        .with_icon(Arc::new(icon));
    let mut native = eframe::NativeOptions {
        viewport,
        multisampling: 4,
        centered: true,
        persist_window: !scripted || keep_state,
        wgpu_options: wgpu_options(),
        ..Default::default()
    };
    if scripted {
        let file = script_state_file();
        if !keep_state {
            // Start every scripted run from the same (default) state.
            let _ = std::fs::remove_file(&file);
        }
        native.persistence_path = Some(file);
    }
    let mut opts = args.opts;
    opts.keep_state = keep_state;
    let result = eframe::run_native(
        "LanRing",
        native,
        Box::new(move |cc| Ok(Box::new(app::App::new(cc, opts)))),
    );
    if let Err(e) = &result {
        // A GUI-subsystem program has no visible stderr: say it in a box
        // (e.g. no usable Direct3D 12 adapter, not even WARP).
        fatal_message(&format!("LanRing could not start:\n\n{e}"));
    }
    result
}

/// Shows a modal error message box (Windows) or prints to stderr.
fn fatal_message(text: &str) {
    eprintln!("lanring: {text}");
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};
        let wide = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
        let (text, title) = (wide(text), wide("LanRing"));
        // SAFETY: NUL-terminated UTF-16 strings, no owner window.
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                text.as_ptr(),
                title.as_ptr(),
                MB_OK | MB_ICONERROR,
            )
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(v: &[&str]) -> Result<Args, String> {
        parse_args(v.iter().map(std::ffi::OsString::from))
    }

    #[test]
    fn args() {
        let a = parse(&["--demo", "--script", "quit"]).unwrap();
        assert_eq!(a.opts.demo, Some(false));
        assert_eq!(a.opts.script.as_deref(), Some("quit"));
        assert_eq!(parse(&["--demo=wide"]).unwrap().opts.demo, Some(true));
        assert!(parse(&["--demo=5000"]).is_err());
        assert!(parse(&["--bogus"]).is_err());
        assert!(parse(&["192.168.1.0/24"]).is_err());
        assert!(parse(&["--script"]).is_err());
        assert!(parse(&["/?"]).unwrap().help);
        assert!(parse(&[]).unwrap().opts.demo.is_none());
        // --live only for a script on the real network.
        let a = parse(&["--live", "--script", "quit"]).unwrap();
        assert!(a.opts.live && a.opts.demo.is_none());
        assert!(parse(&["--live"]).is_err());
        assert!(parse(&["--live", "--demo", "--script", "quit"]).is_err());
        assert!(!parse(&["--script", "quit"]).unwrap().opts.live);
    }

    #[test]
    fn crash_notes_name_the_place() {
        let prev = std::panic::take_hook();
        let note = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let n2 = std::sync::Arc::clone(&note);
        std::panic::set_hook(Box::new(move |info| {
            *n2.lock().unwrap() = crash_note(info);
        }));
        let _ = std::panic::catch_unwind(|| panic!("boom {}", 42));
        std::panic::set_hook(prev);
        let note = note.lock().unwrap().clone();
        assert!(note.starts_with("LanRing "), "{note}");
        assert!(note.contains("boom 42"), "{note}");
        assert!(note.contains("main.rs:"), "{note}");
        assert!(crash_file().ends_with("lanring-crash.txt"));
    }
}
