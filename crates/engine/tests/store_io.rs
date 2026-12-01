//! `known.json` IO (SPEC.md §5): atomic writes, corrupt and newer files,
//! two writers.

mod common;

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use lanring_core::known::{DeviceKey, KnownStore};
use lanring_core::synth::{DEMO_NOW, demo_known_store, demo_network};
use lanring_engine::ScanRequest;
use lanring_engine::store::{
    DATA_DIR_ENV, FILE_NAME, KnownFile, LoadReport, StoreError, data_dir_from,
};

/// A fresh scratch directory under the system temp dir.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        static N: AtomicU32 = AtomicU32::new(0);
        let p = std::env::temp_dir().join(format!(
            "lanring-engine-test-{}-{tag}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Scratch(p)
    }

    fn file(&self) -> KnownFile {
        KnownFile::new(self.0.join("data").join(FILE_NAME))
    }

    fn entries(&self, dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn demo_store() -> KnownStore {
    demo_known_store(&demo_network(42, false))
}

#[test]
fn data_dir_override_and_appdata() {
    let env = |vars: &'static [(&'static str, &'static str)]| {
        move |k: &str| {
            vars.iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| OsString::from(*v))
        }
    };
    assert_eq!(
        data_dir_from(env(&[(DATA_DIR_ENV, "/tmp/x"), ("APPDATA", "/a")])),
        Some(PathBuf::from("/tmp/x"))
    );
    assert_eq!(
        data_dir_from(env(&[(DATA_DIR_ENV, ""), ("APPDATA", "/a")])),
        Some(PathBuf::from("/a").join("LanRing").join("data"))
    );
    assert_eq!(data_dir_from(env(&[])), None);
}

#[test]
fn missing_file_save_and_reload() {
    let dir = Scratch::new("roundtrip");
    let f = dir.file();
    let (mut store, report) = f.load().unwrap();
    assert_eq!(report, LoadReport::Missing);
    assert!(store.networks.is_empty());
    store = demo_store();
    let r = f.save(&mut store).unwrap();
    assert!(!r.merged && r.corrupt_moved.is_none());
    // Written atomically: the store and nothing else (no temp file left).
    assert_eq!(
        dir.entries(&dir.0.join("data")),
        vec![FILE_NAME.to_string()]
    );
    let (again, report) = f.load().unwrap();
    assert_eq!(report, LoadReport::Loaded);
    assert_eq!(again.networks, store.networks);
    // Saving again replaces the file in place.
    let r = f.save(&mut store).unwrap();
    assert!(r.merged);
    assert_eq!(
        dir.entries(&dir.0.join("data")),
        vec![FILE_NAME.to_string()]
    );
}

#[test]
fn corrupt_file_is_moved_aside() {
    let dir = Scratch::new("corrupt");
    let f = dir.file();
    fs::create_dir_all(f.path().parent().unwrap()).unwrap();
    fs::write(f.path(), b"{\"networks\": [ not json").unwrap();
    let (store, report) = f.load().unwrap();
    assert!(store.networks.is_empty());
    let LoadReport::Corrupt { moved_to, error } = report else {
        panic!("{report:?}");
    };
    assert!(!error.is_empty());
    let name = moved_to.file_name().unwrap().to_string_lossy().into_owned();
    assert!(name.starts_with("known.json.bad-"), "{name}");
    // The user's bytes are kept, the store's name is free again.
    assert_eq!(fs::read(&moved_to).unwrap(), b"{\"networks\": [ not json");
    assert!(!f.path().exists());

    // A file that turns corrupt between load and save is moved aside too,
    // and two of them in one second get distinct names.
    let mut store = demo_store();
    fs::write(f.path(), b"\xFF\xFE garbage").unwrap();
    let r = f.save(&mut store).unwrap();
    let moved = r.corrupt_moved.unwrap();
    assert_ne!(moved, moved_to);
    assert!(moved.exists());
    assert_eq!(f.load().unwrap().0.networks, store.networks);
}

#[test]
fn newer_file_is_left_alone() {
    let dir = Scratch::new("toonew");
    let f = dir.file();
    fs::create_dir_all(f.path().parent().unwrap()).unwrap();
    let newer = br#"{"version": 99, "networks": []}"#;
    fs::write(f.path(), newer).unwrap();
    assert!(matches!(f.load(), Err(StoreError::TooNew(99))));
    let mut store = demo_store();
    assert!(matches!(f.save(&mut store), Err(StoreError::TooNew(99))));
    assert_eq!(fs::read(f.path()).unwrap(), newer);
}

#[test]
fn two_writers_merge() {
    let dir = Scratch::new("writers");
    let f = dir.file();
    let mut seed = demo_store();
    f.save(&mut seed).unwrap();
    let net_id = seed.networks[0].id.clone();
    let keys: Vec<DeviceKey> = seed.networks[0].devices.iter().map(|d| d.key).collect();
    let (x, y) = (keys[0], keys[1]);

    // Two processes load the same file.
    let (mut a, _) = f.load().unwrap();
    let (mut b, _) = f.load().unwrap();
    // A renames X and saves.
    assert!(a.rename(&net_id, &x, Some("Alice laptop")));
    f.save(&mut a).unwrap();
    assert!(!a.has_pending(), "clear_pending after the write");
    // B, still holding the old copy, renames Y and records a scan.
    assert!(b.rename(&net_id, &y, Some("Bob phone")));
    let sim = common::demo(42);
    let (summary, _) = common::run(
        &sim,
        ScanRequest {
            known: Some(Arc::new(b.clone())),
            ..ScanRequest::default()
        },
    );
    let outcome = f.record(&mut b, &summary, DEMO_NOW).unwrap().unwrap();
    assert_eq!(outcome.network_id, net_id);
    assert!(!outcome.new_devices.is_empty(), "the demo has new devices");
    assert!(!b.has_pending());

    // Both renames and the scan are in the file.
    let (disk, _) = f.load().unwrap();
    let net = disk.network(&net_id).unwrap();
    assert_eq!(
        net.device(&x).unwrap().custom_name.as_deref(),
        Some("Alice laptop")
    );
    assert_eq!(
        net.device(&y).unwrap().custom_name.as_deref(),
        Some("Bob phone")
    );
    for k in &outcome.new_devices {
        assert!(net.device(k).is_some());
    }
    assert_eq!(net.scans, seed.networks[0].scans + 1);
}

/// Many writers that load the same file and save at the same moment (the
/// GUI and a `--remember` run): the lock file makes them take turns, so
/// every rename survives and no lock or temporary file is left behind.
#[test]
fn concurrent_writers_lose_nothing() {
    let dir = Scratch::new("concurrent");
    let f = dir.file();
    let mut seed = demo_store();
    f.save(&mut seed).unwrap();
    let net_id = seed.networks[0].id.clone();
    let keys: Vec<DeviceKey> = seed.networks[0].devices.iter().map(|d| d.key).collect();
    let n = keys.len().min(8);
    assert!(n >= 4);
    let barrier = Arc::new(std::sync::Barrier::new(n));
    let threads: Vec<_> = keys
        .iter()
        .take(n)
        .enumerate()
        .map(|(i, k)| {
            let f = f.clone();
            let k = *k;
            let net_id = net_id.clone();
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                let (mut s, _) = f.load().unwrap();
                assert!(s.rename(&net_id, &k, Some(&format!("writer {i}"))));
                barrier.wait();
                f.save(&mut s).unwrap();
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    let (disk, _) = f.load().unwrap();
    let net = disk.network(&net_id).unwrap();
    for (i, k) in keys.iter().take(n).enumerate() {
        assert_eq!(
            net.device(k).unwrap().custom_name.as_deref(),
            Some(format!("writer {i}").as_str())
        );
    }
    assert_eq!(
        dir.entries(&dir.0.join("data")),
        vec![FILE_NAME.to_string()]
    );
}
