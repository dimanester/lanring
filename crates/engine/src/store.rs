//! `known.json` on disk (SPEC.md §5).
//!
//! The file lives in `%APPDATA%\LanRing\data\known.json`;
//! `LANRING_DATA_DIR` overrides the directory (tests, scripted runs). The
//! logic (identity, matching, new devices, the edit journal) is
//! `lanring_core::known`; this module only moves bytes:
//!
//! * [`KnownFile::load`]: a missing file is an empty store; a file that is
//!   not a store is renamed to `known.json.bad-<unix seconds>` and reported
//!   ([`LoadReport::Corrupt`]), so the next write starts clean and the
//!   user's data is kept for inspection; a file from a newer LanRing is
//!   refused ([`StoreError::TooNew`]) and never overwritten.
//! * [`KnownFile::save`]: re-reads the file, merges it in
//!   ([`KnownStore::merge_from_disk`]: another writer, the GUI or
//!   `lanring-cli --remember`, may have changed it since this process
//!   loaded it), writes a temporary file next to it, flushes it and
//!   renames it over the old one (atomic on NTFS and POSIX file systems:
//!   a reader sees the old or the new file, never half of one), then
//!   calls [`KnownStore::clear_pending`].
//! * [`KnownFile::record`]: records a completed scan
//!   ([`KnownStore::record_scan`]) and saves.
//!
//! Re-read, merge and rename run under a lock file next to the store
//! (`known.json.lock`, created with `create_new`, removed after the
//! write), so two writers (the GUI and `lanring-cli --remember`) that
//! save at the same moment take turns instead of one overwriting the
//! other's merge. A lock older than [`LOCK_STALE_SECS`] is left from a
//! writer that died and is removed; after [`LOCK_WAIT_MS`] a save goes
//! ahead without the lock rather than fail. On Windows a rename over a
//! file that a scanner or indexer holds open fails with "access denied"
//! for a moment, so the rename is retried a few times.

use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use lanring_core::known::{KnownStore, LoadError, ScanOutcome};

use crate::scan::ScanSummary;

/// Overrides the data directory.
pub const DATA_DIR_ENV: &str = "LANRING_DATA_DIR";
/// The store's file name.
pub const FILE_NAME: &str = "known.json";
/// How long a save waits for another writer's lock.
pub const LOCK_WAIT_MS: u64 = 3000;
/// A lock file older than this is from a writer that died.
pub const LOCK_STALE_SECS: u64 = 30;
/// Rename attempts when the target is busy (Windows "access denied").
const RENAME_TRIES: u32 = 10;
const RENAME_GAP_MS: u64 = 50;

/// The data directory: `LANRING_DATA_DIR`, else `%APPDATA%\LanRing\data`.
/// `None` when neither is set.
pub fn data_dir() -> Option<PathBuf> {
    data_dir_from(|k| std::env::var_os(k))
}

/// [`data_dir`] with the environment as a function (testable).
pub fn data_dir_from(env: impl Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    if let Some(d) = env(DATA_DIR_ENV).filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(d));
    }
    let appdata = env("APPDATA").filter(|d| !d.is_empty())?;
    Some(PathBuf::from(appdata).join("LanRing").join("data"))
}

/// Unix seconds now.
pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Why the store could not be read or written.
#[derive(Debug)]
pub enum StoreError {
    /// The file belongs to a newer LanRing (left alone).
    TooNew(u32),
    /// A file system error.
    Io(io::Error),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::TooNew(v) => write!(f, "{}", LoadError::TooNew(*v)),
            StoreError::Io(e) => write!(f, "known.json: {e}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<io::Error> for StoreError {
    fn from(e: io::Error) -> Self {
        StoreError::Io(e)
    }
}

/// What [`KnownFile::load`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoadReport {
    /// No file yet: an empty store.
    Missing,
    /// Read.
    Loaded,
    /// Not a store: renamed aside, an empty store returned (the GUI shows
    /// a toast).
    Corrupt {
        /// Where the bad file went.
        moved_to: PathBuf,
        /// What was wrong with it.
        error: String,
    },
}

/// What [`KnownFile::save`] did besides writing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SaveReport {
    /// The file on disk had become corrupt and was renamed aside.
    pub corrupt_moved: Option<PathBuf>,
    /// Another writer's version was merged in.
    pub merged: bool,
}

/// The known store's file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownFile {
    path: PathBuf,
}

/// Distinguishes temporary files of one process.
static TMP_SERIAL: AtomicU64 = AtomicU64::new(0);

impl KnownFile {
    /// The store at an explicit path.
    pub fn new(path: impl Into<PathBuf>) -> KnownFile {
        KnownFile { path: path.into() }
    }

    /// The store in [`data_dir`].
    pub fn at_default() -> Option<KnownFile> {
        data_dir().map(|d| KnownFile::new(d.join(FILE_NAME)))
    }

    /// The file's path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reads the store (see the module docs).
    pub fn load(&self) -> Result<(KnownStore, LoadReport), StoreError> {
        match self.read_disk()? {
            Disk::Missing => Ok((KnownStore::new(), LoadReport::Missing)),
            Disk::Store(s) => Ok((s, LoadReport::Loaded)),
            Disk::Corrupt(error) => {
                let moved_to = self.move_aside()?;
                Ok((KnownStore::new(), LoadReport::Corrupt { moved_to, error }))
            }
        }
    }

    /// Merges the file's current content into `store`, writes the result
    /// atomically and clears the edit journal (see the module docs).
    pub fn save(&self, store: &mut KnownStore) -> Result<SaveReport, StoreError> {
        let _lock = SaveLock::acquire(&self.lock_path());
        let mut report = SaveReport::default();
        match self.read_disk()? {
            Disk::Missing => {}
            Disk::Store(disk) => {
                store.merge_from_disk(disk);
                report.merged = true;
            }
            Disk::Corrupt(_) => report.corrupt_moved = Some(self.move_aside()?),
        }
        self.write_atomic(store.to_json().as_bytes())?;
        store.clear_pending();
        Ok(report)
    }

    /// Records a completed scan into `store` and saves it. A cancelled
    /// scan, or one without a network identity, records nothing
    /// (`Ok(None)`).
    pub fn record(
        &self,
        store: &mut KnownStore,
        summary: &ScanSummary,
        now: i64,
    ) -> Result<Option<ScanOutcome>, StoreError> {
        let Some(outcome) = record_summary(store, summary, now) else {
            return Ok(None);
        };
        self.save(store)?;
        Ok(Some(outcome))
    }

    fn read_disk(&self) -> Result<Disk, StoreError> {
        let text = match fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Disk::Missing),
            Err(e) => return Err(e.into()),
        };
        let text = match String::from_utf8(text) {
            Ok(t) => t,
            Err(_) => return Ok(Disk::Corrupt("not UTF-8".into())),
        };
        match KnownStore::from_json(&text) {
            Ok(s) => Ok(Disk::Store(s)),
            Err(LoadError::TooNew(v)) => Err(StoreError::TooNew(v)),
            Err(e) => Ok(Disk::Corrupt(e.to_string())),
        }
    }

    /// Renames the file to `known.json.bad-<ts>` (`-1`, `-2`, … when that
    /// name is taken).
    fn move_aside(&self) -> Result<PathBuf, StoreError> {
        let base = format!("{}.bad-{}", self.file_name(), now_unix());
        let dir = self.dir();
        let mut target = dir.join(&base);
        let mut n = 1;
        while target.exists() {
            target = dir.join(format!("{base}-{n}"));
            n += 1;
        }
        fs::rename(&self.path, &target)?;
        Ok(target)
    }

    fn lock_path(&self) -> PathBuf {
        self.dir().join(format!("{}.lock", self.file_name()))
    }

    fn file_name(&self) -> String {
        self.path.file_name().map_or_else(
            || FILE_NAME.to_string(),
            |n| n.to_string_lossy().into_owned(),
        )
    }

    fn dir(&self) -> PathBuf {
        self.path
            .parent()
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
    }

    /// Writes `bytes` to a temporary file in the same directory, flushes
    /// it to disk and renames it over the store.
    fn write_atomic(&self, bytes: &[u8]) -> Result<(), StoreError> {
        let dir = self.dir();
        fs::create_dir_all(&dir)?;
        let tmp = dir.join(format!(
            "{}.tmp-{}-{}",
            self.file_name(),
            std::process::id(),
            TMP_SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        let result = (|| {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
            drop(f);
            rename_retrying(&tmp, &self.path)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result.map_err(StoreError::from)
    }
}

/// `fs::rename`, retried while the target is busy (another process has
/// it open without delete sharing: Windows reports "access denied").
fn rename_retrying(from: &Path, to: &Path) -> io::Result<()> {
    let mut tries = 0;
    loop {
        match fs::rename(from, to) {
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied && tries + 1 < RENAME_TRIES => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(RENAME_GAP_MS));
            }
            r => return r,
        }
    }
}

/// The writers' lock file (see the module docs); removed on drop.
struct SaveLock {
    path: PathBuf,
}

impl SaveLock {
    /// Takes the lock, waiting up to [`LOCK_WAIT_MS`]; `None` when it
    /// could not be taken (the save goes ahead unlocked).
    fn acquire(path: &Path) -> Option<SaveLock> {
        if let Some(dir) = path.parent() {
            let _ = fs::create_dir_all(dir);
        }
        let start = Instant::now();
        loop {
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
            {
                Ok(mut f) => {
                    let _ = writeln!(f, "{}", std::process::id());
                    return Some(SaveLock {
                        path: path.to_path_buf(),
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    let stale = fs::metadata(path)
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|t| t.elapsed().ok())
                        .is_some_and(|age| age.as_secs() >= LOCK_STALE_SECS);
                    if stale {
                        let _ = fs::remove_file(path);
                        continue;
                    }
                }
                // Not creatable (read-only directory, ...): the write
                // will report the real error.
                Err(_) => return None,
            }
            if start.elapsed() >= Duration::from_millis(LOCK_WAIT_MS) {
                return None;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for SaveLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

enum Disk {
    Missing,
    Store(KnownStore),
    Corrupt(String),
}

/// Records a completed scan into an in-memory store (no IO): the demo's
/// synthetic store and tests. `None` for a cancelled scan or one without
/// a network identity.
pub fn record_summary(
    store: &mut KnownStore,
    summary: &ScanSummary,
    now: i64,
) -> Option<ScanOutcome> {
    if summary.cancelled {
        return None;
    }
    let ident = summary.identity.as_ref()?;
    Some(store.record_scan(ident, &summary.hosts, now))
}
