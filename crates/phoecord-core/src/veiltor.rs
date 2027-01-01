//! Live status of the Tor process owned by the Veilcord proxy, shared with the settings windows.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const STATUS_FILE: &str = "veiltor-status.json";
/// A status older than this belongs to a proxy that is no longer running.
pub const STALE_SECS: u64 = 15;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "detail", rename_all = "lowercase")]
pub enum TorStatus {
    #[default]
    Stopped,
    Starting,
    Bootstrapping(u8),
    Ready,
    Error(String),
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TorSnapshot {
    pub status: TorStatus,
    pub port: u16,
    pub external: bool,
    pub updated: u64,
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub fn status_path(data: &Path) -> PathBuf {
    data.join(STATUS_FILE)
}

/// Publishes the status without forcing a disk sync: it is only live information.
pub fn publish(data: &Path, snapshot: &TorSnapshot) -> std::io::Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    fs::create_dir_all(data)?;
    let tmp = data.join(format!(
        ".veiltor-status-{}-{}.tmp",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let bytes = serde_json::to_vec(snapshot).map_err(std::io::Error::other)?;
    let result = fs::write(&tmp, bytes).and_then(|()| fs::rename(&tmp, status_path(data)));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// The current status, or `None` when no proxy is publishing one.
pub fn read(data: &Path) -> Option<TorSnapshot> {
    let bytes = fs::read(status_path(data)).ok()?;
    let s: TorSnapshot = serde_json::from_slice(&bytes).ok()?;
    if s.status == TorStatus::Stopped || now().saturating_sub(s.updated) > STALE_SECS {
        return None;
    }
    Some(s)
}

pub const IN_PROCESS_FILE: &str = "veiltor-in-process";
/// A marker older than this belongs to a launch that is no longer refreshing it.
pub const IN_PROCESS_STALE_SECS: u64 = 15;

/// Written by a launch whose client runs in-process (no proxy, so no built-in Tor).
pub fn mark_in_process(data: &Path) -> std::io::Result<()> {
    fs::create_dir_all(data)?;
    fs::write(data.join(IN_PROCESS_FILE), now().to_string())
}

pub fn clear_in_process(data: &Path) {
    let _ = fs::remove_file(data.join(IN_PROCESS_FILE));
}

/// Whether a client started in-process is still running: such a client does not use the proxy,
/// so Tor mode only applies after Discord is restarted.
pub fn in_process_active(data: &Path) -> bool {
    let Ok(text) = fs::read_to_string(data.join(IN_PROCESS_FILE)) else {
        return false;
    };
    let Ok(updated) = text.trim().parse::<u64>() else {
        return false;
    };
    now().saturating_sub(updated) <= IN_PROCESS_STALE_SECS
}

/// Keeps the in-process marker fresh while the client runs and removes it afterwards.
pub struct InProcessMarker {
    data: PathBuf,
    stop: std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl InProcessMarker {
    pub fn start(data: PathBuf) -> Self {
        let _ = mark_in_process(&data);
        let stop = std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let (d, s) = (data.clone(), stop.clone());
        let thread = std::thread::Builder::new()
            .name("veiltor-in-process".into())
            .spawn(move || {
                loop {
                    let guard = s.0.lock().unwrap_or_else(|e| e.into_inner());
                    let (guard, _) =
                        s.1.wait_timeout(guard, std::time::Duration::from_secs(4))
                            .unwrap_or_else(|e| e.into_inner());
                    if *guard {
                        break;
                    }
                    drop(guard);
                    let _ = mark_in_process(&d);
                }
            })
            .ok();
        Self { data, stop, thread }
    }
}

impl Drop for InProcessMarker {
    fn drop(&mut self) {
        {
            let mut stopped = self.stop.0.lock().unwrap_or_else(|e| e.into_inner());
            *stopped = true;
            self.stop.1.notify_all();
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        clear_in_process(&self.data);
    }
}

/// Parses `Bootstrapped XX% (...)` from a Tor log line.
pub fn parse_bootstrap(line: &str) -> Option<u8> {
    let i = line.find("Bootstrapped ")?;
    let rest = &line[i + "Bootstrapped ".len()..];
    let end = rest.find('%')?;
    let digits = &rest[..end];
    if digits.is_empty() || digits.len() > 3 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u8>().ok().filter(|n| *n <= 100)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bootstrap_progress() {
        assert_eq!(
            parse_bootstrap("Dec 27 17:21:31.000 [notice] Bootstrapped 0% (starting): Starting"),
            Some(0)
        );
        assert_eq!(
            parse_bootstrap("[notice] Bootstrapped 45% (requesting_descriptors): Asking"),
            Some(45)
        );
        assert_eq!(parse_bootstrap("Bootstrapped 100% (done): Done"), Some(100));
        for bad in [
            "",
            "Bootstrapped",
            "Bootstrapped %",
            "Bootstrapped 101% (done)",
            "Bootstrapped -1%",
            "Bootstrapped +5%",
            "Bootstrapped xx%",
            "Bootstrapped 999999%",
            "[warn] Problem bootstrapping. Stuck at 10% (conn)",
        ] {
            assert_eq!(parse_bootstrap(bad), None, "{bad}");
        }
    }

    #[test]
    fn in_process_marker_is_seen_until_cleared_or_stale() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!in_process_active(dir.path()));
        mark_in_process(dir.path()).unwrap();
        assert!(in_process_active(dir.path()));
        fs::write(
            dir.path().join(IN_PROCESS_FILE),
            now().saturating_sub(IN_PROCESS_STALE_SECS + 1).to_string(),
        )
        .unwrap();
        assert!(!in_process_active(dir.path()));
        let marker = InProcessMarker::start(dir.path().to_path_buf());
        assert!(in_process_active(dir.path()));
        drop(marker);
        assert!(!in_process_active(dir.path()));
        assert!(!dir.path().join(IN_PROCESS_FILE).exists());
    }
    #[test]

    fn published_status_round_trips_and_expires() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(read(dir.path()), None);
        let mut s = TorSnapshot {
            status: TorStatus::Bootstrapping(45),
            port: 9050,
            external: false,
            updated: now(),
        };
        publish(dir.path(), &s).unwrap();
        assert_eq!(read(dir.path()), Some(s.clone()));
        s.status = TorStatus::Ready;
        publish(dir.path(), &s).unwrap();
        assert_eq!(read(dir.path()).unwrap().status, TorStatus::Ready);
        s.updated = now().saturating_sub(STALE_SECS + 1);
        publish(dir.path(), &s).unwrap();
        assert_eq!(read(dir.path()), None);
        s.updated = now();
        s.status = TorStatus::Stopped;
        publish(dir.path(), &s).unwrap();
        assert_eq!(read(dir.path()), None);
    }
}
