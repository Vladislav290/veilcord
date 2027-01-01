//! Built-in Tor: starts the bundled Tor client when VeilTunnel is in Tor mode and stops only the
//! process that Veilcord itself started.

use phoecord_core::veiltor::{TorSnapshot, TorStatus, parse_bootstrap};
use phoecord_core::veiltunnel::{TunnelMode, VeilTunnelConfig};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::thread;
use std::time::{Duration, Instant};

const BINARY: &str = if cfg!(windows) { "tor.exe" } else { "tor" };
const MAX_RETRIES: u32 = 3;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Places searched for Tor, in order: beside Veilcord, the user's Veilcord folder, then PATH.
#[derive(Clone, Debug, Default)]
pub struct TorLocations {
    pub exe_dir: Option<PathBuf>,
    pub local_app_data: Option<PathBuf>,
    pub path: Option<OsString>,
}

impl TorLocations {
    pub fn system() -> Self {
        Self {
            exe_dir: std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(Path::to_path_buf)),
            local_app_data: phoecord_core::portable::local_app_data()
                .filter(|p| !p.is_empty())
                .map(PathBuf::from),
            path: std::env::var_os("PATH"),
        }
    }

    pub fn find(&self) -> Option<PathBuf> {
        let bundled = self.exe_dir.iter().map(|d| d.join("tor").join(BINARY));
        let local = self
            .local_app_data
            .iter()
            .map(|d| d.join("Veilcord").join("tor").join(BINARY));
        // Ignore relative PATH entries so the current working directory cannot supply a binary.
        let path = self
            .path
            .iter()
            .flat_map(std::env::split_paths)
            .filter(|d| d.is_absolute())
            .map(|d| d.join(BINARY));
        bundled.chain(local).chain(path).find(|p| is_executable(p))
    }
}

fn is_executable(p: &Path) -> bool {
    let Ok(m) = fs::metadata(p) else {
        return false;
    };
    if !m.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        m.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    true
}

fn geoip(binary: &Path, name: &str) -> Option<PathBuf> {
    let dir = binary.parent()?;
    let mut candidates = vec![dir.join(name)];
    if let Some(parent) = dir.parent() {
        candidates.push(parent.join("data").join(name));
        candidates.push(parent.join("share").join("tor").join(name));
    }
    candidates.into_iter().find(|p| p.is_file())
}

/// Arguments for a client-only Tor that listens on localhost and ignores system Tor settings.
pub fn build_args(binary: &Path, port: u16, tor_data: &Path) -> Vec<OsString> {
    let torrc = tor_data.join("torrc");
    let mut args: Vec<OsString> = Vec::new();
    let mut push = |k: &str, v: &dyn AsOs| {
        args.push(k.into());
        args.push(v.os().to_os_string());
    };
    push("-f", &torrc.as_os_str());
    push("--defaults-torrc", &torrc.as_os_str());
    push("--SocksPort", &format!("127.0.0.1:{port}").as_str());
    push("--DataDirectory", &tor_data.as_os_str());
    push("--AvoidDiskWrites", &"1");
    push("--ClientOnly", &"1");
    push("--ControlPort", &"0");
    push("--SafeLogging", &"1");
    push("--Log", &"notice stdout");
    push(
        "--__OwningControllerProcess",
        &std::process::id().to_string().as_str(),
    );
    if let Some(p) = geoip(binary, "geoip") {
        push("--GeoIPFile", &p.as_os_str());
    }
    if let Some(p) = geoip(binary, "geoip6") {
        push("--GeoIPv6File", &p.as_os_str());
    }
    args
}

trait AsOs {
    fn os(&self) -> &OsStr;
}
impl AsOs for &str {
    fn os(&self) -> &OsStr {
        OsStr::new(self)
    }
}
impl AsOs for &OsStr {
    fn os(&self) -> &OsStr {
        self
    }
}

#[derive(Debug, PartialEq, Eq)]
enum PortState {
    Free,
    Socks,
    Occupied(String),
}

fn probe(port: u16) -> PortState {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut s = match TcpStream::connect_timeout(&addr, Duration::from_millis(300)) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => return PortState::Free,
        Err(e) => {
            // Some systems report a closed local port differently; binding tells whether it is free.
            return match std::net::TcpListener::bind(addr) {
                Ok(_) => PortState::Free,
                Err(_) => PortState::Occupied(e.to_string()),
            };
        }
    };
    let _ = s.set_read_timeout(Some(Duration::from_millis(700)));
    let _ = s.set_write_timeout(Some(Duration::from_millis(700)));
    let mut reply = [0u8; 2];
    match s
        .write_all(&[5, 1, 0])
        .and_then(|()| s.read_exact(&mut reply))
    {
        Ok(()) if reply == [5, 0] => PortState::Socks,
        _ => PortState::Occupied(format!(
            "127.0.0.1:{port} is used by another program, not a SOCKS5 proxy"
        )),
    }
}

#[cfg(windows)]
struct Job(usize);

#[cfg(windows)]
impl Job {
    fn attach(child: &Child) -> io::Result<Job> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::JobObjects::*;
        // SAFETY: an unnamed job with default security; the handle is owned by Job.
        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if job.is_null() {
                return Err(io::Error::last_os_error());
            }
            let owned = Job(job as usize);
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                size_of_val(&info) as u32,
            ) == 0
                || AssignProcessToJobObject(job, child.as_raw_handle() as _) == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(owned)
        }
    }
}

#[cfg(windows)]
impl Drop for Job {
    fn drop(&mut self) {
        // SAFETY: this handle is owned and closed once.
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0 as _);
        }
    }
}

struct OwnedChild {
    child: Child,
    #[cfg(windows)]
    _job: Option<Job>,
}

impl Drop for OwnedChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[derive(Default)]
struct Output {
    status: TorStatus,
    generation: u64,
    last_error: Option<String>,
    port: u16,
    external: bool,
    active: bool,
}

fn apply_line(out: &mut Output, line: &str) {
    if matches!(out.status, TorStatus::Stopped | TorStatus::Error(_)) {
        return;
    }
    if let Some(p) = parse_bootstrap(line) {
        out.status = if p == 100 {
            TorStatus::Ready
        } else {
            TorStatus::Bootstrapping(p)
        };
    } else if let Some(i) = line.find("[err]").or_else(|| line.find("[warn]")) {
        let text = line[i + 6..].trim();
        if !text.is_empty() {
            out.last_error = Some(text.chars().take(300).collect());
        }
    }
}

fn read_output(reader: impl Read, shared: Arc<Mutex<Output>>, generation: u64) {
    let mut reader = BufReader::new(reader);
    let mut line = Vec::new();
    loop {
        let buf = match reader.fill_buf() {
            Ok([]) => break,
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        let end = buf.iter().position(|b| *b == b'\n');
        let n = end.map_or(buf.len(), |i| i + 1);
        let room = 4096usize.saturating_sub(line.len());
        line.extend_from_slice(&buf[..n.min(room)]);
        reader.consume(n);
        if end.is_some() {
            let text = String::from_utf8_lossy(&line);
            let mut out = lock(&shared);
            if out.generation != generation {
                return;
            }
            apply_line(&mut out, text.trim_end());
            line.clear();
        }
    }
    if !line.is_empty() {
        let mut out = lock(&shared);
        if out.generation == generation {
            apply_line(&mut out, String::from_utf8_lossy(&line).trim_end());
        }
    }
}

#[derive(Default)]
struct Inner {
    active: Option<u16>,
    child: Option<OwnedChild>,
    retries: u32,
    retry_at: Option<Instant>,
    last_probe: Option<Instant>,
    closed: bool,
}

/// Owns at most one Tor child process. An existing SOCKS5 listener is reused and never stopped.
pub struct TorManager {
    inner: Mutex<Inner>,
    out: Arc<Mutex<Output>>,
    locations: TorLocations,
    data: PathBuf,
    publish: bool,
    published: Mutex<Option<TorSnapshot>>,
    #[cfg(test)]
    test_binary: Option<PathBuf>,
}

static MANAGED: Mutex<Vec<Weak<Mutex<Output>>>> = Mutex::new(Vec::new());

impl TorManager {
    pub fn new(data: PathBuf, locations: TorLocations, publish: bool) -> Self {
        let out = Arc::new(Mutex::new(Output::default()));
        if publish {
            let mut m = lock(&MANAGED);
            m.retain(|w| w.strong_count() > 0);
            m.push(Arc::downgrade(&out));
        }
        Self {
            inner: Mutex::new(Inner::default()),
            out,
            locations,
            data,
            publish,
            published: Mutex::new(None),
            #[cfg(test)]
            test_binary: None,
        }
    }

    pub fn status(&self) -> TorStatus {
        lock(&self.out).status.clone()
    }

    pub fn child_pid(&self) -> Option<u32> {
        lock(&self.inner).child.as_ref().map(|c| c.child.id())
    }

    /// Applies the current tunnel configuration and checks the running process.
    pub fn sync(&self, cfg: &VeilTunnelConfig) {
        let mut inner = lock(&self.inner);
        if inner.closed {
            return;
        }
        if cfg.mode != TunnelMode::Tor {
            if inner.active.is_some() || self.status() != TorStatus::Stopped {
                self.stop_locked(&mut inner);
            }
        } else if inner.active != Some(cfg.socks_port) {
            self.stop_locked(&mut inner);
            inner.active = Some(cfg.socks_port);
            self.start_locked(&mut inner, cfg.socks_port);
        } else {
            self.poll_locked(&mut inner, cfg.socks_port);
        }
        self.publish_locked();
    }

    /// Starts Tor on the configured port, or reuses an existing SOCKS5 listener.
    pub fn start(&self, port: u16) {
        self.sync(&VeilTunnelConfig {
            mode: TunnelMode::Tor,
            socks_port: port,
            ..Default::default()
        });
    }

    /// Stops the Tor process Veilcord started. External listeners are left running.
    pub fn stop(&self) {
        let mut inner = lock(&self.inner);
        self.stop_locked(&mut inner);
        self.publish_locked();
    }

    /// Final shutdown: later configuration checks cannot start Tor again.
    pub fn shutdown(&self) {
        let mut inner = lock(&self.inner);
        inner.closed = true;
        self.stop_locked(&mut inner);
        self.publish_locked();
    }

    fn stop_locked(&self, inner: &mut Inner) {
        {
            let mut out = lock(&self.out);
            out.generation += 1;
            out.status = TorStatus::Stopped;
            out.last_error = None;
            out.external = false;
            out.active = false;
        }
        inner.child.take();
        inner.active = None;
        inner.retries = 0;
        inner.retry_at = None;
        inner.last_probe = None;
    }

    fn fail(&self, inner: &mut Inner, message: String, retry: bool) {
        inner.child.take();
        {
            let mut out = lock(&self.out);
            out.generation += 1;
            out.external = false;
            out.status = TorStatus::Error(message.clone());
        }
        tracing::warn!("Tor: {message}");
        if retry && inner.retries < MAX_RETRIES {
            inner.retries += 1;
            inner.retry_at =
                Some(Instant::now() + Duration::from_secs(5 * u64::from(inner.retries)));
        } else {
            inner.retry_at = None;
        }
    }

    fn start_locked(&self, inner: &mut Inner, port: u16) {
        inner.retry_at = None;
        let generation = {
            let mut out = lock(&self.out);
            out.generation += 1;
            out.status = TorStatus::Starting;
            out.last_error = None;
            out.port = port;
            out.external = false;
            out.active = true;
            out.generation
        };
        self.publish_locked();
        if port < 1024 {
            self.fail(
                inner,
                format!("Tor port {port} must be between 1024 and 65535"),
                false,
            );
            return;
        }
        match probe(port) {
            PortState::Socks => {
                let mut out = lock(&self.out);
                out.external = true;
                out.status = TorStatus::Ready;
                inner.last_probe = Some(Instant::now());
                tracing::info!("Tor: reusing the SOCKS5 listener on 127.0.0.1:{port}");
                return;
            }
            PortState::Occupied(why) => {
                self.fail(inner, why, true);
                return;
            }
            PortState::Free => {}
        }
        let found = self.locations.find();
        #[cfg(test)]
        let found = self.test_binary.clone().or(found);
        let Some(binary) = found else {
            self.fail(
                inner,
                "Tor was not found. Extract the complete Veilcord archive, including the tor folder."
                    .into(),
                false,
            );
            return;
        };
        match self.spawn(&binary, port, generation) {
            Ok(child) => {
                inner.child = Some(child);
                tracing::info!("Tor: started the built-in Tor client on 127.0.0.1:{port}");
            }
            Err(e) => self.fail(inner, format!("Could not start Tor: {e}"), true),
        }
    }

    fn spawn(&self, binary: &Path, port: u16, generation: u64) -> io::Result<OwnedChild> {
        let dir = std::path::absolute(self.data.join("tor"))?;
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        }
        fs::write(dir.join("torrc"), b"# Managed by Veilcord\n")?;
        let mut cmd = crate::process::command(binary);
        cmd.args(build_args(binary, port, &dir))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(parent) = binary.parent() {
            cmd.current_dir(parent);
            #[cfg(target_os = "linux")]
            if parent.join("libevent-2.1.so.7").is_file() {
                let mut libs = parent.as_os_str().to_os_string();
                if let Some(old) = std::env::var_os("LD_LIBRARY_PATH") {
                    libs.push(":");
                    libs.push(old);
                }
                cmd.env("LD_LIBRARY_PATH", libs);
            }
        }
        let mut attempts = 0;
        let child = loop {
            match cmd.spawn() {
                Err(e) if cfg!(unix) && e.raw_os_error() == Some(26) && attempts < 5 => {
                    // ETXTBSY: another thread forked while the executable was being written.
                    attempts += 1;
                    thread::sleep(Duration::from_millis(20));
                }
                other => break other?,
            }
        };
        #[cfg(windows)]
        let job = match Job::attach(&child) {
            Ok(j) => Some(j),
            Err(e) => {
                tracing::warn!("Tor: Windows job object unavailable: {e}");
                None
            }
        };
        let mut owned = OwnedChild {
            child,
            #[cfg(windows)]
            _job: job,
        };
        if let Some(stdout) = owned.child.stdout.take() {
            let out = self.out.clone();
            thread::Builder::new()
                .name("veiltor-stdout".into())
                .spawn(move || read_output(stdout, out, generation))?;
        }
        if let Some(stderr) = owned.child.stderr.take() {
            let out = self.out.clone();
            thread::Builder::new()
                .name("veiltor-stderr".into())
                .spawn(move || read_output(stderr, out, generation))?;
        }
        Ok(owned)
    }

    fn poll_locked(&self, inner: &mut Inner, port: u16) {
        let exited = match inner.child.as_mut() {
            Some(c) => match c.child.try_wait() {
                Ok(Some(status)) => Some(status.to_string()),
                Ok(None) => None,
                Err(e) => Some(e.to_string()),
            },
            None => None,
        };
        if let Some(status) = exited {
            let detail = lock(&self.out).last_error.clone();
            let message = match detail {
                Some(d) => format!("Tor stopped ({status}): {d}"),
                None => format!("Tor stopped unexpectedly ({status})"),
            };
            self.fail(inner, message, true);
            return;
        }
        let external = lock(&self.out).external;
        if external
            && inner
                .last_probe
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(5))
        {
            inner.last_probe = Some(Instant::now());
            let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
            if TcpStream::connect_timeout(&addr, Duration::from_millis(300)).is_err() {
                tracing::info!("Tor: the external SOCKS5 listener stopped; starting built-in Tor");
                self.start_locked(inner, port);
            }
            return;
        }
        if inner.retry_at.is_some_and(|t| Instant::now() >= t) {
            self.start_locked(inner, port);
        }
    }

    fn publish_locked(&self) {
        if !self.publish {
            return;
        }
        let (status, port, external, active) = {
            let out = lock(&self.out);
            (out.status.clone(), out.port, out.external, out.active)
        };
        let mut published = lock(&self.published);
        if !active && published.is_none() {
            return;
        }
        let now = phoecord_core::veiltor::now();
        if let Some(prev) = published.as_ref()
            && prev.status == status
            && prev.port == port
            && prev.external == external
            && (status == TorStatus::Stopped || now.saturating_sub(prev.updated) < 4)
        {
            return;
        }
        let snapshot = TorSnapshot {
            status,
            port,
            external,
            updated: now,
        };
        match phoecord_core::veiltor::publish(&self.data, &snapshot) {
            Ok(()) => *published = Some(snapshot),
            Err(e) => tracing::debug!("Tor status not published: {e}"),
        }
    }
}

impl Drop for TorManager {
    fn drop(&mut self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let was_active = inner.active.is_some() || inner.child.is_some();
        inner.child.take();
        if was_active && self.publish {
            let _ = phoecord_core::veiltor::publish(
                &self.data,
                &TorSnapshot {
                    updated: phoecord_core::veiltor::now(),
                    ..Default::default()
                },
            );
        }
    }
}

/// Waits until the managed Tor behind `addr` has bootstrapped. Never falls back to a direct route.
pub(crate) async fn wait_ready(addr: &str) -> anyhow::Result<()> {
    let Some(port) = addr
        .strip_prefix("127.0.0.1:")
        .and_then(|p| p.parse::<u16>().ok())
    else {
        return Ok(());
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(40);
    loop {
        let status = {
            let managed = lock(&MANAGED);
            managed.iter().filter_map(Weak::upgrade).find_map(|m| {
                let out = lock(&m);
                (out.active && out.port == port).then(|| out.status.clone())
            })
        };
        match status {
            None | Some(TorStatus::Ready) | Some(TorStatus::Stopped) => return Ok(()),
            Some(TorStatus::Error(e)) => anyhow::bail!("Tor is unavailable: {e}"),
            Some(TorStatus::Starting | TorStatus::Bootstrapping(_)) => {}
        }
        if tokio::time::Instant::now() >= deadline {
            anyhow::bail!("Tor did not finish connecting in time");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Follows the live proxy configuration on a background thread.
pub struct TorRuntime {
    pub manager: Arc<TorManager>,
    /// Changes when Tor routing changes, so connections opened on the old route are closed.
    pub route_changes: tokio::sync::watch::Sender<u64>,
    signal: Mutex<Signal>,
    wake: Condvar,
}

#[derive(Default)]
struct Signal {
    started: bool,
    changed: bool,
    stopped: bool,
}

impl TorRuntime {
    pub fn new(data: PathBuf) -> Self {
        Self {
            manager: Arc::new(TorManager::new(data, TorLocations::system(), true)),
            route_changes: tokio::sync::watch::channel(0).0,
            signal: Mutex::new(Signal::default()),
            wake: Condvar::new(),
        }
    }

    pub fn notify(&self) {
        let mut s = lock(&self.signal);
        s.changed = true;
        self.wake.notify_all();
    }

    pub fn stop(&self) {
        {
            let mut s = lock(&self.signal);
            s.stopped = true;
            self.wake.notify_all();
        }
        self.manager.shutdown();
    }
}

/// Stops Tor when the proxy's owner returns, on every path.
pub struct TorGuard(pub Arc<TorRuntime>);

impl Drop for TorGuard {
    fn drop(&mut self) {
        self.0.stop();
    }
}

impl crate::Proxy {
    /// Starts following VeilTunnel settings. Only the proxy that serves clients calls this.
    pub fn start_tor(self: &Arc<Self>) -> TorGuard {
        let rt = self.tor.clone();
        {
            let mut s = lock(&rt.signal);
            if s.started {
                return TorGuard(rt.clone());
            }
            s.started = true;
        }
        let initial = self.cfg().veiltunnel.clone();
        if initial.mode == TunnelMode::Tor {
            // Connections made right after launch wait for this start.
            let mut out = lock(&rt.manager.out);
            out.active = true;
            out.port = initial.socks_port;
            out.status = TorStatus::Starting;
        }
        let weak = Arc::downgrade(self);
        let worker = rt.clone();
        let spawned = thread::Builder::new()
            .name("veiltor".into())
            .spawn(move || {
                loop {
                    let Some(proxy) = weak.upgrade() else { break };
                    let cfg = proxy.cfg().veiltunnel.clone();
                    drop(proxy);
                    if lock(&worker.signal).stopped {
                        break;
                    }
                    worker.manager.sync(&cfg);
                    let active = cfg.mode == TunnelMode::Tor;
                    let mut s = lock(&worker.signal);
                    if s.stopped {
                        break;
                    }
                    if s.changed {
                        s.changed = false;
                        continue;
                    }
                    let wait = if !active {
                        Duration::from_secs(30)
                    } else if worker.manager.status() == TorStatus::Ready {
                        Duration::from_secs(2)
                    } else {
                        Duration::from_millis(500)
                    };
                    s = worker
                        .wake
                        .wait_timeout(s, wait)
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                    if s.stopped {
                        break;
                    }
                    s.changed = false;
                }
                worker.manager.shutdown();
            });
        if let Err(e) = spawned {
            tracing::warn!("Tor supervisor did not start: {e}");
            let mut out = lock(&rt.manager.out);
            out.status = TorStatus::Error(format!("Could not start Tor: {e}"));
        }
        TorGuard(rt)
    }
}

#[cfg(test)]
#[path = "tor_tests.rs"]
mod tests;
