use super::*;
use std::net::TcpListener;
use std::sync::atomic::{AtomicU64, Ordering};

struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "veiltor-test-{}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed),
            phoecord_core::veiltor::now()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Temp(p)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn file(p: PathBuf) -> PathBuf {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(&p, b"test").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }
    p
}

fn free_port() -> u16 {
    loop {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let p = l.local_addr().unwrap().port();
        if p >= 1024 {
            return p;
        }
    }
}

fn tor(port: u16) -> VeilTunnelConfig {
    VeilTunnelConfig {
        mode: TunnelMode::Tor,
        socks_port: port,
        ..Default::default()
    }
}

fn wait_for(m: &TorManager, want: impl Fn(&TorStatus) -> bool) {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(15) {
        if want(&m.status()) {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("unexpected Tor status: {:?}", m.status());
}

/// A fake Tor that prints progress and then waits, or exits with an error.
fn fake(dir: &Path, name: &str, fail: bool) -> PathBuf {
    #[cfg(unix)]
    let (path, body) = {
        let body = if fail {
            "#!/bin/sh\necho '[err] cannot open data directory' >&2\nexit 3\n".to_string()
        } else {
            format!(
                "#!/bin/sh\necho '[notice] Bootstrapped 45% (conn): Connecting'\nwhile [ ! -f '{}' ]; do sleep 0.05; done\necho '[notice] Bootstrapped 100% (done): Done'\nexec sleep 60\n",
                dir.join("finish").display()
            )
        };
        (dir.join(name), body)
    };
    #[cfg(windows)]
    let (path, body) = {
        let body = if fail {
            "@echo off\r\necho [err] cannot open data directory 1>&2\r\nexit /b 3\r\n".to_string()
        } else {
            format!(
                "@echo off\r\necho [notice] Bootstrapped 45%% (conn): Connecting\r\n:wait\r\nif exist \"{}\" goto done\r\nping -n 2 127.0.0.1 >nul\r\ngoto wait\r\n:done\r\necho [notice] Bootstrapped 100%% (done): Done\r\nping -n 60 127.0.0.1 >nul\r\n",
                dir.join("finish").display()
            )
        };
        (dir.join(format!("{name}.bat")), body)
    };
    let p = file(path);
    fs::write(&p, body).unwrap();
    p
}

fn manager(t: &Temp, binary: Option<PathBuf>, publish: bool) -> TorManager {
    let mut m = TorManager::new(t.0.join("data"), TorLocations::default(), publish);
    m.test_binary = binary;
    m
}

fn socks_server() -> (
    u16,
    Arc<std::sync::atomic::AtomicBool>,
    thread::JoinHandle<()>,
) {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = l.local_addr().unwrap().port();
    l.set_nonblocking(true).unwrap();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let s = stop.clone();
    let h = thread::spawn(move || {
        while !s.load(Ordering::SeqCst) {
            match l.accept() {
                Ok((mut c, _)) => {
                    let _ = c.set_nonblocking(false);
                    let _ = c.set_read_timeout(Some(Duration::from_millis(300)));
                    let mut b = [0u8; 3];
                    if c.read_exact(&mut b).is_ok() {
                        let _ = c.write_all(&[5, 0]);
                    }
                }
                Err(_) => thread::sleep(Duration::from_millis(10)),
            }
        }
    });
    (port, stop, h)
}

#[test]
fn discovers_bundled_then_local_then_path() {
    let t = Temp::new();
    let exe = t.0.join("app");
    let local = t.0.join("local");
    let path = t.0.join("path");
    let loc = TorLocations {
        exe_dir: Some(exe.clone()),
        local_app_data: Some(local.clone()),
        path: Some(std::env::join_paths([PathBuf::from("relative"), path.clone()]).unwrap()),
    };
    assert_eq!(loc.find(), None);
    let in_path = file(path.join(BINARY));
    assert_eq!(loc.find(), Some(in_path.clone()));
    let in_local = file(local.join("Veilcord").join("tor").join(BINARY));
    assert_eq!(loc.find(), Some(in_local));
    let bundled = file(exe.join("tor").join(BINARY));
    assert_eq!(loc.find(), Some(bundled.clone()));
    fs::remove_file(&bundled).unwrap();
    fs::create_dir(&bundled).unwrap();
    assert_ne!(loc.find(), Some(bundled), "a directory is not a binary");
}

#[cfg(unix)]
#[test]
fn ignores_non_executable_files() {
    use std::os::unix::fs::PermissionsExt;
    let t = Temp::new();
    let p = file(t.0.join("tor").join(BINARY));
    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    let loc = TorLocations {
        exe_dir: Some(t.0.clone()),
        ..Default::default()
    };
    assert_eq!(loc.find(), None);
}

#[test]
fn builds_localhost_arguments_with_optional_geoip() {
    let t = Temp::new();
    let binary = file(t.0.join("app folder").join("tor").join(BINARY));
    let data = t.0.join("user data").join("tor");
    let args = build_args(&binary, 9150, &data);
    let value = |args: &[OsString], key: &str| -> Option<OsString> {
        args.windows(2).find(|w| w[0] == key).map(|w| w[1].clone())
    };
    assert_eq!(value(&args, "--SocksPort"), Some("127.0.0.1:9150".into()));
    assert_eq!(value(&args, "--DataDirectory"), Some(data.clone().into()));
    assert_eq!(value(&args, "--AvoidDiskWrites"), Some("1".into()));
    assert_eq!(value(&args, "--ClientOnly"), Some("1".into()));
    assert_eq!(value(&args, "--ControlPort"), Some("0".into()));
    assert_eq!(value(&args, "--Log"), Some("notice stdout".into()));
    assert_eq!(value(&args, "-f"), Some(data.join("torrc").into()));
    assert_eq!(
        value(&args, "--__OwningControllerProcess"),
        Some(std::process::id().to_string().into())
    );
    assert_eq!(value(&args, "--GeoIPFile"), None);
    assert_eq!(value(&args, "--GeoIPv6File"), None);

    let dir = binary.parent().unwrap();
    let g4 = file(dir.join("geoip"));
    let g6 = file(dir.join("geoip6"));
    let args = build_args(&binary, 9050, &data);
    assert_eq!(value(&args, "--GeoIPFile"), Some(g4.into()));
    assert_eq!(value(&args, "--GeoIPv6File"), Some(g6.into()));
}

#[test]
fn starts_reports_progress_and_stops_when_mode_changes() {
    let t = Temp::new();
    let bin = fake(&t.0, "fake-tor", false);
    let m = manager(&t, Some(bin), true);
    let port = free_port();

    m.sync(&VeilTunnelConfig::default());
    assert_eq!(m.status(), TorStatus::Stopped);
    assert_eq!(m.child_pid(), None);
    assert_eq!(phoecord_core::veiltor::read(&t.0.join("data")), None);

    m.sync(&tor(port));
    wait_for(&m, |s| *s == TorStatus::Bootstrapping(45));
    let pid = m.child_pid().expect("child started");
    m.sync(&tor(port));
    assert_eq!(m.child_pid(), Some(pid), "same settings keep the process");
    assert_eq!(
        phoecord_core::veiltor::read(&t.0.join("data"))
            .unwrap()
            .status,
        TorStatus::Bootstrapping(45)
    );

    fs::write(t.0.join("finish"), b"").unwrap();
    wait_for(&m, |s| *s == TorStatus::Ready);

    let other = free_port();
    if other != port {
        m.sync(&tor(other));
        assert_ne!(m.child_pid(), Some(pid), "changing the port restarts Tor");
    }

    m.sync(&VeilTunnelConfig {
        mode: TunnelMode::WireGuard,
        ..Default::default()
    });
    assert_eq!(m.status(), TorStatus::Stopped);
    assert_eq!(m.child_pid(), None);
    assert_eq!(phoecord_core::veiltor::read(&t.0.join("data")), None);

    m.start(port);
    assert!(m.child_pid().is_some());
    m.stop();
    m.stop();
    assert_eq!(m.status(), TorStatus::Stopped);
    assert_eq!(m.child_pid(), None);

    m.start(port);
    m.shutdown();
    m.sync(&tor(port));
    assert_eq!(m.status(), TorStatus::Stopped);
    assert_eq!(m.child_pid(), None, "shutdown prevents a restart");
}

#[cfg(unix)]
#[test]
fn dropping_manager_kills_its_child() {
    let t = Temp::new();
    let bin = fake(&t.0, "fake-tor", false);
    let m = manager(&t, Some(bin), false);
    m.start(free_port());
    let pid = m.child_pid().unwrap();
    drop(m);
    #[cfg(target_os = "linux")]
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "child {pid} was not reaped"
    );
    #[cfg(not(target_os = "linux"))]
    let _ = pid;
}

#[test]
fn reuses_external_socks_and_leaves_it_running() {
    let t = Temp::new();
    let (port, stop, h) = socks_server();
    let m = manager(&t, None, true);
    m.sync(&tor(port));
    assert_eq!(m.status(), TorStatus::Ready);
    assert_eq!(m.child_pid(), None);
    assert!(
        phoecord_core::veiltor::read(&t.0.join("data"))
            .unwrap()
            .external
    );
    m.stop();
    assert_eq!(m.status(), TorStatus::Stopped);
    assert_eq!(probe(port), PortState::Socks);
    drop(m);
    assert_eq!(probe(port), PortState::Socks);
    stop.store(true, Ordering::SeqCst);
    h.join().unwrap();
}

#[test]
fn reports_missing_binary_invalid_port_and_foreign_listener() {
    let t = Temp::new();
    let m = manager(&t, None, false);
    m.sync(&tor(free_port()));
    assert!(matches!(m.status(), TorStatus::Error(e) if e.contains("not found")));
    m.sync(&VeilTunnelConfig::default());
    assert_eq!(m.status(), TorStatus::Stopped);

    m.start(80);
    assert!(matches!(m.status(), TorStatus::Error(_)));
    m.stop();

    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = l.local_addr().unwrap().port();
    let h = thread::spawn(move || {
        if let Ok((mut c, _)) = l.accept() {
            let _ = c.write_all(b"HTTP/1.1 400 Bad Request\r\n");
        }
    });
    m.start(port);
    assert!(matches!(m.status(), TorStatus::Error(e) if e.contains("another program")));
    assert_eq!(m.child_pid(), None);
    h.join().unwrap();
}

#[test]
fn reports_unexpected_exit_and_limits_retries() {
    let t = Temp::new();
    let bin = fake(&t.0, "failing-tor", true);
    let m = manager(&t, Some(bin), false);
    let port = free_port();
    m.start(port);
    for attempt in 1..=MAX_RETRIES + 1 {
        let start = Instant::now();
        loop {
            {
                let mut inner = lock(&m.inner);
                let exited = inner
                    .child
                    .as_mut()
                    .is_none_or(|c| c.child.try_wait().unwrap().is_some());
                if exited {
                    inner.retry_at = None;
                    break;
                }
            }
            assert!(start.elapsed() < Duration::from_secs(15));
            thread::sleep(Duration::from_millis(20));
        }
        m.sync(&tor(port));
        assert!(matches!(m.status(), TorStatus::Error(_)));
        assert_eq!(m.child_pid(), None);
        let mut inner = lock(&m.inner);
        if attempt <= MAX_RETRIES {
            assert!(inner.retry_at.is_some());
            inner.retry_at = Some(Instant::now());
            drop(inner);
            m.sync(&tor(port));
        } else {
            assert!(inner.retry_at.is_none());
        }
    }
    m.stop();
    assert_eq!(m.status(), TorStatus::Stopped);
}

#[test]
fn stale_or_stopped_output_does_not_change_state() {
    let mut out = Output::default();
    apply_line(&mut out, "Bootstrapped 100% (done): Done");
    assert_eq!(out.status, TorStatus::Stopped);
    out.status = TorStatus::Starting;
    apply_line(&mut out, "[warn] temporary network problem");
    assert_eq!(out.status, TorStatus::Starting);
    apply_line(&mut out, "Bootstrapped 10% (conn_done): Connected");
    assert_eq!(out.status, TorStatus::Bootstrapping(10));
    apply_line(&mut out, "Bootstrapped 100% (done): Done");
    assert_eq!(out.status, TorStatus::Ready);
    out.status = TorStatus::Error("failed".into());
    apply_line(&mut out, "Bootstrapped 100% (done): Done");
    assert_eq!(out.status, TorStatus::Error("failed".into()));
}

#[test]
fn tor_blocks_voice_udp_by_default() {
    let cfg = tor(9050);
    assert!(cfg.block_voice_udp_without_wg);
    assert!(cfg.should_block_host("stun.l.google.com"));
    assert!(cfg.should_block_host("x.discord.media"));
}

/// Runs the official Tor when VEILCORD_TEST_TOR points to it.
#[test]
fn real_tor_bootstraps_when_provided() {
    let Some(binary) = std::env::var_os("VEILCORD_TEST_TOR") else {
        return;
    };
    let binary = PathBuf::from(binary);
    let t = Temp::new();
    // Use the supplied bundle through discovery: <bundle>/tor/tor.
    let loc = TorLocations {
        exe_dir: binary
            .parent()
            .and_then(Path::parent)
            .map(Path::to_path_buf),
        ..Default::default()
    };
    let m = TorManager::new(t.0.join("data"), loc, true);
    let port = free_port();
    m.start(port);
    let start = Instant::now();
    while m.status() != TorStatus::Ready && start.elapsed() < Duration::from_secs(90) {
        m.sync(&tor(port));
        if let TorStatus::Error(e) = m.status() {
            panic!("{e}");
        }
        thread::sleep(Duration::from_millis(200));
    }
    assert_eq!(m.status(), TorStatus::Ready);
    assert_eq!(probe(port), PortState::Socks);
    m.stop();
    assert_eq!(m.status(), TorStatus::Stopped);
    assert_eq!(probe(port), PortState::Free);
}
