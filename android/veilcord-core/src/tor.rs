//! Embedded Arti Tor client manager with live bootstrap progress tracking.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use arti_client::config::TorClientConfigBuilder;
use arti_client::{BootstrapBehavior, DataStream, TorClient};
use futures::StreamExt;
use serde::{Deserialize, Serialize};
use tokio::runtime::Runtime;
use tokio::sync::watch;

use crate::proxy::{start_local_proxy, StreamDialer};

/// Live Tor state serialized as JSON over JNI to the Kotlin UI.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TorStatus {
    /// One of: "stopped", "bootstrapping", "ready", "error"
    pub state: String,
    /// Bootstrap progress percentage (0..=100)
    pub percent: u8,
    /// Human-readable status or error detail
    pub message: String,
    /// Local HTTP CONNECT / SOCKS5 proxy port on 127.0.0.1 (0 when stopped)
    pub port: u16,
    /// Implementation identifier for diagnostics/About screen
    pub backend: String,
}

impl Default for TorStatus {
    fn default() -> Self {
        Self {
            state: "stopped".to_string(),
            percent: 0,
            message: String::new(),
            port: 0,
            backend: "arti".to_string(),
        }
    }
}

type ConnectFn = dyn Fn(String, u16) -> Pin<Box<dyn Future<Output = Result<DataStream, String>> + Send>>
    + Send
    + Sync;

struct ArtiDialer {
    connector: RwLock<Option<Arc<ConnectFn>>>,
    ready: AtomicBool,
}

impl ArtiDialer {
    fn new() -> Self {
        Self {
            connector: RwLock::new(None),
            ready: AtomicBool::new(false),
        }
    }

    fn set_connector(&self, connector: Arc<ConnectFn>) {
        if let Ok(mut guard) = self.connector.write() {
            *guard = Some(connector);
        }
    }

    fn mark_ready(&self) {
        self.ready.store(true, Ordering::Release);
    }

    fn clear(&self) {
        self.ready.store(false, Ordering::Release);
        if let Ok(mut guard) = self.connector.write() {
            *guard = None;
        }
    }
}

impl StreamDialer for ArtiDialer {
    type Stream = DataStream;

    fn connect(
        &self,
        host: String,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Self::Stream, String>> + Send + '_>> {
        let connector = self.connector.read().ok().and_then(|g| g.clone());
        let is_ready = self.ready.load(Ordering::Acquire);
        Box::pin(async move {
            if !is_ready {
                return Err("Tor is still bootstrapping".to_string());
            }
            let Some(conn) = connector else {
                return Err("Tor client is not initialized".to_string());
            };
            conn(host, port).await
        })
    }
}

struct RunningSession {
    runtime: Runtime,
    shutdown_tx: watch::Sender<bool>,
    dialer: Arc<ArtiDialer>,
}

/// Manages the lifecycle of the embedded Arti Tor client and local proxy.
pub struct TorManager {
    status: Arc<RwLock<TorStatus>>,
    privacy_guard: Arc<AtomicBool>,
    session: Mutex<Option<RunningSession>>,
}

impl TorManager {
    pub fn new() -> Self {
        Self {
            status: Arc::new(RwLock::new(TorStatus::default())),
            privacy_guard: Arc::new(AtomicBool::new(true)),
            session: Mutex::new(None),
        }
    }

    pub fn set_privacy_guard(&self, enabled: bool) {
        self.privacy_guard.store(enabled, Ordering::Relaxed);
    }

    pub fn status(&self) -> TorStatus {
        self.status
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn status_json(&self) -> String {
        serde_json::to_string(&self.status()).unwrap_or_else(|_| {
            r#"{"state":"error","percent":0,"message":"serialization error","port":0,"backend":"arti"}"#.to_string()
        })
    }

    /// Starts the local proxy immediately (returning its bound 127.0.0.1 port) and
    /// bootstraps embedded Arti Tor in the background with live progress updates.
    pub fn start(
        &self,
        state_dir: PathBuf,
        cache_dir: PathBuf,
        privacy_guard: bool,
    ) -> Result<u16, String> {
        self.stop();
        self.privacy_guard.store(privacy_guard, Ordering::Relaxed);

        let _ = std::fs::create_dir_all(&state_dir);
        let _ = std::fs::create_dir_all(&cache_dir);

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("veilcord-tor")
            .enable_all()
            .build()
            .map_err(|e| format!("Failed to start Tokio runtime: {e}"))?;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let dialer = Arc::new(ArtiDialer::new());

        let port = runtime
            .block_on(start_local_proxy(
                Arc::clone(&dialer),
                Arc::clone(&self.privacy_guard),
                shutdown_rx.clone(),
            ))
            .map_err(|e| format!("Failed to bind local proxy: {e}"))?;

        update_status(&self.status, |s| {
            s.state = "bootstrapping".to_string();
            s.percent = 5;
            s.message = "Initializing Arti Tor...".to_string();
            s.port = port;
        });

        let status_arc = Arc::clone(&self.status);
        let dialer_bg = Arc::clone(&dialer);
        let mut cancel_rx = shutdown_rx;

        runtime.spawn(async move {
            let cfg_res = TorClientConfigBuilder::from_directories(state_dir, cache_dir).build();
            let config = match cfg_res {
                Ok(c) => c,
                Err(e) => {
                    update_status(&status_arc, |s| {
                        s.state = "error".to_string();
                        s.message = format!("Tor config error: {e}");
                    });
                    return;
                }
            };

            let client_res = TorClient::builder()
                .config(config)
                .bootstrap_behavior(BootstrapBehavior::Manual)
                .create_unbootstrapped_async()
                .await;

            let client = match client_res {
                Ok(c) => c,
                Err(e) => {
                    update_status(&status_arc, |s| {
                        s.state = "error".to_string();
                        s.message = format!("Tor init error: {e}");
                    });
                    return;
                }
            };

            // Wire connector closure for the local proxy
            let client_for_connect = Arc::clone(&client);
            let connector: Arc<ConnectFn> = Arc::new(move |host: String, port: u16| {
                let c = Arc::clone(&client_for_connect);
                Box::pin(async move {
                    c.connect((host.as_str(), port))
                        .await
                        .map_err(|e| format!("Tor connect failed: {e}"))
                })
            });
            dialer_bg.set_connector(connector);

            // Spawn live bootstrap status observer
            let mut events = client.bootstrap_events();
            let status_events = Arc::clone(&status_arc);
            let mut cancel_events = cancel_rx.clone();
            let event_task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel_events.changed() => {
                            if *cancel_events.borrow() {
                                break;
                            }
                        }
                        maybe_ev = events.next() => {
                            let Some(ev) = maybe_ev else {
                                break;
                            };
                            let pct = (ev.as_frac().clamp(0.0, 1.0) * 100.0).round() as u8;
                            let ready = ev.ready_for_traffic();
                            let msg = ev.to_string();
                            update_status(&status_events, |s| {
                                if s.state != "stopped" {
                                    s.percent = if ready { 100 } else { pct.max(5) };
                                    s.message = msg;
                                    if ready {
                                        s.state = "ready".to_string();
                                    }
                                }
                            });
                            if ready {
                                break;
                            }
                        }
                    }
                }
            });

            // Run bootstrap until completion or cancellation
            tokio::select! {
                _ = cancel_rx.changed() => {
                    event_task.abort();
                }
                boot_res = client.bootstrap() => {
                    event_task.abort();
                    match boot_res {
                        Ok(()) => {
                            dialer_bg.mark_ready();
                            update_status(&status_arc, |s| {
                                if s.state != "stopped" {
                                    s.state = "ready".to_string();
                                    s.percent = 100;
                                    s.message = "Connected to Tor".to_string();
                                }
                            });
                        }
                        Err(e) => {
                            update_status(&status_arc, |s| {
                                if s.state != "stopped" {
                                    s.state = "error".to_string();
                                    s.message = format!("Tor bootstrap failed: {e}");
                                }
                            });
                        }
                    }
                }
            }
        });

        if let Ok(mut guard) = self.session.lock() {
            *guard = Some(RunningSession {
                runtime,
                shutdown_tx,
                dialer,
            });
        }

        Ok(port)
    }

    /// Stops the embedded Tor client and local proxy cleanly.
    pub fn stop(&self) {
        let prev = self.session.lock().ok().and_then(|mut g| g.take());
        if let Some(session) = prev {
            session.dialer.clear();
            let _ = session.shutdown_tx.send(true);
            session.runtime.shutdown_background();
        }
        update_status(&self.status, |s| {
            s.state = "stopped".to_string();
            s.percent = 0;
            s.message.clear();
            s.port = 0;
        });
    }
}

fn update_status(status: &Arc<RwLock<TorStatus>>, f: impl FnOnce(&mut TorStatus)) {
    if let Ok(mut guard) = status.write() {
        f(&mut guard);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_status_serializes_cleanly() {
        let mgr = TorManager::new();
        let json = mgr.status_json();
        let parsed: TorStatus = serde_json::from_str(&json).expect("valid json");
        assert_eq!(parsed.state, "stopped");
        assert_eq!(parsed.percent, 0);
        assert_eq!(parsed.port, 0);
        assert_eq!(parsed.backend, "arti");
    }
}
