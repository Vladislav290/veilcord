//! Embedded Per-App Tor VPN engine for Veilcord Android.
//!
//! Architecture (fail-closed, zero IP leaks):
//! - `phoecord-android-patcher` injects `dev.veilcord.vpn.VeilcordVpnService` and
//!   `dev.veilcord.vpn.VeilcordVpnActivity` into the patched APK's manifest and `classesN.dex`.
//! - When enabled from Veilcord Settings, `VeilcordVpnActivity` requests Android VPN consent
//!   and starts `VeilcordVpnService`, which establishes a per-app TUN restricted strictly to
//!   this package (`Builder.addAllowedApplication(getPackageName())`) routing 0.0.0.0/0 and ::/0.
//! - The TUN fd is handed to this module over JNI (`nativeStartTorVpn`).
//! - **DNS:** UDP port 53 to `10.89.0.1` is answered locally with a deterministic synthetic IPv4
//!   from `198.18.0.0/15` (`DnsMap`); the real hostname is resolved remotely at the Tor exit
//!   node via `arti_client::TorClient::connect((host, port))`. Zero local DNS leaks.
//! - **UDP / WebRTC:** All non-DNS UDP packets (including STUN/TURN/WebRTC voice) are dropped,
//!   and `*.discord.media` / `stun.*` / `turn.*` DNS queries receive NXDOMAIN.
//! - **TCP (fail-closed):** Driven by `smoltcp` userspace TCP stack over the TUN fd; any TCP
//!   connection arriving before Arti Tor finishes bootstrapping is dropped (never falls back to
//!   direct connections).

#[allow(unused_imports)]
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError, RwLock};

/// Virtual DNS server IP configured on the Android VpnService TUN interface.
pub const VPN_DNS_V4: Ipv4Addr = Ipv4Addr::new(10, 89, 0, 1);
/// Synthetic IPv4 base (RFC 2544 benchmark range 198.18.0.0/15) for Fake-IP DNS mapping.
const FAKE_IP_BASE: u32 = u32::from_be_bytes([198, 18, 0, 1]);
const FAKE_IP_LIMIT: u32 = 65_000;

/// Live state of the embedded Tor VPN shown on the Veilcord settings page.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub enum TorVpnState {
    Off,
    WaitingPermission,
    Bootstrapping { percent: u8, detail: String },
    Connected,
    Error(String),
}

static STATE: OnceLock<RwLock<TorVpnState>> = OnceLock::new();
static ENABLED: AtomicBool = AtomicBool::new(false);
static READY: AtomicBool = AtomicBool::new(false);

fn state_lock() -> &'static RwLock<TorVpnState> {
    STATE.get_or_init(|| RwLock::new(TorVpnState::Off))
}

pub fn set_state(new_state: TorVpnState) {
    READY.store(
        matches!(new_state, TorVpnState::Connected),
        Ordering::Release,
    );
    if let Ok(mut g) = state_lock().write() {
        *g = new_state;
    }
}

pub fn state() -> TorVpnState {
    state_lock()
        .read()
        .map(|g| g.clone())
        .unwrap_or(TorVpnState::Off)
}

pub fn is_enabled() -> bool {
    ENABLED.load(Ordering::Acquire)
}

pub fn is_ready() -> bool {
    READY.load(Ordering::Acquire)
}

/// Short human-readable status line for the Veilcord settings page.
pub fn status_description() -> String {
    match state() {
        TorVpnState::Off => {
            "Built-in per-app Tor VPN (Arti). Routes all Discord traffic through Tor; voice/UDP disabled to prevent IP leaks.".to_string()
        }
        TorVpnState::WaitingPermission => {
            "Tor VPN: waiting for Android VPN permission...".to_string()
        }
        TorVpnState::Bootstrapping { percent, detail } => {
            if detail.is_empty() {
                format!("Tor VPN: bootstrapping {percent}% (fail-closed, voice disabled)...")
            } else {
                format!("Tor VPN: bootstrapping {percent}% — {detail}")
            }
        }
        TorVpnState::Connected => {
            "Tor VPN: Connected (Arti). All app traffic routed via Tor; voice/UDP blocked.".to_string()
        }
        TorVpnState::Error(msg) => {
            format!("Tor VPN error: {msg}")
        }
    }
}

/// Returns true if `host` is a WebRTC/voice media or STUN/TURN endpoint blocked in Tor mode.
pub fn is_webrtc_leak_host(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return false;
    }
    h == "discord.media"
        || h.ends_with(".discord.media")
        || h.starts_with("stun.")
        || h.starts_with("turn.")
        || h.contains(".stun.")
        || h.contains(".turn.")
        || h == "stun"
        || h == "turn"
}

/// Classification of a raw IP packet read from the Android TUN fd.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketAction {
    /// DNS query over UDP port 53 addressed to `VPN_DNS_V4`.
    DnsQuery,
    /// IPv4 or IPv6 TCP packet (only passed to `smoltcp` when Tor is ready; otherwise dropped).
    Tcp,
    /// Dropped fail-closed (all non-DNS UDP / WebRTC / QUIC / ICMP / unknown).
    Drop,
}

/// Classifies a raw IPv4/IPv6 packet from the TUN interface.
pub fn classify_tun_packet(pkt: &[u8]) -> PacketAction {
    if pkt.is_empty() {
        return PacketAction::Drop;
    }
    match pkt[0] >> 4 {
        4 => {
            if pkt.len() < 20 {
                return PacketAction::Drop;
            }
            let ihl = usize::from(pkt[0] & 0x0f) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return PacketAction::Drop;
            }
            let proto = pkt[9];
            match proto {
                6 => PacketAction::Tcp,
                17 => {
                    // UDP: allow ONLY port 53 to VPN_DNS_V4 (10.89.0.1); drop all other UDP!
                    if pkt.len() < ihl + 8 {
                        return PacketAction::Drop;
                    }
                    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
                    let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                    if dst_ip == VPN_DNS_V4 && dst_port == 53 {
                        PacketAction::DnsQuery
                    } else {
                        PacketAction::Drop
                    }
                }
                _ => PacketAction::Drop,
            }
        }
        6 => {
            if pkt.len() < 40 {
                return PacketAction::Drop;
            }
            let next_hdr = pkt[6];
            if next_hdr == 6 {
                PacketAction::Tcp
            } else {
                // Drop all IPv6 UDP (WebRTC/QUIC) and ICMPv6
                PacketAction::Drop
            }
        }
        _ => PacketAction::Drop,
    }
}

/// Bidirectional domain <-> synthetic IPv4 mapper for leak-free remote DNS over Tor.
#[derive(Default)]
pub struct DnsMap {
    host_to_ip: HashMap<String, Ipv4Addr>,
    ip_to_host: HashMap<Ipv4Addr, String>,
    next_offset: u32,
}

impl DnsMap {
    pub fn new() -> Self {
        Self::default()
    }

    /// Allocates or retrieves the synthetic IPv4 for `host`.
    pub fn get_or_alloc(&mut self, host: &str) -> Ipv4Addr {
        let key = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Some(&ip) = self.host_to_ip.get(&key) {
            return ip;
        }
        if self.next_offset >= FAKE_IP_LIMIT {
            self.host_to_ip.clear();
            self.ip_to_host.clear();
            self.next_offset = 0;
        }
        let ip = Ipv4Addr::from(FAKE_IP_BASE + self.next_offset);
        self.next_offset += 1;
        self.host_to_ip.insert(key.clone(), ip);
        self.ip_to_host.insert(ip, key);
        ip
    }

    /// Resolves a synthetic IPv4 back to its queried domain name for `TorClient::connect`.
    pub fn lookup(&self, ip: Ipv4Addr) -> Option<&str> {
        self.ip_to_host.get(&ip).map(String::as_str)
    }
}

/// Handles a raw IPv4 UDP DNS query packet from TUN and returns a complete IPv4+UDP+DNS reply packet.
pub fn handle_dns_packet(pkt: &[u8], dns_map: &mut DnsMap) -> Option<Vec<u8>> {
    if pkt.len() < 28 || (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    if ihl < 20 || pkt.len() < ihl + 8 + 12 {
        return None;
    }
    let src_ip = &pkt[12..16];
    let dst_ip = &pkt[16..20];
    let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
    let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
    if dst_port != 53 {
        return None;
    }

    let dns = &pkt[ihl + 8..];
    if dns.len() < 12 {
        return None;
    }
    let tx_id = [dns[0], dns[1]];
    let qdcount = u16::from_be_bytes([dns[4], dns[5]]);
    if qdcount == 0 {
        return None;
    }

    // Parse first question QNAME
    let mut pos = 12usize;
    let mut labels = Vec::new();
    loop {
        let len = usize::from(*dns.get(pos)?);
        pos += 1;
        if len == 0 {
            break;
        }
        if len > 63 || pos + len > dns.len() {
            return None;
        }
        let label = std::str::from_utf8(&dns[pos..pos + len]).ok()?;
        labels.push(label);
        pos += len;
    }
    if pos + 4 > dns.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([dns[pos], dns[pos + 1]]);
    let qclass = u16::from_be_bytes([dns[pos + 2], dns[pos + 3]]);
    let question_end = pos + 4;
    let host = labels.join(".");

    let mut reply_dns = Vec::with_capacity(question_end + 32);
    reply_dns.extend_from_slice(&tx_id);

    if is_webrtc_leak_host(&host) {
        // NXDOMAIN (RCODE = 3) for WebRTC/media/STUN/TURN hosts
        reply_dns.extend_from_slice(&[0x81, 0x83]); // QR=1, RD=1, RA=1, RCODE=3
        reply_dns.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        reply_dns.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
        reply_dns.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
        reply_dns.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
        reply_dns.extend_from_slice(&dns[12..question_end]);
    } else if qtype == 1 && qclass == 1 {
        // Type A IN -> return synthetic IPv4 from 198.18.0.0/15
        let fake_ip = dns_map.get_or_alloc(&host);
        reply_dns.extend_from_slice(&[0x81, 0x80]); // QR=1, RD=1, RA=1, NOERROR
        reply_dns.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        reply_dns.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
        reply_dns.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
        reply_dns.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
        reply_dns.extend_from_slice(&dns[12..question_end]);
        // Answer RR: pointer to offset 12 (0xC00C), Type A, Class IN, TTL 60, RDLENGTH 4, IP
        reply_dns.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
        reply_dns.extend_from_slice(&60u32.to_be_bytes());
        reply_dns.extend_from_slice(&4u16.to_be_bytes());
        reply_dns.extend_from_slice(&fake_ip.octets());
    } else {
        // AAAA or other record -> empty NOERROR so client uses IPv4 fake-IP seamlessly
        reply_dns.extend_from_slice(&[0x81, 0x80]);
        reply_dns.extend_from_slice(&1u16.to_be_bytes());
        reply_dns.extend_from_slice(&0u16.to_be_bytes());
        reply_dns.extend_from_slice(&0u16.to_be_bytes());
        reply_dns.extend_from_slice(&0u16.to_be_bytes());
        reply_dns.extend_from_slice(&dns[12..question_end]);
    }

    // Wrap DNS reply in UDP + IPv4 header (swapping src/dst IP and port)
    let udp_len = u16::try_from(8 + reply_dns.len()).ok()?;
    let total_len = u16::try_from(20 + usize::from(udp_len)).ok()?;
    let mut out = Vec::with_capacity(usize::from(total_len));
    // IPv4 header (20 bytes)
    out.push(0x45); // version 4, IHL 5
    out.push(0x00); // DSCP/ECN
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // ID
    out.extend_from_slice(&0x4000u16.to_be_bytes()); // Don't Fragment
    out.push(64); // TTL
    out.push(17); // UDP
    out.extend_from_slice(&0u16.to_be_bytes()); // header checksum placeholder
    out.extend_from_slice(dst_ip); // reply src = query dst (10.89.0.1)
    out.extend_from_slice(src_ip); // reply dst = query src (10.89.0.2)
    let csum = ipv4_checksum(&out[..20]);
    out[10..12].copy_from_slice(&csum.to_be_bytes());

    // UDP header (8 bytes, checksum 0 optional in IPv4)
    out.extend_from_slice(&dst_port.to_be_bytes());
    out.extend_from_slice(&src_port.to_be_bytes());
    out.extend_from_slice(&udp_len.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&reply_dns);
    Some(out)
}

fn ipv4_checksum(hdr: &[u8]) -> u16 {
    let mut sum = 0u32;
    for &[a, b] in hdr.as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes([a, b]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Requests enabling or disabling the embedded Tor VPN from the Veilcord settings page.
pub fn request_toggle(on: bool) {
    ENABLED.store(on, Ordering::Release);
    if !on {
        #[cfg(target_os = "android")]
        android_impl::stop_vpn();
        set_state(TorVpnState::Off);
    } else {
        set_state(TorVpnState::WaitingPermission);
        #[cfg(target_os = "android")]
        android_impl::launch_vpn_consent();
    }
}

/// Keep a shared mutex for tests/diagnostics without unused-import warnings on non-Android.
#[allow(dead_code)]
fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

pub const PLUGIN_ID: &str = "tor_vpn";

/// Built-in Veilcord plugin entry for the Veilcord settings page.
/// Off by default; toggling it ON requests Android VPN consent and starts the embedded Arti Tor VPN.
pub struct TorVpnPlugin {
    manifest: phoecord_core::Manifest,
}

impl TorVpnPlugin {
    pub fn new() -> Self {
        let mut m = phoecord_core::Manifest::new(
            PLUGIN_ID,
            "Tor VPN (Arti)",
            env!("CARGO_PKG_VERSION"),
            "Built-in per-app Tor VPN (Arti). Routes all Discord traffic through Tor; voice/UDP disabled to prevent IP leaks.",
        );
        m.layers = vec![phoecord_core::Layer::Ui];
        m.authors = vec!["Veilcord".into()];
        Self { manifest: m }
    }
}

impl Default for TorVpnPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl phoecord_core::Plugin for TorVpnPlugin {
    fn manifest(&self) -> &phoecord_core::Manifest {
        &self.manifest
    }

    fn wants(&self, _: &phoecord_core::EventKind) -> bool {
        false
    }

    fn on_event(
        &self,
        _: &mut dyn phoecord_core::Host,
        _: phoecord_core::Event<'_>,
    ) -> phoecord_core::Verdict {
        phoecord_core::Verdict::Pass
    }
}

#[cfg(target_os = "android")]
mod android_impl {
    use super::*;
    use std::ffi::{CStr, CString, c_char, c_int};
    use std::future::Future;
    use std::os::fd::RawFd;
    use std::path::PathBuf;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::time::Duration;

    use arti_client::config::TorClientConfigBuilder;
    use arti_client::{BootstrapBehavior, DataStream, TorClient};
    use futures::StreamExt;
    use jni_sys::{JNIEnv, jclass, jint, jstring};
    use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
    use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
    use smoltcp::socket::tcp::{self, State as TcpState};
    use smoltcp::time::Instant as SmolInstant;
    use smoltcp::wire::{
        HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint, Ipv4Address, Ipv6Address,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::runtime::Runtime;
    use tokio::sync::{mpsc, watch};

    use crate::{env, jvm, log};

    type ConnectFn = dyn Fn(String, u16) -> Pin<Box<dyn Future<Output = Result<DataStream, String>> + Send>>
        + Send
        + Sync;

    struct ActiveVpn {
        shutdown_tx: watch::Sender<bool>,
        runtime: Runtime,
    }

    static ACTIVE: OnceLock<Mutex<Option<ActiveVpn>>> = OnceLock::new();

    fn active() -> &'static Mutex<Option<ActiveVpn>> {
        ACTIVE.get_or_init(|| Mutex::new(None))
    }

    unsafe fn with_attached_env<F>(f: F) -> anyhow::Result<()>
    where
        F: FnOnce(*mut JNIEnv) -> anyhow::Result<()>,
    {
        let vm = jvm::vm()?;
        let mut jenv: *mut JNIEnv = std::ptr::null_mut();
        let get_env = unsafe { (**vm).v1_4.GetEnv };
        let status = unsafe {
            get_env(
                vm,
                (&mut jenv as *mut *mut JNIEnv).cast(),
                jni_sys::JNI_VERSION_1_6,
            )
        };
        let mut attached = false;
        if status == jni_sys::JNI_EDETACHED {
            let attach = unsafe { (**vm).v1_4.AttachCurrentThread };
            if unsafe {
                attach(
                    vm,
                    (&mut jenv as *mut *mut JNIEnv).cast(),
                    std::ptr::null_mut(),
                )
            } != jni_sys::JNI_OK
            {
                anyhow::bail!("AttachCurrentThread failed");
            }
            attached = true;
        } else if status != jni_sys::JNI_OK || jenv.is_null() {
            anyhow::bail!("GetEnv failed ({status})");
        }
        let res = f(jenv);
        let _ = unsafe { env::clear_exception(jenv) };
        if attached {
            let detach = unsafe { (**vm).v1_4.DetachCurrentThread };
            let _ = unsafe { detach(vm) };
        }
        res
    }

    unsafe fn current_application(jenv: *mut JNIEnv) -> anyhow::Result<jni_sys::jobject> {
        unsafe {
            let at_cls = env::system_class(jenv, c"android/app/ActivityThread")?;
            let mid = env::checked(
                jenv,
                env::jni!(
                    jenv,
                    GetStaticMethodID,
                    at_cls,
                    c"currentApplication".as_ptr(),
                    c"()Landroid/app/Application;".as_ptr()
                ),
                "ActivityThread.currentApplication",
            )?;
            let app = env::checked(
                jenv,
                env::jni!(jenv, CallStaticObjectMethod, at_cls, mid),
                "Application context",
            )?;
            Ok(app)
        }
    }

    pub fn launch_vpn_consent() {
        let res = unsafe {
            with_attached_env(|jenv| {
                let app = current_application(jenv)?;
                let intent_cls = env::system_class(jenv, c"android/content/Intent")?;
                let ctor = env::method(jenv, intent_cls, c"<init>", c"()V")?;
                let intent = env::checked(
                    jenv,
                    env::jni!(jenv, NewObject, intent_cls, ctor),
                    "new Intent",
                )?;
                let set_cls = env::method(
                    jenv,
                    intent_cls,
                    c"setClassName",
                    c"(Landroid/content/Context;Ljava/lang/String;)Landroid/content/Intent;",
                )?;
                let cls_name = env::checked(
                    jenv,
                    env::jni!(
                        jenv,
                        NewStringUTF,
                        c"dev.veilcord.vpn.VeilcordVpnActivity".as_ptr()
                    ),
                    "activity class name",
                )?;
                let _ = env::jni!(jenv, CallObjectMethod, intent, set_cls, app, cls_name);
                if env::clear_exception(jenv) {
                    anyhow::bail!("Intent.setClassName threw");
                }
                let add_flags = env::method(
                    jenv,
                    intent_cls,
                    c"addFlags",
                    c"(I)Landroid/content/Intent;",
                )?;
                // FLAG_ACTIVITY_NEW_TASK = 0x1000_0000
                let _ = env::jni!(jenv, CallObjectMethod, intent, add_flags, 0x1000_0000i32);
                if env::clear_exception(jenv) {
                    anyhow::bail!("Intent.addFlags threw");
                }
                let ctx_cls = env::system_class(jenv, c"android/content/Context")?;
                let start_act = env::method(
                    jenv,
                    ctx_cls,
                    c"startActivity",
                    c"(Landroid/content/Intent;)V",
                )?;
                env::jni!(jenv, CallVoidMethod, app, start_act, intent);
                if env::clear_exception(jenv) {
                    anyhow::bail!("Context.startActivity threw");
                }
                Ok(())
            })
        };
        if let Err(e) = res {
            log::line(&format!(
                "tor_vpn: failed to launch VeilcordVpnActivity: {e:#}"
            ));
            set_state(TorVpnState::Error(
                "APK missing VeilcordVpnActivity (re-patch with latest Veilcord patcher)".into(),
            ));
            ENABLED.store(false, Ordering::Release);
        }
    }

    /// Stops only the native side. Called by the Java service itself, which must not be told
    /// to stop in return.
    fn stop_runtime() {
        let prev = lock(active()).take();
        if let Some(vpn) = prev {
            let _ = vpn.shutdown_tx.send(true);
            vpn.runtime.shutdown_background();
        }
    }

    /// The service that owns the TUN, kept to exempt Tor's own sockets from the VPN.
    struct ServiceRef(usize);

    impl ServiceRef {
        unsafe fn new(jenv: *mut JNIEnv, service: jni_sys::jobject) -> Option<Self> {
            if service.is_null() {
                return None;
            }
            // SAFETY: the JNI caller gives a live reference.
            let g = unsafe { env::jni!(jenv, NewGlobalRef, service) };
            if unsafe { env::clear_exception(jenv) } || g.is_null() {
                None
            } else {
                Some(Self(g as usize))
            }
        }

        fn protect(&self, fd: RawFd) -> bool {
            let mut protected = false;
            // SAFETY: the global reference lives as long as this value.
            let result = unsafe {
                with_attached_env(|jenv| {
                    let vpn = env::system_class(jenv, c"android/net/VpnService")?;
                    let mid = env::method(jenv, vpn, c"protect", c"(I)Z")?;
                    let arg = jni_sys::jvalue { i: fd };
                    let ok = env::jni!(
                        jenv,
                        CallBooleanMethodA,
                        self.0 as jni_sys::jobject,
                        mid,
                        &arg
                    );
                    let failed = env::clear_exception(jenv);
                    env::jni!(jenv, DeleteLocalRef, vpn);
                    protected = !failed && ok;
                    Ok(())
                })
            };
            result.is_ok() && protected
        }
    }

    impl Drop for ServiceRef {
        fn drop(&mut self) {
            // SAFETY: this value owns the global reference.
            let _ = unsafe {
                with_attached_env(|jenv| {
                    env::jni!(jenv, DeleteGlobalRef, self.0 as jni_sys::jobject);
                    Ok(())
                })
            };
        }
    }

    pub fn stop_vpn() {
        stop_runtime();
        let _ = unsafe {
            with_attached_env(|jenv| {
                let app = current_application(jenv)?;
                let intent_cls = env::system_class(jenv, c"android/content/Intent")?;
                let ctor = env::method(jenv, intent_cls, c"<init>", c"(Ljava/lang/String;)V")?;
                let action = env::checked(
                    jenv,
                    env::jni!(jenv, NewStringUTF, c"dev.veilcord.vpn.STOP".as_ptr()),
                    "stop action",
                )?;
                let intent = env::checked(
                    jenv,
                    env::jni!(jenv, NewObject, intent_cls, ctor, action),
                    "stop Intent",
                )?;
                let set_cls = env::method(
                    jenv,
                    intent_cls,
                    c"setClassName",
                    c"(Landroid/content/Context;Ljava/lang/String;)Landroid/content/Intent;",
                )?;
                let svc_name = env::checked(
                    jenv,
                    env::jni!(
                        jenv,
                        NewStringUTF,
                        c"dev.veilcord.vpn.VeilcordVpnService".as_ptr()
                    ),
                    "service class name",
                )?;
                let _ = env::jni!(jenv, CallObjectMethod, intent, set_cls, app, svc_name);
                let _ = env::clear_exception(jenv);
                let ctx_cls = env::system_class(jenv, c"android/content/Context")?;
                let stop_svc = env::method(
                    jenv,
                    ctx_cls,
                    c"stopService",
                    c"(Landroid/content/Intent;)Z",
                )?;
                let arg = jni_sys::jvalue { l: intent };
                let _ = env::jni!(jenv, CallBooleanMethodA, app, stop_svc, &arg);
                let _ = env::clear_exception(jenv);
                Ok(())
            })
        };
        set_state(TorVpnState::Off);
    }

    /// Virtual smoltcp Device backed by packet queues connected to the Android TUN fd.
    struct QueueDevice {
        rx: std::collections::VecDeque<Vec<u8>>,
        tx: Vec<Vec<u8>>,
    }

    struct QueueRx(Vec<u8>);
    impl RxToken for QueueRx {
        fn consume<R, F>(self, f: F) -> R
        where
            F: FnOnce(&[u8]) -> R,
        {
            f(&self.0)
        }
    }

    struct QueueTx<'a>(&'a mut Vec<Vec<u8>>);
    impl TxToken for QueueTx<'_> {
        fn consume<R, F>(self, len: usize, f: F) -> R
        where
            F: FnOnce(&mut [u8]) -> R,
        {
            let mut buf = vec![0u8; len];
            let res = f(&mut buf);
            self.0.push(buf);
            res
        }
    }

    impl Device for QueueDevice {
        type RxToken<'a>
            = QueueRx
        where
            Self: 'a;
        type TxToken<'a>
            = QueueTx<'a>
        where
            Self: 'a;

        fn receive(&mut self, _ts: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
            let pkt = self.rx.pop_front()?;
            Some((QueueRx(pkt), QueueTx(&mut self.tx)))
        }

        fn transmit(&mut self, _ts: SmolInstant) -> Option<Self::TxToken<'_>> {
            Some(QueueTx(&mut self.tx))
        }

        fn capabilities(&self) -> DeviceCapabilities {
            let mut caps = DeviceCapabilities::default();
            caps.medium = Medium::Ip;
            caps.max_transmission_unit = 1500;
            caps
        }
    }

    struct TunConn {
        handle: SocketHandle,
        to_tor: Option<mpsc::Sender<Vec<u8>>>,
        from_tor: mpsc::Receiver<Vec<u8>>,
        pending: Vec<u8>,
        sent: usize,
        created: std::time::Instant,
        task: Option<tokio::task::AbortHandle>,
    }

    impl Drop for TunConn {
        fn drop(&mut self) {
            if let Some(task) = self.task.take() {
                task.abort();
            }
        }
    }

    /// Aborts the upload half when the download half ends.
    struct AbortOnDrop(tokio::task::AbortHandle);
    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    fn extract_tcp_syn_dst(pkt: &[u8]) -> Option<(IpAddress, u16)> {
        match pkt.first()? >> 4 {
            4 => {
                if pkt.len() < 40 || pkt[9] != 6 {
                    return None;
                }
                let ihl = usize::from(pkt[0] & 0x0f) * 4;
                if pkt.len() < ihl + 14 {
                    return None;
                }
                let flags = pkt[ihl + 13];
                if (flags & 0x02) == 0 || (flags & 0x10) != 0 {
                    return None; // Not a pure SYN
                }
                let dst = IpAddress::Ipv4(Ipv4Address::new(pkt[16], pkt[17], pkt[18], pkt[19]));
                let port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                Some((dst, port))
            }
            6 => {
                if pkt.len() < 54 || pkt[6] != 6 {
                    return None;
                }
                let flags = pkt[40 + 13];
                if (flags & 0x02) == 0 || (flags & 0x10) != 0 {
                    return None;
                }
                let mut ip = [0u8; 16];
                ip.copy_from_slice(&pkt[24..40]);
                let dst = IpAddress::Ipv6(Ipv6Address::from_octets(ip));
                let port = u16::from_be_bytes([pkt[42], pkt[43]]);
                Some((dst, port))
            }
            _ => None,
        }
    }

    fn start_vpn_runtime(
        tun_fd: RawFd,
        state_dir: PathBuf,
        cache_dir: PathBuf,
        service: Arc<ServiceRef>,
    ) {
        stop_runtime();
        ENABLED.store(true, Ordering::Release);
        set_state(TorVpnState::Bootstrapping {
            percent: 5,
            detail: "Starting Arti Tor...".into(),
        });

        let runtime = match tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("veilcord-tor-vpn")
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                unsafe { libc::close(tun_fd) };
                set_state(TorVpnState::Error(format!("Tokio runtime error: {e}")));
                return;
            }
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let connector_slot: Arc<RwLock<Option<Arc<ConnectFn>>>> = Arc::new(RwLock::new(None));
        // 1. Bootstrap Arti Tor in background task
        let conn_for_boot = Arc::clone(&connector_slot);
        let mut cancel_boot = shutdown_rx.clone();
        runtime.spawn(async move {
            let cfg = match TorClientConfigBuilder::from_directories(state_dir, cache_dir).build() {
                Ok(c) => c,
                Err(e) => {
                    set_state(TorVpnState::Error(format!("Tor config error: {e}")));
                    return;
                }
            };
            // Install the same TLS provider as the rest of the loader, unless one is there.
            // The provider is marked deprecated by rustls for lacking post-quantum key exchange.
            #[allow(deprecated)]
            let provider = rustls::crypto::ring::default_provider();
            let _ = provider.install_default();
            let runtime = match tor_rtcompat::PreferredRuntime::current() {
                Ok(r) => r,
                Err(e) => {
                    set_state(TorVpnState::Error(format!("Tor runtime error: {e}")));
                    return;
                }
            };
            let protect: crate::tor_protect::Protect =
                Arc::new(move |fd| service.protect(fd));
            let runtime = tor_rtcompat::RuntimeSubstExt::with_tcp_provider(
                &runtime,
                crate::tor_protect::ProtectedTcp::new(protect),
            );
            let client = match TorClient::with_runtime(runtime)
                .config(cfg)
                .bootstrap_behavior(BootstrapBehavior::Manual)
                .create_unbootstrapped_async()
                .await
            {
                Ok(c) => c,
                Err(e) => {
                    set_state(TorVpnState::Error(format!("Tor init error: {e}")));
                    return;
                }
            };

            let c_dial = Arc::clone(&client);
            let dialer: Arc<ConnectFn> = Arc::new(move |host: String, port: u16| {
                let c = Arc::clone(&c_dial);
                Box::pin(async move {
                    c.connect((host.as_str(), port))
                        .await
                        .map_err(|e| format!("Tor connect failed: {e}"))
                })
            });
            if let Ok(mut g) = conn_for_boot.write() {
                *g = Some(dialer);
            }

            let mut events = client.bootstrap_events();
            let mut cancel_ev = cancel_boot.clone();
            let ev_task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel_ev.changed() => break,
                        maybe = events.next() => {                            let Some(ev) = maybe else { break };
                            let pct = (ev.as_frac().clamp(0.0, 1.0) * 100.0).round() as u8;
                            if ev.ready_for_traffic() {                                set_state(TorVpnState::Connected);                                break;
                            }
                            set_state(TorVpnState::Bootstrapping {
                                percent: pct.max(5),
                                detail: ev.to_string(),
                            });
                        }
                    }
                }
            });

            tokio::select! {
                _ = cancel_boot.changed() => {
                    ev_task.abort();
                }
                res = client.bootstrap() => {
                    ev_task.abort();
                    match res {
                        Ok(()) => set_state(TorVpnState::Connected),
                        Err(e) => set_state(TorVpnState::Error(format!("Tor bootstrap failed: {e}"))),
                    }
                }
            }
        });

        // 2. Run fail-closed TUN packet pump + smoltcp userspace TCP stack on a dedicated OS thread
        let rt_handle = runtime.handle().clone();
        let conn_for_tun = Arc::clone(&connector_slot);
        let cancel_tun = shutdown_rx.clone();
        std::thread::Builder::new()
            .name("veilcord-tun".into())
            .spawn(move || {
                run_tun_loop(tun_fd, rt_handle, conn_for_tun, cancel_tun);
                unsafe { libc::close(tun_fd) };
            })
            .ok();

        *lock(active()) = Some(ActiveVpn {
            shutdown_tx,
            runtime,
        });
    }

    fn run_tun_loop(
        tun_fd: RawFd,
        rt: tokio::runtime::Handle,
        connector: Arc<RwLock<Option<Arc<ConnectFn>>>>,
        shutdown: watch::Receiver<bool>,
    ) {
        // Set non-blocking on TUN fd for clean polling with smoltcp
        unsafe {
            let flags = libc::fcntl(tun_fd, libc::F_GETFL);
            if flags >= 0 {
                libc::fcntl(tun_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }

        let mut dev = QueueDevice {
            rx: std::collections::VecDeque::new(),
            tx: Vec::new(),
        };
        let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
        iface_cfg.random_seed = 0x5645_494c_434f_5244;
        let start_time = std::time::Instant::now();
        let now_smol = || SmolInstant::from_millis(start_time.elapsed().as_millis() as i64);

        let mut iface = Interface::new(iface_cfg, &mut dev, now_smol());
        iface.set_any_ip(true);
        // AnyIP accepts packets for other addresses only when these routes point at the
        // interface's own addresses.
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(10, 89, 0, 2));
        let _ = iface
            .routes_mut()
            .add_default_ipv6_route(Ipv6Address::new(0xfd89, 0, 0, 0, 0, 0, 0, 2));
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::v4(10, 89, 0, 2), 32));
            let _ = addrs.push(IpCidr::new(
                IpAddress::Ipv6(Ipv6Address::new(0xfd89, 0, 0, 0, 0, 0, 0, 2)),
                128,
            ));
        });

        let mut sockets = SocketSet::new(vec![]);
        let mut conns: Vec<TunConn> = Vec::new();
        let mut dns_map = DnsMap::new();
        let mut buf = [0u8; 2048];

        while !*shutdown.borrow() {
            // Read available packets from TUN
            let mut got_packet = false;
            for _ in 0..32 {
                let n = unsafe { libc::read(tun_fd, buf.as_mut_ptr().cast(), buf.len()) };
                if n <= 0 {
                    break;
                }
                got_packet = true;
                let pkt = &buf[..n as usize];
                match classify_tun_packet(pkt) {
                    PacketAction::DnsQuery => {
                        if let Some(reply) = handle_dns_packet(pkt, &mut dns_map) {
                            let _ =
                                unsafe { libc::write(tun_fd, reply.as_ptr().cast(), reply.len()) };
                        }
                    }
                    PacketAction::Tcp => {
                        // Fail-closed: drop all TCP until Arti Tor is Connected!
                        if !is_ready() {
                            continue;
                        }
                        if let Some((dst_ip, dst_port)) = extract_tcp_syn_dst(pkt) {
                            let host = match dst_ip {
                                IpAddress::Ipv4(v4) => {
                                    let std_ip = Ipv4Addr::from(v4.octets());
                                    dns_map
                                        .lookup(std_ip)
                                        .map(str::to_owned)
                                        .unwrap_or_else(|| std_ip.to_string())
                                }
                                IpAddress::Ipv6(v6) => v6.to_string(),
                            };
                            if is_webrtc_leak_host(&host) {
                                continue;
                            }
                            if let Some(dialer) = connector.read().ok().and_then(|g| g.clone()) {
                                let listen_ep = IpListenEndpoint {
                                    addr: Some(dst_ip),
                                    port: dst_port,
                                };
                                let waiting = conns.iter().any(|c| {
                                    let other = sockets.get::<tcp::Socket>(c.handle);
                                    other.state() == TcpState::Listen
                                        && other.listen_endpoint() == listen_ep
                                });
                                if !waiting && conns.len() < 256 {
                                    let rx_buf = tcp::SocketBuffer::new(vec![0; 32 * 1024]);
                                    let tx_buf = tcp::SocketBuffer::new(vec![0; 32 * 1024]);
                                    let mut sock = tcp::Socket::new(rx_buf, tx_buf);
                                    if sock.listen(listen_ep).is_ok() {
                                        let handle = sockets.add(sock);
                                        let (to_tor_tx, mut to_tor_rx) =
                                            mpsc::channel::<Vec<u8>>(32);
                                        let (from_tor_tx, from_tor_rx) =
                                            mpsc::channel::<Vec<u8>>(32);
                                        let task = rt.spawn(async move {
                                            let Ok(Ok(stream)) = tokio::time::timeout(
                                                Duration::from_secs(60),
                                                dialer(host, dst_port),
                                            )
                                            .await
                                            else {
                                                return;
                                            };
                                            let (mut r, mut w) = tokio::io::split(stream);
                                            let write_task = tokio::spawn(async move {
                                                while let Some(chunk) = to_tor_rx.recv().await {
                                                    if w.write_all(&chunk).await.is_err() {
                                                        break;
                                                    }
                                                }
                                                let _ = w.shutdown().await;
                                            });
                                            let _guard = AbortOnDrop(write_task.abort_handle());
                                            let mut tmp = vec![0u8; 8192];
                                            loop {
                                                match r.read(&mut tmp).await {
                                                    Ok(0) | Err(_) => break,
                                                    Ok(n) => {
                                                        if from_tor_tx
                                                            .send(tmp[..n].to_vec())
                                                            .await
                                                            .is_err()
                                                        {
                                                            break;
                                                        }
                                                    }
                                                }
                                            }
                                        });
                                        conns.push(TunConn {
                                            handle,
                                            to_tor: Some(to_tor_tx),
                                            from_tor: from_tor_rx,
                                            pending: Vec::new(),
                                            sent: 0,
                                            created: std::time::Instant::now(),
                                            task: Some(task.abort_handle()),
                                        });
                                    }
                                }
                            }
                        }
                        dev.rx.push_back(pkt.to_vec());
                    }
                    PacketAction::Drop => {}
                }
            }

            // Poll smoltcp interface
            let ts = now_smol();
            iface.poll(ts, &mut dev, &mut sockets);

            // Pump data between smoltcp TCP sockets and Arti Tor channels
            conns.retain_mut(|c| {
                let sock = sockets.get_mut::<tcp::Socket>(c.handle);
                // Take bytes from the app only when the queue to Tor has room for them.
                for _ in 0..8 {
                    if !sock.can_recv() {
                        break;
                    }
                    let Some(to_tor) = c.to_tor.as_ref() else {
                        break;
                    };
                    let Ok(permit) = to_tor.try_reserve() else {
                        break;
                    };
                    let mut tmp = vec![0u8; 4096];
                    match sock.recv_slice(&mut tmp) {
                        Ok(n) if n > 0 => {
                            tmp.truncate(n);
                            permit.send(tmp);
                        }
                        _ => break,
                    }
                }
                // The app closed its sending half: pass that on to Tor.
                if matches!(sock.state(), TcpState::CloseWait | TcpState::LastAck)
                    && !sock.can_recv()
                {
                    c.to_tor = None;
                }
                loop {
                    if c.sent < c.pending.len() {
                        if !sock.can_send() {
                            break;
                        }
                        match sock.send_slice(&c.pending[c.sent..]) {
                            Ok(n) if n > 0 => {
                                c.sent += n;
                                continue;
                            }
                            _ => break,
                        }
                    }
                    c.pending.clear();
                    c.sent = 0;
                    match c.from_tor.try_recv() {
                        Ok(data) => c.pending = data,
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            if matches!(sock.state(), TcpState::Listen | TcpState::SynReceived) {
                                sock.abort();
                            } else {
                                sock.close();
                            }
                            break;
                        }
                    }
                }
                if matches!(sock.state(), TcpState::Listen | TcpState::SynReceived)
                    && c.created.elapsed() > Duration::from_secs(30)
                {
                    sock.abort();
                }
                // A reset or closed connection from the app's side: done.
                let alive = sock.state() != TcpState::Closed;
                if !alive {
                    sockets.remove(c.handle);
                }
                alive
            });

            // Flush outgoing packets to TUN fd
            for out_pkt in dev.tx.drain(..) {
                let _ = unsafe { libc::write(tun_fd, out_pkt.as_ptr().cast(), out_pkt.len()) };
            }

            if !got_packet {
                std::thread::sleep(Duration::from_millis(4));
            }
        }
    }

    unsafe fn jstring_to_string(jenv: *mut JNIEnv, s: jstring) -> Option<String> {
        if s.is_null() {
            return None;
        }
        let ptr: *const c_char =
            unsafe { ((**jenv).v1_6.GetStringUTFChars)(jenv, s, std::ptr::null_mut()) };
        if ptr.is_null() {
            return None;
        }
        let out = unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned();
        unsafe { ((**jenv).v1_6.ReleaseStringUTFChars)(jenv, s, ptr) };
        Some(out)
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn Java_dev_veilcord_vpn_VeilcordVpnService_nativeStartTorVpn(
        jenv: *mut JNIEnv,
        _class: jclass,
        service: jni_sys::jobject,
        tun_fd: jint,
        state_dir: jstring,
        cache_dir: jstring,
    ) {
        let started = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // SAFETY: the JNI caller gives live references for the duration of the call.
            let state = unsafe { jstring_to_string(jenv, state_dir) };
            let cache = unsafe { jstring_to_string(jenv, cache_dir) };
            let service = unsafe { ServiceRef::new(jenv, service) };
            match (state, cache, service) {
                (Some(state), Some(cache), Some(service)) => {
                    start_vpn_runtime(
                        tun_fd as RawFd,
                        PathBuf::from(state),
                        PathBuf::from(cache),
                        Arc::new(service),
                    );
                    true
                }
                _ => false,
            }
        }))
        .unwrap_or(false);
        if !started {
            // SAFETY: ownership of the descriptor was transferred by Java.
            unsafe { libc::close(tun_fd) };
            ENABLED.store(false, Ordering::Release);
            set_state(TorVpnState::Error("Could not start the Tor VPN".into()));
        }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn Java_dev_veilcord_vpn_VeilcordVpnService_nativeStopTorVpn(
        _jenv: *mut JNIEnv,
        _class: jclass,
    ) {
        ENABLED.store(false, Ordering::Release);
        let _ = std::panic::catch_unwind(stop_runtime);
        set_state(TorVpnState::Off);
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn Java_dev_veilcord_vpn_VeilcordVpnService_nativeOnVpnDenied(
        _jenv: *mut JNIEnv,
        _class: jclass,
    ) {
        ENABLED.store(false, Ordering::Release);
        set_state(TorVpnState::Error("VPN permission denied".into()));
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn Java_dev_veilcord_vpn_VeilcordVpnService_nativeOnVpnError(
        jenv: *mut JNIEnv,
        _class: jclass,
        msg: jstring,
    ) {
        ENABLED.store(false, Ordering::Release);
        let text = unsafe { jstring_to_string(jenv, msg) }.unwrap_or_else(|| "VPN error".into());
        set_state(TorVpnState::Error(text));
    }

    // Keep unused imports clean
    #[allow(dead_code)]
    fn _unused_markers(_: Option<CString>, _: Option<c_int>, _: Option<IpEndpoint>) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_ipv4_udp(
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = (8 + payload.len()) as u16;
        let total = 20 + udp_len;
        let mut p = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 17, 0, 0];
        p[2..4].copy_from_slice(&total.to_be_bytes());
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(&sport.to_be_bytes());
        p.extend_from_slice(&dport.to_be_bytes());
        p.extend_from_slice(&udp_len.to_be_bytes());
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(payload);
        p
    }

    fn build_dns_query(tx_id: u16, domain: &str, qtype: u16) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(&tx_id.to_be_bytes());
        d.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        for label in domain.split('.') {
            d.push(label.len() as u8);
            d.extend_from_slice(label.as_bytes());
        }
        d.push(0);
        d.extend_from_slice(&qtype.to_be_bytes());
        d.extend_from_slice(&1u16.to_be_bytes());
        d
    }

    #[test]
    fn classifies_dns_tcp_and_drops_webrtc_udp() {
        let dns_pkt = build_ipv4_udp([10, 89, 0, 2], [10, 89, 0, 1], 53000, 53, &[0; 12]);
        assert_eq!(classify_tun_packet(&dns_pkt), PacketAction::DnsQuery);

        // STUN/WebRTC UDP to external IP MUST be dropped
        let stun_pkt = build_ipv4_udp([10, 89, 0, 2], [162, 159, 135, 233], 50000, 3478, &[0; 12]);
        assert_eq!(classify_tun_packet(&stun_pkt), PacketAction::Drop);

        // QUIC UDP 443 MUST be dropped
        let quic_pkt = build_ipv4_udp([10, 89, 0, 2], [162, 159, 135, 233], 50001, 443, &[0; 12]);
        assert_eq!(classify_tun_packet(&quic_pkt), PacketAction::Drop);

        // IPv4 TCP
        let mut tcp_pkt = vec![0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0, 0];
        tcp_pkt.extend_from_slice(&[10, 89, 0, 2, 198, 18, 0, 1]);
        tcp_pkt.extend_from_slice(&[0; 20]);
        assert_eq!(classify_tun_packet(&tcp_pkt), PacketAction::Tcp);
    }

    #[test]
    fn state_transitions_and_fail_closed_ready_flag() {
        set_state(TorVpnState::Off);
        assert!(!is_ready());
        assert!(status_description().contains("Tor VPN"));

        set_state(TorVpnState::WaitingPermission);
        assert!(!is_ready());
        assert!(status_description().contains("permission"));

        set_state(TorVpnState::Bootstrapping {
            percent: 42,
            detail: "building circuits".into(),
        });
        assert!(!is_ready());
        assert!(status_description().contains("42%"));

        set_state(TorVpnState::Connected);
        assert!(is_ready());
        assert!(status_description().contains("Connected"));

        set_state(TorVpnState::Error("network down".into()));
        assert!(!is_ready());
        assert!(status_description().contains("network down"));

        set_state(TorVpnState::Off);
        assert_eq!(state(), TorVpnState::Off);
        let _ = is_enabled();
    }

    #[test]
    fn fake_ip_dns_maps_domains_and_nxdomains_webrtc_hosts() {
        let mut map = DnsMap::new();

        // Normal Discord domain gets synthetic 198.18.x.y and resolves back cleanly
        let q = build_dns_query(0x1234, "discord.com", 1);
        let pkt = build_ipv4_udp([10, 89, 0, 2], [10, 89, 0, 1], 53100, 53, &q);
        let reply = handle_dns_packet(&pkt, &mut map).expect("dns reply");
        assert_eq!(&reply[12..16], &[10, 89, 0, 1]);
        assert_eq!(&reply[16..20], &[10, 89, 0, 2]);
        let dns_reply = &reply[28..];
        assert_eq!(dns_reply[3] & 0x0f, 0); // NOERROR
        let fake_ip = Ipv4Addr::new(
            dns_reply[dns_reply.len() - 4],
            dns_reply[dns_reply.len() - 3],
            dns_reply[dns_reply.len() - 2],
            dns_reply[dns_reply.len() - 1],
        );
        assert_eq!(fake_ip.octets()[0], 198);
        assert_eq!(fake_ip.octets()[1], 18);
        assert_eq!(map.lookup(fake_ip), Some("discord.com"));

        // WebRTC media host gets NXDOMAIN (RCODE = 3)
        let q_rtc = build_dns_query(0x5678, "us-east1.discord.media", 1);
        let pkt_rtc = build_ipv4_udp([10, 89, 0, 2], [10, 89, 0, 1], 53101, 53, &q_rtc);
        let reply_rtc = handle_dns_packet(&pkt_rtc, &mut map).expect("nxdomain reply");
        assert_eq!(reply_rtc[28 + 3] & 0x0f, 3); // NXDOMAIN
    }
}
