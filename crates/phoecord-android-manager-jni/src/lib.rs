//! Native JNI bridge for Veilcord Manager on Android.
//!
//! Exposes the exact Rust patching and compatibility-checking logic from
//! `phoecord-android-patcher` and `phoecord-android-check` to the Kotlin
//! manager app so on-device patching matches the PC path byte for byte.

#[cfg(target_os = "android")]
mod jni_bridge;

use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use phoecord_android_patcher::one::{BESIDE_PACKAGE, Way};
use phoecord_android_patcher::{DISCORD_CERTIFICATE, Job};
use ring::digest::{Context as DigestContext, SHA256};
use serde::Serialize;

const TRIED_VERSIONS: &str = include_str!("../../../signatures/android-tried.txt");

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PatcherInfo {
    pub patcher_version: &'static str,
    pub target_package: &'static str,
    pub has_vpn_dex: bool,
    pub vpn_dex_bytes: usize,
    pub tried_versions: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InspectResult {
    pub ok: bool,
    pub split: Option<String>,
    pub version_name: Option<String>,
    pub version_code: Option<u64>,
    pub certificate_sha256: Option<String>,
    pub certificate_matches_discord: bool,
    pub doubt: Option<String>,
    pub has_library: bool,
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckPartDto {
    pub name: String,
    pub only_page: bool,
    pub wrong: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckDiscordResult {
    pub ok: bool,
    pub fits: bool,
    pub has_page: bool,
    pub patcher_ready: bool,
    pub version_name: Option<String>,
    pub version_code: Option<u64>,
    pub certificate_sha256: Option<String>,
    pub certificate_matches_discord: bool,
    pub doubt: Option<String>,
    pub has_vpn_dex: bool,
    pub apk_count: usize,
    pub parts: Vec<CheckPartDto>,
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchDiscordResult {
    pub ok: bool,
    pub target_package: &'static str,
    pub out_apk_path: Option<String>,
    pub out_size_bytes: u64,
    pub out_sha256: Option<String>,
    pub new_key: bool,
    pub has_vpn_dex: bool,
    pub error: Option<String>,
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn sha256_file(path: &Path) -> anyhow::Result<(u64, String)> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut ctx = DigestContext::new(&SHA256);
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader
            .read(&mut buf)
            .with_context(|| format!("reading {}", path.display()))?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, hex_lower(ctx.finish().as_ref())))
}

pub fn tried_versions() -> Vec<String> {
    TRIED_VERSIONS
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(ToOwned::to_owned)
        .collect()
}

pub fn patcher_info_json() -> String {
    let vpn_dex = phoecord_android_patcher::veilcord_vpn_dex();
    let info = PatcherInfo {
        patcher_version: env!("CARGO_PKG_VERSION"),
        target_package: BESIDE_PACKAGE,
        has_vpn_dex: !vpn_dex.is_empty(),
        vpn_dex_bytes: vpn_dex.len(),
        tried_versions: tried_versions(),
    };
    serde_json::to_string(&info).unwrap_or_else(|_| "{}".to_owned())
}

pub fn inspect_apk_json(apk_path: &Path) -> String {
    let res = match phoecord_android_patcher::inspect(apk_path) {
        Ok(orig) => {
            let cert_hex = hex_lower(&orig.certificate);
            let matches = cert_hex.eq_ignore_ascii_case(DISCORD_CERTIFICATE);
            InspectResult {
                ok: true,
                split: orig.split,
                version_name: orig.version_name,
                version_code: Some(orig.version_code),
                certificate_sha256: Some(cert_hex),
                certificate_matches_discord: matches,
                doubt: orig.doubt,
                has_library: orig.has_library,
                error: None,
            }
        }
        Err(err) => InspectResult {
            ok: false,
            split: None,
            version_name: None,
            version_code: None,
            certificate_sha256: None,
            certificate_matches_discord: false,
            doubt: None,
            has_library: false,
            error: Some(err.to_string()),
        },
    };
    serde_json::to_string(&res)
        .unwrap_or_else(|_| r#"{"ok":false,"error":"json error"}"#.to_owned())
}

pub fn check_discord_json(apk_paths: &[PathBuf]) -> String {
    let res = check_discord_inner(apk_paths);
    serde_json::to_string(&res)
        .unwrap_or_else(|_| r#"{"ok":false,"error":"json error"}"#.to_owned())
}

fn check_discord_inner(apk_paths: &[PathBuf]) -> CheckDiscordResult {
    let has_vpn_dex = !phoecord_android_patcher::veilcord_vpn_dex().is_empty();
    if apk_paths.is_empty() {
        return CheckDiscordResult {
            ok: false,
            fits: false,
            has_page: false,
            patcher_ready: false,
            version_name: None,
            version_code: None,
            certificate_sha256: None,
            certificate_matches_discord: false,
            doubt: None,
            has_vpn_dex,
            apk_count: 0,
            parts: Vec::new(),
            error: Some("No APK files provided".to_owned()),
        };
    }

    // Locate the base APK (split == None) via inspect.
    let mut base_index: Option<usize> = None;
    let mut base_info = None;
    let mut first_err: Option<String> = None;

    for (idx, path) in apk_paths.iter().enumerate() {
        match phoecord_android_patcher::inspect(path) {
            Ok(orig) => {
                if orig.split.is_none() {
                    base_index = Some(idx);
                    base_info = Some(orig);
                    break;
                }
            }
            Err(err) => {
                if first_err.is_none() {
                    first_err = Some(format!("{}: {err}", path.display()));
                }
            }
        }
    }

    let Some(base_idx) = base_index else {
        return CheckDiscordResult {
            ok: false,
            fits: false,
            has_page: false,
            patcher_ready: false,
            version_name: None,
            version_code: None,
            certificate_sha256: None,
            certificate_matches_discord: false,
            doubt: None,
            has_vpn_dex,
            apk_count: apk_paths.len(),
            parts: Vec::new(),
            error: Some(first_err.unwrap_or_else(|| "No base Discord APK found".to_owned())),
        };
    };

    let orig = base_info.expect("base_info is set with base_index");
    let cert_hex = hex_lower(&orig.certificate);
    let cert_matches = cert_hex.eq_ignore_ascii_case(DISCORD_CERTIFICATE);

    let check = phoecord_android_check::check(&apk_paths[base_idx], apk_paths);
    let patcher_check = phoecord_android_patcher::check(apk_paths);
    let (patcher_ready, patcher_err) = match patcher_check {
        Ok(()) => (true, None),
        Err(err) => (false, Some(format!("{err:#}"))),
    };

    let parts = check
        .parts
        .iter()
        .map(|part| CheckPartDto {
            name: part.name.to_owned(),
            only_page: part.only_page,
            wrong: part.wrong.clone(),
        })
        .collect();

    CheckDiscordResult {
        ok: true,
        fits: check.fits() && patcher_ready,
        has_page: check.has_page() && patcher_ready,
        patcher_ready,
        version_name: orig.version_name,
        version_code: Some(orig.version_code),
        certificate_sha256: Some(cert_hex),
        certificate_matches_discord: cert_matches,
        doubt: orig.doubt,
        has_vpn_dex,
        apk_count: apk_paths.len(),
        parts,
        error: patcher_err,
    }
}

pub fn patch_discord_json(
    apk_paths: &[PathBuf],
    loader_path: &Path,
    keystore_path: &Path,
    out_apk_path: &Path,
) -> String {
    let has_vpn_dex = !phoecord_android_patcher::veilcord_vpn_dex().is_empty();
    let res = match patch_discord_inner(apk_paths, loader_path, keystore_path, out_apk_path) {
        Ok((size, sha256, new_key)) => PatchDiscordResult {
            ok: true,
            target_package: BESIDE_PACKAGE,
            out_apk_path: Some(out_apk_path.display().to_string()),
            out_size_bytes: size,
            out_sha256: Some(sha256),
            new_key,
            has_vpn_dex,
            error: None,
        },
        Err(err) => PatchDiscordResult {
            ok: false,
            target_package: BESIDE_PACKAGE,
            out_apk_path: None,
            out_size_bytes: 0,
            out_sha256: None,
            new_key: false,
            has_vpn_dex,
            error: Some(format!("{err:#}")),
        },
    };
    serde_json::to_string(&res)
        .unwrap_or_else(|_| r#"{"ok":false,"error":"json error"}"#.to_owned())
}

fn patch_discord_inner(
    apk_paths: &[PathBuf],
    loader_path: &Path,
    keystore_path: &Path,
    out_apk_path: &Path,
) -> anyhow::Result<(u64, String, bool)> {
    if apk_paths.is_empty() {
        bail!("No Discord APK files were provided");
    }
    let loader = fs::read(loader_path)
        .with_context(|| format!("reading loader {}", loader_path.display()))?;
    if loader.is_empty() {
        bail!("Loader library is empty");
    }
    if let Some(parent) = keystore_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating keystore dir {}", parent.display()))?;
    }
    if let Some(parent) = out_apk_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating output dir {}", parent.display()))?;
    }
    let new_key = !keystore_path.try_exists().unwrap_or(false);
    let job = Job {
        apks: apk_paths,
        loader: &loader,
        keystore: keystore_path,
        out: out_apk_path,
    };
    phoecord_android_patcher::patch_one(&job, Way::Beside)?;
    let (size, sha256) = sha256_file(out_apk_path)?;
    Ok((size, sha256, new_key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patcher_info_is_valid_json() {
        let json = patcher_info_json();
        let val: serde_json::Value = serde_json::from_str(&json).expect("valid json");
        assert_eq!(val["targetPackage"], BESIDE_PACKAGE);
        assert!(val["triedVersions"].is_array());
        assert!(
            val["triedVersions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == "359.24")
        );
    }

    #[test]
    fn check_empty_apks_returns_error_json() {
        let json = check_discord_json(&[]);
        let val: serde_json::Value = serde_json::from_str(&json).expect("valid json");
        assert_eq!(val["ok"], false);
        assert!(val["error"].as_str().unwrap().contains("No APK"));
    }

    #[test]
    fn inspect_missing_file_returns_error_json() {
        let json = inspect_apk_json(Path::new("/nonexistent/path/base.apk"));
        let val: serde_json::Value = serde_json::from_str(&json).expect("valid json");
        assert_eq!(val["ok"], false);
        assert!(val["error"].is_string());
    }

    #[test]
    fn patch_missing_loader_returns_error_json() {
        let dir = tempfile::tempdir().unwrap();
        let json = patch_discord_json(
            &[dir.path().join("base.apk")],
            &dir.path().join("missing-libpcl.so"),
            &dir.path().join("key.jks"),
            &dir.path().join("out.apk"),
        );
        let val: serde_json::Value = serde_json::from_str(&json).expect("valid json");
        assert_eq!(val["ok"], false);
        assert!(val["error"].as_str().unwrap().contains("reading loader"));
    }

    #[test]
    fn sha256_file_matches_known_digest() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("hello.txt");
        fs::write(&p, b"hello").unwrap();
        let (size, hex) = sha256_file(&p).unwrap();
        assert_eq!(size, 5);
        assert_eq!(
            hex,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }
}
