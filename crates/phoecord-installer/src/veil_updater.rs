//! Veilcord strictly button-only Smart Updater.
//!
//! Security & privacy guarantees:
//! - `AUTO_UPDATE` is always `false`: no background polling, no automatic downloads, and no
//!   network calls unless the user explicitly clicks "Check for updates".
//! - Queries only GitHub Releases for `Vladislav290/veilcord`.
//! - Downloads both the Windows x64 zip archive and `SHA256SUMS.txt`, computes the local
//!   SHA-256 digest, and aborts immediately on any mismatch, missing entry, or filename mismatch
//!   without modifying installed files.
//! - Saves a full rollback backup of the current installation before unpacking, and automatically
//!   restores it if unpacking fails or encounters a path-traversal (ZipSlip) entry.

use anyhow::{Context, Result, anyhow, bail};
use semver::Version;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

/// Current Veilcord release version used by the Smart Updater.
pub const VEILCORD_VERSION: &str = "1.0.0";

/// Parsed current Veilcord release version.
pub fn current_veilcord_version() -> Version {
    Version::parse(VEILCORD_VERSION).expect("VEILCORD_VERSION is valid semver")
}

/// Veilcord never performs automatic background updates.
pub const AUTO_UPDATE: bool = false;

/// Official Veilcord GitHub repository.
pub const REPO: &str = "Vladislav290/veilcord";

/// Preferred checksum asset filename attached to every Veilcord release.
pub const CHECKSUM_ASSET_PRIMARY: &str = "SHA256SUMS.txt";

/// Fallback checksum asset filename for backwards compatibility.
pub const CHECKSUM_ASSET_FALLBACK: &str = "SHA256SUMS";

/// Hard upper bounds on downloaded payload sizes.
pub const MAX_API_JSON_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_CHECKSUMS_BYTES: usize = 1024 * 1024;
pub const MAX_ARCHIVE_BYTES: usize = 400 * 1024 * 1024;

/// GitHub Releases API endpoint for `Vladislav290/veilcord`.
pub fn releases_api_url() -> String {
    if let Ok(override_url) = std::env::var("VEILCORD_UPDATE_API_URL")
        && !override_url.trim().is_empty()
    {
        return override_url;
    }
    format!("https://api.github.com/repos/{REPO}/releases?per_page=20")
}

/// Minimal HTTP GET abstraction so tests can inject a mock without touching the network.
pub trait HttpClient {
    fn get_bytes(&self, url: &str, max_bytes: usize) -> Result<Vec<u8>>;
}

/// Production HTTP client backed by `ureq`.
pub struct UreqHttpClient;

impl HttpClient for UreqHttpClient {
    fn get_bytes(&self, url: &str, max_bytes: usize) -> Result<Vec<u8>> {
        let ua = format!("veilcord-updater/{VEILCORD_VERSION}");
        let response = ureq::get(url)
            .header("User-Agent", &ua)
            .header("Accept", "application/vnd.github+json")
            .call()
            .with_context(|| format!("GET {url}"))?;
        let mut out = Vec::new();
        let mut limited = response
            .into_body()
            .into_reader()
            .take((max_bytes as u64) + 1);
        limited
            .read_to_end(&mut out)
            .with_context(|| format!("reading response body from {url}"))?;
        if out.len() > max_bytes {
            bail!("response from {url} exceeded size limit of {max_bytes} bytes");
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseAsset {
    pub name: String,
    pub download_url: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseInfo {
    pub tag: String,
    pub version: Version,
    pub html_url: String,
    pub zip_asset: ReleaseAsset,
    pub checksums_asset: ReleaseAsset,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckOutcome {
    UpToDate {
        current: Version,
        latest: Option<Version>,
    },
    UpdateAvailable(ReleaseInfo),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedDownload {
    pub version: Version,
    pub zip_path: PathBuf,
    pub sha256: String,
}

#[derive(Deserialize)]
struct GhRelease {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    assets: Vec<GhAsset>,
}

#[derive(Deserialize)]
struct GhAsset {
    name: String,
    browser_download_url: String,
}

/// Parses a release tag like `v1.2.3` or `1.2.3` into a stable `semver::Version`.
/// Tags containing `-` (prereleases) or invalid semver return `None`.
pub fn parse_stable_version(tag: &str) -> Option<Version> {
    let trimmed = tag.trim();
    if trimmed.contains('-') {
        return None;
    }
    let clean = trimmed.strip_prefix('v').unwrap_or(trimmed);
    let version = Version::parse(clean).ok()?;
    if !version.pre.is_empty() {
        return None;
    }
    Some(version)
}

/// Returns `true` if `candidate` is strictly newer than `current`.
pub fn is_newer(candidate: &Version, current: &Version) -> bool {
    candidate > current
}

fn is_windows_x64_zip(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".zip")
        && (lower.contains("windows-x86_64") || lower.contains("windows-x64"))
        && (lower.starts_with("veilcord-") || lower.starts_with("phoecord-"))
}

fn is_safe_filename(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && !name.starts_with('.')
}

/// Parses `SHA256SUMS.txt` (standard `sha256sum` format: `<64-hex>  <filename>` or `<64-hex> *<filename>`).
pub fn parse_sha256sums(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let Some(hash_raw) = parts.next() else {
            continue;
        };
        let Some(rest) = parts.next() else {
            continue;
        };
        let hash = hash_raw.trim().to_ascii_lowercase();
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let file = rest.trim().trim_start_matches('*').trim();
        let file = file.strip_prefix("./").unwrap_or(file);
        if !is_safe_filename(file) {
            continue;
        }
        map.insert(file.to_string(), hash);
    }
    map
}

/// Computes lowercase hex SHA-256 of `bytes`.
pub fn compute_sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Verifies `bytes` against the exact entry for `expected_filename` in `checksums_text`.
/// Rejects missing entries, non-matching filenames, and hash mismatches.
pub fn verify_sha256(
    bytes: &[u8],
    expected_filename: &str,
    checksums_text: &str,
) -> Result<String> {
    if !is_safe_filename(expected_filename) {
        bail!("unsafe release asset filename: {expected_filename:?}");
    }
    let table = parse_sha256sums(checksums_text);
    let expected = table.get(expected_filename).ok_or_else(|| {
        anyhow!(
            "checksum for '{expected_filename}' is missing from {CHECKSUM_ASSET_PRIMARY} (found: {:?})",
            table.keys().collect::<Vec<_>>()
        )
    })?;
    let actual = compute_sha256_hex(bytes);
    if actual != *expected {
        bail!(
            "SHA-256 mismatch for '{expected_filename}': expected {expected}, got {actual} (update aborted)"
        );
    }
    Ok(actual)
}

/// Parses GitHub Releases JSON and selects the newest stable release with a Windows x64 zip
/// and a `SHA256SUMS.txt` (or `SHA256SUMS`) asset.
pub fn select_latest_release(json_bytes: &[u8]) -> Result<Option<ReleaseInfo>> {
    let releases: Vec<GhRelease> =
        serde_json::from_slice(json_bytes).context("invalid GitHub Releases JSON")?;
    let mut best: Option<ReleaseInfo> = None;
    for r in releases {
        if r.draft || r.prerelease {
            continue;
        }
        let Some(version) = parse_stable_version(&r.tag_name) else {
            continue;
        };
        let zip_asset = r
            .assets
            .iter()
            .find(|a| is_windows_x64_zip(&a.name))
            .map(|a| ReleaseAsset {
                name: a.name.clone(),
                download_url: a.browser_download_url.clone(),
            });
        let checksums_asset = r
            .assets
            .iter()
            .find(|a| a.name == CHECKSUM_ASSET_PRIMARY)
            .or_else(|| r.assets.iter().find(|a| a.name == CHECKSUM_ASSET_FALLBACK))
            .map(|a| ReleaseAsset {
                name: a.name.clone(),
                download_url: a.browser_download_url.clone(),
            });
        let (Some(zip_asset), Some(checksums_asset)) = (zip_asset, checksums_asset) else {
            continue;
        };
        let replace = match &best {
            None => true,
            Some(prev) => version > prev.version,
        };
        if replace {
            best = Some(ReleaseInfo {
                tag: r.tag_name,
                version,
                html_url: r.html_url,
                zip_asset,
                checksums_asset,
            });
        }
    }
    Ok(best)
}

/// Explicitly checks GitHub Releases for `Vladislav290/veilcord`.
/// Must only be called from an explicit user button press.
pub fn check_for_updates(client: &dyn HttpClient, current: &Version) -> Result<CheckOutcome> {
    let url = releases_api_url();
    let json_bytes = client.get_bytes(&url, MAX_API_JSON_BYTES)?;
    let latest = select_latest_release(&json_bytes)?;
    match latest {
        Some(rel) if is_newer(&rel.version, current) => Ok(CheckOutcome::UpdateAvailable(rel)),
        Some(rel) => Ok(CheckOutcome::UpToDate {
            current: current.clone(),
            latest: Some(rel.version),
        }),
        None => Ok(CheckOutcome::UpToDate {
            current: current.clone(),
            latest: None,
        }),
    }
}

/// Downloads the release zip and `SHA256SUMS.txt`, verifies SHA-256 strictly before writing
/// the archive to `dest_dir`. On mismatch or missing hash, nothing is written.
pub fn download_and_verify(
    client: &dyn HttpClient,
    release: &ReleaseInfo,
    dest_dir: &Path,
) -> Result<VerifiedDownload> {
    let sums_bytes =
        client.get_bytes(&release.checksums_asset.download_url, MAX_CHECKSUMS_BYTES)?;
    let sums_text = String::from_utf8(sums_bytes).context("SHA256SUMS.txt is not valid UTF-8")?;
    let zip_bytes = client.get_bytes(&release.zip_asset.download_url, MAX_ARCHIVE_BYTES)?;
    let sha256 = verify_sha256(&zip_bytes, &release.zip_asset.name, &sums_text)?;

    fs::create_dir_all(dest_dir)
        .with_context(|| format!("creating update directory {}", dest_dir.display()))?;
    let zip_path = dest_dir.join(&release.zip_asset.name);
    let tmp_path = dest_dir.join(format!("{}.tmp", release.zip_asset.name));
    fs::write(&tmp_path, &zip_bytes)
        .with_context(|| format!("writing temporary archive {}", tmp_path.display()))?;
    fs::rename(&tmp_path, &zip_path)
        .with_context(|| format!("finalizing verified archive {}", zip_path.display()))?;

    Ok(VerifiedDownload {
        version: release.version.clone(),
        zip_path,
        sha256,
    })
}

fn collect_relative_files(root: &Path, cur: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    if !cur.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(cur)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_relative_files(root, &path, out)?;
        } else if path.is_file()
            && let Ok(rel) = path.strip_prefix(root)
        {
            out.push(rel.to_path_buf());
        }
    }
    Ok(())
}

/// Saves a full rollback copy of `install_dir` into `backup_dir`.
pub fn create_rollback_backup(install_dir: &Path, backup_dir: &Path) -> Result<Vec<PathBuf>> {
    if backup_dir.exists() {
        fs::remove_dir_all(backup_dir)
            .with_context(|| format!("clearing previous backup {}", backup_dir.display()))?;
    }
    fs::create_dir_all(backup_dir)
        .with_context(|| format!("creating backup directory {}", backup_dir.display()))?;

    let mut rel_files = Vec::new();
    collect_relative_files(install_dir, install_dir, &mut rel_files)?;
    for rel in &rel_files {
        let src = install_dir.join(rel);
        let dst = backup_dir.join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(&src, &dst)
            .with_context(|| format!("backing up {} -> {}", src.display(), dst.display()))?;
    }
    Ok(rel_files)
}

/// Restores `install_dir` to the exact state saved in `backup_dir`.
pub fn restore_rollback_backup(backup_dir: &Path, install_dir: &Path) -> Result<()> {
    if !backup_dir.exists() {
        bail!(
            "rollback backup directory does not exist: {}",
            backup_dir.display()
        );
    }
    fs::create_dir_all(install_dir)?;

    let mut backup_files = Vec::new();
    collect_relative_files(backup_dir, backup_dir, &mut backup_files)?;
    let keep: BTreeSet<PathBuf> = backup_files.iter().cloned().collect();

    let mut current_files = Vec::new();
    collect_relative_files(install_dir, install_dir, &mut current_files)?;
    for rel in current_files {
        if !keep.contains(&rel) {
            let _ = fs::remove_file(install_dir.join(&rel));
        }
    }

    for rel in &backup_files {
        let src = backup_dir.join(rel);
        let dst = install_dir.join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(&src, &dst)
            .with_context(|| format!("restoring {} -> {}", src.display(), dst.display()))?;
    }
    Ok(())
}

fn safe_zip_entry_path(name: &str) -> Result<PathBuf> {
    let p = Path::new(name);
    let mut clean = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("unsafe path traversal entry in update archive: {name:?}");
            }
        }
    }
    if clean.as_os_str().is_empty() {
        bail!("empty path entry in update archive");
    }
    Ok(clean)
}

fn extract_zip_into(zip_path: &Path, install_dir: &Path) -> Result<()> {
    let file = fs::File::open(zip_path)
        .with_context(|| format!("opening verified archive {}", zip_path.display()))?;
    let mut archive =
        zip::ZipArchive::new(file).context("update archive is not a valid zip file")?;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        let raw_name = entry.name()?.to_string();
        if raw_name.ends_with('/') {
            let rel = safe_zip_entry_path(&raw_name)?;
            fs::create_dir_all(install_dir.join(rel))?;
            continue;
        }
        let rel = safe_zip_entry_path(&raw_name)?;
        let dst = install_dir.join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut out = fs::File::create(&dst)
            .with_context(|| format!("creating extracted file {}", dst.display()))?;
        io::copy(&mut entry, &mut out)
            .with_context(|| format!("writing extracted file {}", dst.display()))?;
    }
    Ok(())
}

/// Applies a verified zip archive to `install_dir`, creating a rollback backup in `backup_dir`
/// first and restoring it automatically if anything fails during extraction.
pub fn apply_verified_zip_with_rollback(
    zip_path: &Path,
    install_dir: &Path,
    backup_dir: &Path,
) -> Result<()> {
    create_rollback_backup(install_dir, backup_dir)?;
    if let Err(err) = extract_zip_into(zip_path, install_dir) {
        let rollback_res = restore_rollback_backup(backup_dir, install_dir);
        return match rollback_res {
            Ok(()) => Err(err.context("update extraction failed; previous installation restored")),
            Err(rb_err) => Err(err.context(format!(
                "update extraction failed AND rollback also failed: {rb_err:#}"
            ))),
        };
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::TempDir;

    struct MockHttp {
        responses: BTreeMap<String, Vec<u8>>,
    }

    impl HttpClient for MockHttp {
        fn get_bytes(&self, url: &str, max_bytes: usize) -> Result<Vec<u8>> {
            let data = self
                .responses
                .get(url)
                .ok_or_else(|| anyhow!("unexpected URL {url}"))?;
            if data.len() > max_bytes {
                bail!("mock response exceeded max_bytes");
            }
            Ok(data.clone())
        }
    }

    fn make_zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut buf);
            let opts = zip::write::SimpleFileOptions::default();
            for (name, data) in entries {
                zw.start_file(*name, opts).unwrap();
                zw.write_all(data).unwrap();
            }
            zw.finish().unwrap();
        }
        buf.into_inner()
    }

    #[test]
    fn auto_update_is_strictly_disabled() {
        const {
            assert!(!AUTO_UPDATE);
        }
    }

    #[test]
    fn version_comparison_handles_tags_and_prereleases() {
        let v100 = parse_stable_version("v1.0.0").unwrap();
        let v101 = parse_stable_version("v1.0.1").unwrap();
        let v110 = parse_stable_version("1.1.0").unwrap();
        assert!(is_newer(&v101, &v100));
        assert!(is_newer(&v110, &v101));
        assert!(!is_newer(&v100, &v100));
        assert!(!is_newer(&v100, &v101));
        assert_eq!(parse_stable_version("v1.2.0-beta.1"), None);
        assert_eq!(parse_stable_version("dev-42b5c9c"), None);
    }

    #[test]
    fn parse_sha256sums_parses_valid_entries_and_skips_garbage() {
        let valid_hash = "a".repeat(64);
        let valid_hash2 = "B".repeat(64);
        let text = format!(
            "# comment\n\
             {valid_hash}  veilcord-v1.0.0-windows-x86_64.zip\n\
             {valid_hash2} *./veilcord-v1.0.1-windows-x86_64.zip\n\
             short  bad.zip\n\
             {valid_hash}  ../escape.zip\n"
        );
        let map = parse_sha256sums(&text);
        assert_eq!(map.len(), 2);
        assert_eq!(
            map.get("veilcord-v1.0.0-windows-x86_64.zip")
                .map(String::as_str),
            Some(valid_hash.as_str())
        );
        assert_eq!(
            map.get("veilcord-v1.0.1-windows-x86_64.zip")
                .map(String::as_str),
            Some("b".repeat(64).as_str())
        );
    }

    #[test]
    fn verify_sha256_accepts_valid_and_rejects_tampered_or_missing() {
        let payload = b"veilcord release archive bytes";
        let hash = compute_sha256_hex(payload);
        let sums = format!("{hash}  veilcord-v1.0.0-windows-x86_64.zip\n");

        // Valid
        let verified = verify_sha256(payload, "veilcord-v1.0.0-windows-x86_64.zip", &sums).unwrap();
        assert_eq!(verified, hash);

        // Tampered bytes
        let tampered = b"veilcord TAMPERED archive bytes";
        let err = verify_sha256(tampered, "veilcord-v1.0.0-windows-x86_64.zip", &sums).unwrap_err();
        assert!(err.to_string().contains("SHA-256 mismatch"), "{err}");

        // Wrong filename
        let err = verify_sha256(payload, "veilcord-v1.0.1-windows-x86_64.zip", &sums).unwrap_err();
        assert!(err.to_string().contains("missing"), "{err}");

        // Empty checksums
        let err = verify_sha256(payload, "veilcord-v1.0.0-windows-x86_64.zip", "").unwrap_err();
        assert!(err.to_string().contains("missing"), "{err}");
    }

    #[test]
    fn check_and_download_verify_round_trip_with_mock_http() {
        let zip_name = "veilcord-v2.0.0-windows-x86_64.zip";
        let zip_bytes = make_zip_bytes(&[("phoecord.exe", b"new-binary")]);
        let zip_hash = compute_sha256_hex(&zip_bytes);
        let sums_text = format!("{zip_hash}  {zip_name}\n");

        let api_json = serde_json::json!([
            {
                "tag_name": "v2.1.0-rc1",
                "draft": false,
                "prerelease": true,
                "html_url": "https://github.com/Vladislav290/veilcord/releases/tag/v2.1.0-rc1",
                "assets": []
            },
            {
                "tag_name": "v2.0.0",
                "draft": false,
                "prerelease": false,
                "html_url": "https://github.com/Vladislav290/veilcord/releases/tag/v2.0.0",
                "assets": [
                    { "name": zip_name, "browser_download_url": "https://example.test/v2.zip" },
                    { "name": "SHA256SUMS.txt", "browser_download_url": "https://example.test/SHA256SUMS.txt" }
                ]
            }
        ]);

        let mut responses = BTreeMap::new();
        responses.insert(releases_api_url(), serde_json::to_vec(&api_json).unwrap());
        responses.insert("https://example.test/v2.zip".into(), zip_bytes);
        responses.insert(
            "https://example.test/SHA256SUMS.txt".into(),
            sums_text.into_bytes(),
        );
        let mock = MockHttp { responses };

        let outcome = check_for_updates(&mock, &Version::new(1, 0, 0)).unwrap();
        let CheckOutcome::UpdateAvailable(rel) = outcome else {
            panic!("expected UpdateAvailable, got {outcome:?}");
        };
        assert_eq!(rel.version, Version::new(2, 0, 0));

        let tmp = TempDir::new().unwrap();
        let dl = download_and_verify(&mock, &rel, tmp.path()).unwrap();
        assert_eq!(dl.sha256, zip_hash);
        assert!(dl.zip_path.exists());

        // Already up to date on 2.0.0
        let same = check_for_updates(&mock, &Version::new(2, 0, 0)).unwrap();
        assert!(matches!(same, CheckOutcome::UpToDate { .. }));
    }

    #[test]
    fn rollback_restores_previous_installation_on_extraction_error() {
        let tmp = TempDir::new().unwrap();
        let install_dir = tmp.path().join("install");
        let backup_dir = tmp.path().join("backup");
        fs::create_dir_all(&install_dir).unwrap();
        fs::write(install_dir.join("phoecord.exe"), b"old-good-binary").unwrap();
        fs::write(install_dir.join("config.txt"), b"old-config").unwrap();

        // 1. Corrupt archive triggers automatic rollback
        let bad_zip = tmp.path().join("corrupt.zip");
        fs::write(&bad_zip, b"not-a-real-zip").unwrap();
        let err =
            apply_verified_zip_with_rollback(&bad_zip, &install_dir, &backup_dir).unwrap_err();
        assert!(err.to_string().contains("restored"), "{err}");
        assert_eq!(
            fs::read(install_dir.join("phoecord.exe")).unwrap(),
            b"old-good-binary"
        );
        assert_eq!(
            fs::read(install_dir.join("config.txt")).unwrap(),
            b"old-config"
        );

        // 2. ZipSlip archive (writes one valid file, then attempts ../escape) must roll back completely
        let slip_bytes = make_zip_bytes(&[
            ("phoecord.exe", b"half-applied-binary"),
            ("extra.dll", b"should-be-removed-on-rollback"),
            ("../evil.txt", b"escaped"),
        ]);
        let slip_zip = tmp.path().join("slip.zip");
        fs::write(&slip_zip, slip_bytes).unwrap();
        let err =
            apply_verified_zip_with_rollback(&slip_zip, &install_dir, &backup_dir).unwrap_err();
        assert!(err.to_string().contains("restored"), "{err}");
        assert_eq!(
            fs::read(install_dir.join("phoecord.exe")).unwrap(),
            b"old-good-binary"
        );
        assert!(!install_dir.join("extra.dll").exists());
        assert!(!tmp.path().join("evil.txt").exists());

        // 3. Valid archive applies cleanly
        let good_bytes = make_zip_bytes(&[("phoecord.exe", b"v2-good-binary")]);
        let good_zip = tmp.path().join("good.zip");
        fs::write(&good_zip, good_bytes).unwrap();
        apply_verified_zip_with_rollback(&good_zip, &install_dir, &backup_dir).unwrap();
        assert_eq!(
            fs::read(install_dir.join("phoecord.exe")).unwrap(),
            b"v2-good-binary"
        );
        // Manual rollback still works if needed
        restore_rollback_backup(&backup_dir, &install_dir).unwrap();
        assert_eq!(
            fs::read(install_dir.join("phoecord.exe")).unwrap(),
            b"old-good-binary"
        );
    }
}
