//! Local-only authenticated encryption utilities for Veilcord:
//! - Encrypted deleted-message log (`DeletedMessageVault`, opt-in)
//! - Password-protected settings backup/restore (`VeilBackup`, strictly no tokens)
//!
//! Uses AES-256-GCM with PBKDF2-HMAC-SHA256 (100,000 iterations), random 16-byte salt, and
//! random 12-byte nonce. Never transmits any data over the network.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use pbkdf2::pbkdf2_hmac;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fs;
use std::path::Path;

const PBKDF2_ITERATIONS: u32 = 100_000;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const BACKUP_MAGIC: &str = "VEILBACKUP1\n";

/// Encrypted binary envelope serialized as JSON/base64.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct EncryptedEnvelope {
    v: u8,
    iter: u32,
    salt_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

fn derive_key(passphrase: &str, salt: &[u8], iterations: u32) -> Result<[u8; 32]> {
    if passphrase.is_empty() {
        bail!("passphrase must not be empty");
    }
    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(passphrase.as_bytes(), salt, iterations, &mut key);
    Ok(key)
}

/// Encrypts `plaintext` with AES-256-GCM using a key derived from `passphrase`.
pub fn encrypt_bytes(plaintext: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    getrandom::fill(&mut salt).map_err(|e| anyhow!("RNG error generating salt: {e}"))?;
    getrandom::fill(&mut nonce_bytes).map_err(|e| anyhow!("RNG error generating nonce: {e}"))?;

    let key = derive_key(passphrase, &salt, PBKDF2_ITERATIONS)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| anyhow!("cipher init: {e}"))?;
    let nonce = Nonce::from(nonce_bytes);
    let ciphertext = cipher
        .encrypt(&nonce, plaintext)
        .map_err(|_| anyhow!("AES-256-GCM encryption failed"))?;

    let env = EncryptedEnvelope {
        v: 1,
        iter: PBKDF2_ITERATIONS,
        salt_b64: B64.encode(salt),
        nonce_b64: B64.encode(nonce_bytes),
        ciphertext_b64: B64.encode(ciphertext),
    };
    serde_json::to_vec(&env).context("serializing encrypted envelope")
}

/// Decrypts an envelope produced by [`encrypt_bytes`], rejecting wrong passphrases or tampering.
pub fn decrypt_bytes(envelope_bytes: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    let env: EncryptedEnvelope =
        serde_json::from_slice(envelope_bytes).context("invalid encrypted envelope")?;
    if env.v != 1 || env.iter < 10_000 {
        bail!("unsupported encrypted envelope version or weak KDF parameters");
    }
    let salt = B64.decode(&env.salt_b64).context("invalid salt base64")?;
    let nonce_bytes = B64.decode(&env.nonce_b64).context("invalid nonce base64")?;
    let ciphertext = B64
        .decode(&env.ciphertext_b64)
        .context("invalid ciphertext base64")?;
    if salt.len() != SALT_LEN || nonce_bytes.len() != NONCE_LEN {
        bail!("invalid salt or nonce length");
    }

    let key = derive_key(passphrase, &salt, env.iter)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| anyhow!("cipher init: {e}"))?;
    let nonce: Nonce<_> = nonce_bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("invalid nonce length"))?;
    cipher
        .decrypt(&nonce, ciphertext.as_ref())
        .map_err(|_| anyhow!("decryption failed: wrong passphrase or corrupted data"))
}

// ---------------------------------------------------------------------------
// 1. Encrypted Deleted-Message Log (opt-in, local-only)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletedMessageRecord {
    pub message_id: String,
    pub channel_id: String,
    pub author_id: String,
    pub author_name: String,
    pub content: String,
    pub deleted_at_unix: u64,
}

/// Opt-in local-only vault for captured deleted messages, encrypted at rest.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletedMessageVault {
    pub enabled: bool,
    pub records: Vec<DeletedMessageRecord>,
}

impl DeletedMessageVault {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            records: Vec::new(),
        }
    }

    /// Maximum number of deleted messages retained in memory to bound RAM usage.
    pub const MAX_RECORDS: usize = 500;

    /// Captures a deleted message only when the user explicitly opted in (`enabled == true`).
    /// Tokens inside message content are automatically redacted before storage.
    pub fn capture(&mut self, mut record: DeletedMessageRecord) -> bool {
        if !self.enabled {
            return false;
        }
        record.content = crate::privacy::redact_tokens(&record.content);
        if self.records.len() >= Self::MAX_RECORDS {
            let drop_n = self.records.len() + 1 - Self::MAX_RECORDS;
            self.records.drain(..drop_n);
        }
        self.records.push(record);
        true
    }

    /// Encrypts the vault into an authenticated ciphertext blob.
    pub fn seal(&self, passphrase: &str) -> Result<Vec<u8>> {
        let json = serde_json::to_vec(self).context("serializing deleted message vault")?;
        encrypt_bytes(&json, passphrase)
    }

    /// Decrypts a vault blob sealed with [`Self::seal`].
    pub fn open(blob: &[u8], passphrase: &str) -> Result<Self> {
        let json = decrypt_bytes(blob, passphrase)?;
        serde_json::from_slice(&json).context("deserializing deleted message vault")
    }

    /// Saves the encrypted vault atomically to `path`.
    pub fn save_to_file(&self, path: &Path, passphrase: &str) -> Result<()> {
        let blob = self.seal(passphrase)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        crate::atomic::write(path, &blob)?;
        Ok(())
    }

    /// Loads and decrypts a vault from `path`.
    pub fn load_from_file(path: &Path, passphrase: &str) -> Result<Self> {
        let blob = fs::read(path)
            .with_context(|| format!("reading encrypted vault {}", path.display()))?;
        Self::open(&blob, passphrase)
    }
}

// ---------------------------------------------------------------------------
// 2. Password-Protected Settings Backup / Restore (.veilbackup, NO tokens)
// ---------------------------------------------------------------------------

const FORBIDDEN_KEY_FRAGMENTS: &[&str] = &[
    "token",
    "secret",
    "cookie",
    "authorization",
    "password",
    "api_key",
    "apikey",
];

fn is_forbidden_toml_key_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('[') {
        return false;
    }
    let Some((lhs, _)) = trimmed.split_once('=') else {
        return false;
    };
    let key = lhs
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .to_ascii_lowercase();
    FORBIDDEN_KEY_FRAGMENTS
        .iter()
        .any(|frag| key.contains(frag))
}

/// Strips any token/secret/cookie/password/authorization keys and redacts any inline Discord
/// tokens from a `config.toml` string before export.
pub fn sanitize_config_for_backup(config_toml: &str) -> String {
    let mut kept = Vec::new();
    for line in config_toml.lines() {
        if is_forbidden_toml_key_line(line) {
            continue;
        }
        kept.push(crate::privacy::redact_tokens(line));
    }
    let mut out = kept.join("\n");
    if config_toml.ends_with('\n') && !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// Returns `true` if `config_toml` contains any forbidden token/secret key or a raw Discord token.
pub fn contains_forbidden_secrets(config_toml: &str) -> bool {
    config_toml.lines().any(is_forbidden_toml_key_line)
        || crate::privacy::contains_token(config_toml)
}

/// Contents of a `.veilbackup` archive.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupPayload {
    pub version: u32,
    pub theme: Option<String>,
    pub config_toml: String,
}

/// Exports `config_toml` + optional theme name into a password-protected `.veilbackup` blob.
/// Any token/secret/cookie keys are stripped automatically before encryption.
pub fn export_veilbackup(
    config_toml: &str,
    theme: Option<String>,
    password: &str,
) -> Result<Vec<u8>> {
    let clean_toml = sanitize_config_for_backup(config_toml);
    let payload = BackupPayload {
        version: 1,
        theme,
        config_toml: clean_toml,
    };
    let json = serde_json::to_vec(&payload).context("serializing backup payload")?;
    let encrypted = encrypt_bytes(&json, password)?;
    let mut out = Vec::with_capacity(BACKUP_MAGIC.len() + encrypted.len());
    out.extend_from_slice(BACKUP_MAGIC.as_bytes());
    out.extend_from_slice(&encrypted);
    Ok(out)
}

/// Imports a `.veilbackup` blob, rejecting wrong passwords, invalid headers, and any payload
/// containing forbidden token/secret keys.
pub fn import_veilbackup(blob: &[u8], password: &str) -> Result<BackupPayload> {
    let rest = blob
        .strip_prefix(BACKUP_MAGIC.as_bytes())
        .ok_or_else(|| anyhow!("invalid .veilbackup file header"))?;
    let json = decrypt_bytes(rest, password)?;
    let payload: BackupPayload =
        serde_json::from_slice(&json).context("deserializing backup payload")?;
    if payload.version != 1 {
        bail!("unsupported .veilbackup version: {}", payload.version);
    }
    if contains_forbidden_secrets(&payload.config_toml) {
        bail!("backup rejected: config contains forbidden token or secret keys");
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn deleted_message_vault_encrypts_decrypts_and_rejects_wrong_key() {
        let mut vault = DeletedMessageVault::new(false);
        // Opt-in disabled: capture is ignored
        assert!(!vault.capture(DeletedMessageRecord {
            message_id: "1".into(),
            channel_id: "10".into(),
            author_id: "100".into(),
            author_name: "alice".into(),
            content: "ignored".into(),
            deleted_at_unix: 1_700_000_000,
        }));
        assert!(vault.records.is_empty());

        // Enable opt-in and capture a message
        vault.enabled = true;
        assert!(vault.capture(DeletedMessageRecord {
            message_id: "2".into(),
            channel_id: "10".into(),
            author_id: "100".into(),
            author_name: "alice".into(),
            content: "deleted secret note".into(),
            deleted_at_unix: 1_700_000_010,
        }));

        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("deleted.veilvault");
        vault.save_to_file(&path, "strong-passphrase-123").unwrap();

        // Raw file on disk must not contain plaintext
        let raw = fs::read(&path).unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("deleted secret note"));

        // Round-trip with correct passphrase
        let loaded = DeletedMessageVault::load_from_file(&path, "strong-passphrase-123").unwrap();
        assert_eq!(loaded, vault);

        // Wrong passphrase must fail
        let err = DeletedMessageVault::load_from_file(&path, "wrong-passphrase").unwrap_err();
        assert!(err.to_string().contains("decryption failed"), "{err}");
    }

    #[test]
    fn veilbackup_round_trip_strips_tokens_and_rejects_wrong_password_or_injected_tokens() {
        let fake_token = "MTIzNDU2Nzg5MDEyMzQ1Njc4OTA.AbCdEf.abcdefghijklmnopqrstuvwxyz12345678";
        let raw_config = format!(
            "[privacy]\nblock_telemetry = true\ndiscord_token = \"{fake_token}\"\nsession_cookie = \"abc\"\n[plugins.no_track]\nenabled = true\n"
        );

        let blob =
            export_veilbackup(&raw_config, Some("veilcord-violet".into()), "backup-pw-42").unwrap();
        assert!(blob.starts_with(BACKUP_MAGIC.as_bytes()));
        assert!(!String::from_utf8_lossy(&blob).contains("block_telemetry"));

        // Wrong password fails
        assert!(import_veilbackup(&blob, "wrong-pw").is_err());

        // Correct password succeeds and tokens/cookies are stripped
        let restored = import_veilbackup(&blob, "backup-pw-42").unwrap();
        assert_eq!(restored.theme.as_deref(), Some("veilcord-violet"));
        assert!(restored.config_toml.contains("block_telemetry = true"));
        assert!(!restored.config_toml.contains("discord_token"));
        assert!(!restored.config_toml.contains("session_cookie"));
        assert!(!restored.config_toml.contains(fake_token));

        // Craft a backup that bypasses export sanitization and contains a token key -> import must reject
        let evil_payload = BackupPayload {
            version: 1,
            theme: None,
            config_toml: "user_token = \"leaked\"\n".into(),
        };
        let mut evil_blob = BACKUP_MAGIC.as_bytes().to_vec();
        evil_blob.extend_from_slice(
            &encrypt_bytes(&serde_json::to_vec(&evil_payload).unwrap(), "pw").unwrap(),
        );
        let err = import_veilbackup(&evil_blob, "pw").unwrap_err();
        assert!(err.to_string().contains("forbidden token"), "{err}");
    }

    #[test]
    fn bounds_deleted_message_records_to_max_capacity() {
        let mut vault = DeletedMessageVault::new(true);
        for i in 0..(DeletedMessageVault::MAX_RECORDS + 25) {
            assert!(vault.capture(DeletedMessageRecord {
                message_id: i.to_string(),
                channel_id: "c1".into(),
                author_id: "u1".into(),
                author_name: "alice".into(),
                content: format!("msg {i}"),
                deleted_at_unix: i as u64,
            }));
        }
        assert_eq!(vault.records.len(), DeletedMessageVault::MAX_RECORDS);
        assert_eq!(vault.records[0].message_id, "25");
    }
}
