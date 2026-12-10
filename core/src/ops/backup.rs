use std::path::Path;

use argon2::Argon2;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::config::{LocalIdentity, RepoConfig, PROTOCOL_VERSION};
use crate::crypto::{aead_decrypt, aead_encrypt, hex_encode, random_bytes, write_len_prefixed, NONCE_SIZE};
use crate::keychain;
use crate::paths::MlsGitPaths;

const BACKUP_MAGIC: &[u8; 5] = b"MLSB1";
const SALT_SIZE: usize = 16;

#[derive(Serialize, Deserialize)]
struct BackupBundle {
    version: u32,
    group_id: String,
    identity: LocalIdentity,
    storage_key_hex: String,
    sqlite_b64: String,
}

fn derive_backup_key(passphrase: &str, salt: &[u8; SALT_SIZE]) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), salt, &mut key[..])
        .map_err(|e| anyhow::anyhow!("Argon2id key derivation failed: {}", e))?;
    Ok(key)
}

fn backup_aad(group_id: &[u8], salt: &[u8; SALT_SIZE]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(32 + group_id.len());
    aad.extend_from_slice(b"mlsgit-backup-v1");
    write_len_prefixed(&mut aad, group_id);
    aad.extend_from_slice(salt);
    aad
}

fn resolve_passphrase(flag: Option<&str>) -> anyhow::Result<Zeroizing<String>> {
    if let Some(p) = flag {
        if p.is_empty() {
            anyhow::bail!("backup passphrase cannot be empty");
        }
        return Ok(Zeroizing::new(p.to_string()));
    }
    if let Ok(p) = std::env::var("MLSGIT_BACKUP_PASSPHRASE") {
        if !p.is_empty() {
            return Ok(Zeroizing::new(p));
        }
    }
    anyhow::bail!("passphrase required: pass --passphrase <PASS> or set MLSGIT_BACKUP_PASSPHRASE")
}

/// Export an Argon2id + AES-256-GCM encrypted backup of local MLS state for disaster recovery or another machine.
pub fn backup(root: &Path, out_path: &Path, passphrase: Option<&str>) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    let config = RepoConfig::read(&paths.config_toml())?;
    let group_id = config.group_id_bytes()?;
    let identity = LocalIdentity::read(&paths.identity_toml())?;
    if identity.group_id != config.group_id {
        anyhow::bail!("local identity group_id does not match .mlsgit/config.toml");
    }

    if identity.require_touchid {
        keychain::authenticate_user("Export encrypted mlsgit recovery backup")?;
    }
    let storage_key = keychain::resolve_storage_key(&paths, &identity)?;
    let pass = resolve_passphrase(passphrase)?;

    let sqlite_bytes = std::fs::read(paths.mls_sqlite())?;
    let bundle = BackupBundle {
        version: PROTOCOL_VERSION,
        group_id: config.group_id.clone(),
        identity: identity.clone(),
        storage_key_hex: hex_encode(&storage_key[..]),
        sqlite_b64: B64.encode(&sqlite_bytes),
    };
    let bundle_json = Zeroizing::new(serde_json::to_vec(&bundle)?);

    let salt = random_bytes::<SALT_SIZE>();
    let backup_key = derive_backup_key(&pass, &salt)?;
    let aad = backup_aad(&group_id, &salt);
    let (nonce, ct) = aead_encrypt(&backup_key, &bundle_json, &aad)?;

    let mut out = Vec::with_capacity(BACKUP_MAGIC.len() + SALT_SIZE + NONCE_SIZE + ct.len());
    out.extend_from_slice(BACKUP_MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(out_path, &out)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(out_path) {
            let mut perms = meta.permissions();
            perms.set_mode(0o600);
            let _ = std::fs::set_permissions(out_path, perms);
        }
    }

    println!("Encrypted recovery backup written to {}", out_path.display());
    println!("  Member: {} ({})", identity.name, identity.member_id);
    println!("  Store this file in a password manager (e.g. 1Password) for disaster recovery or another machine.");
    Ok(())
}

/// Restore local MLS state from an encrypted recovery backup into a fresh clone on any machine.
pub fn restore(
    root: &Path,
    backup_path: &Path,
    passphrase: Option<&str>,
    require_touchid: bool,
) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    if !paths.config_toml().exists() {
        anyhow::bail!("this repository is not initialized with mlsgit");
    }
    let config = RepoConfig::read(&paths.config_toml())?;
    let group_id = config.group_id_bytes()?;
    let pass = resolve_passphrase(passphrase)?;

    let raw = std::fs::read(backup_path)?;
    let header_len = BACKUP_MAGIC.len() + SALT_SIZE + NONCE_SIZE;
    if raw.len() < header_len + 16 || &raw[..5] != BACKUP_MAGIC {
        anyhow::bail!("invalid mlsgit backup file (bad magic or truncated)");
    }
    let salt: [u8; SALT_SIZE] = raw[5..5 + SALT_SIZE].try_into().unwrap();
    let nonce = &raw[5 + SALT_SIZE..header_len];
    let ct = &raw[header_len..];

    let backup_key = derive_backup_key(&pass, &salt)?;
    let aad = backup_aad(&group_id, &salt);
    let plain = Zeroizing::new(
        aead_decrypt(&backup_key, nonce, ct, &aad)
            .map_err(|_| anyhow::anyhow!("backup decryption failed (wrong passphrase or wrong repository)"))?,
    );
    let bundle: BackupBundle = serde_json::from_slice(&plain)?;
    if bundle.version != PROTOCOL_VERSION {
        anyhow::bail!("unsupported backup version: {}", bundle.version);
    }
    if bundle.group_id != config.group_id {
        anyhow::bail!("backup belongs to a different mlsgit group");
    }

    let storage_key = keychain::parse_key_hex(&bundle.storage_key_hex)?;
    let sqlite_bytes = B64.decode(&bundle.sqlite_b64)?;

    // Save storage_key into THIS machine's OS Keychain under a fresh account ID.
    let new_account = format!("repo-{}", hex_encode(&random_bytes::<16>()));
    keychain::store_in_keychain(&new_account, &storage_key)?;

    std::fs::create_dir_all(paths.state_dir())?;
    std::fs::write(paths.mls_sqlite(), &sqlite_bytes)?;

    let mut identity = bundle.identity;
    identity.keychain_account = new_account;
    identity.require_touchid = require_touchid;
    identity.write(&paths.identity_toml())?;

    // Install git config/hooks, unlock RAM agent if --touchid, sync, decrypt, and verify!
    if require_touchid {
        keychain::spawn_unlock_agent(
            root,
            &paths,
            &storage_key,
            keychain::DEFAULT_UNLOCK_TTL_SECS,
        )?;
    }
    super::attach::attach(root)?;
    println!("Restored mlsgit identity '{}' ({}) from backup.", identity.name, identity.member_id);
    Ok(())
}
