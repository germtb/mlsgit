use std::path::Path;

use argon2::Argon2;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use openmls::prelude::MlsGroup;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::config::{LocalIdentity, RepoConfig, PROTOCOL_VERSION};
use crate::crypto::{
    aead_decrypt, aead_encrypt, hex_encode, random_bytes, write_len_prefixed, NONCE_SIZE,
};
use crate::git;
use crate::keychain;
use crate::mls::{self, SqliteProvider};
use crate::paths::MlsGitPaths;

const BACKUP_MAGIC: &[u8; 5] = b"MLSB1";
const SALT_SIZE: usize = 16;

// --- Sync ---

/// Fetch remote, process new MLS commits in strict order, fast-forward merge, verify, and decrypt.
pub fn sync(root: &Path) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    let config = RepoConfig::read(&paths.config_toml())?;
    let group_id = config.group_id_bytes()?;
    let mut identity = LocalIdentity::read(&paths.identity_toml())?;
    if identity.group_id != config.group_id {
        anyhow::bail!("local identity group_id does not match .mlsgit/config.toml");
    }
    if let Some(ep) = identity.evicted_at_epoch {
        return Err(mls::EvictedError(ep).into());
    }

    let storage_key = keychain::resolve_storage_key(&paths, &identity)?;
    let provider = SqliteProvider::open(&paths.mls_sqlite(), &storage_key)?;
    let mut group = mls::load_group(&provider, &group_id)?;
    let old_epoch = group.epoch().as_u64();

    if super::has_origin(root) {
        git::git_run(root, &["fetch", "origin"])?;
        let branch = git::get_current_branch(root)?;
        let remote_ref = format!("origin/{}", branch);
        if git::git_run(root, &["rev-parse", "--verify", &remote_ref]).is_ok() {
            if let Err(err) = apply_commits_from_ref(root, &provider, &mut group, &remote_ref) {
                if let Some(ev) = err.downcast_ref::<mls::EvictedError>() {
                    identity.evicted_at_epoch = Some(ev.0);
                    let _ = identity.write(&paths.identity_toml());
                }
                return Err(err);
            }
            git::git_run(root, &["merge", "--ff-only", &remote_ref])?;
        }
    }

    apply_commits_from_disk(&paths, &provider, &mut group)?;

    let new_epoch = group.epoch().as_u64();
    if new_epoch > old_epoch {
        git::recheckout_content_files(root)?;
        println!("Synced: epoch {} -> {}", old_epoch, new_epoch);
    } else {
        println!("Already up to date (epoch {})", new_epoch);
    }
    super::integrity::verify(root)?;
    Ok(())
}

pub(crate) fn apply_commits_from_ref(
    root: &Path,
    provider: &SqliteProvider,
    group: &mut MlsGroup,
    rev: &str,
) -> anyhow::Result<usize> {
    let out = git::git_run(
        root,
        &["ls-tree", "-r", "-z", "--name-only", rev, "--", ".mlsgit/commits"],
    )
    .unwrap_or_default();
    let mut entries: Vec<(u64, String)> = out
        .split('\0')
        .filter_map(|p| {
            let epoch = p.rsplit('/').next()?.strip_suffix(".mls")?.parse::<u64>().ok()?;
            Some((epoch, p.to_string()))
        })
        .collect();
    entries.sort_by_key(|(e, _)| *e);

    let mut applied = 0;
    for (epoch, path) in entries {
        let cur = group.epoch().as_u64();
        if epoch <= cur {
            continue;
        }
        if epoch != cur + 1 {
            anyhow::bail!("missing MLS commit for epoch {} (local at {}, next {})", cur + 1, cur, epoch);
        }
        mls::process_commit(provider, group, &git::show_rev_blob(root, rev, &path)?)?;
        applied += 1;
    }
    Ok(applied)
}

pub(crate) fn apply_commits_from_disk(
    paths: &MlsGitPaths,
    provider: &SqliteProvider,
    group: &mut MlsGroup,
) -> anyhow::Result<usize> {
    let mut applied = 0;
    for epoch in paths.list_commit_epochs()? {
        let cur = group.epoch().as_u64();
        if epoch <= cur {
            continue;
        }
        if epoch != cur + 1 {
            anyhow::bail!("missing MLS commit for epoch {} (local at {}, next {})", cur + 1, cur, epoch);
        }
        mls::process_commit(provider, group, &std::fs::read(paths.commit_file(epoch))?)?;
        applied += 1;
    }
    Ok(applied)
}

// --- Attach ---

/// Re-attach a fresh clone on this machine to existing local MLS state (~/.mlsgit/groups/<gid>/).
pub fn attach(root: &Path) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    if !paths.config_toml().exists() {
        anyhow::bail!("this repository is not initialized with mlsgit");
    }
    if !paths.mls_sqlite().exists() || !paths.identity_toml().exists() {
        anyhow::bail!(
            "no existing local MLS state for this group on this machine.\n\
             Run `mlsgit join --name <name>` to join as a new device, or `mlsgit restore <backup>`."
        );
    }
    let config = RepoConfig::read(&paths.config_toml())?;
    let identity = LocalIdentity::read(&paths.identity_toml())?;
    if identity.group_id != config.group_id {
        anyhow::bail!("local identity is incomplete (run `mlsgit join` to complete onboarding)");
    }

    std::fs::create_dir_all(paths.cache_dir())?;
    let binary = git::resolve_binary()?;
    git::install_git_config(root, &binary)?;
    git::install_hooks(root, &binary)?;

    let _ctx = crate::filter::load_context(&paths)?;
    git::recheckout_content_files(root)?;
    super::integrity::verify(root)?;
    println!("Attached checkout to existing MLS identity '{}' ({})", identity.name, identity.member_id);
    Ok(())
}

// --- Unlock / Lock ---

pub fn unlock(root: &Path, ttl_secs: u64) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    let identity = LocalIdentity::read(&paths.identity_toml())?;
    if identity.keychain_account.is_empty() {
        anyhow::bail!("missing keychain_account in identity.toml");
    }
    keychain::authenticate_user("Unlock mlsgit repository keys")?;
    let key = keychain::load_from_keychain(&identity.keychain_account)?;
    keychain::spawn_unlock_agent(root, &paths, &key, ttl_secs)?;
    println!("Unlocked mlsgit repository for {:.1}h (RAM-only agent active).", ttl_secs as f64 / 3600.0);
    Ok(())
}

pub fn lock(root: &Path) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    let _ = keychain::agent_lock(&paths);
    if paths.identity_toml().exists() {
        let mut identity = LocalIdentity::read(&paths.identity_toml())?;
        identity.require_touchid = true;
        identity.write(&paths.identity_toml())?;
    }
    println!("Locked mlsgit repository (RAM keys zeroized; run `mlsgit unlock` to re-enable).");
    Ok(())
}

// --- Encrypted Recovery Backup & Restore (Argon2id + AES-256-GCM) ---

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
        .map_err(|e| anyhow::anyhow!("Argon2id failed: {}", e))?;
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
    if let Some(p) = flag.filter(|s| !s.is_empty()) {
        return Ok(Zeroizing::new(p.to_string()));
    }
    if let Ok(p) = std::env::var("MLSGIT_BACKUP_PASSPHRASE") {
        if !p.is_empty() {
            return Ok(Zeroizing::new(p));
        }
    }
    anyhow::bail!("passphrase required: pass --passphrase <PASS> or set MLSGIT_BACKUP_PASSPHRASE")
}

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

    let bundle = BackupBundle {
        version: PROTOCOL_VERSION,
        group_id: config.group_id,
        identity: identity.clone(),
        storage_key_hex: hex_encode(&storage_key[..]),
        sqlite_b64: B64.encode(std::fs::read(paths.mls_sqlite())?),
    };
    let json = Zeroizing::new(serde_json::to_vec(&bundle)?);
    let salt = random_bytes::<SALT_SIZE>();
    let backup_key = derive_backup_key(&pass, &salt)?;
    let (nonce, ct) = aead_encrypt(&backup_key, &json, &backup_aad(&group_id, &salt))?;

    let mut out = Vec::with_capacity(BACKUP_MAGIC.len() + SALT_SIZE + NONCE_SIZE + ct.len());
    out.extend_from_slice(BACKUP_MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);

    if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(out_path, &out)?;
    keychain::set_owner_only(out_path);
    println!("Encrypted recovery backup written to {}", out_path.display());
    Ok(())
}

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
    let hdr = BACKUP_MAGIC.len() + SALT_SIZE + NONCE_SIZE;
    if raw.len() < hdr + 16 || &raw[..5] != BACKUP_MAGIC {
        anyhow::bail!("invalid mlsgit backup file");
    }
    let salt: [u8; SALT_SIZE] = raw[5..5 + SALT_SIZE].try_into().unwrap();
    let backup_key = derive_backup_key(&pass, &salt)?;
    let plain = Zeroizing::new(
        aead_decrypt(&backup_key, &raw[5 + SALT_SIZE..hdr], &raw[hdr..], &backup_aad(&group_id, &salt))
            .map_err(|_| anyhow::anyhow!("backup decryption failed (wrong passphrase or wrong repo)"))?,
    );
    let bundle: BackupBundle = serde_json::from_slice(&plain)?;
    if bundle.version != PROTOCOL_VERSION || bundle.group_id != config.group_id {
        anyhow::bail!("backup version or group_id mismatch");
    }

    let storage_key = keychain::parse_key_hex(&bundle.storage_key_hex)?;
    let new_account = format!("repo-{}", hex_encode(&random_bytes::<16>()));
    keychain::store_in_keychain(&new_account, &storage_key)?;

    std::fs::create_dir_all(paths.state_dir())?;
    std::fs::write(paths.mls_sqlite(), B64.decode(&bundle.sqlite_b64)?)?;

    let mut identity = bundle.identity;
    identity.keychain_account = new_account;
    identity.require_touchid = require_touchid;
    identity.write(&paths.identity_toml())?;

    if require_touchid {
        keychain::spawn_unlock_agent(root, &paths, &storage_key, keychain::DEFAULT_UNLOCK_TTL_SECS)?;
    }
    attach(root)?;
    println!("Restored mlsgit identity '{}' ({}) from backup.", identity.name, identity.member_id);
    Ok(())
}
