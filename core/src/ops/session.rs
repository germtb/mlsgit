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
const KEY_BACKUP_MAGIC: &[u8; 5] = b"MLSGK";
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

// --- Status ---

/// Show clear, actionable local mlsgit status (works in uninitialized, unjoined, locked, or active repos).
pub fn status(root: &Path) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    if !paths.config_toml().exists() {
        println!("Status: not initialized with mlsgit");
        println!("  Next: run `mlsgit init --name <your-name>`");
        return Ok(());
    }
    let config = RepoConfig::read(&paths.config_toml())?;
    let repo_latest = paths.list_commit_epochs()?.last().copied().unwrap_or(0);
    println!("Group ID: {}", config.group_id);

    if !paths.identity_toml().exists() || !paths.mls_sqlite().exists() {
        println!("Status:   not a member on this machine");
        println!("  Next:   run `mlsgit join --name <your-name>` (or `mlsgit restore <backup>`)");
        return Ok(());
    }

    let identity = LocalIdentity::read(&paths.identity_toml())?;
    println!("Member:   {} ({})", identity.name, identity.member_id);
    if let Ok(pk) = identity.public_key_bytes() {
        println!("Key fp:   {}", crate::crypto::short_fingerprint(&pk));
    }

    if identity.group_id.is_empty() {
        println!("Status:   join request pending approval (branch welcome/{})", identity.member_id);
        println!("  Next:   once welcomed, run `mlsgit join`");
        return Ok(());
    }

    let attached = paths.gpg_wrapper().exists();
    if !attached {
        println!("Status:   existing local identity found, but this checkout is not attached");
        println!("  Next:   run `mlsgit attach`");
        return Ok(());
    }

    if let Some(ev) = identity.evicted_at_epoch {
        println!("Status:   EVICTED at epoch {} (cannot decrypt newer commits)", ev);
        return Ok(());
    }

    match keychain::resolve_storage_key(&paths, &identity) {
        Err(_) => {
            println!("Status:   LOCKED (Touch ID / biometric required)");
            println!("  Next:   run `mlsgit unlock`");
        }
        Ok(sk) => {
            let mode = if identity.require_touchid {
                "unlocked (RAM session agent active)"
            } else {
                "active (OS Keychain)"
            };
            let gid = config.group_id_bytes()?;
            let provider = SqliteProvider::open(&paths.mls_sqlite(), &sk)?;
            let group = mls::load_group(&provider, &gid)?;
            let local_ep = group.epoch().as_u64();
            let roster_len = mls::roster(&group)?.len();
            println!("Status:   {}", mode);
            println!("Epoch:    {} (repo on disk: {})", local_ep, repo_latest);
            println!("Members:  {}", roster_len);
            if repo_latest > local_ep {
                println!("  Next:   run `mlsgit sync` (or `git pull`) to apply newer epochs");
            }
        }
    }
    Ok(())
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

fn recovery_aad(group_id: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(24 + group_id.len());
    aad.extend_from_slice(b"mlsgit-recovery-v2");
    write_len_prefixed(&mut aad, group_id);
    aad
}

pub fn recovery_keychain_account(group_id: &[u8]) -> String {
    format!("recovery-{}", hex_encode(group_id))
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

fn resolve_recovery_key(flag: Option<&str>, group_id: &[u8]) -> anyhow::Result<keychain::StorageKey> {
    if let Some(hex) = flag.filter(|s| !s.is_empty()) {
        return keychain::parse_key_hex(hex.trim());
    }
    if let Ok(hex) = std::env::var("MLSGIT_RECOVERY_KEY") {
        if !hex.is_empty() {
            return keychain::parse_key_hex(hex.trim());
        }
    }
    let account = recovery_keychain_account(group_id);
    keychain::load_from_keychain(&account).map_err(|_| {
        anyhow::anyhow!(
            "no recovery key found in OS Keychain ('{}').\n\
             Pass `--recovery-key <hex>` (e.g. from 1Password / Apple Passwords), or restore an offline file with `mlsgit restore <file> --passphrase ...`.",
            account
        )
    })
}

fn build_recovery_bundle(
    tmp_db: &Path,
    rec_storage_key: &keychain::StorageKey,
    welcome_bytes: &[u8],
    config_group_id: &str,
    rec_id: &str,
    rec_name: &str,
    rec_pub_key: &[u8],
    new_epoch: u64,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    {
        let rec_provider = SqliteProvider::open(tmp_db, rec_storage_key)?;
        let _rec_group = mls::join_from_welcome(&rec_provider, welcome_bytes)?;
    }
    let sqlite_bytes = std::fs::read(tmp_db)?;
    let _ = std::fs::remove_file(tmp_db);

    let rec_identity = LocalIdentity {
        member_id: rec_id.to_string(),
        name: rec_name.to_string(),
        group_id: config_group_id.to_string(),
        public_key: B64.encode(rec_pub_key),
        keychain_account: String::new(),
        require_touchid: false,
        evicted_at_epoch: None,
        max_verified_epoch: new_epoch,
    };
    let bundle = BackupBundle {
        version: PROTOCOL_VERSION,
        group_id: config_group_id.to_string(),
        identity: rec_identity,
        storage_key_hex: hex_encode(&rec_storage_key[..]),
        sqlite_b64: B64.encode(&sqlite_bytes),
    };
    Ok(Zeroizing::new(serde_json::to_vec(&bundle)?))
}

/// Create a durable Cold Recovery MLS device (`<name>-recovery`).
/// - Default (`out_path == None`): commits AES-256-GCM ciphertext to `.mlsgit/recovery/<id>.enc`
///   and stores only the 32-byte recovery key in the OS Keychain (syncable via iCloud Keychain / 1Password).
/// - Offline file (`out_path == Some(path)`): writes an Argon2id + AES-256-GCM `.bak` file.
pub fn backup(
    root: &Path,
    out_path: Option<&Path>,
    passphrase: Option<&str>,
    show_key: bool,
) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    let config = RepoConfig::read(&paths.config_toml())?;
    let group_id = config.group_id_bytes()?;
    let identity = LocalIdentity::read(&paths.identity_toml())?;
    if identity.group_id != config.group_id {
        anyhow::bail!("local identity group_id does not match .mlsgit/config.toml");
    }
    let pass = if out_path.is_some() {
        Some(resolve_passphrase(passphrase)?)
    } else {
        None
    };

    // 1. Provision a passive Cold Recovery MLS device in a temporary encrypted SQLite DB.
    let rec_id = crate::crypto::generate_member_id();
    let rec_name = format!("{}-recovery", identity.name);
    let rec_cred = mls::MemberCredential {
        member_id: rec_id.clone(),
        name: rec_name.clone(),
    };
    let rec_storage_key = Zeroizing::new(random_bytes::<32>());
    let tmp_db = paths.state_dir().join(format!("tmp-recovery-{}.sqlite", &rec_id[..8]));
    let _ = std::fs::remove_file(&tmp_db);

    let (rec_kp_bytes, rec_pub_key) = {
        let rec_provider = SqliteProvider::open(&tmp_db, &rec_storage_key)?;
        let rec_keys = mls::generate_signing_keys(&rec_provider)?;
        let kp = mls::generate_key_package(&rec_provider, &rec_keys, &rec_cred)?;
        (kp, rec_keys.to_public_vec())
    };

    // Keychain mode generates the 32-byte recovery key up front so `.mlsgit/recovery/<id>.enc`
    // is written and Merkle-sealed atomically inside the `advance_epoch` commit.
    let in_repo_key = if out_path.is_none() {
        Some(Zeroizing::new(random_bytes::<32>()))
    } else {
        None
    };
    let rec_file = paths.recovery_file(&rec_id);

    // 2. Add the Cold Recovery device to the MLS group via shared CAS advance_epoch.
    let msg = format!("mlsgit: add recovery key {} ({})", rec_name, rec_id);
    let add_res = super::advance_epoch(
        root,
        Some("Create encrypted mlsgit recovery backup"),
        &msg,
        false,
        |provider, group, keys, paths, gid| {
            let (kp, _) = mls::parse_key_package(provider, &rec_kp_bytes)?;
            let (commit_bytes, welcome_bytes, new_epoch) = mls::add_member(provider, group, keys, kp)?;
            if let Some(ref rk) = in_repo_key {
                let json = build_recovery_bundle(
                    &tmp_db,
                    &rec_storage_key,
                    &welcome_bytes,
                    &config.group_id,
                    &rec_id,
                    &rec_name,
                    &rec_pub_key,
                    new_epoch,
                )?;
                let (nonce, ct) = aead_encrypt(rk, &json, &recovery_aad(gid))?;
                let mut blob = Vec::with_capacity(KEY_BACKUP_MAGIC.len() + NONCE_SIZE + ct.len());
                blob.extend_from_slice(KEY_BACKUP_MAGIC);
                blob.extend_from_slice(&nonce);
                blob.extend_from_slice(&ct);
                std::fs::create_dir_all(paths.recovery_dir())?;
                std::fs::write(paths.recovery_file(&rec_id), &blob)?;
            }
            Ok((commit_bytes, new_epoch, welcome_bytes))
        },
    );
    let (new_epoch, _secret, _pk, _reenc, welcome_bytes) = match add_res {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp_db);
            let _ = std::fs::remove_file(&rec_file);
            return Err(e);
        }
    };

    if let (Some(path), Some(pass)) = (out_path, pass) {
        let json = build_recovery_bundle(
            &tmp_db,
            &rec_storage_key,
            &welcome_bytes,
            &config.group_id,
            &rec_id,
            &rec_name,
            &rec_pub_key,
            new_epoch,
        )?;
        let salt = random_bytes::<SALT_SIZE>();
        let backup_key = derive_backup_key(&pass, &salt)?;
        let (nonce, ct) = aead_encrypt(&backup_key, &json, &backup_aad(&group_id, &salt))?;

        let mut out = Vec::with_capacity(BACKUP_MAGIC.len() + SALT_SIZE + NONCE_SIZE + ct.len());
        out.extend_from_slice(BACKUP_MAGIC);
        out.extend_from_slice(&salt);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);

        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, &out)?;
        keychain::set_owner_only(path);

        println!("Encrypted recovery backup written to {}", path.display());
    } else if let Some(rk) = in_repo_key {
        let account = recovery_keychain_account(&group_id);
        keychain::store_in_keychain(&account, &rk)?;
        println!("Encrypted recovery blob committed to .mlsgit/recovery/{}.enc", rec_id);
        println!("  Keychain:    saved 32-byte recovery key under '{}'", account);
        if show_key {
            println!("  Recovery key: {}", hex_encode(&rk[..]));
        } else {
            println!("  Restore:     `git clone <url> && mlsgit restore` (use `--show-key` to copy key for 1Password/Apple Passwords)");
        }
    }
    println!("  Recovery ID: {} ({})", rec_id, rec_name);
    println!(
        "  Epoch:       {} (durable across all future commits; revoke anytime with `mlsgit remove {}`)",
        new_epoch, rec_id
    );
    Ok(())
}

pub fn restore(
    root: &Path,
    backup_path: Option<&Path>,
    passphrase: Option<&str>,
    recovery_key: Option<&str>,
    require_touchid: bool,
) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    if !paths.config_toml().exists() {
        anyhow::bail!("this repository is not initialized with mlsgit");
    }
    let config = RepoConfig::read(&paths.config_toml())?;
    let group_id = config.group_id_bytes()?;

    let plain = if let Some(path) = backup_path {
        let pass = resolve_passphrase(passphrase)?;
        let raw = std::fs::read(path)?;
        let hdr = BACKUP_MAGIC.len() + SALT_SIZE + NONCE_SIZE;
        if raw.len() < hdr + 16 || &raw[..5] != BACKUP_MAGIC {
            anyhow::bail!("invalid mlsgit backup file");
        }
        let salt: [u8; SALT_SIZE] = raw[5..5 + SALT_SIZE].try_into().unwrap();
        let backup_key = derive_backup_key(&pass, &salt)?;
        Zeroizing::new(
            aead_decrypt(
                &backup_key,
                &raw[5 + SALT_SIZE..hdr],
                &raw[hdr..],
                &backup_aad(&group_id, &salt),
            )
            .map_err(|_| anyhow::anyhow!("backup decryption failed (wrong passphrase or wrong repo)"))?,
        )
    } else {
        let rk = resolve_recovery_key(recovery_key, &group_id)?;
        let rec_dir = paths.recovery_dir();
        if !rec_dir.exists() {
            anyhow::bail!("no in-repo recovery blobs found under .mlsgit/recovery/");
        }
        let aad = recovery_aad(&group_id);
        let hdr = KEY_BACKUP_MAGIC.len() + NONCE_SIZE;
        let mut found = None;
        for entry in std::fs::read_dir(&rec_dir)? {
            let p = entry?.path();
            if p.extension().and_then(|s| s.to_str()) != Some("enc") {
                continue;
            }
            let raw = std::fs::read(&p)?;
            if raw.len() < hdr + 16 || &raw[..5] != KEY_BACKUP_MAGIC {
                continue;
            }
            if let Ok(pt) = aead_decrypt(&rk, &raw[5..hdr], &raw[hdr..], &aad) {
                found = Some(Zeroizing::new(pt));
                break;
            }
        }
        found.ok_or_else(|| {
            anyhow::anyhow!("recovery key did not match any encrypted blob in .mlsgit/recovery/")
        })?
    };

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
