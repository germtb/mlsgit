use std::path::Path;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::config::{LocalIdentity, RepoConfig, PROTOCOL_VERSION};
use crate::crypto::{
    aead_decrypt, aead_encrypt, derive_box_key, hex_encode, random_bytes, verify_ed25519,
    write_len_prefixed, NONCE_SIZE,
};
use crate::epoch_log;
use crate::git;
use crate::keychain;
use crate::mls::{self, SqliteProvider};
use crate::paths::MlsGitPaths;

use super::EpochMutation;

const KEY_BACKUP_MAGIC: &[u8; 5] = b"MLSGK";

// --- Sync ---

/// Fetch remote (`refs/mlsgit/epoch` + branches), process new MLS commits in strict order,
/// fast-forward merge if on main, verify, and decrypt.
pub fn sync(root: &Path) -> anyhow::Result<()> {
    let mut st = super::open_group_state(root)?;
    if let Some(ep) = st.identity.evicted_at_epoch {
        return Err(mls::EvictedError(ep).into());
    }

    let main_branch = git::get_main_branch(root)?;
    let current_branch = git::get_current_branch(root)?;
    let has_remote = super::has_origin(root);
    if has_remote {
        git::git_run(root, &["fetch", "--prune", "origin"])?;
        epoch_log::fetch_epoch_ref(root);
    }

    let before_epoch = st.group.epoch().as_u64();
    let sync_bak = st.paths.state_dir().join("mls.sqlite.sync.bak");
    std::fs::copy(st.paths.mls_sqlite(), &sync_bak)?;
    let genesis = Some(st.config.genesis_oid.as_str()).filter(|s| !s.is_empty());

    let apply_res =
        epoch_log::sync_and_resolve_archive(root, &st.provider, &mut st.group, &st.group_id, genesis);
    if let Err(err) = apply_res {
        if let Some(ev) = err.downcast_ref::<mls::EvictedError>() {
            let _ = std::fs::remove_file(&sync_bak);
            st.identity.evicted_at_epoch = Some(ev.0);
            let _ = st.identity.write(&st.paths.identity_toml());
        } else {
            let sqlite_path = st.paths.mls_sqlite();
            drop(st); // Close SQLite connection cleanly BEFORE restoring backup!
            let _ = std::fs::copy(&sync_bak, sqlite_path);
            let _ = std::fs::remove_file(&sync_bak);
        }
        return Err(err);
    }
    let _ = std::fs::remove_file(&sync_bak);

    let after_epoch = st.group.epoch().as_u64();
    if after_epoch > before_epoch {
        crate::filter::cache_invalidate_all(&st.paths)?;
    }
    let remote_main = format!("origin/{}", main_branch);
    if has_remote
        && current_branch == main_branch
        && git::git_run(root, &["rev-parse", "--verify", &remote_main]).is_ok()
    {
        // Verify `origin/<main>` BEFORE fast-forwarding so a forged remote commit is NEVER decrypted
        // into the working tree!
        super::integrity::verify_revision(root, &remote_main, false, false)?;
        git::git_run(root, &["merge", "--ff-only", &remote_main])?;
    }
    if !git::head_commit(root).is_empty() {
        super::integrity::verify(root)?;
    }

    println!(
        "Synced (epoch {} -> {}, {} active members)",
        before_epoch,
        after_epoch,
        mls::roster(&st.group)?.len()
    );
    Ok(())
}

// --- Status ---

#[derive(Serialize)]
struct StatusJson {
    initialized: bool,
    group_id: Option<String>,
    status: &'static str,
    member_id: Option<String>,
    name: Option<String>,
    fingerprint: Option<String>,
    epoch: Option<u64>,
    repo_epoch: Option<u64>,
    members: Option<usize>,
}

/// Show local mlsgit membership, epoch, keychain state, and next steps.
pub fn status(root: &Path, json: bool) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    if !paths.config_toml().exists() {
        if json {
            println!(
                "{}",
                serde_json::to_string(&StatusJson {
                    initialized: false,
                    group_id: None,
                    status: "uninitialized",
                    member_id: None,
                    name: None,
                    fingerprint: None,
                    epoch: None,
                    repo_epoch: None,
                    members: None,
                })?
            );
        } else {
            println!("Not an mlsgit repository (run `mlsgit init --name <name>` to initialize).");
        }
        return Ok(());
    }
    let config = RepoConfig::read(&paths.config_toml())?;
    let repo_latest = crate::filter::latest_repo_epoch(&paths);

    if !paths.identity_toml().exists() {
        if json {
            println!(
                "{}",
                serde_json::to_string(&StatusJson {
                    initialized: true,
                    group_id: Some(config.group_id),
                    status: "not_member",
                    member_id: None,
                    name: None,
                    fingerprint: None,
                    epoch: None,
                    repo_epoch: Some(repo_latest),
                    members: None,
                })?
            );
        } else {
            println!("Group ID: {}", config.group_id);
            println!("Status:   not a member on this machine");
            println!("  Next:   run `mlsgit join --name <your-name>` (or `mlsgit restore` to recover from backup)");
        }
        return Ok(());
    }
    let identity = LocalIdentity::read(&paths.identity_toml())?;
    let pk_fp = identity
        .public_key_bytes()
        .map(|b| crate::crypto::short_fingerprint(&b))
        .unwrap_or_else(|_| "unknown".to_string());

    let early_status = if identity.group_id.is_empty() {
        Some("pending")
    } else if identity.evicted_at_epoch.is_some() {
        Some("removed")
    } else if !paths.gpg_wrapper().exists() {
        Some("detached")
    } else {
        None
    };

    if let Some(st) = early_status {
        if json {
            println!(
                "{}",
                serde_json::to_string(&StatusJson {
                    initialized: true,
                    group_id: Some(config.group_id),
                    status: st,
                    member_id: Some(identity.member_id),
                    name: Some(identity.name),
                    fingerprint: Some(pk_fp),
                    epoch: identity.evicted_at_epoch,
                    repo_epoch: Some(repo_latest),
                    members: None,
                })?
            );
        } else {
            println!("Group ID: {}", config.group_id);
            println!("Member:   {} ({})", identity.name, identity.member_id);
            println!("Key fp:   {}", pk_fp);
            match st {
                "pending" => {
                    println!("Status:   pending join (KeyPackage published on welcome/{})", identity.member_id);
                    println!("  Next:   push welcome/{} and ask a member to run `mlsgit welcome {}`, then run `mlsgit join`", identity.member_id, identity.member_id);
                }
                "removed" => println!("Status:   REMOVED from group at epoch {}", identity.evicted_at_epoch.unwrap_or(0)),
                _ => {
                    println!("Status:   detached clone (local MLS keys exist on this machine)");
                    println!("  Next:   run `mlsgit attach` to enable encryption and decrypt files");
                }
            }
        }
        return Ok(());
    }

    let sk = keychain::resolve_storage_key(&identity)?;
    let gid = config.group_id_bytes()?;
    let provider = SqliteProvider::open(&paths.mls_sqlite(), &sk)?;
    let group = mls::load_group(&provider, &gid)?;
    let local_ep = group.epoch().as_u64();
    let members = mls::roster(&group)?.len();
    if json {
        println!(
            "{}",
            serde_json::to_string(&StatusJson {
                initialized: true,
                group_id: Some(config.group_id),
                status: "active",
                member_id: Some(identity.member_id),
                name: Some(identity.name),
                fingerprint: Some(pk_fp),
                epoch: Some(local_ep),
                repo_epoch: Some(repo_latest),
                members: Some(members),
            })?
        );
    } else {
        println!("Group ID: {}", config.group_id);
        println!("Member:   {} ({})", identity.name, identity.member_id);
        println!("Key fp:   {}", pk_fp);
        println!("Status:   active (OS Keychain)");
        println!("Epoch:    {} (repo on disk: {})", local_ep, repo_latest);
        println!("Members:  {}", members);
        if repo_latest > local_ep {
            println!("  Next:   run `mlsgit sync` (or `git pull`) to apply newer epochs");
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
             Run `mlsgit join --name <name>` to join as a new device, or `mlsgit restore`."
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
    epoch_log::fetch_epoch_ref(root);

    let _ctx = crate::filter::load_context(&paths)?;
    git::recheckout_content_files(root)?;
    super::integrity::verify(root)?;
    println!("Attached checkout to existing MLS identity '{}' ({})", identity.name, identity.member_id);
    Ok(())
}

// --- In-Repo Encrypted Recovery Backup & Restore (.mlsgit/recovery/<id>.enc + Keychain) ---

#[derive(Serialize, Deserialize)]
struct BackupBundle {
    version: u32,
    group_id: String,
    identity: LocalIdentity,
    storage_key_hex: String,
    sqlite_b64: String,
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
            "no recovery key found in OS Keychain ('{}'); pass `--recovery-key <hex>` or set MLSGIT_RECOVERY_KEY",
            account
        )
    })
}

/// Enroll a revocable Cold Recovery MLS device (`<name>-recovery`), commit its AES-256-GCM
/// ciphertext atomically to `refs/mlsgit/epoch` (`recovery/<id>.enc`), and store the 32-byte key in OS Keychain.
pub fn backup(root: &Path, show_key: bool) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    let config = RepoConfig::read(&paths.config_toml())?;
    let group_id = config.group_id_bytes()?;
    let identity = LocalIdentity::read(&paths.identity_toml())?;
    if identity.group_id != config.group_id {
        anyhow::bail!("local identity group_id does not match .mlsgit/config.toml");
    }

    let rec_id = crate::crypto::generate_member_id();
    let rec_name = format!("{}-recovery", identity.name);
    let rec_cred = mls::MemberCredential {
        member_id: rec_id.clone(),
        name: rec_name.clone(),
    };
    let rec_storage_key = Zeroizing::new(random_bytes::<32>());
    let rec_key = Zeroizing::new(random_bytes::<32>());
    let tmp_db = paths.state_dir().join(format!("tmp-recovery-{}.sqlite", &rec_id[..8]));
    let _ = std::fs::remove_file(&tmp_db);

    let (rec_kp_bytes, rec_pub_key) = {
        let rec_provider = SqliteProvider::open(&tmp_db, &rec_storage_key)?;
        let rec_keys = mls::generate_signing_keys(&rec_provider)?;
        let kp = mls::generate_key_package(&rec_provider, &rec_keys, &rec_cred)?;
        (kp, rec_keys.to_public_vec())
    };

    let add_res = super::advance_epoch(root, false, |provider, group, keys, _, gid| {
        let (kp, _) = mls::parse_key_package(provider, &rec_kp_bytes)?;
        let (commit_mls, welcome_bytes, new_epoch) = mls::add_member(provider, group, keys, kp)?;
        {
            let rec_provider = SqliteProvider::open(&tmp_db, &rec_storage_key)?;
            let _ = mls::join_from_welcome(&rec_provider, &welcome_bytes)?;
        }
        let sqlite_bytes = std::fs::read(&tmp_db)?;
        let _ = std::fs::remove_file(&tmp_db);

        let bundle = BackupBundle {
            version: PROTOCOL_VERSION,
            group_id: config.group_id.clone(),
            identity: LocalIdentity {
                member_id: rec_id.clone(),
                name: rec_name.clone(),
                group_id: config.group_id.clone(),
                public_key: B64.encode(&rec_pub_key),
                keychain_account: String::new(),
                evicted_at_epoch: None,
                max_verified_epoch: new_epoch,
            },
            storage_key_hex: hex_encode(&rec_storage_key[..]),
            sqlite_b64: B64.encode(&sqlite_bytes),
        };
        let json = Zeroizing::new(serde_json::to_vec(&bundle)?);
        let (nonce, ct) = aead_encrypt(&rec_key, &json, &recovery_aad(gid))?;
        let mut blob = Vec::with_capacity(KEY_BACKUP_MAGIC.len() + NONCE_SIZE + ct.len());
        blob.extend_from_slice(KEY_BACKUP_MAGIC);
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ct);
        Ok(EpochMutation {
            commit_mls,
            new_epoch,
            welcome_mls: None,
            welcomed_member_id: None,
            plaintext_override: None,
            recovery_entry: Some((rec_id.clone(), blob)),
            new_public_key: None,
            extra: (),
        })
    });
    let (new_epoch, _, _, _, _) = match add_res {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp_db);
            return Err(e);
        }
    };

    let per_id_account = format!("recovery-{}-{}", hex_encode(&group_id), rec_id);
    let latest_account = recovery_keychain_account(&group_id);
    keychain::store_in_keychain(&per_id_account, &rec_key)?;
    keychain::store_in_keychain(&latest_account, &rec_key)?;
    println!("Encrypted recovery blob committed to {} (recovery/{}.enc)", epoch_log::EPOCH_REF, rec_id);
    println!("  Keychain:     saved 32-byte recovery key under '{}' (and '{}')", per_id_account, latest_account);
    if show_key {
        println!("  Recovery key: {}", hex_encode(&rec_key[..]));
    } else {
        println!("  Restore:      `git clone <url> && mlsgit restore` (use `--show-key` for 1Password/Apple Passwords)");
    }
    println!("  Recovery ID:  {} ({})", rec_id, rec_name);
    println!("  Epoch:        {} (revoke anytime with `mlsgit remove {}`)", new_epoch, rec_id);
    Ok(())
}

/// Restore local MLS state from `refs/mlsgit/epoch` (`recovery/*.enc`) using OS Keychain or `--recovery-key <hex>`.
pub fn restore(root: &Path, recovery_key: Option<&str>) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    if !paths.config_toml().exists() {
        anyhow::bail!("this repository is not initialized with mlsgit");
    }
    let config = RepoConfig::read(&paths.config_toml())?;
    let group_id = config.group_id_bytes()?;
    let rk = resolve_recovery_key(recovery_key, &group_id)?;

    epoch_log::fetch_epoch_ref(root);
    let genesis = Some(config.genesis_oid.as_str()).filter(|s| !s.is_empty());
    let blobs = epoch_log::find_recovery_blobs(root, &group_id, genesis)?;
    if blobs.is_empty() {
        anyhow::bail!("no encrypted recovery blobs found on {}", epoch_log::EPOCH_REF);
    }
    let aad = recovery_aad(&group_id);
    let hdr = KEY_BACKUP_MAGIC.len() + NONCE_SIZE;
    let mut found = None;
    for raw in blobs {
        if raw.len() < hdr + 16 || &raw[..5] != KEY_BACKUP_MAGIC {
            continue;
        }
        if let Ok(pt) = aead_decrypt(&rk, &raw[5..hdr], &raw[hdr..], &aad) {
            found = Some(Zeroizing::new(pt));
            break;
        }
    }
    let plain = found.ok_or_else(|| {
        anyhow::anyhow!("recovery key did not match any encrypted blob on {}", epoch_log::EPOCH_REF)
    })?;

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
    identity.write(&paths.identity_toml())?;

    attach(root)?;
    println!("Restored mlsgit identity '{}' ({}) from backup.", identity.name, identity.member_id);
    Ok(())
}

// --- Standalone Signed + Encrypted Envelopes (`box` / `unbox`) ---

const BOX_MIN_BUCKET: usize = 256;

#[derive(Serialize, Deserialize)]
struct BoxEnvelope {
    v: u32,
    group_id: String,
    epoch: u64,
    context: String,
    sender_id: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pad: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prev: Option<String>,
    nonce: String,
    ct: String,
    sig: String,
}

#[derive(Serialize)]
pub struct UnboxedMessage {
    pub sender_id: String,
    pub sender_name: String,
    pub sender_active: bool,
    pub epoch: u64,
    pub context: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prev: Option<String>,
    pub plaintext_b64: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plaintext: Option<String>,
    #[serde(skip)]
    pub raw_plaintext: Vec<u8>,
}

/// Power-of-two bucket padding (`>= 256B`): `u32_be(len) || plaintext || 0x00...`.
fn pad_box_plaintext(plaintext: &[u8]) -> anyhow::Result<Vec<u8>> {
    let len: u32 = plaintext
        .len()
        .try_into()
        .map_err(|_| anyhow::anyhow!("box payload exceeds u32::MAX"))?;
    let total = plaintext
        .len()
        .checked_add(4)
        .ok_or_else(|| anyhow::anyhow!("box payload length overflow"))?;
    let bucket = total.max(BOX_MIN_BUCKET).next_power_of_two();
    let mut out = vec![0u8; bucket];
    out[..4].copy_from_slice(&len.to_be_bytes());
    out[4..4 + plaintext.len()].copy_from_slice(plaintext);
    Ok(out)
}

fn unpad_box_plaintext(padded: &[u8]) -> anyhow::Result<Vec<u8>> {
    if padded.len() < 4 {
        anyhow::bail!("truncated padded box payload");
    }
    let len = u32::from_be_bytes(padded[..4].try_into().unwrap()) as usize;
    let end = 4usize
        .checked_add(len)
        .filter(|&e| e <= padded.len())
        .ok_or_else(|| anyhow::anyhow!("invalid padded box length"))?;
    if !padded[end..].iter().all(|&b| b == 0) {
        anyhow::bail!("non-zero box padding bytes");
    }
    Ok(padded[4..end].to_vec())
}

fn box_aad(
    group_id: &[u8],
    epoch: u64,
    context: &str,
    sender_id: &str,
    pad: bool,
    prev: Option<&str>,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(56 + group_id.len() + context.len() + sender_id.len());
    aad.extend_from_slice(b"mlsgit-box-v1");
    write_len_prefixed(&mut aad, group_id);
    aad.extend_from_slice(&epoch.to_be_bytes());
    write_len_prefixed(&mut aad, context.as_bytes());
    write_len_prefixed(&mut aad, sender_id.as_bytes());
    // Unconditional 1-byte flags for both `pad` and `prev` guarantee strict tuple injectivity!
    aad.push(u8::from(pad));
    match prev {
        Some(p) => {
            aad.push(1);
            write_len_prefixed(&mut aad, p.as_bytes());
        }
        None => aad.push(0),
    }
    aad
}

fn box_sig_payload(aad: &[u8], nonce: &[u8], ct: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(25 + aad.len() + nonce.len() + ct.len());
    out.extend_from_slice(b"mlsgit-box-sig-v1");
    write_len_prefixed(&mut out, aad);
    write_len_prefixed(&mut out, nonce);
    write_len_prefixed(&mut out, ct);
    out
}

/// Validate that `bytes` is a structurally valid `mlsgit box` ciphertext envelope for `expected_group_id`.
pub fn validate_box_envelope(bytes: &[u8], expected_group_id: &str) -> anyhow::Result<()> {
    validate_box_envelope_for_sender(bytes, expected_group_id, None)
}

/// Validate `mlsgit box` ciphertext structure and (optionally) enforce `env.sender_id == expected_sender_id`.
pub fn validate_box_envelope_for_sender(
    bytes: &[u8],
    expected_group_id: &str,
    expected_sender_id: Option<&str>,
) -> anyhow::Result<()> {
    let env: BoxEnvelope = serde_json::from_slice(bytes)
        .map_err(|e| anyhow::anyhow!("not a valid mlsgit box envelope: {}", e))?;
    if env.v != PROTOCOL_VERSION || env.group_id != expected_group_id {
        anyhow::bail!("box envelope version or group_id mismatch");
    }
    if let Some(expected_sender) = expected_sender_id {
        if env.sender_id != expected_sender {
            anyhow::bail!(
                "commit message box sender '{}' does not match commit author '{}'",
                env.sender_id,
                expected_sender
            );
        }
    }
    let nonce = B64.decode(&env.nonce)?;
    let ct = B64.decode(&env.ct)?;
    let sig = B64.decode(&env.sig)?;
    if nonce.len() != NONCE_SIZE || ct.len() < 16 || sig.len() != 64 || env.sender_id.is_empty() {
        anyhow::bail!("malformed mlsgit box envelope fields");
    }
    Ok(())
}

/// Encrypt and sign arbitrary payload bytes with the current MLS epoch secret + member Ed25519 leaf key.
pub fn box_message(root: &Path, context: &str, plaintext: &[u8]) -> anyhow::Result<String> {
    box_message_chained(root, context, None, plaintext)
}

/// Encrypt and sign arbitrary payload bytes with optional `prev` stream-chaining hash (binds stream order in AAD+sig).
pub fn box_message_chained(
    root: &Path,
    context: &str,
    prev: Option<&str>,
    plaintext: &[u8],
) -> anyhow::Result<String> {
    let paths = MlsGitPaths::new(root);
    let ctx = crate::filter::load_context(&paths)?;
    if let Some(ev_ep) = ctx.evicted_at {
        return Err(mls::EvictedError(ev_ep).into());
    }
    let st = super::open_group_state(root)?;
    let keys = mls::load_signing_keys(&st.provider, &st.identity.public_key_bytes()?)?;

    let key = derive_box_key(&ctx.epoch_secret, &ctx.group_id, context, ctx.epoch);
    let aad = box_aad(&ctx.group_id, ctx.epoch, context, &st.identity.member_id, true, prev);
    let padded = Zeroizing::new(pad_box_plaintext(plaintext)?);
    let (nonce, ct) = aead_encrypt(&key, &padded, &aad)?;
    let sig = mls::sign_bytes(&keys, &box_sig_payload(&aad, &nonce, &ct))?;

    Ok(serde_json::to_string(&BoxEnvelope {
        v: PROTOCOL_VERSION,
        group_id: st.config.group_id,
        epoch: ctx.epoch,
        context: context.to_string(),
        sender_id: st.identity.member_id,
        pad: true,
        prev: prev.map(ToString::to_string),
        nonce: B64.encode(nonce),
        ct: B64.encode(&ct),
        sig: B64.encode(&sig),
    })?)
}

/// Verify Ed25519 sender signature against the MLS roster (live or archived) and decrypt a `box` envelope.
/// Rejects envelopes from removed members unless `allow_removed` is explicitly true.
pub fn unbox_message(
    root: &Path,
    expected_context: Option<&str>,
    allow_removed: bool,
    envelope_bytes: &[u8],
) -> anyhow::Result<UnboxedMessage> {
    let paths = MlsGitPaths::new(root);
    let ctx = crate::filter::load_context(&paths)?;
    let st = super::open_group_state(root)?;
    let env: BoxEnvelope = serde_json::from_slice(envelope_bytes)
        .map_err(|e| anyhow::anyhow!("invalid mlsgit box envelope: {}", e))?;
    if env.v != PROTOCOL_VERSION || env.group_id != st.config.group_id {
        anyhow::bail!("envelope version or group_id mismatch");
    }
    if let Some(expected) = expected_context {
        if env.context != expected {
            anyhow::bail!(
                "envelope context mismatch: expected '{}', got '{}'",
                expected,
                env.context
            );
        }
    }
    if let Some(ev_ep) = ctx.evicted_at {
        if env.epoch >= ev_ep {
            return Err(mls::EvictedError(ev_ep).into());
        }
    }

    let (sender_name, sender_sig_key, sender_active) =
        super::lookup_member_at_epoch(&st.group, &ctx.archive, env.epoch, &env.sender_id)?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "sender '{}' was not an authenticated member in MLS roster at epoch {}",
                    env.sender_id,
                    env.epoch
                )
            })?;
    if !sender_active {
        if !allow_removed {
            anyhow::bail!(
                "sender '{}' ({}) was removed from the MLS group; pass --allow-removed to accept historical pre-removal envelopes",
                sender_name,
                env.sender_id
            );
        }
        // If `refs/mlsgit/collab/<sender_id>` was checkpointed at removal, require membership in that checkpoint.
        let genesis = Some(st.config.genesis_oid.as_str()).filter(|s| !s.is_empty());
        epoch_log::verify_removed_box_checkpoint(
            root,
            &ctx.group_id,
            genesis,
            &env.sender_id,
            env.epoch,
            envelope_bytes,
        )?;
    }

    let nonce = B64.decode(&env.nonce)?;
    let ct = B64.decode(&env.ct)?;
    let sig = B64.decode(&env.sig)?;
    let aad = box_aad(
        &ctx.group_id,
        env.epoch,
        &env.context,
        &env.sender_id,
        env.pad,
        env.prev.as_deref(),
    );
    if !verify_ed25519(&sender_sig_key, &box_sig_payload(&aad, &nonce, &ct), &sig)? {
        anyhow::bail!("envelope Ed25519 signature verification FAILED");
    }

    let epoch_secret = if env.epoch == ctx.epoch {
        ctx.epoch_secret.as_slice()
    } else {
        ctx.archive.get(env.epoch).ok_or_else(|| {
            anyhow::anyhow!("missing epoch {} secret in epoch_keys.enc", env.epoch)
        })?
    };

    let key = derive_box_key(epoch_secret, &ctx.group_id, &env.context, env.epoch);
    let decrypted = aead_decrypt(&key, &nonce, &ct, &aad)
        .map_err(|_| anyhow::anyhow!("envelope AEAD decryption failed"))?;
    let raw = if env.pad {
        unpad_box_plaintext(&decrypted)?
    } else {
        decrypted
    };
    let plaintext = std::str::from_utf8(&raw).ok().map(ToString::to_string);
    Ok(UnboxedMessage {
        sender_id: env.sender_id,
        sender_name,
        sender_active,
        epoch: env.epoch,
        context: env.context,
        prev: env.prev,
        plaintext_b64: B64.encode(&raw),
        plaintext,
        raw_plaintext: raw,
    })
}

/// Print commit history with `mlsgit:box:...` commit messages transparently decrypted.
pub fn log(root: &Path, args: &[String]) -> anyhow::Result<()> {
    let oneline = args.iter().any(|a| a == "--oneline");
    let mut git_args: Vec<&str> = vec!["log", "--format=%H%x1f%an%x1f%ad%x1f%B%x1e"];
    for a in args {
        if a != "--oneline" {
            git_args.push(a.as_str());
        }
    }
    let out = git::git_run(root, &git_args)?;
    for rec in out.split('\x1e').filter(|s| !s.trim().is_empty()) {
        let mut fields = rec.trim_start_matches('\n').splitn(4, '\x1f');
        let sha = fields.next().unwrap_or("");
        let git_author = fields.next().unwrap_or("");
        let date = fields.next().unwrap_or("");
        let raw_msg = fields.next().unwrap_or("").trim();

        let (display_author, display_msg) =
            if let Some(env) = raw_msg.strip_prefix(super::hooks::COMMIT_MSG_PREFIX) {
                // Cross-check commit's CommitSeal author & epoch so the server cannot swap messages across commits!
                let seal_meta = git::cat_file_commit(root, sha)
                    .ok()
                    .and_then(|b| mlsgit_tcb::seal::parse_git_commit(&b).ok())
                    .and_then(|p| p.gpgsig)
                    .and_then(|a| mlsgit_tcb::seal::CommitSeal::from_pgp_armor(&a).ok());
                match unbox_message(root, Some(super::hooks::COMMIT_MSG_CONTEXT), true, env.trim().as_bytes()) {
                    Ok(m) => {
                        let author_matches = seal_meta
                            .as_ref()
                            .is_some_and(|s| s.author_id == m.sender_id && s.epoch == m.epoch);
                        let badge = if author_matches { "" } else { " [SEAL MISMATCH]" };
                        (
                            format!("{} ({}){}", m.sender_name, &m.sender_id[..8.min(m.sender_id.len())], badge),
                            m.plaintext.unwrap_or_else(|| "<binary commit message>".to_string()),
                        )
                    }
                    Err(e) => (git_author.to_string(), format!("<unable to decrypt: {}>", e)),
                }
            } else {
                (git_author.to_string(), raw_msg.to_string())
            };

        if oneline {
            let subj = display_msg.lines().next().unwrap_or("");
            println!("{} {}", &sha[..7.min(sha.len())], subj);
        } else {
            println!("commit {}", sha);
            println!("Author: {}", display_author);
            println!("Date:   {}", date);
            println!();
            for line in display_msg.lines() {
                println!("    {}", line);
            }
            println!();
        }
    }
    Ok(())
}

/// Run `git rebase` with an interactive sequence editor that decrypts `mlsgit:box:...` commit subjects.
pub fn rebase(root: &Path, args: &[String]) -> anyhow::Result<()> {
    let binary = git::resolve_binary()?;
    let seq_editor = format!("'{}' filter rebase-todo", binary.replace('\\', "/").replace('\'', "'\\''"));
    let mut cmd = std::process::Command::new("git");
    cmd.current_dir(root)
        .args(["-c", &format!("sequence.editor={}", seq_editor), "rebase"])
        .args(args);
    let status = cmd.status()?;
    if !status.success() {
        anyhow::bail!("git rebase exited with {}", status);
    }
    Ok(())
}
