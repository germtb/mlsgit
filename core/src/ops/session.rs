use std::path::Path;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::config::{LocalIdentity, RepoConfig, PROTOCOL_VERSION};
use crate::crypto::{
    aead_decrypt, aead_encrypt, derive_box_key, verify_ed25519, write_len_prefixed, NONCE_SIZE,
};
use crate::epoch_log;
use crate::git;
use crate::keychain;
use crate::mls::{self, SqliteProvider};
use crate::paths::MlsGitPaths;

// --- Sync ---

/// Fetch remote (`refs/mlsgit/epoch` + branches), process new MLS commits in strict order,
/// verify `origin/<main>`, fast-forward merge if on main, verify, and decrypt.
pub fn sync(root: &Path) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    let config = RepoConfig::read(&paths.config_toml())?;
    let group_id = config.group_id_bytes()?;
    let identity = LocalIdentity::read(&paths.identity_toml())?;
    if let Some(ep) = identity.evicted_at_epoch {
        return Err(mls::EvictedError(ep).into());
    }
    let storage_key = keychain::resolve_storage_key(&identity)?;
    let before_epoch = {
        let p = mls::SqliteProvider::open(&paths.mls_sqlite(), &storage_key)?;
        mls::load_group(&p, &group_id)?.epoch().as_u64()
    };

    let main_branch = git::get_main_branch(root)?;
    let current_branch = git::get_current_branch(root)?;
    let has_remote = super::has_origin(root);
    if has_remote {
        git::git_run(root, &["fetch", "--prune", "origin"])?;
        epoch_log::fetch_epoch_ref(root);
    }

    let genesis = identity.verify_against_config(&config)?;
    let (provider, group, _, _) =
        epoch_log::sync_locked(&paths, &storage_key, &group_id, genesis, false)?;
    let after_epoch = group.epoch().as_u64();
    let active_members = mls::roster(&group)?.len();
    drop(group);
    drop(provider);

    if after_epoch > before_epoch {
        crate::filter::cache_invalidate_all(&paths)?;
    }
    let remote_main = format!("origin/{}", main_branch);
    if has_remote
        && current_branch == main_branch
        && git::git_run(root, &["rev-parse", "--verify", &remote_main]).is_ok()
    {
        super::integrity::verify_revision(root, &remote_main, false, false)?;
        git::git_run(root, &["merge", "--ff-only", &remote_main])?;
    }
    if !git::head_commit(root).is_empty() {
        super::integrity::verify(root)?;
    }

    println!(
        "Synced (epoch {} -> {}, {} active members)",
        before_epoch, after_epoch, active_members
    );
    Ok(())
}

// --- Status ---

#[derive(Serialize)]
struct StatusJson {
    initialized: bool,
    group_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    genesis_oid: Option<String>,
    status: &'static str,
    member_id: Option<String>,
    name: Option<String>,
    fingerprint: Option<String>,
    epoch: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    epoch_authenticator: Option<String>,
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
                    genesis_oid: None,
                    status: "uninitialized",
                    member_id: None,
                    name: None,
                    fingerprint: None,
                    epoch: None,
                    epoch_authenticator: None,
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
    let genesis_opt = (!config.genesis_oid.is_empty()).then_some(config.genesis_oid.clone());

    if !paths.identity_toml().exists() {
        if json {
            println!(
                "{}",
                serde_json::to_string(&StatusJson {
                    initialized: true,
                    group_id: Some(config.group_id),
                    genesis_oid: genesis_opt,
                    status: "not_member",
                    member_id: None,
                    name: None,
                    fingerprint: None,
                    epoch: None,
                    epoch_authenticator: None,
                    repo_epoch: Some(repo_latest),
                    members: None,
                })?
            );
        } else {
            println!("Group ID: {}", config.group_id);
            println!("Status:   not a member on this machine");
            println!("  Next:   run `mlsgit join --name <your-name>` to request access");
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
                    genesis_oid: genesis_opt,
                    status: st,
                    member_id: Some(identity.member_id),
                    name: Some(identity.name),
                    fingerprint: Some(pk_fp),
                    epoch: identity.evicted_at_epoch,
                    epoch_authenticator: None,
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
    let auth_hex = crate::crypto::hex_encode(&mls::tree_hash(&group));
    let genesis_opt = (!config.genesis_oid.is_empty()).then_some(config.genesis_oid.clone());
    if json {
        println!(
            "{}",
            serde_json::to_string(&StatusJson {
                initialized: true,
                group_id: Some(config.group_id),
                genesis_oid: genesis_opt,
                status: "active",
                member_id: Some(identity.member_id),
                name: Some(identity.name),
                fingerprint: Some(pk_fp),
                epoch: Some(local_ep),
                epoch_authenticator: Some(auth_hex),
                repo_epoch: Some(repo_latest),
                members: Some(members),
            })?
        );
    } else {
        println!("Group ID:  {}", config.group_id);
        if let Some(ref g) = genesis_opt {
            println!("Genesis:   {}", g);
        }
        println!("Member:    {} ({})", identity.name, identity.member_id);
        println!("Key fp:    {}", pk_fp);
        println!("Status:    active (OS Keychain)");
        println!("Epoch:     {} (repo on disk: {})", local_ep, repo_latest);
        println!("Auth hash: {}", &auth_hex[..32.min(auth_hex.len())]);
        println!("Members:   {}", members);
        if repo_latest > local_ep {
            println!("  Next:    run `mlsgit sync` (or `git pull`) to apply newer epochs");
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
             Run `mlsgit join --name <name>` to join as a new device."
        );
    }
    let config = RepoConfig::read(&paths.config_toml())?;
    let identity = LocalIdentity::read(&paths.identity_toml())?;
    if identity.group_id != config.group_id {
        anyhow::bail!("local identity is incomplete (run `mlsgit join` to complete onboarding)");
    }

    std::fs::create_dir_all(paths.cache_dir())?;
    paths.pin_local_group_id(&config.group_id)?;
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

    let key = derive_box_key(
        &ctx.epoch_secret,
        &ctx.group_id,
        context,
        &st.identity.member_id,
        ctx.epoch,
    );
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

/// Verify Ed25519 sender signature against the MLS roster (live or archived) and decrypt a general
/// `box` envelope. ALWAYS enforces fail-closed `collab_checkpoints` for removed/rotated keys.
pub fn unbox_message(
    root: &Path,
    expected_context: Option<&str>,
    allow_removed: bool,
    envelope_bytes: &[u8],
) -> anyhow::Result<UnboxedMessage> {
    let paths = MlsGitPaths::new(root);
    let ctx = crate::filter::load_context(&paths)?;
    let st = super::open_group_state(root)?;
    unbox_with_loaded_state(root, &ctx, &st, expected_context, allow_removed, false, envelope_bytes)
}

/// Decrypt an `mlsgit:box:` commit message (only callable from `mlsgit log` / `rebase_todo`, which
/// verify the commit's Ed25519 `CommitSeal` + branch checkpoints rather than `refs/mlsgit/collab/*`).
pub(crate) fn unbox_commit_message(
    root: &Path,
    envelope_bytes: &[u8],
) -> anyhow::Result<UnboxedMessage> {
    let paths = MlsGitPaths::new(root);
    let ctx = crate::filter::load_context(&paths)?;
    let st = super::open_group_state(root)?;
    unbox_with_loaded_state(
        root,
        &ctx,
        &st,
        Some(super::hooks::COMMIT_MSG_CONTEXT),
        true,
        true,
        envelope_bytes,
    )
}

fn unbox_with_loaded_state(
    root: &Path,
    ctx: &crate::filter::FilterContext,
    st: &super::GroupState,
    expected_context: Option<&str>,
    allow_removed: bool,
    commit_msg_mode: bool,
    envelope_bytes: &[u8],
) -> anyhow::Result<UnboxedMessage> {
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
    let (sender_name, sender_sig_key, member_still_in_group) =
        super::lookup_member_at_epoch(&st.group, &ctx.archive, env.epoch, &env.sender_id)?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "sender '{}' was not an authenticated member in MLS roster at epoch {}",
                    env.sender_id,
                    env.epoch
                )
            })?;
    let key_is_live = member_still_in_group
        && mls::roster(&st.group)?
            .iter()
            .any(|m| m.member_id == env.sender_id && m.signature_key == sender_sig_key);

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
    let sig_valid = verify_ed25519(&sender_sig_key, &box_sig_payload(&aad, &nonce, &ct), &sig)?;
    let sender_active = if commit_msg_mode {
        if let Some(ev) = ctx.evicted_at {
            if env.epoch >= ev {
                return Err(mls::EvictedError(ev).into());
            }
        }
        if env.epoch > ctx.epoch {
            anyhow::bail!("envelope claims future epoch {}", env.epoch);
        }
        if !sig_valid {
            anyhow::bail!("envelope Ed25519 signature verification FAILED");
        }
        key_is_live
    } else {
        // General `unbox`: ALWAYS delegate to Lean-verified `verify_unbox_decision` (cannot bypass `collab_checkpoints`!).
        let collab_steps = if !key_is_live && allow_removed {
            let genesis = st.identity.verify_against_config(&st.config)?;
            epoch_log::collect_collab_checkpoint_steps(
                root,
                &ctx.group_id,
                genesis,
                &env.sender_id,
                &sender_sig_key,
                envelope_bytes,
            )?
        } else {
            Vec::new()
        };
        let auth = crate::protocol::verify_unbox_decision(
            env.epoch,
            ctx.epoch,
            ctx.evicted_at.is_some(),
            ctx.evicted_at.unwrap_or(0),
            key_is_live,
            sig_valid,
            allow_removed,
            &collab_steps,
        )
        .map_err(|code| match code {
            1 => anyhow::Error::from(mls::EvictedError(ctx.evicted_at.unwrap_or(0))),
            2 => anyhow::anyhow!("envelope claims future epoch {}", env.epoch),
            3 => anyhow::anyhow!("envelope Ed25519 signature verification FAILED"),
            4 => anyhow::anyhow!(
                "envelope key for '{}' ({}) was removed or rotated via `mlsgit update`; pass --allow-removed to accept historical pre-rotation/pre-removal envelopes",
                sender_name,
                env.sender_id
            ),
            5 => anyhow::anyhow!("no retirement/removal epoch found for sender '{}'", env.sender_id),
            6 => anyhow::anyhow!(
                "no collab checkpoint recorded for refs/mlsgit/collab/{} at retirement/removal epoch (fail-closed anti-backdating)",
                env.sender_id
            ),
            _ => anyhow::anyhow!(
                "envelope from removed/rotated member '{}' was NOT present in checkpointed refs/mlsgit/collab/{} (post-removal/post-PCS backdating rejected)",
                env.sender_id,
                env.sender_id
            ),
        })?;
        auth == crate::protocol::UnboxAuth::ActiveLiveKey
    };

    let epoch_secret = if env.epoch == ctx.epoch {
        ctx.epoch_secret.as_slice()
    } else {
        ctx.archive.get(env.epoch).ok_or_else(|| {
            anyhow::anyhow!("missing epoch {} secret in epoch_keys.enc", env.epoch)
        })?
    };

    let key = derive_box_key(epoch_secret, &ctx.group_id, &env.context, &env.sender_id, env.epoch);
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
/// Loads `FilterContext` + verified `refs/mlsgit/epoch` chain ONCE (O(1) per commit, no O(N) tree decryption)
/// while verifying every commit's real Ed25519 `CommitSeal` signature + checkpoints!
pub fn log(root: &Path, args: &[String]) -> anyhow::Result<()> {
    let oneline = args.iter().any(|a| a == "--oneline");
    let mut git_args: Vec<&str> = vec!["log", "--format=%H%x1f%an%x1f%ad%x1f%B%x1e"];
    for a in args {
        if a != "--oneline" {
            git_args.push(a.as_str());
        }
    }
    let out = git::git_run(root, &git_args)?;

    // Load MLS state and verified control-plane chain ONCE for the entire log output!
    let paths = MlsGitPaths::new(root);
    let loaded = (|| -> anyhow::Result<_> {
        let ctx = crate::filter::load_context(&paths)?;
        let st = super::open_group_state(root)?;
        let genesis = st.identity.verify_against_config(&st.config)?;
        let chain = epoch_log::latest_epoch_ref(root)
            .and_then(|tip| epoch_log::verify_epoch_chain(root, &tip, &ctx.group_id, genesis).ok())
            .unwrap_or_default();
        let live_roster = super::snapshot_roster(&st.group)?;
        Ok((ctx, st, chain, live_roster))
    })()
    .ok();

    for rec in out.split('\x1e').filter(|s| !s.trim().is_empty()) {
        let mut fields = rec.trim_start_matches('\n').splitn(4, '\x1f');
        let sha = fields.next().unwrap_or("");
        let git_author = fields.next().unwrap_or("");
        let date = fields.next().unwrap_or("");
        let raw_msg = fields.next().unwrap_or("").trim();

        let (display_author, display_msg, seal_badge) =
            if let Some(env) = raw_msg.strip_prefix(super::hooks::COMMIT_MSG_PREFIX) {
                match &loaded {
                    Some((ctx, st, chain, live_roster)) => {
                        match unbox_with_loaded_state(
                            root,
                            ctx,
                            st,
                            Some(super::hooks::COMMIT_MSG_CONTEXT),
                            true,
                            true,
                            env.trim().as_bytes(),
                        ) {
                            Ok(m) => {
                                let seal_ok = git::cat_file_commit(root, sha)
                                    .ok()
                                    .and_then(|b| mlsgit_tcb::seal::parse_git_commit(&b).ok())
                                    .and_then(|p| {
                                        let a = p.gpgsig.as_deref()?;
                                        let s = mlsgit_tcb::seal::CommitSeal::from_pgp_armor(a).ok()?;
                                        if s.author_id != m.sender_id || s.epoch != m.epoch {
                                            return None;
                                        }
                                        super::integrity::verify_commit_seal_sig(
                                            root,
                                            sha,
                                            &ctx.group_id,
                                            &s,
                                            &p.unsigned_payload,
                                            chain,
                                            ctx.epoch,
                                            live_roster,
                                        )
                                        .ok()
                                    })
                                    .is_some();
                                let badge = if seal_ok { "" } else { "[UNVERIFIED SEAL] " };
                                (
                                    format!(
                                        "{} ({}){}",
                                        m.sender_name,
                                        &m.sender_id[..8.min(m.sender_id.len())],
                                        if seal_ok { "" } else { " [UNVERIFIED SEAL]" }
                                    ),
                                    m.plaintext.unwrap_or_else(|| "<binary commit message>".to_string()),
                                    badge,
                                )
                            }
                            Err(e) => (git_author.to_string(), format!("<unable to decrypt: {}>", e), "[UNVERIFIED] "),
                        }
                    }
                    None => (git_author.to_string(), "<unable to decrypt: no local MLS state>".to_string(), ""),
                }
            } else {
                (git_author.to_string(), raw_msg.to_string(), "")
            };

        if oneline {
            let subj = display_msg.lines().next().unwrap_or("");
            println!("{} {}{}", &sha[..7.min(sha.len())], seal_badge, subj);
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
