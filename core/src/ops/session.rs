use std::path::Path;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::Serialize;

use crate::box_env;
use crate::config::{LocalIdentity, RepoConfig, PROTOCOL_VERSION};
use crate::epoch_log;
use crate::git;
use crate::keychain;
use crate::mls::{self, SqliteProvider};
use crate::paths::MlsGitPaths;

// --- Sync ---

/// Fetch remote (`refs/mlsgit/epoch` + branches), process new MLS commits in strict order,
/// verify `origin/<main>`, fast-forward merge if on main, verify, and decrypt.
pub fn sync(root: &Path) -> anyhow::Result<()> {
    let sess = super::RepoSession::open(root)?;
    if let Some(ep) = sess.identity.evicted_at_epoch {
        return Err(mls::EvictedError(ep).into());
    }
    let before_epoch = {
        let p = mls::SqliteProvider::open(&sess.paths.mls_sqlite(), &sess.storage_key)?;
        mls::load_group(&p, &sess.group_id)?.epoch().as_u64()
    };

    let main_branch = git::get_main_branch(root)?;
    let current_branch = git::get_current_branch(root)?;
    let has_remote = super::has_origin(root);
    let genesis = sess.genesis();
    if has_remote {
        if let Ok(bin) = git::resolve_binary() {
            git::ensure_origin_transport(root, &bin);
        }
        // Fetch `refs/mlsgit/epoch` and reconcile any unresolved `.bak` BEFORE full branch fetch
        // so an interrupted offline epoch push can NEVER livelock `mlsgit sync`!
        let epoch_fetched = epoch_log::fetch_epoch_ref(root);
        if epoch_fetched {
            epoch_log::recover_crashed_epoch_backup_online(
                &sess.paths,
                &sess.storage_key,
                &sess.group_id,
                genesis,
            );
        }
        git::git_run(root, &["fetch", "--prune", "origin"])?;
    }
    let (provider, group, _, _) =
        epoch_log::sync_locked(&sess.paths, &sess.storage_key, &sess.group_id, genesis, false)?;
    let after_epoch = group.epoch().as_u64();
    let active_members = mls::roster(&group)?.len();
    drop(group);
    drop(provider);

    let remote_main = format!("origin/{}", main_branch);
    if has_remote
        && current_branch == main_branch
        && git::git_run(root, &["rev-parse", "--verify", &remote_main]).is_ok()
    {
        let canonical_main = format!("refs/heads/{}", main_branch);
        if let Ok(remote_main_oid) = git::git_run(root, &["rev-parse", "--verify", &remote_main]) {
            super::integrity::verify_branch_against_checkpoints(
                root,
                &canonical_main,
                remote_main_oid.trim(),
            )?;
        }
        // Verify ALL new incoming commits in `HEAD..origin/<main>` via unified `verify_commit_range` (fail closed!).
        let head = git::head_commit(root);
        let range = if head.is_empty() {
            remote_main.clone()
        } else {
            format!("{}..{}", head, remote_main)
        };
        let incoming: Vec<String> = git::git_run(root, &["rev-list", "--reverse", &range])?
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        if incoming.is_empty() {
            super::integrity::verify_revision_for_ref(root, &remote_main, Some(&canonical_main), false, false)?;
        } else {
            super::integrity::verify_commit_range(root, &incoming, None, Some(&canonical_main), None, "sync")?;
            super::integrity::verify_revision_for_ref(root, &remote_main, Some(&canonical_main), false, false)?;
        }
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

#[derive(Default, Serialize)]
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
    let mut s = StatusJson { status: "uninitialized", ..Default::default() };
    if paths.config_toml().exists() {
        let config = RepoConfig::read(&paths.config_toml())?;
        s.initialized = true;
        s.group_id = Some(config.group_id.clone());
        s.genesis_oid = (!config.genesis_oid.is_empty()).then_some(config.genesis_oid.clone());
        s.repo_epoch = Some(crate::filter::latest_repo_epoch(&paths));
        if !paths.identity_toml().exists() {
            s.status = "not_member";
        } else {
            let identity = LocalIdentity::read(&paths.identity_toml())?;
            s.member_id = Some(identity.member_id.clone());
            s.name = Some(identity.name.clone());
            s.fingerprint = Some(
                identity
                    .public_key_bytes()
                    .map(|b| crate::crypto::short_fingerprint(&b))
                    .unwrap_or_else(|_| "unknown".to_string()),
            );
            if identity.group_id.is_empty() {
                s.status = "pending";
            } else if let Some(ev) = identity.evicted_at_epoch {
                s.status = "removed";
                s.epoch = Some(ev);
            } else if !paths.gpg_wrapper().exists() {
                s.status = "detached";
            } else {
                let sk = keychain::resolve_storage_key(&identity)?;
                let gid = config.group_id_bytes()?;
                let provider = SqliteProvider::open(&paths.mls_sqlite(), &sk)?;
                let group = mls::load_group(&provider, &gid)?;
                s.status = "active";
                s.epoch = Some(group.epoch().as_u64());
                s.epoch_authenticator = Some(crate::crypto::hex_encode(&mls::tree_hash(&group)));
                s.members = Some(mls::roster(&group)?.len());
            }
        }
    }
    if json {
        println!("{}", serde_json::to_string(&s)?);
        return Ok(());
    }
    match s.status {
        "uninitialized" => println!("Not an mlsgit repository (run `mlsgit init --name <name>` to initialize)."),
        "not_member" => {
            println!("Group ID: {}", s.group_id.as_deref().unwrap_or(""));
            println!("Status:   not a member on this machine\n  Next:   run `mlsgit join --name <your-name>` to request access");
        }
        "active" => {
            println!("Group ID:  {}", s.group_id.as_deref().unwrap_or(""));
            if let Some(ref g) = s.genesis_oid { println!("Genesis:   {}", g); }
            println!("Member:    {} ({})", s.name.as_deref().unwrap_or(""), s.member_id.as_deref().unwrap_or(""));
            println!("Key fp:    {}", s.fingerprint.as_deref().unwrap_or(""));
            println!("Status:    active (OS Keychain)");
            let (ep, rep) = (s.epoch.unwrap_or(0), s.repo_epoch.unwrap_or(0));
            println!("Epoch:     {} (repo on disk: {})", ep, rep);
            let auth = s.epoch_authenticator.as_deref().unwrap_or("");
            println!("Auth hash: {}", &auth[..32.min(auth.len())]);
            println!("Members:   {}", s.members.unwrap_or(0));
            if rep > ep {
                println!("  Next:    run `mlsgit sync` (or `git pull`) to apply newer epochs");
            }
        }
        st => {
            let mid = s.member_id.as_deref().unwrap_or("");
            println!("Group ID: {}", s.group_id.as_deref().unwrap_or(""));
            println!("Member:   {} ({})", s.name.as_deref().unwrap_or(""), mid);
            println!("Key fp:   {}", s.fingerprint.as_deref().unwrap_or(""));
            match st {
                "pending" => println!("Status:   pending join (KeyPackage on welcome/{mid})\n  Next:   push welcome/{mid}, ask a member to run `mlsgit welcome {mid}`, then run `mlsgit join`"),
                "removed" => println!("Status:   REMOVED from group at epoch {}", s.epoch.unwrap_or(0)),
                _ => println!("Status:   detached clone (local MLS keys exist)\n  Next:   run `mlsgit join`"),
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
             Run `mlsgit join --name <name>` to join as a new device."
        );
    }
    let config = RepoConfig::read(&paths.config_toml())?;
    let identity = LocalIdentity::read(&paths.identity_toml())?;
    if identity.group_id != config.group_id {
        anyhow::bail!("local identity is incomplete (run `mlsgit join` to complete onboarding)");
    }

    // Fail closed if the working tree has ANY uncommitted tracked edits (even on a brand-new
    // unattached clone!) so `recheckout_content_files` can NEVER silently destroy unstaged work.
    if !git::git_run(root, &["status", "--porcelain", "--untracked-files=no"])
        .unwrap_or_default()
        .trim()
        .is_empty()
    {
        anyhow::bail!(
            "working tree has uncommitted changes; commit or stash them before running `mlsgit join`"
        );
    }
    std::fs::create_dir_all(paths.local_dir())?;
    paths.pin_local_group_id(&config.group_id)?;
    let binary = git::resolve_binary()?;
    git::install_git_config(root, &binary)?;
    git::install_hooks(root, &binary)?;
    epoch_log::fetch_epoch_ref(root);

    let _ctx = crate::filter::load_context(&paths)?;
    // Bug #5 fix: verify HEAD cryptographically BEFORE smudging plaintext files to disk!
    if !git::head_commit(root).is_empty() {
        super::integrity::verify(root)?;
    }
    git::recheckout_content_files(root)?;
    println!("Attached checkout to existing MLS identity '{}' ({})", identity.name, identity.member_id);
    Ok(())
}

// --- Layer 3b: Standalone Signed + Encrypted Envelopes (`box` / `unbox`, pure crypto in `tcb::box_env`) ---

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

pub fn box_message(root: &Path, context: &str, plaintext: &[u8]) -> anyhow::Result<String> {
    box_message_chained(root, context, None, plaintext)
}

pub fn box_message_chained(
    root: &Path,
    context: &str,
    prev: Option<&str>,
    plaintext: &[u8],
) -> anyhow::Result<String> {
    let paths = MlsGitPaths::new(root);
    let ctx = crate::filter::load_context(&paths)?;
    if paths.state_dir().join("mls.sqlite.bak").exists() {
        anyhow::bail!(
            "cannot box message while a previous epoch push is unresolved (mls.sqlite.bak exists); run `mlsgit sync` once online first"
        );
    }
    if let Some(ev_ep) = ctx.evicted_at {
        return Err(mls::EvictedError(ev_ep).into());
    }
    let st = super::open_group_state(root)?;
    let keys = mls::load_signing_keys(&st.provider, &st.identity.public_key_bytes()?)?;
    box_env::seal_envelope(
        PROTOCOL_VERSION,
        &ctx.group_id,
        &st.config.group_id,
        ctx.epoch,
        &ctx.epoch_secret,
        context,
        &st.identity.member_id,
        prev,
        plaintext,
        |payload| mls::sign_bytes(&keys, payload),
    )
}

/// Verify Ed25519 sender signature against the MLS roster (live or historical) and decrypt a
/// stateless Layer-4 `box` envelope (requires `--allow-removed` for retired/removed keys).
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

/// Decrypt an `mlsgit:box:` commit message (called by Layer-5 `mlsgit log` / `rebase_todo`, which
/// verify the commit's Ed25519 `CommitSeal` + branch checkpoints).
pub fn unbox_commit_message(root: &Path, envelope_bytes: &[u8]) -> anyhow::Result<UnboxedMessage> {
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

/// Reusable O(1)-loaded session for Layer-5 commit log decryption & seal badge checking.
pub struct CommitLogSession {
    ctx: crate::filter::FilterContext,
    st: super::GroupState,
    chain: Vec<(String, crate::archive::EpochMeta)>,
    live_roster: Vec<crate::archive::ArchivedMember>,
}

impl CommitLogSession {
    pub fn open(root: &Path) -> anyhow::Result<Self> {
        let paths = MlsGitPaths::new(root);
        let ctx = crate::filter::load_context(&paths)?;
        let st = super::open_group_state(root)?;
        let genesis = st.identity.verify_against_config(&st.config)?;
        let chain = epoch_log::latest_epoch_ref(root)
            .and_then(|tip| epoch_log::verify_epoch_chain(root, &tip, &ctx.group_id, genesis).ok())
            .unwrap_or_default();
        let live_roster = super::snapshot_roster(&st.group)?;
        Ok(Self { ctx, st, chain, live_roster })
    }

    pub fn unbox_commit_msg(&self, root: &Path, env_bytes: &[u8]) -> anyhow::Result<UnboxedMessage> {
        unbox_with_loaded_state(
            root,
            &self.ctx,
            &self.st,
            Some(super::hooks::COMMIT_MSG_CONTEXT),
            true,
            true,
            env_bytes,
        )
    }

    pub fn verify_seal_only(&self, root: &Path, sha: &str, expected_sender_epoch: Option<(&str, u64)>) -> bool {
        git::cat_file_commit(root, sha)
            .ok()
            .and_then(|b| mlsgit_tcb::seal::parse_git_commit(&b).ok())
            .and_then(|p| {
                let a = p.gpgsig.as_deref()?;
                let s = mlsgit_tcb::seal::CommitSeal::from_pgp_armor(a).ok()?;
                if let Some((sid, ep)) = expected_sender_epoch {
                    if s.author_id != sid || s.epoch != ep {
                        return None;
                    }
                }
                super::integrity::verify_commit_seal_sig(
                    root,
                    sha,
                    &self.ctx.group_id,
                    &s,
                    &p.unsigned_payload,
                    &self.chain,
                    self.ctx.epoch,
                    &self.live_roster,
                    None,
                )
                .ok()
            })
            .is_some()
    }
}

fn unbox_with_loaded_state(
    _root: &Path,
    ctx: &crate::filter::FilterContext,
    st: &super::GroupState,
    expected_context: Option<&str>,
    allow_removed: bool,
    _commit_msg_mode: bool,
    envelope_bytes: &[u8],
) -> anyhow::Result<UnboxedMessage> {
    let env = box_env::validate_structure(envelope_bytes, PROTOCOL_VERSION, &st.config.group_id, None)?;
    if let Some(expected) = expected_context {
        if env.context != expected {
            anyhow::bail!("envelope context mismatch: expected '{}', got '{}'", expected, env.context);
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

    let sig_valid = box_env::verify_envelope_sig(&env, &ctx.group_id, &sender_sig_key)?;
    // Stateless Layer-4 `unbox` decision via Lean-verified `verify_unbox_decision`.
    let auth = crate::protocol::verify_unbox_decision(
        env.epoch,
        ctx.epoch,
        ctx.evicted_at.is_some(),
        ctx.evicted_at.unwrap_or(0),
        key_is_live,
        sig_valid,
        allow_removed,
    )
    .map_err(|code| match code {
        1 => anyhow::Error::from(mls::EvictedError(ctx.evicted_at.unwrap_or(0))),
        2 => anyhow::anyhow!("envelope claims future epoch {}", env.epoch),
        3 => anyhow::anyhow!("envelope Ed25519 signature verification FAILED"),
        _ => anyhow::anyhow!(
            "envelope key for '{}' ({}) was removed or rotated via `mlsgit update`; pass --allow-removed to accept historical envelopes",
            sender_name,
            env.sender_id
        ),
    })?;
    let sender_active = auth == crate::protocol::UnboxAuth::ActiveLiveKey;

    let epoch_secret = if env.epoch == ctx.epoch {
        ctx.epoch_secret.as_slice()
    } else {
        ctx.archive
            .get(env.epoch)
            .ok_or_else(|| anyhow::anyhow!("missing epoch {} secret in backward key ladder", env.epoch))?
    };
    let raw = box_env::decrypt_envelope(&env, &ctx.group_id, epoch_secret)?;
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

