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
/// verify and fast-forward the checked-out code branch.
pub fn sync(root: &Path) -> anyhow::Result<()> {
    let sess = super::RepoSession::open(root)?;
    if let Some(ep) = sess.identity.evicted_at_epoch {
        return Err(mls::EvictedError(ep).into());
    }
    if sess.paths.attaching().try_exists()? || !sess.paths.gpg_wrapper().try_exists()? {
        attach(root)?;
    }
    let before_epoch = {
        let p = mls::SqliteProvider::open(&sess.paths.mls_sqlite(), &sess.storage_key)?;
        mls::load_group(&p, &sess.group_id)?.epoch().as_u64()
    };

    let current_branch = git::get_current_branch(root)?;
    let tracking = format!("refs/remotes/origin/{current_branch}");
    let destination = format!("refs/heads/{current_branch}");
    let has_remote = super::has_origin(root);
    let genesis = sess.genesis();
    if has_remote {
        git::ensure_origin_transport(root)?;
        // Fetch `refs/mlsgit/epoch` and reconcile any unresolved `.bak` BEFORE full branch fetch
        // so an interrupted offline epoch push can NEVER livelock `mlsgit sync`!
        let mut history =
            super::publication::refresh(root, &super::publication::origin(root)?, false)?;
        if history
            .epoch_meta
            .roster
            .iter()
            .any(|m| m.member_id == sess.identity.member_id)
            && current_branch != "HEAD"
            && !sess.paths.state_dir().join("mls.sqlite.bak").try_exists()?
            && !sess.paths.state_dir().join("mls.sqlite.sync.bak").try_exists()?
        {
            history.promote(&sess)?;
            git::git_run(root, &["fetch", "--prune", "origin"])?;
            if let Some(tip) = history.view.heads.get(&destination) {
                let head = git::head_commit(root);
                if epoch_log::resolve_ref(root, super::publication::LOG).as_ref()
                    == Some(&history.view.tip)
                    && epoch_log::resolve_ref(root, epoch_log::EPOCH_REF).as_ref()
                        == Some(&history.epoch_oid)
                    && epoch_log::resolve_ref(root, &tracking).as_ref() == Some(tip)
                    && (head == *tip
                        || history.contains(&head)?
                            && super::integrity::check_edits(
                                root,
                                &head,
                                tip,
                                &crate::filter::load_session(&sess)?,
                            )?)
                {
                    if head != *tip {
                        git::git_run(root, &["merge", "--ff-only", tip])?;
                    }
                    if git::head_commit(root) == *tip
                        && git::get_current_branch(root)? == current_branch
                        && epoch_log::resolve_ref(root, super::publication::LOG).as_ref()
                            == Some(&history.view.tip)
                    {
                        println!(
                            "Synced (epoch {before_epoch} -> {}, {} active members)",
                            history.epoch_meta.epoch,
                            history.epoch_meta.roster.len()
                        );
                        return Ok(());
                    }
                }
            }
        }
        epoch_log::recover_crashed_epoch_backup_online(
            &sess.paths,
            &sess.storage_key,
            &sess.group_id,
            genesis,
        );
    }
    let (provider, group, _, _) =
        epoch_log::sync_locked(&sess.paths, &sess.storage_key, &sess.group_id, genesis, false)?;
    let after_epoch = group.epoch().as_u64();
    let active_members = mls::roster(&group)?.len();
    drop(group);
    drop(provider);

    // The fetch helper checks live MLS state in the shared DB; finish recovery first.
    if has_remote {
        git::git_run(root, &["fetch", "--prune", "origin"])?;
    }
    if has_remote
        && current_branch != "HEAD"
        && !current_branch.starts_with("welcome/")
        && git::git_run(root, &["rev-parse", "--verify", &tracking]).is_ok()
    {
        // Fetch already authenticated each import. Check the exact destination we will use.
        super::integrity::verify_revision_for_ref(root, &tracking, Some(&destination), false, false)?;
        git::git_run(root, &["merge", "--ff-only", &tracking])?;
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
            } else if paths.attaching().try_exists()? || !paths.gpg_wrapper().exists() {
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
pub(super) fn attach(root: &Path) -> anyhow::Result<()> {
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

    if paths.attaching().try_exists()? {
        return resume_attachment(&paths);
    }
    if !git::git_run(root, &["status", "--porcelain", "--untracked-files=no"])?
        .trim()
        .is_empty()
    {
        anyhow::bail!("working tree has uncommitted changes; commit or stash them before running `mlsgit join`");
    }
    paths.pin_local_group_id(&config.group_id)?;
    if super::has_origin(root) {
        super::publication::refresh(root, &super::publication::origin(root)?, false)?;
    }
    let branch = git::get_current_branch(root)?;
    let head = git::head_commit(root);
    super::integrity::verify_revision_for_ref(
        root,
        &head,
        Some(&format!("refs/heads/{branch}")),
        false,
        false,
    )?;
    record_attachment(&paths, &branch, &head)?;
    materialize(&paths, &branch, &head)?;
    println!(
        "Attached checkout to existing MLS identity '{}' ({})",
        identity.name, identity.member_id
    );
    Ok(())
}

/// Record the verified destination before enabling filters or changing any worktree bytes.
pub(super) fn record_attachment(
    paths: &MlsGitPaths,
    branch: &str,
    oid: &str,
) -> anyhow::Result<()> {
    paths.require_attached()?;
    crate::paths::write_file_0600(&paths.attaching(), format!("{oid}\n{branch}").as_bytes())
}

pub(super) fn verify_join_history(root: &Path, oid: &str, name: &str) -> anyhow::Result<()> {
    let shas = git::git_run(root, &["rev-list", "--reverse", oid])?
        .lines()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    super::integrity::verify_commit_range(root, &shas, oid, name)
}

fn resume_attachment(paths: &MlsGitPaths) -> anyhow::Result<()> {
    let root = &paths.root;
    let marker = std::fs::read_to_string(paths.attaching())?;
    let (oid, branch) = marker
        .split_once('\n')
        .ok_or_else(|| anyhow::anyhow!("invalid attachment marker"))?;
    anyhow::ensure!(
        crate::seal::is_valid_git_oid_bytes(oid.as_bytes()),
        "invalid attachment target"
    );
    git::git_run(root, &["check-ref-format", "--branch", branch])?;
    let name = format!("refs/heads/{branch}");
    let backup = paths.state_dir().join("mls.sqlite.join.bak");
    if backup.try_exists()? {
        verify_join_history(root, oid, &name)?;
        crate::paths::remove_durable(&backup)?;
    } else {
        super::integrity::verify_revision_for_ref(root, oid, Some(&name), false, false)?;
    }
    materialize(paths, branch, oid)
}

pub(super) fn materialize(paths: &MlsGitPaths, branch: &str, oid: &str) -> anyhow::Result<()> {
    let root = &paths.root;
    let current = git::get_current_branch(root)?;
    if current != branch {
        anyhow::ensure!(
            current.starts_with("welcome/"),
            "branch changed during attachment"
        );
        git::git_run(root, &["checkout", branch])?;
    }
    if git::head_commit(root) != oid {
        git::git_run(root, &["merge", "--ff-only", oid])?;
    }
    anyhow::ensure!(
        git::head_commit(root) == oid,
        "HEAD changed during attachment"
    );
    let binary = git::resolve_binary()?;
    git::install_git_config(root, &binary)?;
    git::install_hooks(root, &binary)?;
    let ctx = crate::filter::load_context(paths)?;
    git::git_run(root, &["diff-index", "--cached", "--quiet", oid, "--"])?;
    // Never leave a partial plaintext temp file in Git's set of stageable paths.
    let staging = paths.local_dir();
    let mut files = Vec::new();
    let mut blobs = git::ObjectReader::open(root)?;
    for (mode, blob, file) in git::ls_tree_entries_with_oid(root, oid)? {
        if !git::is_content_file(&file) {
            continue;
        }
        files.extend_from_slice(file.as_bytes());
        files.push(0);
        let mut path = root.clone();
        for part in Path::new(&file).components() {
            anyhow::ensure!(
                matches!(part, std::path::Component::Normal(_)),
                "invalid checkout path: {file}"
            );
            path.push(part);
            anyhow::ensure!(
                !std::fs::symlink_metadata(&path)?.is_symlink(),
                "symlink in checkout: {file}"
            );
        }
        anyhow::ensure!(path.is_file(), "not a regular file: {file}");
        let raw = blobs.read("blob", &blob)?;
        let plain = crate::filter::decrypt_with_ctx(&ctx, &file, &raw)?;
        let disk = std::fs::read(&path)?;
        use crate::policy::{worktree_action, WorktreeAction::*};
        match worktree_action(true, &disk, &raw, &plain) {
            Reuse => continue,
            Hydrate => crate::paths::write_atomic(&path, &plain, mode == "100755", &staging)?,
            _ => anyhow::bail!("{file} changed during attachment; save your edits before retrying"),
        }
    }
    blobs.finish()?;
    anyhow::ensure!(
        git::head_commit(root) == oid,
        "HEAD changed during attachment"
    );
    git::git_run(root, &["diff-index", "--cached", "--quiet", oid, "--"])?;
    // Atomic replacements changed the worktree stat data; refresh it through the clean filter.
    if !files.is_empty() {
        git::git_run_stdin(
            root,
            &[
                "--literal-pathspecs",
                "add",
                "--renormalize",
                "--pathspec-from-file=-",
                "--pathspec-file-nul",
            ],
            &files,
        )?;
        git::git_run(root, &["diff-index", "--cached", "--quiet", oid, "--"])?;
    }
    crate::paths::remove_durable(&paths.attaching())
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
    let ctx = crate::filter::load_context(&MlsGitPaths::new(root))?;
    let st = super::open_group_state(root)?;
    unbox_with_loaded_state(&ctx, &st, expected_context, allow_removed, envelope_bytes)
}

/// Decrypt an `mlsgit:box:` commit message (called by Layer-5 `mlsgit log` / `rebase_todo`, which
/// verify the commit's Ed25519 `CommitSeal` + publication history).
pub fn unbox_commit_message(root: &Path, envelope_bytes: &[u8]) -> anyhow::Result<UnboxedMessage> {
    unbox_message(root, Some(super::hooks::COMMIT_MSG_CONTEXT), true, envelope_bytes)
}

/// Reusable O(1)-loaded session for Layer-5 commit log decryption & seal badge checking.
pub struct CommitLogSession {
    ctx: crate::filter::FilterContext,
    st: super::GroupState,
    live_roster: Vec<crate::archive::ArchivedMember>,
    history: super::publication::History,
}

impl CommitLogSession {
    pub fn open(root: &Path) -> anyhow::Result<Self> {
        let sess = super::RepoSession::open(root)?;
        let ctx = crate::filter::load_session(&sess)?;
        let history = super::publication::pinned(&sess)?;
        let st = super::open_group_state(root)?;
        let live_roster = history.index.meta(ctx.epoch)?.roster;
        Ok(Self {
            ctx,
            st,
            live_roster,
            history,
        })
    }

    pub fn unbox_commit_msg(&self, _root: &Path, env_bytes: &[u8]) -> anyhow::Result<UnboxedMessage> {
        unbox_with_loaded_state(
            &self.ctx,
            &self.st,
            Some(super::hooks::COMMIT_MSG_CONTEXT),
            true,
            env_bytes,
        )
    }

    pub fn verify_seal_only(&self, root: &Path, sha: &str, expected_sender_epoch: Option<(&str, u64)>) -> bool {
        super::integrity::parse_signed_commit(root, sha)
            .ok()
            .and_then(|(p, s)| {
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
                    &self.history.index,
                    self.ctx.epoch,
                    &self.live_roster,
                    self.history.contains(sha).ok()?,
                )
                .ok()
            })
            .is_some()
    }
}

fn unbox_with_loaded_state(
    ctx: &crate::filter::FilterContext,
    st: &super::GroupState,
    expected_context: Option<&str>,
    allow_removed: bool,
    envelope_bytes: &[u8],
) -> anyhow::Result<UnboxedMessage> {
    let env = box_env::validate_structure(envelope_bytes, PROTOCOL_VERSION, &st.config.group_id, None)?;
    if let Some(expected) = expected_context {
        if env.context != expected {
            anyhow::bail!("envelope context mismatch: expected '{}', got '{}'", expected, env.context);
        }
    }
    let mut historical = crate::archive::EpochKeyArchive::default();
    let archive = if let Some(meta) = ctx.historical_roster(env.epoch)? {
        historical.insert_roster(env.epoch, meta.roster);
        &historical
    } else {
        &ctx.archive
    };
    let (sender_name, sender_sig_key, member_still_in_group) =
        super::lookup_member_at_epoch(&st.group, archive, env.epoch, &env.sender_id)?.ok_or_else(
            || {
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

    let secret = zeroize::Zeroizing::new(ctx.secret(env.epoch)?);
    let raw = box_env::decrypt_envelope(&env, &ctx.group_id, &secret)?;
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

