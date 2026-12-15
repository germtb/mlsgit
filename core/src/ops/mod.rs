pub mod group;
pub mod hooks;
pub mod integrity;
pub mod session;

use std::path::Path;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use openmls::prelude::MlsGroup;
use openmls_basic_credential::SignatureKeyPair;

use crate::archive::{wrap_prev_epoch_secrets, ArchivedMember, EpochKeyArchive};
use crate::config::{LocalIdentity, RepoConfig};
use crate::epoch_log::{self, EpochTx, EPOCH_REF};
use crate::git;
use crate::keychain::StorageKey;
use crate::mls::{self, SqliteProvider};
use crate::paths::MlsGitPaths;

/// True if the repo has a configured `origin` remote.
pub(crate) fn has_origin(root: &Path) -> bool {
    git::git_run(root, &["remote", "get-url", "origin"]).is_ok()
}

/// Unified repo startup handle: reads `.mlsgit/config.toml` + `identity.toml`, enforces
/// BOTH `group_id` and `genesis_oid` pins, and resolves the OS Keychain / agent storage key.
pub(crate) struct RepoSession {
    pub paths: MlsGitPaths,
    pub config: RepoConfig,
    pub group_id: Vec<u8>,
    pub identity: LocalIdentity,
    pub storage_key: StorageKey,
}

impl RepoSession {
    pub fn open(root: &Path) -> anyhow::Result<Self> {
        let paths = MlsGitPaths::new(root);
        let config = RepoConfig::read(&paths.config_toml())?;
        let group_id = config.group_id_bytes()?;
        let identity = LocalIdentity::read(&paths.identity_toml())?;
        identity.verify_against_config(&config)?;
        let storage_key = crate::keychain::resolve_storage_key(&identity)?;
        Ok(Self { paths, config, group_id, identity, storage_key })
    }

    pub fn genesis(&self) -> Option<&str> {
        (!self.identity.genesis_oid.is_empty()).then_some(self.identity.genesis_oid.as_str())
    }
}

pub(crate) struct GroupState {
    pub paths: MlsGitPaths,
    pub config: RepoConfig,
    pub identity: LocalIdentity,
    pub provider: SqliteProvider,
    pub group: MlsGroup,
}

/// Open repo config, pinned local identity, OS Keychain key, SQLite provider, and OpenMLS group.
pub(crate) fn open_group_state(root: &Path) -> anyhow::Result<GroupState> {
    let mut sess = RepoSession::open(root)?;
    let provider = SqliteProvider::open(&sess.paths.mls_sqlite(), &sess.storage_key)?;
    let group = mls::load_group(&provider, &sess.group_id)?;
    // Crash-atomic self-heal: reconcile `identity.public_key` from OpenMLS's own leaf if needed.
    if let Some(leaf) = group.own_leaf() {
        let leaf_pk_b64 = B64.encode(leaf.signature_key().as_slice());
        if sess.identity.public_key != leaf_pk_b64 {
            sess.identity.public_key = leaf_pk_b64;
            let _ = sess.identity.write(&sess.paths.identity_toml());
        }
    }
    Ok(GroupState {
        paths: sess.paths,
        config: sess.config,
        identity: sess.identity,
        provider,
        group,
    })
}

/// Snapshot the authenticated OpenMLS roster into canonical sorted `ArchivedMember` form.
pub(crate) fn snapshot_roster(group: &MlsGroup) -> anyhow::Result<Vec<ArchivedMember>> {
    let mut members: Vec<ArchivedMember> = mls::roster(group)?
        .into_iter()
        .map(|m| ArchivedMember {
            member_id: m.member_id,
            name: m.name,
            signature_key: m.signature_key,
        })
        .collect();
    members.sort();
    Ok(members)
}

/// Resolve `(name, signature_key, is_currently_active)` for `member_id` at `target_epoch`.
pub(crate) fn lookup_member_at_epoch(
    group: &MlsGroup,
    archive: &EpochKeyArchive,
    target_epoch: u64,
    member_id: &str,
) -> anyhow::Result<Option<(String, Vec<u8>, bool)>> {
    let live_roster = mls::roster(group)?;
    let live_match = live_roster.iter().find(|m| m.member_id == member_id);
    let current_epoch = group.epoch().as_u64();

    if target_epoch == current_epoch {
        return Ok(live_match.map(|m| (m.name.clone(), m.signature_key.clone(), true)));
    }
    if target_epoch > current_epoch {
        return Ok(None);
    }
    Ok(archive
        .roster_member(target_epoch, member_id)
        .map(|m| (m.name.clone(), m.signature_key.clone(), live_match.is_some())))
}

/// Payload produced by a control-plane mutation inside `advance_epoch`.
pub(crate) struct EpochMutation<T> {
    pub commit_mls: Vec<u8>,
    pub new_epoch: u64,
    pub welcome_mls: Option<Vec<u8>>,
    pub welcomed_member_id: Option<String>,
    /// Set when `self_update_with_new_signer` rotated the local member's Ed25519 signing keypair.
    pub new_public_key: Option<Vec<u8>>,
    pub extra: T,
}

/// Shared atomic CAS epoch-advancement engine operating strictly on `refs/mlsgit/epoch` via Git plumbing.
/// NEVER touches the working tree, index, or `HEAD`. Rolls back atomically on CAS race.
pub(crate) fn advance_epoch<T, F>(
    root: &Path,
    mutate: F,
) -> anyhow::Result<(u64, Vec<u8>, Vec<u8>, T)>
where
    F: FnOnce(
        &SqliteProvider,
        &mut MlsGroup,
        &SignatureKeyPair,
        &MlsGitPaths,
        &[u8],
    ) -> anyhow::Result<EpochMutation<T>>,
{
    let sess = RepoSession::open(root)?;
    let paths = sess.paths;
    let group_id = sess.group_id;
    let storage_key = sess.storage_key;
    let genesis_owned = sess.identity.genesis_oid.clone();
    let genesis = (!genesis_owned.is_empty()).then_some(genesis_owned.as_str());

    if has_origin(root) {
        // Refresh `origin/<main>` best-effort so a hostile host or attacker tampering with
        // `origin/<main>` (unsigned web-UI edit, rollback, etc. rejected by `git-remote-mlsgit`)
        // can NEVER DoS `mlsgit remove <attacker>` or `mlsgit update`! `snapshot_verified_checkpoints`
        // independently verifies any candidate against `CommitSeal`, `MerkleDAG`, prior checkpoints,
        // and local `verified_main`, safely carrying forward the last verified checkpoint on error.
        if let Ok(main_branch) = git::get_main_branch(root) {
            let main_spec = format!("+refs/heads/{}:refs/remotes/origin/{}", main_branch, main_branch);
            if let Ok(ls_out) = git::git_run(root, &["ls-remote", "--heads", "origin", &main_branch]) {
                if !ls_out.trim().is_empty() {
                    if let Err(e) = git::git_run(
                        root,
                        &["fetch", "--no-write-fetch-head", "--quiet", "origin", &main_spec],
                    ) {
                        eprintln!(
                            "mlsgit warning: could not refresh origin/{} ({}); keeping last verified checkpoint so revocation/PCS is never blocked",
                            main_branch, e
                        );
                    }
                }
            }
        }
        // Best-effort refresh of non-protected feature branches for their checkpoints.
        let _ = git::git_run(
            root,
            &["fetch", "--no-write-fetch-head", "--quiet", "origin", "+refs/heads/*:refs/remotes/origin/*"],
        );
    }

    let lock_file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(paths.sync_lock())?;
    lock_file.lock()?;
    epoch_log::recover_crashed_epoch_backup(&paths, &storage_key, &group_id, genesis);
    epoch_log::try_restore_pending_own_commit_db(&paths, &storage_key, &group_id, genesis);

    let sync_res = epoch_log::with_sync_backup(&paths, || {
        let provider = SqliteProvider::open(&paths.mls_sqlite(), &storage_key)?;
        let mut group = mls::load_group(&provider, &group_id)?;
        epoch_log::sync_and_resolve_archive(
            root, &paths, &storage_key, &provider, &mut group, &group_id, genesis,
        )?;
        let ep = group.epoch().as_u64();
        let p_oid = epoch_log::resolve_ref(root, EPOCH_REF)
            .or_else(|| epoch_log::resolve_ref(root, epoch_log::REMOTE_EPOCH_REF))
            .ok_or_else(|| anyhow::anyhow!("missing control plane ref `{}`", EPOCH_REF))?;
        Ok((ep, p_oid))
    });
    let (old_epoch, parent_oid) = match sync_res {
        Ok(v) => v,
        Err(err) => {
            let _ = lock_file.unlock();
            return Err(err);
        }
    };

    let parent_meta = epoch_log::read_epoch_meta(root, &parent_oid)?;
    if parent_meta.epoch != old_epoch {
        let _ = lock_file.unlock();
        anyhow::bail!(
            "control plane ref `{}` is at epoch {}, local MLS state is at epoch {} (run `mlsgit sync`)",
            EPOCH_REF,
            parent_meta.epoch,
            old_epoch
        );
    }

    // Declare `guard` BEFORE opening `provider` so Rust's drop order ALWAYS closes SQLite
    // BEFORE `EpochTx::drop` restores `mls.sqlite.bak` on any early `?` error!
    let guard = EpochTx::begin(root, &paths, &parent_oid)?;
    let mut identity = LocalIdentity::read(&paths.identity_toml())?;
    let (new_oid, new_epoch, new_secret, own_pk, new_public_key, extra) = {
        let provider = SqliteProvider::open(&paths.mls_sqlite(), &storage_key)?;
        let mut group = mls::load_group(&provider, &group_id)?;
        let keys = mls::load_signing_keys(&provider, &identity.public_key_bytes()?)?;
        let old_secret = mls::export_epoch_secret(&provider, &group)?;
        let prev_auth = mls::tree_hash(&group);
        // Self-healing backward key ladder: detect any earlier epochs unreachable on `refs/mlsgit/epoch`
        // (e.g. from a rogue member's poisoned `prev_key.enc`) and pack commitment-verified repair
        // entries from our local `epoch_secrets.enc` journal into the new epoch's `prev_key.enc`!
        let repairs = epoch_log::collect_ladder_repairs(
            root,
            &paths,
            &storage_key,
            &parent_oid,
            old_epoch,
            &old_secret,
            &group_id,
            genesis,
        );

        let mut_out = mutate(&provider, &mut group, &keys, &paths, &group_id)?;
        let new_epoch = mut_out.new_epoch;
        let new_secret = mls::export_epoch_secret(&provider, &group)?;
        let new_auth = mls::tree_hash(&group);
        let new_roster = snapshot_roster(&group)?;
        let mut wrap_entries: Vec<(u64, &[u8])> = Vec::with_capacity(1 + repairs.len());
        wrap_entries.push((old_epoch, &old_secret));
        for (ep, sec) in &repairs {
            wrap_entries.push((*ep, sec.as_slice()));
        }
        let prev_key_enc = wrap_prev_epoch_secrets(
            &group_id,
            new_epoch,
            &prev_auth,
            &new_secret,
            &wrap_entries,
        )?;
        let welcome_pair = mut_out
            .welcomed_member_id
            .as_deref()
            .zip(mut_out.welcome_mls.as_deref());
        let checkpoints = integrity::snapshot_verified_checkpoints(root, Some(&parent_oid), &group_id);
        let new_oid = epoch_log::build_and_write_epoch_commit(
            root,
            Some(&parent_oid),
            &group_id,
            new_epoch,
            &prev_auth,
            &new_auth,
            &new_secret,
            &identity.member_id,
            &keys,
            new_roster,
            checkpoints,
            Some(&mut_out.commit_mls),
            welcome_pair,
            Some(&prev_key_enc),
        )?;
        // Explicitly flush & check errors on the encrypted MLSE3 store BEFORE pushing the new epoch
        // (never rely on `Drop`, which cannot propagate disk-full / rename errors!).
        provider.flush()?;
        (new_oid, new_epoch, new_secret, keys.to_public_vec(), mut_out.new_public_key, mut_out.extra)
    }; // `provider` & `group` cleanly closed here BEFORE push or rollback!

    if has_origin(root) {
        if let Err(e) = git::git_run(
            root,
            &["push", "origin", &format!("{}:{}", EPOCH_REF, EPOCH_REF)],
        ) {
            // Pass-5 Bug #1 fix: fetch remote `refs/mlsgit/epoch` to distinguish true CAS rejection
            // from lost ACK (even if another member already pushed a child commit on top of `new_oid`!).
            // Use the raw underlying URL (stripped of `mlsgit::`) because we ALREADY hold `sync.lock`
            // here — invoking `git-remote-mlsgit` while holding `sync.lock` would self-deadlock!
            let remote_check_ref = "refs/mlsgit/tmp-push-check";
            let raw_origin = git::git_run(root, &["config", "--get", "remote.origin.url"])
                .ok()
                .map(|u| u.trim().strip_prefix("mlsgit::").unwrap_or(u.trim()).to_string())
                .filter(|u| !u.is_empty())
                .unwrap_or_else(|| "origin".to_string());
            let fetch_ok = git::git_run(
                root,
                &[
                    "fetch",
                    "--no-write-fetch-head",
                    "--no-tags",
                    "--quiet",
                    &raw_origin,
                    &format!("+{}:{}", EPOCH_REF, remote_check_ref),
                ],
            )
            .is_ok();
            if !fetch_ok {
                // Network error: outcome on remote is unknown — keep local state AND keep `.bak` files
                // (`epoch.parent.bak` + `mls.sqlite.bak`) so the next online `sync` / `advance_epoch`
                // cleanly commits if our push landed OR rolls back if a peer's sibling commit won!
                guard.disarm_keep_backups();
                let _ = lock_file.unlock();
                anyhow::bail!(
                    "push to origin {} failed and remote state could not be verified ({}); kept local state and rollback backup — run `mlsgit sync` once online",
                    EPOCH_REF,
                    e
                );
            }
            let accepted_on_remote = git::git_run(
                root,
                &["merge-base", "--is-ancestor", &new_oid, remote_check_ref],
            )
            .is_ok();
            let _ = git::git_run(root, &["update-ref", "-d", remote_check_ref]);
            if !accepted_on_remote {
                // OwnPrivateMessage anti-bricking defense: UNCONDITIONALLY stash our post-commit DB
                // as `mls.sqlite.pending.<ep>.<new_oid>` BEFORE rolling back (even if a hostile server
                // served a forged divergent ref on `tmp-push-check`!). If stashing fails, keep backups
                // rather than destroying the only copy of our post-commit HPKE leaf private key!
                if let Err(stash_err) = epoch_log::save_pending_own_commit_db(
                    &paths,
                    new_epoch,
                    &new_oid,
                    new_public_key.as_deref(),
                ) {
                    guard.disarm_keep_backups();
                    let _ = lock_file.unlock();
                    anyhow::bail!(
                        "push to origin {} failed ({}) and pending DB snapshot could not be saved ({}); kept rollback backup — run `mlsgit sync`",
                        EPOCH_REF,
                        e,
                        stash_err
                    );
                }
                guard.rollback();
                let _ = lock_file.unlock();
                anyhow::bail!(
                    "push to origin {} rejected (concurrent update?): {}\nRolled back local state; run `mlsgit sync` and retry.",
                    EPOCH_REF,
                    e
                );
            }
        }
        if let Some(cur_oid) = epoch_log::resolve_ref(root, EPOCH_REF) {
            let _ = git::git_run(root, &["update-ref", epoch_log::REMOTE_EPOCH_REF, &cur_oid]);
        }
    }

    // Remote accepted `new_oid` — commit the rollback guard FIRST so a local `identity.toml` write
    // error can NEVER roll back an already-published epoch (open_group_state reconciles `public_key`
    // from OpenMLS's `own_leaf()` automatically if `identity.toml` write fails!).
    guard.commit();
    let mut additions = std::collections::BTreeMap::new();
    additions.insert(new_epoch, new_secret.clone());
    let _ = epoch_log::persist_epoch_secrets_journal(&paths, &storage_key, &additions);
    if let Some(new_pk) = new_public_key {
        identity.public_key = B64.encode(&new_pk);
        identity.write(&paths.identity_toml())?;
    }
    let _ = lock_file.unlock();

    Ok((new_epoch, new_secret, own_pk, extra))
}
