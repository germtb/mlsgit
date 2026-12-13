pub mod group;
pub mod hooks;
pub mod integrity;
pub mod session;

use std::path::Path;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use openmls::prelude::MlsGroup;
use openmls_basic_credential::SignatureKeyPair;

use crate::archive::{wrap_prev_epoch_secret, ArchivedMember, EpochKeyArchive};
use crate::config::{LocalIdentity, RepoConfig};
use crate::epoch_log::{self, EPOCH_REF};
use crate::filter;
use crate::git;
use crate::mls::{self, SqliteProvider};
use crate::paths::MlsGitPaths;

/// True if the repo has a configured `origin` remote.
pub(crate) fn has_origin(root: &Path) -> bool {
    git::git_run(root, &["remote", "get-url", "origin"]).is_ok()
}

pub(crate) struct GroupState {
    pub paths: MlsGitPaths,
    pub config: RepoConfig,
    pub identity: LocalIdentity,
    pub provider: SqliteProvider,
    pub group: MlsGroup,
}

/// Open repo config, local identity, OS Keychain storage key, SQLite provider, and OpenMLS group.
pub(crate) fn open_group_state(root: &Path) -> anyhow::Result<GroupState> {
    let paths = MlsGitPaths::new(root);
    let config = RepoConfig::read(&paths.config_toml())?;
    let group_id = config.group_id_bytes()?;
    let mut identity = LocalIdentity::read(&paths.identity_toml())?;
    if identity.group_id != config.group_id {
        anyhow::bail!("local identity group_id does not match .mlsgit/config.toml");
    }
    let storage_key = crate::keychain::resolve_storage_key(&identity)?;
    let provider = SqliteProvider::open(&paths.mls_sqlite(), &storage_key)?;
    let group = mls::load_group(&provider, &group_id)?;
    // Crash-atomic self-heal (Bug #6): if a crash occurred between SQLite commit and `identity.toml`
    // update during `mlsgit update`, reconcile `identity.public_key` from OpenMLS's own leaf!
    if let Some(leaf) = group.own_leaf() {
        let leaf_pk_b64 = B64.encode(leaf.signature_key().as_slice());
        if identity.public_key != leaf_pk_b64 {
            identity.public_key = leaf_pk_b64;
            let _ = identity.write(&paths.identity_toml());
        }
    }
    Ok(GroupState {
        paths,
        config,
        identity,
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
    reencrypt_all: bool,
    mutate: F,
) -> anyhow::Result<(u64, Vec<u8>, Vec<u8>, usize, T)>
where
    F: FnOnce(
        &SqliteProvider,
        &mut MlsGroup,
        &SignatureKeyPair,
        &MlsGitPaths,
        &[u8],
    ) -> anyhow::Result<EpochMutation<T>>,
{
    let paths = MlsGitPaths::new(root);
    let config = RepoConfig::read(&paths.config_toml())?;
    let group_id = config.group_id_bytes()?;
    let identity = LocalIdentity::read(&paths.identity_toml())?;
    let genesis = identity.verify_against_config(&config)?;
    let storage_key = crate::keychain::resolve_storage_key(&identity)?;

    // Fetch only `refs/mlsgit/collab/*` (NOT untrusted remote `refs/heads/*` branches, preventing §2A
    // untrusted branch harvesting, and NOT `refs/mlsgit/epoch`, preserving strict CAS rollback!).
    if has_origin(root) {
        // Best-effort refresh of remote branches + collab refs (NOT `refs/mlsgit/epoch`, which is
        // checked explicitly via CAS!) before snapshotting checkpoints so stale local `main` or
        // peer/multi-device feature branches are included in `EpochMeta.checkpoints`.
        let _ = git::git_run(
            root,
            &["fetch", "--quiet", "origin", "refs/heads/*:refs/remotes/origin/*"],
        );
        let _ = git::git_run(
            root,
            &["fetch", "origin", "refs/mlsgit/collab/*:refs/remotes/origin/mlsgit/collab/*"],
        );
    }

    // Hold `sync.lock` across BOTH sync and epoch mutation (closes concurrent filter.process lock gap!).
    let lock_file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(paths.sync_lock())?;
    lock_file.lock()?;
    // Bug #3 fix: run crash recovery ONLY while holding exclusive `sync.lock`!
    epoch_log::recover_crashed_epoch_backup(&paths, &storage_key, &group_id, genesis);

    let (old_epoch, parent_oid) = {
        let sync_bak = paths.state_dir().join("mls.sqlite.sync.bak");
        epoch_log::atomic_copy_0600(&paths.mls_sqlite(), &sync_bak)?;
        let provider = SqliteProvider::open(&paths.mls_sqlite(), &storage_key)?;
        let mut group = mls::load_group(&provider, &group_id)?;
        if let Err(err) = epoch_log::sync_and_resolve_archive(
            root,
            &paths,
            &storage_key,
            &provider,
            &mut group,
            &group_id,
            genesis,
        ) {
            drop(group);
            drop(provider);
            let _ = epoch_log::atomic_copy_0600(&sync_bak, &paths.mls_sqlite());
            let _ = std::fs::remove_file(&sync_bak);
            let _ = lock_file.unlock();
            return Err(err);
        }
        let _ = std::fs::remove_file(&sync_bak);
        let ep = group.epoch().as_u64();
        let p_oid = epoch_log::resolve_ref(root, EPOCH_REF)
            .or_else(|| epoch_log::resolve_ref(root, epoch_log::REMOTE_EPOCH_REF))
            .ok_or_else(|| anyhow::anyhow!("missing control plane ref `{}`", EPOCH_REF))?;
        (ep, p_oid)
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
    // BEFORE `EpochRollbackGuard::drop` restores `mls.sqlite.bak` on any early `?` error!
    let guard = EpochRollbackGuard::begin(root, &paths, &parent_oid)?;
    let mut identity = LocalIdentity::read(&paths.identity_toml())?;
    let (new_oid, new_epoch, new_secret, own_pk, new_public_key, extra) = {
        let provider = SqliteProvider::open(&paths.mls_sqlite(), &storage_key)?;
        let mut group = mls::load_group(&provider, &group_id)?;
        let keys = mls::load_signing_keys(&provider, &identity.public_key_bytes()?)?;
        let old_secret = mls::export_epoch_secret(&provider, &group)?;
        let prev_auth = mls::tree_hash(&group);

        let mut_out = mutate(&provider, &mut group, &keys, &paths, &group_id)?;
        let new_epoch = mut_out.new_epoch;
        let new_secret = mls::export_epoch_secret(&provider, &group)?;
        let new_auth = mls::tree_hash(&group);
        let new_roster = snapshot_roster(&group)?;
        let prev_key_enc = wrap_prev_epoch_secret(
            &group_id,
            new_epoch,
            &prev_auth,
            &new_secret,
            &old_secret,
        )?;
        let heal_keys_enc = epoch_log::build_heal_keys_if_needed(
            root,
            &paths,
            &storage_key,
            &group_id,
            genesis,
            old_epoch,
            &old_secret,
            new_epoch,
            &new_secret,
        )?;
        let welcome_pair = mut_out
            .welcomed_member_id
            .as_deref()
            .zip(mut_out.welcome_mls.as_deref());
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
            Some(&mut_out.commit_mls),
            welcome_pair,
            Some(&prev_key_enc),
            heal_keys_enc.as_deref(),
        )?;
        (new_oid, new_epoch, new_secret, keys.to_public_vec(), mut_out.new_public_key, mut_out.extra)
    }; // `provider` & `group` cleanly closed here BEFORE push or rollback!

    if has_origin(root) {
        if let Err(e) = git::git_run(
            root,
            &["push", "origin", &format!("{}:{}", EPOCH_REF, EPOCH_REF)],
        ) {
            // Pass-5 Bug #1 fix: fetch remote `refs/mlsgit/epoch` to distinguish true CAS rejection
            // from lost ACK (even if another member already pushed a child commit on top of `new_oid`!).
            let remote_check_ref = "refs/mlsgit/tmp-push-check";
            let fetch_ok = git::git_run(
                root,
                &["fetch", "--quiet", "origin", &format!("+{}:{}", EPOCH_REF, remote_check_ref)],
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
    if let Some(new_pk) = new_public_key {
        identity.public_key = B64.encode(&new_pk);
        identity.write(&paths.identity_toml())?;
    }
    epoch_log::save_local_secret(&paths, &storage_key, &group_id, new_epoch, &new_secret);
    filter::cache_invalidate_all(&paths)?;
    let _ = lock_file.unlock();

    let mut reencrypted_count = 0usize;
    if reencrypt_all {
        for f in git::ls_content_files(root)? {
            let disk = root.join(&f);
            if disk.is_file() {
                let pt = std::fs::read(&disk)?;
                let ct = crate::delta::encrypt_full(&pt, &new_secret, &group_id, &f, new_epoch)?;
                let oid = git::hash_object_write(root, ct.as_bytes())?;
                let mode = git::index_file_mode(root, &f)?;
                git::git_run(
                    root,
                    &["update-index", "--cacheinfo", &format!("{},{},{}", mode, oid, f)],
                )?;
                filter::cache_put(&paths, &f, &pt, &ct, &new_secret, &group_id, new_epoch)?;
                reencrypted_count += 1;
            }
        }
        if reencrypted_count > 0 && git::git_run(root, &["diff", "--cached", "--quiet"]).is_err() {
            let msg = format!("mlsgit: re-encrypt tracked files under epoch {}", new_epoch);
            git::git_run(root, &["commit", "-m", &msg])?;
            if has_origin(root) {
                if let Ok(branch) = git::get_current_branch(root) {
                    if let Err(e) = git::git_run(root, &["push", "origin", &branch]) {
                        eprintln!(
                            "mlsgit warning: re-encryption commit created locally on '{}', but push to origin failed (protected branch?): {}",
                            branch, e
                        );
                    }
                }
            }
        }
    }

    Ok((new_epoch, new_secret, own_pk, reencrypted_count, extra))
}

struct EpochRollbackGuard {
    root: std::path::PathBuf,
    db_path: std::path::PathBuf,
    bak_path: std::path::PathBuf,
    id_path: std::path::PathBuf,
    id_bak_path: std::path::PathBuf,
    oid_bak_path: std::path::PathBuf,
    old_epoch_oid: String,
    committed: bool,
}

impl EpochRollbackGuard {
    fn begin(root: &Path, paths: &MlsGitPaths, old_epoch_oid: &str) -> anyhow::Result<Self> {
        let db_path = paths.mls_sqlite();
        let bak_path = paths.state_dir().join("mls.sqlite.bak");
        let id_path = paths.identity_toml();
        let id_bak_path = paths.state_dir().join("identity.toml.bak");
        let oid_bak_path = paths.state_dir().join("epoch.parent.bak");
        // Pass-8 Bug #2 fix: NEVER overwrite a preserved recovery backup from an unresolved push!
        if bak_path.exists() {
            anyhow::bail!(
                "a previous epoch push outcome is still unresolved (recovery backup exists); run `mlsgit sync` once online before advancing another epoch"
            );
        }
        epoch_log::atomic_copy_0600(&db_path, &bak_path)?;
        epoch_log::atomic_copy_0600(&id_path, &id_bak_path)?;
        std::fs::write(&oid_bak_path, old_epoch_oid)?;
        Ok(Self {
            root: root.to_path_buf(),
            db_path,
            bak_path,
            id_path,
            id_bak_path,
            oid_bak_path,
            old_epoch_oid: old_epoch_oid.to_string(),
            committed: false,
        })
    }

    fn commit(mut self) {
        self.committed = true;
        // Overwrite `mls.sqlite.bak` with zeros before unlinking (complements PRAGMA secure_delete = ON).
        if let Ok(meta) = std::fs::metadata(&self.bak_path) {
            let _ = std::fs::write(&self.bak_path, vec![0u8; meta.len() as usize]);
        }
        let _ = std::fs::remove_file(&self.bak_path);
        let _ = std::fs::remove_file(&self.id_bak_path);
        let _ = std::fs::remove_file(&self.oid_bak_path);
    }

    /// Disarm Drop rollback while preserving `.bak` files for deferred resolution once back online.
    fn disarm_keep_backups(mut self) {
        self.committed = true;
    }

    fn rollback(mut self) {
        self.committed = true;
        let _ = epoch_log::atomic_copy_0600(&self.bak_path, &self.db_path);
        let _ = std::fs::remove_file(&self.bak_path);
        let _ = epoch_log::atomic_copy_0600(&self.id_bak_path, &self.id_path);
        let _ = std::fs::remove_file(&self.id_bak_path);
        let _ = std::fs::remove_file(&self.oid_bak_path);
        let _ = git::git_run(&self.root, &["update-ref", EPOCH_REF, &self.old_epoch_oid]);
    }
}

impl Drop for EpochRollbackGuard {
    fn drop(&mut self) {
        if !self.committed {
            let _ = epoch_log::atomic_copy_0600(&self.bak_path, &self.db_path);
            let _ = std::fs::remove_file(&self.bak_path);
            let _ = epoch_log::atomic_copy_0600(&self.id_bak_path, &self.id_path);
            let _ = std::fs::remove_file(&self.id_bak_path);
            let _ = std::fs::remove_file(&self.oid_bak_path);
            let _ = git::git_run(&self.root, &["update-ref", EPOCH_REF, &self.old_epoch_oid]);
        }
    }
}
