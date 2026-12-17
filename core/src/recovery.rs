//! Crash-, SIGKILL-, and network-partition-atomic recovery for `mls.sqlite` & `refs/mlsgit/epoch`.
//!
//! Isolates all `.bak` / `epoch.owner.bak` / `mls.sqlite.pending.<ep>.<oid>` reconciliation and
//! `sync.lock`-guarded `sync_locked` logic outside the linear `epoch_log` control-plane module.

use std::fs::OpenOptions;
use std::path::Path;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use openmls::prelude::MlsGroup;

use crate::config::LocalIdentity;
use crate::epoch_log::{
    local_archive, latest_epoch_ref, resolve_ref, sync_and_resolve_archive, verify_epoch_chain,
    EPOCH_REF, REMOTE_EPOCH_REF,
};
use crate::git;
use crate::keychain::StorageKey;
use crate::mls::{self, SqliteProvider};
use crate::paths::MlsGitPaths;
use mlsgit_tcb::archive::EpochKeyArchive;

/// Crash- and network-partition-atomic recovery (caller MUST hold `sync.lock`):
/// If `mls.sqlite.bak` remains from an interrupted or indeterminate `advance_epoch` push,
/// reconcile against `refs/mlsgit/observed-epoch` (if remote diverged without our local commit,
/// or if local SQLite is ahead of `refs/mlsgit/epoch`, cleanly restore the pre-advance backup + parent ref;
/// if remote already contains our local commit, simply clean up the `.bak` files!).
pub(crate) fn recover_crashed_epoch_backup(
    paths: &MlsGitPaths,
    storage_key: &StorageKey,
    group_id: &[u8],
    genesis: Option<&str>,
) {
    recover_crashed_epoch_backup_inner(paths, storage_key, group_id, genesis, false);
}

/// Online variant called by `mlsgit sync` right after a fresh `git fetch` succeeded: if `remote_oid`
/// is STILL strictly behind `local_oid`, our indeterminate push NEVER reached `origin`, so roll back
/// cleanly to break the liveness deadlock!
pub(crate) fn recover_crashed_epoch_backup_online(
    paths: &MlsGitPaths,
    storage_key: &StorageKey,
    group_id: &[u8],
    genesis: Option<&str>,
) {
    let Ok(lock_file) = OpenOptions::new().create(true).read(true).write(true).open(paths.sync_lock()) else {
        return;
    };
    if lock_file.lock().is_ok() {
        recover_crashed_epoch_backup_inner(paths, storage_key, group_id, genesis, true);
        let _ = lock_file.unlock();
    }
}

struct Accepted<'a> {
    paths: &'a MlsGitPaths,
    storage_key: &'a StorageKey,
    group: MlsGroup,
    provider: SqliteProvider,
    marker: &'a Path,
}

impl crate::protocol::Finalize<anyhow::Error> for Accepted<'_> {
    fn identity(&mut self) -> anyhow::Result<()> {
        let leaf = self
            .group
            .own_leaf()
            .ok_or_else(|| anyhow::anyhow!("no local MLS leaf"))?;
        let path = self.paths.identity_toml();
        let mut id = LocalIdentity::read(&path)?;
        let key = B64.encode(leaf.signature_key().as_slice());
        if id.public_key != key {
            id.public_key = key;
            id.write(&path)?;
        }
        Ok(())
    }

    fn journal(&mut self) -> anyhow::Result<()> {
        let secret = mls::export_epoch_secret(&self.provider, &self.group)?;
        let additions = std::collections::BTreeMap::from([(self.group.epoch().as_u64(), secret)]);
        crate::epoch_log::persist_epoch_secrets_journal(self.paths, self.storage_key, &additions)
    }

    fn sync(&mut self) -> anyhow::Result<()> {
        // A previous crash may have left visible but not yet durable renames.
        crate::paths::sync_parent(&self.paths.identity_toml())
    }

    fn clear(&mut self) -> anyhow::Result<()> {
        crate::paths::remove_durable(self.marker)
    }
}

fn finalize_from_db(
    paths: &MlsGitPaths,
    storage_key: &StorageKey,
    group_id: &[u8],
    marker: &Path,
) -> anyhow::Result<()> {
    let provider = SqliteProvider::open_readonly_memory(&paths.mls_sqlite(), storage_key)?;
    let group = mls::load_group(&provider, group_id)?;
    crate::protocol::finalize(&mut Accepted {
        paths,
        storage_key,
        group,
        provider,
        marker,
    })
}

/// Atomically copy `src` to `dst` with `0600` permissions via temp-file + `sync_all` + `rename`
/// so a mid-copy crash can NEVER leave a partial `.bak` or corrupt `mls.sqlite` on disk.
pub(crate) fn atomic_copy_0600(src: &Path, dst: &Path) -> anyhow::Result<()> {
    let data = std::fs::read(src)?;
    crate::paths::write_file_0600(dst, &data)
}

fn recover_crashed_epoch_backup_inner(
    paths: &MlsGitPaths,
    storage_key: &StorageKey,
    group_id: &[u8],
    genesis: Option<&str>,
    remote_freshly_fetched: bool,
) {
    let sync_bak = paths.state_dir().join("mls.sqlite.sync.bak");
    if sync_bak.exists() && atomic_copy_0600(&sync_bak, &paths.mls_sqlite()).is_ok() {
        let _ = crate::paths::remove_durable(&sync_bak);
    }
    let join_bak = paths.state_dir().join("mls.sqlite.join.bak");
    if join_bak.exists() {
        let already_joined = SqliteProvider::open(&paths.mls_sqlite(), storage_key)
            .and_then(|p| mls::load_group(&p, group_id))
            .is_ok();
        if !already_joined && atomic_copy_0600(&join_bak, &paths.mls_sqlite()).is_ok() {
            let _ = std::fs::remove_file(&join_bak);
        }
    }

    let bak = paths.state_dir().join("mls.sqlite.bak");
    if !bak.exists() {
        return;
    }
    let id_bak = paths.state_dir().join("identity.toml.bak");
    let oid_bak = paths.state_dir().join("epoch.parent.bak");
    let owner_bak = paths.state_dir().join("epoch.owner.bak");
    // 2D defense: if another *still-existing* local clone/worktree created `mls.sqlite.bak`, NEVER
    // roll back using this clone's potentially stale `refs/mlsgit/epoch`. If that owning worktree
    // was deleted (`!Path::new(owner).exists()`), reconcile safely once `remote_freshly_fetched` by
    // comparing `mls.sqlite`'s live `epoch_authenticator` against the verified remote epoch chain!
    let Ok(owner) = std::fs::read_to_string(&owner_bak) else { return };
    if owner.is_empty() { return; }
    let this_git_dir = std::fs::canonicalize(paths.git_dir())
        .unwrap_or_else(|_| paths.git_dir().to_path_buf())
        .to_string_lossy()
        .into_owned();
    if owner != this_git_dir {
        if Path::new(&owner).try_exists().unwrap_or(true) {
            return;
        }
        if !remote_freshly_fetched {
            return;
        }
        // Owning checkout was deleted: check online whether remote accepted `mls.sqlite`'s epoch.
        let Some(accepted_on_remote) = resolve_ref(&paths.root, REMOTE_EPOCH_REF)
            .and_then(|r_oid| verify_epoch_chain(&paths.root, &r_oid, group_id, genesis).ok())
            .and_then(|chain| {
                let p = SqliteProvider::open_readonly_memory(&paths.mls_sqlite(), storage_key).ok()?;
                let g = mls::load_group(&p, group_id).ok()?;
                let ep = g.epoch().as_u64() as usize;
                let auth = mls::tree_hash(&g);
                Some(chain.get(ep).is_some_and(|(_, m)| m.epoch_authenticator == auth))
            }) else { return };
        if accepted_on_remote {
            if finalize_from_db(paths, storage_key, group_id, &bak).is_err() {
                return;
            }
        } else {
            if atomic_copy_0600(&bak, &paths.mls_sqlite()).is_err() {
                return;
            }
            if atomic_copy_0600(&id_bak, &paths.identity_toml()).is_err() {
                return;
            }
            if crate::paths::remove_durable(&bak).is_err() {
                return;
            }
        }
        let _ = std::fs::remove_file(&id_bak);
        let _ = std::fs::remove_file(&oid_bak);
        let _ = std::fs::remove_file(&owner_bak);
        return;
    }

    let local_oid = resolve_ref(&paths.root, EPOCH_REF);
    let remote_oid = resolve_ref(&paths.root, REMOTE_EPOCH_REF);
    let Some(local_ref_epoch) = local_oid
        .as_deref()
        .and_then(|o| crate::epoch_log::read_epoch_meta(&paths.root, o).ok())
        .map(|m| m.epoch) else { return };
    // Compare `mls.sqlite`'s epoch strictly against `local_ref_epoch` (`EPOCH_REF`), NOT `REMOTE_EPOCH_REF`:
    // if `SIGKILL` struck mid-advance (DB at E+1, `EPOCH_REF` still E) while a peer simultaneously pushed
    // a competing sibling `PeerE1` (epoch E+1) to `REMOTE_EPOCH_REF`, `db_ahead` MUST still be `true`!
    let Ok(db_ahead) = SqliteProvider::open_readonly_memory(&paths.mls_sqlite(), storage_key)
        .and_then(|p| mls::load_group(&p, group_id))
        .map(|g| g.epoch().as_u64() > local_ref_epoch) else { return };
    let decision = match (local_oid.as_deref(), remote_oid.as_deref()) {
        (Some(l), Some(r)) if l != r => {
            let local_in_remote =
                git::git_run(&paths.root, &["merge-base", "--is-ancestor", l, r]).is_ok();
            let remote_in_local =
                git::git_run(&paths.root, &["merge-base", "--is-ancestor", r, l]).is_ok();
            let remote_authentic = if !local_in_remote && !remote_in_local {
                verify_epoch_chain(&paths.root, r, group_id, genesis).is_ok()
            } else {
                false
            };
            crate::policy::decide_recovery_action(
                db_ahead,
                true,
                local_in_remote,
                remote_in_local,
                remote_authentic,
                remote_freshly_fetched,
            )
        }
        (Some(_), None) => crate::policy::decide_recovery_action(
            db_ahead,
            true,
            false,
            true,
            false,
            remote_freshly_fetched,
        ),
        _ => crate::policy::decide_recovery_action(
            db_ahead,
            false,
            false,
            false,
            false,
            remote_freshly_fetched,
        ),
    };

    match decision {
        crate::policy::RecoveryDecision::RollbackAndClear => {
            let Ok(old) = std::fs::read_to_string(&oid_bak) else { return };
            if !mlsgit_tcb::seal::is_valid_git_oid_bytes(old.as_bytes())
                || atomic_copy_0600(&bak, &paths.mls_sqlite()).is_err()
                || atomic_copy_0600(&id_bak, &paths.identity_toml()).is_err()
                || git::git_run(&paths.root, &["update-ref", EPOCH_REF, &old]).is_err()
                || crate::paths::remove_durable(&bak).is_err()
            {
                return;
            }
        }
        crate::policy::RecoveryDecision::KeepIndeterminate => {
            return;
        }
        crate::policy::RecoveryDecision::CommitAndClear => {
            // Lost-ACK after `mlsgit update`: server accepted the rotated leaf key, so reconcile
            // `identity.toml` from `mls.sqlite`'s live `own_leaf()` before clearing `.bak`!
            if finalize_from_db(paths, storage_key, group_id, &bak).is_err() {
                return;
            }
        }
    }
    let _ = std::fs::remove_file(&id_bak);
    let _ = std::fs::remove_file(&oid_bak);
    let _ = std::fs::remove_file(&owner_bak);
}

/// Single unified transaction guard for epoch-advancing mutations (`mls.sqlite.bak` +
/// `identity.toml.bak` + `epoch.parent.bak` + `epoch.owner.bak`). Paired with `recover_crashed_epoch_backup_inner`.
pub(crate) struct EpochTx {
    root: std::path::PathBuf,
    db_path: std::path::PathBuf,
    bak_path: std::path::PathBuf,
    id_path: std::path::PathBuf,
    id_bak_path: std::path::PathBuf,
    oid_bak_path: std::path::PathBuf,
    owner_bak_path: std::path::PathBuf,
    old_epoch_oid: String,
    committed: bool,
}

impl EpochTx {
    pub fn begin(root: &Path, paths: &MlsGitPaths, old_epoch_oid: &str) -> anyhow::Result<Self> {
        let db_path = paths.mls_sqlite();
        let bak_path = paths.state_dir().join("mls.sqlite.bak");
        let id_path = paths.identity_toml();
        let id_bak_path = paths.state_dir().join("identity.toml.bak");
        let oid_bak_path = paths.state_dir().join("epoch.parent.bak");
        let owner_bak_path = paths.state_dir().join("epoch.owner.bak");
        if bak_path.exists() {
            anyhow::bail!(
                "a previous epoch push outcome is still unresolved (recovery backup exists); run `mlsgit sync` once online before advancing another epoch"
            );
        }
        let owner_git_dir = std::fs::canonicalize(paths.git_dir())
            .unwrap_or_else(|_| paths.git_dir().to_path_buf())
            .to_string_lossy()
            .into_owned();
        atomic_copy_0600(&id_path, &id_bak_path)?;
        crate::paths::write_file_0600(&oid_bak_path, old_epoch_oid.as_bytes())?;
        crate::paths::write_file_0600(&owner_bak_path, owner_git_dir.as_bytes())?;
        // The primary backup is the transaction marker. Publish it last and unlink it first.
        atomic_copy_0600(&db_path, &bak_path)?;
        Ok(Self {
            root: root.to_path_buf(),
            db_path,
            bak_path,
            id_path,
            id_bak_path,
            oid_bak_path,
            owner_bak_path,
            old_epoch_oid: old_epoch_oid.to_string(),
            committed: false,
        })
    }

    pub fn commit(mut self, paths: &MlsGitPaths, sk: &StorageKey, gid: &[u8]) -> anyhow::Result<()> {
        // Disarm rollback on acceptance, but retain the recovery marker until finalization succeeds.
        self.committed = true;
        finalize_from_db(paths, sk, gid, &self.bak_path)?;
        let _ = std::fs::remove_file(&self.id_bak_path);
        let _ = std::fs::remove_file(&self.oid_bak_path);
        let _ = std::fs::remove_file(&self.owner_bak_path);
        Ok(())
    }

    pub fn disarm_keep_backups(mut self) {
        self.committed = true;
    }

    fn restore(&mut self) -> anyhow::Result<()> {
        // Never retry from Drop after an explicit failure; leave the marker for sync.
        self.committed = true;
        atomic_copy_0600(&self.bak_path, &self.db_path)?;
        atomic_copy_0600(&self.id_bak_path, &self.id_path)?;
        git::git_run(&self.root, &["update-ref", EPOCH_REF, &self.old_epoch_oid])?;
        crate::paths::remove_durable(&self.bak_path)?;
        let _ = std::fs::remove_file(&self.id_bak_path);
        let _ = std::fs::remove_file(&self.oid_bak_path);
        let _ = std::fs::remove_file(&self.owner_bak_path);
        Ok(())
    }

    pub fn rollback(mut self) -> anyhow::Result<()> {
        self.restore()
    }
}

impl Drop for EpochTx {
    fn drop(&mut self) {
        if !self.committed {
            if let Err(err) = self.restore() {
                eprintln!("mlsgit: local rollback failed: {err}; run `mlsgit sync` before retrying");
            }
        }
    }
}

/// Run a closure against `mls.sqlite` under a crash-safe `mls.sqlite.sync.bak` snapshot.
pub(crate) fn with_sync_backup<T>(
    paths: &MlsGitPaths,
    f: impl FnOnce() -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let sync_bak = paths.state_dir().join("mls.sqlite.sync.bak");
    anyhow::ensure!(
        !sync_bak.try_exists()?,
        "cannot replace unresolved sync backup"
    );
    atomic_copy_0600(&paths.mls_sqlite(), &sync_bak)?;
    match f() {
        Ok(val) => {
            crate::paths::remove_durable(&sync_bak)?;
            Ok(val)
        }
        Err(err) => {
            if atomic_copy_0600(&sync_bak, &paths.mls_sqlite()).is_ok() {
                let _ = crate::paths::remove_durable(&sync_bak);
            }
            Err(err)
        }
    }
}

fn pending_snapshot_key(root: &Path, commit_oid: &str) -> anyhow::Result<String> {
    use sha2::{Digest, Sha256};
    let commit = git::show_rev_blob(root, commit_oid, "commit.mls")?;
    Ok(crate::aead::hex_encode(&Sha256::digest(commit)))
}

/// Persist the sender DB before transport, even if the server publishes only after rollback.
pub(crate) fn save_pending_own_commit_db(
    paths: &MlsGitPaths,
    epoch: u64,
    commit_oid: &str,
) -> anyhow::Result<()> {
    let key = pending_snapshot_key(&paths.root, commit_oid)?;
    let pending_db = paths
        .state_dir()
        .join(format!("mls.sqlite.pending.{}.{}", epoch, key));
    atomic_copy_0600(&paths.mls_sqlite(), &pending_db)
}

pub(crate) fn has_pending(paths: &MlsGitPaths) -> anyhow::Result<bool> {
    for entry in std::fs::read_dir(paths.state_dir())? {
        if entry?
            .file_name()
            .to_string_lossy()
            .starts_with("mls.sqlite.pending.")
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// If the verified `refs/mlsgit/epoch` chain contains a stashed `mls.sqlite.pending.<epoch>.<key>`
/// for our next epoch (`cur + 1`), restore that exact post-commit DB snapshot so our own delayed
/// commit never triggers OpenMLS `OwnPrivateMessage` bricking.
pub(crate) fn try_restore_pending_own_commit_db(
    paths: &MlsGitPaths,
    storage_key: &StorageKey,
    group_id: &[u8],
    genesis: Option<&str>,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        !paths.state_dir().join("mls.sqlite.bak").try_exists()?,
        "unresolved mls.sqlite.bak; sync the owning checkout first"
    );
    anyhow::ensure!(
        !paths.state_dir().join("mls.sqlite.sync.bak").try_exists()?,
        "unresolved sync backup"
    );
    if !has_pending(paths)? {
        return Ok(());
    }
    let Some(tip) = latest_epoch_ref(&paths.root) else {
        return Ok(());
    };
    let chain = verify_epoch_chain(&paths.root, &tip, group_id, genesis)?;
    let provider = SqliteProvider::open_readonly_memory(&paths.mls_sqlite(), storage_key)?;
    let cur = mls::load_group(&provider, group_id)?.epoch().as_u64();
    // A crash after installing the sender DB leaves finalization outstanding at cur.
    for ep in [cur, cur + 1] {
        let Some((oid, meta)) = chain.get(ep as usize) else { break };
        if ep == 0 { continue; }
        let key = pending_snapshot_key(&paths.root, oid)?;
        let pending = paths.state_dir().join(format!("mls.sqlite.pending.{ep}.{key}"));
        if pending.try_exists()? {
            let source = if ep > cur { pending.clone() } else { paths.mls_sqlite() };
            let candidate = SqliteProvider::open_readonly_memory(&source, storage_key)?;
            let group = mls::load_group(&candidate, group_id)?;
            let secret = mls::export_epoch_secret(&candidate, &group)?;
            crate::epoch_log::check_live(&group, meta, &secret, group_id)?;
            if ep > cur {
                atomic_copy_0600(&pending, &paths.mls_sqlite())?;
            }
            finalize_from_db(paths, storage_key, group_id, &pending)?;
        }
    }
    Ok(())
}

/// Remove obsolete `mls.sqlite.pending.<ep>.<oid>` snapshots ONLY once local MLS epoch >= `<ep>`
/// (never deletes a still-possible future pending commit while remote is stalled at `<ep - 1>`!).
pub(crate) fn cleanup_pending_own_commit_dbs(paths: &MlsGitPaths, local_epoch: u64) {
    let Ok(entries) = std::fs::read_dir(paths.state_dir()) else { return };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let s = name.to_string_lossy();
        let Some(rest) = s.strip_prefix("mls.sqlite.pending.") else { continue };
        let Some((ep_str, _)) = rest.split_once('.') else { continue };
        let Ok(ep) = ep_str.parse::<u64>() else { continue };
        if ep > local_epoch {
            continue;
        }
        let p = entry.path();
        let _ = std::fs::remove_file(&p);
    }
}

/// Lock-protected, crash-safe sync helper shared by `filter`, `sync`, and `advance_epoch`.
pub(crate) fn sync_locked(
    paths: &MlsGitPaths,
    storage_key: &StorageKey,
    group_id: &[u8],
    genesis: Option<&str>,
    allow_evicted_fallback: bool,
) -> anyhow::Result<(SqliteProvider, MlsGroup, LocalIdentity, EpochKeyArchive)> {
    let lock_file = OpenOptions::new().create(true).read(true).write(true).open(paths.sync_lock())?;
    lock_file.lock()?;
    recover_crashed_epoch_backup(paths, storage_key, group_id, genesis);
    // Read-only verification must not advance shared state while a writer is unresolved.
    if allow_evicted_fallback && (paths.state_dir().join("mls.sqlite.bak").try_exists()?
        || LocalIdentity::read(&paths.identity_toml())?.evicted_at_epoch.is_some())
    {
        let provider = SqliteProvider::open_readonly_memory(&paths.mls_sqlite(), storage_key)?;
        let group = mls::load_group(&provider, group_id)?;
        let identity = LocalIdentity::read(&paths.identity_toml())?;
        let archive = local_archive(paths, storage_key, &provider, &group, group_id, genesis)?;
        return Ok((provider, group, identity, archive));
    }
    try_restore_pending_own_commit_db(paths, storage_key, group_id, genesis)?;

    let mut identity = LocalIdentity::read(&paths.identity_toml())?;
    let sync_bak = paths.state_dir().join("mls.sqlite.sync.bak");
    atomic_copy_0600(&paths.mls_sqlite(), &sync_bak)?;
    let provider = SqliteProvider::open(&paths.mls_sqlite(), storage_key)?;
    let mut group = mls::load_group(&provider, group_id)?;

    match sync_and_resolve_archive(&paths.root, paths, storage_key, &provider, &mut group, group_id, genesis) {
        Ok(resolved) => {
            crate::paths::remove_durable(&sync_bak)?;
            cleanup_pending_own_commit_dbs(paths, group.epoch().as_u64());
            let _ = lock_file.unlock();
            Ok((provider, group, identity, resolved.archive))
        }
        Err(err) => {
            if let Some(ev) = err.downcast_ref::<mls::EvictedError>() {
                // Keep the last authorized epoch even if catch-up ended in eviction.
                provider.flush()?;
                crate::paths::remove_durable(&sync_bak)?;
                identity.evicted_at_epoch = Some(ev.0);
                identity.write(&paths.identity_toml())?;
                if allow_evicted_fallback {
                    group = mls::load_group(&provider, group_id)?;
                    let archive = local_archive(paths, storage_key, &provider, &group, group_id, genesis)?;
                    let _ = lock_file.unlock();
                    return Ok((provider, group, identity, archive));
                }
            } else {
                drop(group);
                drop(provider);
                if atomic_copy_0600(&sync_bak, &paths.mls_sqlite()).is_ok() {
                    let _ = crate::paths::remove_durable(&sync_bak);
                }
            }
            let _ = lock_file.unlock();
            Err(err)
        }
    }
}

