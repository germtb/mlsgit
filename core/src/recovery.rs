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
    evicted_archive, latest_epoch_ref, resolve_ref, sync_and_resolve_archive, verify_epoch_chain,
    EPOCH_REF, REMOTE_EPOCH_REF,
};
use crate::git;
use crate::keychain::StorageKey;
use crate::mls::{self, SqliteProvider};
use crate::paths::MlsGitPaths;
use mlsgit_tcb::archive::EpochKeyArchive;

/// Crash- and network-partition-atomic recovery (caller MUST hold `sync.lock`):
/// If `mls.sqlite.bak` remains from an interrupted or indeterminate `advance_epoch` push,
/// reconcile against `refs/remotes/origin/mlsgit/epoch` (if remote diverged without our local commit,
/// or if local SQLite is ahead of `refs/mlsgit/epoch`, cleanly restore the pre-advance backup + parent ref;
/// if remote already contains our local commit, simply clean up the `.bak` files!).
pub fn recover_crashed_epoch_backup(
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
pub fn recover_crashed_epoch_backup_online(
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

/// Reconcile `identity.toml`'s `public_key` directly from `mls.sqlite`'s live `own_leaf()` so
/// lost-ACK / crashed `mlsgit update` recovery NEVER leaves `identity.toml` pointing to a deleted key!
fn reconcile_identity_pubkey_from_db(
    paths: &MlsGitPaths,
    storage_key: &StorageKey,
    group_id: &[u8],
) {
    if let Ok(p) = SqliteProvider::open(&paths.mls_sqlite(), storage_key) {
        if let Ok(g) = mls::load_group(&p, group_id) {
            if let Some(leaf) = g.own_leaf() {
                if let Ok(mut id) = LocalIdentity::read(&paths.identity_toml()) {
                    let live_b64 = B64.encode(leaf.signature_key().as_slice());
                    if id.public_key != live_b64 {
                        id.public_key = live_b64;
                        let _ = id.write(&paths.identity_toml());
                    }
                }
            }
        }
    }
}

/// Atomically copy `src` to `dst` with `0600` permissions via temp-file + `sync_all` + `rename`
/// so a mid-copy crash can NEVER leave a partial `.bak` or corrupt `mls.sqlite` on disk.
pub fn atomic_copy_0600(src: &Path, dst: &Path) -> anyhow::Result<()> {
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
        let _ = std::fs::remove_file(&sync_bak);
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
    if let Ok(owner) = std::fs::read_to_string(&owner_bak) {
        let owner_trimmed = owner.trim();
        let this_git_dir = std::fs::canonicalize(paths.git_dir())
            .unwrap_or_else(|_| paths.git_dir().to_path_buf())
            .to_string_lossy()
            .into_owned();
        if !owner_trimmed.is_empty() && owner_trimmed != this_git_dir {
            if Path::new(owner_trimmed).exists() {
                return;
            }
            if !remote_freshly_fetched {
                return;
            }
            // Owning checkout was deleted: check online whether remote accepted `mls.sqlite`'s epoch.
            let accepted_on_remote = resolve_ref(&paths.root, REMOTE_EPOCH_REF)
                .and_then(|r_oid| verify_epoch_chain(&paths.root, &r_oid, group_id, genesis).ok())
                .and_then(|chain| {
                    let p = SqliteProvider::open(&paths.mls_sqlite(), storage_key).ok()?;
                    let g = mls::load_group(&p, group_id).ok()?;
                    let ep = g.epoch().as_u64() as usize;
                    let auth = mls::tree_hash(&g);
                    Some(chain.get(ep).is_some_and(|(_, m)| m.epoch_authenticator == auth))
                })
                .unwrap_or(false);
            if accepted_on_remote {
                reconcile_identity_pubkey_from_db(paths, storage_key, group_id);
            } else {
                if atomic_copy_0600(&bak, &paths.mls_sqlite()).is_err() {
                    return;
                }
                if id_bak.exists() && atomic_copy_0600(&id_bak, &paths.identity_toml()).is_err() {
                    return;
                }
            }
            let _ = std::fs::remove_file(&bak);
            let _ = std::fs::remove_file(&id_bak);
            let _ = std::fs::remove_file(&oid_bak);
            let _ = std::fs::remove_file(&owner_bak);
            return;
        }
    }

    let local_oid = resolve_ref(&paths.root, EPOCH_REF);
    let remote_oid = resolve_ref(&paths.root, REMOTE_EPOCH_REF);
    let local_ref_epoch = local_oid
        .as_deref()
        .and_then(|o| crate::epoch_log::read_epoch_meta(&paths.root, o).ok())
        .map(|m| m.epoch)
        .unwrap_or(0);
    // Compare `mls.sqlite`'s epoch strictly against `local_ref_epoch` (`EPOCH_REF`), NOT `REMOTE_EPOCH_REF`:
    // if `SIGKILL` struck mid-advance (DB at E+1, `EPOCH_REF` still E) while a peer simultaneously pushed
    // a competing sibling `PeerE1` (epoch E+1) to `REMOTE_EPOCH_REF`, `db_ahead` MUST still be `true`!
    // Fail-safe on transient open error: `.unwrap_or(false)` never rolls back an accepted commit on I/O blip.
    let db_ahead = SqliteProvider::open(&paths.mls_sqlite(), storage_key)
        .and_then(|p| mls::load_group(&p, group_id))
        .map(|g| g.epoch().as_u64() > local_ref_epoch)
        .unwrap_or(false);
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
            // Unconditionally stash the post-commit DB as `mls.sqlite.pending.<ep>.<local_oid>`
            // BEFORE restoring `.bak` (if stashing fails, keep `.bak` rather than destroying our
            // post-commit leaf key!).
            if let Some(ref l_oid) = local_oid {
                if let Ok(meta) = crate::epoch_log::read_epoch_meta(&paths.root, l_oid) {
                    // Read the ACTUAL live Ed25519 key from `mls.sqlite`'s `own_leaf()` (NOT stale
                    // `identity.toml`, which isn't updated until after `mlsgit update` push succeeds!).
                    let new_pk = SqliteProvider::open(&paths.mls_sqlite(), storage_key)
                        .and_then(|p| mls::load_group(&p, group_id))
                        .ok()
                        .and_then(|g| g.own_leaf().map(|l| l.signature_key().as_slice().to_vec()))
                        .or_else(|| {
                            LocalIdentity::read(&paths.identity_toml())
                                .ok()
                                .and_then(|id| id.public_key_bytes().ok())
                        });
                    if save_pending_own_commit_db(paths, meta.epoch, l_oid, new_pk.as_deref())
                        .is_err()
                    {
                        return;
                    }
                }
            }
            if atomic_copy_0600(&bak, &paths.mls_sqlite()).is_err() {
                // Keep `.bak` files intact if restore fails (e.g. ENOSPC) so user can retry!
                return;
            }
            if id_bak.exists() && atomic_copy_0600(&id_bak, &paths.identity_toml()).is_err() {
                return;
            }
            if let Ok(old_oid) = std::fs::read_to_string(&oid_bak) {
                let o = old_oid.trim();
                if !o.is_empty() && git::git_run(&paths.root, &["update-ref", EPOCH_REF, o]).is_err() {
                    return;
                }
            }
        }
        crate::policy::RecoveryDecision::KeepIndeterminate => {
            return;
        }
        crate::policy::RecoveryDecision::CommitAndClear => {
            // Lost-ACK after `mlsgit update`: server accepted the rotated leaf key, so reconcile
            // `identity.toml` from `mls.sqlite`'s live `own_leaf()` before clearing `.bak`!
            reconcile_identity_pubkey_from_db(paths, storage_key, group_id);
        }
    }
    if let Ok(meta) = std::fs::metadata(&bak) {
        let _ = std::fs::write(&bak, vec![0u8; meta.len() as usize]);
    }
    let _ = std::fs::remove_file(&bak);
    let _ = std::fs::remove_file(&id_bak);
    let _ = std::fs::remove_file(&oid_bak);
    let _ = std::fs::remove_file(&owner_bak);
}

/// Single unified transaction guard for epoch-advancing mutations (`mls.sqlite.bak` +
/// `identity.toml.bak` + `epoch.parent.bak` + `epoch.owner.bak`). Paired with `recover_crashed_epoch_backup_inner`.
pub struct EpochTx {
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
        atomic_copy_0600(&db_path, &bak_path)?;
        atomic_copy_0600(&id_path, &id_bak_path)?;
        crate::paths::write_file_0600(&oid_bak_path, old_epoch_oid.as_bytes())?;
        crate::paths::write_file_0600(&owner_bak_path, owner_git_dir.as_bytes())?;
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

    pub fn commit(mut self) {
        self.committed = true;
        if let Ok(meta) = std::fs::metadata(&self.bak_path) {
            let _ = std::fs::write(&self.bak_path, vec![0u8; meta.len() as usize]);
        }
        let _ = std::fs::remove_file(&self.bak_path);
        let _ = std::fs::remove_file(&self.id_bak_path);
        let _ = std::fs::remove_file(&self.oid_bak_path);
        let _ = std::fs::remove_file(&self.owner_bak_path);
    }

    pub fn disarm_keep_backups(mut self) {
        self.committed = true;
    }

    fn restore(&mut self) {
        self.committed = true;
        // Never delete `.bak` files unless restoring `mls.sqlite` & `identity.toml` succeeded!
        if atomic_copy_0600(&self.bak_path, &self.db_path).is_err() {
            return;
        }
        if self.id_bak_path.exists() && atomic_copy_0600(&self.id_bak_path, &self.id_path).is_err() {
            return;
        }
        if git::git_run(&self.root, &["update-ref", EPOCH_REF, &self.old_epoch_oid]).is_err() {
            return;
        }
        let _ = std::fs::remove_file(&self.bak_path);
        let _ = std::fs::remove_file(&self.id_bak_path);
        let _ = std::fs::remove_file(&self.oid_bak_path);
        let _ = std::fs::remove_file(&self.owner_bak_path);
    }

    pub fn rollback(mut self) {
        self.restore();
    }
}

impl Drop for EpochTx {
    fn drop(&mut self) {
        if !self.committed {
            self.restore();
        }
    }
}

/// Run a closure against `mls.sqlite` under a crash-safe `mls.sqlite.sync.bak` snapshot.
pub fn with_sync_backup<T>(
    paths: &MlsGitPaths,
    f: impl FnOnce() -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let sync_bak = paths.state_dir().join("mls.sqlite.sync.bak");
    atomic_copy_0600(&paths.mls_sqlite(), &sync_bak)?;
    match f() {
        Ok(val) => {
            let _ = std::fs::remove_file(&sync_bak);
            Ok(val)
        }
        Err(err) => {
            if atomic_copy_0600(&sync_bak, &paths.mls_sqlite()).is_ok() {
                let _ = std::fs::remove_file(&sync_bak);
            }
            Err(err)
        }
    }
}

/// Stash a post-commit DB snapshot (`mls.sqlite.pending.<epoch>.<oid>`) when a push fails while
fn pending_snapshot_key(root: &Path, commit_oid: &str) -> String {
    use sha2::{Digest, Sha256};
    crate::git::show_rev_blob(root, commit_oid, "commit.mls")
        .map(|b| crate::aead::hex_encode(&Sha256::digest(&b)))
        .unwrap_or_else(|_| commit_oid.to_string())
}

/// remote still shows our parent epoch — defeats hostile-server `OwnPrivateMessage` bricking if
/// the server secretly retained our packfile and publishes it later!
pub fn save_pending_own_commit_db(
    paths: &MlsGitPaths,
    epoch: u64,
    commit_oid: &str,
    new_public_key: Option<&[u8]>,
) -> anyhow::Result<()> {
    let key = pending_snapshot_key(&paths.root, commit_oid);
    let pending_db = paths
        .state_dir()
        .join(format!("mls.sqlite.pending.{}.{}", epoch, key));
    atomic_copy_0600(&paths.mls_sqlite(), &pending_db)?;
    if let Some(pk) = new_public_key {
        let pending_pk = paths
            .state_dir()
            .join(format!("pubkey.pending.{}.{}", epoch, key));
        crate::paths::write_file_0600(&pending_pk, B64.encode(pk).as_bytes())?;
    }
    Ok(())
}

/// If the verified `refs/mlsgit/epoch` chain contains a stashed `mls.sqlite.pending.<epoch>.<key>`
/// for our next epoch (`cur + 1`), restore that exact post-commit DB snapshot so our own delayed
/// commit never triggers OpenMLS `OwnPrivateMessage` bricking.
pub fn try_restore_pending_own_commit_db(
    paths: &MlsGitPaths,
    storage_key: &StorageKey,
    group_id: &[u8],
    genesis: Option<&str>,
) {
    let Some(tip) = latest_epoch_ref(&paths.root) else { return };
    let Ok(chain) = verify_epoch_chain(&paths.root, &tip, group_id, genesis) else { return };
    let cur_epoch = match SqliteProvider::open(&paths.mls_sqlite(), storage_key)
        .and_then(|p| mls::load_group(&p, group_id))
    {
        Ok(g) => g.epoch().as_u64(),
        Err(_) => return,
    };
    let next_ep = cur_epoch + 1;
    let next_oid = chain.get(next_ep as usize).map(|(oid, _)| oid.as_str());
    if let Some(oid) = next_oid {
        let key = pending_snapshot_key(&paths.root, oid);
        let pending_db = paths
            .state_dir()
            .join(format!("mls.sqlite.pending.{}.{}", next_ep, key));
        if pending_db.exists() && atomic_copy_0600(&pending_db, &paths.mls_sqlite()).is_ok() {
            let pending_pk = paths
                .state_dir()
                .join(format!("pubkey.pending.{}.{}", next_ep, key));
            // Prefer the actual live Ed25519 key from the restored `mls.sqlite` (`own_leaf()`),
            // falling back to `pubkey.pending`, so `identity.toml` NEVER points to a deleted key!
            let restored_pk_b64 = SqliteProvider::open(&paths.mls_sqlite(), storage_key)
                .and_then(|p| mls::load_group(&p, group_id))
                .ok()
                .and_then(|g| g.own_leaf().map(|l| B64.encode(l.signature_key().as_slice())))
                .or_else(|| std::fs::read_to_string(&pending_pk).ok().map(|s| s.trim().to_string()));
            if let Some(pk_b64) = restored_pk_b64 {
                if let Ok(mut id) = LocalIdentity::read(&paths.identity_toml()) {
                    id.public_key = pk_b64;
                    let _ = id.write(&paths.identity_toml());
                }
            }
            let _ = std::fs::remove_file(&pending_pk);
            let _ = std::fs::remove_file(&pending_db);
        }
    }
}

/// Remove obsolete `mls.sqlite.pending.<ep>.<oid>` snapshots ONLY once local MLS epoch >= `<ep>`
/// (never deletes a still-possible future pending commit while remote is stalled at `<ep - 1>`!).
fn cleanup_pending_own_commit_dbs(paths: &MlsGitPaths, local_epoch: u64) {
    let Ok(entries) = std::fs::read_dir(paths.state_dir()) else { return };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let s = name.to_string_lossy();
        let rest = s
            .strip_prefix("mls.sqlite.pending.")
            .or_else(|| s.strip_prefix("pubkey.pending."));
        let Some(rest) = rest else { continue };
        let Some((ep_str, _)) = rest.split_once('.') else { continue };
        let Ok(ep) = ep_str.parse::<u64>() else { continue };
        if ep > local_epoch {
            continue;
        }
        let p = entry.path();
        if s.starts_with("mls.sqlite.pending.") {
            if let Ok(meta) = std::fs::metadata(&p) {
                let _ = std::fs::write(&p, vec![0u8; meta.len() as usize]);
            }
        }
        let _ = std::fs::remove_file(&p);
    }
}

/// Lock-protected, crash-safe sync helper shared by `filter`, `sync`, and `advance_epoch`.
pub fn sync_locked(
    paths: &MlsGitPaths,
    storage_key: &StorageKey,
    group_id: &[u8],
    genesis: Option<&str>,
    allow_evicted_fallback: bool,
) -> anyhow::Result<(SqliteProvider, MlsGroup, LocalIdentity, EpochKeyArchive)> {
    let lock_file = OpenOptions::new().create(true).read(true).write(true).open(paths.sync_lock())?;
    lock_file.lock()?;
    recover_crashed_epoch_backup(paths, storage_key, group_id, genesis);
    try_restore_pending_own_commit_db(paths, storage_key, group_id, genesis);

    let mut identity = LocalIdentity::read(&paths.identity_toml())?;
    let sync_bak = paths.state_dir().join("mls.sqlite.sync.bak");
    atomic_copy_0600(&paths.mls_sqlite(), &sync_bak)?;
    let provider = SqliteProvider::open(&paths.mls_sqlite(), storage_key)?;
    let mut group = mls::load_group(&provider, group_id)?;

    if identity.evicted_at_epoch.is_some() && allow_evicted_fallback {
        let _ = std::fs::remove_file(&sync_bak);
        let archive = evicted_archive(paths, storage_key, &provider, &group, group_id, genesis)?;
        let _ = lock_file.unlock();
        return Ok((provider, group, identity, archive));
    }

    match sync_and_resolve_archive(&paths.root, paths, storage_key, &provider, &mut group, group_id, genesis) {
        Ok((archive, _)) => {
            let _ = std::fs::remove_file(&sync_bak);
            cleanup_pending_own_commit_dbs(paths, group.epoch().as_u64());
            let _ = lock_file.unlock();
            Ok((provider, group, identity, archive))
        }
        Err(err) => {
            if let Some(ev) = err.downcast_ref::<mls::EvictedError>() {
                let _ = std::fs::remove_file(&sync_bak);
                identity.evicted_at_epoch = Some(ev.0);
                let _ = identity.write(&paths.identity_toml());
                if allow_evicted_fallback {
                    group = mls::load_group(&provider, group_id)?;
                    let archive = evicted_archive(paths, storage_key, &provider, &group, group_id, genesis)?;
                    let _ = lock_file.unlock();
                    return Ok((provider, group, identity, archive));
                }
            } else {
                drop(group);
                drop(provider);
                if atomic_copy_0600(&sync_bak, &paths.mls_sqlite()).is_ok() {
                    let _ = std::fs::remove_file(&sync_bak);
                }
            }
            let _ = lock_file.unlock();
            Err(err)
        }
    }
}

