pub mod group;
pub mod hooks;
pub mod integrity;
pub mod session;

use std::path::Path;

use openmls::prelude::MlsGroup;
use openmls_basic_credential::SignatureKeyPair;

use crate::archive::{ArchivedMember, EpochKeyArchive};
use crate::config::{LocalIdentity, RepoConfig};
use crate::crypto::hex_encode;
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
    pub group_id: Vec<u8>,
    pub identity: LocalIdentity,
    pub provider: SqliteProvider,
    pub group: MlsGroup,
}

/// Open repo config, local identity, OS Keychain storage key, SQLite provider, and OpenMLS group.
pub(crate) fn open_group_state(root: &Path) -> anyhow::Result<GroupState> {
    let paths = MlsGitPaths::new(root);
    let config = RepoConfig::read(&paths.config_toml())?;
    let group_id = config.group_id_bytes()?;
    let identity = LocalIdentity::read(&paths.identity_toml())?;
    if identity.group_id != config.group_id {
        anyhow::bail!("local identity group_id does not match .mlsgit/config.toml");
    }
    let storage_key = crate::keychain::resolve_storage_key(&identity)?;
    let provider = SqliteProvider::open(&paths.mls_sqlite(), &storage_key)?;
    let group = mls::load_group(&provider, &group_id)?;
    Ok(GroupState {
        paths,
        config,
        group_id,
        identity,
        provider,
        group,
    })
}

/// Snapshot the authenticated OpenMLS roster into `EpochKeyArchive` format.
pub(crate) fn snapshot_roster(group: &MlsGroup) -> anyhow::Result<Vec<ArchivedMember>> {
    Ok(mls::roster(group)?
        .into_iter()
        .map(|m| ArchivedMember {
            member_id: m.member_id,
            name: m.name,
            signature_key: m.signature_key,
        })
        .collect())
}

/// Resolve `(name, signature_key, is_currently_active)` for `member_id` at `target_epoch`.
/// Uses the live MLS roster for `current_epoch`, and the authenticated historical roster in
/// `EpochKeyArchive` for earlier epochs (so commits/envelopes authored before a member was
/// removed remain verifiable while removed members cannot forge anything at post-removal epochs).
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
    if archive.has_roster(target_epoch) {
        return Ok(archive
            .roster_member(target_epoch, member_id)
            .map(|m| (m.name.clone(), m.signature_key.clone(), live_match.is_some())));
    }
    // Legacy pre-roster archive fallback: only accept currently active members.
    Ok(live_match.map(|m| (m.name.clone(), m.signature_key.clone(), true)))
}

/// Verify that `archive` binds to the live OpenMLS group at `epoch` AND preserves the previously
/// verified append-only history chain (blocks insiders from rewriting past rosters or wiping secrets).
pub(crate) fn verify_and_pin_archive_continuity(
    identity: &mut LocalIdentity,
    identity_path: &Path,
    group: &MlsGroup,
    archive: &EpochKeyArchive,
) -> anyhow::Result<()> {
    let cur_ep = group.epoch().as_u64();
    let live_roster = snapshot_roster(group)?;
    archive.verify_epoch_binding(cur_ep, &mls::tree_hash(group), &live_roster)?;

    if !identity.verified_history_hash.is_empty() && identity.verified_history_epoch <= cur_ep {
        let actual = archive
            .history_chain_hash(identity.verified_history_epoch)
            .map(|h| hex_encode(&h))
            .unwrap_or_default();
        if actual != identity.verified_history_hash {
            anyhow::bail!(
                "epoch_keys.enc history tampering detected: archived secrets/rosters through epoch {} were modified or deleted",
                identity.verified_history_epoch
            );
        }
    }

    if cur_ep >= identity.verified_history_epoch {
        if let Some(chain) = archive.history_chain_hash(cur_ep) {
            let hex = hex_encode(&chain);
            if cur_ep > identity.verified_history_epoch || identity.verified_history_hash.is_empty() {
                identity.verified_history_epoch = cur_ep;
                identity.verified_history_hash = hex;
                let _ = identity.write(identity_path);
            }
        }
    }
    Ok(())
}

/// Shared atomic CAS epoch-advancement engine for `welcome`, `remove`, `update`, and `backup`.
pub(crate) fn advance_epoch<T, F>(
    root: &Path,
    commit_msg: &str,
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
    ) -> anyhow::Result<(Vec<u8>, u64, T)>,
{
    let GroupState {
        paths,
        config,
        group_id,
        mut identity,
        provider,
        mut group,
    } = open_group_state(root)?;
    let old_epoch = group.epoch().as_u64();

    // Require main branch and up-to-date local epoch before mutating group state.
    let branch = git::get_current_branch(root)?;
    let main_branch = git::get_main_branch(root)?;
    if branch != main_branch {
        anyhow::bail!(
            "membership/epoch changes must run on '{}', currently on '{}'",
            main_branch,
            branch
        );
    }
    if let Some(&latest) = paths.list_commit_epochs()?.last() {
        if latest > old_epoch {
            anyhow::bail!(
                "local MLS state is at epoch {} behind repo epoch {}; run `mlsgit sync` first",
                old_epoch,
                latest
            );
        }
    }

    let keys = mls::load_signing_keys(&provider, &identity.public_key_bytes()?)?;
    let old_secret = mls::export_epoch_secret(&provider, &group)?;
    let mut archive = EpochKeyArchive::decrypt(
        &std::fs::read(paths.epoch_keys())?,
        &group_id,
        old_epoch,
        &old_secret,
    )?;
    if !archive.has_roster(old_epoch) {
        archive.insert_roster(old_epoch, snapshot_roster(&group)?);
    }
    archive.insert_tree_hash(old_epoch, mls::tree_hash(&group));

    let guard = EpochRollbackGuard::begin(root, &paths)?;
    let (commit_bytes, new_epoch, extra) = mutate(&provider, &mut group, &keys, &paths, &group_id)?;
    let new_secret = mls::export_epoch_secret(&provider, &group)?;

    // Write Commit + EpochKeyArchive BEFORE touching index/files so git filters see the new epoch.
    archive.insert(new_epoch, new_secret.clone());
    archive.insert_roster(new_epoch, snapshot_roster(&group)?);
    archive.insert_tree_hash(new_epoch, mls::tree_hash(&group));
    std::fs::create_dir_all(paths.commits_dir())?;
    std::fs::write(paths.commit_file(new_epoch), &commit_bytes)?;
    std::fs::write(
        paths.epoch_keys(),
        archive.encrypt(&group_id, new_epoch, &new_secret)?,
    )?;

    filter::cache_invalidate_all(&paths)?;

    let mut reencrypted_count = 0usize;
    if reencrypt_all {
        for f in git::ls_content_files(root)? {
            if config.is_plaintext_allowed(&f) {
                continue;
            }
            let disk = root.join(&f);
            if disk.is_file() {
                let plaintext = std::fs::read(&disk)?;
                let ct = crate::delta::encrypt_full(&plaintext, &new_secret, &group_id, &f, new_epoch)?;
                let oid = git::hash_object_write(root, ct.as_bytes())?;
                let mode = git::index_file_mode(root, &f)?;
                git::git_run(
                    root,
                    &["update-index", "--cacheinfo", &format!("{},{},{}", mode, oid, f)],
                )?;
                filter::cache_put(&paths, &f, &plaintext, &ct)?;
                reencrypted_count += 1;
            }
        }
    }

    // Stage .mlsgit/ (and any re-encrypted files already updated in index) and commit (gpgsig-sealed).
    git::git_run(root, &["add", ".mlsgit/"])?;
    if git::git_run(root, &["diff", "--cached", "--quiet"]).is_err() {
        git::git_run(root, &["commit", "-m", commit_msg])?;
    }

    if has_origin(root) {
        if let Err(e) = git::git_run(root, &["push", "origin", &main_branch]) {
            guard.rollback();
            anyhow::bail!(
                "push to origin/{} rejected (concurrent update?): {}\nRolled back local state; run `mlsgit sync` and retry.",
                main_branch,
                e
            );
        }
    }
    guard.commit();
    // Advance monotonic verified epoch & pinned history hash so subsequent sync/verify catches rollbacks & tampering.
    if new_epoch > identity.max_verified_epoch {
        identity.max_verified_epoch = new_epoch;
    }
    if let Some(chain) = archive.history_chain_hash(new_epoch) {
        identity.verified_history_epoch = new_epoch;
        identity.verified_history_hash = hex_encode(&chain);
    }
    let _ = identity.write(&paths.identity_toml());
    Ok((new_epoch, new_secret, keys.to_public_vec(), reencrypted_count, extra))
}

struct EpochRollbackGuard {
    root: std::path::PathBuf,
    db_path: std::path::PathBuf,
    bak_path: std::path::PathBuf,
    id_path: std::path::PathBuf,
    id_bak_path: std::path::PathBuf,
    old_head: String,
    committed: bool,
}

impl EpochRollbackGuard {
    fn begin(root: &Path, paths: &MlsGitPaths) -> anyhow::Result<Self> {
        let db_path = paths.mls_sqlite();
        let bak_path = paths.state_dir().join("mls.sqlite.bak");
        let id_path = paths.identity_toml();
        let id_bak_path = paths.state_dir().join("identity.toml.bak");
        std::fs::copy(&db_path, &bak_path)?;
        std::fs::copy(&id_path, &id_bak_path)?;
        Ok(Self {
            root: root.to_path_buf(),
            db_path,
            bak_path,
            id_path,
            id_bak_path,
            old_head: git::head_commit(root),
            committed: false,
        })
    }

    fn commit(mut self) {
        self.committed = true;
        let _ = std::fs::remove_file(&self.bak_path);
        let _ = std::fs::remove_file(&self.id_bak_path);
    }

    fn rollback(mut self) {
        self.committed = true;
        let _ = std::fs::copy(&self.bak_path, &self.db_path);
        let _ = std::fs::remove_file(&self.bak_path);
        let _ = std::fs::copy(&self.id_bak_path, &self.id_path);
        let _ = std::fs::remove_file(&self.id_bak_path);
        if !self.old_head.is_empty() {
            let _ = git::git_run(&self.root, &["reset", "--hard", &self.old_head]);
        }
    }
}

impl Drop for EpochRollbackGuard {
    fn drop(&mut self) {
        if !self.committed {
            let _ = std::fs::copy(&self.bak_path, &self.db_path);
            let _ = std::fs::remove_file(&self.bak_path);
            let _ = std::fs::copy(&self.id_bak_path, &self.id_path);
            let _ = std::fs::remove_file(&self.id_bak_path);
            if !self.old_head.is_empty() {
                let _ = git::git_run(&self.root, &["reset", "--hard", &self.old_head]);
            }
        }
    }
}
