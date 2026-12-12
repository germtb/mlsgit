pub mod group;
pub mod hooks;
pub mod integrity;
pub mod session;

use std::path::Path;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use openmls::prelude::MlsGroup;
use openmls_basic_credential::SignatureKeyPair;
use sha2::Digest;

use crate::archive::{wrap_prev_epoch_secret, ArchivedMember, EpochKeyArchive, EpochMeta};
use crate::config::{LocalIdentity, RepoConfig, PROTOCOL_VERSION};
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
    pub plaintext_override: Option<Vec<String>>,
    pub recovery_entry: Option<(String, Vec<u8>)>,
    /// Set when `self_update_with_new_signer` rotated the local member's Ed25519 signing keypair.
    pub new_public_key: Option<Vec<u8>>,
    pub extra: T,
}

/// Shared atomic CAS epoch-advancement engine operating strictly on `refs/mlsgit/epoch` via Git plumbing.
/// NEVER touches the working tree, index, or `HEAD` (compatible with protected `main` branches and dirty
/// working trees). Rolls back `mls.sqlite`, `identity.toml`, and `refs/mlsgit/epoch` atomically on CAS race.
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
    let GroupState {
        paths,
        config,
        group_id,
        mut identity,
        provider,
        mut group,
    } = open_group_state(root)?;
    let genesis = Some(config.genesis_oid.as_str()).filter(|s| !s.is_empty());

    // Auto-sync any already-fetched newer epochs from `refs/remotes/origin/mlsgit/epoch`
    // under `sync.lock` + `sync_bak` (dropping `provider` cleanly before any rollback copy!).
    if epoch_log::latest_epoch_number(root) > group.epoch().as_u64() {
        let lock_file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(paths.sync_lock())?;
        lock_file.lock()?;
        let sync_bak = paths.state_dir().join("mls.sqlite.sync.bak");
        std::fs::copy(paths.mls_sqlite(), &sync_bak)?;
        let res = epoch_log::sync_and_resolve_archive(root, &provider, &mut group, &group_id, genesis);
        if let Err(err) = res {
            drop(group);
            drop(provider);
            let _ = std::fs::copy(&sync_bak, paths.mls_sqlite());
            let _ = std::fs::remove_file(&sync_bak);
            let _ = lock_file.unlock();
            return Err(err);
        }
        let _ = std::fs::remove_file(&sync_bak);
        let _ = lock_file.unlock();
    }
    let old_epoch = group.epoch().as_u64();

    let parent_oid = epoch_log::resolve_ref(root, EPOCH_REF)
        .or_else(|| epoch_log::resolve_ref(root, epoch_log::REMOTE_EPOCH_REF))
        .ok_or_else(|| anyhow::anyhow!("missing control plane ref `{}`", EPOCH_REF))?;
    let parent_meta = epoch_log::read_epoch_meta(root, &parent_oid)?;
    if parent_meta.epoch != old_epoch {
        anyhow::bail!(
            "control plane ref `{}` is at epoch {}, local MLS state is at epoch {} (run `mlsgit sync`)",
            EPOCH_REF,
            parent_meta.epoch,
            old_epoch
        );
    }

    let keys = mls::load_signing_keys(&provider, &identity.public_key_bytes()?)?;
    let old_secret = mls::export_epoch_secret(&provider, &group)?;
    let prev_auth = mls::tree_hash(&group);

    let guard = EpochRollbackGuard::begin(root, &paths, &parent_oid)?;
    let mut_out = mutate(&provider, &mut group, &keys, &paths, &group_id)?;
    let new_epoch = mut_out.new_epoch;
    let new_secret = mls::export_epoch_secret(&provider, &group)?;
    let new_auth = mls::tree_hash(&group);
    let new_roster = snapshot_roster(&group)?;
    let plaintext = match mut_out.plaintext_override {
        Some(p) => {
            RepoConfig::validate_patterns(&p)?;
            p
        }
        None => parent_meta.plaintext.clone(),
    };

    let parent_raw = git::show_rev_blob(root, &parent_oid, "epoch_meta.json")?;
    let prev_meta_hash = sha2::Sha256::digest(&parent_raw).to_vec();
    let collab_checkpoints = epoch_log::snapshot_collab_checkpoints(root);
    let main_checkpoint = epoch_log::snapshot_main_checkpoint(root);
    let secret_commit =
        mlsgit_tcb::archive::compute_secret_commitment(&new_secret, &group_id, new_epoch);
    let prev_key_enc = wrap_prev_epoch_secret(
        &group_id,
        new_epoch,
        &prev_auth,
        &new_secret,
        &old_secret,
    )?;
    let welcome_bytes = mut_out.welcome_mls.as_deref().unwrap_or(&[]);
    let recovery_bytes = mut_out
        .recovery_entry
        .as_ref()
        .map(|(_, b)| b.as_slice())
        .unwrap_or(&[]);
    let sig_payload = EpochMeta::signing_payload(
        &group_id,
        new_epoch,
        &prev_meta_hash,
        &prev_auth,
        &new_auth,
        &secret_commit,
        &identity.member_id,
        &new_roster,
        &plaintext,
        mut_out.welcomed_member_id.as_deref(),
        &collab_checkpoints,
        main_checkpoint.as_deref(),
        &mut_out.commit_mls,
        welcome_bytes,
        &prev_key_enc,
        recovery_bytes,
    );
    let sig = mls::sign_bytes(&keys, &sig_payload)?;
    let meta = EpochMeta {
        v: PROTOCOL_VERSION,
        group_id: config.group_id.clone(),
        epoch: new_epoch,
        prev_meta_hash,
        prev_epoch_authenticator: prev_auth,
        epoch_authenticator: new_auth,
        secret_commitment: secret_commit,
        author_id: identity.member_id.clone(),
        roster: new_roster,
        plaintext: plaintext.clone(),
        welcomed_member_id: mut_out.welcomed_member_id,
        collab_checkpoints,
        main_checkpoint,
        sig,
    };

    let rec_ref = mut_out
        .recovery_entry
        .as_ref()
        .map(|(id, b)| (id.as_str(), b.as_slice()));
    let _new_oid = epoch_log::write_epoch_commit(
        root,
        Some(&parent_oid),
        &meta,
        Some(&mut_out.commit_mls),
        mut_out.welcome_mls.as_deref(),
        Some(&prev_key_enc),
        rec_ref,
    )?;

    if has_origin(root) {
        if let Err(e) = git::git_run(
            root,
            &["push", "origin", &format!("{}:{}", EPOCH_REF, EPOCH_REF)],
        ) {
            drop(provider);
            guard.rollback();
            anyhow::bail!(
                "push to origin {} rejected (concurrent update?): {}\nRolled back local state; run `mlsgit sync` and retry.",
                EPOCH_REF,
                e
            );
        }
        // Keep remote-tracking ref in sync immediately.
        if let Some(cur_oid) = epoch_log::resolve_ref(root, EPOCH_REF) {
            let _ = git::git_run(root, &["update-ref", epoch_log::REMOTE_EPOCH_REF, &cur_oid]);
        }
    }

    guard.commit();
    if let Some(new_pk) = mut_out.new_public_key {
        identity.public_key = B64.encode(&new_pk);
        identity.write(&paths.identity_toml())?;
    }
    filter::cache_invalidate_all(&paths)?;

    // Optional `--reencrypt`: re-encrypt all tracked content files under `new_epoch` and commit on current branch.
    let mut reencrypted_count = 0usize;
    if reencrypt_all {
        for f in git::ls_content_files(root)? {
            if RepoConfig::matches_any_pattern(&plaintext, &f) {
                continue;
            }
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
                filter::cache_put(&paths, &f, &pt, &ct)?;
                reencrypted_count += 1;
            }
        }
        if reencrypted_count > 0 && git::git_run(root, &["diff", "--cached", "--quiet"]).is_err() {
            let msg = format!("mlsgit: re-encrypt tracked files under epoch {}", new_epoch);
            git::git_run(root, &["commit", "-m", &msg])?;
            if has_origin(root) {
                if let Ok(branch) = git::get_current_branch(root) {
                    let _ = git::git_run(root, &["push", "origin", &branch]);
                }
            }
        }
    }

    Ok((new_epoch, new_secret, keys.to_public_vec(), reencrypted_count, mut_out.extra))
}

struct EpochRollbackGuard {
    root: std::path::PathBuf,
    db_path: std::path::PathBuf,
    bak_path: std::path::PathBuf,
    id_path: std::path::PathBuf,
    id_bak_path: std::path::PathBuf,
    old_epoch_oid: String,
    committed: bool,
}

impl EpochRollbackGuard {
    fn begin(root: &Path, paths: &MlsGitPaths, old_epoch_oid: &str) -> anyhow::Result<Self> {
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
            old_epoch_oid: old_epoch_oid.to_string(),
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
        let _ = git::git_run(&self.root, &["update-ref", EPOCH_REF, &self.old_epoch_oid]);
    }
}

impl Drop for EpochRollbackGuard {
    fn drop(&mut self) {
        if !self.committed {
            let _ = std::fs::copy(&self.bak_path, &self.db_path);
            let _ = std::fs::remove_file(&self.bak_path);
            let _ = std::fs::copy(&self.id_bak_path, &self.id_path);
            let _ = std::fs::remove_file(&self.id_bak_path);
            let _ = git::git_run(&self.root, &["update-ref", EPOCH_REF, &self.old_epoch_oid]);
        }
    }
}
