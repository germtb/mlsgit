pub mod group;
pub mod hooks;
pub mod integrity;
pub mod session;
pub mod publication;

use std::path::Path;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use openmls::prelude::MlsGroup;
use openmls_basic_credential::SignatureKeyPair;

use crate::archive::{wrap_prev_epoch_secrets, EpochKeyArchive};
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

use crate::epoch_log::snapshot_roster;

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

/// Publish each epoch and its signed publication in a single remote transaction.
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
    sess.paths.require_attached()?;
    let paths = sess.paths;
    let group_id = sess.group_id;
    let storage_key = sess.storage_key;
    let genesis_owned = sess.identity.genesis_oid.clone();
    let genesis = (!genesis_owned.is_empty()).then_some(genesis_owned.as_str());

    let remote = if has_origin(root) {
        Some(publication::origin(root)?)
    } else {
        None
    };
    if let Some(url) = &remote {
        publication::refresh(root, url, false)?;
        epoch_log::recover_crashed_epoch_backup_online(&paths, &storage_key, &group_id, genesis);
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
    let log_parent = epoch_log::resolve_ref(root, publication::LOG)
        .ok_or_else(|| anyhow::anyhow!("missing publication pin"))?;
    let chain = epoch_log::verify_epoch_chain(root, &parent_oid, &group_id, genesis)?;
    anyhow::ensure!(
        publication::local(root, &chain)?.view.tip == log_parent,
        "publication advanced; retry"
    );
    let guard = EpochTx::begin(root, &paths, &parent_oid)?;
    let mut identity = LocalIdentity::read(&paths.identity_toml())?;
    let (new_oid, proposal, new_epoch, new_secret, own_pk, new_public_key, extra) = {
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
        )?;
        // Explicitly flush & check errors on the encrypted MLSE3 store BEFORE pushing the new epoch
        // (never rely on `Drop`, which cannot propagate disk-full / rename errors!).
        provider.flush()?;
        let proposal = publication::prepare_epoch(
            root,
            &sess.config.group_id,
            &identity.member_id,
            &keys,
            &parent_oid,
            &new_oid,
            &log_parent,
        )?;
        (
            new_oid,
            proposal,
            new_epoch,
            new_secret,
            keys.to_public_vec(),
            mut_out.new_public_key,
            mut_out.extra,
        )
    }; // `provider` & `group` cleanly closed here BEFORE push or rollback!

    if let Some(url) = remote {
        // Keep a recoverable sender state even if the owner checkout disappears during transport.
        epoch_log::save_pending_own_commit_db(
            &paths,
            new_epoch,
            &new_oid,
            new_public_key.as_deref(),
        )?;
        if let Err(e) = publication::send(root, &url, &proposal, false) {
            let Ok(observed) = publication::refresh(root, &url, false) else {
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
            };
            let accepted_on_remote = observed.spine.contains(&proposal);
            if !accepted_on_remote {
                guard.rollback();
                let _ = lock_file.unlock();
                anyhow::bail!(
                    "push to origin {} rejected (concurrent update?): {}\nRolled back local state; run `mlsgit sync` and retry.",
                    EPOCH_REF,
                    e
                );
            }
        } else if epoch_log::resolve_ref(root, publication::LOG).as_deref() == Some(&log_parent) {
            if let Err(e) = publication::pin(root, Some(&log_parent), &proposal, &new_oid) {
                guard.disarm_keep_backups();
                return Err(e);
            }
        }
    } else {
        git::git_run(
            root,
            &["update-ref", publication::LOG, &proposal, &log_parent],
        )?;
    }

    // Remote accepted `new_oid` — commit the rollback guard FIRST so a local `identity.toml` write
    // error can NEVER roll back an already-published epoch (open_group_state reconciles `public_key`
    // from OpenMLS's `own_leaf()` automatically if `identity.toml` write fails!).
    let cleanup = guard.commit();
    let mut additions = std::collections::BTreeMap::new();
    additions.insert(new_epoch, new_secret.clone());
    let persisted = epoch_log::persist_epoch_secrets_journal(&paths, &storage_key, &additions);
    if let Some(new_pk) = new_public_key {
        identity.public_key = B64.encode(&new_pk);
        identity.write(&paths.identity_toml())?;
    }
    let _ = lock_file.unlock();

    cleanup.map_err(|e| anyhow::anyhow!("epoch {new_epoch} committed, but backup cleanup failed; sync before retrying: {e}"))?;
    persisted.map_err(|e| anyhow::anyhow!("epoch {new_epoch} committed, but journal persistence failed; sync before retrying: {e}"))?;
    Ok((new_epoch, new_secret, own_pk, extra))
}
