use std::path::Path;

use crate::archive::EpochKeyArchive;
use crate::config::{LocalIdentity, RepoConfig};
use crate::delta;
use crate::git;
use crate::mls::{self, SqliteProvider};
use crate::paths::MlsGitPaths;

/// Rotate caller's own MLS leaf keypair (post-compromise security) and advance the epoch.
pub fn update(root: &Path) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    let config = RepoConfig::read(&paths.config_toml())?;
    let group_id = config.group_id_bytes()?;
    let identity = LocalIdentity::read(&paths.identity_toml())?;

    let storage_key = crate::keychain::resolve_storage_key(&paths, &identity)?;
    let provider = SqliteProvider::open(&paths.mls_sqlite(), &storage_key)?;
    let mut group = mls::load_group(&provider, &group_id)?;
    let old_epoch = group.epoch().as_u64();
    let main_branch = super::ensure_ready_for_epoch_change(root, &paths, old_epoch)?;
    let keys = mls::load_signing_keys(&provider, &identity.public_key_bytes()?)?;

    let old_secret = mls::export_epoch_secret(&provider, &group)?;
    let mut archive = EpochKeyArchive::read_encrypted(
        &paths.epoch_keys(),
        &group_id,
        old_epoch,
        &old_secret,
    )?;

    let guard = super::EpochRollbackGuard::begin(root, &paths)?;

    let (commit_bytes, new_epoch) = mls::self_update(&provider, &mut group, &keys)?;
    let new_secret = mls::export_epoch_secret(&provider, &group)?;

    archive.insert(new_epoch, new_secret.clone());
    std::fs::create_dir_all(paths.commits_dir())?;
    std::fs::write(paths.commit_file(new_epoch), &commit_bytes)?;
    archive.write_encrypted(&paths.epoch_keys(), &group_id, new_epoch, &new_secret)?;

    delta::cache_invalidate_all(&paths)?;
    super::commit_sealed(
        root,
        &[],
        &format!("mlsgit: key update by {} ({})", identity.name, identity.member_id),
    )?;

    if super::has_origin(root) {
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

    println!("Rotated leaf keypair");
    println!("  New epoch: {}", new_epoch);
    Ok(())
}
