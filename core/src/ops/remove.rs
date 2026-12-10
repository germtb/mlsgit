use std::path::Path;

use crate::archive::EpochKeyArchive;
use crate::config::{LocalIdentity, RepoConfig};
use crate::delta;
use crate::git;
use crate::mls::{self, SqliteProvider};
use crate::paths::MlsGitPaths;

/// Remove a member by member_id, rotating the MLS epoch for forward secrecy.
pub fn remove(root: &Path, member_id: &str, reencrypt: bool) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    let config = RepoConfig::read(&paths.config_toml())?;
    let group_id = config.group_id_bytes()?;
    let identity = LocalIdentity::read(&paths.identity_toml())?;

    if identity.member_id == member_id {
        anyhow::bail!("cannot remove yourself from the group");
    }

    if identity.require_touchid {
        crate::keychain::authenticate_user(&format!("Remove member {} from mlsgit group", member_id))?;
    }
    let storage_key = crate::keychain::resolve_storage_key(&paths, &identity)?;
    let provider = SqliteProvider::open(&paths.mls_sqlite(), &storage_key)?;
    let mut group = mls::load_group(&provider, &group_id)?;
    let old_epoch = group.epoch().as_u64();
    let main_branch = super::ensure_ready_for_epoch_change(root, &paths, old_epoch)?;
    let keys = mls::load_signing_keys(&provider, &identity.public_key_bytes()?)?;

    // Resolve target strictly by immutable member_id in the authenticated MLS roster.
    let target = mls::roster(&group)?
        .into_iter()
        .find(|m| m.member_id == member_id)
        .ok_or_else(|| anyhow::anyhow!("member '{}' not found in MLS roster", member_id))?;

    let old_secret = mls::export_epoch_secret(&provider, &group)?;
    let mut archive = EpochKeyArchive::read_encrypted(
        &paths.epoch_keys(),
        &group_id,
        old_epoch,
        &old_secret,
    )?;

    let guard = super::EpochRollbackGuard::begin(root, &paths)?;

    let (commit_bytes, new_epoch) = mls::remove_member(&provider, &mut group, &keys, target.index)?;
    let new_secret = mls::export_epoch_secret(&provider, &group)?;

    archive.insert(new_epoch, new_secret.clone());
    std::fs::create_dir_all(paths.commits_dir())?;
    std::fs::write(paths.commit_file(new_epoch), &commit_bytes)?;
    archive.write_encrypted(&paths.epoch_keys(), &group_id, new_epoch, &new_secret)?;

    // Invalidate diff cache so subsequent edits start fresh base blocks under the new epoch.
    delta::cache_invalidate_all(&paths)?;

    // Optionally force-re-encrypt all tracked content files under the new epoch immediately.
    let mut reencrypted_count = 0usize;
    if reencrypt {
        for f in git::ls_content_files(root)? {
            let plaintext = std::fs::read(root.join(&f))?;
            let ct = delta::encrypt_full(&plaintext, &new_secret, &group_id, &f, new_epoch)?;
            let oid = git::hash_object_write(root, ct.as_bytes())?;
            let mode = git::index_file_mode(root, &f)?;
            git::git_run(
                root,
                &["update-index", "--cacheinfo", &format!("{},{},{}", mode, oid, f)],
            )?;
            delta::cache_put(&paths, &f, &plaintext, &ct)?;
            reencrypted_count += 1;
        }
    }

    super::commit_sealed(
        root,
        &[],
        &format!("mlsgit: remove {} ({})", target.name, member_id),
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

    println!("Removed '{}' ({})", target.name, member_id);
    println!("  New epoch: {}", new_epoch);
    if reencrypt {
        println!("  Re-encrypted {} file(s)", reencrypted_count);
    }
    Ok(())
}
