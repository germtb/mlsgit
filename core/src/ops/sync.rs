use std::path::Path;

use openmls::prelude::MlsGroup;

use crate::config::{LocalIdentity, RepoConfig};
use crate::git;
use crate::mls::{self, SqliteProvider};
use crate::paths::MlsGitPaths;

/// Fetch remote, process new MLS commits in strict order, fast-forward merge, verify, and decrypt.
pub fn sync(root: &Path) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    let config = RepoConfig::read(&paths.config_toml())?;
    let group_id = config.group_id_bytes()?;
    let mut identity = LocalIdentity::read(&paths.identity_toml())?;
    if identity.group_id != config.group_id {
        anyhow::bail!("local identity group_id does not match .mlsgit/config.toml");
    }
    if let Some(ep) = identity.evicted_at_epoch {
        return Err(mls::EvictedError(ep).into());
    }

    let storage_key = crate::keychain::resolve_storage_key(&paths, &identity)?;
    let provider = SqliteProvider::open(&paths.mls_sqlite(), &storage_key)?;
    let mut group = mls::load_group(&provider, &group_id)?;
    let old_epoch = group.epoch().as_u64();

    if super::has_origin(root) {
        git::git_run(root, &["fetch", "origin"])?;
        let branch = git::get_current_branch(root)?;
        let remote_ref = format!("origin/{}", branch);
        if git::git_run(root, &["rev-parse", "--verify", &remote_ref]).is_ok() {
            // Apply MLS commits from remote ref BEFORE merging so smudge has the new epoch key.
            if let Err(err) = apply_commits_from_ref(root, &provider, &mut group, &remote_ref) {
                if let Some(ev) = err.downcast_ref::<mls::EvictedError>() {
                    identity.evicted_at_epoch = Some(ev.0);
                    let _ = identity.write(&paths.identity_toml());
                }
                return Err(err);
            }
            git::git_run(root, &["merge", "--ff-only", &remote_ref])?;
        }
    }

    // Also process any unprocessed commits already present on disk.
    apply_commits_from_disk(&paths, &provider, &mut group)?;

    let new_epoch = group.epoch().as_u64();
    if new_epoch > old_epoch {
        git::recheckout_content_files(root)?;
        println!("Synced: epoch {} -> {}", old_epoch, new_epoch);
    } else {
        println!("Already up to date (epoch {})", new_epoch);
    }

    super::verify::verify(root)?;
    Ok(())
}

/// Apply all `.mlsgit/commits/*.mls` in `rev` with epoch > group.epoch() in strict sequential order.
pub(crate) fn apply_commits_from_ref(
    root: &Path,
    provider: &SqliteProvider,
    group: &mut MlsGroup,
    rev: &str,
) -> anyhow::Result<usize> {
    let tree_out = git::git_run(
        root,
        &["ls-tree", "-r", "-z", "--name-only", rev, "--", ".mlsgit/commits"],
    )
    .unwrap_or_default();

    let mut entries: Vec<(u64, String)> = tree_out
        .split('\0')
        .filter(|s| !s.is_empty())
        .filter_map(|path| {
            let file = path.rsplit('/').next()?;
            let stem = file.strip_suffix(".mls")?;
            let epoch = stem.parse::<u64>().ok()?;
            Some((epoch, path.to_string()))
        })
        .collect();
    entries.sort_by_key(|(e, _)| *e);

    let mut applied = 0;
    for (epoch, path) in entries {
        let cur = group.epoch().as_u64();
        if epoch <= cur {
            continue;
        }
        if epoch != cur + 1 {
            anyhow::bail!(
                "missing MLS commit for epoch {} (local at {}, next found {})",
                cur + 1,
                cur,
                epoch
            );
        }
        let commit_bytes = git::show_rev_blob(root, rev, &path)?;
        mls::process_commit(provider, group, &commit_bytes)?;
        applied += 1;
    }
    Ok(applied)
}

/// Apply all local `.mlsgit/commits/*.mls` on disk with epoch > group.epoch() in strict order.
pub(crate) fn apply_commits_from_disk(
    paths: &MlsGitPaths,
    provider: &SqliteProvider,
    group: &mut MlsGroup,
) -> anyhow::Result<usize> {
    let mut applied = 0;
    for epoch in paths.list_commit_epochs()? {
        let cur = group.epoch().as_u64();
        if epoch <= cur {
            continue;
        }
        if epoch != cur + 1 {
            anyhow::bail!(
                "missing MLS commit for epoch {} (local at {}, next found {})",
                cur + 1,
                cur,
                epoch
            );
        }
        let commit_bytes = std::fs::read(paths.commit_file(epoch))?;
        mls::process_commit(provider, group, &commit_bytes)?;
        applied += 1;
    }
    Ok(applied)
}
