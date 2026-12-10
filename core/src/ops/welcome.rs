use std::path::Path;

use crate::archive::EpochKeyArchive;
use crate::config::{LocalIdentity, RepoConfig};
use crate::crypto::key_package_fingerprint;
use crate::delta;
use crate::git;
use crate::mls::{self, SqliteProvider};
use crate::paths::MlsGitPaths;

/// Approve a pending member's KeyPackage, advance the MLS epoch on main, and deliver the Welcome.
pub fn welcome(root: &Path, member_id: &str) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    let config = RepoConfig::read(&paths.config_toml())?;
    let group_id = config.group_id_bytes()?;
    let identity = LocalIdentity::read(&paths.identity_toml())?;

    let (kp_bytes, remote_branch) = fetch_pending_kp(root, &paths, member_id)?;
    let fp = key_package_fingerprint(&kp_bytes);

    if identity.require_touchid {
        crate::keychain::authenticate_user(&format!("Approve member {} into mlsgit group", member_id))?;
    }
    let storage_key = crate::keychain::resolve_storage_key(&paths, &identity)?;
    let provider = SqliteProvider::open(&paths.mls_sqlite(), &storage_key)?;
    let mut group = mls::load_group(&provider, &group_id)?;
    let old_epoch = group.epoch().as_u64();
    let main_branch = super::ensure_ready_for_epoch_change(root, &paths, old_epoch)?;
    let keys = mls::load_signing_keys(&provider, &identity.public_key_bytes()?)?;

    // Validate KeyPackage and confirm member_id matches.
    let (kp, cred) = mls::parse_key_package(&provider, &kp_bytes)?;
    if cred.member_id != member_id {
        anyhow::bail!(
            "KeyPackage credential member_id '{}' does not match requested '{}'",
            cred.member_id,
            member_id
        );
    }

    // Decrypt existing archive before advancing epoch.
    let old_secret = mls::export_epoch_secret(&provider, &group)?;
    let mut archive = EpochKeyArchive::read_encrypted(
        &paths.epoch_keys(),
        &group_id,
        old_epoch,
        &old_secret,
    )?;

    // Snapshot SQLite + HEAD for atomic CAS rollback if git push fails.
    let guard = super::EpochRollbackGuard::begin(root, &paths)?;

    let (commit_bytes, welcome_bytes, new_epoch) = mls::add_member(&provider, &mut group, &keys, kp)?;
    let new_secret = mls::export_epoch_secret(&provider, &group)?;

    // Persist Commit + updated EpochKeyArchive on main (never private state).
    archive.insert(new_epoch, new_secret.clone());
    std::fs::create_dir_all(paths.commits_dir())?;
    std::fs::write(paths.commit_file(new_epoch), &commit_bytes)?;
    archive.write_encrypted(&paths.epoch_keys(), &group_id, new_epoch, &new_secret)?;

    // Remove local pending file if it was local.
    let local_kp = paths.pending_kp(member_id);
    if local_kp.exists() {
        let _ = std::fs::remove_file(&local_kp);
    }

    delta::cache_invalidate_all(&paths)?;
    super::commit_sealed(root, &[], &format!("mlsgit: welcome {} ({})", cred.name, member_id))?;

    // CAS push to origin/main first; roll back cleanly on concurrent epoch conflict.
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

    // Deliver HPKE-encrypted Welcome to the joiner's welcome branch (or locally if no remote).
    if let Some(branch) = remote_branch {
        push_welcome_to_branch(root, &paths, member_id, &welcome_bytes, &branch)?;
    } else {
        std::fs::create_dir_all(paths.welcome_dir())?;
        std::fs::write(paths.welcome_file(member_id), &welcome_bytes)?;
    }

    println!("Welcomed '{}' ({})", cred.name, member_id);
    println!("  Member KP fp:  {}", fp);
    println!("  Your key fp:   {}", crate::crypto::public_key_fingerprint(keys.public()));
    println!("  New epoch:     {}", new_epoch);
    Ok(())
}

fn fetch_pending_kp(
    root: &Path,
    paths: &MlsGitPaths,
    member_id: &str,
) -> anyhow::Result<(Vec<u8>, Option<String>)> {
    let local_path = paths.pending_kp(member_id);
    if local_path.exists() {
        return Ok((std::fs::read(&local_path)?, None));
    }

    let branch = format!("welcome/{}", member_id);
    if super::has_origin(root) {
        let _ = git::git_run(
            root,
            &["fetch", "origin", &format!("refs/heads/{}:refs/remotes/origin/{}", branch, branch)],
        );
    }

    let kp_rel = format!(".mlsgit/pending/{}.kp", member_id);
    let kp_bytes = git::show_rev_blob(root, &format!("origin/{}", branch), &kp_rel)
        .or_else(|_| git::show_rev_blob(root, &branch, &kp_rel))
        .map_err(|_| anyhow::anyhow!("no pending KeyPackage found for member '{}'", member_id))?;

    Ok((kp_bytes, Some(branch)))
}

fn push_welcome_to_branch(
    root: &Path,
    paths: &MlsGitPaths,
    member_id: &str,
    welcome_bytes: &[u8],
    branch: &str,
) -> anyhow::Result<()> {
    let wt_dir = paths.local_dir().join("tmp-welcome-wt");
    let _ = git::git_run(root, &["worktree", "remove", "--force", &wt_dir.to_string_lossy()]);
    let _ = std::fs::remove_dir_all(&wt_dir);

    let start_ref = if git::git_run(root, &["rev-parse", "--verify", &format!("origin/{}", branch)]).is_ok() {
        format!("origin/{}", branch)
    } else {
        branch.to_string()
    };

    git::git_run(
        root,
        &[
            "-c",
            "filter.mlsgit.required=false",
            "-c",
            "filter.mlsgit.process=",
            "-c",
            "filter.mlsgit.clean=cat",
            "-c",
            "filter.mlsgit.smudge=cat",
            "worktree",
            "add",
            "--detach",
            &wt_dir.to_string_lossy(),
            &start_ref,
        ],
    )?;

    let res = (|| -> anyhow::Result<()> {
        let wt_paths = MlsGitPaths::new(&wt_dir);
        std::fs::create_dir_all(wt_paths.welcome_dir())?;
        std::fs::write(wt_paths.welcome_file(member_id), welcome_bytes)?;
        let rel = format!(".mlsgit/welcome/{}.mls", member_id);
        git::git_run(
            &wt_dir,
            &[
                "-c",
                "filter.mlsgit.required=false",
                "-c",
                "filter.mlsgit.process=",
                "-c",
                "filter.mlsgit.clean=cat",
                "-c",
                "filter.mlsgit.smudge=cat",
                "add",
                &rel,
            ],
        )?;
        git::git_run(
            &wt_dir,
            &[
                "-c",
                "filter.mlsgit.required=false",
                "-c",
                "filter.mlsgit.process=",
                "-c",
                "filter.mlsgit.clean=cat",
                "-c",
                "filter.mlsgit.smudge=cat",
                "commit",
                "--no-verify",
                "--no-gpg-sign",
                "-m",
                &format!("mlsgit: welcome {}", member_id),
            ],
        )?;
        if super::has_origin(root) {
            git::git_run(&wt_dir, &["push", "origin", &format!("HEAD:refs/heads/{}", branch)])?;
        } else {
            git::git_run(&wt_dir, &["branch", "-f", branch, "HEAD"])?;
        }
        Ok(())
    })();

    let _ = git::git_run(root, &["worktree", "remove", "--force", &wt_dir.to_string_lossy()]);
    let _ = std::fs::remove_dir_all(&wt_dir);
    res
}
