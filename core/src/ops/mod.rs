pub mod attach;
pub mod audit;
pub mod backup;
pub mod init;
pub mod join;
pub mod ls;
pub mod pre_commit;
pub mod pre_push;
pub mod remove;
pub mod review;
pub mod sign;
pub mod sync;
pub mod unlock;
pub mod update;
pub mod verify;
pub mod welcome;

use std::path::Path;

use crate::git;
use crate::paths::MlsGitPaths;

/// Stage `.mlsgit/` (plus optional extra paths) and commit (auto-sealed via `gpg.program`).
pub(crate) fn commit_sealed(root: &Path, extra_paths: &[&str], message: &str) -> anyhow::Result<()> {
    git::git_run(root, &["add", ".mlsgit/"])?;
    for p in extra_paths {
        git::git_run(root, &["add", p])?;
    }
    if git::git_run(root, &["diff", "--cached", "--quiet"]).is_ok() {
        return Ok(());
    }
    git::git_run(root, &["commit", "-m", message])?;
    Ok(())
}

/// True if the repo has a configured `origin` remote.
pub(crate) fn has_origin(root: &Path) -> bool {
    git::git_run(root, &["remote", "get-url", "origin"]).is_ok()
}

/// Ensure the caller is on the main branch and has no unprocessed commits on disk.
pub(crate) fn ensure_ready_for_epoch_change(
    root: &Path,
    paths: &MlsGitPaths,
    local_epoch: u64,
) -> anyhow::Result<String> {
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
        if latest > local_epoch {
            anyhow::bail!(
                "local MLS state is at epoch {} behind repo epoch {}; run `mlsgit sync` first",
                local_epoch,
                latest
            );
        }
    }
    Ok(main_branch)
}

/// Snapshot mls.sqlite and HEAD before an epoch change so failed CAS pushes roll back cleanly.
pub(crate) struct EpochRollbackGuard {
    root: std::path::PathBuf,
    db_path: std::path::PathBuf,
    bak_path: std::path::PathBuf,
    old_head: String,
    committed: bool,
}

impl EpochRollbackGuard {
    pub fn begin(root: &Path, paths: &MlsGitPaths) -> anyhow::Result<Self> {
        let db_path = paths.mls_sqlite();
        let bak_path = paths.state_dir().join("mls.sqlite.bak");
        std::fs::copy(&db_path, &bak_path)?;
        let old_head = git::head_commit(root);
        Ok(Self {
            root: root.to_path_buf(),
            db_path,
            bak_path,
            old_head,
            committed: false,
        })
    }

    pub fn commit(mut self) {
        self.committed = true;
        let _ = std::fs::remove_file(&self.bak_path);
    }

    pub fn rollback(mut self) {
        self.committed = true;
        let _ = std::fs::copy(&self.bak_path, &self.db_path);
        let _ = std::fs::remove_file(&self.bak_path);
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
            if !self.old_head.is_empty() {
                let _ = git::git_run(&self.root, &["reset", "--hard", &self.old_head]);
            }
        }
    }
}
