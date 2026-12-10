use std::path::{Path, PathBuf};

/// All tracked (.mlsgit/) and local (.git/mlsgit/) paths for an mlsgit repo.
#[derive(Debug, Clone)]
pub struct MlsGitPaths {
    pub root: PathBuf,
    git_dir: PathBuf,
}

impl MlsGitPaths {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let git_dir = resolve_git_dir(&root);
        Self { root, git_dir }
    }

    // Tracked paths under .mlsgit/
    pub fn mlsgit_dir(&self) -> PathBuf { self.root.join(".mlsgit") }
    pub fn mlsgit_gitattributes(&self) -> PathBuf { self.mlsgit_dir().join(".gitattributes") }
    pub fn config_toml(&self) -> PathBuf { self.mlsgit_dir().join("config.toml") }
    pub fn epoch_keys(&self) -> PathBuf { self.mlsgit_dir().join("epoch_keys.enc") }
    pub fn commits_dir(&self) -> PathBuf { self.mlsgit_dir().join("commits") }
    pub fn pending_dir(&self) -> PathBuf { self.mlsgit_dir().join("pending") }
    pub fn welcome_dir(&self) -> PathBuf { self.mlsgit_dir().join("welcome") }

    pub fn commit_file(&self, epoch: u64) -> PathBuf {
        self.commits_dir().join(format!("{:08}.mls", epoch))
    }

    pub fn pending_kp(&self, member_id: &str) -> PathBuf {
        self.pending_dir().join(format!("{}.kp", member_id))
    }

    pub fn welcome_file(&self, member_id: &str) -> PathBuf {
        self.welcome_dir().join(format!("{}.mls", member_id))
    }

    // Local untracked paths under <git_dir>/mlsgit/
    pub fn local_dir(&self) -> PathBuf { self.git_dir.join("mlsgit") }
    pub fn mls_sqlite(&self) -> PathBuf { self.local_dir().join("mls.sqlite") }
    pub fn identity_toml(&self) -> PathBuf { self.local_dir().join("identity.toml") }
    pub fn gpg_wrapper(&self) -> PathBuf { self.local_dir().join("gpg-sign.sh") }
    pub fn sync_lock(&self) -> PathBuf { self.local_dir().join("sync.lock") }
    pub fn agent_sock(&self) -> PathBuf { self.local_dir().join("agent.sock") }
    pub fn cache_dir(&self) -> PathBuf { self.local_dir().join("cache") }

    pub fn cache_plain(&self, file_path: &str) -> PathBuf {
        self.cache_dir().join(format!("{}.plain", file_path))
    }

    pub fn cache_ct(&self, file_path: &str) -> PathBuf {
        self.cache_dir().join(format!("{}.ct", file_path))
    }

    // Repo-root paths
    pub fn root_gitattributes(&self) -> PathBuf { self.root.join(".gitattributes") }
    pub fn gitignore(&self) -> PathBuf { self.root.join(".gitignore") }

    /// Create tracked and local directories idempotently.
    pub fn ensure_dirs(&self) -> anyhow::Result<()> {
        for dir in [
            self.mlsgit_dir(),
            self.commits_dir(),
            self.local_dir(),
            self.cache_dir(),
        ] {
            std::fs::create_dir_all(dir)?;
        }
        Ok(())
    }

    /// List sorted epoch numbers from .mlsgit/commits/*.mls.
    pub fn list_commit_epochs(&self) -> anyhow::Result<Vec<u64>> {
        let dir = self.commits_dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut epochs = Vec::new();
        for entry in std::fs::read_dir(&dir)? {
            let name = entry?.file_name();
            if let Some(stem) = name.to_string_lossy().strip_suffix(".mls") {
                if let Ok(epoch) = stem.parse::<u64>() {
                    epochs.push(epoch);
                }
            }
        }
        epochs.sort_unstable();
        Ok(epochs)
    }
}

/// Resolve the common `.git` directory (handles both standard repos and git worktrees).
fn resolve_git_dir(root: &Path) -> PathBuf {
    let dot_git = root.join(".git");
    if dot_git.is_file() {
        if let Ok(content) = std::fs::read_to_string(&dot_git) {
            if let Some(rel) = content.trim().strip_prefix("gitdir:") {
                let p = PathBuf::from(rel.trim());
                let git_dir = if p.is_absolute() { p } else { root.join(p) };
                // Follow `commondir` if this is a linked worktree so local MLS state is shared.
                let common = git_dir.join("commondir");
                if let Ok(common_rel) = std::fs::read_to_string(&common) {
                    let cp = PathBuf::from(common_rel.trim());
                    return if cp.is_absolute() { cp } else { git_dir.join(cp) };
                }
                return git_dir;
            }
        }
    }
    dot_git
}
