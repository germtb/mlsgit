use std::path::{Path, PathBuf};

use crate::config::RepoConfig;
use crate::crypto::hex_encode;

/// All tracked (.mlsgit/), per-checkout (.git/mlsgit/), and persistent per-group (~/.mlsgit/groups/<gid>/) paths.
#[derive(Debug, Clone)]
pub struct MlsGitPaths {
    pub root: PathBuf,
    git_dir: PathBuf,
    state_dir: PathBuf,
}

impl MlsGitPaths {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let git_dir = resolve_git_dir(&root);
        let state_dir = resolve_state_dir(&root, &git_dir, None);
        Self {
            root,
            git_dir,
            state_dir,
        }
    }

    /// Construct paths with an explicit `group_id` (used during `init` before `config.toml` exists).
    pub fn with_group_id(root: impl Into<PathBuf>, group_id: &[u8]) -> Self {
        let root = root.into();
        let git_dir = resolve_git_dir(&root);
        let state_dir = resolve_state_dir(&root, &git_dir, Some(group_id));
        Self {
            root,
            git_dir,
            state_dir,
        }
    }

    // Tracked paths under .mlsgit/
    pub fn mlsgit_dir(&self) -> PathBuf { self.root.join(".mlsgit") }
    pub fn mlsgit_gitattributes(&self) -> PathBuf { self.mlsgit_dir().join(".gitattributes") }
    pub fn config_toml(&self) -> PathBuf { self.mlsgit_dir().join("config.toml") }
    pub fn epoch_keys(&self) -> PathBuf { self.mlsgit_dir().join("epoch_keys.enc") }
    pub fn commits_dir(&self) -> PathBuf { self.mlsgit_dir().join("commits") }
    pub fn pending_dir(&self) -> PathBuf { self.mlsgit_dir().join("pending") }
    pub fn welcome_dir(&self) -> PathBuf { self.mlsgit_dir().join("welcome") }
    pub fn recovery_dir(&self) -> PathBuf { self.mlsgit_dir().join("recovery") }

    pub fn commit_file(&self, epoch: u64) -> PathBuf {
        self.commits_dir().join(format!("{:08}.mls", epoch))
    }

    pub fn recovery_file(&self, id: &str) -> PathBuf {
        self.recovery_dir().join(format!("{}.enc", id))
    }

    pub fn pending_kp(&self, member_id: &str) -> PathBuf {
        self.pending_dir().join(format!("{}.kp", member_id))
    }

    pub fn welcome_file(&self, member_id: &str) -> PathBuf {
        self.welcome_dir().join(format!("{}.mls", member_id))
    }

    // Persistent per-group local state (survives `rm -rf repo && git clone` on the same machine).
    pub fn state_dir(&self) -> PathBuf { self.state_dir.clone() }
    pub fn mls_sqlite(&self) -> PathBuf { self.state_dir.join("mls.sqlite") }
    pub fn identity_toml(&self) -> PathBuf { self.state_dir.join("identity.toml") }
    pub fn sync_lock(&self) -> PathBuf { self.state_dir.join("sync.lock") }
    pub fn agent_sock(&self) -> PathBuf {
        #[cfg(unix)]
        {
            use sha2::{Digest, Sha256};
            let digest = Sha256::digest(self.state_dir.to_string_lossy().as_bytes());
            let tag = hex_encode(&digest[..8]);
            // 1. Respect explicit runtime dir (useful in sandboxes/containers).
            if let Ok(dir) = std::env::var("MLSGIT_RUNTIME_DIR") {
                if !dir.is_empty() {
                    return PathBuf::from(dir).join(format!("mlsgit-{}.sock", tag));
                }
            }
            // 2. Prefer state_dir/a.sock when it fits macOS's 104-byte `sun_path` limit (sandbox-friendly).
            let local_sock = self.state_dir.join("a.sock");
            if local_sock.to_string_lossy().len() <= 100 {
                return local_sock;
            }
            // 3. Fallback to short /tmp path when state_dir is deeply nested.
            PathBuf::from(format!("/tmp/mlsgit-{}.sock", tag))
        }
        #[cfg(not(unix))]
        {
            self.state_dir.join("agent.port")
        }
    }

    // Per-checkout untracked paths under <git_dir>/mlsgit/
    pub fn local_dir(&self) -> PathBuf { self.git_dir.join("mlsgit") }
    pub fn gpg_wrapper(&self) -> PathBuf {
        #[cfg(windows)]
        {
            self.local_dir().join("gpg-sign.cmd")
        }
        #[cfg(not(windows))]
        {
            self.local_dir().join("gpg-sign.sh")
        }
    }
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

    /// Create tracked, per-group, and per-checkout directories idempotently.
    pub fn ensure_dirs(&self) -> anyhow::Result<()> {
        for dir in [
            self.mlsgit_dir(),
            self.commits_dir(),
            self.state_dir(),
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

/// Resolve base mlsgit home directory (`MLSGIT_HOME` env override, else `~/.mlsgit`).
pub fn mlsgit_home_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("MLSGIT_HOME") {
        if !custom.is_empty() {
            return PathBuf::from(custom);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".mlsgit");
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        return PathBuf::from(profile).join(".mlsgit");
    }
    PathBuf::from(".mlsgit-home")
}

fn resolve_state_dir(root: &Path, git_dir: &Path, explicit_gid: Option<&[u8]>) -> PathBuf {
    let gid_bytes = explicit_gid.map(|b| b.to_vec()).or_else(|| {
        RepoConfig::read(&root.join(".mlsgit").join("config.toml"))
            .ok()
            .and_then(|c| c.group_id_bytes().ok())
    });
    match gid_bytes {
        Some(gid) => mlsgit_home_dir().join("groups").join(hex_encode(&gid)),
        None => git_dir.join("mlsgit"),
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
