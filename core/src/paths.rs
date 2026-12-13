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
        Self { root, git_dir, state_dir }
    }

    pub fn with_group_id(root: impl Into<PathBuf>, group_id: &[u8]) -> Self {
        let root = root.into();
        let git_dir = resolve_git_dir(&root);
        let state_dir = resolve_state_dir(&root, &git_dir, Some(group_id));
        Self { root, git_dir, state_dir }
    }

    // Tracked paths under .mlsgit/
    pub fn mlsgit_dir(&self) -> PathBuf { self.root.join(".mlsgit") }
    pub fn mlsgit_gitattributes(&self) -> PathBuf { self.mlsgit_dir().join(".gitattributes") }
    pub fn config_toml(&self) -> PathBuf { self.mlsgit_dir().join("config.toml") }
    pub fn pending_dir(&self) -> PathBuf { self.mlsgit_dir().join("pending") }
    pub fn pending_kp(&self, member_id: &str) -> PathBuf {
        self.pending_dir().join(format!("{}.kp", member_id))
    }

    // Persistent per-group local state (~/.mlsgit/groups/<gid_hex>/)
    pub fn state_dir(&self) -> PathBuf { self.state_dir.clone() }
    pub fn mls_sqlite(&self) -> PathBuf { self.state_dir.join("mls.sqlite") }
    pub fn identity_toml(&self) -> PathBuf { self.state_dir.join("identity.toml") }
    pub fn secrets_cache(&self) -> PathBuf { self.state_dir.join("secrets_cache.enc") }
    pub fn sync_lock(&self) -> PathBuf { self.state_dir.join("sync.lock") }

    // Per-checkout untracked paths under <git_dir>/mlsgit/
    pub fn git_dir(&self) -> &Path { &self.git_dir }
    pub fn local_dir(&self) -> PathBuf { self.git_dir.join("mlsgit") }
    pub fn local_group_id_pin(&self) -> PathBuf { self.local_dir().join("group_id") }
    pub fn local_verified_main(&self) -> PathBuf { self.local_dir().join("verified_main") }
    pub fn tmp_dir(&self) -> PathBuf { self.local_dir().join("tmp") }

    /// Pin this checkout's immutable `group_id` inside `.git/mlsgit/group_id` (outside working tree)
    /// so a malicious server deleting `.mlsgit/config.toml` NEVER triggers fail-open plaintext checkout.
    pub fn pin_local_group_id(&self, group_id_b64: &str) -> anyhow::Result<()> {
        write_file_0600(&self.local_group_id_pin(), group_id_b64.as_bytes())
    }

    /// Read repo-local `(max_verified_epoch, last_verified_main_oid)` from `<git_dir>/mlsgit/verified_main`
    /// (isolated per checkout/worktree so multiple local clones on one machine never conflict!).
    pub fn read_verified_main(&self) -> (u64, String) {
        let Ok(raw) = std::fs::read_to_string(self.local_verified_main()) else {
            return (0, String::new());
        };
        let mut lines = raw.lines();
        let ep = lines.next().and_then(|s| s.trim().parse::<u64>().ok()).unwrap_or(0);
        let oid = lines.next().map(|s| s.trim().to_string()).unwrap_or_default();
        (ep, oid)
    }

    /// Atomically persist repo-local `(max_verified_epoch, last_verified_main_oid)`.
    pub fn write_verified_main(&self, max_epoch: u64, main_oid: &str) -> anyhow::Result<()> {
        let content = format!("{}\n{}\n", max_epoch, main_oid);
        write_file_0600(&self.local_verified_main(), content.as_bytes())
    }
    pub fn gpg_wrapper(&self) -> PathBuf {
        #[cfg(windows)]
        { self.local_dir().join("gpg-sign.cmd") }
        #[cfg(not(windows))]
        { self.local_dir().join("gpg-sign.sh") }
    }

    pub fn root_gitattributes(&self) -> PathBuf { self.root.join(".gitattributes") }
    pub fn gitignore(&self) -> PathBuf { self.root.join(".gitignore") }

    pub fn ensure_dirs(&self) -> anyhow::Result<()> {
        for dir in [self.mlsgit_dir(), self.state_dir(), self.local_dir()] {
            std::fs::create_dir_all(dir)?;
        }
        Ok(())
    }
}

/// Base directory for persistent per-user state (`$MLSGIT_HOME`, or `~/.mlsgit`).
pub fn mlsgit_home_dir() -> PathBuf {
    if let Ok(home) = std::env::var("MLSGIT_HOME") {
        if !home.is_empty() {
            return PathBuf::from(home);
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

/// Atomically create/replace a sensitive file with `0600` owner-only permissions from birth:
/// writes to a unique sibling temp file (`mode(0o600)`), calls `sync_all()`, then atomically
/// `rename()`s into place so a mid-write crash or `SIGKILL` can NEVER truncate or delete `path`!
pub fn write_file_0600(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("mlsgit");
    let tmp_path = path.with_file_name(format!(".{}.tmp.{}.{}", fname, std::process::id(), seq));

    let write_res = (|| -> anyhow::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    set_mode_0600(&tmp_path);
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e.into());
    }
    Ok(())
}

/// Enforce `0600` owner-only permissions on sensitive local files (Unix).
pub fn set_mode_0600(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn resolve_state_dir(root: &Path, git_dir: &Path, explicit_gid: Option<&[u8]>) -> PathBuf {
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    // Prefer locally pinned `<git_dir>/mlsgit/group_id` (immune to working-tree `.mlsgit/config.toml` deletion!),
    // falling back to `.mlsgit/config.toml` only on fresh unjoined checkouts.
    let gid_bytes = explicit_gid
        .map(|b| b.to_vec())
        .or_else(|| {
            std::fs::read_to_string(git_dir.join("mlsgit").join("group_id"))
                .ok()
                .and_then(|s| B64.decode(s.trim()).ok())
        })
        .or_else(|| {
            RepoConfig::read(&root.join(".mlsgit").join("config.toml"))
                .ok()
                .and_then(|c| c.group_id_bytes().ok())
        });
    match gid_bytes {
        Some(gid) => mlsgit_home_dir().join("groups").join(hex_encode(&gid)),
        None => git_dir.join("mlsgit"),
    }
}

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
