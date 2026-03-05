use std::path::PathBuf;

/// All file path derivations for an mlsgit repository.
#[derive(Debug, Clone)]
pub struct MlsGitPaths {
    pub root: PathBuf,
}

impl MlsGitPaths {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    // === Committed paths (tracked in git, under .mlsgit/) ===

    pub fn mlsgit_dir(&self) -> PathBuf {
        self.root.join(".mlsgit")
    }

    pub fn config_toml(&self) -> PathBuf {
        self.mlsgit_dir().join("config.toml")
    }

    pub fn epoch_toml(&self) -> PathBuf {
        self.mlsgit_dir().join("epoch.toml")
    }

    pub fn members_dir(&self) -> PathBuf {
        self.mlsgit_dir().join("members")
    }

    pub fn pending_dir(&self) -> PathBuf {
        self.mlsgit_dir().join("pending")
    }

    pub fn group_dir(&self) -> PathBuf {
        self.mlsgit_dir().join("group")
    }

    pub fn group_state(&self) -> PathBuf {
        self.group_dir().join("state.b64")
    }

    pub fn welcome_dir(&self) -> PathBuf {
        self.group_dir().join("welcome")
    }

    pub fn commits_dir(&self) -> PathBuf {
        self.group_dir().join("commits")
    }

    pub fn epoch_keys(&self) -> PathBuf {
        self.mlsgit_dir().join("epoch_keys.b64")
    }

    pub fn merkle_toml(&self) -> PathBuf {
        self.mlsgit_dir().join("merkle.toml")
    }

    pub fn mlsgit_gitattributes(&self) -> PathBuf {
        self.mlsgit_dir().join(".gitattributes")
    }

    pub fn member_toml(&self, id: &str) -> PathBuf {
        self.members_dir().join(format!("{}.toml", id))
    }

    pub fn member_keypackage(&self, id: &str) -> PathBuf {
        self.members_dir().join(format!("{}.keypackage.b64", id))
    }

    pub fn pending_request(&self, id: &str) -> PathBuf {
        self.pending_dir().join(format!("{}.request.toml", id))
    }

    pub fn welcome_file(&self, id: &str) -> PathBuf {
        self.welcome_dir().join(format!("{}.welcome.b64", id))
    }

    pub fn commit_file(&self, epoch: u64) -> PathBuf {
        self.commits_dir().join(format!("{}.commit.b64", epoch))
    }

    // === Local paths (NOT tracked, under .git/mlsgit/) ===

    pub fn local_dir(&self) -> PathBuf {
        self.root.join(".git").join("mlsgit")
    }

    pub fn identity_toml(&self) -> PathBuf {
        self.local_dir().join("identity.toml")
    }

    pub fn mls_state(&self) -> PathBuf {
        self.local_dir().join("mls_state.b64")
    }

    pub fn signing_key_bin(&self) -> PathBuf {
        self.local_dir().join("signing_key.bin")
    }

    pub fn key_state(&self) -> PathBuf {
        self.local_dir().join("key_state.b64")
    }

    pub fn cache_dir(&self) -> PathBuf {
        self.local_dir().join("cache")
    }

    pub fn cache_plain(&self, file_path: &str) -> PathBuf {
        self.cache_dir().join(format!("{}.plain", file_path))
    }

    pub fn cache_ct(&self, file_path: &str) -> PathBuf {
        self.cache_dir().join(format!("{}.ct", file_path))
    }

    // === Repo-root paths ===

    pub fn root_gitattributes(&self) -> PathBuf {
        self.root.join(".gitattributes")
    }

    pub fn gitignore(&self) -> PathBuf {
        self.root.join(".gitignore")
    }

    /// Create all required directories (idempotent).
    pub fn ensure_dirs(&self) -> anyhow::Result<()> {
        let dirs = [
            self.mlsgit_dir(),
            self.members_dir(),
            self.pending_dir(),
            self.group_dir(),
            self.welcome_dir(),
            self.commits_dir(),
            self.local_dir(),
            self.cache_dir(),
        ];
        for dir in &dirs {
            std::fs::create_dir_all(dir)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn test_paths() {
        let p = MlsGitPaths::new("/repo");
        assert_eq!(p.config_toml(), Path::new("/repo/.mlsgit/config.toml"));
        assert_eq!(p.member_toml("abc"), Path::new("/repo/.mlsgit/members/abc.toml"));
        assert_eq!(p.commit_file(5), Path::new("/repo/.mlsgit/group/commits/5.commit.b64"));
        assert_eq!(p.identity_toml(), Path::new("/repo/.git/mlsgit/identity.toml"));
        assert_eq!(p.cache_plain("src/main.rs"), Path::new("/repo/.git/mlsgit/cache/src/main.rs.plain"));
    }
}
