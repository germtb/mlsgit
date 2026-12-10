use std::path::Path;

use crate::config::{LocalIdentity, RepoConfig};
use crate::git;
use crate::paths::MlsGitPaths;

/// Re-attach a fresh clone on this machine to existing local MLS group state (~/.mlsgit/groups/<gid>/).
pub fn attach(root: &Path) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    if !paths.config_toml().exists() {
        anyhow::bail!("this repository is not initialized with mlsgit");
    }
    if !paths.mls_sqlite().exists() || !paths.identity_toml().exists() {
        anyhow::bail!(
            "no existing local MLS state for this group on this machine.\n\
             Run `mlsgit join --name <name>` to request access as a new device, \
             or `mlsgit restore <backup-file>` to restore from a backup."
        );
    }

    let config = RepoConfig::read(&paths.config_toml())?;
    let identity = LocalIdentity::read(&paths.identity_toml())?;
    if identity.group_id != config.group_id {
        anyhow::bail!(
            "local identity for this group is incomplete (run `mlsgit join` to complete onboarding)"
        );
    }

    // Install per-checkout git filters, diff/merge drivers, gpg.program, and hooks.
    std::fs::create_dir_all(paths.cache_dir())?;
    let binary = git::resolve_binary()?;
    git::install_git_config(root, &binary)?;
    git::install_hooks(root, &binary)?;

    // Sync any newer MLS commits, decrypt working tree, and verify HEAD.
    let _ctx = crate::filter::load_context(&paths)?;
    git::recheckout_content_files(root)?;
    super::verify::verify(root)?;

    println!("Attached checkout to existing MLS identity '{}' ({})", identity.name, identity.member_id);
    Ok(())
}
