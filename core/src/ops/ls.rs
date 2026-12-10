use std::path::Path;

use crate::config::{LocalIdentity, RepoConfig};
use crate::mls::{self, SqliteProvider};
use crate::paths::MlsGitPaths;

/// List active group members directly from the authenticated OpenMLS roster.
pub fn ls(root: &Path) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    let config = RepoConfig::read(&paths.config_toml())?;
    let group_id = config.group_id_bytes()?;
    let identity = LocalIdentity::read(&paths.identity_toml())?;

    let provider = SqliteProvider::open(&paths.mls_sqlite())?;
    let group = mls::load_group(&provider, &group_id)?;
    let roster = mls::roster(&group)?;

    println!("Group {} (epoch {}):", config.group_id, group.epoch().as_u64());
    for m in &roster {
        let you = if m.member_id == identity.member_id {
            " (you)"
        } else {
            ""
        };
        println!("  {} - {}{}", m.member_id, m.name, you);
    }
    Ok(())
}
