use std::collections::HashSet;
use std::path::Path;

use crate::config::{LocalIdentity, RepoConfig};
use crate::git;
use crate::mls::{self, SqliteProvider};
use crate::paths::MlsGitPaths;

/// List active group members directly from the authenticated OpenMLS roster.
pub fn ls(root: &Path) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    let config = RepoConfig::read(&paths.config_toml())?;
    let group_id = config.group_id_bytes()?;
    let identity = LocalIdentity::read(&paths.identity_toml())?;

    let storage_key = crate::keychain::resolve_storage_key(&paths, &identity)?;
    let provider = SqliteProvider::open(&paths.mls_sqlite(), &storage_key)?;
    let group = mls::load_group(&provider, &group_id)?;
    let roster = mls::roster(&group)?;
    let awaiting = awaiting_join_ids(root, &paths);

    println!("Group {} (epoch {}):", config.group_id, group.epoch().as_u64());
    for m in &roster {
        let mut tags = Vec::new();
        if m.member_id == identity.member_id {
            tags.push("you");
        }
        if awaiting.contains(&m.member_id) {
            tags.push("awaiting join");
        }
        let fp = crate::crypto::public_key_fingerprint(&m.signature_key);
        if tags.is_empty() {
            println!("  {} - {} [{}]", m.member_id, m.name, fp);
        } else {
            println!("  {} - {} ({}) [{}]", m.member_id, m.name, tags.join(", "), fp);
        }
    }
    Ok(())
}

/// Find member IDs whose `welcome/<id>` handshake branch or local welcome file still exists.
fn awaiting_join_ids(root: &Path, paths: &MlsGitPaths) -> HashSet<String> {
    let mut ids = HashSet::new();
    if let Ok(refs) = git::git_run(
        root,
        &["for-each-ref", "--format=%(refname:short)", "refs/remotes/origin/welcome/"],
    ) {
        for r in refs.lines().map(str::trim) {
            if let Some(id) = r.strip_prefix("origin/welcome/") {
                ids.insert(id.to_string());
            }
        }
    }
    if let Ok(entries) = std::fs::read_dir(paths.welcome_dir()) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if let Some(id) = name.to_string_lossy().strip_suffix(".mls") {
                ids.insert(id.to_string());
            }
        }
    }
    ids
}
