use std::collections::HashSet;
use std::path::Path;

use crate::config::RepoConfig;
use crate::crypto::key_package_fingerprint;
use crate::git;
use crate::mls::{self, SqliteProvider};
use crate::paths::MlsGitPaths;

/// List pending join requests (local and remote `welcome/*` branches) with KeyPackage fingerprints.
pub fn review(root: &Path) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    let active_ids = load_active_member_ids(&paths);
    let mut found = false;

    // Check local pending KeyPackages first.
    if paths.pending_dir().exists() {
        for entry in std::fs::read_dir(paths.pending_dir())? {
            let path = entry?.path();
            if path.extension().and_then(|s| s.to_str()) == Some("kp") {
                let kp_bytes = std::fs::read(&path)?;
                let cred = mls::inspect_key_package(&kp_bytes)?;
                let fp = key_package_fingerprint(&kp_bytes);
                let status = if paths.welcome_file(&cred.member_id).exists()
                    || active_ids.contains(&cred.member_id)
                {
                    "welcomed — awaiting join, local"
                } else {
                    "pending, local"
                };
                println!("  {} - {} ({})", cred.member_id, cred.name, status);
                println!("    fingerprint: {}", fp);
                found = true;
            }
        }
    }

    // Fetch and inspect remote welcome/* branches.
    if super::has_origin(root) {
        let _ = git::git_run(
            root,
            &["fetch", "origin", "refs/heads/welcome/*:refs/remotes/origin/welcome/*"],
        );
    }

    if let Ok(refs) = git::git_run(
        root,
        &["for-each-ref", "--format=%(refname:short)", "refs/remotes/origin/welcome/"],
    ) {
        for ref_name in refs.lines().map(str::trim).filter(|s| !s.is_empty()) {
            let Some(member_id) = ref_name.strip_prefix("origin/welcome/") else {
                continue;
            };
            let kp_path = format!(".mlsgit/pending/{}.kp", member_id);
            if let Ok(kp_bytes) = git::show_rev_blob(root, ref_name, &kp_path) {
                let cred = mls::inspect_key_package(&kp_bytes)?;
                let fp = key_package_fingerprint(&kp_bytes);
                let welcome_path = format!(".mlsgit/welcome/{}.mls", member_id);
                let is_welcomed = git::show_rev_blob(root, ref_name, &welcome_path).is_ok()
                    || active_ids.contains(&cred.member_id);
                let status = if is_welcomed {
                    format!("welcomed — awaiting join, branch welcome/{}", member_id)
                } else {
                    format!("pending, branch welcome/{}", member_id)
                };
                println!("  {} - {} ({})", cred.member_id, cred.name, status);
                println!("    fingerprint: {}", fp);
                found = true;
            }
        }
    }

    if !found {
        println!("No pending join requests.");
    }
    Ok(())
}

fn load_active_member_ids(paths: &MlsGitPaths) -> HashSet<String> {
    let Ok(config) = RepoConfig::read(&paths.config_toml()) else {
        return HashSet::new();
    };
    let Ok(gid) = config.group_id_bytes() else {
        return HashSet::new();
    };
    let Ok(identity) = crate::config::LocalIdentity::read(&paths.identity_toml()) else {
        return HashSet::new();
    };
    let Ok(storage_key) = crate::keychain::resolve_storage_key(paths, &identity) else {
        return HashSet::new();
    };
    let Ok(provider) = SqliteProvider::open(&paths.mls_sqlite(), &storage_key) else {
        return HashSet::new();
    };
    let Ok(group) = mls::load_group(&provider, &gid) else {
        return HashSet::new();
    };
    mls::roster(&group)
        .map(|r| r.into_iter().map(|m| m.member_id).collect())
        .unwrap_or_default()
}
