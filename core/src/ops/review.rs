use std::path::Path;

use crate::crypto::key_package_fingerprint;
use crate::git;
use crate::mls;
use crate::paths::MlsGitPaths;

/// List pending join requests (local and remote `welcome/*` branches) with KeyPackage fingerprints.
pub fn review(root: &Path) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    let mut found = false;

    // Check local pending KeyPackages first.
    if paths.pending_dir().exists() {
        for entry in std::fs::read_dir(paths.pending_dir())? {
            let path = entry?.path();
            if path.extension().and_then(|s| s.to_str()) == Some("kp") {
                let kp_bytes = std::fs::read(&path)?;
                let cred = mls::inspect_key_package(&kp_bytes)?;
                let fp = key_package_fingerprint(&kp_bytes);
                println!("  {} - {} (local)", cred.member_id, cred.name);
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
                println!("  {} - {} (branch welcome/{})", cred.member_id, cred.name, member_id);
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
