use crate::git;
use crate::paths::MlsGitPaths;
use crate::storage;

/// Review pending join requests (local + remote welcome branches).
pub fn review(root: &std::path::Path) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    let mut found = false;

    // Check local pending requests
    let local_ids = storage::pending::list_pending_ids(&paths.pending_dir())?;
    for id in &local_ids {
        let request = storage::pending::read_pending(&paths.pending_request(id))?;
        println!(
            "  {} - {} (local, {})",
            request.member_id,
            request.name,
            format_timestamp(request.timestamp),
        );
        found = true;
    }

    // Fetch and check remote welcome branches
    let _ = git::git_run(root, &["fetch", "origin", "refs/heads/welcome/*:refs/remotes/origin/welcome/*"]);

    // List remote welcome branches
    let refs_output = git::git_run(
        root,
        &["for-each-ref", "--format=%(refname:short)", "refs/remotes/origin/welcome/"],
    );

    if let Ok(refs) = refs_output {
        for ref_name in refs.lines() {
            let ref_name = ref_name.trim();
            if ref_name.is_empty() {
                continue;
            }

            // Extract member ID from branch name
            let branch_id = ref_name
                .strip_prefix("origin/welcome/")
                .unwrap_or(ref_name);

            // Skip if we already have this as a local request
            if local_ids.contains(&branch_id.to_string()) {
                continue;
            }

            // Try to read the pending request from the branch
            let spec = format!(
                "{}:.mlsgit/pending/{}.request.toml",
                ref_name, branch_id
            );
            if let Ok(content) = git::git_run(root, &["show", &spec]) {
                if let Ok(file) = toml::from_str::<toml::Value>(&content) {
                    if let Some(request) = file.get("request") {
                        let name = request
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown");
                        let timestamp = request
                            .get("timestamp")
                            .and_then(|v| v.as_integer())
                            .unwrap_or(0) as u64;
                        println!(
                            "  {} - {} (welcome branch, {})",
                            branch_id,
                            name,
                            format_timestamp(timestamp),
                        );
                        found = true;
                    }
                }
            }
        }
    }

    if !found {
        println!("No pending join requests.");
    }

    Ok(())
}

fn format_timestamp(ts: u64) -> String {
    if ts == 0 {
        return "unknown date".to_string();
    }
    format!("ts:{}", ts)
}
