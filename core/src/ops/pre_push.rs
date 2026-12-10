use std::path::Path;

use crate::git;

const ZERO_SHA: &str = "0000000000000000000000000000000000000000";

/// Airlock `pre-push` hook: blocks pushing any unencrypted content, private files, or unsealed commits.
pub fn pre_push(root: &Path, stdin_lines: &str) -> anyhow::Result<()> {
    for line in stdin_lines.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let (_local_ref, local_sha, remote_ref, remote_sha) =
            (parts[0], parts[1], parts[2], parts[3]);

        // Allow branch deletions.
        if local_sha == ZERO_SHA {
            continue;
        }

        // Transient welcome/* handshake branches are unsigned, but may ONLY touch pending/welcome files.
        if remote_ref.starts_with("refs/heads/welcome/") {
            verify_welcome_branch_push(root, local_sha, remote_sha)?;
            continue;
        }

        let range = if remote_sha == ZERO_SHA {
            local_sha.to_string()
        } else {
            format!("{}..{}", remote_sha, local_sha)
        };
        let rev_list = git::git_run(root, &["rev-list", &range])?;
        for sha in rev_list.lines().map(str::trim).filter(|s| !s.is_empty()) {
            super::verify::verify_revision(root, sha, false).map_err(|e| {
                anyhow::anyhow!(
                    "pre-push blocked commit {}: {}\n\
                     (if committed with --no-gpg-sign, re-sign via `git commit --amend --no-edit`)",
                    &sha[..8.min(sha.len())],
                    e
                )
            })?;
        }
    }
    Ok(())
}

fn verify_welcome_branch_push(
    root: &Path,
    local_sha: &str,
    remote_sha: &str,
) -> anyhow::Result<()> {
    let base = if remote_sha == ZERO_SHA {
        format!("{}^", local_sha)
    } else {
        remote_sha.to_string()
    };
    let changed = git::git_run(root, &["diff", "--name-only", &base, local_sha])?;
    for path in changed.lines().map(str::trim).filter(|s| !s.is_empty()) {
        let allowed = (path.starts_with(".mlsgit/pending/") && path.ends_with(".kp"))
            || (path.starts_with(".mlsgit/welcome/") && path.ends_with(".mls"));
        if !allowed {
            anyhow::bail!(
                "pre-push blocked: welcome branch may only modify .mlsgit/pending/*.kp or .mlsgit/welcome/*.mls, found '{}'",
                path
            );
        }
    }
    Ok(())
}
