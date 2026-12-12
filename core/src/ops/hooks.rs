use std::path::Path;

use crate::config::RepoConfig;
use crate::delta;
use crate::filter;
use crate::git;
use crate::paths::MlsGitPaths;

const ZERO_SHA: &str = "0000000000000000000000000000000000000000";
pub const COMMIT_MSG_PREFIX: &str = "mlsgit:box:";
pub const COMMIT_MSG_CONTEXT: &str = "mlsgit-commit-msg-v1";

/// `commit-msg` hook: automatically encrypts & signs commit messages via `mlsgit box`.
pub fn commit_msg(root: &Path, msg_file: &Path) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    if !paths.config_toml().exists() || !paths.identity_toml().exists() {
        return Ok(());
    }
    let identity = crate::config::LocalIdentity::read(&paths.identity_toml())?;
    if identity.group_id.is_empty() {
        return Ok(());
    }
    let raw = std::fs::read_to_string(msg_file)?;
    let cleaned: String = raw
        .lines()
        .filter(|l| !l.starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed.starts_with(COMMIT_MSG_PREFIX) {
        return Ok(());
    }
    let envelope = super::session::box_message(root, COMMIT_MSG_CONTEXT, trimmed.as_bytes())?;
    std::fs::write(msg_file, format!("{}{}\n", COMMIT_MSG_PREFIX, envelope))?;
    Ok(())
}

/// Interactive rebase sequence editor: decrypts `mlsgit:box:...` subjects in git's rebase todo list,
/// opens the user's editor (`$VISUAL` / `$EDITOR` / `vi`), and lets Git run the rebase seamlessly.
pub fn rebase_todo(root: &Path, todo_file: &Path) -> anyhow::Result<()> {
    let content = std::fs::read_to_string(todo_file)?;
    let mut rewritten = String::with_capacity(content.len());
    for line in content.lines() {
        if let Some(pos) = line.find(COMMIT_MSG_PREFIX) {
            let prefix = &line[..pos];
            let env_str = line[pos + COMMIT_MSG_PREFIX.len()..].trim();
            let decoded = super::session::unbox_message(
                root,
                Some(COMMIT_MSG_CONTEXT),
                true,
                env_str.as_bytes(),
            )
            .ok()
            .and_then(|m| m.plaintext)
            .map(|p| p.lines().next().unwrap_or("").to_string());
            if let Some(subj) = decoded {
                rewritten.push_str(prefix);
                rewritten.push_str(&subj);
                rewritten.push('\n');
                continue;
            }
        }
        rewritten.push_str(line);
        rewritten.push('\n');
    }
    std::fs::write(todo_file, &rewritten)?;

    let editor = std::env::var("MLSGIT_REBASE_EDITOR")
        .or_else(|_| std::env::var("VISUAL"))
        .or_else(|_| std::env::var("EDITOR"))
        .unwrap_or_else(|_| "vi".to_string());
    if editor == "true" || editor == ":" {
        return Ok(());
    }
    let status = std::process::Command::new("sh")
        .args(["-c", &format!("{} \"$1\"", editor), "mlsgit-rebase-editor", &todo_file.to_string_lossy()])
        .status()?;
    if !status.success() {
        anyhow::bail!("rebase editor '{}' exited with {}", editor, status);
    }
    Ok(())
}

/// Pre-commit hook: transparently re-encrypts staged `git mv` renamed content files under their new path.
pub fn pre_commit(root: &Path) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    if !paths.config_toml().exists() || !paths.identity_toml().exists() {
        return Ok(());
    }
    let config = RepoConfig::read(&paths.config_toml())?;
    let out = git::git_run(
        root,
        &["diff", "--cached", "--diff-filter=ACR", "--name-only", "-z"],
    )
    .unwrap_or_default();
    let mut needs_reencrypt = Vec::new();
    for path in out
        .split('\0')
        .filter(|s| !s.is_empty() && git::is_content_file(s) && !config.is_plaintext_allowed(s))
    {
        if let Ok(blob) = git::show_index_blob(root, path) {
            if delta::peek_path(&blob).is_some_and(|embedded| embedded != path) {
                needs_reencrypt.push(path);
            }
        }
    }
    if needs_reencrypt.is_empty() {
        return Ok(());
    }

    let ctx = filter::load_context(&paths)?;
    for path in needs_reencrypt {
        let disk = root.join(path);
        if !disk.is_file() {
            continue;
        }
        let plaintext = std::fs::read(&disk)?;
        let ct = delta::encrypt_full(&plaintext, &ctx.epoch_secret, &ctx.group_id, path, ctx.epoch)?;
        let oid = git::hash_object_write(root, ct.as_bytes())?;
        let mode = git::index_file_mode(root, path)?;
        git::git_run(
            root,
            &["update-index", "--cacheinfo", &format!("{},{},{}", mode, oid, path)],
        )?;
        filter::cache_put(&paths, path, &plaintext, &ct)?;
    }
    Ok(())
}

/// Pre-push airlock hook: blocks pushing unencrypted content, private files, or unsealed commits.
pub fn pre_push(root: &Path, stdin_lines: &str) -> anyhow::Result<()> {
    for line in stdin_lines.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 || parts[1] == ZERO_SHA {
            continue;
        }
        let (local_sha, remote_ref, remote_sha) = (parts[1], parts[2], parts[3]);

        if remote_ref.starts_with("refs/heads/welcome/") {
            // Inspect EVERY commit being pushed on welcome/* (prevents multi-commit plaintext smuggling).
            let range = if remote_sha == ZERO_SHA {
                let main_ref = git::get_main_branch(root)
                    .ok()
                    .and_then(|m| {
                        let origin_m = format!("origin/{}", m);
                        if git::git_run(root, &["rev-parse", "--verify", &origin_m]).is_ok() {
                            Some(origin_m)
                        } else if git::git_run(root, &["rev-parse", "--verify", &m]).is_ok() {
                            Some(m)
                        } else {
                            None
                        }
                    });
                match main_ref {
                    Some(m) => format!("{}..{}", m, local_sha),
                    None => local_sha.to_string(),
                }
            } else {
                format!("{}..{}", remote_sha, local_sha)
            };
            for sha in git::git_run(root, &["rev-list", &range])?
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let changed = git::git_run(
                    root,
                    &["diff-tree", "--no-commit-id", "--name-only", "-r", "--root", sha],
                )?;
                for path in changed.lines().map(str::trim).filter(|s| !s.is_empty()) {
                    let allowed = (path.starts_with(".mlsgit/pending/") && path.ends_with(".kp"))
                        || (path.starts_with(".mlsgit/welcome/") && path.ends_with(".mls"));
                    if !allowed {
                        anyhow::bail!(
                            "pre-push blocked: welcome branch may only modify pending/*.kp or welcome/*.mls, found '{}' in {}",
                            path,
                            &sha[..8.min(sha.len())]
                        );
                    }
                }
            }
            continue;
        }

        let range = if remote_sha == ZERO_SHA {
            local_sha.to_string()
        } else {
            format!("{}..{}", remote_sha, local_sha)
        };

        // Allow `refs/mlsgit/*` metadata/collab refs (e.g. `refs/mlsgit/collab/<id>`) ONLY if every
        // file in every pushed commit is a regular blob containing valid `mlsgit box` ciphertext envelopes.
        if remote_ref.starts_with("refs/mlsgit/") {
            let config = RepoConfig::read(&MlsGitPaths::new(root).config_toml())?;
            for sha in git::git_run(root, &["rev-list", &range])?
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let listing = git::git_run(root, &["ls-tree", "-r", "-z", sha])?;
                for entry in listing.split('\0').filter(|s| !s.is_empty()) {
                    let (meta, path) = entry
                        .split_once('\t')
                        .ok_or_else(|| anyhow::anyhow!("malformed ls-tree entry on {}", sha))?;
                    let mode = meta.split_whitespace().next().unwrap_or("");
                    if mode != "100644" && mode != "100755" {
                        anyhow::bail!("pre-push blocked non-regular file '{}' (mode {}) on {}", path, mode, remote_ref);
                    }
                    let blob = git::show_rev_blob(root, sha, path)?;
                    let text = std::str::from_utf8(&blob).map_err(|_| {
                        anyhow::anyhow!("pre-push blocked non-UTF8 blob '{}' on {}", path, remote_ref)
                    })?;
                    let mut count = 0usize;
                    for env_line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
                        super::session::validate_box_envelope(env_line.as_bytes(), &config.group_id)
                            .map_err(|e| {
                                anyhow::anyhow!(
                                    "pre-push blocked '{}' on {}: {}",
                                    path,
                                    remote_ref,
                                    e
                                )
                            })?;
                        count += 1;
                    }
                    if count == 0 {
                        anyhow::bail!("pre-push blocked empty file '{}' on {}", path, remote_ref);
                    }
                }
            }
            continue;
        }

        for sha in git::git_run(root, &["rev-list", &range])?
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            super::integrity::verify_revision(root, sha, false, false).map_err(|e| {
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
