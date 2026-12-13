use std::path::Path;

use crate::config::RepoConfig;
use crate::delta;
use crate::epoch_log::{self, EPOCH_REF, REMOTE_EPOCH_REF};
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
    if trimmed.is_empty() {
        return Ok(());
    }
    // §2E + Pass-5 Bug #3 fix: if rebasing/cherry-picking an existing `mlsgit:box:` commit,
    // ONLY accept retired/removed-key envelopes when an enclosing `CHERRY_PICK_HEAD` or `REBASE_HEAD`
    // passes `verify_revision`; otherwise require a LIVE active signing key!
    let plaintext_bytes = if let Some(existing_env) = trimmed.strip_prefix(COMMIT_MSG_PREFIX) {
        let env_bytes = existing_env.trim().as_bytes();
        let verified_source = ["CHERRY_PICK_HEAD", "REBASE_HEAD"]
            .into_iter()
            .any(|r| {
                git::git_run(root, &["rev-parse", "--verify", "--quiet", r]).is_ok()
                    && super::integrity::verify_revision(root, r, false, false).is_ok()
            });
        let unboxed = if verified_source {
            super::session::unbox_commit_message(root, env_bytes)
        } else {
            super::session::unbox_message(root, Some(COMMIT_MSG_CONTEXT), false, env_bytes)
        };
        match unboxed {
            Ok(m) => m.raw_plaintext,
            Err(e) => anyhow::bail!("mlsgit blocked unverified boxed commit message: {}", e),
        }
    } else {
        trimmed.as_bytes().to_vec()
    };
    let envelope = super::session::box_message(root, COMMIT_MSG_CONTEXT, &plaintext_bytes)?;
    std::fs::write(msg_file, format!("{}{}\n", COMMIT_MSG_PREFIX, envelope))?;
    Ok(())
}

/// Interactive rebase sequence editor: decrypts `mlsgit:box:...` subjects in git's rebase todo list,
/// verifying each commit's `CommitSeal` so forged/unverified commits are explicitly flagged!
pub fn rebase_todo(root: &Path, todo_file: &Path) -> anyhow::Result<()> {
    let content = std::fs::read_to_string(todo_file)?;
    let mut rewritten = String::with_capacity(content.len());
    for line in content.lines() {
        if let Some(pos) = line.find(COMMIT_MSG_PREFIX) {
            let prefix = &line[..pos];
            let env_str = line[pos + COMMIT_MSG_PREFIX.len()..].trim();
            let sha_opt = prefix.split_whitespace().nth(1);
            let seal_ok = sha_opt
                .is_some_and(|sha| super::integrity::verify_revision(root, sha, false, false).is_ok());
            let decoded = super::session::unbox_commit_message(root, env_str.as_bytes())
                .ok()
                .and_then(|m| m.plaintext)
                .map(|p| p.lines().next().unwrap_or("").to_string());
            if let Some(subj) = decoded {
                rewritten.push_str(prefix);
                if !seal_ok {
                    rewritten.push_str("[UNVERIFIED SEAL] ");
                }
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
        .args([
            "-c",
            &format!("{} \"$1\"", editor),
            "mlsgit-rebase-editor",
            &todo_file.to_string_lossy(),
        ])
        .status()?;
    if !status.success() {
        anyhow::bail!("rebase editor '{}' exited with {}", editor, status);
    }
    Ok(())
}

/// `post-checkout` / `post-rewrite` hook: enforces `mlsgit verify HEAD` on branch/commit checkouts.
pub fn post_checkout(root: &Path, args: &[String]) -> anyhow::Result<()> {
    if args.get(2).map(String::as_str) == Some("0") {
        return Ok(());
    }
    let paths = MlsGitPaths::new(root);
    if !paths.identity_toml().exists() {
        return Ok(());
    }
    let identity = crate::config::LocalIdentity::read(&paths.identity_toml())?;
    if identity.group_id.is_empty() || git::head_commit(root).is_empty() {
        return Ok(());
    }
    if !paths.config_toml().exists() {
        anyhow::bail!("mlsgit security alert: .mlsgit/config.toml was deleted on checked-out commit HEAD!");
    }
    if let Ok(branch) = git::get_current_branch(root) {
        if branch.starts_with("welcome/") {
            // Bug #1 fix: on `welcome/*`, HEAD must be EITHER a fully verified CommitSeal commit
            // OR a valid `.mlsgit/pending/*.kp`-only join commit atop a verified parent!
            return super::integrity::verify_revision(root, "HEAD", false, false)
                .or_else(|_| verify_welcome_commit(root, "HEAD"));
        }
    }
    super::integrity::verify_revision(root, "HEAD", false, false)
}

/// Verify that a commit on `welcome/*` ONLY adds valid TLS `.mlsgit/pending/*.kp` files with a standard
/// single-line join subject, and (if a joined member is verifying) that its parent is verified.
pub(crate) fn verify_welcome_commit(root: &Path, rev: &str) -> anyhow::Result<()> {
    let sha = git::git_run(root, &["rev-parse", "--verify", rev])?.trim().to_string();
    let raw_commit = git::cat_file_commit(root, &sha)?;
    let msg = raw_commit
        .windows(2)
        .position(|w| w == b"\n\n")
        .and_then(|pos| std::str::from_utf8(&raw_commit[pos + 2..]).ok())
        .unwrap_or("")
        .trim();
    if msg.contains('\n') || !msg.starts_with("mlsgit: join request for ") {
        anyhow::bail!(
            "welcome branch commit {} has invalid commit message (expected single-line 'mlsgit: join request for <name>')",
            &sha[..8.min(sha.len())]
        );
    }
    let changed = git::git_run(
        root,
        &["diff-tree", "--no-commit-id", "--name-only", "-r", "-m", "--root", &sha],
    )?;
    let paths: Vec<&str> = changed.lines().map(str::trim).filter(|s| !s.is_empty()).collect();
    if paths.is_empty() {
        anyhow::bail!(
            "welcome branch commit {} modifies no files (empty commit rejected)",
            &sha[..8.min(sha.len())]
        );
    }
    for path in paths {
        if !(path.starts_with(".mlsgit/pending/") && path.ends_with(".kp")) {
            anyhow::bail!(
                "welcome branch may only modify .mlsgit/pending/*.kp, found '{}' in {}",
                path,
                &sha[..8.min(sha.len())]
            );
        }
        let kp_blob = git::show_rev_blob(root, &sha, path)?;
        crate::mls::inspect_key_package(&kp_blob).map_err(|e| {
            anyhow::anyhow!(
                "invalid MLS KeyPackage '{}' in {} ({})",
                path,
                &sha[..8.min(sha.len())],
                e
            )
        })?;
    }
    // Bug #3 fix: for active joined members, REQUIRE at least one parent AND verify EVERY parent
    // has `.mlsgit/config.toml` and passes `verify_revision` (blocks configless unsigned parent `P`!).
    let mpaths = MlsGitPaths::new(root);
    if mpaths.identity_toml().exists() {
        if let Ok(id) = crate::config::LocalIdentity::read(&mpaths.identity_toml()) {
            if !id.group_id.is_empty() {
                let parents = git::commit_parents(root, &sha)?;
                if parents.is_empty() {
                    anyhow::bail!(
                        "welcome branch commit {} has no authenticated parent (orphan welcome commit rejected)",
                        &sha[..8.min(sha.len())]
                    );
                }
                for parent in parents {
                    if git::show_rev_blob(root, &parent, ".mlsgit/config.toml").is_err() {
                        anyhow::bail!(
                            "welcome branch parent {} is missing .mlsgit/config.toml (unauthenticated parent rejected)",
                            &parent[..8.min(parent.len())]
                        );
                    }
                    super::integrity::verify_revision(root, &parent, false, false)?;
                }
            }
        }
    }
    Ok(())
}

/// Pre-commit hook: transparently re-encrypts staged `git mv` renamed content files under their new path.
pub fn pre_commit(root: &Path) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    if !paths.identity_toml().exists() {
        return Ok(());
    }
    let identity = crate::config::LocalIdentity::read(&paths.identity_toml())?;
    if identity.group_id.is_empty() {
        return Ok(());
    }
    if !paths.config_toml().exists() {
        anyhow::bail!("mlsgit blocked commit: .mlsgit/config.toml is missing");
    }
    let ctx = filter::load_context(&paths)?;
    let out = git::git_run(
        root,
        &["diff", "--cached", "--diff-filter=ACR", "--name-only", "-z"],
    )
    .unwrap_or_default();
    let mut needs_reencrypt = Vec::new();
    for path in out
        .split('\0')
        .filter(|s| !s.is_empty() && git::is_content_file(s))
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
        filter::cache_put(&paths, path, &plaintext, &ct, &ctx.epoch_secret, &ctx.group_id, ctx.epoch)?;
    }
    Ok(())
}

/// Pre-push airlock hook: blocks pushing unencrypted content, private files, or unsealed commits,
/// auto-publishes genesis `refs/mlsgit/epoch` on first push, and validates `refs/mlsgit/*` refs.
pub fn pre_push(root: &Path, stdin_lines: &str) -> anyhow::Result<()> {
    pre_push_inner(root, stdin_lines, true)
}

pub(crate) fn pre_push_inner(
    root: &Path,
    stdin_lines: &str,
    auto_publish_epoch: bool,
) -> anyhow::Result<()> {
    let mut pushed_epoch_ref = false;
    for line in stdin_lines.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 || parts[1] == ZERO_SHA {
            continue;
        }
        let (local_sha, remote_ref, remote_sha) = (parts[1], parts[2], parts[3]);

        // Bug #2 fix: ONLY allow pushing `commit` objects — reject annotated tags, raw blobs, and raw trees!
        let obj_type = git::git_run(root, &["cat-file", "-t", local_sha])
            .map(|t| t.trim().to_string())
            .unwrap_or_default();
        if obj_type != "commit" {
            anyhow::bail!(
                "pre-push blocked non-commit object '{}' of type '{}' on '{}' (annotated tags, raw blobs, and raw trees cannot bypass the commit airlock)",
                &local_sha[..8.min(local_sha.len())],
                obj_type,
                remote_ref
            );
        }

        if remote_ref == EPOCH_REF {
            pushed_epoch_ref = true;
            let config = RepoConfig::read(&MlsGitPaths::new(root).config_toml())?;
            let gid = config.group_id_bytes()?;
            let genesis = Some(config.genesis_oid.as_str()).filter(|s| !s.is_empty());
            epoch_log::verify_epoch_chain(root, local_sha, &gid, genesis)?;
            continue;
        }

        if remote_ref.starts_with("refs/heads/welcome/") {
            let range = if remote_sha == ZERO_SHA {
                let main_ref = git::get_main_branch(root).ok().and_then(|m| {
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
            let mut wshas: Vec<String> = git::git_run(root, &["rev-list", &range])?
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect();
            // Pass-8 Bug #1 fix: ALWAYS verify `local_sha` itself so an empty `main..local_sha`
            // range can NEVER bypass `verify_welcome_commit`!
            if !wshas.iter().any(|s| s == local_sha) {
                wshas.push(local_sha.to_string());
            }
            for sha in &wshas {
                verify_welcome_commit(root, sha).map_err(|e| {
                    anyhow::anyhow!("pre-push blocked welcome branch commit: {}", e)
                })?;
            }
            continue;
        }

        // Allow `refs/mlsgit/*` collab refs ONLY if every envelope passes REAL Ed25519 signature + AEAD auth!
        if remote_ref.starts_with("refs/mlsgit/") {
            let range = if remote_sha == ZERO_SHA {
                local_sha.to_string()
            } else {
                format!("{}..{}", remote_sha, local_sha)
            };
            for sha in git::git_run(root, &["rev-list", &range])?
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                // Cryptographically verify commit message on `refs/mlsgit/*` (forbid fake envelopes & plaintext).
                let raw_commit = git::cat_file_commit(root, sha)?;
                if let Some(pos) = raw_commit.windows(2).position(|w| w == b"\n\n") {
                    let msg = std::str::from_utf8(&raw_commit[pos + 2..]).unwrap_or("").trim();
                    let ok = msg.is_empty()
                        || msg == "collab"
                        || msg == "mlsgit: collab"
                        || msg.strip_prefix(COMMIT_MSG_PREFIX).is_some_and(|e| {
                            super::session::unbox_commit_message(root, e.trim().as_bytes()).is_ok()
                        });
                    if !ok {
                        anyhow::bail!(
                            "pre-push blocked unauthenticated/plaintext commit message on {} ({})",
                            remote_ref,
                            &sha[..8.min(sha.len())]
                        );
                    }
                }
                let listing = git::git_run(root, &["ls-tree", "-r", "-z", sha])?;
                for entry in listing.split('\0').filter(|s| !s.is_empty()) {
                    let (meta, path) = entry
                        .split_once('\t')
                        .ok_or_else(|| anyhow::anyhow!("malformed ls-tree entry on {}", sha))?;
                    let mode = meta.split_whitespace().next().unwrap_or("");
                    if mode != "100644" && mode != "100755" {
                        anyhow::bail!(
                            "pre-push blocked non-regular file '{}' (mode {}) on {}",
                            path,
                            mode,
                            remote_ref
                        );
                    }
                    let blob = git::show_rev_blob(root, sha, path)?;
                    let text = std::str::from_utf8(&blob).map_err(|_| {
                        anyhow::anyhow!("pre-push blocked non-UTF8 blob '{}' on {}", path, remote_ref)
                    })?;
                    // Lines ALREADY present on the remote ref are historical (may have been signed by a
                    // rotated/retired key before `mlsgit update`); verify those with `allow_removed = true`,
                    // while EVERY newly appended line MUST be signed by an active live key (`allow_removed = false`)!
                    let existing_remote_lines: std::collections::HashSet<String> =
                        if remote_sha != ZERO_SHA {
                            git::show_rev_blob(root, remote_sha, path)
                                .ok()
                                .and_then(|b| String::from_utf8(b).ok())
                                .map(|s| {
                                    s.lines()
                                        .map(str::trim)
                                        .filter(|l| !l.is_empty())
                                        .map(ToString::to_string)
                                        .collect()
                                })
                                .unwrap_or_default()
                        } else {
                            std::collections::HashSet::new()
                        };
                    let mut count = 0usize;
                    for env_line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
                        let allow_hist = existing_remote_lines.contains(env_line);
                        // Bug #1 fix: verify REAL Ed25519 signature + AEAD tag (not just JSON structure!).
                        super::session::unbox_message(root, None, allow_hist, env_line.as_bytes())
                            .map_err(|e| {
                                anyhow::anyhow!(
                                    "pre-push blocked unauthenticated envelope in '{}' on {}: {}",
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

        // For new branches (`remote_sha == ZERO_SHA`), scan only commits not yet on origin (O(new), not O(history))
        // and skip pre-mlsgit commits in migrated repositories.
        // Honest-server stale-epoch guard (applies UNCONDITIONALLY on both plain HTTPS and `git-remote-mlsgit`!):
        // Refresh `refs/mlsgit/epoch` when called from plain HTTPS (remote-helper already refreshed it from `real_url`),
        // then record `required_push_epoch` so EVERY outgoing brand-new commit sealed at `< current_epoch` is blocked!
        let mut required_push_epoch: Option<u64> = None;
        let paths = MlsGitPaths::new(root);
        if paths.mls_sqlite().exists() && paths.identity_toml().exists() {
            if auto_publish_epoch && super::has_origin(root) {
                let _ = epoch_log::fetch_epoch_ref(root);
            }
            let latest_ep = epoch_log::latest_epoch_number(root);
            if let Ok(ctx) = filter::load_context(&paths) {
                required_push_epoch = Some(ctx.epoch.max(latest_ep));
            }
        }

        let mut shas: Vec<String> = if remote_sha == ZERO_SHA {
            git::git_run(root, &["rev-list", local_sha, "--not", "--remotes=origin"])?
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect()
        } else {
            git::git_run(root, &["rev-list", &format!("{}..{}", remote_sha, local_sha)])?
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect()
        };
        // Pass-7 Bug #3 fix: ALWAYS verify `local_sha` itself on new-branch pushes even if already
        // reachable from an unverified `origin/*` tracking ref (blocks cross-remote plaintext forwarding!).
        if remote_sha == ZERO_SHA && !shas.iter().any(|s| s == local_sha) {
            shas.push(local_sha.to_string());
        }
        for sha in &shas {
            let sha = sha.as_str();
            if git::show_rev_blob(root, sha, ".mlsgit/config.toml").is_err() {
                // §2C fix: ONLY skip legitimate pre-mlsgit migrated ancestors that NEVER had `.mlsgit/config.toml`
                // and are ancestors of an initialized commit — reject orphan plaintext branches & stripped configs!
                let ever_had = git::git_run(root, &["log", "-1", "--format=%H", sha, "--", ".mlsgit/config.toml"])
                    .is_ok_and(|s| !s.trim().is_empty());
                let is_pre_init_ancestor = !ever_had
                    && git::show_rev_blob(root, local_sha, ".mlsgit/config.toml").is_ok()
                    && sha != local_sha;
                if is_pre_init_ancestor {
                    continue;
                }
                anyhow::bail!(
                    "pre-push blocked commit {}: missing .mlsgit/config.toml (possible strip or orphan plaintext branch)",
                    &sha[..8.min(sha.len())]
                );
            }
            super::integrity::verify_revision(root, sha, false, false).map_err(|e| {
                anyhow::anyhow!(
                    "pre-push blocked commit {}: {}\n\
                     (if committed with --no-gpg-sign, re-sign via `git commit --amend --no-edit`)",
                    &sha[..8.min(sha.len())],
                    e
                )
            })?;
            // Reject outgoing brand-new commits that were encrypted under a stale pre-removal epoch
            // (e.g. created offline before another member was removed) so removed members cannot read them!
            if let Some(req_ep) = required_push_epoch {
                let already_on_origin = git::git_run(root, &["branch", "-r", "--contains", sha])
                    .is_ok_and(|out| out.lines().any(|l| l.trim().starts_with("origin/")));
                if !already_on_origin {
                    if let Ok(raw_commit) = git::cat_file_commit(root, sha) {
                        if let Ok(parsed) = crate::seal::parse_git_commit(&raw_commit) {
                            if let Some(armor) = parsed.gpgsig.as_deref() {
                                if let Ok(seal) = crate::seal::CommitSeal::from_pgp_armor(armor) {
                                    if seal.epoch < req_ep {
                                        anyhow::bail!(
                                            "pre-push blocked commit {}: encrypted at stale epoch {} < current epoch {} (removed members could read it); re-encrypt/rebase after `mlsgit sync` before pushing",
                                            &sha[..8.min(sha.len())],
                                            seal.epoch,
                                            req_ep
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Auto-publish genesis `refs/mlsgit/epoch` on first `git push -u origin main` after `mlsgit init`.
    if auto_publish_epoch
        && !pushed_epoch_ref
        && epoch_log::resolve_ref(root, EPOCH_REF).is_some()
        && epoch_log::resolve_ref(root, REMOTE_EPOCH_REF).is_none()
        && super::has_origin(root)
    {
        if git::git_run(
            root,
            &["push", "--no-verify", "origin", &format!("{}:{}", EPOCH_REF, EPOCH_REF)],
        )
        .is_ok()
        {
            if let Some(oid) = epoch_log::resolve_ref(root, EPOCH_REF) {
                let _ = git::git_run(root, &["update-ref", REMOTE_EPOCH_REF, &oid]);
            }
        }
    }
    Ok(())
}
