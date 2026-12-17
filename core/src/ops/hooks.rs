use std::path::Path;

use crate::delta;
use crate::filter;
use crate::git;
use crate::paths::MlsGitPaths;

fn is_zero_oid(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b == b'0')
}
pub const COMMIT_MSG_PREFIX: &str = "mlsgit:box:";
pub const COMMIT_MSG_CONTEXT: &str = "mlsgit-commit-msg-v1";

/// Only an exact authenticated destination can reuse prior publication verification.
pub fn post_merge(root: &Path) -> anyhow::Result<()> {
    let sess = super::RepoSession::open(root)?;
    sess.paths.require_attached()?;
    if let Some((h, _)) = super::index::current(&sess)? {
        let name = format!("refs/heads/{}", git::get_current_branch(root)?);
        let head = git::head_commit(root);
        if crate::epoch_log::resolve_ref(root, super::publication::LOG).as_ref()
            == Some(&h.view.tip)
            && h.view.heads.get(&name) == Some(&head)
        {
            let mut objects = git::ObjectReader::open(root)?;
            objects.read("commit", &head)?;
            return objects.finish();
        }
    }
    super::integrity::verify(root)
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
    if args.get(2).is_some_and(|flag| flag == "1") {
        return super::integrity::verify_checkout(root);
    }
    super::integrity::verify_revision(root, "HEAD", false, false)
}

/// Verify that a commit on `welcome/*` ONLY adds valid TLS `.mlsgit/pending/*.kp` files with a standard
/// single-line join subject, and (if a joined member is verifying) that its parent is verified.
pub fn verify_welcome_commit(root: &Path, rev: &str) -> anyhow::Result<()> {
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
    paths.require_attached()?;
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
    let out = git::git_run(
        root,
        &["diff", "--cached", "--diff-filter=ACR", "--name-only", "-z"],
    )?;
    if out.is_empty() {
        return Ok(());
    }
    let mut needs_reencrypt = Vec::new();
    let mut objects = git::ObjectReader::open(root)?;
    for path in out
        .split('\0')
        .filter(|s| !s.is_empty() && git::is_content_file(s))
    {
        if let Some(blob) = objects.blob(root, ":0", path)? {
            if let Some(embedded) = delta::peek_path(&blob) {
                if embedded != path {
                    needs_reencrypt.push((embedded, path));
                }
            }
        }
    }
    objects.finish()?;
    if needs_reencrypt.is_empty() {
        return Ok(());
    }
    let ctx = filter::load_context(&paths)?;
    for (old_path, path) in needs_reencrypt {
        // 2E defense: decrypt the STAGED index blob (never reading unstaged working-tree edits from disk!).
        let staged_ct = git::show_index_blob(root, path)?;
        let plaintext = filter::decrypt_with_ctx(&ctx, &old_path, &staged_ct)?;
        let ct = delta::encrypt_full(&plaintext, &ctx.epoch_secret, &ctx.group_id, path, ctx.epoch)?;
        let oid = git::hash_object_write(root, ct.as_bytes())?;
        let mode = git::index_file_mode(root, path)?;
        git::git_run(
            root,
            &["update-index", "--cacheinfo", &format!("{},{},{}", mode, oid, path)],
        )?;
    }
    Ok(())
}

/// A hook cannot add a second ref atomically. The transport performs the actual validation.
pub fn pre_push(root: &Path, lines: &str, url: &str) -> anyhow::Result<()> {
    for line in lines.lines() {
        let cols: Vec<_> = line.split_whitespace().collect();
        anyhow::ensure!(cols.len() == 4, "invalid push request");
        if cols[2].starts_with(super::publication::REQUESTS) {
            if !is_zero_oid(cols[1]) {
                verify_welcome_commit(root, cols[1])?;
            }
        } else {
            anyhow::ensure!(
                url.starts_with("mlsgit::"),
                "code pushes require git-remote-mlsgit; configure origin with mlsgit::<url>"
            );
        }
    }
    Ok(())
}
