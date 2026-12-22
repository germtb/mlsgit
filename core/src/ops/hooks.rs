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

/// Verify that a commit on `welcome/*` ONLY adds one valid TLS `.mlsgit/pending/<id>.kp` file with a
/// clean single-line join subject, and (if a joined member is verifying) that its parent is verified.
pub fn verify_welcome_commit(root: &Path, rev: &str) -> anyhow::Result<()> {
    let sha = git::git_run(root, &["rev-parse", "--verify", rev])?.trim().to_string();
    let short = &sha[..8.min(sha.len())];
    let raw_commit = git::cat_file_commit(root, &sha)?;
    let msg = raw_commit.windows(2).position(|w| w == b"\n\n")
        .and_then(|pos| std::str::from_utf8(&raw_commit[pos + 2..]).ok()).unwrap_or("").trim();
    let req_name = msg.strip_prefix("mlsgit: join request for ")
        .filter(|n| crate::protocol::is_valid_member_name_bytes(n.as_bytes()))
        .ok_or_else(|| anyhow::anyhow!("welcome branch commit {short} has invalid commit message"))?;
    let _ = req_name;
    let changed = git::git_run_bytes(root, &["diff-tree", "--no-commit-id", "--name-only", "-z", "-r", "-m", "--root", &sha])?;
    let paths: Vec<&str> = changed.split(|&b| b == 0).filter(|s| !s.is_empty())
        .map(|s| std::str::from_utf8(s).map_err(|_| anyhow::anyhow!("non-UTF-8 path in {short}")))
        .collect::<anyhow::Result<_>>()?;
    anyhow::ensure!(paths.len() == 1, "welcome branch commit {short} must modify exactly one .mlsgit/pending/<id>.kp file");
    let path = paths[0];
    let id = path.strip_prefix(".mlsgit/pending/").and_then(|s| s.strip_suffix(".kp"))
        .filter(|id| crate::protocol::is_valid_member_id_bytes(id.as_bytes()))
        .ok_or_else(|| anyhow::anyhow!("welcome branch may only modify .mlsgit/pending/<id>.kp, found '{path}' in {short}"))?;
    let size: u64 = git::git_run(root, &["cat-file", "-s", &format!("{sha}:{path}")])?.trim().parse()?;
    anyhow::ensure!(size > 0 && size <= crate::protocol::MAX_KEY_PACKAGE_BYTES as u64, "KeyPackage '{path}' in {short} exceeds size limit");
    let kp_blob = git::show_rev_blob(root, &sha, path)?;
    let cred = crate::mls::inspect_key_package(&kp_blob).map_err(|e| anyhow::anyhow!("invalid MLS KeyPackage '{path}' in {short} ({e})"))?;
    anyhow::ensure!(cred.member_id == id, "KeyPackage member_id mismatch in '{path}' ({short})");
    // Bug #3 fix: for active joined members, REQUIRE at least one parent AND verify EVERY parent
    // has `.mlsgit/config.toml` and passes `verify_revision` (blocks configless unsigned parent `P`!).
    let mpaths = MlsGitPaths::new(root);
    if mpaths.identity_toml().exists() {
        if let Ok(id) = crate::config::LocalIdentity::read(&mpaths.identity_toml()) {
            if !id.group_id.is_empty() {
                let parents = git::commit_parents(root, &sha)?;
                anyhow::ensure!(!parents.is_empty(), "welcome branch commit {short} has no authenticated parent (orphan welcome commit rejected)");
                for parent in parents {
                    anyhow::ensure!(
                        git::show_rev_blob(root, &parent, ".mlsgit/config.toml").is_ok(),
                        "welcome branch parent {} is missing .mlsgit/config.toml (unauthenticated parent rejected)",
                        &parent[..8.min(parent.len())]
                    );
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
