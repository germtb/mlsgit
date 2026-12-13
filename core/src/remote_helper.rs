//! Verify-before-decrypt Git remote helper (`git-remote-mlsgit`, URL format `mlsgit::<real_url>`).
//!
//! Intercepts stock `git clone`, `git fetch`, `git pull`, and `git push`:
//!   - On `fetch`/`pull`: fetches remote objects into temporary staging refs and verifies
//!     `refs/mlsgit/epoch` + every branch's `CommitSeal` & MerkleDAG BEFORE Git updates
//!     `refs/remotes/origin/*` or smudges a single file into the working tree.
//!   - On `push`: unconditionally runs the `pre-push` airlock (cannot be bypassed with `--no-verify`)
//!     before forwarding objects to `<real_url>`.

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use crate::config::{LocalIdentity, RepoConfig};
use crate::epoch_log::{self, EPOCH_REF, REMOTE_EPOCH_REF};
use crate::git;
use crate::paths::MlsGitPaths;

const STAGING_PREFIX: &str = "refs/mlsgit/remote-staging/";
const ZERO_SHA: &str = "0000000000000000000000000000000000000000";

fn resolve_repo_root() -> anyhow::Result<PathBuf> {
    if let Ok(wt) = std::env::var("GIT_WORK_TREE") {
        if !wt.is_empty() {
            return Ok(PathBuf::from(wt));
        }
    }
    if let Ok(gd) = std::env::var("GIT_DIR") {
        if !gd.is_empty() {
            let abs = std::fs::canonicalize(&gd).unwrap_or_else(|_| PathBuf::from(&gd));
            // Pass-7 Bug #2 fix: linked Git worktrees have `<git_dir>/gitdir` pointing to `<worktree>/.git`!
            if let Ok(backptr) = std::fs::read_to_string(abs.join("gitdir")) {
                let bp = PathBuf::from(backptr.trim());
                if let Some(wt_root) = bp.parent() {
                    if !wt_root.as_os_str().is_empty() && wt_root.exists() {
                        return Ok(wt_root.to_path_buf());
                    }
                }
            }
            if abs.file_name().and_then(|s| s.to_str()) == Some(".git") {
                if let Some(parent) = abs.parent() {
                    if !parent.as_os_str().is_empty() {
                        return Ok(parent.to_path_buf());
                    }
                }
            }
            return Ok(abs);
        }
    }
    git::find_git_root(None)
}

fn cleanup_staging_refs(root: &Path) {
    if let Ok(out) = git::git_run(root, &["for-each-ref", "--format=%(refname)", STAGING_PREFIX]) {
        for r in out.lines().map(str::trim).filter(|s| !s.is_empty()) {
            let _ = git::git_run(root, &["update-ref", "-d", r]);
        }
    }
}

/// True iff this checkout is a joined member (checks locally pinned `<git_dir>/mlsgit/group_id` ->
/// `identity.toml`, NOT working-tree `.mlsgit/config.toml`, so deleting config.toml NEVER fails open!).
fn is_active_joined_member(root: &Path) -> bool {
    let paths = MlsGitPaths::new(root);
    if !paths.identity_toml().exists() || !paths.mls_sqlite().exists() {
        return false;
    }
    LocalIdentity::read(&paths.identity_toml())
        .map(|id| !id.group_id.is_empty())
        .unwrap_or(false)
}

/// Run the `gitremote-helpers(7)` stdin/stdout protocol for `mlsgit::<real_url>`.
pub fn run(
    real_url: &str,
    reader: &mut impl BufRead,
    writer: &mut impl Write,
) -> anyhow::Result<()> {
    let root = resolve_repo_root()?;
    let real_url = real_url.strip_prefix("mlsgit::").unwrap_or(real_url);

    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let cmd = line.trim();
        if cmd.is_empty() {
            continue;
        }

        if cmd == "capabilities" {
            writeln!(writer, "fetch")?;
            writeln!(writer, "push")?;
            writeln!(writer, "option")?;
            writeln!(writer)?;
            writer.flush()?;
        } else if cmd.starts_with("option ") {
            writeln!(writer, "unsupported")?;
            writer.flush()?;
        } else if cmd == "list" || cmd == "list for-push" {
            handle_list(&root, real_url, writer)?;
        } else if let Some(first) = cmd.strip_prefix("fetch ") {
            let mut batch = vec![first.to_string()];
            loop {
                line.clear();
                if reader.read_line(&mut line)? == 0 {
                    break;
                }
                let next = line.trim();
                if next.is_empty() {
                    break;
                }
                if let Some(rest) = next.strip_prefix("fetch ") {
                    batch.push(rest.to_string());
                }
            }
            handle_fetch(&root, real_url, &batch)?;
            writeln!(writer)?;
            writer.flush()?;
        } else if let Some(first) = cmd.strip_prefix("push ") {
            let mut batch = vec![first.to_string()];
            loop {
                line.clear();
                if reader.read_line(&mut line)? == 0 {
                    break;
                }
                let next = line.trim();
                if next.is_empty() {
                    break;
                }
                if let Some(rest) = next.strip_prefix("push ") {
                    batch.push(rest.to_string());
                }
            }
            handle_push(&root, real_url, &batch, writer)?;
            writeln!(writer)?;
            writer.flush()?;
        } else {
            anyhow::bail!("unsupported git-remote-mlsgit command: {}", cmd);
        }
    }
    Ok(())
}

fn handle_list(root: &Path, real_url: &str, writer: &mut impl Write) -> anyhow::Result<()> {
    let out = git::git_run(root, &["ls-remote", "--symref", real_url])?;
    for row in out.lines().map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(rest) = row.strip_prefix("ref: ") {
            if let Some((target, name)) = rest.split_once('\t') {
                writeln!(writer, "@{} {}", target.trim(), name.trim())?;
            }
        } else if let Some((oid, name)) = row.split_once('\t') {
            writeln!(writer, "{} {}", oid.trim(), name.trim())?;
        }
    }
    writeln!(writer)?;
    writer.flush()?;
    Ok(())
}

fn handle_fetch(root: &Path, real_url: &str, specs: &[String]) -> anyhow::Result<()> {
    cleanup_staging_refs(root);
    let _guard = StagingGuard(root.to_path_buf());

    let mut parsed_specs: Vec<(String, String)> = Vec::with_capacity(specs.len());
    for s in specs {
        if let Some((sha, name)) = s.split_once(' ') {
            parsed_specs.push((sha.trim().to_string(), name.trim().to_string()));
        }
    }

    let epoch_staging = format!("{}epoch", STAGING_PREFIX);
    let mut fetch_args = vec![
        "fetch".to_string(),
        "--no-tags".to_string(),
        "--no-recurse-submodules".to_string(),
        "--quiet".to_string(),
        real_url.to_string(),
    ];
    let has_remote_epoch = git::git_run(root, &["ls-remote", real_url, EPOCH_REF])
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    if has_remote_epoch {
        fetch_args.push(format!("+{}:{}", EPOCH_REF, epoch_staging));
    }

    let mut staged_refs: Vec<(String, String, String)> = Vec::new();
    for (idx, (sha, name)) in parsed_specs.iter().enumerate() {
        let stage_ref = format!("{}ref-{}", STAGING_PREFIX, idx);
        fetch_args.push(format!("+{}:{}", name, stage_ref));
        staged_refs.push((sha.clone(), name.clone(), stage_ref));
    }
    let arg_refs: Vec<&str> = fetch_args.iter().map(String::as_str).collect();
    git::git_run(root, &arg_refs)?;

    // Bug #1 fix: verify EVERY fetched staging ref resolves to the EXACT advertised `<sha>` Git requested
    // (defeats malicious server advertising forged X then resolving mutable ref to honest Y during fetch!).
    for (expected_sha, remote_ref, stage_ref) in &staged_refs {
        let actual_sha = epoch_log::resolve_ref(root, stage_ref).unwrap_or_default();
        if actual_sha != *expected_sha {
            anyhow::bail!(
                "git-remote-mlsgit blocked fetch of '{}': server advertised {}, but fetch returned {} (object-swap attack!)",
                remote_ref,
                &expected_sha[..8.min(expected_sha.len())],
                &actual_sha[..8.min(actual_sha.len())]
            );
        }
    }

    if !is_active_joined_member(root) {
        return Ok(());
    }

    let paths = MlsGitPaths::new(root);
    let config = RepoConfig::read(&paths.config_toml())?;
    let gid = config.group_id_bytes()?;
    let identity = LocalIdentity::read(&paths.identity_toml())?;
    let genesis = identity.verify_against_config(&config)?;

    // 1. Verify staged `refs/mlsgit/epoch` (strict fast-forward + chain + commit.mls wire check)
    //    before allowing any branch verification or ref update!
    if let Some(staged_ep_oid) = epoch_log::resolve_ref(root, &epoch_staging) {
        if let Some(local_ep_oid) = epoch_log::resolve_ref(root, EPOCH_REF) {
            if local_ep_oid != staged_ep_oid
                && git::git_run(root, &["merge-base", "--is-ancestor", &local_ep_oid, &staged_ep_oid])
                    .is_err()
            {
                anyhow::bail!(
                    "git-remote-mlsgit blocked fetch: refs/mlsgit/epoch history rewrite detected"
                );
            }
        }
        epoch_log::verify_epoch_chain(root, &staged_ep_oid, &gid, genesis)?;
        git::git_run(root, &["update-ref", REMOTE_EPOCH_REF, &staged_ep_oid])?;
    }

    // 2. Verify every fetched code branch BEFORE Git updates remote-tracking refs or smudges files!
    let main_ref = git::get_main_branch(root)
        .ok()
        .map(|m| format!("refs/heads/{}", m));
    for (_expected_sha, remote_ref, stage_ref) in &staged_refs {
        if remote_ref == EPOCH_REF {
            continue; // Already verified in step 1 above.
        }
        if remote_ref.starts_with("refs/mlsgit/collab/") {
            // Bug #2 fix: verify collab refs contain ONLY authenticated `box` envelopes (never code!).
            for (mode, blob_oid, path) in git::ls_tree_entries_with_oid(root, stage_ref)? {
                if !git::is_regular_file_mode(&mode) {
                    anyhow::bail!("git-remote-mlsgit blocked non-regular entry '{}' on '{}'", path, remote_ref);
                }
                let blob = git::cat_file_blob(root, &blob_oid)?;
                let text = std::str::from_utf8(&blob)
                    .map_err(|_| anyhow::anyhow!("non-UTF-8 blob '{}' on '{}'", path, remote_ref))?;
                for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
                    crate::ops::session::unbox_message(root, None, true, line.as_bytes()).map_err(|e| {
                        anyhow::anyhow!("git-remote-mlsgit blocked unauthenticated collab envelope on '{}': {}", remote_ref, e)
                    })?;
                }
            }
            continue;
        }
        if remote_ref.starts_with("refs/mlsgit/") {
            anyhow::bail!(
                "git-remote-mlsgit blocked unrecognized ref '{}' under refs/mlsgit/ (only epoch and collab/* are permitted)",
                remote_ref
            );
        }
        if remote_ref.starts_with("refs/heads/welcome/") {
            // Bug #1 fix: verify welcome branches strictly (valid KeyPackage + verified parent, no rogue code!).
            crate::ops::hooks::verify_welcome_commit(root, stage_ref).map_err(|e| {
                anyhow::anyhow!("git-remote-mlsgit blocked forged welcome branch '{}': {}", remote_ref, e)
            })?;
            continue;
        }
        if git::show_rev_blob(root, stage_ref, ".mlsgit/config.toml").is_err() {
            anyhow::bail!(
                "git-remote-mlsgit blocked fetch of '{}': missing .mlsgit/config.toml (possible strip/downgrade attack)",
                remote_ref
            );
        }
        // §2B fix: enforce main rollback pins (`max_verified_epoch` + `last_verified_main_oid`) on staged main!
        let staged_oid = epoch_log::resolve_ref(root, stage_ref).unwrap_or_default();
        if main_ref.as_deref() == Some(remote_ref.as_str()) {
            if !identity.last_verified_main_oid.is_empty() && staged_oid != identity.last_verified_main_oid {
                if git::git_run(root, &["cat-file", "-e", &identity.last_verified_main_oid]).is_err()
                    || git::git_run(
                        root,
                        &["merge-base", "--is-ancestor", &identity.last_verified_main_oid, &staged_oid],
                    )
                    .is_err()
                {
                    anyhow::bail!(
                        "git-remote-mlsgit blocked rollback on '{}': staged {} is NOT a descendant of last verified main {}",
                        remote_ref,
                        &staged_oid[..8.min(staged_oid.len())],
                        &identity.last_verified_main_oid[..8.min(identity.last_verified_main_oid.len())]
                    );
                }
            }
        }
        // Enforce signed `EpochMeta.checkpoints[remote_ref]` ancestry on EVERY checkpointed branch
        // (protects fresh joiners, lagging members, AND non-main checkpointed branches against rollback!).
        if remote_ref.starts_with("refs/heads/") && !staged_oid.is_empty() {
            if let Ok(cfg) = crate::config::RepoConfig::read(&paths.config_toml()) {
                if let Ok(gid) = cfg.group_id_bytes() {
                    let genesis = identity.verify_against_config(&cfg).ok().flatten();
                    if let Some(ep_tip) = epoch_log::latest_epoch_ref(root) {
                        if let Ok(ep_chain) = epoch_log::verify_epoch_chain(root, &ep_tip, &gid, genesis) {
                            epoch_log::verify_ref_against_signed_checkpoints(
                                root,
                                &ep_chain,
                                remote_ref,
                                &staged_oid,
                            )?;
                        }
                    }
                }
            }
        }
        // Verify ALL newly fetched commits (not just tip!) — BOTH updates to existing branches AND
        // brand-new remote branches (`prev_tracking == None`), rejecting stripped-config `C_bridge` commits!
        let prev_tracking = remote_ref
            .strip_prefix("refs/heads/")
            .and_then(|b| epoch_log::resolve_ref(root, &format!("refs/remotes/origin/{}", b)));
        let range_list = match prev_tracking {
            Some(prev) => git::git_run(root, &["rev-list", "--reverse", &format!("{}..{}", prev, stage_ref)]),
            None => git::git_run(root, &["rev-list", "--reverse", stage_ref, "--not", "--remotes=origin"]),
        };
        if let Ok(list) = range_list {
            for sha in list.lines().map(str::trim).filter(|s| !s.is_empty()) {
                if git::show_rev_blob(root, sha, ".mlsgit/config.toml").is_err() {
                    let ever_had = git::git_run(root, &["log", "-1", "--format=%H", sha, "--", ".mlsgit/config.toml"])
                        .is_ok_and(|s| !s.trim().is_empty());
                    if !ever_had {
                        continue;
                    }
                    anyhow::bail!(
                        "git-remote-mlsgit blocked intermediate commit {} on '{}': missing .mlsgit/config.toml (stripped config bridge attack)",
                        &sha[..8.min(sha.len())],
                        remote_ref
                    );
                }
                crate::ops::integrity::verify_revision(root, sha, false, false).map_err(|e| {
                    anyhow::anyhow!(
                        "git-remote-mlsgit blocked intermediate commit {} on '{}' BEFORE checkout/merge: {}",
                        &sha[..8.min(sha.len())],
                        remote_ref,
                        e
                    )
                })?;
            }
        }
        crate::ops::integrity::verify_revision(root, stage_ref, false, false).map_err(|e| {
            anyhow::anyhow!(
                "git-remote-mlsgit blocked fetch of '{}' BEFORE checkout/merge: {}",
                remote_ref,
                e
            )
        })?;
    }
    Ok(())
}

fn handle_push(
    root: &Path,
    real_url: &str,
    specs: &[String],
    writer: &mut impl Write,
) -> anyhow::Result<()> {
    let remote_refs_out = git::git_run(root, &["ls-remote", real_url]).unwrap_or_default();
    let mut remote_map = std::collections::HashMap::new();
    for row in remote_refs_out.lines().map(str::trim).filter(|s| !s.is_empty()) {
        if let Some((oid, name)) = row.split_once('\t') {
            remote_map.insert(name.trim().to_string(), oid.trim().to_string());
        }
    }

    let mut pre_push_stdin = String::new();
    let mut dsts = Vec::new();
    for spec in specs {
        let clean = spec.strip_prefix('+').unwrap_or(spec);
        let (src, dst) = clean
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("invalid push refspec: {}", spec))?;
        let local_sha = if src.is_empty() {
            ZERO_SHA.to_string()
        } else {
            epoch_log::resolve_ref(root, src)
                .ok_or_else(|| anyhow::anyhow!("cannot resolve push source '{}'", src))?
        };
        let remote_sha = remote_map
            .get(dst)
            .cloned()
            .unwrap_or_else(|| ZERO_SHA.to_string());
        pre_push_stdin.push_str(&format!("{} {} {} {}\n", src, local_sha, dst, remote_sha));
        dsts.push(dst.to_string());
    }

    // Fetch current remote `refs/mlsgit/epoch` directly from `real_url` BEFORE running the push
    // airlock so stale-epoch checks work identically on `mlsgit::<url>` remotes!
    if remote_map.contains_key(EPOCH_REF) {
        let fetch_spec = format!("{}:{}", EPOCH_REF, REMOTE_EPOCH_REF);
        if let Err(e) = git::git_run(root, &["fetch", "--quiet", real_url, &fetch_spec]) {
            let msg = format!("git-remote-mlsgit failed to refresh {}: {}", EPOCH_REF, e)
                .replace('\n', " ");
            for dst in &dsts {
                writeln!(writer, "error {} {}", dst, msg)?;
            }
            return Ok(());
        }
    }

    // Unconditional push airlock (cannot be bypassed with `git push --no-verify`).
    if let Err(e) = crate::ops::hooks::pre_push_inner(root, &pre_push_stdin, false) {
        let msg = e.to_string().replace('\n', " ");
        for dst in &dsts {
            writeln!(writer, "error {} {}", dst, msg)?;
        }
        return Ok(());
    }

    let mut push_args = vec![
        "push".to_string(),
        "--no-verify".to_string(),
        "--quiet".to_string(),
        real_url.to_string(),
    ];
    push_args.extend(specs.iter().cloned());
    if !dsts.iter().any(|d| d == EPOCH_REF)
        && epoch_log::resolve_ref(root, EPOCH_REF).is_some()
        && !remote_map.contains_key(EPOCH_REF)
    {
        push_args.push(format!("{}:{}", EPOCH_REF, EPOCH_REF));
    }
    let arg_refs: Vec<&str> = push_args.iter().map(String::as_str).collect();
    match git::git_run(root, &arg_refs) {
        Ok(_) => {
            for dst in &dsts {
                writeln!(writer, "ok {}", dst)?;
            }
        }
        Err(e) => {
            let msg = e.to_string().replace('\n', " ");
            for dst in &dsts {
                writeln!(writer, "error {} {}", dst, msg)?;
            }
        }
    }
    Ok(())
}

struct StagingGuard(PathBuf);
impl Drop for StagingGuard {
    fn drop(&mut self) {
        cleanup_staging_refs(&self.0);
    }
}
