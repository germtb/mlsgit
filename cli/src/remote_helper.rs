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

use mlsgit_core::config::{LocalIdentity, RepoConfig};
use mlsgit_core::epoch_log::{self, EPOCH_REF, REMOTE_EPOCH_REF};
use mlsgit_core::git;
use mlsgit_core::paths::MlsGitPaths;

const STAGING_PREFIX: &str = "refs/mlsgit/remote-staging/";
fn zero_oid_for_repo(root: &Path) -> String {
    let is_sha256 = git::git_run(root, &["rev-parse", "--show-object-format"])
        .is_ok_and(|s| s.trim().eq_ignore_ascii_case("sha256"));
    if is_sha256 {
        "0".repeat(64)
    } else {
        "0".repeat(40)
    }
}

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
            handle_list(&root, real_url, cmd == "list for-push", writer)?;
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

/// Shared branch-tip verifier invoked by BOTH `handle_list` (for OIDs already in local `.git/objects`,
/// which Git otherwise fast-forwards without ever calling `fetch`!) AND `handle_fetch` (for newly
/// fetched staging refs). Enforces rollback pins, signed checkpoints, and Break-3 `target_ref` scoping!
fn verify_advertised_branch_tip(
    root: &Path,
    remote_ref: &str,
    tip_rev: &str,
    tip_oid: &str,
) -> anyhow::Result<()> {
    if remote_ref == EPOCH_REF {
        // When an interrupted/indeterminate epoch push left `mls.sqlite.bak` + `epoch.parent.bak`,
        // local `EPOCH_REF` is tentative (unconfirmed on remote); check fast-forward ancestry against
        // the last CONFIRMED epoch (`epoch.parent.bak`) so `mlsgit sync` can fetch & reconcile!
        let paths = MlsGitPaths::new(root);
        let confirmed_local_ep = if paths.state_dir().join("mls.sqlite.bak").exists() {
            std::fs::read_to_string(paths.state_dir().join("epoch.parent.bak"))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .or_else(|| epoch_log::resolve_ref(root, REMOTE_EPOCH_REF))
        } else {
            epoch_log::resolve_ref(root, EPOCH_REF)
        };
        if let Some(local_ep_oid) = confirmed_local_ep {
            if local_ep_oid != tip_oid
                && git::git_run(root, &["merge-base", "--is-ancestor", &local_ep_oid, tip_oid]).is_err()
            {
                anyhow::bail!(
                    "git-remote-mlsgit blocked fetch: refs/mlsgit/epoch history rewrite detected"
                );
            }
        }
        return Ok(());
    }
    if remote_ref.starts_with("refs/mlsgit/") {
        anyhow::bail!(
            "git-remote-mlsgit blocked unrecognized ref '{}' under refs/mlsgit/ (only {} is permitted)",
            remote_ref,
            EPOCH_REF
        );
    }
    if remote_ref.starts_with("refs/heads/welcome/") {
        mlsgit_core::ops::hooks::verify_welcome_commit(root, tip_rev).map_err(|e| {
            anyhow::anyhow!("git-remote-mlsgit blocked forged welcome branch '{}': {}", remote_ref, e)
        })?;
        return Ok(());
    }
    // Fail-closed: verify ALL other refs (including `refs/tags/*` and custom refs!) — never allow
    // a hostile server to smuggle unsigned commits or annotated tags past verify-before-decrypt!
    let obj_type = git::git_run(root, &["cat-file", "-t", tip_rev])
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if obj_type != "commit" {
        anyhow::bail!(
            "git-remote-mlsgit blocked non-commit ref '{}' (object type '{}'; annotated tags/raw objects are not permitted)",
            remote_ref,
            obj_type
        );
    }
    if git::show_rev_blob(root, tip_rev, ".mlsgit/config.toml").is_err() {
        anyhow::bail!(
            "git-remote-mlsgit blocked fetch of '{}': missing .mlsgit/config.toml (possible strip/downgrade attack)",
            remote_ref
        );
    }
    let paths = MlsGitPaths::new(root);
    let main_ref = git::get_main_branch(root).ok().map(|m| format!("refs/heads/{}", m));
    if main_ref.as_deref() == Some(remote_ref) {
        let (_, pin_main_oid) = paths.read_verified_main();
        if !pin_main_oid.is_empty() && tip_oid != pin_main_oid {
            if git::git_run(root, &["cat-file", "-e", &pin_main_oid]).is_err()
                || git::git_run(root, &["merge-base", "--is-ancestor", &pin_main_oid, tip_oid]).is_err()
            {
                anyhow::bail!(
                    "git-remote-mlsgit blocked rollback on '{}': advertised {} is NOT a descendant of last verified main {}",
                    remote_ref,
                    &tip_oid[..8.min(tip_oid.len())],
                    &pin_main_oid[..8.min(pin_main_oid.len())]
                );
            }
        }
    }
    mlsgit_core::ops::integrity::verify_branch_against_checkpoints(root, remote_ref, tip_oid)?;
    let prev_tracking = remote_ref
        .strip_prefix("refs/heads/")
        .and_then(|b| epoch_log::resolve_ref(root, &format!("refs/remotes/origin/{}", b)));
    let list = match prev_tracking {
        Some(prev) => git::git_run(root, &["rev-list", "--reverse", &format!("{}..{}", prev, tip_rev)])?,
        None => git::git_run(root, &["rev-list", "--reverse", tip_rev, "--not", "--remotes=origin"])?,
    };
    let shas: Vec<String> = list
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    mlsgit_core::ops::integrity::verify_commit_range(
        root,
        &shas,
        Some(tip_oid),
        Some(remote_ref),
        None,
        &format!("git-remote-mlsgit ({})", remote_ref),
    )?;
    mlsgit_core::ops::integrity::verify_revision_for_ref(root, tip_rev, Some(remote_ref), false, false).map_err(|e| {
        anyhow::anyhow!(
            "git-remote-mlsgit blocked fetch of '{}' BEFORE checkout/merge: {}",
            remote_ref,
            e
        )
    })?;
    Ok(())
}

fn handle_list(root: &Path, real_url: &str, for_push: bool, writer: &mut impl Write) -> anyhow::Result<()> {
    let out = git::git_run(root, &["ls-remote", "--symref", real_url])?;
    let active_member = !for_push && is_active_joined_member(root);

    // First pass: parse all advertised refs and ensure `refs/mlsgit/epoch` is fresh & verified
    // BEFORE checking any already-local `refs/heads/*` OIDs (blocks verifying a promoted rejected PR
    // against a stale pre-removal epoch, and blocks epoch-hiding attacks!).
    let mut parsed_rows: Vec<(Option<String>, String, String)> = Vec::new();
    let mut symref_names = std::collections::HashSet::new();
    let mut advertised_epoch_oid: Option<String> = None;
    for row in out.lines().map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(rest) = row.strip_prefix("ref: ") {
            if let Some((target, name)) = rest.split_once('\t') {
                let name = name.trim().to_string();
                symref_names.insert(name.clone());
                parsed_rows.push((Some(target.trim().to_string()), String::new(), name));
            }
        } else if let Some((oid, name)) = row.split_once('\t') {
            let (oid, name) = (oid.trim().to_string(), name.trim().to_string());
            // `gitremote-helpers(7)`: do NOT emit a duplicate `<oid> HEAD` line when `@<target> HEAD`
            // was already emitted, or `git pull` fails with `Cannot fast-forward to multiple branches`.
            if symref_names.contains(&name) {
                continue;
            }
            if name == EPOCH_REF {
                advertised_epoch_oid = Some(oid.clone());
            }
            parsed_rows.push((None, oid, name));
        }
    }

    if active_member {
        let local_remote_ep = epoch_log::resolve_ref(root, REMOTE_EPOCH_REF);
        match (&advertised_epoch_oid, &local_remote_ep) {
            (None, Some(_)) => {
                anyhow::bail!(
                    "git-remote-mlsgit blocked fetch: remote omitted {} from ls-remote (possible epoch-hiding attack)",
                    EPOCH_REF
                );
            }
            (Some(adv_ep), _) if local_remote_ep.as_deref() != Some(adv_ep.as_str()) => {
                let paths = MlsGitPaths::new(root);
                let config = RepoConfig::read(&paths.config_toml())?;
                let gid = config.group_id_bytes()?;
                let identity = LocalIdentity::read(&paths.identity_toml())?;
                let genesis = identity.verify_against_config(&config)?;
                let epoch_staging = format!("{}list-epoch", STAGING_PREFIX);
                let _guard = StagingGuard(root.to_path_buf());
                git::git_run(
                    root,
                    &[
                        "fetch",
                        "--no-write-fetch-head",
                        "--no-tags",
                        "--no-recurse-submodules",
                        "--quiet",
                        real_url,
                        &format!("+{}:{}", EPOCH_REF, epoch_staging),
                    ],
                )?;
                let fetched_ep = epoch_log::resolve_ref(root, &epoch_staging).unwrap_or_default();
                if fetched_ep != *adv_ep {
                    anyhow::bail!(
                        "git-remote-mlsgit blocked fetch: server advertised {} = {}, but returned {}",
                        EPOCH_REF,
                        &adv_ep[..8.min(adv_ep.len())],
                        &fetched_ep[..8.min(fetched_ep.len())]
                    );
                }
                verify_advertised_branch_tip(root, EPOCH_REF, &epoch_staging, &fetched_ep)?;
                let sk = mlsgit_core::keychain::resolve_storage_key(&identity)?;
                epoch_log::verify_epoch_chain_with_openmls(
                    root, &paths, &sk, &gid, &fetched_ep, genesis,
                )?;
                git::git_run(root, &["update-ref", REMOTE_EPOCH_REF, &fetched_ep])?;
            }
            _ => {}
        }
    }

    // Batch-fetch any not-yet-local non-protected side refs (`refs/heads/*` except `main`/`master`,
    // `refs/tags/*`, etc.) into temporary staging refs so we can verify & omit unverified side refs
    // BEFORE advertising them to Git (blocks unsigned side branches / annotated tags from DoS-ing
    // `git pull`, `mlsgit update`, or `mlsgit remove <attacker>`, while NEVER exposing unverified refs!).
    let mut unverified_side_refs = std::collections::HashSet::new();
    if active_member {
        let mut unknown_sides: Vec<(String, String, String)> = Vec::new();
        for (symref, oid, name) in &parsed_rows {
            if symref.is_some()
                || name == EPOCH_REF
                || mlsgit_core::policy::is_protected_branch_ref(name)
            {
                continue;
            }
            // Omit GitHub's synthetic unsigned `refs/pull/*` refs immediately without wasted fetch traffic.
            if name.starts_with("refs/pull/") {
                unverified_side_refs.insert(name.clone());
                continue;
            }
            if git::git_run(root, &["cat-file", "-e", oid]).is_ok() {
                continue;
            }
            let stg = format!("{}side-{}", STAGING_PREFIX, unknown_sides.len());
            unknown_sides.push((oid.clone(), name.clone(), stg));
        }
        if !unknown_sides.is_empty() {
            let _guard = StagingGuard(root.to_path_buf());
            let mut fargs: Vec<String> = vec![
                "fetch".into(),
                "--no-write-fetch-head".into(),
                "--no-tags".into(),
                "--no-recurse-submodules".into(),
                "--quiet".into(),
                real_url.into(),
            ];
            for (_, name, stg) in &unknown_sides {
                fargs.push(format!("+{}:{}", name, stg));
            }
            let frefs: Vec<&str> = fargs.iter().map(String::as_str).collect();
            if git::git_run(root, &frefs).is_ok() {
                for (adv_oid, name, stg) in &unknown_sides {
                    let fetched = epoch_log::resolve_ref(root, stg).unwrap_or_default();
                    let ok = fetched == *adv_oid
                        && verify_advertised_branch_tip(root, name, stg, &fetched).is_ok();
                    if !ok {
                        eprintln!(
                            "mlsgit warning: ignoring unverified remote ref '{}' (will not update local tracking ref)",
                            name
                        );
                        unverified_side_refs.insert(name.clone());
                    }
                }
            }
        }
    }

    let mut lines_to_emit = Vec::new();
    for (symref, oid, name) in parsed_rows {
        if let Some(target) = symref {
            lines_to_emit.push(format!("@{} {}", target, name));
        } else {
            if unverified_side_refs.contains(&name) {
                continue;
            }
            // CRITICAL: when Git already has `oid` in local `.git/objects` (e.g. rollback to an old
            // commit OR hostile promotion of an already-fetched rejected PR branch onto `main`!),
            // Git skips sending `fetch` and fast-forwards locally. Verify any already-local advertised
            // ref RIGHT HERE against the freshly updated `refs/mlsgit/epoch` before emitting to Git!
            // Fail closed on `refs/mlsgit/epoch`, detached `HEAD`, and protected branches (`main`/`master`);
            // for other side refs/tags, omit unverified refs with a warning instead of DoS-ing `git pull main`!
            if active_member && git::git_run(root, &["cat-file", "-e", &oid]).is_ok() {
                if let Err(e) = verify_advertised_branch_tip(root, &name, &oid, &oid) {
                    if name == EPOCH_REF
                        || name == "HEAD"
                        || mlsgit_core::policy::is_protected_branch_ref(&name)
                    {
                        return Err(e);
                    }
                    eprintln!(
                        "mlsgit warning: hiding unverified remote ref '{}' during list ({})",
                        name, e
                    );
                    continue;
                }
            }
            lines_to_emit.push(format!("{} {}", oid, name));
        }
    }
    for l in lines_to_emit {
        writeln!(writer, "{}", l)?;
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
        "--no-write-fetch-head".to_string(),
        "--no-tags".to_string(),
        "--no-recurse-submodules".to_string(),
        "--quiet".to_string(),
        real_url.to_string(),
    ];
    let ls_ep = git::git_run(root, &["ls-remote", real_url, EPOCH_REF])?;
    let has_remote_epoch = !ls_ep.trim().is_empty();
    if !has_remote_epoch
        && is_active_joined_member(root)
        && epoch_log::resolve_ref(root, REMOTE_EPOCH_REF).is_some()
    {
        anyhow::bail!(
            "git-remote-mlsgit blocked fetch: remote omitted {} (possible epoch-hiding attack)",
            EPOCH_REF
        );
    }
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

    // 1. Verify staged `refs/mlsgit/epoch` (strict fast-forward + chain + read-only OpenMLS dry-run
    //    of `commit.mls`) BEFORE advancing `REMOTE_EPOCH_REF` or verifying any code branch!
    if let Some(staged_ep_oid) = epoch_log::resolve_ref(root, &epoch_staging) {
        verify_advertised_branch_tip(root, EPOCH_REF, &epoch_staging, &staged_ep_oid)?;
        let sk = mlsgit_core::keychain::resolve_storage_key(&identity)?;
        epoch_log::verify_epoch_chain_with_openmls(
            root, &paths, &sk, &gid, &staged_ep_oid, genesis,
        )?;
        git::git_run(root, &["update-ref", REMOTE_EPOCH_REF, &staged_ep_oid])?;
    }

    // 2. Verify every fetched code branch BEFORE Git updates remote-tracking refs or smudges files!
    for (_expected_sha, remote_ref, stage_ref) in &staged_refs {
        if remote_ref == EPOCH_REF {
            continue; // Already verified in step 1 above.
        }
        let staged_oid = epoch_log::resolve_ref(root, stage_ref).unwrap_or_default();
        verify_advertised_branch_tip(root, remote_ref, stage_ref, &staged_oid)?;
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

    let zero_oid = zero_oid_for_repo(root);
    let mut pre_push_stdin = String::new();
    let mut dsts = Vec::new();
    for spec in specs {
        let clean = spec.strip_prefix('+').unwrap_or(spec);
        let (src, dst) = clean
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("invalid push refspec: {}", spec))?;
        let local_sha = if src.is_empty() {
            zero_oid.clone()
        } else {
            epoch_log::resolve_ref(root, src)
                .ok_or_else(|| anyhow::anyhow!("cannot resolve push source '{}'", src))?
        };
        let remote_sha = remote_map
            .get(dst)
            .cloned()
            .unwrap_or_else(|| zero_oid.clone());
        pre_push_stdin.push_str(&format!("{} {} {} {}\n", src, local_sha, dst, remote_sha));
        dsts.push(dst.to_string());
    }

    // Fetch current remote `refs/mlsgit/epoch` directly from `real_url` BEFORE running the push
    // airlock so stale-epoch checks work identically on `mlsgit::<url>` remotes!
    // Fail closed if `REMOTE_EPOCH_REF` existed previously but the host omitted `EPOCH_REF` from `ls-remote`!
    let pushing_only_epoch = dsts.iter().all(|d| d == EPOCH_REF);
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
    } else if !pushing_only_epoch && epoch_log::resolve_ref(root, REMOTE_EPOCH_REF).is_some() {
        let msg = format!(
            "git-remote-mlsgit blocked push: remote omitted {} from ls-remote (possible epoch-hiding freeze attack)",
            EPOCH_REF
        );
        for dst in &dsts {
            writeln!(writer, "error {} {}", dst, msg)?;
        }
        return Ok(());
    }

    // Unconditional push airlock (cannot be bypassed with `git push --no-verify`).
    if let Err(e) = mlsgit_core::ops::hooks::pre_push_check(root, &pre_push_stdin) {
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
