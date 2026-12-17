//! Verify-before-decrypt Git remote helper (`git-remote-mlsgit`, URL format `mlsgit::<real_url>`).
//!
//! Intercepts stock `git clone`, `git fetch`, `git pull`, and `git push`:
//!   - Joined fetch verifies MLS and signed publications before advertising destinations.
//!     The filter authenticates each requested file before returning plaintext.
//!   - On `push`: unconditionally runs the `pre-push` airlock (cannot be bypassed with `--no-verify`)
//!     before forwarding objects to `<real_url>`.

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use mlsgit_core::config::LocalIdentity;
use mlsgit_core::epoch_log::{self, EPOCH_REF};
use mlsgit_core::git;
use mlsgit_core::paths::MlsGitPaths;

use anyhow::{ensure, Context};
use mlsgit_core::ops::{hooks, publication};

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

/// True iff this checkout is a joined member (checks locally pinned `<git_dir>/mlsgit/group_id` ->
/// `identity.toml`, NOT working-tree `.mlsgit/config.toml`, so deleting config.toml NEVER fails open!).
fn is_active_joined_member(root: &Path) -> anyhow::Result<bool> {
    let paths = MlsGitPaths::new(root);
    if !paths.identity_toml().try_exists()? {
        ensure!(
            !paths.local_group_id_pin().try_exists()?,
            "missing pinned identity"
        );
        return Ok(false);
    }
    let identity = LocalIdentity::read(&paths.identity_toml())?;
    Ok(!identity.group_id.is_empty())
}

/// Run the `gitremote-helpers(7)` stdin/stdout protocol for `mlsgit::<real_url>`.
pub fn run(
    real_url: &str,
    reader: &mut impl BufRead,
    writer: &mut impl Write,
) -> anyhow::Result<()> {
    let root = resolve_repo_root()?;
    let real_url = real_url.strip_prefix("mlsgit::").unwrap_or(real_url);

    let mut advertised = std::collections::BTreeMap::new();
    let mut listed = None;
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
            (advertised, listed) = handle_list(&root, real_url, cmd == "list for-push", writer)?;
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
            handle_fetch(&root, real_url, &batch, &advertised)?;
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
            handle_push(&root, real_url, &batch, &advertised, listed.take(), writer)?;
            writeln!(writer)?;
            writer.flush()?;
        } else {
            anyhow::bail!("unsupported git-remote-mlsgit command: {}", cmd);
        }
    }
    Ok(())
}

fn handle_list(
    root: &Path,
    url: &str,
    for_push: bool,
    writer: &mut impl Write,
) -> anyhow::Result<(
    std::collections::BTreeMap<String, String>,
    Option<publication::History>,
)> {
    let mut listed = None;
    let rows = git::git_run(root, &["ls-remote", "--symref", url])?;
    let mut refs = std::collections::BTreeMap::new();
    let mut head = None;
    for line in rows.lines() {
        let (value, name) = line.split_once('\t').context("invalid advertisement")?;
        if let Some(target) = value.strip_prefix("ref: ") {
            ensure!(
                name == "HEAD" && target.starts_with("refs/heads/"),
                "invalid symbolic ref"
            );
            head = Some(target);
        } else {
            ensure!(
                git::is_valid_git_oid_bytes(value.as_bytes()),
                "invalid advertised OID"
            );
            ensure!(refs.insert(name, value).is_none(), "duplicate ref");
        }
    }
    if is_active_joined_member(root)? && !(for_push && refs.is_empty()) {
        let history = listed.insert(if for_push {
            publication::refresh(root, url, false)?
        } else {
            publication::for_fetch(root, url)?
        });
        ensure!(
            refs.get(publication::LOG) == Some(&history.view.tip.as_str()),
            "publication changed during fetch; retry"
        );
        let epoch =
            epoch_log::resolve_ref(root, epoch_log::REMOTE_EPOCH_REF).context("missing epoch")?;
        ensure!(
            refs.get(EPOCH_REF) == Some(&epoch.as_str()),
            "epoch changed during fetch; retry"
        );
        for (name, tip) in &history.view.heads {
            match refs.get(name.as_str()) {
                Some(&id) => ensure!(id == tip, "publication mismatch or rollback on {name}"),
                None => {
                    // An unsigned deletion cannot erase a retained destination or block other refs.
                    eprintln!("mlsgit: remote missing {name}; retaining published tip {tip}");
                    if !for_push {
                        refs.insert(name, tip);
                    }
                }
            }
        }
        // Fetch the advertised request objects together, then validate each before advertising it.
        let requests = refs.iter().filter(|(name, _)| name.starts_with(publication::REQUESTS))
            .map(|(_, oid)| *oid).collect::<Vec<_>>();
        let fetch = ["fetch", "--quiet", "--no-tags", "--no-write-fetch-head"];
        let fetched = requests.is_empty() || git::git_run_stdin(
            root, &[fetch.as_slice(), &["--stdin", url]].concat(), requests.join("\n").as_bytes(),
        ).is_ok();
        refs.retain(|name, oid| {
            if name.starts_with(publication::REQUESTS) {
                // A broken request must not hide unrelated valid requests.
                return (fetched || git::git_run(root, &[fetch.as_slice(), &[url, *name]].concat()).is_ok())
                    && hooks::verify_welcome_commit(root, oid).is_ok();
            }
            *name == EPOCH_REF
                || *name == publication::LOG
                || history.view.heads.contains_key(*name)
        });
    }
    if let Some(target) = head.filter(|r| refs.contains_key(*r) && publication::is_code_ref(r)) {
        writeln!(writer, "@{target} HEAD")?;
        refs.remove("HEAD");
    }
    for (name, oid) in &refs {
        writeln!(writer, "{oid} {name}")?;
    }
    writeln!(writer)?;
    writer.flush()?;
    Ok((
        refs.into_iter()
            .map(|(r, o)| (r.to_owned(), o.to_owned()))
            .collect(),
        listed.filter(|_| for_push),
    ))
}

fn handle_fetch(
    root: &Path,
    url: &str,
    specs: &[String],
    advertised: &std::collections::BTreeMap<String, String>,
) -> anyhow::Result<()> {
    // Joined list has already downloaded and verified the exact objects before advertising them.
    let joined = is_active_joined_member(root)?;
    for spec in specs {
        let (oid, name) = spec.split_once(' ').context("invalid fetch request")?;
        ensure!(
            git::is_valid_git_oid_bytes(oid.as_bytes()),
            "invalid fetch OID"
        );
        ensure!(
            advertised.get(name).map(String::as_str) == Some(oid),
            "fetch does not match verified advertisement"
        );
        if !joined {
            git::git_run(
                root,
                &["fetch", "--no-write-fetch-head", "--no-tags", url, oid],
            )?;
        }
        git::git_run(root, &["cat-file", "-e", oid])?;
    }
    Ok(())
}

fn handle_push(
    root: &Path,
    url: &str,
    specs: &[String],
    advertised: &std::collections::BTreeMap<String, String>,
    listed: Option<publication::History>,
    writer: &mut impl Write,
) -> anyhow::Result<()> {
    ensure!(
        specs.len() == 1,
        "publish one ref at a time; batches cannot be split safely"
    );
    let spec = &specs[0];
    let (src, dst) = spec
        .trim_start_matches('+')
        .split_once(':')
        .context("missing push destination")?;
    let next = if src.is_empty() {
        None
    } else {
        Some(epoch_log::resolve_ref(root, src).context("missing source")?)
    };
    let result = if dst.starts_with(publication::REQUESTS) {
        if let Some(oid) = &next {
            hooks::verify_welcome_commit(root, oid)?;
        }
        git::git_run(
            root,
            &[
                "push",
                "--quiet",
                "--no-verify",
                url,
                &format!("{}:{dst}", next.as_deref().unwrap_or_default()),
            ],
        )
        .map(|_| ())
    } else {
        publication::push_code(
            root,
            url,
            dst,
            next.as_deref(),
            spec.starts_with('+'),
            advertised,
            listed,
        )
    };
    match result {
        Ok(()) => writeln!(writer, "ok {dst}")?,
        Err(e) => writeln!(
            writer,
            "error {dst} {}",
            format!("{e:#}").replace('\n', " ")
        )?,
    }
    Ok(())
}
