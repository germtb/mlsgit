use std::path::{Path, PathBuf};
use std::process::Command;

/// Walk up from `start` (or cwd) to locate the repository root (standard, worktree, or bare).
pub fn find_git_root(start: Option<&Path>) -> anyhow::Result<PathBuf> {
    let start = match start {
        Some(p) => p.to_path_buf(),
        None => std::env::current_dir()?,
    };
    let mut cur = start.as_path();
    loop {
        if cur.join(".git").exists()
            || (cur.join("HEAD").is_file() && cur.join("objects").is_dir())
        {
            return Ok(cur.to_path_buf());
        }
        cur = cur
            .parent()
            .ok_or_else(|| anyhow::anyhow!("not a git repository (no .git found)"))?;
    }
}

/// Run a git command and return stdout as UTF-8 string.
pub fn git_run(root: &Path, args: &[&str]) -> anyhow::Result<String> {
    let bytes = git_run_bytes(root, args)?;
    Ok(String::from_utf8_lossy(&bytes).to_string())
}

/// Run a git command and return raw stdout bytes.
pub fn git_run_bytes(root: &Path, args: &[&str]) -> anyhow::Result<Vec<u8>> {
    let output = Command::new("git")
        .args(args)
        .current_dir(root)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("git {} failed: {}", args.join(" "), stderr.trim());
    }
    Ok(output.stdout)
}

/// List all tracked paths in the git index (`git ls-files -z`).
pub fn ls_index_all(root: &Path) -> anyhow::Result<Vec<String>> {
    let out = git_run(root, &["ls-files", "-z"])?;
    Ok(out
        .split('\0')
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect())
}

/// List `(mode, blob_oid, path)` entries in a commit or tree using STRICT UTF-8 (`git ls-tree -r -z`).
/// Rejects any non-UTF-8 path bytes fail-closed (blocks lossy UTF-8 filename aliasing attacks!).
pub fn ls_tree_entries_with_oid(root: &Path, rev: &str) -> anyhow::Result<Vec<(String, String, String)>> {
    let raw = git_run_bytes(root, &["ls-tree", "-r", "-z", rev])?;
    let mut entries = Vec::new();
    for rec in raw.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        let rec_str = std::str::from_utf8(rec)
            .map_err(|_| anyhow::anyhow!("forbidden non-UTF-8 filename in git tree '{}'", rev))?;
        let (meta, path) = rec_str
            .split_once('\t')
            .ok_or_else(|| anyhow::anyhow!("malformed git ls-tree entry: {}", rec_str))?;
        let mut parts = meta.split_whitespace();
        let mode = parts
            .next()
            .ok_or_else(|| anyhow::anyhow!("missing mode in git ls-tree entry: {}", rec_str))?;
        let _kind = parts.next();
        let oid = parts
            .next()
            .ok_or_else(|| anyhow::anyhow!("missing blob oid in git ls-tree entry: {}", rec_str))?;
        entries.push((mode.to_string(), oid.to_string(), path.to_string()));
    }
    Ok(entries)
}

/// List `(mode, path)` entries in a commit or tree using strict UTF-8.
pub fn ls_tree_entries(root: &Path, rev: &str) -> anyhow::Result<Vec<(String, String)>> {
    Ok(ls_tree_entries_with_oid(root, rev)?
        .into_iter()
        .map(|(m, _, p)| (m, p))
        .collect())
}

/// Read raw blob bytes directly by Git object OID (`git cat-file blob <oid>` — immune to path aliasing!).
pub fn cat_file_blob(root: &Path, oid: &str) -> anyhow::Result<Vec<u8>> {
    git_run_bytes(root, &["cat-file", "blob", oid])
}

/// True for regular Git file modes (`100644` non-executable, `100755` executable).
pub fn is_regular_file_mode(mode: &str) -> bool {
    mode == "100644" || mode == "100755"
}

/// List all tracked paths in a commit tree (`git ls-tree -r -z --name-only <rev>`).
pub fn ls_tree_all(root: &Path, rev: &str) -> anyhow::Result<Vec<String>> {
    let out = git_run(root, &["ls-tree", "-r", "-z", "--name-only", rev])?;
    Ok(out
        .split('\0')
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect())
}

/// List tracked content files in the index (excluding .mlsgit/, .gitattributes, .gitignore).
pub fn ls_content_files(root: &Path) -> anyhow::Result<Vec<String>> {
    Ok(ls_index_all(root)?
        .into_iter()
        .filter(|p| is_content_file(p))
        .collect())
}

pub fn is_content_file(path: &str) -> bool {
    let file_name = path.rsplit('/').next().unwrap_or(path);
    !path.starts_with(".mlsgit/") && file_name != ".gitattributes" && file_name != ".gitignore"
}

/// True for metadata paths covered by the Merkle tree (includes `.gitattributes`, `.gitignore`, and `.mlsgit/*`).
pub fn is_merkle_meta_file(path: &str) -> bool {
    let file_name = path.rsplit('/').next().unwrap_or(path);
    file_name == ".gitattributes"
        || file_name == ".gitignore"
        || path == ".mlsgit/config.toml"
        || path == ".mlsgit/README.md"
        || path == ".mlsgit/.gitattributes"
}

/// Run a git command with stdin bytes and return stdout as UTF-8.
pub fn git_run_stdin(root: &Path, args: &[&str], input: &[u8]) -> anyhow::Result<String> {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new("git")
        .args(args)
        .current_dir(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input)?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("git {} failed: {}", args.join(" "), stderr.trim());
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

/// Return parent commit OIDs of `rev`.
pub fn commit_parents(root: &Path, rev: &str) -> anyhow::Result<Vec<String>> {
    let out = git_run(root, &["rev-list", "--parents", "-n", "1", rev])?;
    Ok(out.split_whitespace().skip(1).map(ToString::to_string).collect())
}

/// Read raw blob bytes from the git index (`git show :<path>`).
pub fn show_index_blob(root: &Path, path: &str) -> anyhow::Result<Vec<u8>> {
    git_run_bytes(root, &["show", &format!(":{}", path)])
}

/// Read raw blob bytes from a revision or tree OID (`git show <rev>:<path>`).
pub fn show_rev_blob(root: &Path, rev: &str, path: &str) -> anyhow::Result<Vec<u8>> {
    git_run_bytes(root, &["show", &format!("{}:{}", rev, path)])
}

/// Read raw commit object bytes (`git cat-file commit <rev>`).
pub fn cat_file_commit(root: &Path, rev: &str) -> anyhow::Result<Vec<u8>> {
    git_run_bytes(root, &["cat-file", "commit", rev])
}

/// Return current HEAD commit SHA, or empty string if HEAD is unborn.
pub fn head_commit(root: &Path) -> String {
    git_run(root, &["rev-parse", "--verify", "HEAD"])
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

/// Return first parent SHA of HEAD (`HEAD^1`), or empty string if HEAD is a root commit.
pub fn head_parent_commit(root: &Path) -> String {
    git_run(root, &["rev-parse", "--verify", "HEAD^1"])
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub fn get_current_branch(root: &Path) -> anyhow::Result<String> {
    Ok(git_run(root, &["rev-parse", "--abbrev-ref", "HEAD"])?
        .trim()
        .to_string())
}

pub fn get_main_branch(root: &Path) -> anyhow::Result<String> {
    for name in ["main", "master"] {
        if git_run(root, &["rev-parse", "--verify", &format!("refs/heads/{}", name)]).is_ok()
            || git_run(
                root,
                &["rev-parse", "--verify", &format!("refs/remotes/origin/{}", name)],
            )
            .is_ok()
        {
            return Ok(name.to_string());
        }
    }
    Ok(git_run(root, &["symbolic-ref", "--short", "HEAD"])?
        .trim()
        .to_string())
}

/// Install clean/smudge filters, textconv diff, encrypted merge driver, and commit signing in `.git/config`.
pub fn install_git_config(root: &Path, binary: &str) -> anyhow::Result<()> {
    let paths = crate::paths::MlsGitPaths::new(root);
    let quoted = shell_quote(binary);

    // Disable CRLF mangling so multi-record SGitChar delta separators stay byte-exact on Windows.
    git_run(root, &["config", "core.autocrlf", "false"])?;

    git_run(root, &["config", "filter.mlsgit.clean", &format!("{} filter clean %f", quoted)])?;
    git_run(root, &["config", "filter.mlsgit.smudge", &format!("{} filter smudge %f", quoted)])?;
    git_run(root, &["config", "filter.mlsgit.process", &format!("{} filter process", quoted)])?;
    git_run(root, &["config", "filter.mlsgit.required", "true"])?;

    git_run(root, &["config", "diff.mlsgit.textconv", &format!("{} filter textconv", quoted)])?;

    git_run(root, &["config", "merge.mlsgit.name", "mlsgit encrypted merge driver"])?;
    git_run(
        root,
        &["config", "merge.mlsgit.driver", &format!("{} filter merge %O %A %B %P", quoted)],
    )?;

    // Install repo-local gpg.program wrapper so every commit/merge/rebase/cherry-pick is sealed & checked.
    std::fs::create_dir_all(paths.local_dir())?;
    let gpg_script = paths.gpg_wrapper();
    #[cfg(windows)]
    {
        let win_bin = binary.replace('"', "\"\"");
        std::fs::write(&gpg_script, format!("@echo off\r\n\"{}\" filter gpg %*\r\n", win_bin))?;
    }
    #[cfg(not(windows))]
    {
        std::fs::write(&gpg_script, format!("#!/bin/sh\nexec {} filter gpg \"$@\"\n", quoted))?;
        set_executable(&gpg_script)?;
    }

    let gpg_cfg_path = gpg_script.to_string_lossy().replace('\\', "/");
    git_run(root, &["config", "commit.gpgsign", "true"])?;
    git_run(root, &["config", "gpg.format", "openpgp"])?;
    git_run(root, &["config", "gpg.program", &gpg_cfg_path])?;
    git_run(root, &["config", "user.signingkey", "mlsgit"])?;

    // Lock filter rules inside `$GIT_DIR/info/attributes` (highest Git precedence — overrides tracked
    // `.gitattributes` so a malicious server can NEVER strip filters on checkout), while preserving
    // any pre-existing user lines!
    let info_dir = paths.git_dir().join("info");
    std::fs::create_dir_all(&info_dir)?;
    let info_attr = info_dir.join("attributes");
    let mut attr_out = std::fs::read_to_string(&info_attr).unwrap_or_default();
    if !attr_out.is_empty() && !attr_out.ends_with('\n') {
        attr_out.push('\n');
    }
    for rule in [
        "* -text filter=mlsgit diff=mlsgit merge=mlsgit",
        ".gitattributes -filter !diff !merge",
        ".gitignore -filter !diff !merge",
        "**/.gitattributes -filter !diff !merge",
        "**/.gitignore -filter !diff !merge",
        ".mlsgit/** -filter !diff !merge",
    ] {
        if !attr_out.lines().any(|l| l.trim() == rule) {
            attr_out.push_str(rule);
            attr_out.push('\n');
        }
    }
    std::fs::write(&info_attr, attr_out)?;

    // Configure `remote.origin.fetch` to fast-forward fetch `refs/mlsgit/epoch` (NO `+` force-fetch!),
    ensure_origin_transport(root, binary);
    Ok(())
}

/// Ensure `remote.origin.fetch` includes `refs/mlsgit/epoch` and upgrade `origin` to `mlsgit::<url>`
/// when the matching `git-remote-mlsgit` binary is on `PATH` (idempotent; safe to call on `sync`).
pub fn ensure_origin_transport(root: &Path, binary: &str) {
    if let Ok(raw_url) = git_run(root, &["remote", "get-url", "origin"]) {
        let url = raw_url.trim();
        let existing = git_run(root, &["config", "--get-all", "remote.origin.fetch"]).unwrap_or_default();
        let spec = format!("{}:{}", crate::epoch_log::EPOCH_REF, crate::epoch_log::REMOTE_EPOCH_REF);
        if !existing.lines().any(|l| l.trim() == spec) {
            let _ = git_run(root, &["config", "--add", "remote.origin.fetch", &spec]);
        }
        if !url.is_empty() && !url.starts_with("mlsgit::") && matching_remote_helper_on_path(binary) {
            let _ = git_run(root, &["remote", "set-url", "origin", &format!("mlsgit::{}", url)]);
        }
    }
}

/// True iff the first `git-remote-mlsgit` executable on `PATH` resolves (following symlinks!) to
/// the same directory as `binary` (supports Homebrew/usr-local symlinks while still preventing
/// `cargo test` debug binaries from accidentally invoking a stale `~/.cargo/bin/git-remote-mlsgit`!).
fn matching_remote_helper_on_path(binary: &str) -> bool {
    let bin_name = if cfg!(windows) {
        "git-remote-mlsgit.exe"
    } else {
        "git-remote-mlsgit"
    };
    let expected_dir = std::fs::canonicalize(binary)
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let Some(paths) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&paths) {
        let candidate = dir.join(bin_name);
        if candidate.is_file() {
            let found_dir = std::fs::canonicalize(&candidate)
                .ok()
                .and_then(|p| p.parent().map(Path::to_path_buf));
            return expected_dir.is_some() && found_dir == expected_dir;
        }
    }
    false
}

/// Install pre-commit, commit-msg, pre-push, post-merge, post-checkout, and post-rewrite hooks
/// (worktree-safe via `paths.git_dir().join("hooks")`).
pub fn install_hooks(root: &Path, binary: &str) -> anyhow::Result<()> {
    if let Ok(hp) = git_run(root, &["config", "--get", "core.hooksPath"]) {
        let hp = hp.trim();
        if !hp.is_empty() {
            eprintln!(
                "mlsgit warning: Git `core.hooksPath` is set to '{}' — hooks installed in .git/hooks/ will be skipped unless you unset `core.hooksPath` or invoke mlsgit hooks from your hook runner!",
                hp
            );
        }
    }
    let paths = crate::paths::MlsGitPaths::new(root);
    let hooks_dir = paths.git_dir().join("hooks");
    if !hooks_dir.exists() {
        std::fs::create_dir_all(&hooks_dir)?;
    }
    let marker = "# mlsgit-managed hook";
    let quoted = shell_quote(binary);

    for (name, cmd) in [
        ("pre-commit", format!("{quoted} filter pre-commit")),
        ("commit-msg", format!("{quoted} filter commit-msg \"$1\"")),
        ("pre-push", format!("{quoted} filter pre-push \"$@\"")),
        ("post-merge", format!("{quoted} verify")),
        ("post-checkout", format!("{quoted} filter post-checkout \"$@\"")),
        ("post-rewrite", format!("{quoted} filter post-checkout")),
    ] {
        let path = hooks_dir.join(name);
        if !hook_has_marker(&path, marker) {
            // Preserve any pre-existing user hook as `<hook>.mlsgit-user` and chain-run it!
            let user_backup = hooks_dir.join(format!("{}.mlsgit-user", name));
            let has_user_hook = if path.exists() {
                if !user_backup.exists() {
                    std::fs::rename(&path, &user_backup)?;
                }
                true
            } else {
                user_backup.exists()
            };
            let script = if has_user_hook {
                format!(
                    "#!/bin/sh\nset -e\n{marker}\n{cmd}\nif [ -x \"$0.mlsgit-user\" ]; then \"$0.mlsgit-user\" \"$@\"; fi\n"
                )
            } else {
                format!("#!/bin/sh\nset -e\n{marker}\nexec {cmd}\n")
            };
            std::fs::write(&path, script)?;
            set_executable(&path)?;
        }
    }
    Ok(())
}

/// Hash raw bytes into the git object DB (`git hash-object -w --stdin`) and return the OID.
pub fn hash_object_write(root: &Path, data: &[u8]) -> anyhow::Result<String> {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new("git")
        .args(["hash-object", "-w", "--stdin"])
        .current_dir(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child.stdin.take().unwrap().write_all(data)?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        anyhow::bail!(
            "git hash-object failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Get the git file mode (e.g. "100644" or "100755") for a staged path.
pub fn index_file_mode(root: &Path, path: &str) -> anyhow::Result<String> {
    let out = git_run(root, &["ls-files", "-s", "--", path])?;
    let mode = out
        .split_whitespace()
        .next()
        .ok_or_else(|| anyhow::anyhow!("path '{}' not in git index", path))?;
    Ok(mode.to_string())
}

/// Resolve the mlsgit executable path (respects MLSGIT_BIN override for tests).
pub fn resolve_binary() -> anyhow::Result<String> {
    if let Ok(override_bin) = std::env::var("MLSGIT_BIN") {
        if !override_bin.is_empty() {
            return Ok(override_bin);
        }
    }
    Ok(std::env::current_exe()?.to_string_lossy().to_string())
}

/// Force git to re-checkout tracked content files through the smudge filter.
pub fn recheckout_content_files(root: &Path) -> anyhow::Result<()> {
    let files = ls_content_files(root)?;
    for f in &files {
        let p = root.join(f);
        if p.exists() {
            let _ = std::fs::remove_file(&p);
        }
    }
    for chunk in files.chunks(200) {
        let mut args = vec!["checkout", "--"];
        for f in chunk {
            args.push(f.as_str());
        }
        git_run(root, &args)?;
    }
    Ok(())
}

/// Delete a remote branch (best-effort).
pub fn delete_remote_branch(root: &Path, branch: &str) {
    if let Err(e) = git_run(root, &["push", "origin", "--delete", branch]) {
        eprintln!("warning: could not delete remote branch '{}': {}", branch, e);
    }
}

fn hook_has_marker(path: &Path, marker: &str) -> bool {
    std::fs::read_to_string(path)
        .map(|c| c.contains(marker))
        .unwrap_or(false)
}

#[allow(unused_variables)]
fn set_executable(path: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(path)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(path, perms)?;
    }
    Ok(())
}

fn shell_quote(s: &str) -> String {
    #[cfg(windows)]
    let s = s.replace('\\', "/");
    format!("'{}'", s.replace('\'', "'\\''"))
}
