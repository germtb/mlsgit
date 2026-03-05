use std::path::{Path, PathBuf};
use std::process::Command;

/// Find the git root directory by walking up from `start`.
pub fn find_git_root(start: Option<&Path>) -> anyhow::Result<PathBuf> {
    let start = match start {
        Some(p) => p.to_path_buf(),
        None => std::env::current_dir()?,
    };
    let mut current = start.as_path();
    loop {
        if current.join(".git").exists() {
            return Ok(current.to_path_buf());
        }
        current = current
            .parent()
            .ok_or_else(|| anyhow::anyhow!("not a git repository (no .git found)"))?;
    }
}

/// Run a git command in the given directory, returning stdout as a string.
pub fn git_run(root: &Path, args: &[&str]) -> anyhow::Result<String> {
    let output = Command::new("git")
        .args(args)
        .current_dir(root)
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("git {} failed: {}", args.join(" "), stderr.trim());
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

/// List tracked files using `git ls-files -z`, excluding .mlsgit/, .gitattributes, .gitignore.
pub fn git_ls_files(root: &Path) -> anyhow::Result<Vec<String>> {
    let output = git_run(root, &["ls-files", "-z"])?;
    let files: Vec<String> = output
        .split('\0')
        .filter(|s| !s.is_empty())
        .filter(|s| {
            !s.starts_with(".mlsgit/")
                && *s != ".gitattributes"
                && *s != ".gitignore"
        })
        .map(|s| s.to_string())
        .collect();
    Ok(files)
}

/// Get the content of a blob from the git index: `git show :<file>`.
pub fn git_show_blob(root: &Path, file_path: &str) -> anyhow::Result<Vec<u8>> {
    let spec = format!(":{}", file_path);
    let output = Command::new("git")
        .args(["show", &spec])
        .current_dir(root)
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("git show {} failed: {}", spec, stderr.trim());
    }
    Ok(output.stdout)
}

/// Get the current branch name.
pub fn get_current_branch(root: &Path) -> anyhow::Result<String> {
    let output = git_run(root, &["rev-parse", "--abbrev-ref", "HEAD"])?;
    Ok(output.trim().to_string())
}

/// Get the main branch name (main or master).
pub fn get_main_branch(root: &Path) -> anyhow::Result<String> {
    // Try "main" first, then "master"
    if git_run(root, &["rev-parse", "--verify", "refs/heads/main"]).is_ok() {
        return Ok("main".to_string());
    }
    if git_run(root, &["rev-parse", "--verify", "refs/heads/master"]).is_ok() {
        return Ok("master".to_string());
    }
    // Fallback: ask git for the default
    let output = git_run(root, &["symbolic-ref", "--short", "HEAD"])?;
    Ok(output.trim().to_string())
}

/// Install the clean/smudge filter configuration in .git/config.
pub fn install_filter_config(root: &Path) -> anyhow::Result<()> {
    let binary = resolve_filter_binary()?;
    let clean_cmd = format!("{} filter clean %f", binary);
    let smudge_cmd = format!("{} filter smudge %f", binary);

    git_run(root, &["config", "filter.mlsgit.clean", &clean_cmd])?;
    git_run(root, &["config", "filter.mlsgit.smudge", &smudge_cmd])?;
    git_run(root, &["config", "filter.mlsgit.required", "true"])?;
    Ok(())
}

/// Delete a remote branch (best-effort, warns on failure).
pub fn git_delete_remote_branch(root: &Path, branch: &str) {
    if let Err(e) = git_run(root, &["push", "origin", "--delete", branch]) {
        eprintln!("warning: could not delete remote branch '{}': {}", branch, e);
    }
}

/// Stage all changes under .mlsgit/ and commit (best-effort, warns on failure).
/// Does nothing if there are no changes to commit.
pub fn git_commit_mlsgit_changes(root: &Path, message: &str) {
    if let Err(e) = git_run(root, &["add", ".mlsgit/"]) {
        eprintln!("warning: could not stage .mlsgit/ changes: {}", e);
        return;
    }
    // Check if there are staged changes
    let diff = git_run(root, &["diff", "--cached", "--quiet"]);
    if diff.is_ok() {
        // exit 0 means no staged changes
        return;
    }
    if let Err(e) = git_run(root, &["commit", "-m", message]) {
        eprintln!("warning: could not commit .mlsgit/ changes: {}", e);
    }
}

/// Install pre-commit and post-merge git hooks for automatic seal/verify.
/// Idempotent — checks for an existing `mlsgit` marker before writing.
pub fn install_hooks(root: &Path) -> anyhow::Result<()> {
    let binary = resolve_filter_binary()?;
    let hooks_dir = root.join(".git").join("hooks");
    std::fs::create_dir_all(&hooks_dir)?;

    let marker = "# mlsgit-managed hook";

    // pre-commit: run mlsgit seal and stage the manifest
    let pre_commit_path = hooks_dir.join("pre-commit");
    if !hook_has_marker(&pre_commit_path, marker) {
        let script = format!(
            "#!/bin/sh\n{marker}\n\
             {binary} seal && git add .mlsgit/merkle.toml\n",
            marker = marker,
            binary = binary,
        );
        std::fs::write(&pre_commit_path, script)?;
        set_executable(&pre_commit_path)?;
    }

    // post-merge: run mlsgit verify
    let post_merge_path = hooks_dir.join("post-merge");
    if !hook_has_marker(&post_merge_path, marker) {
        let script = format!(
            "#!/bin/sh\n{marker}\n\
             {binary} verify\n",
            marker = marker,
            binary = binary,
        );
        std::fs::write(&post_merge_path, script)?;
        set_executable(&post_merge_path)?;
    }

    Ok(())
}

/// Check if a hook file already contains our marker.
fn hook_has_marker(path: &Path, marker: &str) -> bool {
    std::fs::read_to_string(path)
        .map(|content| content.contains(marker))
        .unwrap_or(false)
}

/// Set a file as executable (Unix only).
fn set_executable(path: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(path)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(path, perms)?;
    }
    let _ = path; // suppress unused warning on non-unix
    Ok(())
}

/// Resolve the path to the mlsgit binary.
fn resolve_filter_binary() -> anyhow::Result<String> {
    // Use the current executable path
    let exe = std::env::current_exe()?;
    Ok(exe.to_string_lossy().to_string())
}
