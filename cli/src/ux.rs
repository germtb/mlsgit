//! Layer-5 CLI UX: automatic commit-message encryption (`commit-msg` hook), decrypted `mlsgit log`,
//! and interactive `mlsgit rebase -i` subject decryption. Built strictly on top of `mlsgit-core`!

use std::path::Path;

use mlsgit_core::config::LocalIdentity;
use mlsgit_core::git;
use mlsgit_core::ops::hooks::{COMMIT_MSG_CONTEXT, COMMIT_MSG_PREFIX};
use mlsgit_core::ops::integrity;
use mlsgit_core::ops::session::{self, CommitLogSession};
use mlsgit_core::paths::MlsGitPaths;

/// `commit-msg` hook: automatically encrypts & signs commit messages via Layer-4 `box`.
pub fn commit_msg(root: &Path, msg_file: &Path) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    if !paths.config_toml().exists() || !paths.identity_toml().exists() {
        return Ok(());
    }
    let identity = LocalIdentity::read(&paths.identity_toml())?;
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
    let plaintext_bytes = if let Some(existing_env) = trimmed.strip_prefix(COMMIT_MSG_PREFIX) {
        let env_bytes = existing_env.trim().as_bytes();
        let verified_source = ["CHERRY_PICK_HEAD", "REBASE_HEAD"].into_iter().any(|r| {
            git::git_run(root, &["rev-parse", "--verify", "--quiet", r]).is_ok()
                && integrity::verify_revision(root, r, false, false).is_ok()
        });
        let unboxed = if verified_source {
            CommitLogSession::open(root)?.unbox_commit_msg(root, env_bytes)
        } else {
            session::unbox_message(root, Some(COMMIT_MSG_CONTEXT), env_bytes)
        };
        match unboxed {
            Ok(m) => m.raw_plaintext,
            Err(e) => anyhow::bail!("mlsgit blocked unverified boxed commit message: {}", e),
        }
    } else {
        trimmed.as_bytes().to_vec()
    };
    let envelope = session::box_message_chained(root, COMMIT_MSG_CONTEXT, None, &plaintext_bytes)?;
    std::fs::write(msg_file, format!("{}{}\n", COMMIT_MSG_PREFIX, envelope))?;
    Ok(())
}

/// Interactive rebase sequence editor: decrypts `mlsgit:box:...` subjects in git's rebase todo list,
/// flagging commits whose `CommitSeal` fails verification.
pub fn rebase_todo(root: &Path, todo_file: &Path) -> anyhow::Result<()> {
    let content = std::fs::read_to_string(todo_file)?;
    let log_sess = CommitLogSession::open(root).ok();
    let mut rewritten = String::with_capacity(content.len());
    for line in content.lines() {
        if let Some(pos) = line.find(COMMIT_MSG_PREFIX) {
            let prefix = &line[..pos];
            let env_str = line[pos + COMMIT_MSG_PREFIX.len()..].trim();
            let sha_opt = prefix.split_whitespace().nth(1);
            let seal_ok = sha_opt
                .is_some_and(|sha| integrity::verify_revision(root, sha, false, false).is_ok());
            let decoded = log_sess
                .as_ref()
                .and_then(|s| s.unbox_commit_msg(root, env_str.as_bytes()).ok())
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

/// Print commit history with `mlsgit:box:...` commit messages transparently decrypted & seal-checked.
pub fn log(root: &Path, args: &[String]) -> anyhow::Result<()> {
    let oneline = args.iter().any(|a| a == "--oneline");
    let mut git_args: Vec<&str> = vec!["log", "--format=%H%x1f%an%x1f%ad%x1f%B%x1e"];
    for a in args {
        if a != "--oneline" {
            git_args.push(a.as_str());
        }
    }
    let out = git::git_run(root, &git_args)?;
    let loaded = CommitLogSession::open(root).ok();

    for rec in out.split('\x1e').filter(|s| !s.trim().is_empty()) {
        let mut fields = rec.trim_start_matches('\n').splitn(4, '\x1f');
        let sha = fields.next().unwrap_or("");
        let git_author = fields.next().unwrap_or("");
        let date = fields.next().unwrap_or("");
        let raw_msg = fields.next().unwrap_or("").trim();

        let (display_author, display_msg, seal_badge) =
            if let Some(env) = raw_msg.strip_prefix(COMMIT_MSG_PREFIX) {
                match &loaded {
                    Some(sess) => match sess.unbox_commit_msg(root, env.trim().as_bytes()) {
                        Ok(m) => {
                            let seal_ok =
                                sess.verify_seal_only(root, sha, Some((&m.sender_id, m.epoch)));
                            let badge = if seal_ok { "" } else { "[UNVERIFIED SEAL] " };
                            (
                                format!(
                                    "{} ({}){}",
                                    m.sender_name,
                                    &m.sender_id[..8.min(m.sender_id.len())],
                                    if seal_ok { "" } else { " [UNVERIFIED SEAL]" }
                                ),
                                m.plaintext
                                    .unwrap_or_else(|| "<binary commit message>".to_string()),
                                badge,
                            )
                        }
                        Err(e) => (
                            git_author.to_string(),
                            format!("<unable to decrypt: {}>", e),
                            "[UNVERIFIED] ",
                        ),
                    },
                    None => (
                        git_author.to_string(),
                        "<unable to decrypt: no local MLS state>".to_string(),
                        "",
                    ),
                }
            } else {
                let seal_ok = loaded
                    .as_ref()
                    .is_some_and(|sess| sess.verify_seal_only(root, sha, None));
                if seal_ok {
                    (git_author.to_string(), raw_msg.to_string(), "")
                } else {
                    (
                        format!("{} [UNVERIFIED SEAL]", git_author),
                        raw_msg.to_string(),
                        "[UNVERIFIED SEAL] ",
                    )
                }
            };

        if oneline {
            let subj = display_msg.lines().next().unwrap_or("");
            println!("{} {}{}", &sha[..7.min(sha.len())], seal_badge, subj);
        } else {
            println!("commit {}", sha);
            println!("Author: {}", display_author);
            println!("Date:   {}", date);
            println!();
            for line in display_msg.lines() {
                println!("    {}", line);
            }
            println!();
        }
    }
    Ok(())
}

/// Run `git rebase` with an interactive sequence editor that decrypts `mlsgit:box:...` commit subjects.
pub fn rebase(root: &Path, args: &[String]) -> anyhow::Result<()> {
    let binary = git::resolve_binary()?;
    let seq_editor = format!(
        "'{}' filter rebase-todo",
        binary.replace('\\', "/").replace('\'', "'\\''")
    );
    let mut cmd = std::process::Command::new("git");
    cmd.current_dir(root)
        .args(["-c", &format!("sequence.editor={}", seq_editor), "rebase"])
        .args(args);
    let status = cmd.status()?;
    if !status.success() {
        anyhow::bail!("git rebase exited with {}", status);
    }
    Ok(())
}
