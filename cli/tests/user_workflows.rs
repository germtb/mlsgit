//! Real-world "normal user" E2E test suite.
//!
//! Covers everyday workflows where encrypted-git tools usually break:
//!   1. `rm -rf repo && git clone` + `mlsgit join` same-machine re-attach on same Mac with Touch ID.
//!   2. Independent reserve catches up after primary device loss.
//!   3. `mlsgit init` inside an existing Git repo that already has committed plaintext files.
//!   4. `git mv old.txt new_dir/renamed.txt` silent rename re-encryption (plus `--no-verify` guidance).
//!   5. Everyday Git edge cases: `git stash`/`pop`, empty files, `chmod +x`, spaces & Unicode filenames,
//!      literal `---MLSGIT-DELTA---` inside file content, nested `.gitignore`, and `git revert`.

use std::path::{Path, PathBuf};
use std::process::Command;

use tempfile::TempDir;

const MLSGIT_BIN: &str = env!("CARGO_BIN_EXE_mlsgit");

fn run_as(dir: &Path, home: &Path, keychain: &Path, bin: &str, args: &[&str]) -> std::process::Output {
    Command::new(bin)
        .args(args)
        .current_dir(dir)
        .env(
            "PATH",
            std::env::join_paths(
                std::iter::once(PathBuf::from(MLSGIT_BIN).parent().unwrap().to_owned()).chain(
                    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
                ),
            )
            .unwrap(),
        )
        .env("MLSGIT_BIN", MLSGIT_BIN)
        .env("MLSGIT_HOME", home)
        .env("MLSGIT_MOCK_KEYCHAIN_DIR", keychain)
        .env("MLSGIT_SKIP_BIOMETRIC", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .unwrap_or_else(|e| panic!("failed to run {} {:?}: {}", bin, args, e))
}

fn git_as(dir: &Path, home: &Path, kc: &Path, args: &[&str]) -> String {
    let out = run_as(dir, home, kc, "git", args);
    assert!(
        out.status.success(),
        "git {:?} failed in {}:\nstdout: {}\nstderr: {}",
        args,
        dir.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn git_try_as(dir: &Path, home: &Path, kc: &Path, args: &[&str]) -> Result<String, String> {
    let out = run_as(dir, home, kc, "git", args);
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        Err(format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ))
    }
}

fn mlsgit_as(dir: &Path, home: &Path, kc: &Path, args: &[&str]) -> String {
    let out = run_as(dir, home, kc, MLSGIT_BIN, args);
    assert!(
        out.status.success(),
        "mlsgit {:?} failed in {}:\nstdout: {}\nstderr: {}",
        args,
        dir.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn mlsgit_try_as(dir: &Path, home: &Path, kc: &Path, args: &[&str]) -> Result<String, String> {
    let out = run_as(dir, home, kc, MLSGIT_BIN, args);
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

fn init_bare(tmp: &Path) -> PathBuf {
    let bare = tmp.join("bare.git");
    std::fs::create_dir_all(&bare).unwrap();
    let h = tmp.join("bare-home");
    let kc = tmp.join("bare-kc");
    git_as(&bare, &h, &kc, &["init", "--bare"]);
    git_as(&bare, &h, &kc, &["symbolic-ref", "HEAD", "refs/heads/main"]);
    bare
}

fn read_member_id(repo: &Path, home: &Path) -> String {
    let gid = mlsgit_core::config::RepoConfig::read(&repo.join(".mlsgit/config.toml"))
        .unwrap()
        .group_id_bytes()
        .unwrap();
    let p = home
        .join("groups")
        .join(mlsgit_core::crypto::hex_encode(&gid))
        .join("identity.toml");
    let s = std::fs::read_to_string(p).unwrap();
    toml::from_str::<toml::Value>(&s).unwrap()["member_id"]
        .as_str()
        .unwrap()
        .to_string()
}

#[test]
fn same_machine_rm_rf_reclone_and_second_checkout() {
    let tmp = TempDir::new().unwrap();
    let bare = init_bare(tmp.path());
    let mac1_home = tmp.path().join("mac1-home");
    let mac1_kc = tmp.path().join("mac1-kc");

    let checkout1 = tmp.path().join("checkout1");
    std::fs::create_dir_all(&checkout1).unwrap();
    git_as(&checkout1, &mac1_home, &mac1_kc, &["init", "-b", "main"]);
    git_as(&checkout1, &mac1_home, &mac1_kc, &["config", "user.name", "Alice"]);
    git_as(&checkout1, &mac1_home, &mac1_kc, &["config", "user.email", "alice@test"]);
    git_as(&checkout1, &mac1_home, &mac1_kc, &["remote", "add", "origin", &bare.to_string_lossy()]);

    mlsgit_as(&checkout1, &mac1_home, &mac1_kc, &["init", "--name", "alice"]);
    git_as(&checkout1, &mac1_home, &mac1_kc, &["add", "."]);
    git_as(&checkout1, &mac1_home, &mac1_kc, &["commit", "-m", "init"]);
    std::fs::write(checkout1.join("app.py"), "print('hello from mac1')\n").unwrap();
    git_as(&checkout1, &mac1_home, &mac1_kc, &["add", "app.py"]);
    git_as(&checkout1, &mac1_home, &mac1_kc, &["commit", "-m", "add app"]);
    git_as(&checkout1, &mac1_home, &mac1_kc, &["push", "-u", "origin", "main"]);

    // Alice deletes her entire checkout (`rm -rf checkout1`) and re-clones on the SAME Mac!
    std::fs::remove_dir_all(&checkout1).unwrap();
    let reclone = tmp.path().join("reclone");
    git_as(tmp.path(), &mac1_home, &mac1_kc, &["clone", &bare.to_string_lossy(), "reclone"]);
    git_as(&reclone, &mac1_home, &mac1_kc, &["config", "user.name", "Alice"]);
    git_as(&reclone, &mac1_home, &mac1_kc, &["config", "user.email", "alice@test"]);

    assert!(!std::fs::read_to_string(reclone.join("app.py")).unwrap().contains("hello from mac1"));
    mlsgit_as(&reclone, &mac1_home, &mac1_kc, &["join"]);
    assert_eq!(
        std::fs::read_to_string(reclone.join("app.py")).unwrap(),
        "print('hello from mac1')\n"
    );

    // Second parallel checkout on same Mac: running `mlsgit join` auto-attaches instead of duplicating!
    let second = tmp.path().join("second");
    git_as(tmp.path(), &mac1_home, &mac1_kc, &["clone", &bare.to_string_lossy(), "second"]);
    mlsgit_as(&second, &mac1_home, &mac1_kc, &["join"]);
    assert_eq!(
        std::fs::read_to_string(second.join("app.py")).unwrap(),
        "print('hello from mac1')\n"
    );

    std::fs::write(reclone.join("app.py"), "print('updated after reclone')\n").unwrap();
    git_as(&reclone, &mac1_home, &mac1_kc, &["add", "app.py"]);
    git_as(&reclone, &mac1_home, &mac1_kc, &["commit", "-m", "post-reclone edit"]);
    git_as(&reclone, &mac1_home, &mac1_kc, &["push", "origin", "main"]);

    git_as(&second, &mac1_home, &mac1_kc, &["pull", "--ff-only"]);
    assert_eq!(
        std::fs::read_to_string(second.join("app.py")).unwrap(),
        "print('updated after reclone')\n"
    );
}

#[test]
fn offline_reserve_recovers_after_writer_loss() {
    let tmp = TempDir::new().unwrap();
    let bare = init_bare(tmp.path());

    let mac1_home = tmp.path().join("mac1-home");
    let mac1_kc = tmp.path().join("mac1-kc");
    let mac1 = tmp.path().join("mac1");
    std::fs::create_dir_all(&mac1).unwrap();
    git_as(&mac1, &mac1_home, &mac1_kc, &["init", "-b", "main"]);
    git_as(&mac1, &mac1_home, &mac1_kc, &["config", "user.name", "Alice"]);
    git_as(&mac1, &mac1_home, &mac1_kc, &["config", "user.email", "alice@test"]);
    git_as(&mac1, &mac1_home, &mac1_kc, &["remote", "add", "origin", &bare.to_string_lossy()]);
    let init_out = mlsgit_as(&mac1, &mac1_home, &mac1_kc, &["init", "--name", "alice-mac1"]);
    let mac1_fp = init_out
        .lines()
        .find_map(|l| l.trim().strip_prefix("Fingerprint:"))
        .unwrap()
        .trim()
        .to_string();
    git_as(&mac1, &mac1_home, &mac1_kc, &["add", "."]);
    git_as(&mac1, &mac1_home, &mac1_kc, &["commit", "-m", "init"]);
    std::fs::write(mac1.join("vault.txt"), "top secret from mac1\n").unwrap();
    git_as(&mac1, &mac1_home, &mac1_kc, &["add", "vault.txt"]);
    git_as(&mac1, &mac1_home, &mac1_kc, &["commit", "-m", "add vault"]);
    git_as(&mac1, &mac1_home, &mac1_kc, &["push", "-u", "origin", "main"]);

    // --- Path A: Machine 2 links as a second MLS device (separate home + separate keychain) ---
    let mac2_home = tmp.path().join("mac2-home");
    let mac2_kc = tmp.path().join("mac2-kc");
    let mac2 = tmp.path().join("mac2");
    git_as(tmp.path(), &mac2_home, &mac2_kc, &["clone", &bare.to_string_lossy(), "mac2"]);
    git_as(&mac2, &mac2_home, &mac2_kc, &["config", "user.name", "Alice Mac2"]);
    git_as(&mac2, &mac2_home, &mac2_kc, &["config", "user.email", "alice@test"]);

    mlsgit_as(&mac2, &mac2_home, &mac2_kc, &["join", "--name", "alice-mac2"]);
    let mac2_id = read_member_id(&mac2, &mac2_home);
    git_as(&mac2, &mac2_home, &mac2_kc, &["push", "-u", "origin", &format!("welcome/{mac2_id}")]);

    mlsgit_as(&mac1, &mac1_home, &mac1_kc, &["welcome", &mac2_id]);
    mlsgit_as(&mac2, &mac2_home, &mac2_kc, &["join", "--expect-member-fp", &mac1_fp]);
    assert_eq!(
        std::fs::read_to_string(mac2.join("vault.txt")).unwrap(),
        "top secret from mac1\n"
    );

    // Keep the independent reserve offline during two rotations and deletion of a draft branch.
    let mac1_id = read_member_id(&mac1, &mac1_home);
    let writer = |args: &[&str]| git_as(&mac1, &mac1_home, &mac1_kc, args);
    mlsgit_as(&mac1, &mac1_home, &mac1_kc, &["update"]);
    writer(&["checkout", "-b", "draft"]);
    std::fs::write(mac1.join("draft.bin"), b"\xff\0retained").unwrap();
    writer(&["add", "draft.bin"]);
    writer(&["commit", "-m", "draft"]);
    let draft = writer(&["rev-parse", "HEAD"]);
    writer(&["push", "origin", "draft"]);
    writer(&["checkout", "main"]);
    writer(&["push", "origin", "--delete", "draft"]);
    mlsgit_as(&mac1, &mac1_home, &mac1_kc, &["update"]);
    std::fs::write(mac1.join("vault.txt"), "top secret from mac1\nnew epoch\n").unwrap();
    writer(&["add", "vault.txt"]);
    writer(&["commit", "-m", "new epoch"]);
    writer(&["push", "origin", "main"]);

    // Lose the writer and its keychain BEFORE the reserve comes back online.
    std::fs::remove_dir_all(&mac1).unwrap();
    std::fs::remove_dir_all(&mac1_home).unwrap();
    std::fs::remove_dir_all(&mac1_kc).unwrap();
    git_as(&bare, &mac2_home, &mac2_kc, &["gc", "--prune=now"]);
    mlsgit_as(&mac2, &mac2_home, &mac2_kc, &["sync"]);
    assert_eq!(
        std::fs::read(mac2.join("vault.txt")).unwrap(),
        b"top secret from mac1\nnew epoch\n"
    );
    let restored = run_as(
        &mac2,
        &mac2_home,
        &mac2_kc,
        "git",
        &["show", "--textconv", &format!("{draft}:draft.bin")],
    );
    assert!(restored.status.success());
    assert_eq!(restored.stdout, b"\xff\0retained");
    mlsgit_as(&mac2, &mac2_home, &mac2_kc, &["remove", &mac1_id]);
    std::fs::write(mac2.join("vault.txt"), "updated from mac2!\n").unwrap();
    git_as(&mac2, &mac2_home, &mac2_kc, &["add", "vault.txt"]);
    git_as(&mac2, &mac2_home, &mac2_kc, &["commit", "-m", "edit from mac2"]);
    git_as(&mac2, &mac2_home, &mac2_kc, &["push", "origin", "main"]);
    mlsgit_as(&mac2, &mac2_home, &mac2_kc, &["verify", "HEAD"]);
}

#[test]
fn init_on_existing_repo_with_preexisting_files() {
    let tmp = TempDir::new().unwrap();
    let bare = init_bare(tmp.path());
    let home = tmp.path().join("home");
    let kc = tmp.path().join("kc");
    let repo = tmp.path().join("existing");
    std::fs::create_dir_all(repo.join("sub")).unwrap();

    // Existing plaintext git repo with prior commits BEFORE mlsgit init.
    git_as(&repo, &home, &kc, &["init", "-b", "main"]);
    git_as(&repo, &home, &kc, &["config", "user.name", "Alice"]);
    git_as(&repo, &home, &kc, &["config", "user.email", "alice@test"]);
    git_as(&repo, &home, &kc, &["remote", "add", "origin", &bare.to_string_lossy()]);
    std::fs::write(repo.join("legacy.py"), "LEGACY_SECRET = 42\n").unwrap();
    std::fs::write(repo.join("sub/cfg.json"), "{\"k\": \"v\"}\n").unwrap();
    git_as(&repo, &home, &kc, &["add", "."]);
    git_as(&repo, &home, &kc, &["commit", "-m", "pre-mlsgit commit"]);

    // Running `mlsgit init` migrates existing tracked files automatically so commit succeeds immediately.
    let out = mlsgit_as(&repo, &home, &kc, &["init", "--name", "alice"]);
    assert!(out.contains("Migrated:    2 existing tracked file(s)"));

    git_as(&repo, &home, &kc, &["add", ".mlsgit", ".gitattributes", ".gitignore"]);
    git_as(&repo, &home, &kc, &["commit", "-m", "enable mlsgit"]);
    mlsgit_as(&repo, &home, &kc, &["verify"]);
    git_as(&repo, &home, &kc, &["push", "origin", "main"]);
    mlsgit_as(&repo, &home, &kc, &["audit", "HEAD"]);
    // `--history` MUST catch the pre-mlsgit plaintext commit in ancestry!
    let err = mlsgit_try_as(&repo, &home, &kc, &["audit", "--history", "HEAD"]).unwrap_err();
    assert!(err.contains("missing .mlsgit/config.toml"), "{err}");

    // Verify HEAD blobs in git are now encrypted.
    let raw = git_as(&repo, &home, &kc, &["show", "HEAD:legacy.py"]);
    assert!(!raw.contains("LEGACY_SECRET"));
}

#[test]
fn git_mv_silent_rename_and_no_verify_guidance() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let kc = tmp.path().join("kc");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();

    git_as(&repo, &home, &kc, &["init", "-b", "main"]);
    git_as(&repo, &home, &kc, &["config", "user.name", "Alice"]);
    git_as(&repo, &home, &kc, &["config", "user.email", "alice@test"]);
    let bare = init_bare(tmp.path());
    git_as(&repo, &home, &kc, &["remote", "add", "origin", &bare.to_string_lossy()]);
    mlsgit_as(&repo, &home, &kc, &["init", "--name", "alice"]);
    git_as(&repo, &home, &kc, &["add", "."]);
    git_as(&repo, &home, &kc, &["commit", "-m", "init"]);

    std::fs::write(repo.join("old.txt"), "file to rename\n").unwrap();
    git_as(&repo, &home, &kc, &["add", "old.txt"]);
    git_as(&repo, &home, &kc, &["commit", "-m", "add old.txt"]);

    // 1. Standard `git mv` -> edit -> `git diff` -> `git stash` -> `git stash pop` -> `git commit`!
    std::fs::create_dir_all(repo.join("nested")).unwrap();
    git_as(&repo, &home, &kc, &["mv", "old.txt", "nested/renamed.txt"]);
    std::fs::write(repo.join("nested/renamed.txt"), "file to rename\nadded line\n").unwrap();
    let diff_out = git_as(&repo, &home, &kc, &["diff"]);
    assert!(diff_out.contains("+added line"));
    git_as(&repo, &home, &kc, &["stash", "push", "-m", "wip rename"]);
    git_as(&repo, &home, &kc, &["stash", "pop"]);
    git_as(&repo, &home, &kc, &["add", "-A"]);
    git_as(&repo, &home, &kc, &["commit", "-m", "rename file"]);
    mlsgit_as(&repo, &home, &kc, &["verify"]);
    git_as(&repo, &home, &kc, &["push", "origin", "main"]);
    mlsgit_as(&repo, &home, &kc, &["audit", "HEAD"]);

    // Re-checkout confirms renamed file decrypts cleanly under new path.
    std::fs::remove_file(repo.join("nested/renamed.txt")).unwrap();
    git_as(&repo, &home, &kc, &["checkout", "--", "nested/renamed.txt"]);
    assert_eq!(
        std::fs::read_to_string(repo.join("nested/renamed.txt")).unwrap(),
        "file to rename\nadded line\n"
    );

    // 2. `git mv` with `--no-verify` bypasses pre-commit -> gpg.program blocks with working `-f` fix!
    git_as(&repo, &home, &kc, &["mv", "nested/renamed.txt", "moved2.txt"]);
    let err = git_try_as(&repo, &home, &kc, &["commit", "--no-verify", "-m", "skip hook"]).unwrap_err();
    assert!(err.contains("renamed file 'moved2.txt'"), "got: {}", err);
    assert!(err.contains("git rm --cached -f"), "got: {}", err);
}

#[test]
fn everyday_git_edge_cases_stash_spaces_unicode_empty_exec_revert_delimiter() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let kc = tmp.path().join("kc");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();

    git_as(&repo, &home, &kc, &["init", "-b", "main"]);
    git_as(&repo, &home, &kc, &["config", "user.name", "Alice"]);
    git_as(&repo, &home, &kc, &["config", "user.email", "alice@test"]);
    let bare = init_bare(tmp.path());
    git_as(&repo, &home, &kc, &["remote", "add", "origin", &bare.to_string_lossy()]);
    mlsgit_as(&repo, &home, &kc, &["init", "--name", "alice"]);
    git_as(&repo, &home, &kc, &["add", "."]);
    git_as(&repo, &home, &kc, &["commit", "-m", "init"]);

    // 1. Empty file, spaces & Unicode path, literal delta separator in plaintext, nested .gitignore, executable script.
    std::fs::create_dir_all(repo.join("dir with spaces")).unwrap();
    std::fs::create_dir_all(repo.join("sub")).unwrap();

    std::fs::write(repo.join("__init__.py"), "").unwrap();
    let fancy_rel = "dir with spaces/my notes (🚀).txt";
    let tricky_text = "line 1\n---MLSGIT-DELTA---\nline 2 after fake separator\n";
    std::fs::write(repo.join(fancy_rel), tricky_text).unwrap();
    std::fs::write(repo.join("sub/.gitignore"), "*.tmp\n").unwrap();
    std::fs::write(repo.join("sub/ignored.tmp"), "should not be tracked").unwrap();
    std::fs::write(repo.join("deploy.sh"), "#!/bin/sh\necho ok\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(repo.join("deploy.sh"), std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    git_as(&repo, &home, &kc, &["add", "."]);
    git_as(&repo, &home, &kc, &["commit", "-m", "edge case files"]);
    mlsgit_as(&repo, &home, &kc, &["verify"]);
    git_as(&repo, &home, &kc, &["push", "origin", "main"]);
    mlsgit_as(&repo, &home, &kc, &["audit", "HEAD"]);

    // Verify nested .gitignore kept ignored.tmp untracked and re-checkout preserves exact contents & +x mode.
    assert!(git_try_as(&repo, &home, &kc, &["show", "HEAD:sub/ignored.tmp"]).is_err());
    for f in ["__init__.py", fancy_rel, "deploy.sh"] {
        std::fs::remove_file(repo.join(f)).unwrap();
    }
    git_as(&repo, &home, &kc, &["checkout", "--", "__init__.py", fancy_rel, "deploy.sh"]);
    assert_eq!(std::fs::read(repo.join("__init__.py")).unwrap(), b"");
    assert_eq!(std::fs::read_to_string(repo.join(fancy_rel)).unwrap(), tricky_text);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(repo.join("deploy.sh")).unwrap().permissions().mode();
        assert_ne!(mode & 0o111, 0, "executable bit must be preserved");
    }

    // 2. Edit fancy file -> `git stash` -> verify reverted -> `git stash pop` -> verify restored!
    std::fs::write(repo.join(fancy_rel), "stashed work in progress\n").unwrap();
    git_as(&repo, &home, &kc, &["stash", "push", "-m", "wip"]);
    assert_eq!(std::fs::read_to_string(repo.join(fancy_rel)).unwrap(), tricky_text);
    git_as(&repo, &home, &kc, &["stash", "pop"]);
    assert_eq!(
        std::fs::read_to_string(repo.join(fancy_rel)).unwrap(),
        "stashed work in progress\n"
    );
    git_as(&repo, &home, &kc, &["add", fancy_rel]);
    git_as(&repo, &home, &kc, &["commit", "-m", "commit popped stash"]);
    mlsgit_as(&repo, &home, &kc, &["verify"]);

    // 3. `git revert HEAD --no-edit` creates a cleanly sealed revert commit.
    git_as(&repo, &home, &kc, &["revert", "HEAD", "--no-edit"]);
    assert_eq!(std::fs::read_to_string(repo.join(fancy_rel)).unwrap(), tricky_text);
    mlsgit_as(&repo, &home, &kc, &["verify"]);
    git_as(&repo, &home, &kc, &["push", "origin", "main"]);
    mlsgit_as(&repo, &home, &kc, &["audit", "HEAD"]);
}

