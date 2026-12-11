//! Real-world "normal user" E2E test suite.
//!
//! Covers everyday workflows where encrypted-git tools usually break:
//!   1. `rm -rf repo && git clone` + `mlsgit attach` (and auto-attach on `mlsgit join`) on same Mac with Touch ID.
//!   2. Multi-machine usage: Mac #1 (--touchid) -> Mac #2 multi-device join, AND Mac #1 dead -> Mac #3 `backup`/`restore`.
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
fn same_machine_rm_rf_reclone_and_second_checkout_with_touchid() {
    let tmp = TempDir::new().unwrap();
    let bare = init_bare(tmp.path());
    let mac1_home = tmp.path().join("mac1-home");
    let mac1_kc = tmp.path().join("mac1-kc");

    // Alice creates repo with --touchid on Mac #1 and pushes a secret file.
    let checkout1 = tmp.path().join("checkout1");
    std::fs::create_dir_all(&checkout1).unwrap();
    git_as(&checkout1, &mac1_home, &mac1_kc, &["init", "-b", "main"]);
    git_as(&checkout1, &mac1_home, &mac1_kc, &["config", "user.name", "Alice"]);
    git_as(&checkout1, &mac1_home, &mac1_kc, &["config", "user.email", "alice@test"]);
    git_as(&checkout1, &mac1_home, &mac1_kc, &["remote", "add", "origin", &bare.to_string_lossy()]);

    mlsgit_as(&checkout1, &mac1_home, &mac1_kc, &["init", "--name", "alice", "--touchid"]);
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

    // Raw clone shows ciphertext; `mlsgit attach` immediately restores plaintext (zero re-join!).
    assert!(!std::fs::read_to_string(reclone.join("app.py")).unwrap().contains("hello from mac1"));
    mlsgit_as(&reclone, &mac1_home, &mac1_kc, &["attach"]);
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

    // Commit from reclone -> pull in second checkout seamlessly (both share Mac #1's unlocked agent).
    std::fs::write(reclone.join("app.py"), "print('updated after reclone')\n").unwrap();
    git_as(&reclone, &mac1_home, &mac1_kc, &["add", "app.py"]);
    git_as(&reclone, &mac1_home, &mac1_kc, &["commit", "-m", "post-reclone edit"]);
    git_as(&reclone, &mac1_home, &mac1_kc, &["push", "origin", "main"]);

    git_as(&second, &mac1_home, &mac1_kc, &["pull", "--ff-only"]);
    assert_eq!(
        std::fs::read_to_string(second.join("app.py")).unwrap(),
        "print('updated after reclone')\n"
    );

    // Cleanly stop Mac #1's RAM agent.
    mlsgit_as(&reclone, &mac1_home, &mac1_kc, &["lock"]);
}

#[test]
fn multi_machine_device_link_and_disaster_recovery_backup_restore() {
    let tmp = TempDir::new().unwrap();
    let bare = init_bare(tmp.path());

    // Machine 1 (Mac #1 with Touch ID)
    let mac1_home = tmp.path().join("mac1-home");
    let mac1_kc = tmp.path().join("mac1-kc");
    let mac1 = tmp.path().join("mac1");
    std::fs::create_dir_all(&mac1).unwrap();
    git_as(&mac1, &mac1_home, &mac1_kc, &["init", "-b", "main"]);
    git_as(&mac1, &mac1_home, &mac1_kc, &["config", "user.name", "Alice"]);
    git_as(&mac1, &mac1_home, &mac1_kc, &["config", "user.email", "alice@test"]);
    git_as(&mac1, &mac1_home, &mac1_kc, &["remote", "add", "origin", &bare.to_string_lossy()]);
    let init_out = mlsgit_as(&mac1, &mac1_home, &mac1_kc, &["init", "--name", "alice-mac1", "--touchid"]);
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

    // --- Path A: Machine 2 links as a second MLS device (separate home + separate keychain!) ---
    let mac2_home = tmp.path().join("mac2-home");
    let mac2_kc = tmp.path().join("mac2-kc");
    let mac2 = tmp.path().join("mac2");
    git_as(tmp.path(), &mac2_home, &mac2_kc, &["clone", &bare.to_string_lossy(), "mac2"]);
    git_as(&mac2, &mac2_home, &mac2_kc, &["config", "user.name", "Alice Mac2"]);
    git_as(&mac2, &mac2_home, &mac2_kc, &["config", "user.email", "alice@test"]);

    mlsgit_as(&mac2, &mac2_home, &mac2_kc, &["join", "--name", "alice-mac2", "--touchid"]);
    let mac2_id = read_member_id(&mac2, &mac2_home);
    git_as(&mac2, &mac2_home, &mac2_kc, &["push", "-u", "origin", &format!("welcome/{mac2_id}")]);

    mlsgit_as(&mac1, &mac1_home, &mac1_kc, &["welcome", &mac2_id]);
    mlsgit_as(&mac2, &mac2_home, &mac2_kc, &["join", "--expect-member-fp", &mac1_fp]);
    assert_eq!(
        std::fs::read_to_string(mac2.join("vault.txt")).unwrap(),
        "top secret from mac1\n"
    );

    // --- Path B: Durable Cold Recovery backup taken EARLY, followed by self-authored commits ---
    let backup_file = tmp.path().join("alice-recovery.mlsgit");
    mlsgit_as(
        &mac1,
        &mac1_home,
        &mac1_kc,
        &["backup", "--out", &backup_file.to_string_lossy(), "--passphrase", "correct-horse-battery-staple"],
    );

    // Alice authors MORE epoch-advancing commits AFTER taking the backup (update + new secret)!
    // Cold Recovery MLS device must still replay ALL of Alice's self-authored commits without OwnPrivateMessage!
    mlsgit_as(&mac1, &mac1_home, &mac1_kc, &["update"]);
    std::fs::write(mac1.join("post_backup.txt"), "created AFTER backup & self-authored update\n").unwrap();
    git_as(&mac1, &mac1_home, &mac1_kc, &["add", "post_backup.txt"]);
    git_as(&mac1, &mac1_home, &mac1_kc, &["commit", "-m", "post-backup secret"]);
    git_as(&mac1, &mac1_home, &mac1_kc, &["push", "origin", "main"]);

    // Destroy Mac #1 completely (checkout + home + keychain + agent)!
    mlsgit_as(&mac1, &mac1_home, &mac1_kc, &["lock"]);
    std::fs::remove_dir_all(&mac1).unwrap();
    std::fs::remove_dir_all(&mac1_home).unwrap();
    std::fs::remove_dir_all(&mac1_kc).unwrap();

    // Machine 3 (brand new home + brand new keychain) clones bare.git and restores from backup.
    let mac3_home = tmp.path().join("mac3-home");
    let mac3_kc = tmp.path().join("mac3-kc");
    let mac3 = tmp.path().join("mac3");
    git_as(tmp.path(), &mac3_home, &mac3_kc, &["clone", &bare.to_string_lossy(), "mac3"]);
    git_as(&mac3, &mac3_home, &mac3_kc, &["config", "user.name", "Alice Mac3"]);
    git_as(&mac3, &mac3_home, &mac3_kc, &["config", "user.email", "alice@test"]);

    // Unjoined clone has readable plaintext .mlsgit/README.md, friendly `ls` error, and `status`.
    assert!(std::fs::read_to_string(mac3.join(".mlsgit/README.md")).unwrap().contains("mlsgit join"));
    let unjoined_ls = mlsgit_try_as(&mac3, &mac3_home, &mac3_kc, &["ls"]).unwrap_err();
    assert!(unjoined_ls.contains("not a member"), "got: {}", unjoined_ls);
    assert!(mlsgit_as(&mac3, &mac3_home, &mac3_kc, &["status"]).contains("not a member"));

    // Wrong passphrase MUST fail closed.
    assert!(mlsgit_try_as(
        &mac3,
        &mac3_home,
        &mac3_kc,
        &["restore", &backup_file.to_string_lossy(), "--passphrase", "wrong-pass"],
    )
    .is_err());

    // Correct passphrase restores Cold Recovery device & catches up across Alice's self-authored update!
    mlsgit_as(
        &mac3,
        &mac3_home,
        &mac3_kc,
        &["restore", &backup_file.to_string_lossy(), "--passphrase", "correct-horse-battery-staple", "--touchid"],
    );
    assert_eq!(
        std::fs::read_to_string(mac3.join("vault.txt")).unwrap(),
        "top secret from mac1\n"
    );
    assert_eq!(
        std::fs::read_to_string(mac3.join("post_backup.txt")).unwrap(),
        "created AFTER backup & self-authored update\n"
    );

    // Mac #3 edits & pushes -> Mac #2 pulls seamlessly!
    std::fs::write(mac3.join("vault.txt"), "recovered on mac3!\n").unwrap();
    git_as(&mac3, &mac3_home, &mac3_kc, &["add", "vault.txt"]);
    git_as(&mac3, &mac3_home, &mac3_kc, &["commit", "-m", "edit from recovered mac3"]);
    git_as(&mac3, &mac3_home, &mac3_kc, &["push", "origin", "main"]);

    git_as(&mac2, &mac2_home, &mac2_kc, &["pull", "--ff-only"]);
    assert_eq!(
        std::fs::read_to_string(mac2.join("vault.txt")).unwrap(),
        "recovered on mac3!\n"
    );

    mlsgit_as(&mac2, &mac2_home, &mac2_kc, &["lock"]);
    mlsgit_as(&mac3, &mac3_home, &mac3_kc, &["lock"]);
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
    mlsgit_as(&repo, &home, &kc, &["audit", "HEAD"]);
    // `--history` MUST catch the pre-mlsgit plaintext commit in ancestry!
    assert!(mlsgit_try_as(&repo, &home, &kc, &["audit", "--history", "HEAD"]).is_err());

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
    mlsgit_as(&repo, &home, &kc, &["audit", "HEAD"]);
}

#[test]
fn in_repo_keychain_recovery_backup_and_restore() {
    let tmp = TempDir::new().unwrap();
    let bare = init_bare(tmp.path());
    let mac1_home = tmp.path().join("mac1-home");
    let shared_kc = tmp.path().join("synced-keychain");
    let mac1 = tmp.path().join("mac1");
    std::fs::create_dir_all(&mac1).unwrap();

    git_as(&mac1, &mac1_home, &shared_kc, &["init", "-b", "main"]);
    git_as(&mac1, &mac1_home, &shared_kc, &["config", "user.name", "Alice"]);
    git_as(&mac1, &mac1_home, &shared_kc, &["config", "user.email", "alice@test"]);
    git_as(&mac1, &mac1_home, &shared_kc, &["remote", "add", "origin", &bare.to_string_lossy()]);

    mlsgit_as(&mac1, &mac1_home, &shared_kc, &["init", "--name", "alice"]);
    git_as(&mac1, &mac1_home, &shared_kc, &["add", "."]);
    git_as(&mac1, &mac1_home, &shared_kc, &["commit", "-m", "init"]);
    std::fs::write(mac1.join("secret.md"), "before recovery backup\n").unwrap();
    git_as(&mac1, &mac1_home, &shared_kc, &["add", "secret.md"]);
    git_as(&mac1, &mac1_home, &shared_kc, &["commit", "-m", "add secret"]);
    git_as(&mac1, &mac1_home, &shared_kc, &["push", "-u", "origin", "main"]);

    // Default `mlsgit backup --show-key` commits `.mlsgit/recovery/<id>.enc` and stores 32-byte key in Keychain.
    let backup_out = mlsgit_as(&mac1, &mac1_home, &shared_kc, &["backup", "--show-key"]);
    let rec_key = backup_out
        .lines()
        .find_map(|l| l.trim().strip_prefix("Recovery key:"))
        .expect("expected Recovery key line")
        .trim()
        .to_string();
    assert_eq!(rec_key.len(), 64);

    // Self-authored PCS update + new secret AFTER backup (recovery leaf must stay durable).
    mlsgit_as(&mac1, &mac1_home, &shared_kc, &["update"]);
    std::fs::write(mac1.join("after.md"), "written after backup & update\n").unwrap();
    git_as(&mac1, &mac1_home, &shared_kc, &["add", "after.md"]);
    git_as(&mac1, &mac1_home, &shared_kc, &["commit", "-m", "post-backup edit"]);
    git_as(&mac1, &mac1_home, &shared_kc, &["push", "origin", "main"]);

    // Stateless audit MUST accept `.mlsgit/recovery/*.enc` ciphertext across full history.
    mlsgit_as(&mac1, &mac1_home, &shared_kc, &["audit", "--history", "main"]);

    // Machine 2 (new empty ~/.mlsgit, synced Keychain): zero-arg `mlsgit restore` works!
    let mac2_home = tmp.path().join("mac2-home");
    let mac2 = tmp.path().join("mac2");
    git_as(tmp.path(), &mac2_home, &shared_kc, &["clone", &bare.to_string_lossy(), "mac2"]);
    mlsgit_as(&mac2, &mac2_home, &shared_kc, &["restore"]);
    assert_eq!(std::fs::read_to_string(mac2.join("secret.md")).unwrap(), "before recovery backup\n");
    assert_eq!(std::fs::read_to_string(mac2.join("after.md")).unwrap(), "written after backup & update\n");

    // Machine 3 (empty ~/.mlsgit AND empty Keychain): `--recovery-key <hex>` (e.g. from 1Password) works!
    let mac3_home = tmp.path().join("mac3-home");
    let mac3_kc = tmp.path().join("mac3-empty-kc");
    let mac3 = tmp.path().join("mac3");
    git_as(tmp.path(), &mac3_home, &mac3_kc, &["clone", &bare.to_string_lossy(), "mac3"]);
    assert!(mlsgit_try_as(&mac3, &mac3_home, &mac3_kc, &["restore"]).is_err());
    mlsgit_as(&mac3, &mac3_home, &mac3_kc, &["restore", "--recovery-key", &rec_key]);
    assert_eq!(std::fs::read_to_string(mac3.join("after.md")).unwrap(), "written after backup & update\n");
}
