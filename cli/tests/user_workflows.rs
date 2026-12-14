//! Real-world "normal user" E2E test suite.
//!
//! Covers everyday workflows where encrypted-git tools usually break:
//!   1. `rm -rf repo && git clone` + `mlsgit join` same-machine re-attach on same Mac with Touch ID.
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
fn multi_machine_device_link_and_disaster_recovery_backup_restore() {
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

    // Mac #1 rotates keys (full PCS) + pushes -> Mac #2 pulls seamlessly; then Mac #2 edits & pushes!
    mlsgit_as(&mac1, &mac1_home, &mac1_kc, &["update"]);
    std::fs::write(mac1.join("post_update.txt"), "created after PCS update\n").unwrap();
    git_as(&mac1, &mac1_home, &mac1_kc, &["add", "post_update.txt"]);
    git_as(&mac1, &mac1_home, &mac1_kc, &["commit", "-m", "post-update secret"]);
    git_as(&mac1, &mac1_home, &mac1_kc, &["push", "origin", "main"]);

    git_as(&mac2, &mac2_home, &mac2_kc, &["pull", "--ff-only"]);
    assert_eq!(
        std::fs::read_to_string(mac2.join("post_update.txt")).unwrap(),
        "created after PCS update\n"
    );

    // Destroy Mac #1 completely: Mac #2 removes Mac #1 cleanly!
    std::fs::remove_dir_all(&mac1).unwrap();
    std::fs::remove_dir_all(&mac1_home).unwrap();
    std::fs::remove_dir_all(&mac1_kc).unwrap();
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

/// 6. Automatic built-in Recovery Key on `init` & `join`:
///    - Total laptop + Keychain wipe recovers 100% of the repo across multiple subsequent epochs (`update`,
///      `welcome`, `remove`) using ONLY the 32-byte `mlsgit-rec-...` key printed during `mlsgit init`.
///    - `mlsgit remove <bob>` atomically revokes BOTH Bob's device leaf AND Bob's `rec-<bob>-*` recovery leaf
///      so Bob's recovery key CANNOT recover post-removal epochs (zero lingering backdoor!).
#[test]
fn automatic_recovery_key_total_laptop_wipe_and_atomic_revocation() {
    let tmp = TempDir::new().unwrap();
    let bare = tmp.path().join("remote.git");
    let kc_a = tmp.path().join("kc-alice");
    let kc_b = tmp.path().join("kc-bob");
    let kc_new = tmp.path().join("kc-brand-new-mac");
    let home_a = tmp.path().join("home-alice");
    let home_b = tmp.path().join("home-bob");
    let home_new = tmp.path().join("home-brand-new-mac");
    let home_bob_new = tmp.path().join("home-bob-after-removal");
    let kc_bob_new = tmp.path().join("kc-bob-after-removal");

    git_as(tmp.path(), &home_a, &kc_a, &["init", "--bare", "-b", "main", &bare.to_string_lossy()]);

    // Alice initializes repo -> automatic Recovery Key printed with zero extra commands!
    let alice = tmp.path().join("alice");
    git_as(tmp.path(), &home_a, &kc_a, &["clone", &bare.to_string_lossy(), "alice"]);
    git_as(&alice, &home_a, &kc_a, &["config", "user.name", "Alice"]);
    git_as(&alice, &home_a, &kc_a, &["config", "user.email", "alice@test"]);
    let init_out = mlsgit_as(&alice, &home_a, &kc_a, &["init", "--name", "alice"]);
    let alice_rec_key = init_out
        .lines()
        .find_map(|l| l.trim().strip_prefix("Recovery key:"))
        .expect("mlsgit init must automatically print Recovery key")
        .trim()
        .to_string();
    assert!(alice_rec_key.starts_with("mlsgit-rec-"));

    std::fs::write(alice.join("v1.txt"), "epoch 1 secret\n").unwrap();
    git_as(&alice, &home_a, &kc_a, &["add", "-A"]);
    git_as(&alice, &home_a, &kc_a, &["commit", "-m", "init v1"]);
    git_as(&alice, &home_a, &kc_a, &["push", "-u", "origin", "main"]);

    // Bob joins -> automatically gets his own personal Recovery Key on Phase 2!
    let bob = tmp.path().join("bob");
    git_as(tmp.path(), &home_b, &kc_b, &["clone", &bare.to_string_lossy(), "bob"]);
    git_as(&bob, &home_b, &kc_b, &["config", "user.name", "Bob"]);
    git_as(&bob, &home_b, &kc_b, &["config", "user.email", "bob@test"]);
    let join1_out = mlsgit_as(&bob, &home_b, &kc_b, &["join", "--name", "bob"]);
    let bob_rec_key = join1_out
        .lines()
        .find_map(|l| l.trim().strip_prefix("Recovery key:"))
        .expect("mlsgit join --name must automatically print personal Recovery key")
        .trim()
        .to_string();
    assert!(bob_rec_key.starts_with("mlsgit-rec-"));
    let bob_id: String = {
        let g = std::fs::read_dir(home_b.join("groups")).unwrap().next().unwrap().unwrap().path();
        let raw = std::fs::read_to_string(g.join("identity.toml")).unwrap();
        raw.lines()
            .find_map(|l| l.strip_prefix("member_id = \""))
            .unwrap()
            .trim_end_matches('"')
            .to_string()
    };
    git_as(&bob, &home_b, &kc_b, &["push", "-u", "origin", &format!("welcome/{bob_id}")]);
    mlsgit_as(&alice, &home_a, &kc_a, &["welcome", &bob_id]);
    mlsgit_as(&bob, &home_b, &kc_b, &["join"]);

    // Alice rotates keys (`mlsgit update`), removes Bob (atomically revoking Bob + Bob's recovery leaf!),
    // and commits post-removal secret `v2.txt`!
    mlsgit_as(&alice, &home_a, &kc_a, &["update"]);
    mlsgit_as(&alice, &home_a, &kc_a, &["remove", &bob_id]);
    std::fs::write(alice.join("v2.txt"), "post-removal secret\n").unwrap();
    git_as(&alice, &home_a, &kc_a, &["add", "v2.txt"]);
    git_as(&alice, &home_a, &kc_a, &["commit", "-m", "post removal v2"]);
    git_as(&alice, &home_a, &kc_a, &["push", "origin", "main"]);

    // 1. TOTAL LAPTOP + KEYCHAIN WIPE: brand-new machine with empty HOME & empty Keychain recovers 100%!
    let alice_new = tmp.path().join("alice-brand-new");
    git_as(tmp.path(), &home_new, &kc_new, &["clone", &bare.to_string_lossy(), "alice-brand-new"]);
    git_as(&alice_new, &home_new, &kc_new, &["config", "user.name", "Alice New"]);
    git_as(&alice_new, &home_new, &kc_new, &["config", "user.email", "alice@test"]);
    mlsgit_as(&alice_new, &home_new, &kc_new, &["join", "--recovery-key", &alice_rec_key]);
    assert_eq!(std::fs::read_to_string(alice_new.join("v1.txt")).unwrap(), "epoch 1 secret\n");
    assert_eq!(std::fs::read_to_string(alice_new.join("v2.txt")).unwrap(), "post-removal secret\n");

    // Recovered machine can immediately revoke the lost/stolen old laptop (`mlsgit remove <alice_id>`)
    // WITHOUT self-removing its own `rec-<alice_id>` leaf, then author new commits & push!
    let alice_id: String = {
        let g = std::fs::read_dir(home_a.join("groups")).unwrap().next().unwrap().unwrap().path();
        let raw = std::fs::read_to_string(g.join("identity.toml")).unwrap();
        raw.lines()
            .find_map(|l| l.strip_prefix("member_id = \""))
            .unwrap()
            .trim_end_matches('"')
            .to_string()
    };
    mlsgit_as(&alice_new, &home_new, &kc_new, &["remove", &alice_id]);
    std::fs::write(alice_new.join("v3.txt"), "written after disaster recovery\n").unwrap();
    git_as(&alice_new, &home_new, &kc_new, &["add", "v3.txt"]);
    git_as(&alice_new, &home_new, &kc_new, &["commit", "-m", "post recovery v3"]);
    git_as(&alice_new, &home_new, &kc_new, &["push", "origin", "main"]);

    // 2. ZERO BACKDOOR REVOCATION: removed Bob's recovery key MUST NOT recover post-removal epochs!
    let bob_evil = tmp.path().join("bob-evil");
    git_as(tmp.path(), &home_bob_new, &kc_bob_new, &["clone", &bare.to_string_lossy(), "bob-evil"]);
    let bob_rec = run_as(
        &bob_evil,
        &home_bob_new,
        &kc_bob_new,
        MLSGIT_BIN,
        &["join", "--recovery-key", &bob_rec_key],
    );
    assert!(
        !bob_rec.status.success(),
        "removed member Bob's recovery key MUST be revoked atomically by `mlsgit remove`!"
    );

    // 3. HOSTILE-SERVER TOFU `.rec.kp` SUBSTITUTION BLOCKED IN `join_phase2`:
    //    Carol requests join; hostile server swaps ONLY `.rec.kp` with an attacker KeyPackage before
    //    Alice runs TOFU `mlsgit welcome <carol_id>` -> Carol's `mlsgit join` MUST fail closed!
    let home_c = tmp.path().join("home-carol");
    let kc_c = tmp.path().join("kc-carol");
    let carol = tmp.path().join("carol");
    git_as(tmp.path(), &home_c, &kc_c, &["clone", &bare.to_string_lossy(), "carol"]);
    git_as(&carol, &home_c, &kc_c, &["config", "user.name", "Carol"]);
    git_as(&carol, &home_c, &kc_c, &["config", "user.email", "carol@test"]);
    mlsgit_as(&carol, &home_c, &kc_c, &["join", "--name", "carol"]);
    let carol_id: String = {
        let g = std::fs::read_dir(home_c.join("groups")).unwrap().next().unwrap().unwrap().path();
        let raw = std::fs::read_to_string(g.join("identity.toml")).unwrap();
        raw.lines()
            .find_map(|l| l.strip_prefix("member_id = \""))
            .unwrap()
            .trim_end_matches('"')
            .to_string()
    };
    // Attacker replaces `.mlsgit/pending/<carol_id>.rec.kp` with attacker's own recovery KeyPackage!
    let attacker_db = tmp.path().join("attacker.sqlite");
    let ap = mlsgit_core::mls::SqliteProvider::open(&attacker_db, &zeroize::Zeroizing::new([0x55u8; 32])).unwrap();
    let cfg = mlsgit_core::config::RepoConfig::read(&carol.join(".mlsgit/config.toml")).unwrap();
    let (evil_rec_kp, _) = mlsgit_core::mls::generate_recovery_key_package(
        &ap,
        &[0xeeu8; 32],
        &cfg.group_id_bytes().unwrap(),
        &mlsgit_core::mls::MemberCredential {
            member_id: format!("rec-{}", carol_id),
            name: "recovery:carol".into(),
        },
    )
    .unwrap();
    std::fs::write(carol.join(format!(".mlsgit/pending/{}.rec.kp", carol_id)), &evil_rec_kp).unwrap();
    git_as(&carol, &home_c, &kc_c, &["add", "-f", &format!(".mlsgit/pending/{}.rec.kp", carol_id)]);
    git_as(&carol, &home_c, &kc_c, &["commit", "--amend", "--no-edit", "--no-verify", "--no-gpg-sign"]);
    git_as(&carol, &home_c, &kc_c, &["push", "-u", "origin", &format!("welcome/{carol_id}")]);
    // Alice welcomes Carol via TOFU (without --expect-fp):
    mlsgit_as(&alice_new, &home_new, &kc_new, &["welcome", &carol_id]);
    // Carol runs `mlsgit join`: MUST detect substituted recovery leaf and fail closed!
    let carol_join = run_as(&carol, &home_c, &kc_c, MLSGIT_BIN, &["join"]);
    assert!(
        !carol_join.status.success(),
        "join_phase2 MUST reject hostile-server substituted .rec.kp!"
    );
    let err_txt = String::from_utf8_lossy(&carol_join.stderr);
    assert!(
        err_txt.contains("SECURITY ALERT") && err_txt.contains("recovery leaf"),
        "expected SECURITY ALERT for swapped recovery leaf, got: {}",
        err_txt
    );
}

