use std::path::{Path, PathBuf};
use std::process::Command;

use tempfile::TempDir;

const MLSGIT_BIN: &str = env!("CARGO_BIN_EXE_mlsgit");

fn user_home(dir: &Path) -> PathBuf {
    let name = dir.file_name().and_then(|s| s.to_str()).unwrap_or("user");
    dir.parent().unwrap_or(dir).join(format!(".mlsgit-home-{}", name))
}

fn run_cmd(dir: &Path, bin: &str, args: &[&str]) -> std::process::Output {
    let mock_kc = dir.parent().unwrap_or(dir).join(".mock-keychain");
    Command::new(bin)
        .args(args)
        .current_dir(dir)
        .env("MLSGIT_BIN", MLSGIT_BIN)
        .env("MLSGIT_HOME", user_home(dir))
        .env("MLSGIT_MOCK_KEYCHAIN_DIR", &mock_kc)
        .env("MLSGIT_SKIP_BIOMETRIC", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .unwrap_or_else(|e| panic!("failed to run {} {:?}: {}", bin, args, e))
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = run_cmd(dir, "git", args);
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

fn git_try(dir: &Path, args: &[&str]) -> Result<String, String> {
    let out = run_cmd(dir, "git", args);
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

fn mlsgit(dir: &Path, args: &[&str]) -> String {
    let out = run_cmd(dir, MLSGIT_BIN, args);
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

fn mlsgit_try(dir: &Path, args: &[&str]) -> Result<String, String> {
    let out = run_cmd(dir, MLSGIT_BIN, args);
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

fn setup_bare_and_alice(tmp: &Path) -> (PathBuf, PathBuf) {
    let bare = tmp.join("bare.git");
    std::fs::create_dir_all(&bare).unwrap();
    git(&bare, &["init", "--bare"]);
    git(&bare, &["symbolic-ref", "HEAD", "refs/heads/main"]);

    let alice = tmp.join("alice");
    std::fs::create_dir_all(&alice).unwrap();
    git(&alice, &["init", "-b", "main"]);
    git(&alice, &["config", "user.name", "Alice"]);
    git(&alice, &["config", "user.email", "alice@test.local"]);
    git(&alice, &["remote", "add", "origin", &bare.to_string_lossy()]);

    mlsgit(&alice, &["init", "--name", "alice"]);
    git(&alice, &["add", "."]);
    git(&alice, &["commit", "-m", "init mlsgit"]);
    git(&alice, &["push", "-u", "origin", "main"]);
    (bare, alice)
}

fn clone_user(bare: &Path, tmp: &Path, dir_name: &str) -> PathBuf {
    let dir = tmp.join(dir_name);
    git(tmp, &["clone", &bare.to_string_lossy(), dir_name]);
    git(&dir, &["config", "user.name", dir_name]);
    git(&dir, &["config", "user.email", &format!("{}@test.local", dir_name)]);
    dir
}

fn read_member_id(repo: &Path) -> String {
    let cfg = std::fs::read_to_string(repo.join(".mlsgit/config.toml")).unwrap();
    let cfg_v: toml::Value = toml::from_str(&cfg).unwrap();
    let gid_b64 = cfg_v["group_id"].as_str().unwrap();
    let gid_bytes = mlsgit_core::config::RepoConfig::read(&repo.join(".mlsgit/config.toml"))
        .unwrap()
        .group_id_bytes()
        .unwrap();
    let _ = gid_b64;
    let id_path = user_home(repo)
        .join("groups")
        .join(mlsgit_core::crypto::hex_encode(&gid_bytes))
        .join("identity.toml");
    let toml_str = std::fs::read_to_string(id_path).unwrap();
    let v: toml::Value = toml::from_str(&toml_str).unwrap();
    v["member_id"].as_str().unwrap().to_string()
}

fn onboard_member(
    bare: &Path,
    tmp: &Path,
    alice: &Path,
    dir_name: &str,
    display_name: &str,
) -> (PathBuf, String) {
    let user = clone_user(bare, tmp, dir_name);
    mlsgit(&user, &["join", "--name", display_name]);
    let member_id = read_member_id(&user);
    git(&user, &["push", "-u", "origin", &format!("welcome/{}", member_id)]);

    let review_out = mlsgit(alice, &["review"]);
    assert!(review_out.contains(&member_id));
    assert!(review_out.contains("fingerprint:"));

    mlsgit(alice, &["welcome", &member_id]);
    mlsgit(&user, &["join"]);
    (user, member_id)
}

#[test]
fn init_encrypt_delta_binary_diff_and_verify() {
    let tmp = TempDir::new().unwrap();
    let (bare, alice) = setup_bare_and_alice(tmp.path());

    // No private state, no unauthenticated members/, no tracked merkle.toml clutter.
    assert!(!alice.join(".mlsgit/group/state.b64").exists());
    assert!(!alice.join(".mlsgit/members").exists());
    assert!(!alice.join(".mlsgit/merkle.toml").exists());

    // Add UTF-8 text and raw binary file; gpg.program seals inside commit gpgsig header.
    std::fs::write(alice.join("secret.txt"), "top secret line 1\n").unwrap();
    let binary_data: Vec<u8> = vec![0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0xff, 0x00, 0xfe, 0x80];
    std::fs::write(alice.join("blob.bin"), &binary_data).unwrap();
    git(&alice, &["add", "secret.txt", "blob.bin"]);
    git(&alice, &["commit", "-m", "add files"]);
    git(&alice, &["push", "origin", "main"]);

    // Verify bare repo never sees plaintext and commit carries gpgsig.
    let raw_secret = git(&bare, &["show", "main:secret.txt"]);
    assert!(!raw_secret.contains("top secret"));
    let raw_commit = git(&bare, &["cat-file", "commit", "main"]);
    assert!(raw_commit.contains("gpgsig -----BEGIN PGP SIGNATURE-----"));

    // Edit text file -> `git diff` shows plaintext via textconv, commit appends delta block.
    std::fs::write(alice.join("secret.txt"), "top secret line 1\nline 2\n").unwrap();
    let diff_out = git(&alice, &["diff", "secret.txt"]);
    assert!(diff_out.contains("+line 2"));
    assert!(!diff_out.contains("---MLSGIT-DELTA---"));

    git(&alice, &["add", "secret.txt"]);
    git(&alice, &["commit", "-m", "edit secret"]);
    git(&alice, &["push", "origin", "main"]);

    // `git log -p` shows plaintext history via textconv while remote blob is delta-encrypted.
    let log_out = git(&alice, &["log", "-1", "-p", "secret.txt"]);
    assert!(log_out.contains("+line 2"));
    let raw_secret_v2 = git(&bare, &["show", "main:secret.txt"]);
    assert!(raw_secret_v2.contains("---MLSGIT-DELTA---"));
    assert!(!raw_secret_v2.contains("line 2"));

    // Delete working files and re-checkout through smudge -> exact roundtrip.
    std::fs::remove_file(alice.join("secret.txt")).unwrap();
    std::fs::remove_file(alice.join("blob.bin")).unwrap();
    git(&alice, &["checkout", "--", "secret.txt", "blob.bin"]);
    assert_eq!(
        std::fs::read_to_string(alice.join("secret.txt")).unwrap(),
        "top secret line 1\nline 2\n"
    );
    assert_eq!(std::fs::read(alice.join("blob.bin")).unwrap(), binary_data);

    mlsgit(&alice, &["verify"]);
}

#[test]
fn agent_silent_git_workflow_pull_merge_rebase_cherry_pick_no_verify() {
    let tmp = TempDir::new().unwrap();
    let (bare, alice) = setup_bare_and_alice(tmp.path());
    let (bob, _bob_id) = onboard_member(&bare, tmp.path(), &alice, "bob", "bob");

    // 1. Plaintext commit message via `--no-verify` is blocked by gpg.program; normal `git commit`
    //    auto-encrypts the commit message via `commit-msg`, readable via `mlsgit log` & `mlsgit rebase -i`.
    std::fs::write(alice.join("doc.txt"), "line1\nline2\nline3\nline4\nline5\n").unwrap();
    git(&alice, &["add", "doc.txt"]);
    let nv_err = git_try(&alice, &["commit", "--no-verify", "-m", "leaked plaintext msg"]).unwrap_err();
    assert!(nv_err.contains("plaintext commit message"), "got: {nv_err}");
    git(&alice, &["commit", "-m", "TOP_SECRET_COMMIT_SUBJECT"]);
    let raw_msg = git(&alice, &["log", "-1", "--format=%B"]);
    assert!(raw_msg.starts_with("mlsgit:box:"), "raw commit message must be boxed: {raw_msg}");
    assert!(!raw_msg.contains("TOP_SECRET_COMMIT_SUBJECT"));
    let dec_log = mlsgit(&alice, &["log", "--oneline", "-n", "1"]);
    assert!(dec_log.contains("TOP_SECRET_COMMIT_SUBJECT"), "mlsgit log must decrypt: {dec_log}");
    // Verify `mlsgit rebase -i` decrypts todo subjects and completes cleanly (no interactive TTY).
    let rebase_out = Command::new(MLSGIT_BIN)
        .args(["rebase", "-i", "HEAD~1"])
        .current_dir(&alice)
        .env("MLSGIT_BIN", MLSGIT_BIN)
        .env("MLSGIT_HOME", user_home(&alice))
        .env("MLSGIT_MOCK_KEYCHAIN_DIR", tmp.path().join(".mock-keychain"))
        .env("MLSGIT_REBASE_EDITOR", "true")
        .output()
        .unwrap();
    assert!(
        rebase_out.status.success(),
        "mlsgit rebase -i failed: {}",
        String::from_utf8_lossy(&rebase_out.stderr)
    );
    git(&alice, &["push", "origin", "main"]);
    mlsgit(&alice, &["verify"]);

    // 2. Alice welcomes Carol (advancing MLS epoch 1 -> 2) and edits doc.txt.
    let (_carol, _carol_id) = onboard_member(&bare, tmp.path(), &alice, "carol", "carol");
    std::fs::write(alice.join("epoch2.txt"), "written at epoch 2\n").unwrap();
    git(&alice, &["add", "epoch2.txt"]);
    git(&alice, &["commit", "-m", "epoch 2 file"]);
    git(&alice, &["push", "origin", "main"]);

    // Bob's agent runs PLAIN `git pull` (no `mlsgit sync`!): auto-syncs epoch 1->2 & decrypts.
    git(&bob, &["pull", "--ff-only"]);
    assert_eq!(
        std::fs::read_to_string(bob.join("epoch2.txt")).unwrap(),
        "written at epoch 2\n"
    );
    mlsgit(&bob, &["verify"]);

    // 3. Plain `git merge --no-edit` on feature branch (no `mlsgit merge`, no merkle conflicts!).
    git(&alice, &["checkout", "-b", "feat-a"]);
    std::fs::write(alice.join("doc.txt"), "LINE1-A\nline2\nline3\nline4\nline5\n").unwrap();
    git(&alice, &["add", "doc.txt"]);
    git(&alice, &["commit", "-m", "feat-a edit"]);

    git(&alice, &["checkout", "main"]);
    std::fs::write(alice.join("doc.txt"), "line1\nline2\nline3\nline4\nLINE5-MAIN\n").unwrap();
    git(&alice, &["add", "doc.txt"]);
    git(&alice, &["commit", "-m", "main edit"]);

    git(&alice, &["merge", "--no-edit", "feat-a"]);
    assert_eq!(
        std::fs::read_to_string(alice.join("doc.txt")).unwrap(),
        "LINE1-A\nline2\nline3\nline4\nLINE5-MAIN\n"
    );
    mlsgit(&alice, &["verify"]);

    // 4. Plain `git rebase main` re-seals every rebased commit automatically.
    git(&alice, &["checkout", "-b", "feat-rebase", "HEAD~1"]);
    std::fs::write(alice.join("rebased.txt"), "from rebase branch\n").unwrap();
    git(&alice, &["add", "rebased.txt"]);
    git(&alice, &["commit", "-m", "branch commit to rebase"]);
    git(&alice, &["rebase", "main"]);
    mlsgit(&alice, &["verify"]);

    // 5. Plain `git cherry-pick` seals cleanly on main.
    let rebase_sha = git(&alice, &["rev-parse", "HEAD"]);
    git(&alice, &["checkout", "main"]);
    git(&alice, &["cherry-pick", &rebase_sha]);
    assert_eq!(
        std::fs::read_to_string(alice.join("rebased.txt")).unwrap(),
        "from rebase branch\n"
    );
    mlsgit(&alice, &["verify"]);

    // 6. Conflicting `git merge` produces readable plaintext markers; resolve -> commit -> verify.
    git(&alice, &["checkout", "-b", "feat-conflict"]);
    std::fs::write(alice.join("doc.txt"), "LINE1-A\nline2\nCONFLICT-BRANCH\nline4\nLINE5-MAIN\n").unwrap();
    git(&alice, &["add", "doc.txt"]);
    git(&alice, &["commit", "-m", "branch conflict"]);

    git(&alice, &["checkout", "main"]);
    std::fs::write(alice.join("doc.txt"), "LINE1-A\nline2\nCONFLICT-MAIN\nline4\nLINE5-MAIN\n").unwrap();
    git(&alice, &["add", "doc.txt"]);
    git(&alice, &["commit", "-m", "main conflict"]);

    assert!(git_try(&alice, &["merge", "feat-conflict"]).is_err());
    let conflict_text = std::fs::read_to_string(alice.join("doc.txt")).unwrap();
    assert!(conflict_text.contains("<<<<<<<"));
    assert!(conflict_text.contains("CONFLICT-MAIN"));
    assert!(conflict_text.contains("CONFLICT-BRANCH"));

    std::fs::write(alice.join("doc.txt"), "LINE1-A\nline2\nRESOLVED\nline4\nLINE5-MAIN\n").unwrap();
    git(&alice, &["add", "doc.txt"]);
    git(&alice, &["commit", "-m", "resolve conflict"]);
    git(&alice, &["push", "origin", "main"]);
    mlsgit(&alice, &["verify"]);
}

#[test]
fn agent_plaintext_leak_airlocks() {
    let tmp = TempDir::new().unwrap();
    let (bare, alice) = setup_bare_and_alice(tmp.path());

    // 1. Agent bypasses clean filter (or edits .gitattributes) and runs `git commit --no-verify`.
    //    gpg.program plaintext guardrail MUST abort the commit!
    std::fs::write(alice.join("leaked.txt"), "SECRET_API_KEY=sk-live-12345\n").unwrap();
    git(&alice, &["-c", "filter.mlsgit.required=false", "-c", "filter.mlsgit.process=", "-c", "filter.mlsgit.clean=cat", "add", "leaked.txt"]);
    let commit_res = git_try(&alice, &["commit", "--no-verify", "-m", "accidental leak"]);
    assert!(
        commit_res.is_err(),
        "gpg.program must block committing plaintext even with --no-verify"
    );

    // 2. Agent explicitly passes BOTH `--no-verify` and `--no-gpg-sign` to force plaintext locally.
    //    `pre-push` airlock MUST block pushing to bare remote!
    git(&alice, &["commit", "--no-verify", "--no-gpg-sign", "-m", "forced plaintext"]);
    let push_res = git_try(&alice, &["push", "origin", "main"]);
    assert!(push_res.is_err(), "pre-push must block plaintext commit from leaving machine");
    assert!(
        git_try(&bare, &["show", "main:leaked.txt"]).is_err(),
        "plaintext must never reach bare remote"
    );

    // 3. `verify` catches the unsigned/plaintext commit and `smudge` fails closed on plaintext.
    assert!(mlsgit_try(&alice, &["verify"]).is_err());
    std::env::set_var("MLSGIT_HOME", user_home(&alice));
    std::env::set_var("MLSGIT_MOCK_KEYCHAIN_DIR", tmp.path().join(".mock-keychain"));
    let paths = mlsgit_core::paths::MlsGitPaths::new(&alice);
    assert!(mlsgit_core::filter::smudge("leaked.txt", b"SECRET_API_KEY", &paths).is_err());

    // 4. Reset, add properly encrypted file, but commit with `--no-gpg-sign` -> pre-push STILL blocks!
    git(&alice, &["reset", "--hard", "HEAD~1"]);
    std::fs::write(alice.join("good.txt"), "properly encrypted\n").unwrap();
    git(&alice, &["add", "good.txt"]);
    git(&alice, &["commit", "--no-gpg-sign", "-m", "unsigned valid ciphertext"]);
    assert!(
        git_try(&alice, &["push", "origin", "main"]).is_err(),
        "pre-push must block unsigned commits even if blobs are encrypted"
    );

    // 5. Server epoch rollback attack: advance to epoch 1, commit & verify, then rewind HEAD to valid epoch-0 commit.
    git(&alice, &["reset", "--hard", "HEAD~1"]);
    let epoch0_sha = git(&alice, &["rev-parse", "HEAD"]);
    mlsgit(&alice, &["update"]);
    std::fs::write(alice.join("ep1.txt"), "epoch 1 commit\n").unwrap();
    git(&alice, &["add", "ep1.txt"]);
    git(&alice, &["commit", "-m", "epoch 1 commit"]);
    mlsgit(&alice, &["verify"]);
    // Explicit historical verification still succeeds:
    mlsgit(&alice, &["verify", &epoch0_sha]);
    // Rewinding HEAD to epoch 0 MUST be caught as an epoch rollback:
    git(&alice, &["reset", "--hard", &epoch0_sha]);
    let rollback_err = mlsgit_try(&alice, &["verify"]).unwrap_err();
    assert!(
        rollback_err.contains("epoch rollback detected"),
        "expected rollback detection, got: {}",
        rollback_err
    );
}

#[test]
fn full_join_welcome_local_clone_and_history_decryption() {
    let tmp = TempDir::new().unwrap();
    let (bare, alice) = setup_bare_and_alice(tmp.path());

    // Epoch 0 file created before Bob joins.
    std::fs::write(alice.join("epoch0.txt"), "created at epoch zero\n").unwrap();
    git(&alice, &["add", "epoch0.txt"]);
    git(&alice, &["commit", "-m", "epoch 0 file"]);
    git(&alice, &["push", "origin", "main"]);

    // Local-to-local clone before joining sees ciphertext, never plaintext.
    let bob = clone_user(&bare, tmp.path(), "bob");
    let raw_before_join = std::fs::read_to_string(bob.join("epoch0.txt")).unwrap();
    assert!(!raw_before_join.contains("created at epoch zero"));

    // Bob requests join -> Alice welcomes -> Bob completes join with mutual-auth fingerprint check.
    mlsgit(&bob, &["join", "--name", "bob"]);
    let bob_id = read_member_id(&bob);
    git(&bob, &["push", "-u", "origin", &format!("welcome/{}", bob_id)]);

    let welcome_out = mlsgit(&alice, &["welcome", &bob_id]);
    let alice_fp = welcome_out
        .lines()
        .find_map(|l| l.trim().strip_prefix("Your key fp:"))
        .unwrap()
        .trim()
        .to_string();

    // Wrong welcomer fingerprint MUST be rejected and roll back joiner's SQLite state cleanly.
    let bad_join = mlsgit_try(&bob, &["join", "--expect-member-fp", "0000:0000:0000:0000:0000:0000:0000:0000"]);
    assert!(bad_join.is_err(), "rogue welcomer fingerprint must be rejected");

    // Real Alice fingerprint succeeds cleanly on retry.
    mlsgit(&bob, &["join", "--expect-member-fp", &alice_fp]);

    // Bob decrypts epoch-0 history and welcome branch was cleaned up.
    assert_eq!(
        std::fs::read_to_string(bob.join("epoch0.txt")).unwrap(),
        "created at epoch zero\n"
    );
    assert_eq!(git(&bob, &["rev-parse", "--abbrev-ref", "HEAD"]), "main");
    assert!(!git(&bare, &["branch"]).contains(&format!("welcome/{}", bob_id)));

    // Bob edits & pushes -> Alice runs plain `git pull` and decrypts it.
    std::fs::write(bob.join("epoch0.txt"), "created at epoch zero\nedited by bob\n").unwrap();
    git(&bob, &["add", "epoch0.txt"]);
    git(&bob, &["commit", "-m", "bob edit"]);
    git(&bob, &["push", "origin", "main"]);

    git(&alice, &["pull", "--ff-only"]);
    assert_eq!(
        std::fs::read_to_string(alice.join("epoch0.txt")).unwrap(),
        "created at epoch zero\nedited by bob\n"
    );
}

#[test]
fn remove_forward_secrecy_duplicate_names_and_pcs_update() {
    let tmp = TempDir::new().unwrap();
    let (bare, alice) = setup_bare_and_alice(tmp.path());

    // Onboard Bob and Carol with the SAME display name "dev" to verify member_id disambiguation.
    let (bob, bob_id) = onboard_member(&bare, tmp.path(), &alice, "bob", "dev");
    let (carol, _carol_id) = onboard_member(&bare, tmp.path(), &alice, "carol", "dev");

    // Bob silently pulls Carol's epoch via plain `git pull`.
    git(&bob, &["pull", "--ff-only"]);

    // Alice writes a pre-removal file, Bob pulls it, then Alice removes Bob with --reencrypt.
    std::fs::write(alice.join("shared.txt"), "before removal\n").unwrap();
    git(&alice, &["add", "shared.txt"]);
    git(&alice, &["commit", "-m", "shared"]);
    git(&alice, &["push", "origin", "main"]);
    git(&bob, &["pull", "--ff-only"]);

    mlsgit(&alice, &["remove", &bob_id, "--reencrypt"]);

    // Carol runs plain `git pull`, reads shared.txt, writes post-removal secret.
    git(&carol, &["pull", "--ff-only"]);
    assert_eq!(
        std::fs::read_to_string(carol.join("shared.txt")).unwrap(),
        "before removal\n"
    );
    std::fs::write(carol.join("after.txt"), "post-removal secret\n").unwrap();
    git(&carol, &["add", "after.txt"]);
    git(&carol, &["commit", "-m", "after removal"]);
    git(&carol, &["push", "origin", "main"]);

    // Bob cannot pull or sync past his own removal (even on repeated pulls),
    // and the suggested recovery command cleanly restores his last accessible working tree.
    let pull_err1 = git_try(&bob, &["pull", "--ff-only"]).unwrap_err();
    assert!(pull_err1.contains("removed from this mlsgit group"), "got: {}", pull_err1);
    git(&bob, &["reset", "--hard", "HEAD"]);
    git(&bob, &["clean", "-fd", ".mlsgit/commits"]);
    assert_eq!(
        std::fs::read_to_string(bob.join("shared.txt")).unwrap(),
        "before removal\n"
    );
    let pull_err2 = git_try(&bob, &["pull", "--ff-only"]).unwrap_err();
    assert!(pull_err2.contains("removed from this mlsgit group"), "got: {}", pull_err2);
    git(&bob, &["reset", "--hard", "HEAD"]);
    git(&bob, &["clean", "-fd", ".mlsgit/commits"]);
    let sync_err = mlsgit_try(&bob, &["sync"]).unwrap_err();
    assert!(sync_err.contains("removed from this mlsgit group"), "got: {}", sync_err);

    // Carol rotates leaf keypair (PCS); Alice runs plain `git pull` and stays in sync.
    mlsgit(&carol, &["update"]);
    git(&alice, &["pull", "--ff-only"]);
    assert_eq!(
        std::fs::read_to_string(alice.join("after.txt")).unwrap(),
        "post-removal secret\n"
    );
    assert!(!mlsgit(&alice, &["ls"]).contains(&bob_id));
}

#[test]
fn concurrent_epoch_cas_rollback() {
    let tmp = TempDir::new().unwrap();
    let (bare, alice) = setup_bare_and_alice(tmp.path());
    let (bob, _bob_id) = onboard_member(&bare, tmp.path(), &alice, "bob", "bob");

    // Both Alice and Bob are at epoch 1. Bob advances remote main to epoch 2.
    mlsgit(&bob, &["update"]);

    // Alice tries to advance from stale epoch 1 -> push rejected, SQLite & HEAD roll back.
    assert!(mlsgit_try(&alice, &["update"]).is_err());

    // Alice runs plain `git pull` -> auto-syncs to epoch 2 -> retry `update` succeeds to epoch 3.
    git(&alice, &["pull", "--ff-only"]);
    mlsgit(&alice, &["update"]);
    git(&bob, &["pull", "--ff-only"]);
    mlsgit(&bob, &["verify"]);
}

#[test]
fn keychain_encrypted_sqlite_fails_closed_without_key() {
    let tmp = TempDir::new().unwrap();
    let alice = tmp.path().join("alice");
    std::fs::create_dir_all(&alice).unwrap();
    git(&alice, &["init", "-b", "main"]);
    git(&alice, &["config", "user.name", "Alice"]);
    git(&alice, &["config", "user.email", "alice@test.local"]);

    mlsgit(&alice, &["init", "--name", "alice"]);
    let member_id = read_member_id(&alice);

    // Raw mls.sqlite on disk must NOT contain plaintext member_id or display name.
    let gid_bytes = mlsgit_core::config::RepoConfig::read(&alice.join(".mlsgit/config.toml"))
        .unwrap()
        .group_id_bytes()
        .unwrap();
    let sqlite_path = user_home(&alice)
        .join("groups")
        .join(mlsgit_core::crypto::hex_encode(&gid_bytes))
        .join("mls.sqlite");
    let raw_sqlite = std::fs::read(&sqlite_path).unwrap();
    assert!(!raw_sqlite.windows(member_id.len()).any(|w| w == member_id.as_bytes()));

    git(&alice, &["add", "."]);
    git(&alice, &["commit", "-m", "init keychain"]);
    std::fs::write(alice.join("secret.txt"), "protected by keychain\n").unwrap();
    git(&alice, &["add", "secret.txt"]);
    git(&alice, &["commit", "-m", "add secret"]);
    mlsgit(&alice, &["verify"]);

    // Removing the OS Keychain key must fail closed on verify and git add.
    let mock_kc = tmp.path().join(".mock-keychain");
    std::fs::remove_dir_all(&mock_kc).unwrap();
    assert!(mlsgit_try(&alice, &["verify"]).is_err());
    std::fs::write(alice.join("secret.txt"), "edit without key\n").unwrap();
    assert!(git_try(&alice, &["add", "secret.txt"]).is_err());
}

fn mlsgit_stdin(dir: &Path, args: &[&str], stdin_bytes: &[u8]) -> std::process::Output {
    use std::io::Write;
    use std::process::Stdio;
    let mock_kc = dir.parent().unwrap_or(dir).join(".mock-keychain");
    let mut child = Command::new(MLSGIT_BIN)
        .args(args)
        .current_dir(dir)
        .env("MLSGIT_BIN", MLSGIT_BIN)
        .env("MLSGIT_HOME", user_home(dir))
        .env("MLSGIT_MOCK_KEYCHAIN_DIR", &mock_kc)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin_bytes).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn box_unbox_authenticated_envelopes_and_json_cli() {
    let tmp = TempDir::new().unwrap();
    let bare = tmp.path().join("bare.git");
    git(tmp.path(), &["init", "--bare", "-b", "main", &bare.to_string_lossy()]);

    let alice = tmp.path().join("alice");
    std::fs::create_dir_all(&alice).unwrap();
    git(&alice, &["init", "-b", "main"]);
    git(&alice, &["config", "user.name", "Alice"]);
    git(&alice, &["config", "user.email", "alice@test"]);
    git(&alice, &["remote", "add", "origin", &bare.to_string_lossy()]);
    mlsgit(&alice, &["init", "--name", "alice"]);
    let alice_id = read_member_id(&alice);
    git(&alice, &["add", "."]);
    git(&alice, &["commit", "-m", "init"]);
    git(&alice, &["push", "-u", "origin", "main"]);

    // Bob requests join -> Alice verifies `review --json`, welcomes Bob -> Bob joins.
    let bob = tmp.path().join("bob");
    git(tmp.path(), &["clone", &bare.to_string_lossy(), "bob"]);
    git(&bob, &["config", "user.name", "Bob"]);
    git(&bob, &["config", "user.email", "bob@test"]);
    mlsgit(&bob, &["join", "--name", "bob"]);
    let bob_id = read_member_id(&bob);
    git(&bob, &["push", "-u", "origin", &format!("welcome/{bob_id}")]);

    let review_json: serde_json::Value = serde_json::from_str(&mlsgit(&alice, &["review", "--json"])).unwrap();
    assert_eq!(review_json.as_array().unwrap()[0]["member_id"], bob_id);
    assert_eq!(review_json.as_array().unwrap()[0]["status"], "pending");

    mlsgit(&alice, &["welcome", &bob_id]);
    mlsgit(&bob, &["join"]);

    // Verify `--json` on status, ls, verify.
    let st: serde_json::Value = serde_json::from_str(&mlsgit(&bob, &["status", "--json"])).unwrap();
    assert_eq!(st["status"], "active");
    assert_eq!(st["members"], 2);
    let ls: serde_json::Value = serde_json::from_str(&mlsgit(&bob, &["ls", "--json"])).unwrap();
    assert_eq!(ls["members"].as_array().unwrap().len(), 2);
    let vr: serde_json::Value = serde_json::from_str(&mlsgit(&bob, &["verify", "--json"])).unwrap();
    assert_eq!(vr["ok"], true);

    // Alice boxes a PR comment; Bob unboxes raw and --json.
    let env_out = mlsgit_stdin(&alice, &["box", "--context", "pr-comment-v1"], b"LGTM ship it!");
    assert!(env_out.status.success());
    let envelope = env_out.stdout;

    // Bucket padding hides exact length: 13-byte and 180-byte comments produce identical ct lengths.
    let long_comment = "Please tighten the bounds check on line 42 before merging; ".repeat(3);
    let long_out = mlsgit_stdin(&alice, &["box", "--context", "pr-comment-v1"], long_comment.as_bytes());
    assert!(long_out.status.success());
    let env_short: serde_json::Value = serde_json::from_slice(&envelope).unwrap();
    let env_long: serde_json::Value = serde_json::from_slice(&long_out.stdout).unwrap();
    assert_eq!(env_short["pad"], true);
    assert_eq!(env_short["ct"].as_str().unwrap().len(), env_long["ct"].as_str().unwrap().len());
    let mut stripped_pad = env_short.clone();
    stripped_pad["pad"] = serde_json::json!(false);
    assert!(!mlsgit_stdin(&bob, &["unbox", "--context", "pr-comment-v1"], &serde_json::to_vec(&stripped_pad).unwrap()).status.success());

    let raw_out = mlsgit_stdin(&bob, &["unbox", "--context", "pr-comment-v1"], &envelope);
    assert!(raw_out.status.success());
    assert_eq!(raw_out.stdout, b"LGTM ship it!");

    let json_out = mlsgit_stdin(&bob, &["unbox", "--context", "pr-comment-v1", "--json"], &envelope);
    assert!(json_out.status.success());
    let unboxed: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(unboxed["sender_id"], alice_id);
    assert_eq!(unboxed["sender_name"], "alice");
    assert_eq!(unboxed["plaintext"], "LGTM ship it!");

    // Cross-context replay MUST fail closed.
    assert!(!mlsgit_stdin(&bob, &["unbox", "--context", "pr-approval-v1"], &envelope).status.success());

    // Tampered sender_id or ciphertext MUST fail closed.
    let mut forged: serde_json::Value = serde_json::from_slice(&envelope).unwrap();
    forged["sender_id"] = serde_json::json!(bob_id);
    assert!(!mlsgit_stdin(&bob, &["unbox"], &serde_json::to_vec(&forged).unwrap()).status.success());

    // Older-epoch envelope stays decryptable after Bob rotates keys (via EpochKeyArchive).
    mlsgit(&bob, &["update"]);
    git(&alice, &["pull", "--ff-only"]);
    let post_update = mlsgit_stdin(&bob, &["unbox", "--context", "pr-comment-v1"], &envelope);
    assert!(post_update.status.success());
    assert_eq!(post_update.stdout, b"LGTM ship it!");

    // Pushing valid `box` envelopes on `refs/mlsgit/collab/<id>` passes pre-push WITHOUT `--no-verify`,
    // while smuggling plaintext onto `refs/mlsgit/collab/*` is blocked fail-closed.
    let write_collab_ref = |repo: &Path, ref_name: &str, content: &[u8]| {
        use std::io::Write;
        use std::process::Stdio;
        let run_git_in = |args: &[&str], input: &[u8]| -> String {
            let mut c = Command::new("git")
                .args(args)
                .current_dir(repo)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            c.stdin.take().unwrap().write_all(input).unwrap();
            let o = c.wait_with_output().unwrap();
            assert!(o.status.success(), "git {:?} failed: {}", args, String::from_utf8_lossy(&o.stderr));
            String::from_utf8_lossy(&o.stdout).trim().to_string()
        };
        let blob = run_git_in(&["hash-object", "-w", "--stdin"], content);
        let tree = run_git_in(&["mktree"], format!("100644 blob {blob}\tevents.jsonl\n").as_bytes());
        let commit = run_git_in(&["-c", "commit.gpgsign=false", "commit-tree", &tree, "-m", "collab"], b"");
        git(repo, &["update-ref", ref_name, &commit]);
    };
    let collab_ref = format!("refs/mlsgit/collab/{alice_id}");
    write_collab_ref(&alice, &collab_ref, &envelope);
    git(&alice, &["push", "origin", &collab_ref]);

    let leak_ref = format!("refs/mlsgit/collab/leak-{alice_id}");
    write_collab_ref(&alice, &leak_ref, b"{\"plaintext\":\"secret\"}\n");
    assert!(git_try(&alice, &["push", "origin", &leak_ref]).is_err());

    // Branch switch + forced re-clean (racy-git stat invalidation) must NEVER produce phantom `M`.
    std::fs::write(alice.join("app.txt"), "v1 on main\n").unwrap();
    git(&alice, &["add", "app.txt"]);
    git(&alice, &["commit", "-m", "add app on main"]);
    git(&alice, &["checkout", "-b", "feat"]);
    std::fs::write(alice.join("app.txt"), "v2 on feat\n").unwrap();
    git(&alice, &["add", "app.txt"]);
    git(&alice, &["commit", "-m", "edit on feat"]);
    git(&alice, &["checkout", "main"]);
    // Re-write identical plaintext (simulating racy-git mtime/size stat re-clean with stale cache).
    std::fs::write(alice.join("app.txt"), "v1 on main\n").unwrap();
    assert_eq!(git(&alice, &["status", "--porcelain"]), "");

    // Historical unbox & verify after removal (5-epoch test):
    // Bob authors a PR envelope + commit while active, then Carol joins and Alice removes Bob.
    // Carol MUST still unbox Bob's historical PR (with sender_active=false) and verify Bob's
    // historical commit, while Bob CANNOT forge an envelope at the post-removal epoch.
    git(&alice, &["push", "origin", "main"]);
    git(&bob, &["pull", "--ff-only"]);
    let bob_pr_env = mlsgit_stdin(&bob, &["box", "--context", "mlsgit-collab-v1"], b"Bob's PR #2");
    assert!(bob_pr_env.status.success());
    let bob_uncheckpointed_env =
        mlsgit_stdin(&bob, &["box", "--context", "mlsgit-collab-v1"], b"Bob backdated after removal");
    assert!(bob_uncheckpointed_env.status.success());
    // Anchor Bob's legitimate pre-removal envelope on `refs/mlsgit/collab/<bob_id>` BEFORE removal!
    let bob_collab_ref = format!("refs/mlsgit/collab/{bob_id}");
    write_collab_ref(&bob, &bob_collab_ref, &bob_pr_env.stdout);
    git(&bob, &["push", "origin", &format!("{bob_collab_ref}:{bob_collab_ref}")]);
    std::fs::write(bob.join("bob.txt"), "authored by bob before removal\n").unwrap();
    git(&bob, &["add", "bob.txt"]);
    git(&bob, &["commit", "-m", "bob commit"]);
    let bob_commit_sha = git(&bob, &["rev-parse", "HEAD"]);
    git(&bob, &["push", "origin", "main"]);
    git(&alice, &["pull", "--ff-only"]);

    // Carol joins, Alice removes Bob (advancing epochs further).
    let carol = tmp.path().join("carol");
    git(tmp.path(), &["clone", &bare.to_string_lossy(), "carol"]);
    git(&carol, &["config", "user.name", "Carol"]);
    git(&carol, &["config", "user.email", "carol@test"]);
    mlsgit(&carol, &["join", "--name", "carol"]);
    let carol_id = read_member_id(&carol);
    git(&carol, &["push", "-u", "origin", &format!("welcome/{carol_id}")]);
    mlsgit(&alice, &["welcome", &carol_id]);
    mlsgit(&carol, &["join"]);

    mlsgit(&alice, &["remove", &bob_id]);
    git(&carol, &["pull", "--ff-only"]);

    // Removed member Bob's historical envelope is REJECTED by default (Break 1.5),
    // succeeds with sender_active == false ONLY if anchored in `collab_checkpoints` + `--allow-removed`,
    // and any un-checkpointed/backdated envelope is REJECTED fail-closed even with `--allow-removed`!
    assert!(
        !mlsgit_stdin(&carol, &["unbox", "--context", "mlsgit-collab-v1"], &bob_pr_env.stdout)
            .status
            .success()
    );
    assert!(
        !mlsgit_stdin(
            &carol,
            &["unbox", "--context", "mlsgit-collab-v1", "--allow-removed"],
            &bob_uncheckpointed_env.stdout,
        )
        .status
        .success()
    );
    let carol_unbox = mlsgit_stdin(
        &carol,
        &["unbox", "--context", "mlsgit-collab-v1", "--allow-removed", "--json"],
        &bob_pr_env.stdout,
    );
    assert!(
        carol_unbox.status.success(),
        "Carol must unbox removed member Bob's historical PR with --allow-removed: {}",
        String::from_utf8_lossy(&carol_unbox.stderr)
    );
    let cu: serde_json::Value = serde_json::from_slice(&carol_unbox.stdout).unwrap();
    assert_eq!(cu["sender_id"], bob_id);
    assert_eq!(cu["sender_name"], "bob");
    assert_eq!(cu["sender_active"], false);
    assert_eq!(cu["plaintext"], "Bob's PR #2");

    // Carol verifies Bob's historical commit -> succeeds!
    mlsgit(&carol, &["verify", &bob_commit_sha]);

    // Bob forging an envelope claiming Carol's post-removal epoch MUST be rejected!
    let mut forged_post_rem: serde_json::Value = serde_json::from_slice(&bob_pr_env.stdout).unwrap();
    let cur_ep = serde_json::from_str::<serde_json::Value>(&mlsgit(&carol, &["status", "--json"]))
        .unwrap()["epoch"]
        .as_u64()
        .unwrap();
    forged_post_rem["epoch"] = serde_json::json!(cur_ep);
    assert!(
        !mlsgit_stdin(
            &carol,
            &["unbox", "--context", "mlsgit-collab-v1", "--allow-removed"],
            &serde_json::to_vec(&forged_post_rem).unwrap(),
        )
        .status
        .success()
    );

    // Feature-branch `mlsgit sync` must keep past-epoch `unbox` working when working-tree
    // `.mlsgit/epoch_keys.enc` is behind `origin/main`.
    git(&carol, &["checkout", "-b", "feat/c"]);
    mlsgit(&alice, &["update"]);
    mlsgit(&carol, &["sync"]);
    let feat_unbox = mlsgit_stdin(
        &carol,
        &["unbox", "--context", "mlsgit-collab-v1", "--allow-removed", "--json"],
        &bob_pr_env.stdout,
    );
    assert!(
        feat_unbox.status.success(),
        "unbox on feature branch after sync must load archive from origin/main: {}",
        String::from_utf8_lossy(&feat_unbox.stderr)
    );
    let fu: serde_json::Value = serde_json::from_slice(&feat_unbox.stdout).unwrap();
    assert_eq!(fu["plaintext"], "Bob's PR #2");
}
