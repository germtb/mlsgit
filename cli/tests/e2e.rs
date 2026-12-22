use std::path::{Path, PathBuf};
use std::process::Command;

use tempfile::TempDir;

const MLSGIT_BIN: &str = env!("CARGO_BIN_EXE_mlsgit");

fn user_home(dir: &Path) -> PathBuf {
    let name = dir.file_name().and_then(|s| s.to_str()).unwrap_or("user");
    dir.parent()
        .unwrap_or(dir)
        .join(format!(".mlsgit-home-{}", name))
}

fn run_cmd(dir: &Path, bin: &str, args: &[&str]) -> std::process::Output {
    let mock_kc = dir.parent().unwrap_or(dir).join(".mock-keychain");
    let mut path = vec![Path::new(MLSGIT_BIN).parent().unwrap().to_owned()];
    path.extend(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    ));
    Command::new(bin)
        .env("PATH", std::env::join_paths(path).unwrap())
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
    git(
        &alice,
        &["remote", "add", "origin", &bare.to_string_lossy()],
    );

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
    git(
        &dir,
        &["config", "user.email", &format!("{}@test.local", dir_name)],
    );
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
        .join(mlsgit_tcb::aead::hex_encode(&gid_bytes))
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
    git(
        &user,
        &["push", "-u", "origin", &format!("welcome/{}", member_id)],
    );

    let ls_out = mlsgit(alice, &["ls"]);
    assert!(ls_out.contains(&member_id));
    assert!(ls_out.contains("fingerprint:"));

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

    // 1. CLI Layer-5 `commit-msg` hook auto-encrypts commit messages via stateless Layer 4 (`box`),
    //    readable transparently via `mlsgit log` & `mlsgit rebase -i` (while Layer 3 stays decoupled!).
    std::fs::write(alice.join("doc.txt"), "line1\nline2\nline3\nline4\nline5\n").unwrap();
    git(&alice, &["add", "doc.txt"]);
    git(&alice, &["commit", "-m", "TOP_SECRET_COMMIT_SUBJECT"]);
    let raw_msg = git(&alice, &["log", "-1", "--format=%B"]);
    assert!(
        raw_msg.starts_with("mlsgit:box:"),
        "raw commit message must be boxed: {raw_msg}"
    );
    assert!(!raw_msg.contains("TOP_SECRET_COMMIT_SUBJECT"));
    let dec_log = mlsgit(&alice, &["log", "--oneline", "-n", "1"]);
    assert!(
        dec_log.contains("TOP_SECRET_COMMIT_SUBJECT"),
        "mlsgit log must decrypt: {dec_log}"
    );
    // Verify `mlsgit rebase -i` decrypts todo subjects and completes cleanly (no interactive TTY).
    let rebase_out = Command::new(MLSGIT_BIN)
        .args(["rebase", "-i", "HEAD~1"])
        .current_dir(&alice)
        .env("MLSGIT_BIN", MLSGIT_BIN)
        .env("MLSGIT_HOME", user_home(&alice))
        .env(
            "MLSGIT_MOCK_KEYCHAIN_DIR",
            tmp.path().join(".mock-keychain"),
        )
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
    std::fs::write(
        alice.join("doc.txt"),
        "LINE1-A\nline2\nline3\nline4\nline5\n",
    )
    .unwrap();
    git(&alice, &["add", "doc.txt"]);
    git(&alice, &["commit", "-m", "feat-a edit"]);

    git(&alice, &["checkout", "main"]);
    std::fs::write(
        alice.join("doc.txt"),
        "line1\nline2\nline3\nline4\nLINE5-MAIN\n",
    )
    .unwrap();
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
    std::fs::write(
        alice.join("doc.txt"),
        "LINE1-A\nline2\nCONFLICT-BRANCH\nline4\nLINE5-MAIN\n",
    )
    .unwrap();
    git(&alice, &["add", "doc.txt"]);
    git(&alice, &["commit", "-m", "branch conflict"]);

    git(&alice, &["checkout", "main"]);
    std::fs::write(
        alice.join("doc.txt"),
        "LINE1-A\nline2\nCONFLICT-MAIN\nline4\nLINE5-MAIN\n",
    )
    .unwrap();
    git(&alice, &["add", "doc.txt"]);
    git(&alice, &["commit", "-m", "main conflict"]);

    assert!(git_try(&alice, &["merge", "feat-conflict"]).is_err());
    let conflict_text = std::fs::read_to_string(alice.join("doc.txt")).unwrap();
    assert!(conflict_text.contains("<<<<<<<"));
    assert!(conflict_text.contains("CONFLICT-MAIN"));
    assert!(conflict_text.contains("CONFLICT-BRANCH"));

    std::fs::write(
        alice.join("doc.txt"),
        "LINE1-A\nline2\nRESOLVED\nline4\nLINE5-MAIN\n",
    )
    .unwrap();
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
    git(
        &alice,
        &[
            "-c",
            "filter.mlsgit.required=false",
            "-c",
            "filter.mlsgit.process=",
            "-c",
            "filter.mlsgit.clean=cat",
            "add",
            "leaked.txt",
        ],
    );
    let commit_res = git_try(&alice, &["commit", "--no-verify", "-m", "accidental leak"]);
    assert!(
        commit_res.is_err(),
        "gpg.program must block committing plaintext even with --no-verify"
    );

    // 2. Agent explicitly passes BOTH `--no-verify` and `--no-gpg-sign` to force plaintext locally.
    //    `pre-push` airlock MUST block pushing to bare remote!
    git(
        &alice,
        &[
            "commit",
            "--no-verify",
            "--no-gpg-sign",
            "-m",
            "forced plaintext",
        ],
    );
    let push_res = git_try(&alice, &["push", "origin", "main"]);
    assert!(
        push_res.is_err(),
        "pre-push must block plaintext commit from leaving machine"
    );
    assert!(
        git_try(&bare, &["show", "main:leaked.txt"]).is_err(),
        "plaintext must never reach bare remote"
    );

    // 3. `verify` catches the unsigned/plaintext commit and `smudge` fails closed on plaintext.
    assert!(mlsgit_try(&alice, &["verify"]).is_err());
    std::env::set_var("MLSGIT_HOME", user_home(&alice));
    std::env::set_var(
        "MLSGIT_MOCK_KEYCHAIN_DIR",
        tmp.path().join(".mock-keychain"),
    );
    let paths = mlsgit_core::paths::MlsGitPaths::new(&alice);
    assert!(mlsgit_core::filter::smudge("leaked.txt", b"SECRET_API_KEY", &paths).is_err());

    // 4. Reset, add properly encrypted file:
    //    4a. `git commit --no-verify` MUST be blocked by gpg.program (blocks plaintext commit message).
    //    4b. `git commit --no-gpg-sign` -> pre-push STILL blocks!
    git(&alice, &["reset", "--hard", "HEAD~1"]);
    std::fs::write(alice.join("good.txt"), "properly encrypted\n").unwrap();
    git(&alice, &["add", "good.txt"]);
    let msg_leak = git_try(
        &alice,
        &["commit", "--no-verify", "-m", "PLAINTEXT_SECRET_MSG"],
    );
    assert!(
        msg_leak.is_err(),
        "gpg.program must block plaintext commit message on --no-verify"
    );
    git(&alice, &["add", "good.txt"]);
    git(
        &alice,
        &["commit", "--no-gpg-sign", "-m", "unsigned valid ciphertext"],
    );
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
    git(&alice, &["push", "origin", "main"]);
    mlsgit(&alice, &["verify"]);
    // Explicit historical verification still succeeds:
    mlsgit(&alice, &["verify", &epoch0_sha]);
    // Rewinding HEAD to epoch 0 MUST be caught as an epoch rollback:
    git(&alice, &["reset", "--hard", &epoch0_sha]);
    let rollback_err = mlsgit_try(&alice, &["verify"]).unwrap_err();
    assert!(
        rollback_err.contains("rollback blocked"),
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
    git(
        &bob,
        &["push", "-u", "origin", &format!("welcome/{}", bob_id)],
    );

    let welcome_out = mlsgit(&alice, &["welcome", &bob_id]);
    let alice_fp = welcome_out
        .lines()
        .find_map(|l| l.trim().strip_prefix("Your key fp:"))
        .unwrap()
        .trim()
        .to_string();

    // Wrong welcomer fingerprint MUST be rejected and roll back joiner's SQLite state cleanly.
    let bad_join = mlsgit_try(
        &bob,
        &[
            "join",
            "--expect-member-fp",
            "0000:0000:0000:0000:0000:0000:0000:0000",
        ],
    );
    assert!(
        bad_join.is_err(),
        "rogue welcomer fingerprint must be rejected"
    );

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
    std::fs::write(
        bob.join("epoch0.txt"),
        "created at epoch zero\nedited by bob\n",
    )
    .unwrap();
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

    // Alice writes a pre-removal file, Bob pulls it, then Alice removes Bob.
    std::fs::write(alice.join("shared.txt"), "before removal\n").unwrap();
    git(&alice, &["add", "shared.txt"]);
    git(&alice, &["commit", "-m", "shared"]);
    git(&alice, &["push", "origin", "main"]);
    git(&bob, &["pull", "--ff-only"]);

    mlsgit(&alice, &["remove", &bob_id]);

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
    assert!(
        pull_err1.contains("removed from this mlsgit group"),
        "got: {}",
        pull_err1
    );
    git(&bob, &["reset", "--hard", "HEAD"]);
    git(&bob, &["clean", "-fd", ".mlsgit/commits"]);
    assert_eq!(
        std::fs::read_to_string(bob.join("shared.txt")).unwrap(),
        "before removal\n"
    );
    let pull_err2 = git_try(&bob, &["pull", "--ff-only"]).unwrap_err();
    assert!(
        pull_err2.contains("removed from this mlsgit group"),
        "got: {}",
        pull_err2
    );
    git(&bob, &["reset", "--hard", "HEAD"]);
    git(&bob, &["clean", "-fd", ".mlsgit/commits"]);
    let sync_err = mlsgit_try(&bob, &["sync"]).unwrap_err();
    assert!(
        sync_err.contains("removed from this mlsgit group"),
        "got: {}",
        sync_err
    );

    // Carol rotates leaf keypair (PCS); Alice runs plain `git pull` and stays in sync.
    mlsgit(&carol, &["update"]);
    git(&alice, &["pull", "--ff-only"]);
    assert_eq!(
        std::fs::read_to_string(alice.join("after.txt")).unwrap(),
        "post-removal secret\n"
    );
    assert!(!mlsgit(&alice, &["ls"]).contains(&bob_id));
}

#[cfg(unix)]
#[test]
fn concurrent_epoch_cas_rollback() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new().unwrap();
    let (bare, alice) = setup_bare_and_alice(tmp.path());
    let (bob, id) = onboard_member(&bare, tmp.path(), &alice, "bob", "bob");
    git(&bob, &["checkout", "-b", "release"]);
    std::fs::write(bob.join("release.txt"), "concurrent work").unwrap();
    git(&bob, &["add", "release.txt"]);
    git(&bob, &["commit", "-m", "release"]);
    let tip = git(&bob, &["rev-parse", "HEAD"]);
    let epoch = git(&bare, &["rev-parse", "refs/mlsgit/epoch"]);
    // Pause removal after preparation, before the atomic ref transaction.
    let hook = bare.join("hooks/pre-receive");
    std::fs::write(
        &hook,
        r#"#!/bin/sh
if grep -q ' refs/mlsgit/epoch$'; then
    touch waiting
    for i in $(seq 1 120); do test -f resume && exit 0; sleep 1; done
    exit 1
fi
"#,
    )
    .unwrap();
    std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::thread::scope(|scope| {
        let removal = scope.spawn(|| mlsgit_try(&alice, &["remove", &id]));
        for _ in 0..600 {
            if bare.join("waiting").exists() || removal.is_finished() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(bare.join("waiting").exists());
        let push = git_try(&bob, &["push", "origin", "release"]);
        std::fs::write(bare.join("resume"), "").unwrap();
        push.unwrap();
        assert!(removal.join().unwrap().is_err());
    });
    std::fs::remove_file(hook).unwrap();
    assert_eq!(git(&bare, &["rev-parse", "refs/mlsgit/epoch"]), epoch);
    mlsgit(&alice, &["remove", &id]);
    git(&alice, &["fetch", "origin"]);
    assert_eq!(git(&alice, &["rev-parse", "origin/release"]), tip);
    mlsgit(&alice, &["audit", "origin/release"]);
    mlsgit(&alice, &["verify", "origin/release"]);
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
        .join(mlsgit_tcb::aead::hex_encode(&gid_bytes))
        .join("mls.sqlite");
    let raw_sqlite = std::fs::read(&sqlite_path).unwrap();
    assert!(!raw_sqlite
        .windows(member_id.len())
        .any(|w| w == member_id.as_bytes()));

    git(&alice, &["add", "."]);
    git(&alice, &["commit", "-m", "init keychain"]);
    std::fs::write(alice.join("secret.txt"), "protected by keychain\n").unwrap();
    git(&alice, &["add", "secret.txt"]);
    git(&alice, &["commit", "-m", "add secret"]);
    mlsgit(&alice, &["verify"]);

    // Status only reads state. A missing store stays missing.
    let saved = sqlite_path.with_extension("saved");
    std::fs::rename(&sqlite_path, &saved).unwrap();
    assert!(mlsgit_try(&alice, &["status"]).is_err());
    assert!(!sqlite_path.exists());
    std::fs::rename(&saved, &sqlite_path).unwrap();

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
    git(
        tmp.path(),
        &["init", "--bare", "-b", "main", &bare.to_string_lossy()],
    );

    let alice = tmp.path().join("alice");
    std::fs::create_dir_all(&alice).unwrap();
    git(&alice, &["init", "-b", "main"]);
    git(&alice, &["config", "user.name", "Alice"]);
    git(&alice, &["config", "user.email", "alice@test"]);
    git(
        &alice,
        &["remote", "add", "origin", &bare.to_string_lossy()],
    );
    mlsgit(&alice, &["init", "--name", "alice"]);
    let alice_id = read_member_id(&alice);
    git(&alice, &["add", "."]);
    git(&alice, &["commit", "-m", "init"]);
    git(&alice, &["push", "-u", "origin", "main"]);

    // Bob requests join -> Alice verifies `ls --json` pending list, welcomes Bob -> Bob joins.
    let bob = tmp.path().join("bob");
    git(tmp.path(), &["clone", &bare.to_string_lossy(), "bob"]);
    git(&bob, &["config", "user.name", "Bob"]);
    git(&bob, &["config", "user.email", "bob@test"]);
    mlsgit(&bob, &["join", "--name", "bob"]);
    let bob_id = read_member_id(&bob);
    git(
        &bob,
        &["push", "-u", "origin", &format!("welcome/{bob_id}")],
    );

    let ls_pending: serde_json::Value =
        serde_json::from_str(&mlsgit(&alice, &["ls", "--json"])).unwrap();
    assert_eq!(
        ls_pending["pending"].as_array().unwrap()[0]["member_id"],
        bob_id
    );
    assert_eq!(
        ls_pending["pending"].as_array().unwrap()[0]["status"],
        "pending"
    );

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
    let env_out = mlsgit_stdin(
        &alice,
        &["box", "--context", "pr-comment-v1"],
        b"LGTM ship it!",
    );
    assert!(env_out.status.success());
    let envelope = env_out.stdout;

    // Bucket padding hides exact length: 13-byte and 180-byte comments produce identical ct lengths.
    let long_comment = "Please tighten the bounds check on line 42 before merging; ".repeat(3);
    let long_out = mlsgit_stdin(
        &alice,
        &["box", "--context", "pr-comment-v1"],
        long_comment.as_bytes(),
    );
    assert!(long_out.status.success());
    let env_short: serde_json::Value = serde_json::from_slice(&envelope).unwrap();
    let env_long: serde_json::Value = serde_json::from_slice(&long_out.stdout).unwrap();
    assert_eq!(env_short["pad"], true);
    assert_eq!(
        env_short["ct"].as_str().unwrap().len(),
        env_long["ct"].as_str().unwrap().len()
    );
    let mut stripped_pad = env_short.clone();
    stripped_pad["pad"] = serde_json::json!(false);
    assert!(!mlsgit_stdin(
        &bob,
        &["unbox", "--context", "pr-comment-v1"],
        &serde_json::to_vec(&stripped_pad).unwrap()
    )
    .status
    .success());

    let raw_out = mlsgit_stdin(&bob, &["unbox", "--context", "pr-comment-v1"], &envelope);
    assert!(raw_out.status.success());
    assert_eq!(raw_out.stdout, b"LGTM ship it!");

    let json_out = mlsgit_stdin(
        &bob,
        &["unbox", "--context", "pr-comment-v1", "--json"],
        &envelope,
    );
    assert!(json_out.status.success());
    let unboxed: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(unboxed["sender_id"], alice_id);
    assert_eq!(unboxed["sender_name"], "alice");
    assert_eq!(unboxed["plaintext"], "LGTM ship it!");

    // Cross-context replay MUST fail closed.
    assert!(
        !mlsgit_stdin(&bob, &["unbox", "--context", "pr-approval-v1"], &envelope)
            .status
            .success()
    );

    // Tampered sender_id or ciphertext MUST fail closed.
    let mut forged: serde_json::Value = serde_json::from_slice(&envelope).unwrap();
    forged["sender_id"] = serde_json::json!(bob_id);
    assert!(
        !mlsgit_stdin(&bob, &["unbox"], &serde_json::to_vec(&forged).unwrap())
            .status
            .success()
    );

    // Older-epoch envelope stays decryptable after Bob rotates keys (via EpochKeyArchive).
    mlsgit(&bob, &["update"]);
    git(&alice, &["pull", "--ff-only"]);
    let post_update = mlsgit_stdin(&bob, &["unbox", "--context", "pr-comment-v1"], &envelope);
    assert!(post_update.status.success());
    assert_eq!(post_update.stdout, b"LGTM ship it!");

    // Unrecognized refs under `refs/mlsgit/*` (other than `refs/mlsgit/epoch`) are blocked by pre-push.
    let write_orphan_ref = |repo: &Path, ref_name: &str, content: &[u8]| {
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
            assert!(
                o.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&o.stderr)
            );
            String::from_utf8_lossy(&o.stdout).trim().to_string()
        };
        let blob = run_git_in(&["hash-object", "-w", "--stdin"], content);
        let tree = run_git_in(
            &["mktree"],
            format!("100644 blob {blob}\tevents.jsonl\n").as_bytes(),
        );
        let commit = run_git_in(
            &[
                "-c",
                "commit.gpgsign=false",
                "commit-tree",
                &tree,
                "-m",
                "orphan",
            ],
            b"",
        );
        git(repo, &["update-ref", ref_name, &commit]);
    };
    let rogue_ref = format!("refs/mlsgit/collab/{alice_id}");
    write_orphan_ref(&alice, &rogue_ref, &envelope);
    assert!(git_try(&alice, &["push", "origin", &rogue_ref]).is_err());

    // Branch switch + forced re-clean (racy-git stat invalidation) must NEVER produce phantom `M`.
    std::fs::write(alice.join("app.txt"), "v1 on main\n").unwrap();
    git(&alice, &["add", "app.txt"]);
    git(&alice, &["commit", "-m", "add app on main"]);
    git(&alice, &["checkout", "-b", "feat"]);
    std::fs::write(alice.join("app.txt"), "v2 on feat\n").unwrap();
    git(&alice, &["add", "app.txt"]);
    git(&alice, &["commit", "-m", "edit on feat"]);
    git(&alice, &["checkout", "main"]);
    // Re-write identical plaintext (simulating racy-git mtime/size stat re-clean).
    std::fs::write(alice.join("app.txt"), "v1 on main\n").unwrap();
    assert_eq!(git(&alice, &["status", "--porcelain"]), "");

    // Anchored hash-chain `unbox --chain` after removal & rotation (5-epoch test):
    // Bob authors a Layer-4 `box` envelope + commit while active, Carol joins, and Alice removes Bob
    // while appending a live-key anchor node (`--prev SHA-256(bob_pr_env)`).
    // Standalone `unbox` MUST reject Bob's retired envelope (`--allow-removed` no longer exists);
    // `unbox --chain` accepts retired ancestors ONLY when SHA-256 `prev`-linked under a live tip.
    let sha256_hex = |raw: &[u8]| {
        let trimmed = raw.strip_suffix(b"\r\n").or_else(|| raw.strip_suffix(b"\n")).unwrap_or(raw);
        mlsgit_tcb::aead::hex_encode(&mlsgit_tcb::archive::hash_meta_bytes(trimmed))
    };
    git(&alice, &["push", "origin", "main"]);
    git(&bob, &["pull", "--ff-only"]);
    let bob_pr_env = mlsgit_stdin(&bob, &["box", "--context", "pr-comment-v1"], b"Bob's PR #2");
    assert!(bob_pr_env.status.success());
    let bob_pr_hash = sha256_hex(&bob_pr_env.stdout);
    // Two concurrent replies both referencing `bob_pr_env` (forming a multi-parent DAG fork!).
    let bob_fork_a = mlsgit_stdin(
        &bob,
        &["box", "--context", "pr-comment-v1", "--prev", &bob_pr_hash],
        b"Bob concurrent reply A",
    );
    assert!(bob_fork_a.status.success());
    let bob_fork_a_hash = sha256_hex(&bob_fork_a.stdout);
    let bob_fork_b = mlsgit_stdin(
        &bob,
        &["box", "--context", "pr-comment-v1", "--prev", &bob_pr_hash],
        b"Bob concurrent reply B",
    );
    assert!(bob_fork_b.status.success());
    let bob_fork_b_hash = sha256_hex(&bob_fork_b.stdout);
    std::fs::write(bob.join("bob.txt"), "authored by bob before removal\n").unwrap();
    git(&bob, &["add", "bob.txt"]);
    git(&bob, &["commit", "-m", "bob commit"]);
    let bob_commit_sha = git(&bob, &["rev-parse", "HEAD"]);
    git(&bob, &["push", "origin", "main"]);
    git(&alice, &["pull", "--ff-only"]);

    // Carol joins, Alice removes Bob and anchors Bob's tip under her live post-removal key.
    let carol = tmp.path().join("carol");
    git(tmp.path(), &["clone", &bare.to_string_lossy(), "carol"]);
    git(&carol, &["config", "user.name", "Carol"]);
    git(&carol, &["config", "user.email", "carol@test"]);
    mlsgit(&carol, &["join", "--name", "carol"]);
    let carol_id = read_member_id(&carol);
    git(
        &carol,
        &["push", "-u", "origin", &format!("welcome/{carol_id}")],
    );
    mlsgit(&alice, &["welcome", &carol_id]);
    mlsgit(&carol, &["join"]);

    mlsgit(&alice, &["remove", &bob_id]);
    // One single live-key anchor node seals BOTH concurrent forks (passing unsorted + duplicate `--prev`
    // to verify canonical sorting & deduplication into a set of hashes).
    let alice_anchor = mlsgit_stdin(
        &alice,
        &[
            "box", "--context", "pr-comment-v1",
            "--prev", &bob_fork_b_hash, "--prev", &bob_fork_a_hash, "--prev", &bob_fork_b_hash,
        ],
        b"anchor after removing bob",
    );
    assert!(alice_anchor.status.success());
    let alice_anchor_hash = sha256_hex(&alice_anchor.stdout);
    let alice_other_ctx = mlsgit_stdin(
        &alice,
        &["box", "--context", "other-v1", "--prev", &bob_pr_hash],
        b"wrong context anchor",
    );
    assert!(alice_other_ctx.status.success());
    git(&carol, &["pull", "--ff-only"]);

    // `--allow-removed` flag is gone, standalone `unbox` rejects retired keys, and unanchored `--chain` rejects too.
    assert!(!mlsgit_stdin(
        &carol,
        &["unbox", "--context", "pr-comment-v1", "--allow-removed"],
        &bob_pr_env.stdout,
    )
    .status
    .success());
    assert!(!mlsgit_stdin(&carol, &["unbox", "--context", "pr-comment-v1"], &bob_pr_env.stdout)
        .status
        .success());
    assert!(!mlsgit_stdin(
        &carol,
        &["unbox", "--chain", "--context", "pr-comment-v1"],
        &bob_pr_env.stdout,
    )
    .status
    .success());

    // Multi-parent DAG passed in SCRAMBLED reverse order succeeds cleanly and returns topological order!
    let mut chain_1 = Vec::new();
    chain_1.extend_from_slice(&alice_anchor.stdout);
    chain_1.extend_from_slice(&bob_fork_b.stdout);
    chain_1.extend_from_slice(&bob_fork_a.stdout);
    chain_1.extend_from_slice(&bob_pr_env.stdout);
    let carol_unbox = mlsgit_stdin(
        &carol,
        &["unbox", "--chain", "--context", "pr-comment-v1", "--json"],
        &chain_1,
    );
    assert!(
        carol_unbox.status.success(),
        "Carol must unbox multi-parent anchored DAG in arbitrary order: {}",
        String::from_utf8_lossy(&carol_unbox.stderr)
    );
    let cu: serde_json::Value = serde_json::from_slice(&carol_unbox.stdout).unwrap();
    let arr = cu.as_array().unwrap();
    assert_eq!(arr.len(), 4);
    assert_eq!(arr[0]["sender_id"], bob_id);
    assert_eq!(arr[0]["sender_name"], "bob");
    assert_eq!(arr[0]["sender_active"], false);
    assert_eq!(arr[0]["plaintext"], "Bob's PR #2");
    assert_eq!(arr[1]["sender_active"], false);
    assert_eq!(arr[2]["sender_active"], false);
    assert_eq!(arr[3]["sender_active"], true);
    assert_eq!(arr[3]["plaintext"], "anchor after removing bob");
    let anchor_prevs: Vec<&str> = arr[3]["prev"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
    let mut expected_prevs = vec![bob_fork_a_hash.as_str(), bob_fork_b_hash.as_str()];
    expected_prevs.sort();
    assert_eq!(anchor_prevs, expected_prevs);

    // Cross-context anchor MUST be rejected even with matching `prev` hash.
    let mut cross_ctx = Vec::new();
    cross_ctx.extend_from_slice(&bob_pr_env.stdout);
    cross_ctx.extend_from_slice(&alice_other_ctx.stdout);
    assert!(!mlsgit_stdin(&carol, &["unbox", "--chain"], &cross_ctx).status.success());

    // Post-removal backdating attack: Bob still holds his old epoch-1 keys locally and forges a new
    // epoch-1 envelope after removal. Every attempt (standalone, swapped, unanchored fork, or tail) fails!
    let bob_forged = mlsgit_stdin(&bob, &["box", "--context", "pr-comment-v1"], b"Bob's FORGED comment");
    assert!(bob_forged.status.success());
    assert!(!mlsgit_stdin(&carol, &["unbox", "--context", "pr-comment-v1"], &bob_forged.stdout)
        .status
        .success());
    let mut swapped_chain = Vec::new();
    swapped_chain.extend_from_slice(&bob_forged.stdout);
    swapped_chain.extend_from_slice(&alice_anchor.stdout);
    assert!(!mlsgit_stdin(&carol, &["unbox", "--chain", "--context", "pr-comment-v1"], &swapped_chain)
        .status
        .success());
    let bob_forged_fork = mlsgit_stdin(
        &bob,
        &["box", "--context", "pr-comment-v1", "--prev", &bob_pr_hash],
        b"Bob's FORGED concurrent fork",
    );
    assert!(bob_forged_fork.status.success());
    let mut forked_dag = chain_1.clone();
    forked_dag.extend_from_slice(&bob_forged_fork.stdout);
    assert!(!mlsgit_stdin(&carol, &["unbox", "--chain", "--context", "pr-comment-v1"], &forked_dag)
        .status
        .success());
    let bob_forged_tail = mlsgit_stdin(
        &bob,
        &["box", "--context", "pr-comment-v1", "--prev", &alice_anchor_hash],
        b"Bob's FORGED tail",
    );
    assert!(bob_forged_tail.status.success());
    let mut tailed_chain = chain_1.clone();
    tailed_chain.extend_from_slice(&bob_forged_tail.stdout);
    assert!(!mlsgit_stdin(&carol, &["unbox", "--chain", "--context", "pr-comment-v1"], &tailed_chain)
        .status
        .success());

    // Carol verifies Bob's historical commit -> succeeds!
    mlsgit(&carol, &["verify", &bob_commit_sha]);

    // Bob forging an envelope claiming Carol's post-removal epoch MUST be rejected!
    let mut forged_post_rem: serde_json::Value =
        serde_json::from_slice(&bob_pr_env.stdout).unwrap();
    let cur_ep = serde_json::from_str::<serde_json::Value>(&mlsgit(&carol, &["status", "--json"]))
        .unwrap()["epoch"]
        .as_u64()
        .unwrap();
    forged_post_rem["epoch"] = serde_json::json!(cur_ep);
    assert!(!mlsgit_stdin(
        &carol,
        &["unbox", "--context", "pr-comment-v1"],
        &serde_json::to_vec(&forged_post_rem).unwrap(),
    )
    .status
    .success());

    // Feature-branch `mlsgit sync` + transitive key rotation:
    // Alice rotates her key (`mlsgit update`), retiring `alice_anchor` too!
    // `[bob_pr_env, alice_anchor]` MUST now fail until re-anchored by a live key (`alice_anchor_2`).
    git(&carol, &["checkout", "-b", "feat/c"]);
    mlsgit(&alice, &["update"]);
    let alice_anchor_2 = mlsgit_stdin(
        &alice,
        &["box", "--context", "pr-comment-v1", "--prev", &alice_anchor_hash],
        b"re-anchored after alice update",
    );
    assert!(alice_anchor_2.status.success());
    mlsgit(&carol, &["sync"]);
    assert!(!mlsgit_stdin(
        &carol,
        &["unbox", "--chain", "--context", "pr-comment-v1", "--json"],
        &chain_1,
    )
    .status
    .success());
    let mut chain_2 = chain_1;
    chain_2.extend_from_slice(&alice_anchor_2.stdout);
    let feat_unbox = mlsgit_stdin(
        &carol,
        &["unbox", "--chain", "--context", "pr-comment-v1", "--json"],
        &chain_2,
    );
    assert!(
        feat_unbox.status.success(),
        "unbox --chain on feature branch after sync must load archive from origin/main: {}",
        String::from_utf8_lossy(&feat_unbox.stderr)
    );
    let fu: serde_json::Value = serde_json::from_slice(&feat_unbox.stdout).unwrap();
    let farr = fu.as_array().unwrap();
    assert_eq!(farr.len(), 5);
    assert_eq!(farr[0]["plaintext"], "Bob's PR #2");
    assert_eq!(farr[0]["sender_active"], false);
    assert_eq!(farr[1]["sender_active"], false);
    assert_eq!(farr[2]["sender_active"], false);
    assert_eq!(farr[3]["sender_active"], false);
    assert_eq!(farr[4]["sender_active"], true);
}

#[test]
fn publication_binds_active_branch_and_retains_deleted_work() {
    let tmp = TempDir::new().unwrap();
    let (bare, alice) = setup_bare_and_alice(tmp.path());
    let original = git(&alice, &["rev-parse", "HEAD"]);
    let log = "refs/mlsgit/publications";
    let old_log = git(&bare, &["rev-parse", log]);
    let cache = alice.join(".git/mlsgit/verified.sqlite");
    let stale = std::fs::read(&cache).unwrap();
    git(&alice, &["checkout", "-b", "wip"]);
    std::fs::write(alice.join("draft"), "not reviewed").unwrap();
    git(&alice, &["add", "draft"]);
    git(&alice, &["commit", "-m", "draft"]);
    git(&alice, &["push", "origin", "wip"]);
    let draft = git(&alice, &["rev-parse", "HEAD"]);
    let current = git(&bare, &["rev-parse", log]);
    git(&bare, &["update-ref", "refs/heads/main", &draft]);
    assert!(git_try(&alice, &["fetch", "origin"])
        .unwrap_err()
        .contains("publication"));
    assert_eq!(git(&alice, &["rev-parse", "origin/main"]), original);
    assert!(mlsgit_try(&bare, &["audit", "main"])
        .unwrap_err()
        .contains("publication"));
    git(&bare, &["update-ref", "refs/heads/main", &original]);
    git(&bare, &["update-ref", log, &old_log]);
    // An authentic but stale device snapshot cannot authorize rollback of the newer pin.
    std::fs::write(&cache, stale).unwrap();
    assert!(git_try(&alice, &["fetch", "origin"])
        .unwrap_err()
        .contains("rollback"));
    git(&bare, &["update-ref", log, &current]);
    assert_eq!(git(&alice, &["rev-parse", log]), current);
    git(&alice, &["fetch", "origin"]); // Resume the suffix from that same older snapshot.
    git(&alice, &["checkout", "main"]);
    git(&alice, &["push", "origin", "--delete", "wip"]);
    // Missing content in a retained, deleted branch must still block full replay.
    let blob = git(&alice, &["rev-parse", &format!("{draft}:draft")]);
    let object = alice.join(".git/objects").join(&blob[..2]).join(&blob[2..]);
    let saved = tmp.path().join("saved-blob");
    std::fs::rename(&object, &saved).unwrap();
    let pin = git(&alice, &["rev-parse", log]);
    git(&alice, &["fetch", "origin"]);
    mlsgit(&alice, &["sync"]);
    mlsgit(&alice, &["verify", "HEAD"]);
    for cmd in [["verify", &draft], ["audit", "HEAD"]] {
        let err = mlsgit_try(&alice, &cmd).unwrap_err();
        assert!(err.contains(&blob), "{err}");
    }
    // Substitution must still be detected on direct use, not by scanning unrelated objects.
    std::fs::write(alice.join("draft"), "replacement").unwrap();
    git(&alice, &["add", "draft"]);
    let other = git(&alice, &["rev-parse", ":draft"]);
    git(&alice, &["rm", "-f", "draft"]);
    let replacement = alice
        .join(".git/objects")
        .join(&other[..2])
        .join(&other[2..]);
    std::fs::copy(replacement, &object).unwrap();
    git(&alice, &["fetch", "origin"]);
    let err = mlsgit_try(&alice, &["verify", &draft]).unwrap_err();
    assert!(err.contains("Git object ID mismatch"), "{err}");
    assert!(git_try(&alice, &["restore", "--source", &draft, "--", "draft"]).is_err());
    assert!(!alice.join("draft").exists());
    assert_eq!(git(&alice, &["rev-parse", log]), pin);
    std::fs::remove_file(&object).unwrap();
    std::fs::rename(saved, object).unwrap();
    git(&alice, &["fetch", "origin"]);
    mlsgit(&alice, &["verify", "HEAD"]);
    mlsgit(&alice, &["update"]);
    git(&bare, &["gc", "--prune=now"]);
    mlsgit(&bare, &["audit", &draft]);
    assert!(mlsgit_try(&bare, &["audit", "wip"]).is_err());
    git(
        &alice,
        &["push", "origin", &format!("{draft}:refs/heads/release")],
    );
    mlsgit(&bare, &["audit", "release"]);
}

#[cfg(unix)]
#[test]
fn interrupted_after_accept_recovers_rotated_leaf_and_publication() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new().unwrap();
    let (bare, alice) = setup_bare_and_alice(tmp.path());
    let hook = bare.join("hooks/post-receive");
    std::fs::write(&hook, "#!/bin/sh\ncat >/dev/null\ntouch accepted\nfor i in $(seq 1 60); do test -f release && exit 0; sleep 1; done\n").unwrap();
    std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut child = Command::new(MLSGIT_BIN)
        .arg("update")
        .current_dir(&alice)
        .env("MLSGIT_BIN", MLSGIT_BIN)
        .env("MLSGIT_HOME", user_home(&alice))
        .env(
            "MLSGIT_MOCK_KEYCHAIN_DIR",
            tmp.path().join(".mock-keychain"),
        )
        .spawn()
        .unwrap();
    for _ in 0..600 {
        if bare.join("accepted").exists() || child.try_wait().unwrap().is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let accepted = bare.join("accepted").exists();
    child.kill().unwrap();
    child.wait().unwrap();
    std::fs::write(bare.join("release"), "").unwrap();
    assert!(accepted);
    std::fs::remove_file(hook).unwrap();
    mlsgit(&alice, &["sync"]);
    let log = "refs/mlsgit/publications";
    assert_eq!(
        git(&alice, &["rev-parse", log]),
        git(&bare, &["rev-parse", log])
    );
    git(&alice, &["commit", "--allow-empty", "-m", "after crash"]);
    git(&alice, &["push", "origin", "main"]);
    mlsgit(&bare, &["audit", "--history", "main"]);
}

#[test]
fn publication_rejects_batches_and_unsigned_destination_changes() {
    let tmp = TempDir::new().unwrap();
    let (bare, alice) = setup_bare_and_alice(tmp.path());
    let log = "refs/mlsgit/publications";
    let pinned = git(&alice, &["rev-parse", log]);
    let err = git_try(
        &alice,
        &["push", "origin", "HEAD:refs/heads/a", "HEAD:refs/heads/b"],
    )
    .unwrap_err();
    assert!(err.contains("one ref"), "{err}");
    assert_eq!(git(&bare, &["rev-parse", log]), pinned);
    for branch in ["a", "b"] {
        assert!(git_try(
            &bare,
            &["rev-parse", "--verify", &format!("refs/heads/{branch}")]
        )
        .is_err());
    }
    let raw = mlsgit_core::git::cat_file_commit(&bare, &pinned).unwrap();
    let swapped = String::from_utf8(raw)
        .unwrap()
        .replace("refs/heads/main", "refs/heads/other");
    let forged = mlsgit_core::git::git_run_stdin(
        &bare,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        swapped.as_bytes(),
    )
    .unwrap();
    git(&bare, &["update-ref", log, forged.trim()]);
    // Stateless replay has no Alice pin to reject the sibling before checking its signature.
    assert!(mlsgit_try(&bare, &["audit", "main"])
        .unwrap_err()
        .contains("unauthorized"));
    assert!(git_try(&alice, &["fetch", "origin"]).is_err());
    assert_eq!(git(&alice, &["rev-parse", log]), pinned);
}

#[test]
fn interrupted_attachment_never_publishes_nested_ciphertext() {
    let tmp = TempDir::new().unwrap();
    let (bare, alice) = setup_bare_and_alice(tmp.path());
    let text = b"original text\n";
    let binary = b"\0\xff\x81\x03";
    std::fs::write(alice.join("a.txt"), text).unwrap();
    std::fs::write(alice.join("b.bin"), binary).unwrap();
    git(&alice, &["add", "a.txt", "b.bin"]);
    git(&alice, &["commit", "-m", "original"]);
    git(&alice, &["push", "origin", "main"]);
    let (bob, _) = onboard_member(&bare, tmp.path(), &alice, "bob", "Bob");
    std::fs::rename(&alice, tmp.path().join("first")).unwrap();
    let alice = clone_user(&bare, tmp.path(), "alice");
    let originals = git(&alice, &["ls-tree", "HEAD", "a.txt", "b.bin"]);
    // Force an I/O failure after installing the filter and signing wrapper.
    let hooks = alice.join(".git/hooks");
    std::fs::rename(&hooks, alice.join(".git/saved-hooks")).unwrap();
    std::fs::write(&hooks, b"not a directory").unwrap();
    assert!(mlsgit_try(&alice, &["join"]).is_err());
    std::fs::remove_file(hooks).unwrap();
    assert!(mlsgit_try(&alice, &["verify"])
        .unwrap_err()
        .contains("attachment incomplete"));
    assert!(git_try(&alice, &["add", "--renormalize", "."]).is_err());
    let raw = std::fs::read(alice.join("b.bin")).unwrap();
    std::fs::write(alice.join("b.bin"), b"unsaved edit").unwrap();
    assert!(mlsgit_try(&alice, &["sync"])
        .unwrap_err()
        .contains("changed during attachment"));
    assert_eq!(std::fs::read(alice.join("a.txt")).unwrap(), text);
    assert_eq!(std::fs::read(alice.join("b.bin")).unwrap(), b"unsaved edit");
    std::fs::write(alice.join("b.bin"), raw).unwrap();
    mlsgit(&alice, &["sync"]);
    assert_eq!(std::fs::read(alice.join("b.bin")).unwrap(), binary);
    std::fs::write(alice.join("unrelated"), b"other").unwrap();
    git(&alice, &["add", "-A"]);
    git(&alice, &["commit", "-m", "unrelated"]);
    assert_eq!(
        git(&alice, &["ls-tree", "HEAD", "a.txt", "b.bin"]),
        originals
    );
    git(&alice, &["push", "origin", "main"]);
    git(&bob, &["pull", "--ff-only"]);
    assert_eq!(std::fs::read(bob.join("a.txt")).unwrap(), text);
    assert_eq!(std::fs::read(bob.join("b.bin")).unwrap(), binary);
}

#[test]
fn stored_ciphertext_is_never_new_file_content() {
    let tmp = TempDir::new().unwrap();
    let (_, alice) = setup_bare_and_alice(tmp.path());
    let path = alice.join("config.ini");
    std::fs::write(&path, "owner=alice\n").unwrap();
    git(&alice, &["add", "config.ini"]);
    git(&alice, &["commit", "-m", "v1"]);
    std::fs::write(&path, "owner=alice\nregion=eu\n").unwrap();
    git(&alice, &["commit", "-am", "v2"]);
    // Unlike `git restore`, `git show rev:path` prints the stored blob (single or delta chain).
    let raw = run_cmd(&alice, "git", &["show", "HEAD~1:config.ini"]).stdout;
    let delta_raw = run_cmd(&alice, "git", &["show", "HEAD:config.ini"]).stdout;
    assert!(std::str::from_utf8(&delta_raw)
        .unwrap()
        .contains("---MLSGIT-DELTA---"));
    let crlf = std::str::from_utf8(&delta_raw)
        .unwrap()
        .replace('\n', "\r\n")
        .into_bytes();
    let variants = [
        raw.clone(),
        [raw.as_slice(), b"\n"].concat(),
        [raw.as_slice(), b"\r\n"].concat(),
        [b"\xef\xbb\xbf\n".as_slice(), raw.as_slice(), b"\nextra=1\n"].concat(),
        crlf,
    ];
    let staged = git(&alice, &["ls-files", "-s"]);
    for bytes in &variants {
        for name in ["config.ini", "copy.ini"] {
            std::fs::write(alice.join(name), bytes).unwrap();
            let err = git_try(&alice, &["add", name]).unwrap_err();
            assert!(err.contains("contains MLSGit ciphertext"), "{err}");
        }
    }
    assert_eq!(git(&alice, &["ls-files", "-s"]), staged);
    // Unrelated JSON with the same prefix (wrong key/group) must still be allowed.
    let unrelated = br#"{"v":1,"kind":"base","epoch":0,"seq":0,"path":"other","iv":"AAAAAAAAAAAAAAAA","ct":"AAAAAAAAAAAAAAAAAAAAAA"}"#;
    std::fs::write(alice.join("doc.json"), unrelated).unwrap();
    git(&alice, &["add", "doc.json"]);
    git(&alice, &["rm", "-f", "doc.json"]);
    // Git smudges before textconv. Review must show these bytes, not decode them again.
    let shown = run_cmd(&alice, MLSGIT_BIN, &["filter", "textconv", "copy.ini"]).stdout;
    assert_eq!(shown, variants[variants.len() - 1]);
    git(&alice, &["restore", "--source=HEAD~1", "--", "config.ini"]);
    assert_eq!(std::fs::read(&path).unwrap(), b"owner=alice\n");
}

#[test]
fn unpushed_commits_push_across_welcome_but_block_after_removal_or_rotation() {
    let tmp = TempDir::new().unwrap();
    let (bare, alice) = setup_bare_and_alice(tmp.path());
    let (bob, _) = onboard_member(&bare, tmp.path(), &alice, "bob", "Bob");

    // Bob creates unpushed commits (text, binary, delta, encrypted messages) at epoch 1.
    git(&bob, &["checkout", "-b", "feature"]);
    std::fs::write(bob.join("notes.txt"), "line 1\n").unwrap();
    std::fs::write(bob.join("blob.bin"), b"\0\xffv1").unwrap();
    git(&bob, &["add", "notes.txt", "blob.bin"]);
    git(&bob, &["commit", "-m", "bob commit 1"]);
    std::fs::write(bob.join("notes.txt"), "line 1\nline 2\n").unwrap();
    git(&bob, &["commit", "-am", "bob commit 2"]);

    // Alice welcomes Carol (epoch 2, pure addition): Bob pushes without rebasing or re-encrypting.
    let (carol, carol_id) = onboard_member(&bare, tmp.path(), &alice, "carol", "Carol");
    git(&bob, &["push", "-u", "origin", "feature"]);
    git(&carol, &["fetch", "origin"]);
    assert_eq!(
        git(
            &carol,
            &["cat-file", "--filters", "origin/feature:notes.txt"]
        ),
        "line 1\nline 2"
    );
    assert_eq!(
        run_cmd(
            &carol,
            "git",
            &["cat-file", "--filters", "origin/feature:blob.bin"]
        )
        .stdout,
        b"\0\xffv1"
    );
    mlsgit(&carol, &["verify", "origin/feature"]);
    mlsgit(&carol, &["audit", "--history", "origin/feature"]);
    // Cached warm verify and cold rebuild must both agree on the relaxed floor.
    std::fs::remove_file(carol.join(".git/mlsgit/verified.sqlite")).unwrap();
    mlsgit(&carol, &["verify", "origin/feature"]);

    // Negative control A: a rotation (epoch 3) advances floor = 3 and blocks Bob's epoch-2 work.
    std::fs::write(bob.join("rot.txt"), "before rotation\n").unwrap();
    git(&bob, &["add", "rot.txt"]);
    git(&bob, &["commit", "-m", "before rotation"]);
    mlsgit(&alice, &["update"]);
    let rot_err = git_try(&bob, &["push", "origin", "feature"]).unwrap_err();
    assert!(
        rot_err.contains("stale epoch 2 < required epoch 3"),
        "{rot_err}"
    );

    // Negative control B: removal (epoch 4) advances floor = 4 even when followed by a welcome (epoch 5).
    git(&bob, &["reset", "--hard", "HEAD~1"]);
    mlsgit(&bob, &["sync"]);
    std::fs::write(bob.join("pre_rm.txt"), "before carol removal\n").unwrap();
    git(&bob, &["add", "pre_rm.txt"]);
    git(&bob, &["commit", "-m", "before removal"]);
    mlsgit(&alice, &["remove", &carol_id]);
    let (dave, _) = onboard_member(&bare, tmp.path(), &alice, "dave", "Dave");
    let rm_err = git_try(&bob, &["push", "origin", "feature"]).unwrap_err();
    assert!(
        rm_err.contains("stale epoch 3 < required epoch 4"),
        "{rm_err}"
    );

    // Positive control after removal + welcome: work created at epoch 5 pushes across a welcome at epoch 6.
    git(&bob, &["reset", "--hard", "HEAD~1"]);
    mlsgit(&bob, &["sync"]);
    std::fs::write(bob.join("post_rm.txt"), "secret after carol removed\n").unwrap();
    git(&bob, &["add", "post_rm.txt"]);
    git(&bob, &["commit", "-m", "after removal"]);
    let (eve, _) = onboard_member(&bare, tmp.path(), &alice, "eve", "Eve");
    git(&bob, &["push", "origin", "feature"]);
    for peer in [&dave, &eve] {
        git(peer, &["fetch", "origin"]);
        assert_eq!(
            git(
                peer,
                &["cat-file", "--filters", "origin/feature:post_rm.txt"]
            ),
            "secret after carol removed"
        );
    }
    // Carol (removed at epoch 4) still cannot decrypt Bob's post-removal file.
    let raw = run_cmd(&bare, "git", &["cat-file", "blob", "feature:post_rm.txt"]).stdout;
    let obj = {
        use std::io::Write;
        let mut child = std::process::Command::new("git")
            .args(["hash-object", "-w", "--stdin"])
            .current_dir(&carol)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.as_mut().unwrap().write_all(&raw).unwrap();
        String::from_utf8(child.wait_with_output().unwrap().stdout)
            .unwrap()
            .trim()
            .to_owned()
    };
    assert!(git_try(
        &carol,
        &["cat-file", "--filters", "--path=post_rm.txt", &obj]
    )
    .is_err());
}

#[cfg(all(feature = "fs-faults", debug_assertions, unix))]
#[path = "e2e/fs_faults.rs"]
mod fs_faults;

#[cfg(unix)]
#[test]
fn filter_preserves_trailing_newlines_in_git_paths() {
    let tmp = TempDir::new().unwrap();
    let (_, alice) = setup_bare_and_alice(tmp.path());
    for path in ["notes", "notes\n", "notes\n\n"] {
        std::fs::write(alice.join(path), path).unwrap();
    }
    git(&alice, &["add", "."]);
    for path in ["notes", "notes\n", "notes\n\n"] {
        let raw = run_cmd(&alice, "git", &["show", &format!(":{path}")]);
        assert_eq!(
            mlsgit_tcb::delta::peek_path(&raw.stdout).as_deref(),
            Some(path)
        );
        std::fs::remove_file(alice.join(path)).unwrap();
        git(&alice, &["checkout", "--", path]);
        assert_eq!(std::fs::read(alice.join(path)).unwrap(), path.as_bytes());
    }
}

#[path = "e2e/differential.rs"]
mod differential;
#[path = "common/rng.rs"]
mod rng;

#[test]
fn first_publication_survives_many_rotations() {
    let tmp = TempDir::new().unwrap();
    let (bare, alice) = setup_bare_and_alice(tmp.path());
    git(&alice, &["checkout", "-b", "private"]);
    git(&alice, &["commit", "--allow-empty", "-m", "not published"]);
    git(&alice, &["checkout", "main"]);
    for _ in 0..6 {
        mlsgit(&alice, &["update"]);
    }
    // Both commits used the same retired key. Only main was previously published.
    let err = git_try(&alice, &["push", "origin", "private"]).unwrap_err();
    assert!(err.contains("retired key"), "{err}");
    git(&alice, &["commit", "--allow-empty", "-m", "current"]);
    git(&alice, &["push", "origin", "main"]);
    mlsgit(&bare, &["audit", "--history", "main"]);
}

#[test]
fn replay_matches_full_ancestry_after_merges_rewrites_and_retirement() {
    use mlsgit_core::{config::RepoConfig, epoch_log, ops::publication};
    let tmp = TempDir::new().unwrap();
    let (bare, alice) = setup_bare_and_alice(tmp.path());
    let cfg = RepoConfig::read(&alice.join(".mlsgit/config.toml")).unwrap();
    let root = git(&alice, &["rev-parse", "HEAD"]);
    let compare = |tips: &[&str]| {
        let chain = epoch_log::verify_epoch_chain(
            &bare,
            epoch_log::EPOCH_REF,
            &cfg.group_id_bytes().unwrap(),
            Some(&cfg.genesis_oid),
        )
        .unwrap();
        let replay = publication::local(&bare, &chain).unwrap();
        let mut args = vec!["rev-list"];
        args.extend_from_slice(tips);
        let full = git(&bare, &args);
        assert_eq!(replay.published, full.lines().map(String::from).collect());
    };
    // The merge is the first publication of both parents. The second parent predates its own base.
    git(&alice, &["checkout", "-b", "topic"]);
    git(
        &alice,
        &[
            "-c",
            "alias.dated=!GIT_COMMITTER_DATE='@1 +0000' git commit --allow-empty -m topic",
            "dated",
        ],
    );
    let topic = git(&alice, &["rev-parse", "HEAD"]);
    git(&alice, &["checkout", "main"]);
    git(&alice, &["commit", "--allow-empty", "-m", "other parent"]);
    compare(&[&root]);
    git(&alice, &["merge", "--no-ff", "--no-edit", "topic"]);
    let merge = git(&alice, &["rev-parse", "HEAD"]);
    git(&alice, &["push", "origin", "main"]);
    compare(&[&root, &merge]);
    git(
        &alice,
        &["push", "origin", &format!("+{root}:refs/heads/main")],
    );
    mlsgit(&alice, &["update"]);
    compare(&[&root, &merge]);
    git(
        &alice,
        &["push", "origin", &format!("{topic}:refs/heads/release")],
    );
    git(&alice, &["push", "origin", "--delete", "release"]);
    git(&bare, &["gc", "--prune=now"]);
    compare(&[&root, &merge, &topic]);
    git(
        &alice,
        &["push", "origin", &format!("{merge}:refs/heads/release")],
    );
    mlsgit(&bare, &["audit", "--history", "release"]);
}

#[test]
fn superseded_blobs_are_checked_on_use_and_audit() {
    let tmp = TempDir::new().unwrap();
    let (_, repo) = setup_bare_and_alice(tmp.path());
    std::fs::create_dir(repo.join("nested")).unwrap();
    for text in ["one", "two", "three"] {
        std::fs::write(repo.join("nested/file"), text).unwrap();
        git(&repo, &["add", "nested/file"]);
        git(&repo, &["commit", "-m", text]);
    }
    git(&repo, &["push", "origin", "main"]);
    let object = |rev| {
        let id = git(&repo, &["rev-parse", rev]);
        repo.join(".git/objects").join(&id[..2]).join(&id[2..])
    };
    let old = object("HEAD~1:nested/file");
    let saved = tmp.path().join("original");
    std::fs::rename(&old, &saved).unwrap();
    // A valid older ciphertext for this exact path must not pass for the missing version.
    std::fs::copy(object("HEAD~2:nested/file"), &old).unwrap();
    git(&repo, &["fetch", "origin"]);
    for args in [["audit", "main"], ["verify", "HEAD~1"]] {
        let err = mlsgit_try(&repo, &args).unwrap_err();
        assert!(err.contains("Git object ID mismatch"), "{err}");
    }
    let cache = repo.join(".git/mlsgit/verified.sqlite");
    let log = "refs/mlsgit/publications";
    let pin = git(&repo, &["rev-parse", log]);
    assert!(cache.is_file());
    std::fs::write(&cache, b"broken").unwrap();
    assert!(git_try(&repo, &["fetch", "origin"]).is_err());
    assert_eq!(git(&repo, &["rev-parse", log]), pin);
    std::fs::remove_file(&old).unwrap();
    std::fs::rename(saved, old).unwrap();
    git(&repo, &["fetch", "origin"]);
    assert!(std::fs::metadata(&cache).unwrap().len() > 6);
    std::fs::remove_file(cache).unwrap();
    git(&repo, &["fetch", "origin"]);

    // A verified destination is not evidence that the bytes being checked out still match.
    let tip = object("HEAD:nested/file");
    git(&repo, &["reset", "--hard", "HEAD~1"]);
    let before = git(&repo, &["rev-parse", "HEAD"]);
    let saved = tmp.path().join("tip");
    std::fs::rename(&tip, &saved).unwrap();
    std::fs::copy(object("HEAD:nested/file"), &tip).unwrap();
    let err = mlsgit_try(&repo, &["sync"]).unwrap_err();
    assert!(err.contains("Git object ID mismatch"), "{err}");
    assert_eq!(git(&repo, &["rev-parse", "HEAD"]), before);
    assert_eq!(std::fs::read(repo.join("nested/file")).unwrap(), b"two");
    std::fs::remove_file(&tip).unwrap();
    std::fs::rename(saved, tip).unwrap();
    mlsgit(&repo, &["sync"]);
    assert_eq!(std::fs::read(repo.join("nested/file")).unwrap(), b"three");
}

#[cfg(unix)]
#[test]
fn stale_checkout_resumes_from_shared_device_epoch() {
    let tmp = TempDir::new().unwrap();
    let (bare, alice) = setup_bare_and_alice(tmp.path());
    let copy = clone_user(&bare, tmp.path(), "copy");
    std::os::unix::fs::symlink(user_home(&alice), user_home(&copy)).unwrap();
    mlsgit(&copy, &["join"]);
    git(&copy, &["fetch", "origin"]);
    mlsgit(&alice, &["update"]);
    mlsgit(&copy, &["sync"]);
    mlsgit(&copy, &["update"]);
    mlsgit(&alice, &["sync"]);
    for repo in [&alice, &copy] {
        assert_eq!(
            git(repo, &["rev-parse", "refs/mlsgit/epoch"]),
            git(&bare, &["rev-parse", "refs/mlsgit/epoch"])
        );
        mlsgit(repo, &["verify", "HEAD"]);
    }
}

#[test]
fn deleted_remote_mirror_does_not_block_unrelated_work() {
    let tmp = TempDir::new().unwrap();
    let (bare, alice) = setup_bare_and_alice(tmp.path());
    git(&alice, &["push", "origin", "HEAD:refs/heads/topic"]);
    let topic = git(&alice, &["rev-parse", "HEAD"]);
    git(&bare, &["update-ref", "-d", "refs/heads/topic"]);
    mlsgit(&alice, &["sync"]);
    assert_eq!(git(&alice, &["rev-parse", "origin/topic"]), topic);
    git(&alice, &["commit", "--allow-empty", "-m", "continue"]);
    git(&alice, &["push", "origin", "main"]);
    assert!(git_try(&bare, &["rev-parse", "--verify", "refs/heads/topic"]).is_err());
    mlsgit(&bare, &["audit", "main"]);
}

#[test]
fn unreadable_version_does_not_block_independent_work() {
    let tmp = TempDir::new().unwrap();
    let (bare, alice) = setup_bare_and_alice(tmp.path());
    let publish = |repo: &Path, path: &str, text: &str| {
        std::fs::write(repo.join(path), text).unwrap();
        git(repo, &["add", path]);
        git(repo, &["commit", "-m", text]);
    };
    publish(&alice, "old", "original");
    git(&alice, &["push", "origin", "main"]);
    let (bob, _) = onboard_member(&bare, tmp.path(), &alice, "bob", "Bob");
    git(&bob, &["fetch", "origin"]);
    let original = git(&bob, &["rev-parse", "HEAD:old"]);
    let slots = std::fs::read_dir(user_home(&bob).join("groups"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path()
        .join("epoch_secrets.d");
    let saved = std::fs::read(slots.join("0")).unwrap();
    // One local key is unreadable. Neither the signed history nor Git objects change.
    std::fs::copy(slots.join("1"), slots.join("0")).unwrap();
    git(&alice, &["checkout", "-b", "topic"]);
    publish(&alice, "old", "topic edit");
    git(&alice, &["push", "origin", "topic"]);
    git(&bob, &["fetch", "origin"]);
    let topic = git(&bob, &["rev-parse", "origin/topic:old"]);
    assert!(git_try(&bob, &["cat-file", "--filters", "origin/topic:old"]).is_err());
    assert!(mlsgit_try(&bob, &["verify", "origin/topic"]).is_err());

    // The distinction survives discarding every local publication fact.
    std::fs::remove_file(bob.join(".git/mlsgit/verified.sqlite")).unwrap();
    git(&bob, &["fetch", "origin"]);
    assert!(mlsgit_try(&bob, &["verify", "HEAD"]).is_err());

    // Explicit copying is a dependency, unlike preserving the same published slot.
    assert!(git_try(&bob, &["push", "origin", "HEAD:refs/heads/copy"]).is_err());
    assert!(git_try(&bare, &["rev-parse", "--verify", "refs/heads/copy"]).is_err());
    let raw = run_cmd(&bob, "git", &["cat-file", "blob", "HEAD:old"]);
    assert!(raw.status.success());
    std::fs::write(bob.join("old"), raw.stdout).unwrap();
    assert!(git_try(&bob, &["add", "--renormalize", "old"]).is_err());
    assert_eq!(git(&bob, &["rev-parse", ":old"]), original);
    std::fs::write(bob.join("old"), "original").unwrap();

    // A structurally indexed sibling is not an authenticated input to this commit.
    git(
        &bob,
        &["update-index", "--cacheinfo", "100644", &topic, "old"],
    );
    let err = git_try(&bob, &["commit", "-m", "import unreadable version"]).unwrap_err();
    assert!(err.contains("cannot authenticate new version"), "{err}");
    git(
        &bob,
        &["update-index", "--cacheinfo", "100755", &original, "old"],
    );
    assert!(git_try(&bob, &["commit", "-m", "change opaque mode"]).is_err());
    git(
        &bob,
        &["update-index", "--cacheinfo", "100644", &original, "old"],
    );
    git(&alice, &["checkout", "main"]);
    publish(&alice, "remote", "unrelated change");
    git(&alice, &["push", "origin", "main"]);
    mlsgit(&bob, &["sync"]);
    assert_eq!(
        std::fs::read(bob.join("remote")).unwrap(),
        b"unrelated change"
    );
    assert_eq!(std::fs::read(bob.join("old")).unwrap(), b"original");
    assert_eq!(git(&bob, &["rev-parse", ":old"]), original);
    publish(&bob, "other", "one");
    publish(&bob, "other", "two");
    git(&bob, &["push", "origin", "main"]);
    assert_eq!(git(&bare, &["rev-parse", "main:old"]), original);
    assert!(mlsgit_try(&bob, &["verify", "HEAD"]).is_err());
    mlsgit(&bob, &["update"]);
    publish(&bob, "old", "full replacement");
    git(&bob, &["push", "origin", "main"]);
    mlsgit(&bob, &["verify", "HEAD"]);
    std::fs::write(slots.join("0"), saved).unwrap();
    assert_eq!(
        git(&bob, &["cat-file", "--filters", "HEAD~1:old"]),
        "original"
    );
    assert_eq!(
        git(&bob, &["cat-file", "--filters", "origin/topic:old"]),
        "topic edit"
    );
    mlsgit(&bare, &["audit", "main"]);
}

#[cfg(unix)]
#[test]
fn host_cutoff_and_last_device_removal_are_distinct() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new().unwrap();
    let (bare, alice) = setup_bare_and_alice(tmp.path());
    let (laptop, first) = onboard_member(&bare, tmp.path(), &alice, "bob-laptop", "Bob");
    let (phone, last) = onboard_member(&bare, tmp.path(), &alice, "bob-phone", "Bob");
    mlsgit(&laptop, &["sync"]);
    let publish = |path: &str| {
        std::fs::write(alice.join(path), path).unwrap();
        git(&alice, &["add", path]);
        git(&alice, &["commit", "-m", path]);
        git(&alice, &["push", "origin", "main"]);
    };
    publish("before");
    for device in [&laptop, &phone] {
        mlsgit(device, &["sync"]);
    }

    // Test-only transport identity. Deny Bob's writes but deliberately leave reads open.
    let hook = bare.join("hooks/pre-receive");
    std::fs::write(
        &hook,
        "#!/bin/sh\ncase \"$MLSGIT_HOME\" in *-bob-*) touch denied; exit 1;; esac\n",
    )
    .unwrap();
    std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
    let log = "refs/mlsgit/publications";
    let pin = git(&bare, &["rev-parse", log]);
    assert!(mlsgit_try(&laptop, &["remove", &read_member_id(&alice)]).is_err());
    assert!(bare.join("denied").exists());
    assert_eq!(git(&bare, &["rev-parse", log]), pin);
    mlsgit(&alice, &["remove", &first]);
    publish("gap");
    mlsgit(&phone, &["sync"]);
    assert_eq!(std::fs::read(phone.join("gap")).unwrap(), b"gap");

    mlsgit(&alice, &["remove", &last]);
    publish("after");
    assert_eq!(
        git(&alice, &["cat-file", "--filters", "HEAD:after"]),
        "after"
    );
    for device in [&laptop, &phone] {
        let err = mlsgit_try(device, &["sync"]).unwrap_err();
        assert!(err.contains("removed from this mlsgit group"), "{err}");
        git(device, &["fetch", bare.to_str().unwrap(), "main"]);
        assert_eq!(
            git(device, &["cat-file", "blob", "FETCH_HEAD:after"]),
            git(&bare, &["cat-file", "blob", "main:after"])
        );
        let err = git_try(device, &["cat-file", "--filters", "FETCH_HEAD:after"]).unwrap_err();
        assert!(err.contains("removed from this mlsgit group"), "{err}");
        assert_eq!(
            git(device, &["cat-file", "--filters", "HEAD:before"]),
            "before"
        );
    }
    mlsgit(&alice, &["update"]);
    publish("continued");
    mlsgit(&bare, &["audit", "main"]);
}

#[test]
fn rejoin_preserves_evicted_history_until_replacement_is_usable() {
    let tmp = TempDir::new().unwrap();
    let (bare, a) = setup_bare_and_alice(tmp.path());
    std::fs::write(a.join("notes"), "previous").unwrap();
    git(&a, &["add", "notes"]);
    git(&a, &["commit", "-m", "previous"]);
    git(&a, &["push", "origin", "main"]);
    let (b, old) = onboard_member(&bare, tmp.path(), &a, "bob", "bob");
    let rev = git(&b, &["rev-parse", "HEAD"]) + ":notes";
    mlsgit(&a, &["remove", &old]);
    assert!(mlsgit_try(&b, &["sync"]).unwrap_err().contains("removed"));
    let readable = || assert_eq!(git(&b, &["cat-file", "--filters", &rev]), "previous");
    readable();
    mlsgit(&b, &["join", "--name", "bob2"]);
    let branch = git(&b, &["branch", "--show-current"]);
    let id = branch.strip_prefix("welcome/").unwrap();
    assert_ne!(id, old);
    git(&b, &["push", "origin", &branch]);
    assert!(mlsgit_try(&b, &["join"])
        .unwrap_err()
        .contains("no Welcome"));
    readable();
    mlsgit(&a, &["welcome", id]);
    assert!(mlsgit_try(&b, &["join", "--expect-member-fp", "wrong"])
        .unwrap_err()
        .contains("GroupInfo"));
    readable();
    assert_eq!(read_member_id(&b), old);
    #[cfg(all(feature = "fs-faults", debug_assertions, unix))]
    {
        let stopped = fs_faults::injected(&b, "join", "crash:rename:identity.toml");
        assert_eq!(stopped.status.code(), Some(86));
        readable();
    }
    mlsgit(&b, &["join"]);
    readable();
    mlsgit(&b, &["update"]);
}

#[test]
fn init_rejects_unsupported_entries_before_creating_state() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("repo");
    std::fs::create_dir(&root).unwrap();
    git(&root, &["init", "-b", "main"]);
    std::fs::write(root.join("draft"), b"staged").unwrap();
    git(&root, &["add", "draft"]);
    let oid = git(&root, &["rev-parse", ":draft"]);
    git(
        &root,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("120000,{oid},link"),
        ],
    );
    let rejected = mlsgit_try(&root, &["init", "--name", "Alice"]).unwrap_err();
    assert!(rejected.contains("symlink"), "{rejected}");
    assert!(!root.join(".mlsgit").exists() && !root.join(".git/mlsgit").exists());
    assert!(git(&root, &["for-each-ref", "refs/mlsgit/"]).is_empty());
    assert_eq!(git(&root, &["rev-parse", ":draft"]), oid);
    git(&root, &["update-index", "--force-remove", "link"]);
    mlsgit(&root, &["init", "--name", "Alice"]);
    assert_eq!(git(&root, &["show", "--textconv", ":draft"]), "staged");
}
