//! Adversarial malicious-Git-server E2E test suite.
//!
//! Directly mutates raw Git objects/trees/commits/refs on `bare.git` (simulating an active
//! malicious Git hosting server or rogue insider) and asserts fail-closed rejection across
//! `verify`, `smudge`, `gpg.program`, and `pre-push`.

use mlsgit_tcb::{archive::ArchivedMember, roster::{Change, Roster}};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use tempfile::TempDir;

const MLSGIT_BIN: &str = env!("CARGO_BIN_EXE_mlsgit");

fn user_home(dir: &Path) -> PathBuf {
    let name = dir.file_name().and_then(|s| s.to_str()).unwrap_or("user");
    dir.parent().unwrap_or(dir).join(format!(".mlsgit-home-{}", name))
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

fn git_stdin(dir: &Path, args: &[&str], stdin_bytes: &[u8]) -> String {
    let mut child = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin_bytes).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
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

fn setup_repo(tmp: &Path) -> (PathBuf, PathBuf) {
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
    git(&alice, &["commit", "-m", "init"]);
    git(&alice, &["push", "-u", "origin", "main"]);
    (bare, alice)
}

/// Craft a raw commit object in `repo` copying `orig_commit`'s headers/gpgsig onto a tampered `new_tree`.
fn forge_commit_with_stolen_gpgsig(repo: &Path, orig_commit: &str, new_tree: &str) -> String {
    let raw = git(repo, &["cat-file", "commit", orig_commit]);
    let old_tree = git(repo, &["rev-parse", &format!("{orig_commit}^{{tree}}")]);
    let forged = raw.replacen(&format!("tree {old_tree}"), &format!("tree {new_tree}"), 1);
    git_stdin(repo, &["hash-object", "-t", "commit", "-w", "--stdin"], forged.as_bytes())
}

#[test]
fn attack_blob_path_swap_and_silent_file_deletion() {
    let tmp = TempDir::new().unwrap();
    let (_bare, alice) = setup_repo(tmp.path());

    std::fs::write(alice.join("a.txt"), "secret A\n").unwrap();
    std::fs::write(alice.join("b.txt"), "secret B\n").unwrap();
    git(&alice, &["add", "a.txt", "b.txt"]);
    git(&alice, &["commit", "-m", "add a and b"]);
    let good_sha = git(&alice, &["rev-parse", "HEAD"]);
    mlsgit(&alice, &["verify"]);

    // 1. Malicious server swaps encrypted blobs between a.txt and b.txt (keeping Alice's gpgsig!).
    let a_oid = git(&alice, &["rev-parse", "HEAD:a.txt"]);
    let b_oid = git(&alice, &["rev-parse", "HEAD:b.txt"]);
    let tree_listing = git(&alice, &["ls-tree", "HEAD"]);
    let swapped_tree_spec: String = tree_listing
        .lines()
        .map(|line| {
            if line.ends_with("\ta.txt") {
                line.replace(&a_oid, &b_oid)
            } else if line.ends_with("\tb.txt") {
                line.replace(&b_oid, &a_oid)
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    let swapped_tree = git_stdin(&alice, &["mktree"], swapped_tree_spec.as_bytes());
    let swapped_commit = forge_commit_with_stolen_gpgsig(&alice, &good_sha, &swapped_tree);

    // `verify` MUST reject path-swapped tree (both ciphertext path AAD and Merkle root catch it).
    assert!(mlsgit_try(&alice, &["verify", &swapped_commit]).is_err());

    // Direct `filter process` smudge of b.txt's blob under path "a.txt" MUST ALSO fail closed.
    let b_blob = git(&alice, &["show", "HEAD:b.txt"]);
    let pkt = |s: &[u8]| -> Vec<u8> {
        let mut out = format!("{:04x}", s.len() + 4).into_bytes();
        out.extend_from_slice(s);
        out
    };
    let mut proto_in = Vec::new();
    proto_in.extend_from_slice(&pkt(b"git-filter-client\n"));
    proto_in.extend_from_slice(&pkt(b"version=2\n"));
    proto_in.extend_from_slice(b"0000");
    proto_in.extend_from_slice(&pkt(b"capability=smudge\n"));
    proto_in.extend_from_slice(b"0000");
    proto_in.extend_from_slice(&pkt(b"command=smudge\n"));
    proto_in.extend_from_slice(&pkt(b"pathname=a.txt\n"));
    proto_in.extend_from_slice(b"0000");
    proto_in.extend_from_slice(&pkt(b_blob.as_bytes()));
    proto_in.extend_from_slice(b"0000");
    let mut smudge_child = Command::new(MLSGIT_BIN)
        .args(["filter", "process"])
        .current_dir(&alice)
        .env("MLSGIT_BIN", MLSGIT_BIN)
        .env("MLSGIT_HOME", user_home(&alice))
        .env("MLSGIT_MOCK_KEYCHAIN_DIR", tmp.path().join(".mock-keychain"))
        .env("MLSGIT_SKIP_BIOMETRIC", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    smudge_child.stdin.take().unwrap().write_all(&proto_in).unwrap();
    let smudge_out = smudge_child.wait_with_output().unwrap();
    assert!(
        String::from_utf8_lossy(&smudge_out.stdout).contains("status=error"),
        "filter process smudge of b.txt under path a.txt must fail closed, got stdout: {}",
        String::from_utf8_lossy(&smudge_out.stdout)
    );

    // 2. Malicious server silently deletes b.txt from tree while keeping Alice's gpgsig.
    let deleted_tree_spec: String = tree_listing
        .lines()
        .filter(|line| !line.ends_with("\tb.txt"))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    let deleted_tree = git_stdin(&alice, &["mktree"], deleted_tree_spec.as_bytes());
    let deleted_commit = forge_commit_with_stolen_gpgsig(&alice, &good_sha, &deleted_tree);
    assert!(mlsgit_try(&alice, &["verify", &deleted_commit]).is_err());
}

#[test]
fn attack_delta_truncation_reordering_and_splicing() {
    let tmp = TempDir::new().unwrap();
    let (_bare, alice) = setup_repo(tmp.path());

    // Build a 2-delta chain on a.txt and a separate file b.txt.
    std::fs::write(alice.join("a.txt"), "v0\n").unwrap();
    std::fs::write(alice.join("b.txt"), "other0\n").unwrap();
    git(&alice, &["add", "a.txt", "b.txt"]);
    git(&alice, &["commit", "-m", "v0"]);

    std::fs::write(alice.join("a.txt"), "v0\nv1\n").unwrap();
    std::fs::write(alice.join("b.txt"), "other0\nother1\n").unwrap();
    git(&alice, &["add", "a.txt", "b.txt"]);
    git(&alice, &["commit", "-m", "v1"]);

    std::fs::write(alice.join("a.txt"), "v0\nv1\nv2\n").unwrap();
    git(&alice, &["add", "a.txt"]);
    git(&alice, &["commit", "-m", "v2"]);
    let good_sha = git(&alice, &["rev-parse", "HEAD"]);

    let sep = mlsgit_core::config::DELTA_SEPARATOR;
    let a_ct = git(&alice, &["show", "HEAD:a.txt"]);
    let b_ct = git(&alice, &["show", "HEAD:b.txt"]);
    let a_blocks: Vec<&str> = a_ct.split(sep).collect();
    let b_blocks: Vec<&str> = b_ct.split(sep).collect();
    assert_eq!(a_blocks.len(), 3);
    assert_eq!(b_blocks.len(), 2);

    std::env::set_var("MLSGIT_HOME", user_home(&alice));
    std::env::set_var("MLSGIT_MOCK_KEYCHAIN_DIR", tmp.path().join(".mock-keychain"));
    let paths = mlsgit_core::paths::MlsGitPaths::new(&alice);

    // 1. Reorder delta 1 and delta 2 -> `smudge` fails closed.
    let reordered = format!("{}{sep}{}{sep}{}", a_blocks[0], a_blocks[2], a_blocks[1]);
    assert!(mlsgit_core::filter::smudge("a.txt", reordered.as_bytes(), &paths).is_err());

    // 2. Splice delta 1 from b.txt onto a.txt's base -> `smudge` fails closed (path AAD).
    let spliced = format!("{}{sep}{}", a_blocks[0], b_blocks[1]);
    assert!(mlsgit_core::filter::smudge("a.txt", spliced.as_bytes(), &paths).is_err());

    // 3. Truncate a.txt back to base block only inside server commit -> `verify` catches via MerkleDAG!
    let trunc_oid = git_stdin(&alice, &["hash-object", "-w", "--stdin"], a_blocks[0].as_bytes());
    let old_a_oid = git(&alice, &["rev-parse", "HEAD:a.txt"]);
    let tree_listing = git(&alice, &["ls-tree", "HEAD"]);
    let trunc_tree_spec = tree_listing.replace(&old_a_oid, &trunc_oid) + "\n";
    let trunc_tree = git_stdin(&alice, &["mktree"], trunc_tree_spec.as_bytes());
    let trunc_commit = forge_commit_with_stolen_gpgsig(&alice, &good_sha, &trunc_tree);
    assert!(mlsgit_try(&alice, &["verify", &trunc_commit]).is_err());
}

#[test]
fn attack_gitattributes_tampering_and_epoch_archive_downgrade() {
    let tmp = TempDir::new().unwrap();
    let (_bare, alice) = setup_repo(tmp.path());

    let epoch0_ref_oid = git(&alice, &["rev-parse", "refs/mlsgit/epoch"]);
    mlsgit(&alice, &["update"]); // advances refs/mlsgit/epoch to epoch 1

    std::fs::write(alice.join("secret.txt"), "epoch 1 secret\n").unwrap();
    git(&alice, &["add", "secret.txt"]);
    git(&alice, &["commit", "-m", "epoch 1 file"]);
    let good_sha = git(&alice, &["rev-parse", "HEAD"]);
    mlsgit(&alice, &["verify"]);

    // 1. Malicious server tampers with `.gitattributes` (strips `* filter=mlsgit`) keeping Alice's gpgsig.
    let bad_attr_oid = git_stdin(&alice, &["hash-object", "-w", "--stdin"], b"* -filter\n");
    let old_attr_oid = git(&alice, &["rev-parse", "HEAD:.gitattributes"]);
    let tree_listing = git(&alice, &["ls-tree", "HEAD"]);
    let bad_attr_tree = git_stdin(
        &alice,
        &["mktree"],
        (tree_listing.replace(&old_attr_oid, &bad_attr_oid) + "\n").as_bytes(),
    );
    let bad_attr_commit = forge_commit_with_stolen_gpgsig(&alice, &good_sha, &bad_attr_tree);
    assert!(mlsgit_try(&alice, &["verify", &bad_attr_commit]).is_err());

    // 2. Rogue local agent deletes `.gitattributes`: `$GIT_DIR/info/attributes` STILL encrypts `oops.txt`
    //    (so no plaintext content is staged even if `.gitattributes` is deleted)!
    std::fs::remove_file(alice.join(".gitattributes")).unwrap();
    std::fs::write(alice.join("oops.txt"), "leaked secret").unwrap();
    git(&alice, &["add", "-A"]);
    let staged_ct = git(&alice, &["show", ":oops.txt"]);
    assert!(!staged_ct.contains("leaked secret"));
    // Verify Layer-3 SGitChar bucket padding: a 1-byte file and a 100-byte file produce identical ciphertext length!
    std::fs::write(alice.join("pad_a.txt"), "x").unwrap();
    std::fs::write(alice.join("pad_b.txt"), "y".repeat(100)).unwrap();
    git(&alice, &["add", "pad_a.txt", "pad_b.txt"]);
    assert_eq!(
        git(&alice, &["show", ":pad_a.txt"]).len(),
        git(&alice, &["show", ":pad_b.txt"]).len(),
        "Layer-3 SGitChar blocks must be bucket-padded (>=256B power-of-two)"
    );
    git(&alice, &["reset", "--hard", "HEAD"]);
    let _ = std::fs::remove_file(alice.join("oops.txt"));
    let _ = std::fs::remove_file(alice.join("pad_a.txt"));
    let _ = std::fs::remove_file(alice.join("pad_b.txt"));

    // 3. Malicious server downgrades `refs/mlsgit/epoch` from epoch 1 back to epoch 0!
    git(
        &alice,
        &["update-ref", "refs/mlsgit/epoch", &epoch0_ref_oid],
    );
    git(
        &alice,
        &["update-ref", "refs/mlsgit/observed-epoch", &epoch0_ref_oid],
    );
    assert!(mlsgit_try(&alice, &["verify"]).is_err());
}

#[test]
fn attack_crafted_commit_headers_and_message_tampering() {
    let tmp = TempDir::new().unwrap();
    let (_bare, alice) = setup_repo(tmp.path());

    std::fs::write(alice.join("data.txt"), "hello\n").unwrap();
    git(&alice, &["add", "data.txt"]);
    git(&alice, &["commit", "-m", "authentic message"]);
    let raw = git(&alice, &["cat-file", "commit", "HEAD"]);

    // 1. Modify commit message while keeping Alice's valid gpgsig -> MUST fail (commit hash bound in seal).
    let tampered_msg = raw.replace("authentic message", "tampered message");
    let tampered_sha = git_stdin(
        &alice,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        tampered_msg.as_bytes(),
    );
    assert!(mlsgit_try(&alice, &["verify", &tampered_sha]).is_err());

    // 2. Duplicate `gpgsig` header injection -> `parse_git_commit` MUST reject!
    let (headers, body) = raw.split_once("\n\n").unwrap();
    let dup_gpgsig = format!(
        "{headers}\ngpgsig -----BEGIN PGP SIGNATURE-----\n -----END PGP SIGNATURE-----\n\n{body}"
    );
    let dup_sha = git_stdin(
        &alice,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        dup_gpgsig.as_bytes(),
    );
    assert!(mlsgit_try(&alice, &["verify", &dup_sha]).is_err());

    // 3. Commit with a fake `gpgsig` pasted into the commit body (and NO real header) -> MUST fail.
    let stripped: String = headers
        .lines()
        .filter(|l| !l.starts_with("gpgsig ") && !l.starts_with(' '))
        .collect::<Vec<_>>()
        .join("\n");
    let body_spoof = format!(
        "{stripped}\n\nfake body\ngpgsig -----BEGIN PGP SIGNATURE-----\n -----END PGP SIGNATURE-----\n"
    );
    let spoof_sha = git_stdin(
        &alice,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        body_spoof.as_bytes(),
    );
    assert!(mlsgit_try(&alice, &["verify", &spoof_sha]).is_err());
}

#[test]
fn attack_symlink_and_welcome_branch_smuggling() {
    let tmp = TempDir::new().unwrap();
    let (bare, alice) = setup_repo(tmp.path());

    // 1. Symlink injection (mode 120000) MUST be blocked at commit time AND rejected by verify.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("/etc/passwd", alice.join("evil_link")).unwrap();
        git(&alice, &["add", "evil_link"]);
        let res = git_try(&alice, &["commit", "--no-verify", "-m", "add symlink"]);
        assert!(res.is_err(), "symlinks must be rejected by gpg.program");

        // Even if forced locally with --no-gpg-sign, `verify` and `pre-push` MUST block it!
        git(&alice, &["commit", "--no-verify", "--no-gpg-sign", "-m", "forced symlink"]);
        assert!(mlsgit_try(&alice, &["verify"]).is_err());
        assert!(git_try(&alice, &["push", "origin", "main"]).is_err());
        git(&alice, &["reset", "--hard", "HEAD~1"]);
    }

    // 2. `welcome/*` branch smuggling: trying to push a plaintext file on a `welcome/*` branch
    //    MUST be blocked by `pre-push`!
    let bob = tmp.path().join("bob");
    git(tmp.path(), &["clone", &bare.to_string_lossy(), "bob"]);
    git(&bob, &["config", "user.name", "Bob"]);
    git(&bob, &["config", "user.email", "bob@test.local"]);
    mlsgit(&bob, &["join", "--name", "bob"]);
    let bob_id = {
        let gid = mlsgit_core::config::RepoConfig::read(&bob.join(".mlsgit/config.toml"))
            .unwrap()
            .group_id_bytes()
            .unwrap();
        let p = user_home(&bob)
            .join("groups")
            .join(mlsgit_tcb::aead::hex_encode(&gid))
            .join("identity.toml");
        let s = std::fs::read_to_string(p).unwrap();
        toml::from_str::<toml::Value>(&s).unwrap()["member_id"]
            .as_str()
            .unwrap()
            .to_string()
    };
    git(&bob, &["push", "-u", "origin", &format!("welcome/{bob_id}")]);
    mlsgit(&alice, &["welcome", &bob_id]);
    mlsgit(&bob, &["join"]);

    // Now Bob (with hooks installed) creates a fake `welcome/smuggle` branch and tries to push plaintext.
    git(&bob, &["checkout", "-b", "welcome/smuggle"]);
    std::fs::write(bob.join("smuggled.txt"), "plaintext on welcome branch\n").unwrap();
    git(&bob, &["-c", "filter.mlsgit.required=false", "-c", "filter.mlsgit.process=", "-c", "filter.mlsgit.clean=cat", "add", "smuggled.txt"]);
    git(&bob, &["commit", "--no-verify", "--no-gpg-sign", "-m", "smuggle"]);
    assert!(
        git_try(&bob, &["push", "origin", "welcome/smuggle"]).is_err(),
        "pre-push must reject non-pending/welcome files on welcome/* branches"
    );
}

#[test]
fn attack_removed_member_forged_commit_rejected_by_roster() {
    let tmp = TempDir::new().unwrap();
    let (bare, alice) = setup_repo(tmp.path());

    // Onboard Bob.
    let bob = tmp.path().join("bob");
    git(tmp.path(), &["clone", &bare.to_string_lossy(), "bob"]);
    git(&bob, &["config", "user.name", "Bob"]);
    git(&bob, &["config", "user.email", "bob@test.local"]);
    mlsgit(&bob, &["join", "--name", "bob"]);
    let bob_id = {
        let gid = mlsgit_core::config::RepoConfig::read(&bob.join(".mlsgit/config.toml"))
            .unwrap()
            .group_id_bytes()
            .unwrap();
        let p = user_home(&bob)
            .join("groups")
            .join(mlsgit_tcb::aead::hex_encode(&gid))
            .join("identity.toml");
        let s = std::fs::read_to_string(p).unwrap();
        toml::from_str::<toml::Value>(&s).unwrap()["member_id"]
            .as_str()
            .unwrap()
            .to_string()
    };
    git(&bob, &["push", "-u", "origin", &format!("welcome/{bob_id}")]);
    mlsgit(&alice, &["welcome", &bob_id]);
    mlsgit(&bob, &["join"]);

    // Alice removes Bob (advancing to epoch 2).
    mlsgit(&alice, &["remove", &bob_id]);

    // Bob (still locally at epoch 1) creates a validly-signed commit on a rogue branch and pushes it
    // directly to bare.git (simulating a colluding server accepting a revoked member's branch).
    git(&bob, &["checkout", "-b", "rogue-bob"]);
    std::fs::write(bob.join("from_evicted_bob.txt"), "rogue payload\n").unwrap();
    git(&bob, &["add", "from_evicted_bob.txt"]);
    git(&bob, &["commit", "-m", "commit by evicted bob"]);
    // Malicious evicted Bob bypasses his own local pre-push hook (which now catches stale epochs!).
    // Bypass local client transport helper by pushing directly to the bare repo path (simulating a rogue client).
    git(&bob, &["push", "--no-verify", &bare.to_string_lossy(), "rogue-bob"]);

    // Alice fetches rogue-bob directly from bare URL (bypassing remote helper to test `verify` directly)
    // and runs `mlsgit verify FETCH_HEAD` -> MUST REJECT (Bob not in roster!).
    git(&alice, &["fetch", &bare.to_string_lossy(), "rogue-bob"]);
    let err = mlsgit_try(&alice, &["verify", "FETCH_HEAD"]).unwrap_err();
    assert!(
        err.contains("publication") || err.contains("not an active member in the MLS roster"),
        "expected roster/publication rejection for evicted Bob, got: {}",
        err
    );
}

#[test]
fn stateless_server_audit_catches_unjoined_clone_plaintext_push() {
    let tmp = TempDir::new().unwrap();
    let (bare, alice) = setup_repo(tmp.path());

    std::fs::write(alice.join("ok.txt"), "encrypted fine\n").unwrap();
    git(&alice, &["add", "ok.txt"]);
    git(&alice, &["commit", "-m", "encrypted commit"]);
    git(&alice, &["push", "origin", "main"]);

    // Stateless `mlsgit audit` directly on bare.git (zero private keys!) passes on legit history.
    let audit_ok = mlsgit(&bare, &["audit", "main"]);
    assert!(audit_ok.contains("Audit OK"));

    // Unjoined fresh clone (no local hooks/filters!) pushes a brand-new plaintext file to bare.git.
    let unjoined = tmp.path().join("unjoined_agent");
    git(tmp.path(), &["clone", &bare.to_string_lossy(), "unjoined_agent"]);
    git(&unjoined, &["config", "user.name", "CluelessAgent"]);
    git(&unjoined, &["config", "user.email", "agent@test.local"]);
    std::fs::write(unjoined.join("plain.txt"), "UNENCRYPTED_SECRET=123\n").unwrap();
    git(&unjoined, &["add", "plain.txt"]);
    git(&unjoined, &["commit", "-m", "unjoined plaintext commit"]);
    git(&unjoined, &["push", "origin", "main"]);

    // Server/CI stateless `mlsgit audit` on bare.git MUST reject the unjoined plaintext commit!
    let audit_err = mlsgit_try(&bare, &["audit", "main"]).unwrap_err();
    assert!(
        audit_err.contains("audit failed"),
        "stateless server audit must reject unjoined plaintext push, got: {}",
        audit_err
    );
}

fn read_member_id(dir: &Path) -> String {
    let gid = mlsgit_core::config::RepoConfig::read(&dir.join(".mlsgit/config.toml"))
        .unwrap()
        .group_id_bytes()
        .unwrap();
    let id_path = user_home(dir)
        .join("groups")
        .join(mlsgit_tcb::aead::hex_encode(&gid))
        .join("identity.toml");
    mlsgit_core::config::LocalIdentity::read(&id_path).unwrap().member_id
}

#[test]
fn attack_audit_breaks_1_1_through_1_4_and_section2_airlocks() {
    let tmp = TempDir::new().unwrap();
    let (bare, alice) = setup_repo(tmp.path());

    // Onboard Bob (epoch 1) — save Bob's raw KeyPackage bytes before welcome branch deletion (for Break 1.2).
    let bob = tmp.path().join("bob");
    git(tmp.path(), &["clone", &bare.to_string_lossy(), "bob"]);
    git(&bob, &["config", "user.name", "Bob"]);
    git(&bob, &["config", "user.email", "bob@test.local"]);
    mlsgit(&bob, &["join", "--name", "bob"]);
    let bob_id = read_member_id(&bob);
    let bob_kp_bytes = std::fs::read(bob.join(format!(".mlsgit/pending/{bob_id}.kp"))).unwrap();
    let bob_kp_fp = mlsgit_tcb::aead::short_fingerprint(&bob_kp_bytes);
    git(&bob, &["push", "-u", "origin", &format!("welcome/{bob_id}")]);

    // --- Break 1.3: review -> welcome TOCTOU KeyPackage substitution blocked by `--expect-fp` ---
    let bad_fp_err = mlsgit_try(&alice, &["welcome", &bob_id, "--expect-fp", "0000:0000:0000:0000:0000:0000:0000:0000"])
        .unwrap_err();
    assert!(bad_fp_err.contains("fingerprint mismatch"), "got: {bad_fp_err}");

    // Legit welcome with exact `--expect-fp` succeeds (epoch 1).
    mlsgit(&alice, &["welcome", &bob_id, "--expect-fp", &bob_kp_fp]);
    mlsgit(&bob, &["join"]);
    let bob_id_toml = mlsgit_core::config::LocalIdentity::read(
        &user_home(&bob)
            .join("groups")
            .join(mlsgit_tcb::aead::hex_encode(
                &mlsgit_core::config::RepoConfig::read(&bob.join(".mlsgit/config.toml"))
                    .unwrap()
                    .group_id_bytes()
                    .unwrap(),
            ))
            .join("identity.toml"),
    )
    .unwrap();
    let bob_sig_fp = mlsgit_tcb::aead::short_fingerprint(&bob_id_toml.public_key_bytes().unwrap());

    // --- Break 1.2: RFC 9420 KeyPackage replay into rogue group blocked by `welcome_sender` check ---
    {
        let carol = tmp.path().join("carol");
        git(tmp.path(), &["clone", &bare.to_string_lossy(), "carol"]);
        git(&carol, &["config", "user.name", "Carol"]);
        git(&carol, &["config", "user.email", "carol@test.local"]);
        mlsgit(&carol, &["join", "--name", "carol"]);
        let carol_id = read_member_id(&carol);
        let carol_kp_bytes = std::fs::read(carol.join(format!(".mlsgit/pending/{carol_id}.kp"))).unwrap();

        // Mallory creates a rogue group with the SAME group_id, replays Bob's public KeyPackage,
        // adds Carol, and publishes the rogue chain on Carol's `refs/mlsgit/epoch`!
        let cfg = mlsgit_core::config::RepoConfig::read(&alice.join(".mlsgit/config.toml")).unwrap();
        let gid = cfg.group_id_bytes().unwrap();
        let mal_db = tmp.path().join("mallory.sqlite");
        let mal_key = zeroize::Zeroizing::new(mlsgit_tcb::aead::random_bytes::<32>());
        let mal_lock = mlsgit_core::paths::SyncLock::exclusive(&mal_db.with_extension("lock")).unwrap();
        let mal_p = mlsgit_core::mls::SqliteProvider::open_locked(&mal_db, &mal_key, &mal_lock).unwrap();
        let mal_keys = mlsgit_core::mls::generate_signing_keys(&mal_p).unwrap();
        let mal_id = "mallory0000000000000000000000000".to_string();
        let mal_cred = mlsgit_core::mls::MemberCredential {
            member_id: mal_id.clone(),
            name: "mallory".into(),
        };
        let mut rogue = mlsgit_core::mls::create_group(&mal_p, &mal_keys, &gid, &mal_cred).unwrap();
        let auth0 = mlsgit_core::mls::tree_hash(&rogue);
        let sec0 = mlsgit_core::mls::export_epoch_secret(&mal_p, &rogue).unwrap();
        let member = mlsgit_core::mls::roster(&rogue).unwrap().into_iter().find(|m| m.member_id == mal_id).unwrap();
        let r0 = Roster::next(None, &mal_id, Change::Put(vec![ArchivedMember {
            member_id: member.member_id, name: member.name, signature_key: member.signature_key,
        }])).unwrap();
        let sc0 = mlsgit_tcb::archive::compute_secret_commitment(&sec0, &gid, 0);
        let mut m0 = mlsgit_tcb::archive::EpochMeta {
            v: 1,
            group_id: cfg.group_id.clone(),
            epoch: 0,
            prev_meta_hash: vec![],
            prev_epoch_authenticator: vec![],
            epoch_authenticator: auth0.clone(),
            secret_commitment: sc0,
            author_id: mal_id.clone(),
            roster: r0,
            sig: vec![],
        };
        m0.sig = mlsgit_core::mls::sign_bytes(&mal_keys, &m0.signing_payload_for_blobs(&gid, &[], &[], &[])).unwrap();
        let m0_hash = mlsgit_tcb::archive::hash_meta_bytes(&serde_json::to_vec(&m0).unwrap());
        let c0 = mlsgit_core::epoch_log::write_epoch_commit(&carol, None, &m0, None, None, None).unwrap();

        git(&carol, &["update-ref", "refs/mlsgit/epoch", &c0]);
        let (replayed_bob_kp, _) = mlsgit_core::mls::parse_key_package(&mal_p, &bob_kp_bytes).unwrap();
        let (cm1, w1, _) = mlsgit_core::mls::add_checked(&mal_p, &mut rogue, &mal_keys, &[replayed_bob_kp]).unwrap();
        let auth1 = mlsgit_core::mls::tree_hash(&rogue);
        let sec1 = mlsgit_core::mls::export_epoch_secret(&mal_p, &rogue).unwrap();
        let sc1 = mlsgit_tcb::archive::compute_secret_commitment(&sec1, &gid, 1);
        let pk1 = mlsgit_tcb::archive::wrap_prev_epoch_secret(&gid, 1, &auth0, &sec1, &sec0).unwrap();
        let member = mlsgit_core::mls::roster(&rogue).unwrap().into_iter().find(|m| m.member_id == bob_id).unwrap();
        let r1 = Roster::next(Some(&m0.roster), &mal_id, Change::Put(vec![ArchivedMember {
            member_id: member.member_id, name: member.name, signature_key: member.signature_key,
        }])).unwrap();
        let mut m1 = mlsgit_tcb::archive::EpochMeta {
            v: 1,
            group_id: cfg.group_id.clone(),
            epoch: 1,
            prev_meta_hash: m0_hash,
            prev_epoch_authenticator: auth0,
            epoch_authenticator: auth1.clone(),
            secret_commitment: sc1,
            author_id: mal_id.clone(),
            roster: r1,
            sig: vec![],
        };
        m1.sig = mlsgit_core::mls::sign_bytes(&mal_keys, &m1.signing_payload_for_blobs(&gid, &cm1, &w1, &pk1)).unwrap();
        let m1_hash = mlsgit_tcb::archive::hash_meta_bytes(&serde_json::to_vec(&m1).unwrap());
        let c1 = mlsgit_core::epoch_log::write_epoch_commit(&carol, Some(&c0), &m1, Some(&cm1), Some(&w1), Some(&pk1)).unwrap();

        let (carol_kp, _) = mlsgit_core::mls::parse_key_package(&mal_p, &carol_kp_bytes).unwrap();
        let (cm2, rogue_welcome, _) = mlsgit_core::mls::add_checked(&mal_p, &mut rogue, &mal_keys, &[carol_kp]).unwrap();
        let auth2 = mlsgit_core::mls::tree_hash(&rogue);
        let sec2 = mlsgit_core::mls::export_epoch_secret(&mal_p, &rogue).unwrap();
        let sc2 = mlsgit_tcb::archive::compute_secret_commitment(&sec2, &gid, 2);
        let pk2 = mlsgit_tcb::archive::wrap_prev_epoch_secret(&gid, 2, &auth1, &sec2, &sec1).unwrap();
        let member = mlsgit_core::mls::roster(&rogue).unwrap().into_iter().find(|m| m.member_id == carol_id).unwrap();
        let r2 = Roster::next(Some(&m1.roster), &mal_id, Change::Put(vec![ArchivedMember {
            member_id: member.member_id, name: member.name, signature_key: member.signature_key,
        }])).unwrap();
        let mut m2 = mlsgit_tcb::archive::EpochMeta {
            v: 1,
            group_id: cfg.group_id.clone(),
            epoch: 2,
            prev_meta_hash: m1_hash,
            prev_epoch_authenticator: auth1,
            epoch_authenticator: auth2,
            secret_commitment: sc2,
            author_id: mal_id,
            roster: r2,
            sig: vec![],
        };
        m2.sig = mlsgit_core::mls::sign_bytes(&mal_keys, &m2.signing_payload_for_blobs(&gid, &cm2, &rogue_welcome, &pk2)).unwrap();
        let _c2 = mlsgit_core::epoch_log::write_epoch_commit(&carol, Some(&c1), &m2, Some(&cm2), Some(&rogue_welcome), Some(&pk2)).unwrap();
        // Remove origin on Carol so join reads the attacker's local spoofed `refs/mlsgit/epoch`.
        git(&carol, &["remote", "remove", "origin"]);

        // First: pinned `genesis_oid` in `.mlsgit/config.toml` rejects Mallory's fabricated C'_0 chain!
        let gen_err = mlsgit_try(&carol, &["join", "--expect-member-fp", &bob_sig_fp]).unwrap_err();
        assert!(gen_err.contains("genesis mismatch"), "expected genesis_oid rejection, got: {gen_err}");

        // Second: even if Mallory also forged `.mlsgit/config.toml`'s genesis_oid to match C'_0,
        // Carol's `--expect-member-fp` pins the Welcome `welcome_sender` and STILL rejects Mallory!
        let mut spoofed_cfg = cfg;
        spoofed_cfg.genesis_oid = c0;
        spoofed_cfg.write(&carol.join(".mlsgit/config.toml")).unwrap();
        git(&carol, &["add", ".mlsgit/config.toml"]);
        git(&carol, &["commit", "--no-verify", "--no-gpg-sign", "-m", "rogue host config"]);
        let err = mlsgit_try(&carol, &["join", "--expect-member-fp", &bob_sig_fp]).unwrap_err();
        assert!(err.contains("GroupInfo was signed by"), "expected welcome_sender rejection, got: {err}");
    }

    // --- Break 1.1 (Regression 1): Removed Bob cannot forge a fast-forward child on `main` right after `remove` ---
    // Note: Alice makes ZERO epoch-2 commits on `main` after `mlsgit remove bob`! `main` stays on C1 (epoch 1).
    // Signed `main publication = Some(C1)` on `refs/mlsgit/epoch` C_2 MUST still reject Bob's fast-forward `C_evil`!
    mlsgit(&alice, &["remove", &bob_id]); // epoch 2 on refs/mlsgit/epoch with main publication = C1
    let c2_sha = git(&alice, &["rev-parse", "HEAD"]);
    let c2_tree_spec = git(&alice, &["ls-tree", "HEAD"]);

    // Bob creates a valid epoch-1 encrypted blob on his stale epoch-1 checkout, then colludes with
    // the server to attach it as a fast-forward child of C2 (keeping C2's epoch-2 `.mlsgit/`!).
    std::fs::write(bob.join("evil.txt"), "injected by removed bob\n").unwrap();
    git(&bob, &["add", "evil.txt"]);
    git(&bob, &["commit", "-m", "bob ep1"]);
    let evil_blob_oid = git(&bob, &["rev-parse", "HEAD:evil.txt"]);
    let bob_evil_blob = run_cmd(&bob, "git", &["cat-file", "blob", &evil_blob_oid]).stdout;
    let imported_oid = git_stdin(&alice, &["hash-object", "-w", "--stdin"], &bob_evil_blob);
    let evil_tree_spec = format!("{c2_tree_spec}\n100644 blob {imported_oid}\tevil.txt\n");
    let evil_tree = git_stdin(&alice, &["mktree"], evil_tree_spec.as_bytes());
    // Bob genuinely signs a fast-forward child commit with parent = C2, tree = evil_tree (epoch 2 .mlsgit/),
    // claiming seal.epoch = 1 with Bob's real Ed25519 key (reproducing Audit Break 1.1 verbatim!).
    let bob_gid = mlsgit_core::config::RepoConfig::read(&bob.join(".mlsgit/config.toml"))
        .unwrap()
        .group_id_bytes()
        .unwrap();
    let bob_state = user_home(&bob)
        .join("groups")
        .join(mlsgit_tcb::aead::hex_encode(&bob_gid));
    let bob_id_rec = mlsgit_core::config::LocalIdentity::read(&bob_state.join("identity.toml")).unwrap();
    let bob_kc_hex = std::fs::read_to_string(
        tmp.path().join(".mock-keychain").join(&bob_id_rec.keychain_account),
    )
    .unwrap();
    let bob_sk = mlsgit_core::keychain::parse_key_hex(bob_kc_hex.trim()).unwrap();
    let bob_lock = mlsgit_core::paths::SyncLock::exclusive(&bob_state.join("sync.lock")).unwrap();
    let bob_provider = mlsgit_core::mls::SqliteProvider::open_locked(&bob_state.join("mls.sqlite"), &bob_sk, &bob_lock).unwrap();
    let bob_keys = mlsgit_core::mls::load_signing_keys(
        &bob_provider,
        &bob_id_rec.public_key_bytes().unwrap(),
    )
    .unwrap();
    let unsigned_c_evil = format!(
        "tree {evil_tree}\nparent {c2_sha}\nauthor Bob <bob@test.local> 1700000000 +0000\ncommitter Bob <bob@test.local> 1700000000 +0000\n\nevil ff child\n"
    );
    let sig = mlsgit_core::mls::sign_bytes(
        &bob_keys,
        &mlsgit_tcb::seal::seal_payload_v3(
            mlsgit_core::config::PROTOCOL_VERSION,
            &bob_gid,
            1,
            &bob_id,
            &[c2_sha.clone()],
            1,
            &"00".repeat(32),
            unsigned_c_evil.as_bytes(),
        ),
    )
    .unwrap();
    let armor = mlsgit_tcb::seal::CommitSeal {
        v: mlsgit_core::config::PROTOCOL_VERSION,
        group_id: bob_id_rec.group_id.clone(),
        epoch: 1,
        author_id: bob_id.clone(),
        parents: vec![c2_sha.clone()],
        file_count: 1,
        root_hash: "00".repeat(32),
        sig: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &sig),
    }
    .to_pgp_armor()
    .unwrap();
    let mut gpg_header = String::from("gpgsig ");
    for (idx, line) in armor.lines().enumerate() {
        if idx > 0 {
            gpg_header.push_str("\n ");
        }
        gpg_header.push_str(line);
    }
    let forged_commit = format!(
        "tree {evil_tree}\nparent {c2_sha}\nauthor Bob <bob@test.local> 1700000000 +0000\ncommitter Bob <bob@test.local> 1700000000 +0000\n{gpg_header}\n\nevil ff child\n"
    );
    let c_evil = git_stdin(&alice, &["hash-object", "-t", "commit", "-w", "--stdin"], forged_commit.as_bytes());
    git(&alice, &["update-ref", "refs/remotes/origin/main", &c_evil]);

    // Regression 1: `verify origin/main`, `verify HEAD` after fast-forward pull, AND stateless `audit HEAD`
    // MUST ALL reject removed Bob's fast-forward `C_evil` (even with ZERO epoch-2 commits on `main`!).
    let err = mlsgit_try(&alice, &["verify", "origin/main"]).unwrap_err();
    assert!(
        err.contains("publication"),
        "expected Regression 1 main publication rejection, got: {err}"
    );
    git(&alice, &["update-ref", "refs/heads/main", &c_evil]);
    let head_err = mlsgit_try(&alice, &["verify", "HEAD"]).unwrap_err();
    assert!(
        head_err.contains("publication"),
        "HEAD verify must reject C_evil, got: {head_err}"
    );
    let audit_err = mlsgit_try(&alice, &["audit", "HEAD"]).unwrap_err();
    assert!(
        audit_err.contains("publication"),
        "stateless audit must reject C_evil, got: {audit_err}"
    );
    // Restore Alice's main back to published C1: both `verify HEAD` and `audit HEAD` pass!
    git(&alice, &["update-ref", "refs/heads/main", &c2_sha]);
    mlsgit(&alice, &["verify", "HEAD"]);
    mlsgit(&alice, &["audit", "HEAD"]);

    // Regression 2: non-fast-forward rewritten `refs/mlsgit/observed-epoch` MUST be rejected!
    let orig_ep = git(&alice, &["rev-parse", "refs/mlsgit/epoch"]);
    let orig_tree = git(&alice, &["rev-parse", "refs/mlsgit/epoch^{tree}"]);
    let forked_ep = git(
        &alice,
        &[
            "-c",
            "commit.gpgsign=false",
            "commit-tree",
            &orig_tree,
            "-m",
            "forged rewrite",
        ],
    );
    git(
        &alice,
        &["update-ref", "refs/mlsgit/observed-epoch", &forked_ep],
    );
    let rw_err = mlsgit_try(&alice, &["verify", "HEAD"]).unwrap_err();
    assert!(
        rw_err.contains("history rewrite detected")
            || rw_err.contains("genesis mismatch")
            || rw_err.contains("non-canonical or malleable commit object on refs/mlsgit/epoch"),
        "expected Regression 2 history-rewrite rejection, got: {rw_err}"
    );
    assert_eq!(git(&alice, &["rev-parse", "refs/mlsgit/epoch"]), orig_ep);
    git(
        &alice,
        &["update-ref", "refs/mlsgit/observed-epoch", &orig_ep],
    );

    // --- Section 2.4 airlock bypasses ---
    // 1. Plaintext smuggling inside `.mlsgit/secrets.txt` MUST be blocked by strict whitelist!
    std::fs::write(alice.join(".mlsgit/secrets.txt"), "LEAKED_INSIDE_DOT_MLSGIT=1\n").unwrap();
    git(&alice, &["add", ".mlsgit/secrets.txt"]);
    assert!(git_try(&alice, &["commit", "-m", "smuggle under .mlsgit"]).is_err());
    git(&alice, &["reset", "--hard", "HEAD"]);
    let _ = std::fs::remove_file(alice.join(".mlsgit/secrets.txt"));

    // 2. Cross-branch SGitChar delta splicing MUST fail closed on delta hash chain!
    let sec = vec![0x42u8; 32];
    let gid = b"0123456789abcdef";
    let base_a = mlsgit_tcb::delta::encrypt_full(b"branch A\n", &sec, gid, "f.txt", 0).unwrap();
    let base_b = mlsgit_tcb::delta::encrypt_full(b"branch B\n", &sec, gid, "f.txt", 0).unwrap();
    let chain_a = mlsgit_tcb::delta::encrypt_delta("branch A\n", "branch A!\n", &base_a, &sec, gid, "f.txt", 0, 1).unwrap();
    let delta_a = chain_a.split(mlsgit_core::config::DELTA_SEPARATOR).nth(1).unwrap();
    let spliced = format!("{}{}{}", base_b, mlsgit_core::config::DELTA_SEPARATOR, delta_a);
    let splice_err = mlsgit_tcb::delta::decrypt_chain(spliced.as_bytes(), &|_| Ok(sec.clone()), gid, "f.txt")
        .unwrap_err()
        .to_string();
    assert!(splice_err.contains("hash link mismatch"), "expected delta splice rejection, got: {splice_err}");

    // --- Break 1.4: Immutable `prev_key.enc` backward ladder binds `prev_epoch_authenticator` in AAD ---
    let wrapped = mlsgit_tcb::archive::wrap_prev_epoch_secret(gid, 1, &[0x11; 32], &[0x22; 32], &[0x01; 32]).unwrap();
    assert_eq!(
        mlsgit_tcb::archive::unwrap_prev_epoch_secret(&wrapped, gid, 1, &[0x11; 32], &[0x22; 32]).unwrap(),
        vec![0x01; 32]
    );
    // Swapping prev_epoch_authenticator (rewriting epoch-0 roster/history) MUST fail AEAD decryption!
    assert!(
        mlsgit_tcb::archive::unwrap_prev_epoch_secret(&wrapped, gid, 1, &[0xFF; 32], &[0x22; 32]).is_err()
    );
}

#[test]
fn attack_poisoned_prev_key_preserves_live_and_existing_member_history() {
    let tmp = TempDir::new().unwrap();
    let (bare, alice) = setup_repo(tmp.path());

    // Epoch 0 file by Alice.
    std::fs::write(alice.join("ep0.txt"), "epoch 0 history\n").unwrap();
    git(&alice, &["add", "ep0.txt"]);
    git(&alice, &["commit", "-m", "ep0"]);
    git(&alice, &["push", "origin", "main"]);

    // Bob joins at epoch 1 and adds an epoch-1 file.
    let bob = tmp.path().join("bob");
    git(tmp.path(), &["clone", &bare.to_string_lossy(), "bob"]);
    git(&bob, &["config", "user.name", "Bob"]);
    git(&bob, &["config", "user.email", "bob@test.local"]);
    mlsgit(&bob, &["join", "--name", "bob"]);
    let bob_id = read_member_id(&bob);
    git(&bob, &["push", "-u", "origin", &format!("welcome/{bob_id}")]);
    mlsgit(&alice, &["welcome", &bob_id]);
    mlsgit(&bob, &["join"]);
    std::fs::write(bob.join("ep1.txt"), "epoch 1 history\n").unwrap();
    git(&bob, &["add", "ep1.txt"]);
    git(&bob, &["commit", "-m", "ep1"]);
    git(&bob, &["push", "origin", "main"]);

    // Bob performs an honest epoch-2 PCS update and commits `ep2.txt` (Alice stays at epoch 1!).
    mlsgit(&bob, &["update"]);
    std::fs::write(bob.join("ep2.txt"), "epoch 2 intermediate history\n").unwrap();
    git(&bob, &["add", "ep2.txt"]);
    git(&bob, &["commit", "-m", "ep2"]);
    git(&bob, &["push", "origin", "main"]);

    // Rogue insider Bob now publishes a valid OpenMLS self_update at epoch 3 with POISONED garbage `prev_key.enc`!
    // Alice will catch up across 2 epochs (1 -> 2 -> 3) in a single sync; per-step journal persistence MUST save epoch 2!
    let cfg = mlsgit_core::config::RepoConfig::read(&bob.join(".mlsgit/config.toml")).unwrap();
    let gid = cfg.group_id_bytes().unwrap();
    let bob_state = user_home(&bob).join("groups").join(mlsgit_tcb::aead::hex_encode(&gid));
    let bob_id_rec = mlsgit_core::config::LocalIdentity::read(&bob_state.join("identity.toml")).unwrap();
    let bob_kc_hex = std::fs::read_to_string(
        tmp.path().join(".mock-keychain").join(&bob_id_rec.keychain_account),
    )
    .unwrap();
    let bob_sk = mlsgit_core::keychain::parse_key_hex(bob_kc_hex.trim()).unwrap();
    let bob_lock = mlsgit_core::paths::SyncLock::exclusive(&bob_state.join("sync.lock")).unwrap();
    let bob_p = mlsgit_core::mls::SqliteProvider::open_locked(&bob_state.join("mls.sqlite"), &bob_sk, &bob_lock).unwrap();
    let mut bob_g = mlsgit_core::mls::load_group(&bob_p, &gid).unwrap();
    let bob_keys = mlsgit_core::mls::load_signing_keys(
        &bob_p,
        &bob_id_rec.public_key_bytes().unwrap(),
    )
    .unwrap();
    let parent_oid = git(&bob, &["rev-parse", "refs/mlsgit/epoch"]);
    let prev_auth = mlsgit_core::mls::tree_hash(&bob_g);
    let bob_cred = mlsgit_core::mls::MemberCredential {
        member_id: bob_id.clone(),
        name: "bob".to_string(),
    };
    let (cm2, new_ep2, new_pk2) =
        mlsgit_core::mls::self_update_with_new_signer(&bob_p, &mut bob_g, &bob_keys, &bob_cred).unwrap();
    let bob_keys2 = mlsgit_core::mls::load_signing_keys(&bob_p, &new_pk2).unwrap();
    assert_eq!(new_ep2, 3);
    let new_sec2 = mlsgit_core::mls::export_epoch_secret(&bob_p, &bob_g).unwrap();
    let new_auth2 = mlsgit_core::mls::tree_hash(&bob_g);
    let chain = mlsgit_core::epoch_log::verify_epoch_chain(&bob, &parent_oid, &gid, None).unwrap();
    let roster2 = Roster::next(Some(&chain.last().unwrap().1.roster), &bob_id, Change::Put(vec![ArchivedMember {
        member_id: bob_id.clone(), name: bob_cred.name, signature_key: new_pk2,
    }])).unwrap();
    // Wrap WRONG 32-byte secret [0xDE; 32] instead of real epoch_secret[1]!
    let poisoned_pk2 = mlsgit_tcb::archive::wrap_prev_epoch_secret(
        &gid, new_ep2, &prev_auth, &new_sec2, &[0xDE; 32],
    )
    .unwrap();
    mlsgit_core::epoch_log::build_and_write_epoch_commit(
        &bob,
        Some(&parent_oid),
        &gid,
        new_ep2,
        &prev_auth,
        &new_auth2,
        &new_sec2,
        &bob_id,
        &bob_keys,
        roster2,
        Some(&cm2),
        None,
        Some(&poisoned_pk2),
    )
    .unwrap();
    let _ = bob_keys2;
    let log_parent = git(&bob, &["rev-parse", "refs/mlsgit/publications"]);
    let bad_epoch = git(&bob, &["rev-parse", "refs/mlsgit/epoch"]);
    let log = mlsgit_core::ops::publication::prepare_epoch(
        &bob,
        &cfg.group_id,
        &bob_id,
        &bob_keys,
        &parent_oid,
        &bad_epoch,
        &log_parent,
    )
    .unwrap();
    git(
        &bob,
        &[
            "push",
            "--atomic",
            "--no-verify",
            &bare.to_string_lossy(),
            "refs/mlsgit/epoch:refs/mlsgit/epoch",
            &format!("{log}:refs/mlsgit/publications"),
        ],
    );

    // 0. Hostile-host malleability check: re-serializing tip `epoch_meta.json` with a trailing space
    //    (same valid Ed25519 signature, distinct commit OID) MUST be rejected by `verify_epoch_chain`!
    let tip_oid = git(&bob, &["rev-parse", "refs/mlsgit/epoch"]);
    let orig_meta = mlsgit_core::git::show_rev_blob(&bob, &tip_oid, "epoch_meta.json").unwrap();
    let mut padded_meta = orig_meta.clone();
    padded_meta.push(b' ');
    let padded_blob = mlsgit_core::git::hash_object_write(&bob, &padded_meta).unwrap();
    let cm_blob = mlsgit_core::git::hash_object_write(
        &bob,
        &mlsgit_core::git::show_rev_blob(&bob, &tip_oid, "commit.mls").unwrap(),
    )
    .unwrap();
    let pk_blob = mlsgit_core::git::hash_object_write(
        &bob,
        &mlsgit_core::git::show_rev_blob(&bob, &tip_oid, "prev_key.enc").unwrap(),
    )
    .unwrap();
    let mut tree_entries = vec![
        format!("100644 blob {cm_blob}\tcommit.mls"),
        format!("100644 blob {padded_blob}\tepoch_meta.json"),
        format!("100644 blob {pk_blob}\tprev_key.enc"),
    ];
    tree_entries.sort();
    let forged_tree = mlsgit_core::git::git_run_stdin(
        &bob,
        &["mktree"],
        format!("{}\n", tree_entries.join("\n")).as_bytes(),
    )
    .unwrap()
    .trim()
    .to_string();
    let forged_raw = format!(
        "tree {forged_tree}\nparent {parent_oid}\nauthor mlsgit <mlsgit@local> 0 +0000\ncommitter mlsgit <mlsgit@local> 0 +0000\n\nmlsgit epoch {new_ep2}\n"
    );
    let forged_tip = mlsgit_core::git::git_run_stdin(
        &bob,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        forged_raw.as_bytes(),
    )
        .unwrap()
        .trim()
        .to_string();
    assert_ne!(forged_tip, tip_oid);
    assert!(
        mlsgit_core::epoch_log::verify_epoch_chain(&bob, &forged_tip, &gid, Some(&cfg.genesis_oid))
            .is_err(),
        "non-canonical epoch_meta.json whitespace malleability MUST be rejected!"
    );

    // 1. Honest Alice (still at epoch 1!) fetches Bob's honest epoch 2 + poisoned epoch 3 and runs
    //    `mlsgit remove <bob>` (epoch 4): multi-epoch catch-up across poisoned `prev_key.enc` at
    //    epoch 3 MUST NOT brick eviction AND MUST preserve `ep0.txt`, `ep1.txt`, AND intermediate `ep2.txt`!
    #[cfg(all(feature = "fs-faults", debug_assertions, unix))]
    {
        let crash = Command::new(MLSGIT_BIN)
            .arg("sync")
            .current_dir(&alice)
            .env("MLSGIT_HOME", user_home(&alice))
            .env("MLSGIT_MOCK_KEYCHAIN_DIR", tmp.path().join(".mock-keychain"))
            .env("MLSGIT_FS_TEST", "sync:crash:rename:epoch_secrets.enc")
            .output().unwrap();
        assert_eq!(crash.status.code(), Some(86), "{}", String::from_utf8_lossy(&crash.stderr));
    }
    git(&alice, &["fetch", "origin"]);
    mlsgit(&alice, &["remove", &bob_id]);
    let st: serde_json::Value = serde_json::from_str(&mlsgit(&alice, &["status", "--json"])).unwrap();
    assert_eq!(st["epoch"], 4);
    assert_eq!(st["members"], 1);
    git(&alice, &["pull", "--ff-only"]);
    assert_eq!(std::fs::read_to_string(alice.join("ep0.txt")).unwrap(), "epoch 0 history\n");
    assert_eq!(std::fs::read_to_string(alice.join("ep1.txt")).unwrap(), "epoch 1 history\n");
    assert_eq!(std::fs::read_to_string(alice.join("ep2.txt")).unwrap(), "epoch 2 intermediate history\n");

    // 1b. Self-healing backward key ladder E2E proof:
    //     Alice's epoch-4 removal commit AUTOMATICALLY packed commitment-verified repair entries
    //     for Bob's poisoned epoch-3 rung from her local `epoch_secrets.d` journal!
    //     Commit an epoch-4 file, onboard brand-new member Dave at epoch 5, and verify Dave
    //     joins cleanly (`verify_join_decision` passes!) and decrypts ALL epochs 0, 1, 2, AND 4!
    std::fs::write(alice.join("ep4.txt"), "epoch 4 post-heal history\n").unwrap();
    git(&alice, &["add", "ep4.txt"]);
    git(&alice, &["commit", "-m", "ep4 post-heal"]);
    git(&alice, &["push", "origin", "main"]);

    let dave = tmp.path().join("dave");
    git(tmp.path(), &["clone", &bare.to_string_lossy(), "dave"]);
    git(&dave, &["config", "user.name", "Dave"]);
    git(&dave, &["config", "user.email", "dave@test.local"]);
    mlsgit(&dave, &["join", "--name", "dave"]);
    let dave_id = read_member_id(&dave);
    git(&dave, &["push", "-u", "origin", &format!("welcome/{dave_id}")]);
    mlsgit(&alice, &["welcome", &dave_id]);
    mlsgit(&dave, &["join"]);
    assert_eq!(std::fs::read_to_string(dave.join("ep0.txt")).unwrap(), "epoch 0 history\n");
    assert_eq!(std::fs::read_to_string(dave.join("ep1.txt")).unwrap(), "epoch 1 history\n");
    assert_eq!(std::fs::read_to_string(dave.join("ep2.txt")).unwrap(), "epoch 2 intermediate history\n");
    assert_eq!(std::fs::read_to_string(dave.join("ep4.txt")).unwrap(), "epoch 4 post-heal history\n");

    // Verify stateless clean/smudge leaves zero filter cache on disk, while append-only `epoch_secrets.d` exists.
    assert!(!alice.join(".git/mlsgit/cache").exists(), "no on-disk filter cache should exist");
    let group_dir = std::fs::read_dir(user_home(&alice).join("groups"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert!(
        group_dir.join("epoch_secrets.d/0").is_file(),
        "append-only epoch_secrets.d must exist"
    );

    // Verify `mlsgit audit --expect-group-id --expect-genesis` enforces external CI trust pins!
    let carol = alice.clone();
    mlsgit(
        &carol,
        &[
            "audit",
            "--expect-group-id",
            &cfg.group_id,
            "--expect-genesis",
            &cfg.genesis_oid,
            "origin/main",
        ],
    );
    assert!(mlsgit_try(
        &carol,
        &["audit", "--expect-genesis", &"0".repeat(40), "origin/main"],
    )
    .is_err());

    // Verify `git-remote-mlsgit` (`mlsgit::<url>`) blocks an unsigned server commit BEFORE
    // updating `refs/remotes/origin/main` or writing attacker plaintext to disk!
    let helper_bin = std::path::Path::new(env!("CARGO_BIN_EXE_git-remote-mlsgit"));
    let helper_dir = helper_bin.parent().unwrap();
    let mut path_entries = vec![helper_dir.to_path_buf()];
    if let Some(existing) = std::env::var_os("PATH") {
        path_entries.extend(std::env::split_paths(&existing));
    }
    let new_path = std::env::join_paths(path_entries).unwrap();
    let mlsgit_url = format!("mlsgit::{}", bare.to_string_lossy());
    git(&carol, &["remote", "set-url", "origin", &mlsgit_url]);
    let before_remote_main = git(&carol, &["rev-parse", "origin/main"]);

    // Malicious server force-pushes an unsigned plaintext commit onto bare `refs/heads/main`.
    let evil_clone = tmp.path().join("evil-server");
    git(tmp.path(), &["clone", &bare.to_string_lossy(), "evil-server"]);
    git(&evil_clone, &["config", "user.name", "Mallory"]);
    git(&evil_clone, &["config", "user.email", "mallory@evil"]);
    std::fs::write(evil_clone.join("pwned.txt"), "ATTACKER_PLAINTEXT\n").unwrap();
    git(&evil_clone, &["add", "pwned.txt"]);
    git(&evil_clone, &["commit", "--no-verify", "--no-gpg-sign", "-m", "forged server commit"]);
    git(&evil_clone, &["push", "origin", "main"]);

    // Carol runs plain `git pull` over `mlsgit::<url>`: MUST fail BEFORE updating origin/main or disk!
    let pull_out = Command::new("git")
        .args(["pull", "--ff-only"])
        .current_dir(&carol)
        .env("PATH", &new_path)
        .env("MLSGIT_HOME", user_home(&carol))
        .env("MLSGIT_MOCK_KEYCHAIN_DIR", tmp.path().join(".mock-keychain"))
        .output()
        .unwrap();
    assert!(!pull_out.status.success(), "git-remote-mlsgit must block forged pull");
    assert_eq!(
        git(&carol, &["rev-parse", "origin/main"]),
        before_remote_main,
        "origin/main must NOT advance on rejected fetch"
    );
    assert!(!carol.join("pwned.txt").exists(), "attacker file must NEVER touch disk!");
}

/// Broad end-to-end regression suite covering real Git edge cases:
///   1. Migrated repo pre-init commit pushed directly to a new branch (`<pre-init-sha>:refs/heads/leaked`) MUST fail.
///   2. Rebased offline commit after member removal: stale `mlsgit:box:` commit message AND stale reused file blob
///      OID MUST BOTH be caught by `pre-push`, succeeding only once both are re-encrypted at the live epoch.
///   3. Merge commit introducing a stale-epoch file MUST be caught during full-tree inspection.
///   4. Tampered `rev:.mlsgit/config.toml` (wrong `cipher_suite`) inside an un-checked-out commit MUST fail `verify`.
///   5. Unresolved `mls.sqlite.bak` MUST fail-closed on `box` / `clean` while read-only `verify` / `log` keep working.
#[test]
fn attack_post_removal_rebase_merge_preinit_config_and_bak_guards() {
    let tmp = TempDir::new().unwrap();
    let bare = tmp.path().join("bare.git");
    let alice = tmp.path().join("alice");
    git(tmp.path(), &["init", "--bare", "-b", "main", &bare.to_string_lossy()]);
    git(tmp.path(), &["init", "-b", "main", &alice.to_string_lossy()]);
    git(&alice, &["config", "user.name", "Alice"]);
    git(&alice, &["config", "user.email", "alice@test"]);
    git(&alice, &["remote", "add", "origin", &bare.to_string_lossy()]);

    // 1. Pre-init migrated commit `P0`: pushing `main` after `mlsgit init` succeeds,
    //    but pushing `P0` directly to `refs/heads/leaked` MUST be blocked even while HEAD is on `main`!
    std::fs::write(alice.join("legacy.txt"), "pre-init plaintext\n").unwrap();
    git(&alice, &["add", "legacy.txt"]);
    git(&alice, &["commit", "-m", "pre-init commit"]);
    let pre_init_sha = git(&alice, &["rev-parse", "HEAD"]);

    mlsgit(&alice, &["init", "--name", "alice"]);
    git(&alice, &["add", "-A"]);
    git(&alice, &["commit", "-m", "init mlsgit"]);
    git(&alice, &["push", "-u", "origin", "main"]);

    let leak_err = git_try(&alice, &["push", "origin", &format!("{pre_init_sha}:refs/heads/leaked")])
        .expect_err("pushing pre-init commit directly to a new branch must be rejected");
    assert!(
        leak_err.contains("missing .mlsgit/config.toml"),
        "unexpected error: {leak_err}"
    );

    let join_member = |dir_name: &str, display: &str| -> (PathBuf, String) {
        let m = tmp.path().join(dir_name);
        git(tmp.path(), &["clone", &bare.to_string_lossy(), dir_name]);
        git(&m, &["config", "user.name", display]);
        git(&m, &["config", "user.email", &format!("{display}@test")]);
        mlsgit(&m, &["join", "--name", display]);
        let mid = read_member_id(&m);
        git(&m, &["push", "-u", "origin", &format!("welcome/{mid}")]);
        mlsgit(&alice, &["welcome", &mid]);
        mlsgit(&m, &["join"]);
        (m, mid)
    };
    let (bob, _bob_id) = join_member("bob", "bob");
    let (_carol, carol_id) = join_member("carol", "carol");
    git(&bob, &["pull", "--ff-only"]);
    mlsgit(&bob, &["sync"]);

    // Bob creates an offline feature branch AND an old-merge branch at epoch 2.
    git(&bob, &["checkout", "-b", "feat"]);
    std::fs::write(bob.join("late.txt"), "secret written before carol removed\n").unwrap();
    git(&bob, &["add", "late.txt"]);
    git(&bob, &["commit", "-m", "secret feat commit msg"]);
    git(&bob, &["checkout", "-b", "old-merge", "main"]);
    std::fs::write(bob.join("merged_secret.txt"), "secret in merge branch\n").unwrap();
    git(&bob, &["add", "merged_secret.txt"]);
    git(&bob, &["commit", "-m", "old merge branch commit"]);

    // Alice removes Carol (epoch 3) and advances main so Bob must rebase/merge.
    mlsgit(&alice, &["remove", &carol_id]);
    std::fs::write(alice.join("main_post.txt"), "post removal on main\n").unwrap();
    git(&alice, &["add", "main_post.txt"]);
    git(&alice, &["commit", "-m", "post removal main"]);
    git(&alice, &["push", "origin", "main"]);

    // 2. Bob syncs to epoch 3 and rebases `feat` onto `origin/main` (CommitSeal becomes epoch 3,
    //    but BOTH `mlsgit:box:` commit message AND `late.txt` blob stay epoch 2!).
    git(&bob, &["checkout", "feat"]);
    git(&bob, &["fetch", "origin"]);
    mlsgit(&bob, &["sync"]);
    git(&bob, &["rebase", "origin/main"]);

    let msg_err = git_try(&bob, &["push", "-u", "origin", "feat"])
        .expect_err("rebased commit with stale epoch-2 box commit message must be blocked");
    assert!(
        msg_err.contains("encrypted commit message is still at stale epoch"),
        "expected stale commit-msg error, got: {msg_err}"
    );

    // Re-encrypt ONLY the commit message; stale `late.txt` blob MUST STILL block push!
    git(&bob, &["commit", "--amend", "-m", "re-encrypted epoch-3 commit msg"]);
    let blob_err = git_try(&bob, &["push", "-u", "origin", "feat"])
        .expect_err("rebased commit reusing stale epoch-2 blob OID must be blocked");
    assert!(
        blob_err.contains("modified file 'late.txt' contains block encrypted at stale epoch"),
        "expected stale blob error, got: {blob_err}"
    );

    // Re-encrypt `late.txt` at epoch 3 and amend -> push MUST now succeed!
    git(&bob, &["rm", "--cached", "-f", "--", "late.txt"]);
    git(&bob, &["add", "late.txt"]);
    git(&bob, &["commit", "--amend", "-m", "fresh epoch-3 commit"]);
    git(&bob, &["push", "-u", "origin", "feat"]);

    // 3a. Merge commit introducing a stale-epoch file from an UNPUSHED branch MUST be blocked!
    git(&bob, &["checkout", "-b", "merged", "origin/main"]);
    git(&bob, &["merge", "--no-ff", "old-merge", "-m", "merge old branch"]);
    let merge_err = git_try(&bob, &["push", "-u", "origin", "merged"])
        .expect_err("merge commit introducing stale epoch-2 blob must be blocked");
    assert!(
        merge_err.contains("stale epoch"),
        "expected stale epoch error on merge commit, got: {merge_err}"
    );

    // 3b. Conversely, merging ALREADY-PUSHED `origin/main` (carrying Epoch-0 `legacy.txt` and Epoch-3 `main_post.txt`)
    //     into a fresh Epoch-3 branch MUST SUCCEED (no false-positive rejection of inherited origin/* blobs!).
    git(&bob, &["checkout", "-b", "good-merge", "origin/main~1"]);
    std::fs::write(bob.join("fresh_e3.txt"), "new file at epoch 3\n").unwrap();
    git(&bob, &["add", "fresh_e3.txt"]);
    git(&bob, &["commit", "-m", "fresh e3 branch commit"]);
    git(&bob, &["merge", "--no-ff", "origin/main", "-m", "merge origin/main into fresh branch"]);
    git(&bob, &["push", "-u", "origin", "good-merge"]);

    // 4. Tampered `rev:.mlsgit/config.toml` (wrong `cipher_suite = 1`) inside an un-checked-out commit
    //    MUST fail `mlsgit verify <bad_sha>` even while working tree `.mlsgit/config.toml` is valid!
    git(&alice, &["checkout", "main"]);
    let good_sha = git(&alice, &["rev-parse", "HEAD"]);
    let good_cfg = std::fs::read_to_string(alice.join(".mlsgit/config.toml")).unwrap();
    let bad_cfg = good_cfg.replace("cipher_suite = 77", "cipher_suite = 1");
    assert_ne!(good_cfg, bad_cfg);
    let bad_cfg_blob = git_stdin(&alice, &["hash-object", "-w", "--stdin"], bad_cfg.as_bytes());
    let mlsgit_sub = git(&alice, &["ls-tree", &format!("{good_sha}:.mlsgit")]);
    let mut new_mlsgit_sub = String::new();
    for line in mlsgit_sub.lines() {
        if line.ends_with("\tconfig.toml") {
            new_mlsgit_sub.push_str(&format!("100644 blob {bad_cfg_blob}\tconfig.toml\n"));
        } else {
            new_mlsgit_sub.push_str(line);
            new_mlsgit_sub.push('\n');
        }
    }
    let bad_mlsgit_tree = git_stdin(&alice, &["mktree"], new_mlsgit_sub.as_bytes());
    let orig_root = git(&alice, &["ls-tree", &good_sha]);
    let mut new_root = String::new();
    for line in orig_root.lines() {
        if line.ends_with("\t.mlsgit") {
            new_root.push_str(&format!("040000 tree {bad_mlsgit_tree}\t.mlsgit\n"));
        } else {
            new_root.push_str(line);
            new_root.push('\n');
        }
    }
    let bad_tree = git_stdin(&alice, &["mktree"], new_root.as_bytes());
    let bad_commit = forge_commit_with_stolen_gpgsig(&alice, &good_sha, &bad_tree);
    let cfg_err = mlsgit_try(&alice, &["verify", &bad_commit])
        .expect_err("verify must reject commit whose rev:.mlsgit/config.toml has unsupported cipher_suite");
    assert!(
        cfg_err.contains("unsupported MLS ciphersuite"),
        "expected ciphersuite error, got: {cfg_err}"
    );

    // 5. Unresolved `mls.sqlite.bak` MUST fail-closed on `box` & `clean`, while read-only `verify` & `log` keep working!
    let group_dir = std::fs::read_dir(user_home(&bob).join("groups"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let bak_path = group_dir.join("mls.sqlite.bak");
    std::fs::copy(group_dir.join("mls.sqlite"), &bak_path).unwrap();
    // Simulate unresolved push where local ref is ahead of remote tracking ref (so offline recovery preserves `.bak`).
    let cur_ep_oid = git(&bob, &["rev-parse", "refs/mlsgit/epoch"]);
    let prev_ep_oid = git(&bob, &["rev-parse", "refs/mlsgit/epoch~1"]);
    git(
        &bob,
        &["update-ref", "refs/mlsgit/observed-epoch", &prev_ep_oid],
    );

    let box_blocked = Command::new(MLSGIT_BIN)
        .args(["box", "--context", "test"])
        .current_dir(&bob)
        .env("MLSGIT_HOME", user_home(&bob))
        .env("MLSGIT_MOCK_KEYCHAIN_DIR", tmp.path().join(".mock-keychain"))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            use std::io::Write;
            c.stdin.take().unwrap().write_all(b"hi")?;
            c.wait_with_output()
        })
        .unwrap();
    assert!(!box_blocked.status.success(), "mlsgit box must fail closed while mls.sqlite.bak exists");
    assert!(
        String::from_utf8_lossy(&box_blocked.stderr).contains("mls.sqlite.bak"),
        "stderr: {}",
        String::from_utf8_lossy(&box_blocked.stderr)
    );
    // Read-only `verify` & `log` still work!
    mlsgit(&bob, &["verify", "HEAD"]);
    mlsgit(&bob, &["log", "--oneline", "-n", "1"]);
    // Restore ref & clear `.bak` -> writes resume cleanly.
    git(
        &bob,
        &["update-ref", "refs/mlsgit/observed-epoch", &cur_ep_oid],
    );
    let _ = std::fs::remove_file(&bak_path);
}

/// Broad E2E adversarial regression suite for the 4 severe `core/` breaks (2A, 2B, 2D, 2E):
///   - 2A (`git-remote-mlsgit` Break-3): hostile server fast-forwards `origin/main` to removed Bob's
///     rejected PR branch `origin/feature-x` (published only on feature-x); `git pull` over `mlsgit::<url>`
///     MUST block BEFORE updating `origin/main` or smudging Bob's backdoor to disk!
///   - 2B (explicit publication): Alice's unpushed local commit on `refs/heads/main` MUST NEVER be
///     signed into the publication history during `mlsgit update` (no team lockout!).
///   - 2D (multi-clone `.bak` isolation): a second local clone `alice2` sharing `~/.mlsgit/groups/<gid>/`
///     MUST NOT roll back or delete `alice`'s in-flight `mls.sqlite.bak` owned by `alice`'s `.git`!
///   - 2E (`git mv` staged index): `pre-commit` MUST decrypt & re-encrypt the STAGED blob, never committing
///     unstaged working-tree edits!
#[test]
fn attack_remote_helper_rejected_pr_unpushed_main_multiclone_bak_and_git_mv() {
    let tmp = TempDir::new().unwrap();
    let (bare, alice) = setup_repo(tmp.path());

    // Onboard Bob (epoch 1).
    let bob = tmp.path().join("bob");
    git(tmp.path(), &["clone", &bare.to_string_lossy(), "bob"]);
    git(&bob, &["config", "user.name", "Bob"]);
    git(&bob, &["config", "user.email", "bob@test"]);
    mlsgit(&bob, &["join", "--name", "bob"]);
    let bob_id = read_member_id(&bob);
    git(&bob, &["push", "-u", "origin", &format!("welcome/{bob_id}")]);
    mlsgit(&alice, &["welcome", &bob_id]);
    mlsgit(&bob, &["join"]);

    // 2E: `git mv` with unstaged working-tree edits MUST commit ONLY the staged content!
    std::fs::write(alice.join("orig.txt"), "staged v1\n").unwrap();
    git(&alice, &["add", "orig.txt"]);
    git(&alice, &["commit", "-m", "add orig"]);
    git(&alice, &["mv", "orig.txt", "renamed.txt"]);
    std::fs::write(alice.join("renamed.txt"), "UNSTAGED DRAFT DO NOT COMMIT\n").unwrap();
    git(&alice, &["commit", "-m", "rename orig to renamed"]);
    let committed_renamed = mlsgit_core::filter::smudge(
        "renamed.txt",
        git(&alice, &["show", "HEAD:renamed.txt"]).as_bytes(),
        &mlsgit_core::paths::MlsGitPaths::new(&alice),
    );
    // Check via `git diff` + `git show` textconv (smudge uses real test home via subprocess `git show`!).
    let diff_out = git(&alice, &["diff", "--", "renamed.txt"]);
    assert!(
        diff_out.contains("UNSTAGED DRAFT DO NOT COMMIT") && diff_out.contains("staged v1"),
        "unstaged edit must remain unstaged after git mv commit, diff was:\n{diff_out}"
    );
    let _ = committed_renamed;
    git(&alice, &["checkout", "--", "renamed.txt"]);
    git(&alice, &["push", "origin", "main"]);
    let m1_oid = git(&alice, &["rev-parse", "origin/main"]);

    // 2B: Alice commits an UNPUSHED local commit `L1` on `refs/heads/main`, then runs `mlsgit update`.
    //     the publication history MUST remain `m1_oid`, NEVER `L1`!
    std::fs::write(alice.join("local_wip.txt"), "unpushed local main commit\n").unwrap();
    git(&alice, &["add", "local_wip.txt"]);
    git(&alice, &["commit", "-m", "unpushed local L1"]);
    let l1_oid = git(&alice, &["rev-parse", "HEAD"]);
    assert_ne!(l1_oid, m1_oid);
    mlsgit(&alice, &["update"]);
    let log = "refs/mlsgit/publications";
    assert!(git_try(&alice, &["merge-base", "--is-ancestor", &l1_oid, log]).is_err());
    git(&alice, &["merge-base", "--is-ancestor", &m1_oid, log]);
    // Reset Alice's local main back to M1 (like discarding a local draft) — Bob must NOT be locked out!
    git(&alice, &["reset", "--hard", &m1_oid]);
    mlsgit(&bob, &["sync"]);

    // 2A (`git-remote-mlsgit` Break-3): Bob pushes unreviewed backdoor branch `origin/feature-x` (B1)
    //     branching off M1; Alice removes Bob (retaining main=M1 and feature-x=B1);
    //     hostile bare server fast-forwards `refs/heads/main` from M1 to B1!
    git(&bob, &["checkout", "-b", "feature-x"]);
    std::fs::write(bob.join("backdoor.txt"), "BOB_REJECTED_PR_BACKDOOR\n").unwrap();
    git(&bob, &["add", "backdoor.txt"]);
    git(&bob, &["commit", "-m", "bob rejected PR"]);
    let b1_oid = git(&bob, &["rev-parse", "HEAD"]);
    git(&bob, &["push", "-u", "origin", "feature-x"]);

    mlsgit(&alice, &["remove", &bob_id]);
    for name in ["refs/heads/release", "refs/tags/v2"] {
        git(&alice, &["update-ref", name, &b1_oid]);
        for cmd in ["verify", "audit"] {
            let err = mlsgit_try(&alice, &[cmd, name]).unwrap_err();
            assert!(err.contains("publication"), "{cmd} {name}: {err}");
        }
    }
    // Hostile server promotes Bob's rejected PR `B1` directly onto `refs/heads/main`!
    git(&bare, &["update-ref", "refs/heads/main", &b1_oid]);

    // Switch Alice to `mlsgit::<bare>` and run `git pull`: MUST BLOCK BEFORE updating origin/main or disk!
    let helper_dir = PathBuf::from(MLSGIT_BIN).parent().unwrap().to_path_buf();
    let orig_path = std::env::var("PATH").unwrap_or_default();
    let new_path = format!("{}:{}", helper_dir.display(), orig_path);
    git(&alice, &["remote", "set-url", "origin", &format!("mlsgit::{}", bare.display())]);
    let pull_res = Command::new("git")
        .args(["pull", "--ff-only"])
        .current_dir(&alice)
        .env("PATH", &new_path)
        .env("MLSGIT_HOME", user_home(&alice))
        .env("MLSGIT_MOCK_KEYCHAIN_DIR", tmp.path().join(".mock-keychain"))
        .output()
        .unwrap();
    assert!(
        !pull_res.status.success(),
        "git-remote-mlsgit MUST block hostile host promoting Bob's rejected PR onto main! stdout={} stderr={}",
        String::from_utf8_lossy(&pull_res.stdout),
        String::from_utf8_lossy(&pull_res.stderr)
    );
    assert_eq!(git(&alice, &["rev-parse", "origin/main"]), m1_oid);
    assert!(!alice.join("backdoor.txt").exists(), "rejected PR file must NEVER touch disk!");
    // Restore bare main to M1 for 2D test.
    git(&bare, &["update-ref", "refs/heads/main", &m1_oid]);
    git(&alice, &["remote", "set-url", "origin", &bare.to_string_lossy()]);

    // 2D (Multi-clone `.bak` isolation): attach a second local clone `alice2` sharing Alice's MLSGIT_HOME.
    //     When `alice` holds an in-flight `mls.sqlite.bak` owned by `alice/.git`, running `mlsgit verify`
    //     in `alice2` (even with stale `refs/mlsgit/epoch`!) MUST NOT delete or roll back `alice`'s backup!
    let alice2 = tmp.path().join("alice2");
    git(tmp.path(), &["clone", &bare.to_string_lossy(), "alice2"]);
    let run_alice2 = |args: &[&str]| -> std::process::Output {
        Command::new(MLSGIT_BIN)
            .args(args)
            .current_dir(&alice2)
            .env("MLSGIT_HOME", user_home(&alice))
            .env("MLSGIT_MOCK_KEYCHAIN_DIR", tmp.path().join(".mock-keychain"))
            .output()
            .unwrap()
    };
    assert!(run_alice2(&["join"]).status.success());
    let group_dir = std::fs::read_dir(user_home(&alice).join("groups"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let bak_path = group_dir.join("mls.sqlite.bak");
    let owner_path = group_dir.join("epoch.owner.bak");
    std::fs::copy(group_dir.join("mls.sqlite"), &bak_path).unwrap();
    std::fs::write(&owner_path, std::fs::canonicalize(alice.join(".git")).unwrap().to_string_lossy().as_bytes()).unwrap();
    // Make `alice2`'s local epoch ref lag behind `mls.sqlite` (so without owner check, `db_ahead` would roll back!).
    let old_ep = git(&alice2, &["rev-parse", "refs/mlsgit/epoch~1"]);
    git(&alice2, &["update-ref", "refs/mlsgit/epoch", &old_ep]);
    git(
        &alice2,
        &["update-ref", "refs/mlsgit/observed-epoch", &old_ep],
    );

    let _ = run_alice2(&["verify", "HEAD"]);
    assert!(
        bak_path.exists(),
        "second local clone alice2 must NEVER roll back or delete alice's in-flight mls.sqlite.bak!"
    );
    let _ = std::fs::remove_file(&bak_path);
    let _ = std::fs::remove_file(&owner_path);
}

/// Regression E2E test for the 4 critical bugs fixed after `78b98f2`:
/// 1. Normal PR merge into `main` AFTER `mlsgit remove` (or `update`) succeeds across `sync`,
///    `git-remote-mlsgit` pull, and `mlsgit audit --history` (while direct host promotion of a
///    rejected PR onto `main` stays blocked).
/// 2. Multi-commit (2+ commits) unpushed local chain editing a pre-epoch base file pushes cleanly
///    (exact `--boundary` `origin_bases` lookup instead of broken `rev-list -1`).
/// 3. `git-remote-mlsgit` `handle_list` refreshes `refs/mlsgit/epoch` BEFORE verifying already-local
///    advertised branch OIDs, AND fails closed if the remote omits `refs/mlsgit/epoch`.
/// 4. Hostile server retaining Alice's `mlsgit update` packfile, aborting the push while serving old
///    `E0`, then publishing Alice's own commit later MUST NOT permanently brick Alice (`OwnPrivateMessage`).
#[test]
fn attack_pr_merge_multicommit_stale_list_and_own_private_message_bricking() {
    let tmp = TempDir::new().unwrap();
    let bare = tmp.path().join("remote.git");
    git(tmp.path(), &["init", "--bare", "-b", "main", &bare.to_string_lossy()]);

    let alice = tmp.path().join("alice");
    git(tmp.path(), &["clone", &bare.to_string_lossy(), "alice"]);
    git(&alice, &["config", "user.name", "Alice"]);
    git(&alice, &["config", "user.email", "alice@test"]);
    mlsgit(&alice, &["init", "--name", "alice"]);
    std::fs::write(alice.join("app.txt"), "v0\n").unwrap();
    git(&alice, &["add", "-A"]);
    git(&alice, &["commit", "-m", "m0"]);
    git(&alice, &["push", "-u", "origin", "main"]);

    // Onboard Bob (epoch 1) and Carol (epoch 2).
    let bob = tmp.path().join("bob");
    git(tmp.path(), &["clone", &bare.to_string_lossy(), "bob"]);
    git(&bob, &["config", "user.name", "Bob"]);
    git(&bob, &["config", "user.email", "bob@test"]);
    mlsgit(&bob, &["join", "--name", "bob"]);
    let bob_id = read_member_id(&bob);
    git(&bob, &["push", "-u", "origin", &format!("welcome/{bob_id}")]);
    mlsgit(&alice, &["welcome", &bob_id]);
    mlsgit(&bob, &["join"]);

    let carol = tmp.path().join("carol");
    git(tmp.path(), &["clone", &bare.to_string_lossy(), "carol"]);
    git(&carol, &["config", "user.name", "Carol"]);
    git(&carol, &["config", "user.email", "carol@test"]);
    mlsgit(&carol, &["join", "--name", "carol"]);
    let carol_id = read_member_id(&carol);
    git(&carol, &["push", "-u", "origin", &format!("welcome/{carol_id}")]);
    mlsgit(&alice, &["welcome", &carol_id]);
    mlsgit(&carol, &["join"]);

    // Bob syncs to epoch 2 and pushes TWO branches:
    //   - `feature-good` (`B_good`) -> Alice will legitimately merge this AFTER removing Bob!
    //   - `feature-rej`  (`B_rej`)  -> Carol fetches it into `.git/objects` BEFORE Bob is removed!
    mlsgit(&bob, &["sync"]);
    git(&bob, &["checkout", "-b", "feature-good"]);
    std::fs::write(bob.join("good_pr.txt"), "approved pr\n").unwrap();
    git(&bob, &["add", "good_pr.txt"]);
    git(&bob, &["commit", "-m", "bob good pr"]);
    git(&bob, &["push", "-u", "origin", "feature-good"]);
    let _b_good = git(&bob, &["rev-parse", "HEAD"]);

    git(&bob, &["checkout", "main"]);
    git(&bob, &["checkout", "-b", "feature-rej"]);
    std::fs::write(bob.join("rej_pr.txt"), "rejected pr\n").unwrap();
    git(&bob, &["add", "rej_pr.txt"]);
    git(&bob, &["commit", "-m", "bob rejected pr"]);
    git(&bob, &["push", "-u", "origin", "feature-rej"]);
    let b_rej = git(&bob, &["rev-parse", "HEAD"]);

    // Carol fetches `origin/feature-rej` BEFORE Bob is removed so `B_rej` is ALREADY in Carol's `.git/objects`!
    git(&carol, &["fetch", "origin"]);
    assert_eq!(git(&carol, &["rev-parse", "origin/feature-rej"]), b_rej);

    // Alice removes Bob at epoch 3 (publication tips `main=M0`, `feature-good=B_good`, `feature-rej=B_rej`).
    mlsgit(&alice, &["remove", &bob_id]);
    let saved_main = git(&bare, &["rev-parse", "refs/heads/main"]);

    // --- BUG 3A: `handle_list` MUST refresh `refs/mlsgit/epoch` BEFORE verifying already-local `B_rej`! ---
    // Hostile server promotes already-local `B_rej` onto `refs/heads/main` while Carol's local
    // `refs/mlsgit/observed-epoch` is STILL at epoch 2 (before Bob was removed!).
    git(&bare, &["update-ref", "refs/heads/main", &b_rej]);
    let bin_dir = std::path::PathBuf::from(env!("CARGO_BIN_EXE_mlsgit"))
        .parent()
        .unwrap()
        .to_path_buf();
    let path_with_bin = format!(
        "{}:{}",
        bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let run_with_helper = |dir: &Path, bin: &str, args: &[&str]| {
        let mock_kc = dir.parent().unwrap_or(dir).join(".mock-keychain");
        Command::new(bin)
            .args(args)
            .current_dir(dir)
            .env("PATH", &path_with_bin)
            .env("MLSGIT_BIN", MLSGIT_BIN)
            .env("MLSGIT_HOME", user_home(dir))
            .env("MLSGIT_MOCK_KEYCHAIN_DIR", &mock_kc)
            .env("MLSGIT_SKIP_BIOMETRIC", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .unwrap()
    };
    git(
        &carol,
        &["remote", "set-url", "origin", &format!("mlsgit::{}", bare.display())],
    );
    let list_attack = run_with_helper(&carol, "git", &["fetch", "origin"]);
    assert!(
        !list_attack.status.success(),
        "git-remote-mlsgit handle_list MUST fetch fresh epoch 3 first and block already-local rejected PR promoted to main!\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&list_attack.stdout),
        String::from_utf8_lossy(&list_attack.stderr),
    );
    // Restore bare `refs/heads/main` to `saved_main`.
    git(&bare, &["update-ref", "refs/heads/main", &saved_main]);

    // --- BUG 3B: `git-remote-mlsgit` MUST fail closed when server hides `refs/mlsgit/epoch`! ---
    let saved_epoch = git(&bare, &["rev-parse", "refs/mlsgit/epoch"]);
    git(&bare, &["update-ref", "-d", "refs/mlsgit/epoch"]);
    let hide_attack = run_with_helper(&carol, "git", &["fetch", "origin"]);
    assert!(
        !hide_attack.status.success(),
        "git-remote-mlsgit MUST fail closed when remote omits refs/mlsgit/epoch!"
    );
    git(&bare, &["update-ref", "refs/mlsgit/epoch", &saved_epoch]);

    // --- BUG 1: Normal PR merge into `main` AFTER `mlsgit remove` MUST succeed everywhere! ---
    git(&alice, &["fetch", "origin"]);
    git(&alice, &["merge", "--no-ff", "-m", "merge approved bob pr", "origin/feature-good"]);
    git(&alice, &["push", "origin", "main"]);
    // Audit --history on Alice MUST pass!
    mlsgit(&alice, &["audit", "--history"]);
    // Carol's `git pull` via `git-remote-mlsgit` AND `mlsgit sync` + `mlsgit audit --history` MUST pass!
    let carol_pull = run_with_helper(&carol, "git", &["pull", "--ff-only"]);
    assert!(
        carol_pull.status.success(),
        "Carol pulling legitimate post-removal PR merge via git-remote-mlsgit MUST succeed! stderr={}",
        String::from_utf8_lossy(&carol_pull.stderr)
    );
    assert_eq!(std::fs::read_to_string(carol.join("good_pr.txt")).unwrap(), "approved pr\n");
    assert!(run_with_helper(&carol, MLSGIT_BIN, &["sync"]).status.success());
    assert!(run_with_helper(&carol, MLSGIT_BIN, &["audit", "--history"]).status.success());

    // --- BUG 2: Multi-commit (2 commits) unpushed local chain appending to pre-epoch `app.txt` MUST push! ---
    std::fs::write(alice.join("app.txt"), "v0\nline1\n").unwrap();
    git(&alice, &["add", "app.txt"]);
    git(&alice, &["commit", "-m", "chain commit 1"]);
    std::fs::write(alice.join("app.txt"), "v0\nline1\nline2\n").unwrap();
    git(&alice, &["add", "app.txt"]);
    git(&alice, &["commit", "-m", "chain commit 2"]);
    let chain_push = run_with_helper(&alice, "git", &["push", "origin", "main"]);
    assert!(
        chain_push.status.success(),
        "2-commit local delta chain on top of origin/main MUST pass pre-push! stderr={}",
        String::from_utf8_lossy(&chain_push.stderr)
    );

    // --- BUG 4: Hostile server aborting `mlsgit update` push while keeping packfile, then publishing it later! ---
    let stolen_oid_file = bare.join("stolen_oid.txt");
    let stolen_pack = bare.join("stolen.pack");
    let hook_path = bare.join("hooks/pre-receive");
    let hook_script = format!(
        "#!/bin/sh\nwhile read oldrev newrev refname; do\n  if [ \"$refname\" = \"refs/mlsgit/publications\" ]; then\n    echo \"$newrev\" > \"{}\"\n    git rev-list --objects \"$oldrev..$newrev\" | git pack-objects --stdout > \"{}\"\n    exit 1\n  fi\ndone\nexit 0\n",
        stolen_oid_file.display(),
        stolen_pack.display()
    );
    std::fs::write(&hook_path, hook_script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&hook_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    // Alice runs `mlsgit update` — hostile server steals `OursE4` packfile, aborts push,
    // and keeps `refs/mlsgit/epoch` at old `E3`!
    let upd_out = run_with_helper(&alice, MLSGIT_BIN, &["update"]);
    assert!(!upd_out.status.success(), "hostile pre-receive must abort Alice's push");
    let stolen_oid = std::fs::read_to_string(&stolen_oid_file).unwrap().trim().to_string();
    assert!(!stolen_oid.is_empty(), "hostile server captured Alice's pushed epoch commit OID");

    // Remove the hostile hook, then have Alice run `mlsgit sync` while server STILL serves old `E3`
    // (must NOT prematurely delete `mls.sqlite.pending.<ep>.<stolen_oid>`!).
    std::fs::remove_file(&hook_path).unwrap();
    mlsgit(&alice, &["sync"]);

    // Now hostile server unpacks & publishes Alice's stolen commit `OursE4` onto `refs/mlsgit/epoch`!
    let unpack = Command::new("git")
        .args(["unpack-objects"])
        .current_dir(&bare)
        .stdin(std::fs::File::open(&stolen_pack).unwrap())
        .output()
        .unwrap();
    assert!(unpack.status.success(), "unpack stolen packfile");
    git(
        &bare,
        &["update-ref", "refs/mlsgit/publications", &stolen_oid],
    );
    git(
        &bare,
        &[
            "update-ref",
            "refs/mlsgit/epoch",
            &format!("{stolen_oid}^2"),
        ],
    );
    assert_eq!(
        git(&bare, &["rev-parse", "refs/mlsgit/publications"]),
        stolen_oid
    );

    // Carol advances to `OursE4` cleanly, AND Alice MUST NOT brick with `OwnPrivateMessage`!
    assert!(run_with_helper(&carol, MLSGIT_BIN, &["sync"]).status.success());
    mlsgit(&alice, &["sync"]);
    std::fs::write(alice.join("after_recovery.txt"), "alive after hostile abort!\n").unwrap();
    git(&alice, &["add", "after_recovery.txt"]);
    git(&alice, &["commit", "-m", "alice still alive at epoch 4"]);
    git(&alice, &["push", "origin", "main"]);
    let carol_pull2 = run_with_helper(&carol, "git", &["pull", "--ff-only"]);
    assert!(
        carol_pull2.status.success(),
        "Carol must decrypt Alice's post-recovery commit! stderr={}",
        String::from_utf8_lossy(&carol_pull2.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(carol.join("after_recovery.txt")).unwrap(),
        "alive after hostile abort!\n"
    );

    // --- BUG 5: Unsigned rogue side branch (`refs/heads/spam`) MUST NOT DoS `mlsgit update`/`remove` under `mlsgit::<url>`! ---
    let spam_tree = git(&bare, &["mktree"]);
    let spam_commit = Command::new("git")
        .args(["commit-tree", &spam_tree, "-m", "unsigned rogue web-ui branch"])
        .current_dir(&bare)
        .env("GIT_AUTHOR_NAME", "Evil")
        .env("GIT_AUTHOR_EMAIL", "e@e")
        .env("GIT_COMMITTER_NAME", "Evil")
        .env("GIT_COMMITTER_EMAIL", "e@e")
        .output()
        .unwrap();
    let spam_oid = String::from_utf8_lossy(&spam_commit.stdout).trim().to_string();
    git(&bare, &["update-ref", "refs/heads/spam", &spam_oid]);
    // Carol is on `mlsgit::<bare>` — running `mlsgit update` MUST STILL SUCCEED despite `refs/heads/spam`!
    let carol_upd = run_with_helper(&carol, MLSGIT_BIN, &["update"]);
    assert!(
        carol_upd.status.success(),
        "unsigned side branch refs/heads/spam MUST NOT DoS `mlsgit update` / `remove`! stderr={}",
        String::from_utf8_lossy(&carol_upd.stderr)
    );
}

/// Family-wide Hostile-Host Non-Malleability Suite: systematically mutates ALL 6 signed/AEAD
/// wire formats in `mlsgit` (without breaking any cryptographic signature or AEAD tag) and
/// asserts 100% rejection — closing the entire wire-malleability bug family!
#[test]
fn hostile_host_malleability_all_six_wire_formats_rejected() {
    let tmp = TempDir::new().unwrap();
    let (bare, alice) = setup_repo(tmp.path());

    // Create an epoch-0 file commit + epoch-1 PCS update (non-welcome epoch) + a signed BoxEnvelope.
    std::fs::write(alice.join("secret.txt"), "hello canonical wire formats\n").unwrap();
    git(&alice, &["add", "secret.txt"]);
    git(&alice, &["commit", "-m", "initial commit"]);
    git(&alice, &["push", "origin", "main"]);
    mlsgit(&alice, &["update"]);

    let cfg = mlsgit_core::config::RepoConfig::read(&alice.join(".mlsgit/config.toml")).unwrap();
    let gid = cfg.group_id_bytes().unwrap();
    let c0_oid = git(&alice, &["rev-parse", "refs/mlsgit/epoch~1"]);
    let c1_oid = git(&alice, &["rev-parse", "refs/mlsgit/epoch"]);
    let main_oid = git(&alice, &["rev-parse", "HEAD"]);

    // Baseline: untouched objects MUST verify cleanly.
    let chain = mlsgit_core::epoch_log::verify_epoch_chain(&alice, &c1_oid, &gid, Some(&cfg.genesis_oid))
        .expect("baseline epoch chain must verify");
    // Keep the signed publication unchanged; substitute only the supplied successor evidence.
    use mlsgit_core::ops::publication::local;
    local(&alice, &chain).unwrap();
    let mut wrong = chain.clone();
    wrong[1].1.author_id.push('x');
    assert!(local(&alice, &wrong).is_err());
    wrong[1] = (main_oid.clone(), chain[1].1.clone());
    assert!(local(&alice, &wrong).is_err());
    mlsgit(&alice, &["verify", &main_oid]);

    let meta_bytes = mlsgit_core::git::show_rev_blob(&alice, &c1_oid, "epoch_meta.json").unwrap();
    let cm_bytes = mlsgit_core::git::show_rev_blob(&alice, &c1_oid, "commit.mls").unwrap();
    let pk_bytes = mlsgit_core::git::show_rev_blob(&alice, &c1_oid, "prev_key.enc").unwrap();
    let meta_blob = git_stdin(&alice, &["hash-object", "-w", "--stdin"], &meta_bytes);
    let cm_blob = git_stdin(&alice, &["hash-object", "-w", "--stdin"], &cm_bytes);
    let pk_blob = git_stdin(&alice, &["hash-object", "-w", "--stdin"], &pk_bytes);
    let empty_blob = git_stdin(&alice, &["hash-object", "-w", "--stdin"], b"");
    let c1_tree = git(&alice, &["rev-parse", &format!("{c1_oid}^{{tree}}")]);

    let mk_epoch_commit = |tree_oid: &str, author_ts: &str, subject: &str| -> String {
        let raw = format!(
            "tree {tree_oid}\nparent {c0_oid}\nauthor mlsgit <mlsgit@local> {author_ts}\ncommitter mlsgit <mlsgit@local> {author_ts}\n\n{subject}\n"
        );
        git_stdin(&alice, &["hash-object", "-t", "commit", "-w", "--stdin"], raw.as_bytes())
    };
    let mk_tree = |mut entries: Vec<String>| -> String {
        entries.sort();
        git_stdin(&alice, &["mktree"], format!("{}\n", entries.join("\n")).as_bytes())
    };

    // (1) `refs/mlsgit/epoch` commit-object malleability (timestamp / subject) MUST fail!
    let bad_ts = mk_epoch_commit(&c1_tree, "1 +0000", "mlsgit: epoch 1");
    assert!(mlsgit_core::epoch_log::verify_epoch_chain(&alice, &bad_ts, &gid, Some(&cfg.genesis_oid)).is_err());
    let bad_subj = mk_epoch_commit(&c1_tree, "0 +0000", "mlsgit: epoch 1 ");
    assert!(mlsgit_core::epoch_log::verify_epoch_chain(&alice, &bad_subj, &gid, Some(&cfg.genesis_oid)).is_err());

    // (2) `refs/mlsgit/epoch` tree malleability (mode 100755, extra file, 0-byte welcome.mls) MUST fail!
    let t_mode = mk_tree(vec![
        format!("100755 blob {cm_blob}\tcommit.mls"),
        format!("100644 blob {meta_blob}\tepoch_meta.json"),
        format!("100644 blob {pk_blob}\tprev_key.enc"),
    ]);
    let c_mode = mk_epoch_commit(&t_mode, "0 +0000", "mlsgit: epoch 1");
    assert!(mlsgit_core::epoch_log::verify_epoch_chain(&alice, &c_mode, &gid, Some(&cfg.genesis_oid)).is_err());

    let t_zero_w = mk_tree(vec![
        format!("100644 blob {cm_blob}\tcommit.mls"),
        format!("100644 blob {meta_blob}\tepoch_meta.json"),
        format!("100644 blob {pk_blob}\tprev_key.enc"),
        format!("100644 blob {empty_blob}\twelcome.mls"),
    ]);
    let c_zero_w = mk_epoch_commit(&t_zero_w, "0 +0000", "mlsgit: epoch 1");
    assert!(mlsgit_core::epoch_log::verify_epoch_chain(&alice, &c_zero_w, &gid, Some(&cfg.genesis_oid)).is_err());

    let t_extra = mk_tree(vec![
        format!("100644 blob {cm_blob}\tcommit.mls"),
        format!("100644 blob {meta_blob}\tepoch_meta.json"),
        format!("100644 blob {pk_blob}\tprev_key.enc"),
        format!("100644 blob {empty_blob}\textra.txt"),
    ]);
    let c_extra = mk_epoch_commit(&t_extra, "0 +0000", "mlsgit: epoch 1");
    assert!(mlsgit_core::epoch_log::verify_epoch_chain(&alice, &c_extra, &gid, Some(&cfg.genesis_oid)).is_err());

    // (3) `epoch_meta.json` JSON malleability (trailing space / pretty-printed JSON with identical valid sig) MUST fail!
    let meta_val: serde_json::Value = serde_json::from_slice(&meta_bytes).unwrap();
    let pretty_meta = serde_json::to_vec_pretty(&meta_val).unwrap();
    for bad_meta in [pretty_meta, [meta_bytes.as_slice(), b" "].concat()] {
        let b = git_stdin(&alice, &["hash-object", "-w", "--stdin"], &bad_meta);
        let t = mk_tree(vec![
            format!("100644 blob {cm_blob}\tcommit.mls"),
            format!("100644 blob {b}\tepoch_meta.json"),
            format!("100644 blob {pk_blob}\tprev_key.enc"),
        ]);
        let c = mk_epoch_commit(&t, "0 +0000", "mlsgit: epoch 1");
        assert!(mlsgit_core::epoch_log::verify_epoch_chain(&alice, &c, &gid, Some(&cfg.genesis_oid)).is_err());
    }

    // (4) `CommitSeal` `gpgsig` malleability (extra blank line / trailing continuation line) MUST fail!
    let raw_main = mlsgit_core::git::cat_file_commit(&alice, &main_oid).unwrap();
    let raw_str = String::from_utf8(raw_main).unwrap();
    let m_extra_blank = raw_str.replace(
        "gpgsig -----BEGIN PGP SIGNATURE-----\n \n",
        "gpgsig -----BEGIN PGP SIGNATURE-----\n \n \n",
    );
    assert_ne!(m_extra_blank, raw_str);
    let m_extra_oid = git_stdin(&alice, &["hash-object", "-t", "commit", "-w", "--stdin"], m_extra_blank.as_bytes());
    assert!(mlsgit_try(&alice, &["verify", &m_extra_oid]).is_err());

    let m_trailing_cont = raw_str.replace(
        " -----END PGP SIGNATURE-----\n",
        " -----END PGP SIGNATURE-----\n \n",
    );
    assert_ne!(m_trailing_cont, raw_str);
    let m_trailing_oid = git_stdin(&alice, &["hash-object", "-t", "commit", "-w", "--stdin"], m_trailing_cont.as_bytes());
    assert!(mlsgit_try(&alice, &["verify", &m_trailing_oid]).is_err());

    // (4b) `CommitSeal` header-position malleability: moving `gpgsig` BEFORE `committer` OR swapping
    //      `gpgsig` BEFORE an `encoding` header (even when `git fsck --strict` accepts it!) MUST fail!
    let (headers_part, body_part) = raw_str.split_once("\n\n").unwrap();
    let (before_sig, sig_block) = headers_part.split_once("\ngpgsig ").unwrap();
    let (before_committer, committer_line) = before_sig.rsplit_once("\ncommitter ").unwrap();
    let m_before_committer = format!(
        "{before_committer}\ngpgsig {sig_block}\ncommitter {committer_line}\n\n{body_part}"
    );
    assert_ne!(m_before_committer, raw_str);
    let m_before_oid = git_stdin(
        &alice,
        &["hash-object", "-t", "commit", "--literally", "-w", "--stdin"],
        m_before_committer.as_bytes(),
    );
    assert!(mlsgit_try(&alice, &["verify", &m_before_oid]).is_err());

    let m_after_sig_header = format!(
        "{before_sig}\ngpgsig {sig_block}\nencoding UTF-8\n\n{body_part}"
    );
    let m_after_oid = git_stdin(
        &alice,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        m_after_sig_header.as_bytes(),
    );
    assert!(mlsgit_try(&alice, &["verify", &m_after_oid]).is_err());

    // (4c) Orphaned `epoch.owner.bak` (deleted owning worktree) MUST recover cleanly on `mlsgit sync`!
    let group_dir = std::fs::read_dir(user_home(&alice).join("groups"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    std::fs::copy(group_dir.join("mls.sqlite"), group_dir.join("mls.sqlite.bak")).unwrap();
    std::fs::write(group_dir.join("epoch.owner.bak"), "/nonexistent/deleted-worktree/.git").unwrap();
    mlsgit(&alice, &["sync"]);
    assert!(!group_dir.join("mls.sqlite.bak").exists(), "orphaned .bak from deleted worktree must recover cleanly");

    // (4d) Lost-ACK after `mlsgit update` (`CommitAndClear` with stale `identity.toml` pubkey) MUST
    //      reconcile `identity.toml` from `mls.sqlite`'s live `own_leaf()` so `git commit` works immediately!
    let old_id_toml = std::fs::read_to_string(group_dir.join("identity.toml")).unwrap();
    mlsgit(&alice, &["update"]);
    // Simulate lost-ACK state: `mls.sqlite` & remote are at epoch 2, `.bak` still exists, and
    // `identity.toml` still holds the deleted epoch-1 Ed25519 public key!
    std::fs::copy(group_dir.join("mls.sqlite"), group_dir.join("mls.sqlite.bak")).unwrap();
    std::fs::write(group_dir.join("epoch.owner.bak"), alice.join(".git").canonicalize().unwrap().to_str().unwrap()).unwrap();
    std::fs::write(group_dir.join("identity.toml"), &old_id_toml).unwrap();
    mlsgit(&alice, &["sync"]);
    std::fs::write(alice.join("post_lost_ack.txt"), "signed with reconciled key\n").unwrap();
    git(&alice, &["add", "post_lost_ack.txt"]);
    git(&alice, &["commit", "-m", "post lost-ack commit"]);
    mlsgit(&alice, &["verify", "HEAD"]);

    // (4e) Forged commit-message `BoxEnvelope` Ed25519 signature (valid structure, bogus sig!) MUST
    //      be rejected by BOTH `mlsgit verify` AND stateless `mlsgit audit`!
    let head_raw = String::from_utf8(mlsgit_core::git::cat_file_commit(&alice, "HEAD").unwrap()).unwrap();
    let (h_part, b_part) = head_raw.split_once("\n\n").unwrap();
    let mut env_json: serde_json::Value =
        serde_json::from_str(b_part.trim().strip_prefix("mlsgit:box:").unwrap()).unwrap();
    env_json["sig"] = serde_json::Value::String(
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==".into(),
    );
    let bad_msg_commit = format!("{h_part}\n\nmlsgit:box:{}\n", serde_json::to_string(&env_json).unwrap());
    let bad_msg_oid = git_stdin(&alice, &["hash-object", "-t", "commit", "-w", "--stdin"], bad_msg_commit.as_bytes());
    assert!(mlsgit_try(&alice, &["verify", &bad_msg_oid]).is_err());
    assert!(mlsgit_try(&alice, &["audit", "--expect-group-id", &cfg.group_id, "--expect-genesis", &cfg.genesis_oid, &bad_msg_oid]).is_err());

    // (4f) `mlsgit init` on a repo containing a tracked symlink MUST fail cleanly up front!
    let sym_repo = tmp.path().join("sym_repo");
    std::fs::create_dir_all(&sym_repo).unwrap();
    git(&sym_repo, &["init", "-b", "main"]);
    git(&sym_repo, &["config", "user.name", "Sym"]);
    git(&sym_repo, &["config", "user.email", "sym@test"]);
    let target_blob = git_stdin(&sym_repo, &["hash-object", "-w", "--stdin"], b"target.txt");
    git(&sym_repo, &["update-index", "--add", "--cacheinfo", &format!("120000,{target_blob},link.txt")]);
    let sym_err = mlsgit_try(&sym_repo, &["init", "--name", "sym"]).unwrap_err();
    assert!(sym_err.contains("symlink"), "expected clean symlink rejection on init, got: {sym_err}");

    // (4g) SHA-256 Git repository (`git init --object-format=sha256` using `gpgsig-sha256`) MUST
    //      work end-to-end (`init`, multi-commit `verify`, `audit`, `update`) AND reject `gpgsig`!
    let sha256_repo = tmp.path().join("sha256_repo");
    std::fs::create_dir_all(&sha256_repo).unwrap();
    git(&sha256_repo, &["init", "--object-format=sha256", "-b", "main"]);
    git(&sha256_repo, &["config", "user.name", "Sha256"]);
    git(&sha256_repo, &["config", "user.email", "s256@test"]);
    let sha_remote = tmp.path().join("sha256.git");
    git(
        tmp.path(),
        &[
            "init",
            "--bare",
            "--object-format=sha256",
            &sha_remote.to_string_lossy(),
        ],
    );
    git(
        &sha256_repo,
        &["remote", "add", "origin", &sha_remote.to_string_lossy()],
    );
    mlsgit(&sha256_repo, &["init", "--name", "s256"]);
    git(&sha256_repo, &["add", "."]);
    git(&sha256_repo, &["commit", "-m", "init sha256"]);
    std::fs::write(sha256_repo.join("doc.txt"), "sha256 object format secret\n").unwrap();
    git(&sha256_repo, &["add", "doc.txt"]);
    git(&sha256_repo, &["commit", "-m", "second sha256 commit"]);
    git(&sha256_repo, &["push", "origin", "main"]);
    let sha256_head = git(&sha256_repo, &["rev-parse", "HEAD"]);
    assert_eq!(sha256_head.len(), 64, "expected 64-char SHA-256 commit OID");
    mlsgit(&sha256_repo, &["verify", "HEAD"]);
    let s256_cfg = mlsgit_core::config::RepoConfig::read(&sha256_repo.join(".mlsgit/config.toml")).unwrap();
    mlsgit(
        &sha256_repo,
        &["audit", "--expect-group-id", &s256_cfg.group_id, "--expect-genesis", &s256_cfg.genesis_oid, "HEAD"],
    );
    mlsgit(&sha256_repo, &["update"]);
    // Cross-format malleability check: replacing `gpgsig-sha256 ` with `gpgsig ` on a SHA-256 commit MUST fail!
    let s256_raw = String::from_utf8(mlsgit_core::git::cat_file_commit(&sha256_repo, "HEAD").unwrap()).unwrap();
    assert!(s256_raw.contains("\ngpgsig-sha256 "));
    let wrong_hdr = s256_raw.replacen("\ngpgsig-sha256 ", "\ngpgsig ", 1);
    assert!(mlsgit_tcb::seal::parse_git_commit(wrong_hdr.as_bytes()).is_err());

    // (4h) Tampered/unsigned commit on `origin/main` (rejected by `git-remote-mlsgit`) MUST NOT DoS
    //      `mlsgit update` / `mlsgit remove`!
    let helper_bin = std::path::Path::new(env!("CARGO_BIN_EXE_git-remote-mlsgit"));
    let helper_dir = helper_bin.parent().unwrap();
    let mut path_entries = vec![helper_dir.to_path_buf()];
    if let Some(existing) = std::env::var_os("PATH") {
        path_entries.extend(std::env::split_paths(&existing));
    }
    let helper_path = std::env::join_paths(path_entries).unwrap();
    let orig_url = bare.to_string_lossy().to_string();
    git(&alice, &["remote", "set-url", "origin", &format!("mlsgit::{orig_url}")]);
    // Put an unsigned rogue commit directly onto bare `refs/heads/main`!
    let rogue_tree = git(&bare, &["mktree"]);
    let rogue_out = Command::new("git")
        .args(["commit-tree", &rogue_tree, "-m", "unsigned rogue main edit"])
        .current_dir(&bare)
        .env("GIT_AUTHOR_NAME", "Evil")
        .env("GIT_AUTHOR_EMAIL", "e@e")
        .env("GIT_COMMITTER_NAME", "Evil")
        .env("GIT_COMMITTER_EMAIL", "e@e")
        .output()
        .unwrap();
    let rogue_oid = String::from_utf8_lossy(&rogue_out.stdout).trim().to_string();
    git(&bare, &["update-ref", "refs/heads/main", &rogue_oid]);
    let upd_out = Command::new(MLSGIT_BIN)
        .args(["update"])
        .current_dir(&alice)
        .env("PATH", &helper_path)
        .env("MLSGIT_HOME", user_home(&alice))
        .env("MLSGIT_MOCK_KEYCHAIN_DIR", tmp.path().join(".mock-keychain"))
        .output()
        .unwrap();
    assert!(
        upd_out.status.success(),
        "tampered unsigned origin/main MUST NOT DoS `mlsgit update`/`remove`! stderr={}",
        String::from_utf8_lossy(&upd_out.stderr)
    );

    // (4i) Corrupt `commit.mls` pushed to `refs/mlsgit/epoch` (valid Ed25519 `EpochMeta` + valid
    //      outer TLS header, corrupted OpenMLS ciphertext) MUST be rejected by `git-remote-mlsgit`
    //      OpenMLS dry-run BEFORE advancing `REMOTE_EPOCH_REF`, leaving Alice's local checkout unwedged!
    let good_ep_oid = git(&alice, &["rev-parse", "refs/mlsgit/epoch"]);
    let good_ep_meta = mlsgit_core::epoch_log::read_epoch_meta(&alice, &good_ep_oid).unwrap();
    let cfg_alice = mlsgit_core::config::RepoConfig::read(&alice.join(".mlsgit/config.toml")).unwrap();
    let alice_gid = cfg_alice.group_id_bytes().unwrap();
    let alice_state = user_home(&alice).join("groups").join(mlsgit_tcb::aead::hex_encode(&alice_gid));
    let alice_id_rec = mlsgit_core::config::LocalIdentity::read(&alice_state.join("identity.toml")).unwrap();
    let alice_kc = std::fs::read_to_string(
        tmp.path().join(".mock-keychain").join(&alice_id_rec.keychain_account),
    )
    .unwrap();
    let alice_sk = mlsgit_core::keychain::parse_key_hex(alice_kc.trim()).unwrap();
    let alice_p = mlsgit_core::mls::SqliteProvider::open_readonly_memory(&alice_state.join("mls.sqlite"), &alice_sk).unwrap();
    let alice_keys = mlsgit_core::mls::load_signing_keys(&alice_p, &alice_id_rec.public_key_bytes().unwrap()).unwrap();
    // Corrupt last byte of an existing valid `commit.mls` (passes TLS wire-header check, fails OpenMLS!).
    let mut bad_cm = mlsgit_core::git::show_rev_blob(&alice, &good_ep_oid, "commit.mls").unwrap();
    let last_idx = bad_cm.len() - 1;
    bad_cm[last_idx] ^= 0xFF;
    let fake_pk = mlsgit_tcb::archive::wrap_prev_epoch_secret(
        &alice_gid,
        good_ep_meta.epoch + 1,
        &good_ep_meta.epoch_authenticator,
        &[0x33; 32],
        &[0x44; 32],
    )
    .unwrap();
    let chain = mlsgit_core::epoch_log::verify_epoch_chain(&alice, &good_ep_oid, &alice_gid, None).unwrap();
    let next = Roster::next(Some(&chain.last().unwrap().1.roster), &alice_id_rec.member_id, Change::Put(vec![ArchivedMember {
        member_id: alice_id_rec.member_id.clone(), name: alice_id_rec.name.clone(), signature_key: vec![42; 32],
    }])).unwrap();
    let poisoned_ep_oid = mlsgit_core::epoch_log::build_and_write_epoch_commit(
        &alice,
        Some(&good_ep_oid),
        &alice_gid,
        good_ep_meta.epoch + 1,
        &good_ep_meta.epoch_authenticator,
        &good_ep_meta.epoch_authenticator,
        &[0x33; 32],
        &alice_id_rec.member_id,
        &alice_keys,
        next,
        Some(&bad_cm),
        None,
        Some(&fake_pk),
    )
    .unwrap();
    // Publish poisoned epoch onto bare remote and reset Alice's local `refs/mlsgit/epoch` back to `good_ep_oid`.
    git(&alice, &["update-ref", "refs/mlsgit/epoch", &good_ep_oid]);
    let parent = git(&alice, &["rev-parse", "refs/mlsgit/publications"]);
    let bad_log = mlsgit_core::ops::publication::prepare_epoch(
        &alice,
        &cfg.group_id,
        &alice_id_rec.member_id,
        &alice_keys,
        &good_ep_oid,
        &poisoned_ep_oid,
        &parent,
    )
    .unwrap();
    git(
        &alice,
        &[
            "push",
            "--atomic",
            "--no-verify",
            &orig_url,
            &format!("{poisoned_ep_oid}:refs/mlsgit/epoch"),
            &format!("{bad_log}:refs/mlsgit/publications"),
        ],
    );
    // Alice runs `git fetch` over `mlsgit::<bare>`: OpenMLS dry-run MUST reject BEFORE updating `REMOTE_EPOCH_REF`!
    let fetch_poisoned = Command::new("git")
        .args([
            "fetch",
            "origin",
            "refs/mlsgit/epoch:refs/mlsgit/observed-epoch",
        ])
        .current_dir(&alice)
        .env("PATH", &helper_path)
        .env("MLSGIT_HOME", user_home(&alice))
        .env("MLSGIT_MOCK_KEYCHAIN_DIR", tmp.path().join(".mock-keychain"))
        .output()
        .unwrap();
    assert!(!fetch_poisoned.status.success(), "git-remote-mlsgit must reject corrupt commit.mls");
    assert_eq!(
        git(&alice, &["rev-parse", "refs/mlsgit/observed-epoch"]),
        good_ep_oid,
        "REMOTE_EPOCH_REF MUST NOT advance to poisoned commit.mls!"
    );
    // Alice's local checkout stays 100% unwedged (`verify` on pushed commit & `status` still work cleanly)!
    mlsgit(&alice, &["verify", &main_oid]);
    mlsgit(&alice, &["status"]);
    git(&alice, &["remote", "set-url", "origin", &orig_url]);

    // (5) `BoxEnvelope` JSON malleability (pretty-printed / trailing space with identical valid sig) MUST fail!
    let boxed_out = Command::new(MLSGIT_BIN)
        .args(["box", "--context", "test-canon"])
        .current_dir(&alice)
        .env("MLSGIT_HOME", user_home(&alice))
        .env("MLSGIT_MOCK_KEYCHAIN_DIR", tmp.path().join(".mock-keychain"))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            use std::io::Write;
            c.stdin.take().unwrap().write_all(b"secret payload")?;
            c.wait_with_output()
        })
        .unwrap();
    assert!(boxed_out.status.success());
    let env_bytes = boxed_out.stdout.strip_suffix(b"\n").unwrap_or(&boxed_out.stdout);
    assert!(mlsgit_tcb::box_env::validate_structure(env_bytes, 1, &cfg.group_id, None).is_ok());
    let env_pretty = serde_json::to_vec_pretty(&serde_json::from_slice::<serde_json::Value>(env_bytes).unwrap()).unwrap();
    assert!(mlsgit_tcb::box_env::validate_structure(&env_pretty, 1, &cfg.group_id, None).is_err());
    assert!(mlsgit_tcb::box_env::validate_structure(&[env_bytes, b" "].concat(), 1, &cfg.group_id, None).is_err());

    // (6) `SGitChar` `RecordWire` block JSON malleability (pretty-printed JSON / trailing space) MUST fail!
    let raw_blob = mlsgit_core::git::show_rev_blob(&alice, &main_oid, "secret.txt").unwrap();
    let pretty_wire_json = serde_json::to_vec_pretty(&serde_json::from_slice::<serde_json::Value>(&raw_blob).unwrap()).unwrap();
    use mlsgit_tcb::delta::validate_ciphertext_structure;
    assert!(validate_ciphertext_structure(&pretty_wire_json, "secret.txt").is_err());
    assert!(validate_ciphertext_structure(&[raw_blob.as_slice(), b" "].concat(), "secret.txt").is_err());

    // (6b) Large (>256 KiB) UTF-8 file uses fast line-level delta instead of writing a full copy!
    let big_v0 = "line of lockfile data 0123456789abcdef\n".repeat(8_000); // ~312 KiB > 256 KiB
    let big_v1 = format!("{}one added line at bottom\n", big_v0);
    let big_sec = [0x55u8; 32];
    let big_base = mlsgit_tcb::delta::encrypt_full(big_v0.as_bytes(), &big_sec, &gid, "Cargo.lock", 0).unwrap();
    let big_chain = mlsgit_tcb::delta::encrypt_delta(&big_v0, &big_v1, &big_base, &big_sec, &gid, "Cargo.lock", 0, 1).unwrap();
    assert_eq!(mlsgit_tcb::delta::count_deltas(&big_chain), 1, ">256 KiB text edit must produce a line-level delta, not full copy");
    let big_dec = mlsgit_tcb::delta::decrypt_chain(big_chain.as_bytes(), &|_| Ok(big_sec.to_vec()), &gid, "Cargo.lock").unwrap();
    assert_eq!(big_dec, big_v1.as_bytes());
}

#[test]
fn protected_floor_survives_refresh_and_fresh_checkout() {
    let tmp = TempDir::new().unwrap();
    let (bare, alice) = setup_repo(tmp.path());
    let old = git(&alice, &["rev-parse", "HEAD"]);
    std::fs::write(alice.join("next.txt"), "published").unwrap();
    git(&alice, &["add", "next.txt"]);
    git(&alice, &["commit", "-m", "next"]);
    git(&alice, &["push", "origin", "main"]);
    let published = git(&alice, &["rev-parse", "HEAD"]);
    git(&alice, &["remote", "set-url", "origin", &bare.to_string_lossy()]);
    git(&bare, &["update-ref", "refs/heads/main", &old]);
    mlsgit(&alice, &["update"]);
    git(
        &alice,
        &[
            "merge-base",
            "--is-ancestor",
            &published,
            "refs/mlsgit/publications",
        ],
    );
    mlsgit(&alice, &["verify", &old]);

    // Reuse the device identity, not its checkout-local pin.
    std::fs::rename(&alice, tmp.path().join("original")).unwrap();
    git(tmp.path(), &["clone", &bare.to_string_lossy(), "alice"]);
    for args in [&["join"][..], &["verify", "HEAD"], &["verify", "main"], &["verify", "origin/main"], &["audit", "main"]] {
        let err = mlsgit_try(&alice, args).unwrap_err();
        assert!(err.contains("rollback blocked"), "{args:?}: {err}");
    }
    assert_eq!(git(&alice, &["rev-parse", "HEAD"]), old);
}

#[test]
fn poisoned_pending_requests_and_spoofed_credentials() {
    let tmp = TempDir::new().unwrap();
    let (bare, alice) = setup_repo(tmp.path());

    // Malicious display names (ANSI ESC, CR, LF, 8-bit C1 CSI, Bidi RLO, blank, >128B) fail closed.
    let attacker = tmp.path().join("attacker");
    git(tmp.path(), &["clone", &bare.to_string_lossy(), "attacker"]);
    let too_long = "a".repeat(129);
    for bad_name in [
        "Bob\x1b[2J",
        "Bob\rFAKE",
        "Bob\nFAKE",
        "Bob\u{009b}31m",
        "Bob\u{202e}ecila",
        "   ",
        "",
        too_long.as_str(),
    ] {
        assert!(
            mlsgit_try(&attacker, &["join", "--name", bad_name]).is_err(),
            "bad name {bad_name:?} must be rejected"
        );
    }

    // Valid UTF-8 display name succeeds and pushes welcome/<bob_id>.
    let bob = tmp.path().join("bob");
    git(tmp.path(), &["clone", &bare.to_string_lossy(), "bob"]);
    git(&bob, &["config", "user.name", "Bob"]);
    git(&bob, &["config", "user.email", "bob@test"]);
    mlsgit(&bob, &["join", "--name", "José 日本語"]);
    let bob_id = read_member_id(&bob);
    let bob_kp = std::fs::read(bob.join(format!(".mlsgit/pending/{bob_id}.kp"))).unwrap();
    git(&bob, &["push", "-u", "origin", &format!("welcome/{bob_id}")]);

    // Poison bare remote with 3 hostile welcome/* branches: garbage .kp, 32 KiB .kp bomb, mismatched member_id.
    let push_poison_ref = |id: &str, bytes: &[u8]| {
        let blob = git_stdin(&bare, &["hash-object", "-w", "--stdin"], bytes);
        let pending = git_stdin(&bare, &["mktree"], format!("100644 blob {blob}\t{id}.kp\n").as_bytes());
        let dot_mls = git_stdin(&bare, &["mktree"], format!("040000 tree {pending}\tpending\n").as_bytes());
        let root_tree = git_stdin(&bare, &["mktree"], format!("040000 tree {dot_mls}\t.mlsgit\n").as_bytes());
        let commit = Command::new("git")
            .args(["commit-tree", &root_tree, "-m", "poisoned pending"])
            .current_dir(&bare)
            .env("GIT_AUTHOR_NAME", "Troll")
            .env("GIT_AUTHOR_EMAIL", "t@t")
            .env("GIT_COMMITTER_NAME", "Troll")
            .env("GIT_COMMITTER_EMAIL", "t@t")
            .output()
            .unwrap();
        let sha = String::from_utf8(commit.stdout).unwrap().trim().to_string();
        git(&bare, &["update-ref", &format!("refs/heads/welcome/{id}"), &sha]);
    };
    push_poison_ref("troll-bad", b"not a valid tls keypackage");
    push_poison_ref("troll-big", &vec![b'X'; 32_768]);
    push_poison_ref("wrong-id", &bob_kp);

    // `mlsgit ls` MUST NOT be DoSed by poisoned branches; it skips them and lists Bob cleanly.
    let ls_json: serde_json::Value = serde_json::from_str(&mlsgit(&alice, &["ls", "--json"])).unwrap();
    let pending = ls_json["pending"].as_array().unwrap();
    assert_eq!(pending.len(), 1, "only legitimate Bob must appear: {pending:?}");
    assert_eq!(pending[0]["member_id"], bob_id);
    assert_eq!(pending[0]["name"], "José 日本語");

    // Welcoming any poisoned ID fails closed, while welcoming Bob succeeds cleanly.
    for bad in ["troll-bad", "troll-big", "wrong-id", "../escape"] {
        assert!(mlsgit_try(&alice, &["welcome", bad]).is_err(), "{bad} must fail");
    }
    // `verify_welcome_commit` directly rejects oversized, mismatched, subpath, and bad-subject requests.
    for bad_ref in ["refs/heads/welcome/troll-bad", "refs/heads/welcome/troll-big", "refs/heads/welcome/wrong-id"] {
        assert!(mlsgit_core::ops::hooks::verify_welcome_commit(&bare, bad_ref).is_err(), "{bad_ref} must fail");
    }
    // Finding #2: `Roster::next` rejects spoofed names/IDs at the TCB layer.
    for (mid, name) in [("ok-id", "Bob\x1b[31m"), ("ok-id", "Bob\u{202e}x"), ("../bad", "Alice")] {
        let bad = mlsgit_tcb::archive::ArchivedMember {
            member_id: mid.into(), name: name.into(), signature_key: vec![7; 32],
        };
        assert!(mlsgit_tcb::roster::Roster::next(None, mid, mlsgit_tcb::roster::Change::Put(vec![bad])).is_err());
    }
    // Finding #5: `RepoConfig::parse_bytes` rejects unknown fields, wrong group_id size, and bad genesis_oid.
    let good_cfg = std::fs::read_to_string(alice.join(".mlsgit/config.toml")).unwrap();
    assert!(mlsgit_core::config::RepoConfig::parse_bytes(format!("{good_cfg}\nextra = 1\n").as_bytes()).is_err());
    assert!(mlsgit_core::config::RepoConfig::parse_bytes(
        b"version = 1\ngroup_id = \"AAAA\"\ncipher_suite = 77\ncompaction_threshold = 20\n"
    ).is_err());
    assert!(mlsgit_core::config::RepoConfig::parse_bytes(
        b"version = 1\ngroup_id = \"AAAAAAAAAAAAAAAAAAAAAA==\"\ncipher_suite = 77\ncompaction_threshold = 20\ngenesis_oid = \"not-hex\"\n"
    ).is_err());

    // Finding #3: `mlsgit log` scrubs ANSI/CR/C1-CSI/Bidi from commit messages & authors, and
    // is immune to `\x1e`/`\x1f` delimiter spoofing.
    std::fs::write(alice.join("logtest.txt"), "hello\n").unwrap();
    git(&alice, &["add", "logtest.txt"]);
    git(&alice, &["commit", "-m", "ok \x1eFAKE\x1f \x1b[2K\r\u{009b}31m\u{202e}spoof"]);
    // Also create one unsigned commit with ANSI escape in Git author name.
    std::fs::write(alice.join("unsigned.txt"), "x\n").unwrap();
    git(&alice, &["add", "unsigned.txt"]);
    let raw_out = Command::new("git")
        .args(["commit", "--no-gpg-sign", "--no-verify", "-m", "plain \x1b[2K\r\u{202e}"])
        .current_dir(&alice)
        .env("MLSGIT_HOME", user_home(&alice))
        .env("MLSGIT_MOCK_KEYCHAIN_DIR", tmp.path().join(".mock-keychain"))
        .env("GIT_AUTHOR_NAME", "Evil\x1b[2K\u{202e}Author")
        .env("GIT_AUTHOR_EMAIL", "e@e")
        .env("GIT_COMMITTER_NAME", "Evil")
        .env("GIT_COMMITTER_EMAIL", "e@e")
        .output()
        .unwrap();
    assert!(raw_out.status.success(), "{}", String::from_utf8_lossy(&raw_out.stderr));
    for args in [&["log", "-n", "2"][..], &["log", "--oneline", "-n", "2"]] {
        let log_out = mlsgit(&alice, args);
        assert!(!log_out.contains('\x1b') && !log_out.contains('\r') && !log_out.contains('\u{009b}') && !log_out.contains('\u{202e}'),
            "unsanitized control chars in {args:?}: {log_out:?}");
        assert!(log_out.contains("[UNVERIFIED SEAL]"), "badge missing in {args:?}: {log_out}");
    }
    assert_eq!(mlsgit(&alice, &["log", "-n", "2"]).matches("\ncommit ").count() + 1, 2);

    git(&alice, &["reset", "--hard", "HEAD~2"]);
    mlsgit(&alice, &["welcome", &bob_id]);
    mlsgit(&bob, &["join"]);
    mlsgit(&bob, &["verify"]);
}
