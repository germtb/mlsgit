//! Integration tests for mlsgit-core.
//!
//! Each test gets its own TempDir with isolated git repos:
//!   bare.git/   — bare repo as "remote origin"
//!   alice/      — Alice's clone (group creator)
//!   bob/        — Bob's clone (joiner)

use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

use mlsgit_core::filter;
use mlsgit_core::ops::{init, join, remove, seal, sync, verify, welcome};
use mlsgit_core::paths::MlsGitPaths;
use mlsgit_core::storage;

// ────────────────────────────────────────────────────────────────────
// Helper functions
// ────────────────────────────────────────────────────────────────────

/// Run a git command in `dir`, panic on failure.
fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .unwrap_or_else(|e| panic!("failed to run git {:?}: {}", args, e));
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        panic!("git {:?} failed in {}: {}", args, dir.display(), stderr);
    }
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

/// Run a git command that is allowed to fail (returns Result).
fn git_try(dir: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).to_string());
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Create a bare git repo at `parent/bare.git`.
fn create_bare_repo(parent: &Path) -> PathBuf {
    let bare = parent.join("bare.git");
    std::fs::create_dir_all(&bare).unwrap();
    git(&bare, &["init", "--bare"]);
    // Set default branch to main
    git(&bare, &["symbolic-ref", "HEAD", "refs/heads/main"]);
    bare
}

/// Seed the bare repo with an initial commit so clones work.
fn seed_bare_repo(bare: &Path, parent: &Path) {
    let tmp = parent.join("_seed");
    git(parent, &["clone", &bare.to_string_lossy(), "_seed"]);
    git(&tmp, &["config", "user.name", "seed"]);
    git(&tmp, &["config", "user.email", "seed@test.local"]);
    std::fs::write(tmp.join("README.md"), "# test repo\n").unwrap();
    git(&tmp, &["add", "README.md"]);
    git(&tmp, &["commit", "--no-verify", "-m", "initial commit"]);
    git(&tmp, &["push", "origin", "main"]);
    std::fs::remove_dir_all(&tmp).unwrap();
}

/// Clone bare repo into `parent/name`, set user.name and user.email.
fn clone_repo(bare: &Path, parent: &Path, name: &str) -> PathBuf {
    let dir = parent.join(name);
    git(parent, &["clone", &bare.to_string_lossy(), name]);
    git(&dir, &["config", "user.name", name]);
    git(&dir, &["config", "user.email", &format!("{}@test.local", name)]);
    dir
}

/// Override clean/smudge filter to `cat` so we don't invoke the test binary
/// as the mlsgit filter (which wouldn't work in a test context).
fn disable_filter(dir: &Path) {
    git(dir, &["config", "filter.mlsgit.clean", "cat"]);
    git(dir, &["config", "filter.mlsgit.smudge", "cat"]);
    git(dir, &["config", "filter.mlsgit.required", "false"]);
}

/// Replace git hooks with no-op scripts so the pre-commit hook doesn't try
/// to run the test binary as `mlsgit seal`.
fn disable_hooks(dir: &Path) {
    let hooks_dir = dir.join(".git").join("hooks");
    for name in &["pre-commit", "post-merge"] {
        let path = hooks_dir.join(name);
        if path.exists() {
            std::fs::write(&path, "#!/bin/sh\n# mlsgit-managed hook\nexit 0\n").unwrap();
        }
    }
}

/// Get the last commit message.
fn last_commit_message(dir: &Path) -> String {
    git(dir, &["log", "-1", "--format=%s"])
}

/// Get the total number of commits.
fn commit_count(dir: &Path) -> usize {
    let out = git(dir, &["rev-list", "--count", "HEAD"]);
    out.parse().unwrap()
}

/// Read the member ID from identity.toml.
fn read_member_id(dir: &Path) -> String {
    let paths = MlsGitPaths::new(dir);
    let info = storage::identity::read_identity(&paths.identity_toml()).unwrap();
    info.member_id
}

/// Initialize Alice: init + disable_filter + disable_hooks + commit + push. Returns member_id.
fn init_alice(dir: &Path) -> String {
    init::init(dir, "alice").unwrap();
    disable_filter(dir);
    disable_hooks(dir);

    // Stage and commit all mlsgit metadata
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "--no-verify", "-m", "mlsgit init"]);
    git(dir, &["push", "origin", "main"]);

    read_member_id(dir)
}

/// Full environment setup for Alice only.
/// Returns (TempDir, bare_path, alice_dir, alice_member_id).
fn setup_alice() -> (TempDir, PathBuf, PathBuf, String) {
    let tmp = TempDir::new().unwrap();
    let bare = create_bare_repo(tmp.path());
    seed_bare_repo(&bare, tmp.path());
    let alice_dir = clone_repo(&bare, tmp.path(), "alice");
    let alice_id = init_alice(&alice_dir);
    (tmp, bare, alice_dir, alice_id)
}

/// Full environment for Alice + Bob.
/// Returns (TempDir, bare_path, alice_dir, alice_id, bob_dir).
fn setup_alice_and_bob() -> (TempDir, PathBuf, PathBuf, String, PathBuf) {
    let (tmp, bare, alice_dir, alice_id) = setup_alice();
    let bob_dir = clone_repo(&bare, tmp.path(), "bob");
    disable_filter(&bob_dir);
    (tmp, bare, alice_dir, alice_id, bob_dir)
}

/// Perform the full join flow for Bob (Phase 1 + Welcome + Phase 2).
/// Returns bob's member_id.
fn do_join_flow(alice_dir: &Path, bob_dir: &Path) -> String {
    // Phase 1: Bob creates join request
    join::join(bob_dir, Some("bob")).unwrap();
    let bob_id = read_member_id(bob_dir);

    // Copy Bob's pending request to Alice's pending dir
    let bob_paths = MlsGitPaths::new(bob_dir);
    let alice_paths = MlsGitPaths::new(alice_dir);
    let src = bob_paths.pending_request(&bob_id);
    let dst = alice_paths.pending_request(&bob_id);
    std::fs::copy(&src, &dst).unwrap();

    // Alice welcomes Bob
    welcome::welcome(alice_dir, &bob_id).unwrap();

    // Copy welcome file to Bob
    let welcome_src = alice_paths.welcome_file(&bob_id);
    std::fs::create_dir_all(bob_paths.welcome_dir()).unwrap();
    let welcome_dst = bob_paths.welcome_file(&bob_id);
    std::fs::copy(&welcome_src, &welcome_dst).unwrap();

    // Switch Bob back to main before Phase 2 (join phase1 puts him on welcome/* branch)
    git(bob_dir, &["checkout", "main"]);
    // Delete the welcome branch so phase2 doesn't try merge workflow
    let welcome_branch = format!("welcome/{}", bob_id);
    let _ = git_try(bob_dir, &["branch", "-D", &welcome_branch]);

    // Remove Bob's identity + key state so Phase 2 re-detects welcome file
    // Actually Phase 2 needs identity to exist but no mls_state.
    // Phase 1 already wrote identity. Phase 2 checks: has_identity && !has_mls_state.
    // So we just need to call join(None) which triggers phase 2.
    join::join(bob_dir, None).unwrap();
    disable_filter(bob_dir);
    disable_hooks(bob_dir);

    bob_id
}

// ────────────────────────────────────────────────────────────────────
// Test 1: Gap 8 — hooks installed after init
// ────────────────────────────────────────────────────────────────────

#[test]
fn test_gap8_hooks_installed_after_init() {
    // Don't use setup_alice() — it calls disable_hooks() which replaces the hook content.
    // Instead, init manually and check hooks before disabling.
    let tmp = TempDir::new().unwrap();
    let bare = create_bare_repo(tmp.path());
    seed_bare_repo(&bare, tmp.path());
    let alice_dir = clone_repo(&bare, tmp.path(), "alice");
    init::init(&alice_dir, "alice").unwrap();

    let hooks_dir = alice_dir.join(".git").join("hooks");

    // pre-commit hook
    let pre_commit = hooks_dir.join("pre-commit");
    assert!(pre_commit.exists(), "pre-commit hook should exist");
    let content = std::fs::read_to_string(&pre_commit).unwrap();
    assert!(
        content.contains("# mlsgit-managed hook"),
        "pre-commit should have mlsgit marker"
    );
    assert!(content.contains("seal"), "pre-commit should run seal");

    // post-merge hook
    let post_merge = hooks_dir.join("post-merge");
    assert!(post_merge.exists(), "post-merge hook should exist");
    let content = std::fs::read_to_string(&post_merge).unwrap();
    assert!(
        content.contains("# mlsgit-managed hook"),
        "post-merge should have mlsgit marker"
    );
    assert!(content.contains("verify"), "post-merge should run verify");

    // Check executable permission (Unix only)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&pre_commit).unwrap().permissions().mode();
        assert!(mode & 0o111 != 0, "pre-commit should be executable");
        let mode = std::fs::metadata(&post_merge).unwrap().permissions().mode();
        assert!(mode & 0o111 != 0, "post-merge should be executable");
    }
}

// ────────────────────────────────────────────────────────────────────
// Test 2: Gap 3 — join phase 1 creates welcome branch
// ────────────────────────────────────────────────────────────────────

#[test]
fn test_gap3_join_phase1_creates_welcome_branch() {
    let (_tmp, _bare, _alice_dir, _alice_id, bob_dir) = setup_alice_and_bob();

    // Bob phase 1
    join::join(&bob_dir, Some("bob")).unwrap();
    let bob_id = read_member_id(&bob_dir);

    // Check current branch starts with "welcome/"
    let branch = git(&bob_dir, &["rev-parse", "--abbrev-ref", "HEAD"]);
    assert!(
        branch.starts_with("welcome/"),
        "branch should be welcome/*, got: {}",
        branch
    );
    assert!(
        branch.contains(&bob_id),
        "branch should contain bob's member_id"
    );

    // Check pending request exists
    let paths = MlsGitPaths::new(&bob_dir);
    let pending = paths.pending_request(&bob_id);
    assert!(pending.exists(), "pending request should exist");
    let info = storage::pending::read_pending(&pending).unwrap();
    assert_eq!(info.name, "bob");
    assert!(!info.keypackage.is_empty(), "keypackage should not be empty");
}

// ────────────────────────────────────────────────────────────────────
// Test 3: Gap 2 — welcome auto-commits
// ────────────────────────────────────────────────────────────────────

#[test]
fn test_gap2_welcome_auto_commits() {
    let (_tmp, _bare, alice_dir, _alice_id, bob_dir) = setup_alice_and_bob();

    // Bob phase 1
    join::join(&bob_dir, Some("bob")).unwrap();
    let bob_id = read_member_id(&bob_dir);

    // Copy pending request to Alice
    let bob_paths = MlsGitPaths::new(&bob_dir);
    let alice_paths = MlsGitPaths::new(&alice_dir);
    std::fs::copy(
        bob_paths.pending_request(&bob_id),
        alice_paths.pending_request(&bob_id),
    )
    .unwrap();

    let count_before = commit_count(&alice_dir);

    // Alice welcomes Bob
    welcome::welcome(&alice_dir, &bob_id).unwrap();

    let count_after = commit_count(&alice_dir);
    assert!(
        count_after > count_before,
        "welcome should auto-commit: before={}, after={}",
        count_before,
        count_after
    );

    let msg = last_commit_message(&alice_dir);
    assert!(
        msg.contains("mlsgit: welcome member"),
        "commit message should contain 'mlsgit: welcome member', got: {}",
        msg
    );
}

// ────────────────────────────────────────────────────────────────────
// Test 4: Gap 2 — remove auto-commits
// ────────────────────────────────────────────────────────────────────

#[test]
fn test_gap2_remove_auto_commits() {
    let (_tmp, _bare, alice_dir, _alice_id, bob_dir) = setup_alice_and_bob();

    let bob_id = do_join_flow(&alice_dir, &bob_dir);

    // Push Alice's welcome commit so state is consistent
    let _ = git_try(&alice_dir, &["push", "origin", "main"]);

    let count_before = commit_count(&alice_dir);

    // Alice removes Bob
    remove::remove(&alice_dir, &bob_id).unwrap();

    let count_after = commit_count(&alice_dir);
    assert!(
        count_after > count_before,
        "remove should auto-commit: before={}, after={}",
        count_before,
        count_after
    );

    let msg = last_commit_message(&alice_dir);
    assert!(
        msg.contains("mlsgit: remove member"),
        "commit message should contain 'mlsgit: remove member', got: {}",
        msg
    );
}

// ────────────────────────────────────────────────────────────────────
// Test 5: Gap 5 + Gap 6 — merkle manifest has parent_commit and group_id
// ────────────────────────────────────────────────────────────────────

#[test]
fn test_gap5_gap6_merkle_manifest_fields() {
    let (_tmp, _bare, alice_dir, _alice_id) = setup_alice();

    // Add a file and commit so there's content to seal
    std::fs::write(alice_dir.join("hello.txt"), "hello world").unwrap();
    git(&alice_dir, &["add", "hello.txt"]);
    git(&alice_dir, &["commit", "--no-verify", "-m", "add hello"]);

    let head = git(&alice_dir, &["rev-parse", "HEAD"]);

    // Seal
    seal::seal(&alice_dir).unwrap();

    // Read manifest
    let paths = MlsGitPaths::new(&alice_dir);
    let manifest = storage::merkle_io::read_merkle(&paths.merkle_toml()).unwrap();

    // Gap 6: parent_commit should match HEAD
    assert!(
        manifest.parent_commit.is_some(),
        "parent_commit should be present"
    );
    assert_eq!(
        manifest.parent_commit.as_deref().unwrap(),
        head,
        "parent_commit should match HEAD"
    );

    // Gap 5: group_id should start with "mlsgit-"
    assert!(
        manifest.group_id.is_some(),
        "group_id should be present"
    );
    assert!(
        manifest.group_id.as_ref().unwrap().starts_with("mlsgit-"),
        "group_id should start with 'mlsgit-', got: {}",
        manifest.group_id.as_ref().unwrap()
    );
}

// ────────────────────────────────────────────────────────────────────
// Test 6: Gap 7 — member TOML has public_key
// ────────────────────────────────────────────────────────────────────

#[test]
fn test_gap7_member_toml_has_public_key() {
    let (_tmp, _bare, alice_dir, alice_id, bob_dir) = setup_alice_and_bob();

    let bob_id = do_join_flow(&alice_dir, &bob_dir);

    let alice_paths = MlsGitPaths::new(&alice_dir);

    // Alice's own member TOML
    let alice_member = storage::members::read_member(&alice_paths.member_toml(&alice_id)).unwrap();
    assert!(
        alice_member.public_key.is_some(),
        "Alice's member TOML should have public_key"
    );
    let alice_pk = alice_member.public_key.unwrap();
    assert!(!alice_pk.is_empty(), "Alice's public_key should not be empty");

    // Decode to verify it's valid base64 and 32 bytes
    let alice_pk_bytes = base64_decode(&alice_pk);
    assert_eq!(
        alice_pk_bytes.len(),
        32,
        "Alice's public key should be 32 bytes, got {}",
        alice_pk_bytes.len()
    );

    // Bob's member TOML (as seen by Alice)
    let bob_member = storage::members::read_member(&alice_paths.member_toml(&bob_id)).unwrap();
    assert!(
        bob_member.public_key.is_some(),
        "Bob's member TOML should have public_key"
    );
    let bob_pk = bob_member.public_key.unwrap();
    let bob_pk_bytes = base64_decode(&bob_pk);
    assert_eq!(
        bob_pk_bytes.len(),
        32,
        "Bob's public key should be 32 bytes, got {}",
        bob_pk_bytes.len()
    );

    // Keys should be different
    assert_ne!(alice_pk, bob_pk, "Alice and Bob should have different public keys");
}

/// Decode standard base64 (panics on failure).
fn base64_decode(s: &str) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .unwrap_or_else(|e| panic!("invalid base64 '{}': {}", &s[..s.len().min(20)], e))
}

// ────────────────────────────────────────────────────────────────────
// Test 7: Gap 7 — verify uses author's key (seal then verify same user)
// ────────────────────────────────────────────────────────────────────

#[test]
fn test_gap7_verify_uses_author_key() {
    let (_tmp, _bare, alice_dir, alice_id) = setup_alice();

    // Add a file and commit
    std::fs::write(alice_dir.join("data.txt"), "some data").unwrap();
    git(&alice_dir, &["add", "data.txt"]);
    git(&alice_dir, &["commit", "--no-verify", "-m", "add data"]);

    // Seal
    seal::seal(&alice_dir).unwrap();
    git(&alice_dir, &["add", ".mlsgit/merkle.toml"]);
    git(&alice_dir, &["commit", "--no-verify", "-m", "seal"]);

    // Verify should succeed
    verify::verify(&alice_dir).unwrap();

    // Check manifest author resolves to member TOML
    let paths = MlsGitPaths::new(&alice_dir);
    let manifest = storage::merkle_io::read_merkle(&paths.merkle_toml()).unwrap();
    assert_eq!(manifest.author, alice_id);
    assert!(
        paths.member_toml(&manifest.author).exists(),
        "author's member TOML should exist"
    );
}

// ────────────────────────────────────────────────────────────────────
// Test 8: Gap 7 — verify cross-user (Alice seals, Alice verifies,
//          Bob's member TOML also has key)
// ────────────────────────────────────────────────────────────────────

#[test]
fn test_gap7_verify_cross_user() {
    let (_tmp, _bare, alice_dir, _alice_id, bob_dir) = setup_alice_and_bob();

    let bob_id = do_join_flow(&alice_dir, &bob_dir);

    // Alice adds a file
    std::fs::write(alice_dir.join("secret.txt"), "classified").unwrap();
    git(&alice_dir, &["add", "secret.txt"]);
    git(&alice_dir, &["commit", "--no-verify", "-m", "add secret"]);

    // Seal as Alice
    seal::seal(&alice_dir).unwrap();
    git(&alice_dir, &["add", ".mlsgit/merkle.toml"]);
    git(&alice_dir, &["commit", "--no-verify", "-m", "seal"]);

    // Alice verifies (uses author's key from member TOML)
    verify::verify(&alice_dir).unwrap();

    // Confirm Bob's member TOML exists and has a public key on Alice's side
    let alice_paths = MlsGitPaths::new(&alice_dir);
    let bob_member = storage::members::read_member(&alice_paths.member_toml(&bob_id)).unwrap();
    assert!(
        bob_member.public_key.is_some(),
        "Bob's member TOML on Alice's side should have public_key"
    );
}

// ────────────────────────────────────────────────────────────────────
// Test 9: Gap 4 — merkle module doc comment
// ────────────────────────────────────────────────────────────────────

#[test]
fn test_gap4_merkle_module_doc_comment() {
    let source = include_str!("../src/crypto/merkle.rs");
    assert!(
        source.starts_with("//!"),
        "merkle.rs should start with a module doc comment (//!)"
    );
    // Check it mentions SHA-256 (the key design rationale)
    let lower = source.to_lowercase();
    assert!(
        lower.contains("sha-256") || lower.contains("sha256"),
        "merkle.rs doc comment should mention SHA-256"
    );
}

// ────────────────────────────────────────────────────────────────────
// Test 10: Gap 8 — hooks installed after join (phase 2)
// ────────────────────────────────────────────────────────────────────

#[test]
fn test_gap8_hooks_installed_after_join() {
    let (_tmp, _bare, alice_dir, _alice_id, bob_dir) = setup_alice_and_bob();

    let _bob_id = do_join_flow(&alice_dir, &bob_dir);

    let hooks_dir = bob_dir.join(".git").join("hooks");

    let pre_commit = hooks_dir.join("pre-commit");
    assert!(pre_commit.exists(), "pre-commit hook should exist after join");
    let content = std::fs::read_to_string(&pre_commit).unwrap();
    assert!(
        content.contains("# mlsgit-managed hook"),
        "pre-commit should have mlsgit marker after join"
    );

    let post_merge = hooks_dir.join("post-merge");
    assert!(post_merge.exists(), "post-merge hook should exist after join");
    let content = std::fs::read_to_string(&post_merge).unwrap();
    assert!(
        content.contains("# mlsgit-managed hook"),
        "post-merge should have mlsgit marker after join"
    );
}

// ────────────────────────────────────────────────────────────────────
// Test 11: Gap 1 — remote branch deleted after join phase 2
// ────────────────────────────────────────────────────────────────────

#[test]
fn test_gap1_remote_branch_deleted() {
    let (_tmp, bare, alice_dir, _alice_id, bob_dir) = setup_alice_and_bob();

    // Bob phase 1 — creates welcome/* branch
    join::join(&bob_dir, Some("bob")).unwrap();
    let bob_id = read_member_id(&bob_dir);
    let welcome_branch = format!("welcome/{}", bob_id);

    // Push the welcome branch to bare so it exists remotely
    git(&bob_dir, &["add", "-A"]);
    git(
        &bob_dir,
        &["commit", "--no-verify", "-m", "join request"],
    );
    git(
        &bob_dir,
        &["push", "-u", "origin", &welcome_branch],
    );

    // Verify branch exists on bare
    let branches = git(&bare, &["branch"]);
    assert!(
        branches.contains("welcome/"),
        "welcome branch should exist on bare before join phase 2"
    );

    // Copy pending request to Alice, Alice welcomes
    let bob_paths = MlsGitPaths::new(&bob_dir);
    let alice_paths = MlsGitPaths::new(&alice_dir);
    std::fs::copy(
        bob_paths.pending_request(&bob_id),
        alice_paths.pending_request(&bob_id),
    )
    .unwrap();
    welcome::welcome(&alice_dir, &bob_id).unwrap();

    // Copy welcome file to Bob
    std::fs::create_dir_all(bob_paths.welcome_dir()).unwrap();
    std::fs::copy(
        alice_paths.welcome_file(&bob_id),
        bob_paths.welcome_file(&bob_id),
    )
    .unwrap();

    // Bob phase 2 — should delete the welcome branch
    join::join(&bob_dir, None).unwrap();
    disable_filter(&bob_dir);

    // Check bare repo no longer has the welcome branch
    let branches = git(&bare, &["branch"]);
    assert!(
        !branches.contains("welcome/"),
        "welcome branch should be deleted from bare after join phase 2, got: {}",
        branches
    );
}

// ────────────────────────────────────────────────────────────────────
// Test 12: Full lifecycle — seal then verify
// ────────────────────────────────────────────────────────────────────

#[test]
fn test_full_lifecycle_seal_verify() {
    let (_tmp, _bare, alice_dir, alice_id) = setup_alice();

    // Create multiple files
    std::fs::write(alice_dir.join("file1.txt"), "content one").unwrap();
    std::fs::write(alice_dir.join("file2.txt"), "content two").unwrap();
    git(&alice_dir, &["add", "file1.txt", "file2.txt"]);
    git(&alice_dir, &["commit", "--no-verify", "-m", "add files"]);

    // Seal
    seal::seal(&alice_dir).unwrap();
    git(&alice_dir, &["add", ".mlsgit/merkle.toml"]);
    git(&alice_dir, &["commit", "--no-verify", "-m", "seal"]);

    // Read manifest and check all fields
    let paths = MlsGitPaths::new(&alice_dir);
    let manifest = storage::merkle_io::read_merkle(&paths.merkle_toml()).unwrap();

    assert!(!manifest.root_hash.is_empty(), "root_hash should not be empty");
    assert_eq!(manifest.root_hash.len(), 64, "root_hash should be 64-char hex");
    assert!(!manifest.signature.is_empty(), "signature should not be empty");
    assert_eq!(manifest.author, alice_id);
    assert!(manifest.file_count >= 2, "file_count should be >= 2");
    assert!(manifest.group_id.is_some(), "group_id should be present");
    assert!(
        manifest.group_id.as_ref().unwrap().starts_with("mlsgit-"),
        "group_id should start with 'mlsgit-'"
    );
    assert!(manifest.parent_commit.is_some(), "parent_commit should be present");
    assert!(
        !manifest.parent_commit.as_ref().unwrap().is_empty(),
        "parent_commit should not be empty"
    );

    // Verify
    verify::verify(&alice_dir).unwrap();
}

// ────────────────────────────────────────────────────────────────────
// Test 13: Gap 9 — sync after welcome
// ────────────────────────────────────────────────────────────────────

#[test]
fn test_gap9_sync() {
    let (_tmp, _bare, alice_dir, _alice_id, bob_dir) = setup_alice_and_bob();

    let bob_id = do_join_flow(&alice_dir, &bob_dir);

    // Alice pushes her state (which includes the welcome commit with epoch-advancing data)
    let _ = git_try(&alice_dir, &["push", "origin", "main"]);

    // Bob pulls Alice's changes to get the commit files
    let _ = git_try(&bob_dir, &["pull", "--ff-only", "origin", "main"]);

    // Bob syncs — should not error even though epoch has advanced
    // The sync processes commit files and updates local MLS state
    let result = sync::sync(&bob_dir);
    assert!(
        result.is_ok(),
        "sync should succeed after welcome, got: {:?}",
        result.err()
    );

    // Verify Bob is still a valid member by checking identity exists
    let bob_paths = MlsGitPaths::new(&bob_dir);
    assert!(bob_paths.mls_state().exists(), "Bob should still have MLS state after sync");

    // Bob's member TOML should exist on Alice's side
    let alice_paths = MlsGitPaths::new(&alice_dir);
    assert!(
        alice_paths.member_toml(&bob_id).exists(),
        "Bob's member TOML should exist on Alice's side"
    );
}

// ────────────────────────────────────────────────────────────────────
// Test 14: Crash recovery — stale mls_state after welcome
// ────────────────────────────────────────────────────────────────────

#[test]
fn test_crash_recovery_welcome() {
    let (_tmp, _bare, alice_dir, _alice_id, bob_dir) = setup_alice_and_bob();

    let alice_paths = MlsGitPaths::new(&alice_dir);

    // Save Alice's mls_state and epoch before welcome
    let stale_state = std::fs::read_to_string(alice_paths.mls_state()).unwrap();
    let pre_welcome_epoch = storage::epoch::read_epoch(&alice_paths.epoch_toml()).unwrap().current;

    // Do full join flow (welcome advances Alice's epoch)
    let _bob_id = do_join_flow(&alice_dir, &bob_dir);

    // Verify epoch actually advanced
    let epoch_info = storage::epoch::read_epoch(&alice_paths.epoch_toml()).unwrap();
    assert!(
        epoch_info.current > pre_welcome_epoch,
        "epoch should have advanced after welcome"
    );

    // Simulate crash: overwrite Alice's mls_state with the stale pre-welcome version
    storage::state::write_mls_state(&alice_paths.mls_state(), &stale_state).unwrap();

    // load_state should recover by detecting stale mls_state and copying from group_state
    let state = filter::load_state(&alice_paths).unwrap();
    assert!(state.is_some(), "load_state should succeed after recovery");

    let state = state.unwrap();
    assert_eq!(
        state.epoch, epoch_info.current,
        "recovered epoch should match committed epoch (got {} expected {})",
        state.epoch, epoch_info.current
    );
}

// ────────────────────────────────────────────────────────────────────
// Test 15: Crash recovery — stale mls_state after remove
// ────────────────────────────────────────────────────────────────────

#[test]
fn test_crash_recovery_remove() {
    let (_tmp, _bare, alice_dir, _alice_id, bob_dir) = setup_alice_and_bob();

    let alice_paths = MlsGitPaths::new(&alice_dir);

    // Do full join flow first
    let bob_id = do_join_flow(&alice_dir, &bob_dir);

    // Push Alice's welcome commit so state is consistent
    let _ = git_try(&alice_dir, &["push", "origin", "main"]);

    // Save Alice's mls_state before remove
    let stale_state = std::fs::read_to_string(alice_paths.mls_state()).unwrap();
    let pre_remove_epoch = storage::epoch::read_epoch(&alice_paths.epoch_toml()).unwrap().current;

    // Alice removes Bob
    remove::remove(&alice_dir, &bob_id).unwrap();

    // Verify epoch advanced after remove
    let epoch_info = storage::epoch::read_epoch(&alice_paths.epoch_toml()).unwrap();
    assert!(
        epoch_info.current > pre_remove_epoch,
        "epoch should have advanced after remove"
    );

    // Simulate crash: overwrite Alice's mls_state with the stale pre-remove version
    storage::state::write_mls_state(&alice_paths.mls_state(), &stale_state).unwrap();

    // load_state should recover by detecting stale mls_state and copying from group_state
    let state = filter::load_state(&alice_paths).unwrap();
    assert!(state.is_some(), "load_state should succeed after recovery");

    let state = state.unwrap();
    assert_eq!(
        state.epoch, epoch_info.current,
        "recovered epoch should match committed epoch (got {} expected {})",
        state.epoch, epoch_info.current
    );
}
