//! Compare observable Git state, not commit IDs, ciphertext nonces or hook output.
use super::*;
use std::{
    collections::{BTreeMap, HashSet},
    fs,
};

const FILES: [&str; 3] = ["notes", "with space", "data.bin"];

fn bytes(repo: &Path, args: &[&str]) -> Vec<u8> {
    let out = run_cmd(repo, "git", args);
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

// Both commands emit mode, (kind), oid, (stage), TAB, path, NUL.
fn entries(repo: &Path, tree: &str) -> BTreeMap<(String, String, String), String> {
    let out = if tree == "index" {
        bytes(repo, &["ls-files", "--stage", "-z"])
    } else {
        bytes(repo, &["ls-tree", "-rz", tree])
    };
    std::str::from_utf8(&out)
        .unwrap()
        .split_terminator('\0')
        .filter_map(|line| {
            let (header, path) = line.split_once('\t').unwrap();
            if matches!(path, ".gitignore" | ".gitattributes") || path.starts_with(".mlsgit/") {
                return None;
            }
            let mut fields = header.split_whitespace();
            let mode = fields.next().unwrap();
            let a = fields.next().unwrap();
            let b = fields.next().unwrap();
            let (oid, stage) = if tree == "index" { (a, b) } else { (b, a) };
            Some((
                (path.to_string(), mode.to_string(), stage.to_string()),
                oid.to_string(),
            ))
        })
        .collect()
}

// Only conflict labels vary by driver; keep the bodies, delimiters and final LF intact.
fn normalize_conflict_labels(plain: &mut Vec<u8>) {
    let Ok(text) = std::str::from_utf8(plain) else {
        return;
    };
    *plain = text
        .split_inclusive('\n')
        .map(|line| {
            if line.starts_with("<<<<<<< ") && line.ends_with('\n') {
                "<<<<<<< ours\n"
            } else if line.starts_with(">>>>>>> ") && line.ends_with('\n') {
                ">>>>>>> theirs\n"
            } else {
                line
            }
        })
        .collect::<String>()
        .into_bytes();
}

struct Pair {
    plain: PathBuf,
    encrypted: PathBuf,
    // A blob ID is immutable. Only skip pairs already compared at the same path.
    checked: HashSet<(String, String, String)>,
}

impl Pair {
    fn new(tmp: &Path) -> Self {
        let (_, encrypted) = setup_bare_and_alice(tmp);
        let plain = tmp.join("plain");
        fs::create_dir(&plain).unwrap();
        git(&plain, &["init", "-b", "main"]);
        git(&plain, &["config", "user.name", "Alice"]);
        git(&plain, &["config", "user.email", "alice@test.local"]);
        git(&plain, &["config", "core.autocrlf", "false"]);
        git(&plain, &["config", "commit.gpgsign", "false"]);
        git(&plain, &["commit", "--allow-empty", "-m", "init"]);
        let mut pair = Self {
            plain,
            encrypted,
            checked: Default::default(),
        };
        for dir in [&pair.plain, &pair.encrypted] {
            fs::write(dir.join("notes"), b"start\nmiddle\nend\n").unwrap();
            fs::write(dir.join("with space"), b"other\n").unwrap();
            fs::write(dir.join("data.bin"), b"\0\xfforiginal").unwrap();
        }
        pair.git(&["add", "."]);
        pair.git(&["commit", "-m", "base"]);
        pair
    }

    fn check(&mut self) {
        let (a, b) = (&self.plain, &self.encrypted);
        let branch = ["rev-parse", "--abbrev-ref", "HEAD"];
        assert_eq!(git(a, &branch), git(b, &branch), "branch");
        let args = [
            "--no-optional-locks",
            "status",
            "--porcelain=v1",
            "--no-renames",
            "-z",
        ];
        let status = |dir: &Path| String::from_utf8(bytes(dir, &args)).unwrap();
        let expected = status(a);
        let actual_status = status(b);

        fn worktree(root: &Path, dir: &Path, files: &mut BTreeMap<String, Vec<u8>>) {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                let name = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .replace(std::path::MAIN_SEPARATOR, "/");
                if matches!(
                    name.as_str(),
                    ".git" | ".mlsgit" | ".gitignore" | ".gitattributes"
                ) {
                    continue;
                }
                if path.is_dir() {
                    worktree(root, &path, files);
                } else {
                    files.insert(name, fs::read(path).unwrap());
                }
            }
        }
        let mut plain = BTreeMap::new();
        let mut encrypted = BTreeMap::new();
        worktree(a, a, &mut plain);
        worktree(b, b, &mut encrypted);
        for line in expected.split_terminator('\0') {
            if let Some(path) = line
                .strip_prefix("UU ")
                .or_else(|| line.strip_prefix("AA "))
            {
                normalize_conflict_labels(plain.get_mut(path).unwrap());
            }
        }
        assert_eq!(plain, encrypted, "worktree");
        #[cfg(unix)]
        for path in plain.keys() {
            use std::os::unix::fs::PermissionsExt;
            let executable =
                |repo: &Path| fs::metadata(repo.join(path)).unwrap().permissions().mode() & 0o100;
            assert_eq!(executable(a), executable(b), "worktree mode: {path}");
        }
        // A failed pop can leave work only in an older stash or its untracked parent.
        let snapshots = |repo: &Path| {
            let mut trees = vec!["index".to_owned(), "HEAD".to_owned()];
            for (i, parents) in git(repo, &["stash", "list", "--format=%P"])
                .lines()
                .enumerate()
            {
                let name = format!("refs/stash@{{{i}}}");
                trees.push(name.clone());
                for n in 1..=parents.split_whitespace().count() {
                    trees.push(format!("{name}^{n}"));
                }
            }
            trees
        };
        let trees = snapshots(a);
        assert_eq!(trees, snapshots(b), "stash stack");
        for tree in &trees {
            let expected = entries(a, tree);
            let actual = entries(b, tree);
            assert!(
                expected.keys().eq(actual.keys()),
                "{tree} modes, paths or stages: {expected:?} vs {actual:?}"
            );
            for (entry, oid) in expected {
                let path = entry.0.as_str();
                let encrypted = &actual[&entry];
                let key = (path.into(), oid.clone(), encrypted.clone());
                if self.checked.contains(&key) {
                    continue;
                }
                let raw = bytes(b, &["cat-file", "blob", encrypted]);
                let embedded = mlsgit_tcb::delta::peek_path(&raw).expect("unencrypted blob");
                if embedded == path {
                    self.checked.insert(key);
                } else {
                    // `git mv` keeps the old blob until the pre-commit hook rebinds it.
                    let base = if tree == "index" {
                        assert_eq!(entry.2, "0");
                        "HEAD".to_owned()
                    } else {
                        assert!(
                            tree.starts_with("refs/stash"),
                            "{tree}: {path} bound to {embedded}"
                        );
                        let stash = tree.split('^').next().unwrap();
                        assert_eq!(
                            git(b, &["rev-parse", &format!("{stash}^2:{path}")]),
                            *encrypted
                        );
                        format!("{stash}^1")
                    };
                    assert_eq!(
                        git(b, &["rev-parse", &format!("{base}:{embedded}")]),
                        *encrypted
                    );
                }
                let filters = [
                    "cat-file",
                    "--filters",
                    &format!("--path={path}"),
                    encrypted,
                ];
                assert_eq!(
                    bytes(a, &["cat-file", "blob", &oid]),
                    bytes(b, &filters),
                    "{tree}: {path}"
                );
            }
        }
        assert_eq!(expected, actual_status, "status");
    }

    fn git(&mut self, args: &[&str]) {
        assert!(self.try_git(args), "ordinary Git rejected {args:?}");
    }

    fn try_git(&mut self, args: &[&str]) -> bool {
        eprintln!("git {args:?}");
        let a = run_cmd(&self.plain, "git", args);
        let b = run_cmd(&self.encrypted, "git", args);
        assert_eq!(
            a.status.success(),
            b.status.success(),
            "plain: {}\nmlsgit: {}",
            String::from_utf8_lossy(&a.stderr),
            String::from_utf8_lossy(&b.stderr)
        );
        if !a.status.success() {
            eprintln!("both rejected: {}", String::from_utf8_lossy(&a.stderr));
        }
        self.check();
        a.status.success()
    }

    fn write(&mut self, path: &str, content: &[u8]) {
        eprintln!("write {path:?} {content:?}");
        fs::write(self.plain.join(path), content).unwrap();
        fs::write(self.encrypted.join(path), content).unwrap();
        self.check();
    }
}

fn seed() -> u64 {
    std::env::var("MLSGIT_DIFF_SEED").map_or(3, |s| s.parse().unwrap())
}

#[test]
fn random_worktree() {
    let seed = seed();
    let steps: usize = std::env::var("MLSGIT_DIFF_STEPS").map_or(20, |s| s.parse().unwrap());
    eprintln!("MLSGIT_DIFF_SEED={seed} MLSGIT_DIFF_STEPS={steps}");
    let mut rng = rng::Rng::new(seed);
    let tmp = TempDir::new().unwrap();
    let mut pair = Pair::new(tmp.path());
    pair.git(&["branch", "side"]);
    for i in 0..steps {
        let path = FILES[rng.gen_range(FILES.len())];
        eprintln!("step {i}");
        let args: &[&str] = match rng.gen_range(16) {
            0..=4 => {
                let binary = [0, 255, i as u8];
                let text = format!("edit {i}\n");
                let edit = if path == "data.bin" {
                    &binary[..]
                } else {
                    text.as_bytes()
                };
                pair.write(path, edit);
                continue;
            }
            5..=6 => &["add", path],
            7 => &["add", "-A"],
            8 => &["reset", "--mixed", "HEAD"],
            9 => &["restore", path],
            10 => &["restore", "--staged", path],
            11 => &["commit", "-m", "snapshot"],
            12 => &["stash", "push"],
            13 => &["stash", "pop", "--index"],
            14 => &["checkout", "main"],
            _ => &["checkout", "side"],
        };
        if !pair.try_git(args) && !git(&pair.plain, &["ls-files", "-u"]).is_empty() {
            // Resolve before a random git add can commit driver-specific marker labels.
            pair.git(&["reset", "--hard", "HEAD"]);
        }
    }
}

#[test]
fn identical_binary_edits_on_both_branches() {
    let tmp = TempDir::new().unwrap();
    let mut pair = Pair::new(tmp.path());
    pair.git(&["branch", "side"]);
    for branch in ["side", "main"] {
        pair.git(&["checkout", branch]);
        pair.write("data.bin", b"\0\xffsame content");
        pair.git(&["commit", "-am", branch]);
    }
    pair.git(&["merge", "--no-commit", "side"]);
    pair.git(&["commit", "-m", "merge"]);
}

#[test]
fn binary_stash_conflict_with_unstaged_edits() {
    let tmp = TempDir::new().unwrap();
    let mut pair = Pair::new(tmp.path());
    pair.write("data.bin", b"\0\xffstash");
    pair.git(&["stash", "push"]);
    pair.write("data.bin", b"\0\xffstaged");
    pair.git(&["add", "data.bin"]);
    pair.write("data.bin", b"\0\xffunstaged");
    assert!(!pair.try_git(&["stash", "pop", "--index"]));
}

#[cfg(all(feature = "fs-faults", debug_assertions, unix))]
#[test]
fn stash_and_conflict_recovery_across_rotation() {
    let tmp = TempDir::new().unwrap();
    let mut pair = Pair::new(tmp.path());
    git(&pair.encrypted, &["push", "origin", "main"]);
    pair.write("notes", b"staged");
    pair.git(&["add", "notes"]);
    let staged = git(&pair.encrypted, &["rev-parse", ":notes"]);
    pair.write("notes", b"unstaged");
    pair.git(&["stash", "push"]);
    let crash = |dir: &Path, fault| {
        let out = fs_faults::injected(dir, "update", fault);
        assert_eq!(
            out.status.code(),
            Some(86),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    crash(&pair.encrypted, "crash:accepted:publication");
    mlsgit(&pair.encrypted, &["sync"]);
    pair.checked.clear();
    pair.check();
    pair.git(&["stash", "pop", "--index"]);
    assert_eq!(git(&pair.encrypted, &["rev-parse", ":notes"]), staged);
    pair.git(&["reset", "--mixed", "HEAD"]);
    pair.git(&["checkout", "-b", "side"]);
    pair.write("notes", b"side\n");
    pair.git(&["commit", "-am", "side"]);
    pair.git(&["checkout", "main"]);
    pair.write("notes", b"main\n");
    pair.git(&["commit", "-am", "main"]);
    pair.write("data.bin", b"\x00\xffdraft");
    assert!(!pair.try_git(&["merge", "--no-edit", "side"]));
    pair.write("notes", b"resolution");
    let index = git(&pair.encrypted, &["ls-files", "--stage"]);
    crash(&pair.encrypted, "crash:send:publication");
    assert!(mlsgit_try(&pair.encrypted, &["sync"]).is_err());
    assert_eq!(git(&pair.encrypted, &["ls-files", "--stage"]), index);
    pair.checked.clear();
    pair.check();
    pair.git(&["merge", "--abort"]);
    pair.git(&["restore", "data.bin"]);
    pair.git(&["checkout", "side"]);
    assert!(!pair.try_git(&["rebase", "main"]));
    pair.git(&["rebase", "--abort"]);
    fs_faults::check_member(&tmp.path().join("bare.git"), &pair.encrypted);
}

#[test]
fn reverted_binary_and_nul_conflict() {
    let tmp = TempDir::new().unwrap();
    let mut pair = Pair::new(tmp.path());
    pair.git(&["checkout", "-b", "side"]);
    pair.write("data.bin", b"\0\xffside");
    pair.write("notes", b"\0side");
    pair.git(&["commit", "-am", "side"]);
    pair.git(&["checkout", "main"]);
    pair.write("data.bin", b"\0\xffchanged");
    pair.git(&["commit", "-am", "change"]);
    pair.write("data.bin", b"\0\xfforiginal");
    pair.write("notes", b"\0main");
    pair.git(&["commit", "-am", "restore binary"]);
    assert!(!pair.try_git(&["merge", "--no-edit", "side"]));
    pair.git(&["merge", "--abort"]);
}

fn shuffled_paths(rng: &mut rng::Rng) -> [&'static str; 3] {
    let mut names = FILES;
    names.swap(0, rng.gen_range(3));
    names.swap(1, 1 + rng.gen_range(2));
    names
}

#[test]
fn history_edits() {
    let tmp = TempDir::new().unwrap();
    let mut pair = Pair::new(tmp.path());
    let mut rng = rng::Rng::new(seed());
    let rounds: usize = std::env::var("MLSGIT_DIFF_ROUNDS").map_or(1, |s| s.parse().unwrap());
    eprintln!("MLSGIT_DIFF_SEED={} MLSGIT_DIFF_ROUNDS={rounds}", seed());
    for i in 0..rounds {
        let [src, deleted, other] = shuffled_paths(&mut rng);
        let dest = format!("renamed {i}");
        pair.git(&["checkout", "-B", "side"]);
        pair.git(&["mv", src, &dest]);
        let original = git(&pair.encrypted, &["rev-parse", &format!("HEAD:{src}")]);
        assert!(git_try(
            &pair.encrypted,
            &["cat-file", "--filters", "--path=unrelated", &original]
        )
        .is_err());
        pair.git(&["stash", "push"]);
        if rng.gen_range(2) == 0 {
            pair.git(&["stash", "pop", "--index"]);
        } else {
            pair.git(&["stash", "pop"]);
            pair.git(&["add", "-u"]);
        }
        pair.write(&dest, b"edited after git mv\n");
        if rng.gen_range(2) == 1 {
            pair.git(&["add", &dest]);
        }
        pair.git(&["commit", "-m", "rename"]);
        pair.git(&["restore", &dest]);
        if rng.gen_range(2) == 0 {
            pair.git(&["rm", deleted]);
        } else {
            for dir in [&pair.plain, &pair.encrypted] {
                fs::remove_file(dir.join(deleted)).unwrap();
            }
            pair.check();
            pair.git(&["add", "-u"]);
        }
        pair.git(&["commit", "-m", "delete"]);
        pair.git(&["checkout", "main"]);
        pair.write(other, format!("main {i}\n").as_bytes());
        pair.git(&["commit", "-am", "diverge"]);
        pair.git(&["cherry-pick", "side^"]);
        pair.git(&["cherry-pick", "side"]);
        pair.git(&["revert", "--no-edit", "HEAD"]);
        pair.git(&["revert", "--no-edit", "HEAD~2"]);
    }
}

#[test]
fn diverged_clones() {
    let tmp = TempDir::new().unwrap();
    let mut alice = Pair::new(tmp.path());
    let remote = tmp.path().join("plain.git");
    git(
        tmp.path(),
        &["init", "--bare", "-b", "main", remote.to_str().unwrap()],
    );
    git(
        &alice.plain,
        &["remote", "add", "origin", remote.to_str().unwrap()],
    );
    alice.git(&["push", "-u", "origin", "main"]);
    let (encrypted, _) = onboard_member(
        &tmp.path().join("bare.git"),
        tmp.path(),
        &alice.encrypted,
        "bob",
        "bob",
    );
    // Configure line endings before Git materializes the plain clone on Windows.
    git(
        tmp.path(),
        &[
            "clone",
            "-c",
            "core.autocrlf=false",
            "-c",
            "commit.gpgsign=false",
            "plain.git",
            "plain-bob",
        ],
    );
    let plain = tmp.path().join("plain-bob");
    git(&plain, &["config", "user.name", "bob"]);
    git(&plain, &["config", "user.email", "bob@test.local"]);
    let mut bob = Pair {
        plain,
        encrypted,
        checked: HashSet::new(),
    };
    bob.check();
    let mut rng = rng::Rng::new(seed());
    let [src, deleted, _] = shuffled_paths(&mut rng);
    alice.git(&["mv", src, "new name"]);
    alice.git(&["commit", "-m", "rename"]);
    bob.git(&["rm", deleted]);
    bob.git(&["commit", "-m", "delete"]);
    alice.git(&["push", "origin", "main"]);
    assert!(!bob.try_git(&["push", "origin", "main"]));
    assert!(!bob.try_git(&["pull", "--ff-only"]));
    for dir in [&bob.plain, &bob.encrypted] {
        assert_eq!(
            git(
                dir,
                &["rev-list", "--left-right", "--count", "HEAD...origin/main"]
            ),
            "1\t1"
        );
    }
    if rng.gen_range(2) == 0 {
        bob.git(&["rebase", "origin/main"]);
    } else {
        bob.git(&["merge", "--no-edit", "origin/main"]);
    }
    bob.git(&["push", "origin", "main"]);
    alice.git(&["pull", "--ff-only"]);
    for (writer, reader) in [
        (&bob.plain, &alice.plain),
        (&bob.encrypted, &alice.encrypted),
    ] {
        assert_eq!(
            git(writer, &["rev-parse", "HEAD"]),
            git(reader, &["rev-parse", "HEAD"])
        );
    }
    mlsgit(&alice.encrypted, &["verify"]);
    mlsgit(&bob.encrypted, &["verify"]);
    mlsgit(
        &tmp.path().join("bare.git"),
        &["audit", "--history", "main"],
    );
}

#[test]
fn delete_modify_abort_and_revert() {
    let tmp = TempDir::new().unwrap();
    let mut pair = Pair::new(tmp.path());
    pair.git(&["checkout", "-b", "side"]);
    pair.git(&["rm", "notes"]);
    pair.git(&["commit", "-m", "delete"]);
    pair.git(&["checkout", "main"]);
    pair.write("notes", b"local edit\n");
    pair.git(&["commit", "-am", "modify"]);
    assert!(!pair.try_git(&["cherry-pick", "side"]));
    pair.git(&["cherry-pick", "--abort"]);
    pair.git(&["rm", "notes"]);
    pair.git(&["commit", "-m", "delete locally"]);
    pair.write("notes", b"recreated\n");
    pair.git(&["add", "notes"]);
    pair.git(&["commit", "-m", "recreate"]);
    assert!(!pair.try_git(&["revert", "--no-edit", "HEAD^"]));
    pair.git(&["revert", "--abort"]);
}

#[test]
fn nested_partial_commit_repack_and_restore() {
    let tmp = TempDir::new().unwrap();
    let mut pair = Pair::new(tmp.path());
    for repo in [&pair.plain, &pair.encrypted] {
        fs::create_dir(repo.join("deep")).unwrap();
    }
    let name = "deep/naïve file";
    pair.write(name, b"first\r\n");
    pair.write("notes", b"stage only\n");
    pair.git(&["add", "."]);
    pair.write("notes", b"uncommitted\n");
    pair.git(&["commit", "-m", "partial", "--", name]);
    pair.git(&["stash", "push"]);
    pair.git(&["gc", "--prune=now"]);
    pair.checked.clear();
    pair.git(&["stash", "pop", "--index"]);
    pair.write(name, b"other\n");
    assert!(!pair.try_git(&["checkout", "HEAD~1"]));
    pair.git(&["restore", "--", name]);
}

#[cfg(all(feature = "fs-faults", debug_assertions))]
#[test]
fn filter_death_mid_add_preserves_both_versions() {
    let tmp = TempDir::new().unwrap();
    let mut pair = Pair::new(tmp.path());
    pair.write("notes", b"staged");
    pair.git(&["add", "notes"]);
    pair.write("notes", b"unstaged");
    pair.write("with space", b"second");
    let repo = &pair.encrypted;
    let before = bytes(repo, &["ls-files", "--stage", "-z"]);
    let filter = git(repo, &["config", "filter.mlsgit.process"]);
    let fault =
        format!("filter.mlsgit.process=MLSGIT_FS_TEST='filter:crash:clean:with space' {filter}");
    let err = git_try(repo, &["-c", &fault, "add", "notes", "with space"]).unwrap_err();
    assert!(err.contains("clean:with space crash"), "{err}");
    assert_eq!(before, bytes(repo, &["ls-files", "--stage", "-z"]));
    pair.checked.clear();
    pair.check();
    pair.git(&["add", "notes", "with space"]);
}

#[test]
fn linked_worktree_uses_its_own_index() {
    let tmp = TempDir::new().unwrap();
    let mut pair = Pair::new(tmp.path());
    pair.write("notes", b"main staged\n");
    pair.git(&["add", "notes"]);
    for (repo, dir) in [(&pair.plain, "plain-wt"), (&pair.encrypted, "encrypted-wt")] {
        let linked = tmp.path().join(dir);
        let path = linked.to_str().unwrap();
        git(repo, &["worktree", "add", "-b", "linked", path]);
        std::fs::write(linked.join("notes"), b"linked staged\r\n").unwrap();
        git(repo, &["-C", path, "add", "notes"]);
        std::fs::write(linked.join("notes"), b"local edit").unwrap();
        git(repo, &["-C", path, "restore", "notes"]);
        assert_eq!(
            std::fs::read(linked.join("notes")).unwrap(),
            b"linked staged\r\n"
        );
    }
    pair.checked.clear();
    pair.check();
}

#[test]
fn interrupted_index_and_stacked_stashes() {
    let tmp = TempDir::new().unwrap();
    let mut pair = Pair::new(tmp.path());
    pair.write("notes", b"first staged");
    pair.git(&["add", "notes"]);
    pair.write("notes", b"first unstaged");
    pair.write("draft", b"\0private untracked");
    pair.git(&["stash", "push", "-u"]);
    pair.write("data.bin", b"\0second staged");
    pair.git(&["add", "data.bin"]);
    pair.write("data.bin", b"\0second unstaged");
    for repo in [&pair.plain, &pair.encrypted] {
        fs::write(repo.join(".git/index.lock"), b"").unwrap();
    }
    assert!(!pair.try_git(&["add", "-A"]));
    for repo in [&pair.plain, &pair.encrypted] {
        fs::remove_file(repo.join(".git/index.lock")).unwrap();
    }
    pair.git(&["stash", "push"]);
    pair.write("data.bin", b"\0conflicting edit");
    assert!(!pair.try_git(&["stash", "pop", "--index"]));
    pair.git(&["restore", "data.bin"]);
    pair.git(&["stash", "pop", "--index"]);
    pair.git(&["commit", "-am", "second"]);
    pair.git(&["stash", "pop", "--index"]);
}

#[cfg(unix)]
#[test]
fn rename_abort_preserves_staged_bytes_and_mode() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new().unwrap();
    let mut pair = Pair::new(tmp.path());
    for repo in [&pair.plain, &pair.encrypted] {
        git(repo, &["config", "core.filemode", "true"]);
        fs::set_permissions(repo.join("notes"), fs::Permissions::from_mode(0o755)).unwrap();
        // Abort after pre-commit rebinds the staged blob but before HEAD changes.
        let hook = repo.join(".git/hooks/prepare-commit-msg");
        fs::write(&hook, "#!/bin/sh\ntouch .git/aborted\nexit 1\n").unwrap();
        fs::set_permissions(hook, fs::Permissions::from_mode(0o755)).unwrap();
    }
    pair.git(&["add", "notes"]);
    pair.git(&["mv", "notes", "renamed"]);
    // Disk is non-executable; the staged rename must remain executable.
    for repo in [&pair.plain, &pair.encrypted] {
        fs::set_permissions(repo.join("renamed"), fs::Permissions::from_mode(0o644)).unwrap();
    }
    pair.write("renamed", b"unstaged after rename\n");
    assert!(!pair.try_git(&["commit", "-m", "refused"]));
    for repo in [&pair.plain, &pair.encrypted] {
        assert!(repo.join(".git/aborted").exists());
        fs::remove_file(repo.join(".git/hooks/prepare-commit-msg")).unwrap();
    }
    pair.git(&["commit", "-m", "retry"]);
    pair.git(&["restore", "renamed"]);
}
