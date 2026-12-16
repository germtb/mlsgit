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
            if !FILES.contains(&path) {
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
        assert_eq!(expected, status(b), "status");
        for path in FILES {
            let mut plain = fs::read(a.join(path)).unwrap();
            if expected
                .split_terminator('\0')
                .any(|s| s == format!("UU {path}"))
            {
                normalize_conflict_labels(&mut plain);
            }
            assert_eq!(plain, fs::read(b.join(path)).unwrap(), "worktree {path}");
        }
        let stashes = git(a, &["stash", "list", "--format=%gd"]);
        assert_eq!(
            stashes,
            git(b, &["stash", "list", "--format=%gd"]),
            "stash stack"
        );
        for tree in ["index", "HEAD", "refs/stash", "refs/stash^2"] {
            if stashes.is_empty() && tree.starts_with("refs/") {
                continue;
            }
            let expected = entries(a, tree);
            let actual = entries(b, tree);
            assert!(
                expected.keys().eq(actual.keys()),
                "{tree} modes, paths or stages: {expected:?} vs {actual:?}"
            );
            for (entry, oid) in expected {
                let path = entry.0.as_str();
                let encrypted = &actual[&entry];
                if !self
                    .checked
                    .insert((path.into(), oid.clone(), encrypted.clone()))
                {
                    continue;
                }
                let raw = bytes(b, &["cat-file", "blob", encrypted]);
                assert_eq!(
                    mlsgit_core::delta::peek_path(&raw).as_deref(),
                    Some(path),
                    "{tree}: {path}"
                );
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

#[test]
fn random_worktree() {
    let seed = std::env::var("MLSGIT_DIFF_SEED").map_or(3, |s| s.parse().unwrap());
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
