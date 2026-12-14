//! Real-binary randomized chaos & invariant fuzzer driving actual `mlsgit`, `git-remote-mlsgit`,
//! and `git` binaries across 3 users + a hostile bare remote.
//!
//! Checks 3 global invariants across every random interleaving:
//!   1. **Zero Data Loss / Decryption Monotonicity:** Every honest active member decrypts 100% of
//!      current AND historical commits bit-for-bit identically to ground truth.
//!   2. **Zero Permanent Lockout / Liveness:** Neither hostile unsigned side branches nor
//!      hostile-server packfile-steal push aborts + delayed publishes can block `update`, `remove`,
//!      `sync`, or `git pull`.
//!   3. **Zero Repo Corruption:** Every pushed `main` state passes `mlsgit verify` and
//!      `mlsgit audit --history`.
//!
//! Replay any seed or run longer marathons with:
//!   `MLSGIT_FUZZ_SEED=42 MLSGIT_FUZZ_STEPS=40 cargo test --test chaos_fuzzer -- --nocapture`

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::TempDir;

const MLSGIT_BIN: &str = env!("CARGO_BIN_EXE_mlsgit");

struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 { 0x9e3779b97f4a7c15 } else { seed })
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn gen_range(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

struct Env {
    path_env: String,
    mock_kc: PathBuf,
}

impl Env {
    fn new(root: &Path) -> Self {
        let bin_dir = PathBuf::from(MLSGIT_BIN).parent().unwrap().to_path_buf();
        let path_env = format!(
            "{}:{}",
            bin_dir.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        Self {
            path_env,
            mock_kc: root.join(".mock-keychain"),
        }
    }

    fn home(&self, dir: &Path) -> PathBuf {
        let name = dir.file_name().and_then(|s| s.to_str()).unwrap_or("u");
        dir.parent().unwrap_or(dir).join(format!(".home-{}", name))
    }

    fn run(&self, dir: &Path, bin: &str, args: &[&str]) -> Output {
        Command::new(bin)
            .args(args)
            .current_dir(dir)
            .env("PATH", &self.path_env)
            .env("MLSGIT_BIN", MLSGIT_BIN)
            .env("MLSGIT_HOME", self.home(dir))
            .env("MLSGIT_MOCK_KEYCHAIN_DIR", &self.mock_kc)
            .env("MLSGIT_SKIP_BIOMETRIC", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .unwrap_or_else(|e| panic!("failed to spawn {} {:?}: {}", bin, args, e))
    }

    fn git(&self, dir: &Path, args: &[&str]) -> String {
        let out = self.run(dir, "git", args);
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

    fn mlsgit(&self, dir: &Path, args: &[&str]) -> String {
        let out = self.run(dir, MLSGIT_BIN, args);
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

    fn read_member_id(&self, dir: &Path) -> String {
        let groups_dir = self.home(dir).join("groups");
        for entry in std::fs::read_dir(&groups_dir).unwrap() {
            let id_path = entry.unwrap().path().join("identity.toml");
            if id_path.exists() {
                let raw = std::fs::read_to_string(&id_path).unwrap();
                for line in raw.lines() {
                    if let Some(rest) = line.strip_prefix("member_id = \"") {
                        return rest.trim_end_matches('"').to_string();
                    }
                }
            }
        }
        panic!("member_id not found for {}", dir.display());
    }
}

struct OpenPr {
    branch: String,
    file: String,
    content: Vec<u8>,
}

fn run_chaos_seed(seed: u64, steps: usize) {
    let tmp = TempDir::new().unwrap();
    let env = Env::new(tmp.path());
    let mut rng = Rng::new(seed);

    let bare = tmp.path().join("bare.git");
    env.git(tmp.path(), &["init", "--bare", "-b", "main", &bare.to_string_lossy()]);

    let names = ["alice", "bob", "carol"];
    let dirs: Vec<PathBuf> = names.iter().map(|n| tmp.path().join(n)).collect();

    // Bootstrap Alice on `mlsgit::<bare>`.
    env.git(tmp.path(), &["clone", &bare.to_string_lossy(), "alice"]);
    env.git(&dirs[0], &["config", "user.name", "Alice"]);
    env.git(&dirs[0], &["config", "user.email", "alice@chaos.test"]);
    env.mlsgit(&dirs[0], &["init", "--name", "alice"]);
    let mut main_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    main_files.insert("app.txt".into(), b"init-line-0\n".to_vec());
    std::fs::write(dirs[0].join("app.txt"), &main_files["app.txt"]).unwrap();
    env.git(&dirs[0], &["add", "-A"]);
    env.git(&dirs[0], &["commit", "-m", "genesis commit"]);
    env.git(&dirs[0], &["push", "-u", "origin", "main"]);
    let genesis_commit = env.git(&dirs[0], &["rev-parse", "HEAD"]);

    let mut active = [true, false, false];
    let mut member_ids = vec![env.read_member_id(&dirs[0]), String::new(), String::new()];
    let mut history_oracle: Vec<(String, String, Vec<u8>)> =
        vec![(genesis_commit, "app.txt".into(), main_files["app.txt"].clone())];
    let mut open_prs: Vec<OpenPr> = Vec::new();
    let mut pr_counter = 0usize;
    let mut spam_counter = 0usize;

    // Onboard Bob and Carol cleanly.
    for i in [1usize, 2usize] {
        env.git(tmp.path(), &["clone", &bare.to_string_lossy(), names[i]]);
        env.git(&dirs[i], &["config", "user.name", names[i]]);
        env.git(&dirs[i], &["config", "user.email", &format!("{}@chaos.test", names[i])]);
        env.mlsgit(&dirs[i], &["join", "--name", names[i]]);
        let mid = env.read_member_id(&dirs[i]);
        env.git(&dirs[i], &["push", "-u", "origin", &format!("welcome/{mid}")]);
        env.mlsgit(&dirs[0], &["welcome", &mid]);
        env.mlsgit(&dirs[i], &["join"]);
        member_ids[i] = mid;
        active[i] = true;
    }

    let sync_member = |idx: usize| {
        env.git(&dirs[idx], &["checkout", "main"]);
        env.git(&dirs[idx], &["pull", "--ff-only"]);
    };

    let check_all_invariants = |step: usize,
                                check_full_history: bool,
                                active: &[bool; 3],
                                main_files: &BTreeMap<String, Vec<u8>>,
                                history: &[(String, String, Vec<u8>)]| {
        for idx in 0..3 {
            if !active[idx] {
                continue;
            }
            sync_member(idx);
            // Invariant 3: Zero repo corruption (`verify` + stateless `audit --history`).
            env.mlsgit(&dirs[idx], &["verify", "HEAD"]);
            env.mlsgit(&dirs[idx], &["audit", "--history", "HEAD"]);
            // Invariant 1a: Current working tree matches ground truth byte-for-byte.
            for (path, expected) in main_files {
                let actual = std::fs::read(dirs[idx].join(path)).unwrap_or_else(|e| {
                    panic!(
                        "[seed={seed} step={step}] {} missing file '{}': {}",
                        names[idx], path, e
                    )
                });
                assert_eq!(
                    &actual, expected,
                    "[seed={seed} step={step}] {} decrypted wrong bytes for '{}'",
                    names[idx], path
                );
            }
            // Invariant 1b (Decryption Monotonicity): verify historical commits still decrypt bit-for-bit!
            // (On intermediate steps check genesis + latest; on final step verify EVERY historical commit!)
            let to_check: Vec<&(String, String, Vec<u8>)> = if check_full_history {
                history.iter().collect()
            } else {
                history.first().into_iter().chain(history.last()).collect()
            };
            for (sha, path, expected) in to_check {
                let ct = env.git(&dirs[idx], &["show", &format!("{}:{}", sha, path)]);
                let smudged = Command::new(MLSGIT_BIN)
                    .args(["filter", "smudge", path])
                    .current_dir(&dirs[idx])
                    .env("PATH", &env.path_env)
                    .env("MLSGIT_BIN", MLSGIT_BIN)
                    .env("MLSGIT_HOME", env.home(&dirs[idx]))
                    .env("MLSGIT_MOCK_KEYCHAIN_DIR", &env.mock_kc)
                    .env("MLSGIT_SKIP_BIOMETRIC", "1")
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()
                    .unwrap();
                use std::io::Write;
                smudged.stdin.as_ref().unwrap().write_all(ct.as_bytes()).unwrap();
                let res = smudged.wait_with_output().unwrap();
                assert!(
                    res.status.success(),
                    "[seed={seed} step={step}] {} LOST historical decryption of {}:{}! stderr={}",
                    names[idx],
                    &sha[..8],
                    path,
                    String::from_utf8_lossy(&res.stderr)
                );
                assert_eq!(
                    res.stdout, *expected,
                    "[seed={seed} step={step}] {} corrupted historical plaintext of {}:{}",
                    names[idx],
                    &sha[..8],
                    path
                );
            }
        }
    };

    for step in 0..steps {
        let active_idxs: Vec<usize> = (0..3).filter(|&i| active[i]).collect();
        let actor = active_idxs[rng.gen_range(active_idxs.len())];
        let op = rng.gen_range(100);
        eprintln!("[chaos seed={seed:#x} step={step}] actor={} op={op}", names[actor]);

        if op < 22 {
            // 1. Single text delta edit + push on `main`.
            sync_member(actor);
            let mut body = main_files["app.txt"].clone();
            body.extend_from_slice(format!("step-{}-by-{}\n", step, names[actor]).as_bytes());
            std::fs::write(dirs[actor].join("app.txt"), &body).unwrap();
            env.git(&dirs[actor], &["add", "app.txt"]);
            env.git(&dirs[actor], &["commit", "-m", &format!("edit step {step}")]);
            env.git(&dirs[actor], &["push", "origin", "main"]);
            let sha = env.git(&dirs[actor], &["rev-parse", "HEAD"]);
            main_files.insert("app.txt".into(), body.clone());
            history_oracle.push((sha, "app.txt".into(), body));
        } else if op < 36 {
            // 2. Multi-commit (2-commit) unpushed local chain on top of pre-epoch `app.txt`.
            sync_member(actor);
            let mut body = main_files["app.txt"].clone();
            body.extend_from_slice(format!("chainA-{step}\n").as_bytes());
            std::fs::write(dirs[actor].join("app.txt"), &body).unwrap();
            env.git(&dirs[actor], &["add", "app.txt"]);
            env.git(&dirs[actor], &["commit", "-m", &format!("chain 1 step {step}")]);
            body.extend_from_slice(format!("chainB-{step}\n").as_bytes());
            std::fs::write(dirs[actor].join("app.txt"), &body).unwrap();
            env.git(&dirs[actor], &["add", "app.txt"]);
            env.git(&dirs[actor], &["commit", "-m", &format!("chain 2 step {step}")]);
            env.git(&dirs[actor], &["push", "origin", "main"]);
            let sha = env.git(&dirs[actor], &["rev-parse", "HEAD"]);
            main_files.insert("app.txt".into(), body.clone());
            history_oracle.push((sha, "app.txt".into(), body));
        } else if op < 46 {
            // 3. Binary file write + push.
            sync_member(actor);
            let bin_bytes: Vec<u8> = (0..64).map(|b| ((b as u64 ^ rng.next_u64()) & 0xff) as u8).collect();
            // Guarantee invalid UTF-8 so Binary block path is exercised.
            let mut bin_bytes = bin_bytes;
            bin_bytes[0] = 0xff;
            bin_bytes[1] = 0xfe;
            std::fs::write(dirs[actor].join("blob.bin"), &bin_bytes).unwrap();
            env.git(&dirs[actor], &["add", "blob.bin"]);
            env.git(&dirs[actor], &["commit", "-m", &format!("binary step {step}")]);
            env.git(&dirs[actor], &["push", "origin", "main"]);
            let sha = env.git(&dirs[actor], &["rev-parse", "HEAD"]);
            main_files.insert("blob.bin".into(), bin_bytes.clone());
            history_oracle.push((sha, "blob.bin".into(), bin_bytes));
        } else if op < 60 && open_prs.len() < 3 {
            // 4. Open a feature-branch PR (may later be merged AFTER `update` or `remove`!).
            sync_member(actor);
            pr_counter += 1;
            let branch = format!("pr-{}-{}", names[actor], pr_counter);
            let file = format!("pr_{}.txt", pr_counter);
            let content = format!("pr {} by {} at step {}\n", pr_counter, names[actor], step).into_bytes();
            env.git(&dirs[actor], &["checkout", "-b", &branch]);
            std::fs::write(dirs[actor].join(&file), &content).unwrap();
            env.git(&dirs[actor], &["add", &file]);
            env.git(&dirs[actor], &["commit", "-m", &format!("pr {pr_counter}")]);
            env.git(&dirs[actor], &["push", "-u", "origin", &branch]);
            env.git(&dirs[actor], &["checkout", "main"]);
            open_prs.push(OpenPr { branch, file, content });
        } else if op < 74 && !open_prs.is_empty() {
            // 5. Merge an open PR into `main` (tests post-update / post-removal PR merges!).
            let pr_idx = rng.gen_range(open_prs.len());
            let pr = open_prs.remove(pr_idx);
            sync_member(actor);
            env.git(&dirs[actor], &["fetch", "origin", &pr.branch]);
            env.git(
                &dirs[actor],
                &[
                    "merge",
                    "--no-ff",
                    "-m",
                    &format!("merge {}", pr.branch),
                    &format!("origin/{}", pr.branch),
                ],
            );
            env.git(&dirs[actor], &["push", "origin", "main"]);
            let sha = env.git(&dirs[actor], &["rev-parse", "HEAD"]);
            main_files.insert(pr.file.clone(), pr.content.clone());
            history_oracle.push((sha, pr.file, pr.content));
        } else if op < 84 {
            // 6. Dual-key PCS rotation (`mlsgit update`).
            sync_member(actor);
            env.mlsgit(&dirs[actor], &["update"]);
        } else if op < 90 {
            // 7. Hostile unsigned side branch injected on bare remote (MUST NOT DoS `update`/`remove`/`pull`!).
            spam_counter += 1;
            let tree = env.git(&bare, &["mktree"]);
            let out = Command::new("git")
                .args(["commit-tree", &tree, "-m", "unsigned rogue branch"])
                .current_dir(&bare)
                .env("GIT_AUTHOR_NAME", "Evil")
                .env("GIT_AUTHOR_EMAIL", "evil@host")
                .env("GIT_COMMITTER_NAME", "Evil")
                .env("GIT_COMMITTER_EMAIL", "evil@host")
                .output()
                .unwrap();
            let spam_oid = String::from_utf8_lossy(&out.stdout).trim().to_string();
            env.git(&bare, &["update-ref", &format!("refs/heads/spam-{}", spam_counter), &spam_oid]);
            // Active member MUST still be able to run `mlsgit update` without DoS!
            sync_member(actor);
            env.mlsgit(&dirs[actor], &["update"]);
        } else if op < 95 {
            // 8. Hostile server steals epoch push packfile, aborts push, then publishes it later (`OwnPrivateMessage` defense!).
            sync_member(actor);
            let stolen_oid_file = bare.join(format!("stolen_{step}.oid"));
            let stolen_pack = bare.join(format!("stolen_{step}.pack"));
            let hook_path = bare.join("hooks/pre-receive");
            let script = format!(
                "#!/bin/sh\nwhile read oldrev newrev refname; do\n  if [ \"$refname\" = \"refs/mlsgit/epoch\" ]; then\n    echo \"$newrev\" > \"{}\"\n    git rev-list --objects \"$oldrev..$newrev\" | git pack-objects --stdout > \"{}\"\n    exit 1\n  fi\ndone\nexit 0\n",
                stolen_oid_file.display(),
                stolen_pack.display()
            );
            std::fs::write(&hook_path, script).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&hook_path, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            let upd = env.run(&dirs[actor], MLSGIT_BIN, &["update"]);
            assert!(!upd.status.success(), "hostile pre-receive must abort push");
            std::fs::remove_file(&hook_path).unwrap();
            let stolen_oid = std::fs::read_to_string(&stolen_oid_file).unwrap().trim().to_string();
            // Actor syncs while server still serves old epoch (must NOT delete pending DB!).
            env.mlsgit(&dirs[actor], &["sync"]);
            // Hostile server now unpacks & publishes the stolen commit!
            let unpack = Command::new("git")
                .args(["unpack-objects"])
                .current_dir(&bare)
                .stdin(std::fs::File::open(&stolen_pack).unwrap())
                .output()
                .unwrap();
            assert!(unpack.status.success());
            env.git(&bare, &["update-ref", "refs/mlsgit/epoch", &stolen_oid]);
            // Actor MUST recover cleanly without `OwnPrivateMessage` lockout!
            env.mlsgit(&dirs[actor], &["sync"]);
        } else {
            // 9. Remove a non-Alice active member, verify post-removal confidentiality, or re-join an inactive member!
            let removable: Vec<usize> = (1..3).filter(|&i| active[i]).collect();
            let rejoinable: Vec<usize> = (1..3).filter(|&i| !active[i]).collect();
            if !removable.is_empty() && (rejoinable.is_empty() || rng.gen_range(2) == 0) {
                let victim = removable[rng.gen_range(removable.len())];
                sync_member(0);
                env.mlsgit(&dirs[0], &["remove", &member_ids[victim]]);
                active[victim] = false;
                // Alice writes a post-removal secret and pushes; victim MUST fail to decrypt it!
                let mut body = main_files["app.txt"].clone();
                body.extend_from_slice(format!("post-remove-{}-step-{}\n", names[victim], step).as_bytes());
                std::fs::write(dirs[0].join("app.txt"), &body).unwrap();
                env.git(&dirs[0], &["add", "app.txt"]);
                env.git(&dirs[0], &["commit", "-m", &format!("post-remove step {step}")]);
                env.git(&dirs[0], &["push", "origin", "main"]);
                let sha = env.git(&dirs[0], &["rev-parse", "HEAD"]);
                main_files.insert("app.txt".into(), body.clone());
                history_oracle.push((sha, "app.txt".into(), body));
                let victim_pull = env.run(&dirs[victim], "git", &["pull", "--ff-only"]);
                assert!(
                    !victim_pull.status.success(),
                    "[seed={seed} step={step}] removed member {} must NOT decrypt post-removal commits!",
                    names[victim]
                );
            } else if !rejoinable.is_empty() {
                let rejoiner = rejoinable[rng.gen_range(rejoinable.len())];
                sync_member(0);
                // Re-join evicted member cleanly via `mlsgit join --name`.
                env.git(&dirs[rejoiner], &["checkout", "main"]);
                env.mlsgit(&dirs[rejoiner], &["join", "--name", names[rejoiner]]);
                let new_mid = env.read_member_id(&dirs[rejoiner]);
                env.git(&dirs[rejoiner], &["push", "-u", "origin", &format!("welcome/{new_mid}")]);
                env.mlsgit(&dirs[0], &["welcome", &new_mid]);
                env.mlsgit(&dirs[rejoiner], &["join"]);
                member_ids[rejoiner] = new_mid;
                active[rejoiner] = true;
            }
        }

        // Check ALL 3 global invariants (current files, full historical Decryption Monotonicity,
        // `verify`, and `audit --history`) across every active member on the final step (and mid-run
        // for longer marathon runs).
        if (step > 0 && step % 6 == 5) || step + 1 == steps {
            check_all_invariants(step, step + 1 == steps, &active, &main_files, &history_oracle);
        }
    }
}

#[test]
fn chaos_fuzzer_global_invariants_data_survival_liveness_and_integrity() {
    let steps: usize = std::env::var("MLSGIT_FUZZ_STEPS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(6);
    if let Ok(seed_str) = std::env::var("MLSGIT_FUZZ_SEED") {
        let seed: u64 = seed_str.parse().expect("MLSGIT_FUZZ_SEED must be u64");
        run_chaos_seed(seed, steps);
    } else {
        // Run deterministic chaos sequence (override `MLSGIT_FUZZ_SEED` / `MLSGIT_FUZZ_STEPS` for marathons).
        run_chaos_seed(0x5eed_cafe_0001, steps);
    }
}
