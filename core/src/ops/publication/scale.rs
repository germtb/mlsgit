//! Opt-in synthetic signed history. Measure real no-change fetch, not fixture creation.
mod merkle;

use super::*;
use sha2::{Digest, Sha256};
use crate::{box_env, config::PROTOCOL_VERSION, delta, filter, ops::hooks, seal};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use std::{env, fs, time::Instant};

#[test]
#[ignore = "large signed histories; run make bench-history"]
fn packed_history() -> Result<()> {
    let files: usize = env::var("FILES")?.parse()?;
    let depth: usize = env::var("DEPTH")?.parse()?;
    ensure!(files > 0 && depth > 0, "positive FILES and DEPTH required");
    let case = env::var("CASE").unwrap_or_else(|_| "edit".into());
    let case = case.as_str();
    ensure!(
        matches!(
            case,
            "edit" | "flat" | "add" | "delete" | "rename" | "merge" | "mixed"
        ),
        "unknown CASE"
    );
    ensure!(
        case != "merge" || depth % 3 == 1,
        "finish each three-commit diamond"
    );
    ensure!(
        case != "mixed" || depth % 100 == 0,
        "mixed needs complete 100-commit cycles"
    );
    let repeat: usize = env::var("REPEAT").unwrap_or_else(|_| "1".into()).parse()?;
    ensure!(repeat % 2 == 1, "REPEAT must be positive and odd");
    eprintln!("case={case} files={files} depth={depth} repeat={repeat}");
    let tmp = tempfile::tempdir()?;
    let root = &tmp.path().join("writer");
    let remote = tmp.path().join("origin.git");
    let bin = env::current_exe()?
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_owned();
    for (name, _) in env::vars_os() {
        if name.to_string_lossy().starts_with("GIT_")
            || name.to_string_lossy().starts_with("MLSGIT_")
        {
            env::remove_var(name);
        }
    }
    env::set_var("MLSGIT_HOME", tmp.path().join("home"));
    env::set_var("MLSGIT_MOCK_KEYCHAIN_DIR", tmp.path().join("keychain"));
    env::set_var("MLSGIT_BIN", bin.join("mlsgit"));
    env::set_var(
        "PATH",
        env::join_paths(
            std::iter::once(bin).chain(env::split_paths(&env::var_os("PATH").unwrap())),
        )?,
    );
    env::set_var("GIT_CONFIG_GLOBAL", "/dev/null");
    env::set_var("GIT_CONFIG_NOSYSTEM", "1");
    env::set_var("GIT_DEFAULT_HASH", "sha1");
    let remote = remote.to_str().unwrap();
    git_run(tmp.path(), &["init", "--bare", "-b", "main", remote])?;
    git_run(tmp.path(), &["init", "-b", "main", "writer"])?;
    git_run(root, &["remote", "add", "origin", remote])?;
    crate::ops::group::init(root, "bench")?;
    let sess = crate::ops::RepoSession::open(root)?;
    let ctx = filter::load_session(&sess)?;
    let provider =
        mls::SqliteProvider::open_readonly_memory(&sess.paths.mls_sqlite(), &sess.storage_key)?;
    let keys = mls::load_signing_keys(&provider, &sess.identity.public_key_bytes()?)?;
    let signer = &sess.identity.member_id;
    let group = &sess.config.group_id;
    let epoch = &sess.config.genesis_oid;
    let start = Instant::now();
    for i in 1..files {
        let path = if case == "flat" {
            root.join(format!("file{i}"))
        } else {
            let dir = root.join(format!("dir{:04}", i / 100));
            fs::create_dir_all(&dir)?;
            dir.join(i.to_string())
        };
        fs::write(path, format!("{i:0128}"))?;
    }
    git_run(root, &["add", "."])?;
    let base = git_run(root, &["write-tree"])?;
    let fixed = git_run(root, &["ls-tree", base.trim()])?;
    let mut objects = git::ObjectReader::open(root)?;
    let mut leaves = Vec::new();
    for (mode, oid, path) in git::ls_tree_entries_with_oid(root, base.trim())? {
        let kind = if git::is_content_file(&path) {
            seal::LeafKind::File
        } else {
            seal::LeafKind::Meta
        };
        leaves.push(seal::compute_leaf_with_mode(
            kind,
            &mode,
            &path,
            &objects.read("blob", &oid)?,
        ));
    }
    objects.finish()?;
    ensure!(
        git_run(root, &["remote", "get-url", "origin"])?.starts_with("mlsgit::"),
        "missing helper"
    );
    eprintln!(
        "files={files} fixture_base_s={:.2}",
        start.elapsed().as_secs_f64()
    );
    // Add and delete traverse the same widths in opposite directions. Renames move
    // unchanged plaintext across the sort order, re-encrypting under the new path.
    let version = |path: &str, data: &str| -> Result<_> {
        let blob = delta::encrypt_full(data.as_bytes(), &ctx.epoch_secret, &ctx.group_id, path, 0)?;
        let id = git::hash_object_write(root, blob.as_bytes())?;
        let leaf =
            seal::compute_leaf_with_mode(seal::LeafKind::File, "100644", path, blob.as_bytes());
        Ok((format!("100644 blob {id}\t{path}\n"), leaf))
    };
    let extra = |i| version(&format!("a{i:08}"), &format!("edit {i}"));
    let mut changing = Vec::new();
    if case == "delete" {
        for i in 1..=depth {
            changing.push(extra(i)?);
        }
    }
    let mut commits = Vec::<String>::new();
    let mut published = None;
    let mut log = epoch.clone();
    let mut trie = mlsgit_tcb::radix::Trie::default();
    for leaf in leaves {
        trie.set(Sha256::digest(leaf.path.as_bytes()).into(), Some(leaf.hash))?;
    }
    let mut last = HashSet::new();
    let mut appearances = 0;
    for i in 1..=depth {
        let text = format!("edit {i}");
        // Mixed: one transient addition, two path moves and one merge per hundred commits.
        let phase = if case == "mixed" { i % 100 } else { 0 };
        match (case, phase) {
            ("delete", _) if i == 1 => {}
            ("delete", _) | (_, 3) => {
                changing.pop();
            }
            ("add", _) | (_, 2) => changing.push(extra(i)?),
            _ => {
                let next = match (case, phase) {
                    ("rename", _) => {
                        let prefix = if i % 2 == 0 { 'z' } else { 'a' };
                        version(&format!("{prefix}{i:08}"), "same")?
                    }
                    (_, 4 | 5) => {
                        let path = if phase == 4 { "away" } else { "hot" };
                        version(path, &format!("edit {}", i - phase + 1))?
                    }
                    _ => version("hot", &text)?,
                };
                changing.clear();
                changing.push(next);
            }
        }
        let count = files - 1 + changing.len();
        appearances += count;
        let mut listing = fixed.clone();
        for (row, _) in &changing {
            listing.push_str(row);
        }
        let tree = git::git_run_stdin(root, &["mktree"], listing.as_bytes())?;
        let mut current = HashSet::new();
        for (_, leaf) in &changing {
            let key = Sha256::digest(leaf.path.as_bytes()).into();
            trie.set(key, Some(leaf.hash))?;
            current.insert(key);
        }
        for key in last.difference(&current) {
            trie.set(*key, None)?;
        }
        last = current;
        let hash = crate::crypto::hex_encode(&trie.root().unwrap());
        // Two divergent edits to hot, then a two-parent resolution. No extra commits.
        let parents = if i == 1 {
            vec![]
        } else if (case == "merge" && i % 3 == 0) || phase == 7 {
            vec![commits[i - 3].clone()]
        } else if (case == "merge" && i % 3 == 1) || phase == 8 {
            commits[i - 3..].to_vec()
        } else {
            vec![commits[i - 2].clone()]
        };
        let message = box_env::seal_envelope(
            PROTOCOL_VERSION,
            &ctx.group_id,
            group,
            0,
            &ctx.epoch_secret,
            hooks::COMMIT_MSG_CONTEXT,
            signer,
            None,
            text.as_bytes(),
            |p| mls::sign_bytes(&keys, p),
        )?;
        let parent: String = parents.iter().map(|p| format!("parent {p}\n")).collect();
        let who = format!("bench <bench@example.org> {i} +0000");
        let header = format!(
            "tree {}\n{parent}author {who}\ncommitter {who}",
            tree.trim()
        );
        let body = format!("\n\n{}{message}\n", hooks::COMMIT_MSG_PREFIX);
        let payload = seal::seal_payload_v3(
            PROTOCOL_VERSION,
            &ctx.group_id,
            0,
            signer,
            &parents,
            count,
            &hash,
            format!("{header}{body}").as_bytes(),
        );
        let armor = seal::CommitSeal {
            v: PROTOCOL_VERSION,
            group_id: group.clone(),
            epoch: 0,
            author_id: signer.clone(),
            parents,
            file_count: count,
            root_hash: hash,
            sig: B64.encode(mls::sign_bytes(&keys, &payload)?),
        }
        .to_pgp_armor()?;
        let raw = format!(
            "{header}\ngpgsig {}{body}",
            armor.trim_end().replace('\n', "\n ")
        );
        let id = git::git_run_stdin(
            root,
            &["hash-object", "-t", "commit", "-w", "--stdin"],
            raw.as_bytes(),
        )?
        .trim()
        .to_owned();
        commits.push(id.clone());
        if i != depth && ![1, 10, 100, 1000].contains(&i) {
            continue;
        }
        log = prepare(
            root,
            Transition {
                group: group.clone(),
                signer: signer.clone(),
                parent: log,
                epoch: epoch.clone(),
                destination: "refs/heads/main".into(),
                old: published,
                new: Some(id.clone()),
            },
            &keys,
        )?;
        published = Some(id.clone());
        for (name, value) in [
            ("refs/heads/main", &id),
            (LOG, &log),
            (REMOTE_EPOCH_REF, epoch),
        ] {
            git_run(root, &["update-ref", name, value])?;
        }
        git_run(
            root,
            &[
                "push",
                "--no-verify",
                "--atomic",
                remote,
                "refs/heads/main",
                LOG,
                EPOCH_REF,
            ],
        )?;
        git_run(root, &["update-ref", "refs/remotes/origin/main", &id])?;
        git_run(root, &["gc", "--prune=now"])?;
        let mut samples = Vec::new();
        for attempt in 0..=if i == depth { repeat } else { 1 } {
            let trace = tmp.path().join(format!("{i}-{attempt}.json"));
            let start = Instant::now();
            let result = std::process::Command::new("git")
                .current_dir(root)
                .args(["fetch", "--no-auto-maintenance", "origin"])
                .env("GIT_TRACE2_EVENT", &trace)
                .output()?;
            let seconds = start.elapsed().as_secs_f64();
            ensure!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            let events = fs::read_to_string(trace)?;
            let launches = events
                .lines()
                .filter(|l| l.contains("\"event\":\"start\""))
                .count();
            ensure!(
                launches > 0 && resolve_ref(root, LOG) == Some(log.clone()),
                "unmeasured fetch or moved pin"
            );
            let lists = events
                .lines()
                .filter(|l| l.contains("\"name\":\"ls-tree\""))
                .count();
            if attempt == 0 {
                eprintln!("depth={i} extend_s={seconds:.3} git={launches} ls_tree={lists}");
                continue;
            }
            // Native fetch can use rev-list --objects --stdin for connectivity.
            ensure!(
                lists == 0 && !events.contains("\"--reverse\"") && !events.contains("\"--batch\""),
                "warm fetch replayed history"
            );
            samples.push((seconds, launches, lists));
        }
        samples.sort_by(|a, b| a.0.total_cmp(&b.0));
        let (seconds, launches, lists) = samples[samples.len() / 2];
        let merges = git_run(root, &["rev-list", "--count", "--merges", "main"])?
            .trim()
            .parse::<usize>()?;
        let expected_merges = match case {
            "merge" => (i - 1) / 3,
            "mixed" => (i + 92) / 100,
            _ => 0,
        };
        ensure!(merges == expected_merges, "wrong merge count");
        ensure!(
            git_run(root, &["rev-list", "--count", "main"])?
                .trim()
                .parse::<usize>()?
                == i,
            "wrong depth"
        );
        let start = Instant::now();
        git_run(root, &["fsck", "--full", "--no-reflogs"])?;
        let fsck = start.elapsed().as_secs_f64();
        let objects = git_run(root, &["rev-list", "--objects", "--no-object-names", LOG])?
            .lines()
            .count();
        eprintln!("case={case} files={count} depth={i} merges={merges} appearances={appearances} objects={objects} git={launches} ls_tree={lists} fetch_s={seconds:.3} fsck_s={fsck:.3} samples={samples:?}");
    }
    // Check the generated graph with Git, independently of the replay implementation.
    // Path-bound ciphertext moves appear as a delete and an add.
    let delta = git_run(
        root,
        &[
            "log",
            "--format=",
            "--no-renames",
            "--diff-merges=off",
            "--name-status",
            &format!("{}..main", commits[0]),
        ],
    )?;
    let count = |kind: &str| delta.lines().filter(|line| line.starts_with(kind)).count();
    let observed = (count("A\t"), count("D\t"), count("M\t"));
    let n = depth - 1;
    let expected = match case {
        "add" => (n, 0, 0),
        "delete" => (0, n, 0),
        "rename" => (n, n, 0),
        "merge" => (0, 0, n - n / 3),
        "mixed" => (3 * (depth / 100), 3 * (depth / 100), n - 5 * (depth / 100)),
        _ => (0, 0, n),
    };
    ensure!(
        observed == expected,
        "Git changes {observed:?} differ from planned {expected:?}"
    );
    if matches!(case, "edit" | "flat" | "merge") {
        let experiment = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/trace/point.py");
        let status = std::process::Command::new("python3")
            .current_dir(root)
            .arg("-B")
            .arg(experiment)
            .arg(files.to_string())
            .arg(depth.to_string())
            .status()?;
        ensure!(
            status.success(),
            "independent point-update experiment failed"
        );
    }
    // Same code graph, ordinary Git transport. No checkout or MLSGit verification.
    git_run(
        tmp.path(),
        &["clone", "--no-checkout", "--quiet", remote, "plain"],
    )?;
    let plain = tmp.path().join("plain");
    ensure!(
        resolve_ref(&plain, "HEAD") == published,
        "different baseline tip"
    );
    let mut times = [0.0; 3];
    for seconds in &mut times {
        let start = Instant::now();
        git_run(&plain, &["fetch", "--no-auto-maintenance", "origin"])?;
        *seconds = start.elapsed().as_secs_f64();
    }
    times.sort_by(f64::total_cmp);
    eprintln!(
        "files={files} depth={depth} native_fetch_median_s={:.3}",
        times[1]
    );
    Ok(())
}
