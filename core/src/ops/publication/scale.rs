//! Opt-in synthetic signed history. Measure real no-change fetch, not fixture creation.
mod merkle;

use super::*;
use crate::{box_env, config::PROTOCOL_VERSION, delta, filter, ops::hooks, seal};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use std::{env, fs, time::Instant};

#[test]
#[ignore = "large signed histories; run make bench-history"]
fn packed_history() -> Result<()> {
    let files: usize = env::var("FILES")?.parse()?;
    let depth: usize = env::var("DEPTH")?.parse()?;
    ensure!(files > 0 && depth > 0, "positive FILES and DEPTH required");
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
        let dir = root.join(format!("dir{:04}", i / 100));
        fs::create_dir_all(&dir)?;
        fs::write(dir.join(i.to_string()), format!("{i:0128}"))?;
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
    // Only this slot changes. The Python oracle reconstructs the roots independently.
    let hot = seal::compute_leaf_with_mode(seal::LeafKind::File, "100644", "hot", b"");
    let key = hot.path.clone();
    leaves.push(hot);
    leaves.sort_by(|a, b| (a.kind, &a.path).cmp(&(b.kind, &b.path)));
    let slot = leaves.iter().position(|l| l.path == key).unwrap();
    let mut levels = crate::ops::merkle::levels(&leaves);
    let mut parents = Vec::<String>::new();
    let mut published = None;
    let mut log = epoch.clone();
    let mut first_lists = None;
    for i in 1..=depth {
        let text = format!("edit {i}");
        let blob =
            delta::encrypt_full(text.as_bytes(), &ctx.epoch_secret, &ctx.group_id, "hot", 0)?;
        let id = git::hash_object_write(root, blob.as_bytes())?;
        let tree = git::git_run_stdin(
            root,
            &["mktree"],
            format!("{fixed}100644 blob {id}\thot\n").as_bytes(),
        )?;
        let leaf =
            seal::compute_leaf_with_mode(seal::LeafKind::File, "100644", "hot", blob.as_bytes());
        let hash =
            crate::crypto::hex_encode(&crate::ops::merkle::replace(&mut levels, slot, leaf.hash));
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
        let parent = parents
            .first()
            .map(|p| format!("parent {p}\n"))
            .unwrap_or_default();
        let who = format!("bench <bench@example.org> {i} +0000");
        let header = format!(
            "tree {}\n{parent}author {who}\ncommitter {who}",
            tree.trim()
        );
        let body = format!("\n\n{}{message}\n", hooks::COMMIT_MSG_PREFIX);
        let payload = seal::seal_payload_v2(
            PROTOCOL_VERSION,
            &ctx.group_id,
            0,
            signer,
            &parents,
            files,
            &hash,
            format!("{header}{body}").as_bytes(),
        );
        let armor = seal::CommitSeal {
            v: PROTOCOL_VERSION,
            group_id: group.clone(),
            epoch: 0,
            author_id: signer.clone(),
            parents,
            file_count: files,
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
        parents = vec![id.clone()];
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
        let trace = tmp.path().join(format!("{i}.json"));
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
        ensure!(
            lists > 0 && lists <= *first_lists.get_or_insert(lists),
            "per-commit tree enumeration: {lists}"
        );
        let start = Instant::now();
        git_run(root, &["fsck", "--full", "--no-reflogs"])?;
        let fsck = start.elapsed().as_secs_f64();
        let objects = git_run(root, &["rev-list", "--objects", "--no-object-names", LOG])?
            .lines()
            .count();
        eprintln!("files={files} depth={i} appearances={} objects={objects} git={launches} ls_tree={lists} fetch_s={seconds:.3} fsck_s={fsck:.3}", files*i);
    }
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
