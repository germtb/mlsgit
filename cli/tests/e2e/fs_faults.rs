use super::*;
use mlsgit_core::{
    config::{LocalIdentity, RepoConfig},
    epoch_log::verify_epoch_chain,
};
use std::process::Output;

pub(super) fn injected(dir: &Path, command: &str, fault: &str) -> Output {
    invoke(dir, &[command], fault).output().unwrap()
}

fn invoke(dir: &Path, args: &[&str], fault: &str) -> Command {
    let mut path = vec![Path::new(MLSGIT_BIN).parent().unwrap().to_owned()];
    path.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap()));
    let mut cmd = Command::new(MLSGIT_BIN);
    cmd.args(args)
        .current_dir(dir)
        .env("PATH", std::env::join_paths(path).unwrap())
        .env("MLSGIT_BIN", MLSGIT_BIN)
        .env("MLSGIT_HOME", user_home(dir))
        .env(
            "MLSGIT_MOCK_KEYCHAIN_DIR",
            dir.parent().unwrap().join(".mock-keychain"),
        )
        .env("MLSGIT_FS_TEST", format!("{}:{fault}", args[0]));
    cmd
}

fn fixture() -> (TempDir, PathBuf, PathBuf) {
    let tmp = TempDir::new().unwrap();
    let (bare, alice) = setup_bare_and_alice(tmp.path());
    std::fs::write(alice.join("data.bin"), b"\x00\xfforiginal").unwrap();
    git(&alice, &["add", "data.bin"]);
    git(&alice, &["commit", "-m", "before faults"]);
    git(&alice, &["push", "origin", "main"]);
    (tmp, bare, alice)
}

fn check_restart(bare: &Path, alice: &Path, fault: &str) {
    let log = "refs/mlsgit/publications";
    let before = git(bare, &["rev-parse", log]);
    let out = injected(alice, "update", fault);
    let trace = String::from_utf8_lossy(&out.stderr);
    assert!(trace.contains("fs-fault "), "missed {fault}: {trace}");
    assert!(!out.status.success(), "ignored fault: {fault}: {trace}");
    if fault.starts_with("crash:") {
        assert_eq!(out.status.code(), Some(86), "{trace}");
    }
    let after = git(bare, &["rev-parse", log]);
    assert_eq!(
        before != after,
        trace
            .lines()
            .any(|l| l.starts_with("fs-ok ") && l.ends_with(" send:publication")),
        "{fault}: {trace}"
    );
    if fault == "crash:rename:identity.toml" {
        // Interrupt recovery itself after repairing the identity, before installing the journal.
        let retry = injected(alice, "sync", "crash:rename:epoch_secrets.enc");
        assert_eq!(
            retry.status.code(),
            Some(86),
            "{}",
            String::from_utf8_lossy(&retry.stderr)
        );
        let groups = user_home(alice).join("groups");
        let state = std::fs::read_dir(groups)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        assert!(state.join("mls.sqlite.bak").exists());
    }
    mlsgit(alice, &["sync"]);
    assert_eq!(git(alice, &["rev-parse", log]), after);
    let epoch = git(bare, &["rev-parse", "refs/mlsgit/epoch"]);
    assert_eq!(git(alice, &["rev-parse", "refs/mlsgit/epoch"]), epoch);
    check_member(bare, alice);
    git(alice, &["commit", "--allow-empty", "-m", "after restart"]);
    git(alice, &["push", "origin", "main"]);
    mlsgit(bare, &["audit", "--history", "main"]);
}

fn state_dir(alice: &Path) -> PathBuf {
    let gid = RepoConfig::read(&alice.join(".mlsgit/config.toml"))
        .unwrap()
        .group_id_bytes()
        .unwrap();
    user_home(alice)
        .join("groups")
        .join(mlsgit_tcb::aead::hex_encode(&gid))
}

pub(super) fn check_member(bare: &Path, alice: &Path) {
    let epoch = git(bare, &["rev-parse", "refs/mlsgit/epoch"]);
    let state = state_dir(alice);
    assert_eq!(git(alice, &["rev-parse", "refs/mlsgit/epoch"]), epoch);
    assert_eq!(
        git(alice, &["rev-parse", "refs/mlsgit/publications"]),
        git(bare, &["rev-parse", "refs/mlsgit/publications"])
    );
    assert!(!state.join("mls.sqlite.bak").exists());
    let id = LocalIdentity::read(&state.join("identity.toml")).unwrap();
    let gid = RepoConfig::read(&alice.join(".mlsgit/config.toml")).unwrap().group_id_bytes().unwrap();
    let chain = verify_epoch_chain(bare, &epoch, &gid, Some(&id.genesis_oid)).unwrap();
    let me = chain.last().unwrap().1.roster.get(&id.member_id).unwrap().unwrap();
    assert_eq!(
        id.public_key_bytes().unwrap(),
        me.signature_key,
        "stale signer after restart"
    );
    let file = run_cmd(alice, "git", &["show", "--textconv", "HEAD:data.bin"]);
    assert!(file.status.success());
    assert_eq!(file.stdout, b"\0\xfforiginal");
}

#[test]
fn sender_faults() {
    for fault in [
        "crash:rename:identity.toml",
        "crash:send:publication",
        "full:write:sender",
        "error:dir-sync:sender",
        "crash:accepted:publication",
    ] {
        let (_tmp, bare, alice) = fixture();
        check_restart(&bare, &alice, fault);
    }
}

fn rotation_trace() -> Vec<String> {
    let (_tmp, _, alice) = fixture();
    let output = injected(&alice, "update", "trace");
    let trace = events(&output, "trace");
    assert!(trace.iter().any(|s| s == "accepted:publication"));
    trace
}

fn events(output: &Output, fault: &str) -> Vec<String> {
    let log = String::from_utf8_lossy(&output.stderr);
    if fault == "trace" {
        assert!(output.status.success(), "{log}");
    } else {
        assert!(log.contains("fs-fault "), "missed {fault}: {log}");
        if fault.starts_with("crash:") {
            assert_eq!(output.status.code(), Some(86), "{log}");
        }
    }
    let trace: Vec<_> = log
        .lines()
        .take_while(|l| !l.starts_with("fs-fault "))
        .filter_map(|l| l.strip_prefix("fs-ok "))
        .enumerate()
        .map(|(index, line)| {
            let (n, point) = line.split_once(' ').unwrap();
            assert_eq!(index.to_string(), n);
            point.to_owned()
        })
        .collect();
    trace
}

#[test]
#[ignore = "full rotation fault sweep; run make faults-full"]
fn rotation_sweep() {
    for (i, point) in rotation_trace().iter().enumerate() {
        for mode in ["crash", "error", "full"] {
            if point.ends_with(":publication") && mode != "crash" {
                continue;
            }
            eprintln!("rotation {mode}:{i} {point}");
            let (_tmp, bare, alice) = fixture();
            check_restart(&bare, &alice, &format!("{mode}:{i}"));
        }
    }
}

// Replay the observed production schedule, not a hand-written sequence of ideal operations.
use stateright::{Checker, Model, Property};

const DB: u8 = 1;
const BACKUP: u8 = 2;
const SENDER: u8 = 4;
const IDENTITY: u8 = 8;
const JOURNAL: u8 = 16;

struct Schedule(Vec<String>);

#[derive(Clone, Debug, Default, Hash, PartialEq, Eq)]
struct Disk {
    pc: usize,
    written: u8,
    synced: u8,
    renamed: u8,
    durable: u8,
    exposed: bool,
    accepted: bool,
}

impl Model for Schedule {
    type State = Disk;
    // An unbarriered directory entry can reach stable storage early, or not at all.
    type Action = bool;

    fn init_states(&self) -> Vec<Disk> {
        vec![Disk::default()]
    }
    fn actions(&self, s: &Disk, actions: &mut Vec<bool>) {
        if s.pc < self.0.len() {
            actions.extend([false, true]);
        }
    }
    fn next_state(&self, s: &Disk, persist_early: bool) -> Option<Disk> {
        let (op, file) = self.0[s.pc].split_once(':').unwrap();
        let bit = match file {
            "mls.sqlite" => DB,
            "mls.sqlite.bak" => BACKUP,
            "sender" => SENDER,
            "identity.toml" => IDENTITY,
            "epoch_secrets.enc" => JOURNAL,
            _ => 0,
        };
        let mut n = s.clone();
        n.pc += 1;
        match op {
            "create" => {
                n.written &= !bit;
                n.synced &= !bit;
            }
            "partial" => {}
            "write" => n.written |= bit,
            "file-sync" => n.synced |= n.written & bit,
            "rename" | "unlink" => {
                n.renamed &= !bit;
                if op == "rename" {
                    n.renamed |= n.synced & bit;
                }
                if persist_early {
                    n.durable = (n.durable & !bit) | (n.renamed & bit);
                }
            }
            // Conservative: credit only the named file, not unrelated entries in the directory.
            "dir-sync" => n.durable = (n.durable & !bit) | (n.renamed & bit),
            "send" => n.exposed = true,
            "accepted" => n.accepted = true,
            _ => panic!("unknown persistence event {op}"),
        }
        Some(n)
    }
    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("sender survives any crash after exposure", |_, s: &Disk| {
                !s.exposed || s.durable & (DB | SENDER) == DB | SENDER
            }),
            Property::always(
                "rollback remains possible before acceptance",
                |_, s: &Disk| s.accepted || s.renamed & DB == 0 || s.durable & BACKUP != 0,
            ),
            Property::always(
                "cleanup implies durable identity and journal",
                |_, s: &Disk| {
                    !s.accepted
                        || s.durable & BACKUP != 0
                        || s.durable & (IDENTITY | JOURNAL) == IDENTITY | JOURNAL
                },
            ),
            Property::sometimes("completed rotation", |m, s: &Disk| {
                s.pc == m.0.len() && s.accepted && s.exposed && s.durable & BACKUP == 0
            }),
        ]
    }
}

#[test]
fn check_real_rotation_schedule() {
    let events = rotation_trace();
    let checker = Schedule(events.clone()).checker().spawn_bfs().join();
    checker.assert_properties();
    println!(
        "{} events, {} crash-prefix states",
        events.len(),
        checker.unique_state_count()
    );
    let mut premature = events.clone();
    let marker = premature
        .iter()
        .position(|p| p == "unlink:mls.sqlite.bak")
        .unwrap();
    let cleanup = premature.remove(marker);
    let ack = premature
        .iter()
        .position(|p| p == "accepted:publication")
        .unwrap();
    premature.insert(ack + 1, cleanup);
    let broken = Schedule(premature).checker().spawn_bfs().join();
    assert!(broken
        .discoveries()
        .contains_key("cleanup implies durable identity and journal"));
    for (omit, property) in [
        (
            "file-sync:sender",
            "sender survives any crash after exposure",
        ),
        (
            "dir-sync:sender",
            "sender survives any crash after exposure",
        ),
        (
            "dir-sync:mls.sqlite.bak",
            "rollback remains possible before acceptance",
        ),
        (
            "dir-sync:identity.toml",
            "cleanup implies durable identity and journal",
        ),
    ] {
        let mut broken = events.clone();
        broken.retain(|e| e != omit);
        let checker = Schedule(broken).checker().spawn_bfs().join();
        assert!(
            checker.discoveries().contains_key(property),
            "missed {omit}"
        );
    }
}

#[test]
fn attachment_faults() {
    let (tmp, bare, alice) = fixture();
    std::fs::write(alice.join("a.txt"), b"first file").unwrap();
    git(&alice, &["add", "a.txt"]);
    git(&alice, &["commit", "-m", "second file"]);
    git(&alice, &["push", "origin", "main"]);
    let index = git(&alice, &["ls-files", "--stage"]);
    std::fs::rename(&alice, tmp.path().join("prior")).unwrap();
    let alice = clone_user(&bare, tmp.path(), "alice");
    for (command, fault) in [
        ("join", "crash:rename:data.bin"),
        ("sync", "full:write:data.bin"),
        ("sync", "error:rename:data.bin"),
        ("sync", "crash:unlink:attaching"),
    ] {
        let out = injected(&alice, command, fault);
        let log = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && log.contains("fs-fault "),
            "{fault}: {log}"
        );
        assert_eq!(std::fs::read(alice.join("a.txt")).unwrap(), b"first file");
        assert!(alice.join(".git/mlsgit/attaching").exists());
        assert_eq!(git(&alice, &["ls-files", "--stage"]), index);
        assert!(mlsgit_try(&alice, &["verify"]).is_err());
    }
    mlsgit(&alice, &["sync"]);
    git(&alice, &["add", "--renormalize", "."]);
    assert_eq!(git(&alice, &["ls-files", "--stage"]), index);
    assert_eq!(
        std::fs::read(alice.join("data.bin")).unwrap(),
        b"\0\xfforiginal"
    );
}

// Exercise the shared atomic writer in subprocesses without a Git repository per fault.
#[test]
fn atomic_replace() {
    if std::env::var_os("MLSGIT_WRITER_CHILD").is_some() {
        let err =
            mlsgit_core::paths::write_file_0600(Path::new("./target"), b"new bytes").unwrap_err();
        let io = err.downcast_ref::<std::io::Error>().unwrap();
        if std::env::var("MLSGIT_FS_TEST").unwrap().contains(":full:") {
            assert_eq!(io.kind(), std::io::ErrorKind::StorageFull);
        }
        return;
    }
    for op in [
        "create",
        "partial",
        "write",
        "file-sync",
        "rename",
        "dir-sync",
    ] {
        for mode in ["crash", "full", "error"] {
            let tmp = TempDir::new().unwrap();
            let target = tmp.path().join("target");
            std::fs::write(&target, b"old bytes").unwrap();
            let output = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "fs_faults::atomic_replace", "--nocapture"])
                .current_dir(tmp.path())
                .env("MLSGIT_WRITER_CHILD", "1")
                .env("MLSGIT_FS_TEST", format!("--exact:{mode}:{op}:target"))
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains("fs-fault "), "{mode}:{op}: {stderr}");
            assert_eq!(
                output.status.code(),
                Some(if mode == "crash" { 86 } else { 0 }),
                "{stderr}"
            );
            let expected = if op == "dir-sync" {
                b"new bytes"
            } else {
                b"old bytes"
            };
            assert_eq!(std::fs::read(target).unwrap(), expected, "{mode}:{op}");
        }
    }
}

mod lifecycle;

#[test]
fn admission_survives_unreadable_checkout() {
    let (tmp, bare, alice) = fixture();
    let bob = clone_user(&bare, tmp.path(), "bob");
    mlsgit(&bob, &["join", "--name", "Bob"]);
    let id = read_member_id(&bob);
    git(&bob, &["push", "origin", &format!("welcome/{id}")]);
    mlsgit(&alice, &["welcome", &id]);
    let fault = "error:open-block:data.bin";
    let out = injected(&bob, "join", fault);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && err.contains("fs-fault"), "{err}");
    let member = LocalIdentity::read(&state_dir(&bob).join("identity.toml")).unwrap();
    assert!(!member.group_id.is_empty(), "{err}");
    assert!(bob.join(".git/mlsgit/attaching").exists());
    assert!(mlsgit_try(&bob, &["update"]).is_err());
    mlsgit(&alice, &["update"]);
    let retry = injected(&bob, "sync", fault);
    let err = String::from_utf8_lossy(&retry.stderr);
    assert!(!retry.status.success() && err.contains("fs-fault"), "{err}");
    let epoch = ["rev-parse", "refs/mlsgit/epoch"];
    assert_eq!(git(&bob, &epoch), git(&bare, &epoch));
    git(&alice, &["rm", "data.bin"]);
    git(&alice, &["commit", "-m", "remove unreadable input"]);
    git(&alice, &["push", "origin", "main"]);
    let path = bob.join("data.bin");
    let raw = std::fs::read(&path).unwrap();
    std::fs::write(&path, b"save me").unwrap();
    assert!(mlsgit_try(&bob, &["sync"]).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"save me");
    std::fs::write(&path, raw).unwrap();
    mlsgit(&bob, &["sync"]);
    assert!(!path.exists());
    mlsgit(&bob, &["verify"]);
}
