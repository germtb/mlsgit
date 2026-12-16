use super::*;

const EPOCH: &str = "refs/mlsgit/epoch";
const LOG: &str = "refs/mlsgit/publications";

fn run(dir: &Path, args: &[&str], fault: &str) -> Vec<String> {
    events(&invoke(dir, args, fault).output().unwrap(), fault)
}

fn staged_rotation(alice: &Path) -> (String, String) {
    run(alice, &["update"], "crash:send:publication");
    let proposal = git(
        alice,
        &[
            "for-each-ref",
            "--format=%(objectname)",
            "refs/mlsgit/pending/",
        ],
    );
    let epoch = git(alice, &["rev-parse", EPOCH]);
    assert_eq!(git(alice, &["rev-parse", &format!("{proposal}^2")]), epoch);
    (proposal, epoch)
}

fn rollback(delay: bool, fault: &str) -> Vec<String> {
    let (_tmp, bare, alice) = fixture();
    let (proposal, epoch) = staged_rotation(&alice);
    let sender = std::fs::read_dir(state_dir(&alice))
        .unwrap()
        .flatten()
        .find(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("mls.sqlite.pending.")
        })
        .unwrap()
        .path();
    let snapshot = std::fs::read(&sender).unwrap();
    let observed = if delay {
        vec![]
    } else {
        run(&alice, &["sync"], fault)
    };
    mlsgit(&alice, &["sync"]);
    check_member(&bare, &alice);
    assert!(
        std::fs::read(&sender).unwrap() == snapshot,
        "rollback replaced the pending sender DB"
    );
    publish_pair(&bare, &alice, &proposal, &epoch);
    let observed = if delay {
        run(&alice, &["sync"], fault)
    } else {
        observed
    };
    check_after_delay(&bare, &alice);
    observed
}

fn publish_pair(bare: &Path, alice: &Path, proposal: &str, epoch: &str) {
    // Publish the exact already-signed pair, without asking the sender to sign again.
    git(
        alice,
        &[
            "push",
            "--atomic",
            "--no-verify",
            &bare.to_string_lossy(),
            &format!("{proposal}:{LOG}"),
            &format!("{epoch}:{EPOCH}"),
        ],
    );
}

fn check_after_delay(bare: &Path, alice: &Path) {
    mlsgit(alice, &["sync"]);
    check_member(bare, alice);
    git(alice, &["commit", "--allow-empty", "-m", "after delay"]);
    git(alice, &["push", "origin", "main"]);
    mlsgit(bare, &["audit", "--history", "main"]);
}

#[test]
fn publication_during_rollback_then_peer_advance() {
    let (tmp, bare, alice) = fixture();
    let (bob, _) = onboard_member(&bare, tmp.path(), &alice, "bob", "bob");
    let (proposal, epoch) = staged_rotation(&alice);
    let state = state_dir(&alice);
    let sender = std::fs::read(state.join("mls.sqlite")).unwrap();
    let signer = || {
        LocalIdentity::read(&state.join("identity.toml"))
            .unwrap()
            .public_key
    };
    let old_signer = signer();
    run(&alice, &["sync"], "crash:rename:identity.toml");
    // Parent DB is back but the local ref still names the tentative epoch.
    assert!(
        std::fs::read(state.join("mls.sqlite")).unwrap()
            == std::fs::read(state.join("mls.sqlite.bak")).unwrap()
    );
    assert_eq!(git(&alice, &["rev-parse", EPOCH]), epoch);
    publish_pair(&bare, &alice, &proposal, &epoch);
    mlsgit(&bob, &["sync"]);
    mlsgit(&bob, &["update"]);
    // Interrupt the sender restore too: DB installed, signer and journal still stale.
    run(&alice, &["sync"], "crash:rename:identity.toml");
    assert!(!state.join("mls.sqlite.bak").exists());
    assert!(std::fs::read(state.join("mls.sqlite")).unwrap() == sender);
    assert_eq!(signer(), old_signer);
    check_after_delay(&bare, &alice);
}

#[test]
fn interrupted_rollback() {
    rollback(false, "crash:rename:identity.toml");
}

#[test]
fn delayed_publication() {
    rollback(true, "crash:rename:identity.toml");
}

fn init(fault: &str) -> Vec<String> {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("alice");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-b", "main"]);
    std::fs::write(repo.join("draft"), "staged").unwrap();
    git(&repo, &["add", "draft"]);
    std::fs::write(repo.join("draft"), "unstaged").unwrap();
    let args = ["init", "--name", "alice"];
    let trace = run(&repo, &args, fault);
    if fault != "trace" {
        assert_eq!(git(&repo, &["show", ":draft"]), "staged");
        mlsgit(&repo, &args);
    }
    assert_eq!(std::fs::read(repo.join("draft")).unwrap(), b"unstaged");
    assert_eq!(git(&repo, &["show", "--textconv", ":draft"]), "staged");
    assert_ne!(git(&repo, &["show", ":draft"]), "staged");
    trace
}

fn attach(fault: &str) -> Vec<String> {
    let (tmp, bare, alice) = fixture();
    let copy = clone_user(&bare, tmp.path(), "copy");
    std::os::unix::fs::symlink(user_home(&alice), user_home(&copy)).unwrap();
    let trace = run(&copy, &["join"], fault);
    mlsgit(&copy, &["sync"]);
    check_member(&bare, &copy);
    assert_eq!(
        std::fs::read(copy.join("data.bin")).unwrap(),
        b"\0\xfforiginal"
    );
    assert_eq!(
        git(&copy, &["ls-files", "--stage"]),
        git(&alice, &["ls-files", "--stage"])
    );
    trace
}

fn onboard(command: &str, fault: &str) -> Vec<String> {
    let (tmp, bare, alice) = fixture();
    let bob = clone_user(&bare, tmp.path(), "bob");
    let mut trace = vec![];
    let request = ["join", "--name", "bob"];
    if command == "request" {
        trace = run(&bob, &request, fault);
        if state_dir(&bob).join("enrolling").exists()
            || !state_dir(&bob).join("identity.toml").exists()
        {
            mlsgit(&bob, &request);
        }
    } else {
        mlsgit(&bob, &request);
    }
    let id = read_member_id(&bob);
    git(&bob, &["push", "-u", "origin", &format!("welcome/{id}")]);
    let welcome = ["welcome", &id];
    if command == "welcome" {
        let parent = git(&bare, &["rev-parse", EPOCH]);
        trace = run(&alice, &welcome, fault);
        mlsgit(&alice, &["sync"]);
        if git(&bare, &["rev-parse", EPOCH]) == parent {
            mlsgit(&alice, &welcome);
        }
    } else {
        mlsgit(&alice, &welcome);
    }
    if command == "join" {
        let state = state_dir(&bob);
        let kp = std::fs::read(state.join("mls.sqlite")).unwrap();
        trace = run(&bob, &["join"], fault);
        if LocalIdentity::read(&state.join("identity.toml"))
            .unwrap()
            .group_id
            .is_empty()
        {
            assert!(["mls.sqlite", "mls.sqlite.join.bak"]
                .iter()
                .any(|p| std::fs::read(state.join(p)).is_ok_and(|b| b == kp)));
            mlsgit(&bob, &["join"]);
        } else {
            mlsgit(&bob, &["sync"]);
        }
    } else {
        mlsgit(&bob, &["join"]);
    }
    assert_eq!(read_member_id(&bob), id);
    assert_eq!(
        std::fs::read(bob.join("data.bin")).unwrap(),
        b"\0\xfforiginal"
    );
    check_member(&bare, &bob);
    trace
}

fn remove(fault: &str) -> Vec<String> {
    let (tmp, bare, alice) = fixture();
    let (bob, id) = onboard_member(&bare, tmp.path(), &alice, "bob", "bob");
    let parent = git(&bare, &["rev-parse", EPOCH]);
    let args = ["remove", &id];
    let trace = run(&alice, &args, fault);
    mlsgit(&alice, &["sync"]);
    if git(&bare, &["rev-parse", EPOCH]) == parent {
        check_member(&bare, &bob);
        mlsgit(&alice, &args);
    }
    check_member(&bare, &alice);
    let eviction = run(&bob, &["sync"], "crash:rename:identity.toml");
    ordered(&eviction, "mls.sqlite", "unlink:mls.sqlite.sync.bak");
    let err = mlsgit_try(&bob, &["sync"]).unwrap_err();
    assert!(err.contains("removed"), "{err}");
    assert!(LocalIdentity::read(&state_dir(&bob).join("identity.toml"))
        .unwrap()
        .evicted_at_epoch
        .is_some());
    assert_eq!(
        run_cmd(&bob, "git", &["show", "--textconv", "HEAD:data.bin"]).stdout,
        b"\0\xfforiginal"
    );
    trace
}

fn catch_up(fault: &str) -> Vec<String> {
    let (tmp, bare, alice) = fixture();
    let (bob, _) = onboard_member(&bare, tmp.path(), &alice, "bob", "bob");
    mlsgit(&alice, &["update"]);
    std::fs::write(alice.join("middle"), "intermediate").unwrap();
    git(&alice, &["add", "middle"]);
    git(&alice, &["commit", "-m", "middle"]);
    git(&alice, &["push", "origin", "main"]);
    mlsgit(&alice, &["update"]);
    let trace = run(&bob, &["sync"], fault);
    mlsgit(&bob, &["sync"]);
    assert_eq!(std::fs::read(bob.join("middle")).unwrap(), b"intermediate");
    check_member(&bare, &bob);
    trace
}

#[test]
fn enrollment_faults() {
    init("crash:rename:group_id");
    onboard("request", "crash:rename:identity.toml");
    onboard("request", "full:write:identity.toml");
}
#[test]
fn welcome_faults() {
    onboard("welcome", "crash:send:publication");
    onboard("welcome", "crash:accepted:publication");
    onboard("join", "crash:rename:identity.toml");
}
#[test]
fn removal_faults() {
    remove("crash:send:publication");
    remove("crash:accepted:publication");
}
#[test]
fn intermediate_epoch_faults() {
    catch_up("full:write:epoch_secrets.enc");
}

#[test]
fn concurrent_checkouts() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    let (tmp, bare, alice) = fixture();
    let copy = clone_user(&bare, tmp.path(), "copy");
    std::os::unix::fs::symlink(user_home(&alice), user_home(&copy)).unwrap();
    mlsgit(&copy, &["join"]);
    let mut writer = invoke(&alice, &["update"], "pause:send:publication")
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(writer.stderr.take().unwrap()).lines();
    let mut trace = vec![];
    loop {
        let line = lines.next().expect("writer exited before send").unwrap();
        if line.contains("send:publication pause") {
            break;
        }
        if let Some(event) = line.strip_prefix("fs-ok ") {
            trace.push(event.split_once(' ').unwrap().1.to_owned());
        }
    }
    let backup = state_dir(&copy).join("mls.sqlite.bak");
    let before = std::fs::read(&backup).unwrap();
    let lock = std::fs::File::open(state_dir(&copy).join("sync.lock")).unwrap();
    assert!(matches!(
        lock.try_lock(),
        Err(std::fs::TryLockError::WouldBlock)
    ));
    let other = invoke(&copy, &["sync"], "trace")
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(writer.stdin.take());
    assert_eq!(writer.wait().unwrap().code(), Some(86));
    let out = other.wait_with_output().unwrap();
    let log = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && log.contains("owning checkout"),
        "{log}"
    );
    assert!(!log.contains("fs-ok "), "{log}");
    assert!(std::fs::read(backup).unwrap() == before);
    mlsgit(&alice, &["sync"]);
    mlsgit(&copy, &["sync"]);
    check_member(&bare, &copy);
    ordered(&trace, "epoch.owner.bak", "rename:mls.sqlite.bak");
}

// Project each dependency onto a single replacement. Only the latest version counts.
struct Order(Schedule);
impl Model for Order {
    type State = Disk;
    type Action = bool;
    fn init_states(&self) -> Vec<Disk> {
        self.0.init_states()
    }
    fn actions(&self, s: &Disk, a: &mut Vec<bool>) {
        self.0.actions(s, a);
    }
    fn next_state(&self, s: &Disk, a: bool) -> Option<Disk> {
        self.0.next_state(s, a)
    }
    fn properties(&self) -> Vec<Property<Self>> {
        vec![Property::always("prerequisite survives", |_, s: &Disk| {
            !s.exposed || s.durable & DB != 0
        })]
    }
}

fn ordered(trace: &[String], file: &str, cut: &str) {
    let end = trace
        .iter()
        .position(|p| p == cut)
        .unwrap_or_else(|| panic!("missing {cut}: {trace:?}"));
    let start = trace[..end]
        .iter()
        .rposition(|p| p == &format!("create:{file}"))
        .unwrap_or_else(|| panic!("missing {file} before {cut}: {trace:?}"));
    let mut events: Vec<_> = trace[start..end]
        .iter()
        .filter_map(|e| {
            let (op, name) = e.split_once(':').unwrap();
            (name == file).then(|| format!("{op}:mls.sqlite"))
        })
        .collect();
    events.push("send:publication".into());
    let checker = Order(Schedule(events.clone())).checker().spawn_bfs().join();
    checker.assert_properties();
    events.retain(|e| e != "dir-sync:mls.sqlite");
    let broken = Order(Schedule(events)).checker().spawn_bfs().join();
    assert!(broken.discoveries().contains_key("prerequisite survives"));
}

type Scenario = (&'static str, fn(&str) -> Vec<String>);
const PATHS: &[Scenario] = &[
    ("init", init),
    ("request", |f| onboard("request", f)),
    ("attach", attach),
    ("welcome", |f| onboard("welcome", f)),
    ("join", |f| onboard("join", f)),
    ("remove", remove),
    ("catch-up", catch_up),
    ("rollback", |f| rollback(false, f)),
    ("delay", |f| rollback(true, f)),
];

#[test]
fn lifecycle_traces() {
    for &(name, scenario) in PATHS {
        let t = scenario("trace");
        println!("{name}: {} events", t.len());
        match name {
            "init" | "request" => {
                ordered(&t, "mls.sqlite", "rename:identity.toml");
                ordered(
                    &t,
                    if name == "init" {
                        "epoch_secrets.enc"
                    } else {
                        "enrolling"
                    },
                    "rename:identity.toml",
                );
            }
            "attach" => {
                ordered(&t, "attaching", "rename:data.bin");
                ordered(&t, "data.bin", "unlink:attaching");
            }
            "welcome" | "remove" => {
                ordered(&t, "mls.sqlite.bak", "rename:mls.sqlite");
                ordered(&t, "sender", "send:publication");
                ordered(&t, "epoch_secrets.enc", "unlink:mls.sqlite.bak");
            }
            "join" => {
                ordered(&t, "mls.sqlite.join.bak", "rename:mls.sqlite");
                ordered(&t, "attaching", "rename:identity.toml");
                ordered(&t, "identity.toml", "unlink:mls.sqlite.join.bak");
            }
            "catch-up" => {
                ordered(&t, "mls.sqlite.sync.bak", "rename:mls.sqlite");
                ordered(&t, "epoch_secrets.enc", "rename:mls.sqlite");
                assert_eq!(
                    t.iter()
                        .filter(|p| *p == "dir-sync:epoch_secrets.enc")
                        .count(),
                    2
                );
            }
            "rollback" => {
                assert!(!t.iter().any(|p| p.ends_with(":sender")));
                ordered(&t, "mls.sqlite", "unlink:mls.sqlite.bak");
                ordered(&t, "identity.toml", "unlink:mls.sqlite.bak");
            }
            "delay" => {
                for file in ["mls.sqlite", "identity.toml", "epoch_secrets.enc"] {
                    ordered(&t, file, "unlink:sender");
                }
            }
            _ => unreachable!(),
        }
    }
}

#[test]
#[ignore = "fresh lifecycle fixture per event and fault; run make faults-full"]
fn lifecycle_sweep() {
    std::thread::scope(|scope| {
        for &(name, scenario) in PATHS {
            scope.spawn(move || {
                let trace = scenario("trace");
                for (i, point) in trace.iter().enumerate() {
                    for mode in ["crash", "error", "full"] {
                        if point.ends_with(":publication") && mode != "crash" {
                            continue;
                        }
                        eprintln!("{name} {mode}:{i} {point}");
                        let prefix = scenario(&format!("{mode}:{i}"));
                        assert_eq!(prefix.len(), i);
                    }
                }
            });
        }
    });
}

#[test]
fn stash_and_conflict_recovery_across_rotation() {
    let (_tmp, bare, alice) = fixture();
    let file = alice.join("notes");
    let commit = |text: &str| {
        std::fs::write(&file, text).unwrap();
        git(&alice, &["add", "notes"]);
        git(&alice, &["commit", "-m", text]);
    };
    commit("base");
    git(&alice, &["push", "origin", "main"]);
    std::fs::write(&file, "staged").unwrap();
    git(&alice, &["add", "notes"]);
    let staged = git(&alice, &["rev-parse", ":notes"]);
    std::fs::write(&file, "unstaged").unwrap();
    git(&alice, &["stash", "push"]);
    run(&alice, &["update"], "crash:accepted:publication");
    mlsgit(&alice, &["sync"]);
    git(&alice, &["stash", "pop", "--index"]);
    assert_eq!(git(&alice, &["rev-parse", ":notes"]), staged);
    assert_eq!(git(&alice, &["show", "--textconv", ":notes"]), "staged");
    assert_eq!(std::fs::read(&file).unwrap(), b"unstaged");
    git(&alice, &["reset", "--mixed", "HEAD"]);
    assert_eq!(std::fs::read(&file).unwrap(), b"unstaged");
    git(&alice, &["checkout", "-b", "side"]);
    commit("side");
    git(&alice, &["checkout", "main"]);
    commit("main");
    let draft = alice.join("data.bin");
    std::fs::write(&draft, b"\x00\xffdraft").unwrap();
    assert!(git_try(&alice, &["merge", "--no-edit", "side"]).is_err());
    let conflict = std::fs::read_to_string(&file).unwrap();
    assert!(conflict.contains("<<<<<<< ours") && conflict.contains(">>>>>>> theirs"));
    assert!(conflict.contains("main") && conflict.contains("side"));
    // Recovery must not clobber an in-progress resolution or an unrelated unstaged edit.
    std::fs::write(&file, "resolution").unwrap();
    let index = git(&alice, &["ls-files", "--stage"]);
    run(&alice, &["update"], "crash:send:publication");
    assert!(mlsgit_try(&alice, &["sync"]).is_err());
    assert_eq!(git(&alice, &["ls-files", "--stage"]), index);
    assert_eq!(std::fs::read(&file).unwrap(), b"resolution");
    assert_eq!(std::fs::read(&draft).unwrap(), b"\x00\xffdraft");
    git(&alice, &["merge", "--abort"]);
    assert_eq!(std::fs::read(&file).unwrap(), b"main");
    assert_eq!(std::fs::read(&draft).unwrap(), b"\x00\xffdraft");
    git(&alice, &["restore", "data.bin"]);
    git(&alice, &["checkout", "side"]);
    assert!(git_try(&alice, &["rebase", "main"]).is_err());
    git(&alice, &["rebase", "--abort"]);
    assert_eq!(std::fs::read(&file).unwrap(), b"side");
    check_member(&bare, &alice);
}
