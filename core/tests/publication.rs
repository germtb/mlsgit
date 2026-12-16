//! Candidate replacement for epoch checkpoints. No production code or legacy policy in this model.
use stateright::{Checker, Model, Property};

const LIMIT: usize = 3;
const BRANCHES: [usize; 2] = [0, 1];

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Key {
    Alice,
    Bob,
    RotatedAlice,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Change {
    // A fresh commit has the publishing key as author and the current branch tip as parent.
    Append(usize),
    // Explicitly publish an already authenticated commit on another branch.
    PublishExisting(usize, u8),
    Delete(usize),
    RemoveBob,
    RotateAlice,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Entry {
    // Within one linear execution, prefix length identifies the exact parent, NOT a wire counter.
    parent: usize,
    epoch: u8,
    signer: Key,
    change: Change,
}

#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
struct Refs {
    tips: [Option<u8>; 2],
    epoch: u8,
}

#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
struct State {
    log: Vec<Entry>,
    refs: Refs,
    // One durable proposal can race arbitrary immediate transactions by the other writer.
    pending: Option<Entry>,
    crashed: bool,
    confirmed: bool,
    // Independent receipts for successful writes, including those whose ACK was lost.
    receipts: Vec<Entry>,
}

impl State {
    fn active(&self, key: Key) -> bool {
        let rotated = self.log.iter().any(|e| e.change == Change::RotateAlice);
        match key {
            Key::Alice => !rotated,
            Key::RotatedAlice => rotated,
            Key::Bob => !self.log.iter().any(|e| e.change == Change::RemoveBob),
        }
    }

    fn proposals(&self, key: Key) -> Vec<Entry> {
        let mut changes = vec![];
        for b in BRANCHES {
            changes.push(Change::Append(b));
            if self.refs.tips[b].is_some() {
                changes.push(Change::Delete(b));
            }
            if let Some(id) = self.refs.tips[1 - b] {
                if self.refs.tips[b].is_none() {
                    changes.push(Change::PublishExisting(b, id));
                }
            }
        }
        if key != Key::Bob && self.active(Key::Bob) {
            changes.push(Change::RemoveBob);
        }
        if key == Key::Alice {
            changes.push(Change::RotateAlice);
        }
        changes
            .into_iter()
            .map(|change| Entry {
                parent: self.log.len(),
                epoch: self.refs.epoch,
                signer: key,
                change,
            })
            .collect()
    }

    // Independent reader: reconstruct all destinations and membership from genesis, not advertised refs.
    fn replay(&self) -> Option<Refs> {
        let mut refs = Refs::default();
        let mut alice = Key::Alice;
        let mut bob = true;
        for (i, e) in self.log.iter().enumerate() {
            if e.parent != i
                || e.epoch != refs.epoch
                || !(e.signer == alice || (bob && e.signer == Key::Bob))
            {
                return None;
            }
            match e.change {
                Change::Append(b) => refs.tips[b] = Some(i as u8),
                Change::PublishExisting(b, id) => {
                    if refs.tips[b].is_some()
                        || !matches!(self.log.get(id as usize)?.change, Change::Append(_))
                        || id as usize >= i
                    {
                        return None;
                    }
                    refs.tips[b] = Some(id);
                }
                Change::Delete(b) => {
                    refs.tips[b].take()?;
                }
                Change::RemoveBob if bob && e.signer == alice => {
                    bob = false;
                    refs.epoch += 1;
                }
                Change::RotateAlice if e.signer == Key::Alice => {
                    alice = Key::RotatedAlice;
                    refs.epoch += 1;
                }
                _ => return None,
            }
        }
        Some(refs)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Action {
    Prepare(Entry),
    Publish(Entry),
    SendPending,
    Crash,
    Reconcile,
}

#[derive(Clone, Copy, PartialEq)]
enum Protocol {
    Atomic,
    NoParentCas,
    SplitWrite,
    UnboundRef,
    TipOnlyRecovery,
}

impl Model for Protocol {
    type State = State;
    type Action = Action;

    fn init_states(&self) -> Vec<State> {
        vec![State::default()]
    }

    fn actions(&self, s: &State, actions: &mut Vec<Action>) {
        if s.pending.is_some() {
            actions.push(Action::Reconcile);
            if !s.crashed {
                actions.push(Action::Crash);
                if s.log.len() < LIMIT {
                    actions.push(Action::SendPending);
                }
            }
        }
        if s.log.len() == LIMIT {
            return;
        }
        for key in [Key::Alice, Key::RotatedAlice, Key::Bob] {
            if !s.active(key)
                || s.pending
                    .is_some_and(|p| (p.signer == Key::Bob) == (key == Key::Bob))
            {
                continue;
            }
            for entry in s.proposals(key) {
                actions.push(Action::Publish(entry));
                if s.pending.is_none() {
                    actions.push(Action::Prepare(entry));
                }
            }
        }
    }

    fn next_state(&self, s: &State, action: Action) -> Option<State> {
        let mut n = s.clone();
        let entry = match action {
            Action::Prepare(e) => {
                n.pending = Some(e);
                n.confirmed = false;
                return Some(n);
            }
            Action::Crash => {
                n.crashed = true;
                return Some(n);
            }
            Action::Reconcile => {
                let p = n.pending.take()?;
                // A confirmed ancestor is committed even if the remote advanced after losing our ACK.
                n.confirmed = if *self == Protocol::TipOnlyRecovery {
                    s.log.last() == Some(&p)
                } else {
                    s.log.get(p.parent) == Some(&p)
                };
                n.crashed = false;
                return Some(n);
            }
            Action::SendPending => s.pending?,
            Action::Publish(e) => e,
        };
        if entry.parent != s.log.len() {
            if *self != Protocol::NoParentCas || s.log.contains(&entry) {
                return None;
            }
            n.log.truncate(entry.parent);
        }
        let id = n.log.len() as u8;
        match entry.change {
            Change::Append(b) => n.refs.tips[b] = Some(id),
            Change::PublishExisting(b, id) => n.refs.tips[b] = Some(id),
            Change::Delete(b) => n.refs.tips[b] = None,
            Change::RemoveBob | Change::RotateAlice => n.refs.epoch += 1,
        }
        if *self != Protocol::SplitWrite {
            n.log.push(entry);
        }
        n.receipts.push(entry);
        if matches!(action, Action::SendPending) {
            n.crashed = true;
        }
        Some(n)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("accepted writes remain ordered", |_, s: &State| {
                s.log == s.receipts
            }),
            Property::always("refs match authorized replay", |_, s: &State| {
                s.replay().as_ref() == Some(&s.refs)
            }),
            Property::always("branch substitution rejected", |m, s: &State| {
                let Some(expected) = s.replay() else {
                    return false;
                };
                for b in BRANCHES {
                    let mut offered = s.refs.clone();
                    offered.tips[b] = s.refs.tips[1 - b];
                    if offered == s.refs || offered.tips[b].is_none() {
                        continue;
                    }
                    let accepted = if *m == Protocol::UnboundRef {
                        expected.tips.contains(&offered.tips[b])
                    } else {
                        offered == expected
                    };
                    if accepted {
                        return false;
                    }
                }
                true
            }),
            Property::always("retry resolves from exact parent", |m, s: &State| {
                let Some(p) = s.pending else { return true };
                let Some(after) = m.next_state(s, Action::Reconcile) else {
                    return false;
                };
                after.pending.is_none()
                    && after.refs == s.refs
                    && after.log == s.log
                    && after.confirmed == s.receipts.contains(&p)
            }),
            Property::always("surviving writer can refresh and retry", |m, s: &State| {
                let Some(p) = s.pending else { return true };
                if !s.active(p.signer) || s.log.len() >= LIMIT {
                    return true;
                }
                let Some(clear) = m.next_state(s, Action::Reconcile) else {
                    return false;
                };
                if clear.confirmed {
                    return true;
                }
                // No competing writes after refresh; a new append must be enabled on either branch.
                BRANCHES.into_iter().all(|b| {
                    let mut actions = Vec::new();
                    m.actions(&clear, &mut actions);
                    actions.into_iter().any(|a| {
                        matches!(a, Action::Publish(e)
                        if e.signer == p.signer && e.change == Change::Append(b)
                        && m.next_state(&clear, a).is_some_and(|next| next.log.last() == Some(&e)))
                    })
                })
            }),
            Property::sometimes("stale Bob races removal", |_, s: &State| {
                s.pending.is_some_and(|p| {
                    p.signer == Key::Bob && !s.active(Key::Bob) && !s.log.contains(&p)
                })
            }),
            Property::sometimes("lost ACK followed by retirement", |_, s: &State| {
                s.crashed
                    && s.pending
                        .is_some_and(|p| s.log.contains(&p) && !s.active(p.signer))
            }),
            Property::sometimes("delete then recreate", |_, s: &State| {
                matches!(s.log.as_slice(), [a, b, c] if a.change == Change::Append(1)
                    && b.change == Change::Delete(1) && c.change == Change::Append(1))
            }),
        ]
    }
}

#[test]
fn publication_history() {
    let checker = Protocol::Atomic.checker().spawn_bfs().join();
    checker.assert_properties();
    println!("{} unique states", checker.unique_state_count());
}

#[test]
fn invariants_detect_broken_protocols() {
    for (model, name) in [
        (Protocol::NoParentCas, "accepted writes remain ordered"),
        (Protocol::SplitWrite, "refs match authorized replay"),
        (Protocol::UnboundRef, "branch substitution rejected"),
        (
            Protocol::TipOnlyRecovery,
            "retry resolves from exact parent",
        ),
    ] {
        let checker = model.checker().target_max_depth(5).spawn_bfs().join();
        assert!(
            checker.discoveries().contains_key(name),
            "missing counterexample: {name}"
        );
    }
}

// Check the model's serialization assumption against Git, not against another mock server.
#[test]
fn atomic_push_rejects_stale_publication_without_partial_updates() {
    use std::process::Command;
    let dir = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        Command::new("git")
            .current_dir(dir.path())
            .args(args)
            .output()
            .unwrap()
    };
    let git = |args: &[&str]| {
        let out = run(args);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    git(&["init", "-b", "work"]);
    git(&["init", "--bare", "remote.git"]);
    let commit = |msg: &str| {
        git(&[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.org",
            "commit",
            "--allow-empty",
            "--no-gpg-sign",
            "-m",
            msg,
        ]);
        git(&["rev-parse", "HEAD"])
    };
    let base = commit("base");
    let winner = commit("winner");
    // Even a fast-forward must fail if prepared against an obsolete publication.
    let loser = commit("loser");
    let log = "refs/mlsgit/publications";
    let epoch = "refs/mlsgit/epoch";
    let branch = "refs/heads/topic";
    git(&[
        "push",
        "--atomic",
        "remote.git",
        &format!("{base}:{log}"),
        &format!("{base}:{branch}"),
        &format!("{base}:{epoch}"),
    ]);
    let push = |old: &str, next: &str, target: &str| {
        run(&[
            "push",
            "--atomic",
            &format!("--force-with-lease={log}:{old}"),
            "remote.git",
            &format!("{next}:{log}"),
            &format!("{next}:{target}"),
        ])
    };
    assert!(push(&base, &winner, epoch).status.success());
    assert!(!push(&base, &loser, branch).status.success());
    let read = |name: &str| git(&["--git-dir=remote.git", "rev-parse", name]);
    assert_eq!(read(branch), base);
    assert_eq!(read(log), winner);
    assert_eq!(read(epoch), winner);
    assert!(push(&winner, &loser, branch).status.success());
    assert_eq!(read(branch), loser);
    assert_eq!(read(log), loser);
}
