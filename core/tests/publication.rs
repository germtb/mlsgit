//! Bounded publication model. Writer and reader use independent transitions; replay uses the TCB guard.
use stateright::{Checker, Model, Property};

const LIMIT: usize = 4;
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
    Merge(usize, u8),
    Rewrite(usize),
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
    old: Option<u8>,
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
    pending: [Option<Entry>; 2],
    crashed: [bool; 2],
    confirmed: [bool; 2],
    // Independent receipts for successful writes, including those whose ACK was lost.
    receipts: Vec<Entry>,
}

impl Change {
    fn branch(self) -> Option<usize> {
        match self {
            Self::Append(b)
            | Self::Merge(b, _)
            | Self::Rewrite(b)
            | Self::Delete(b)
            | Self::PublishExisting(b, _) => Some(b),
            _ => None,
        }
    }

    fn creates_commit(self) -> bool {
        matches!(self, Self::Append(_) | Self::Merge(_, _) | Self::Rewrite(_))
    }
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
                changes.push(Change::Rewrite(b));
                if let Some(other) = self.refs.tips[1 - b] {
                    if Some(other) != self.refs.tips[b] {
                        changes.push(Change::Merge(b, other));
                    }
                }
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
                old: change.branch().and_then(|b| self.refs.tips[b]),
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
            // Distinct symbolic IDs represent exact OIDs inside this bounded linear execution.
            let oid = |v: Option<u8>| [v.unwrap_or(u8::MAX); 32];
            let (old, current, new) = match e.change.branch() {
                Some(b) => (
                    e.old,
                    refs.tips[b],
                    match e.change {
                        Change::Delete(_) => None,
                        Change::PublishExisting(_, id) => Some(id),
                        _ => Some(i as u8),
                    },
                ),
                None => (Some(e.epoch), Some(refs.epoch), Some(e.epoch + 1)),
            };
            if !mlsgit_core::protocol::publication_step(
                &oid(Some(e.parent as u8)),
                &oid(Some(i as u8)),
                &oid(Some(e.epoch)),
                &oid(Some(refs.epoch)),
                &oid(old),
                &oid(current),
                &oid(new),
                e.signer == alice || (bob && e.signer == Key::Bob),
            ) {
                return None;
            }
            match e.change {
                Change::Append(b) => refs.tips[b] = Some(i as u8),
                Change::Rewrite(b) => {
                    e.old?;
                    refs.tips[b] = Some(i as u8);
                }
                Change::Merge(b, other) => {
                    e.old?;
                    if Some(other) != refs.tips[1 - b] {
                        return None;
                    }
                    refs.tips[b] = Some(i as u8);
                }
                Change::PublishExisting(b, id) => {
                    if refs.tips[b].is_some()
                        || !self.log.get(id as usize)?.change.creates_commit()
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
    SendPending(usize),
    Crash(usize),
    Reconcile(usize),
}

#[derive(Clone, Copy, PartialEq)]
enum Protocol {
    Atomic,
    NoParentCas,
    SplitWrite,
    UnboundRef,
    TipOnlyRecovery,
    HeightOnlyPin,
    DiscardUncertain,
}

impl Protocol {
    fn accepts(self, pin: &[Entry], offered: &State, available: &[bool]) -> bool {
        let extends = if self == Self::HeightOnlyPin {
            offered.log.len() >= pin.len()
        } else {
            offered.log.starts_with(pin)
        };
        extends
            && offered
                .log
                .iter()
                .enumerate()
                .all(|(i, e)| !e.change.creates_commit() || available.get(i) == Some(&true))
            && offered.replay().is_some_and(|expected| {
                if self == Self::UnboundRef {
                    offered.refs.epoch == expected.epoch
                        && offered
                            .refs
                            .tips
                            .iter()
                            .all(|tip| expected.tips.contains(tip))
                } else {
                    offered.refs == expected
                }
            })
    }
}

impl Model for Protocol {
    type State = State;
    type Action = Action;

    fn init_states(&self) -> Vec<State> {
        vec![State::default()]
    }

    fn actions(&self, s: &State, actions: &mut Vec<Action>) {
        for writer in 0..2 {
            if s.pending[writer].is_some() {
                actions.push(Action::Reconcile(writer));
                if !s.crashed[writer] {
                    actions.push(Action::Crash(writer));
                    if s.log.len() < LIMIT {
                        actions.push(Action::SendPending(writer));
                    }
                }
            }
        }
        if s.log.len() >= LIMIT {
            return;
        }
        for key in [Key::Alice, Key::RotatedAlice, Key::Bob] {
            if !s.active(key) || s.pending[usize::from(key == Key::Bob)].is_some() {
                continue;
            }
            for entry in s.proposals(key) {
                actions.push(Action::Publish(entry));
                if s.log.len() + 1 < LIMIT {
                    actions.push(Action::Prepare(entry));
                }
            }
        }
    }

    fn next_state(&self, s: &State, action: Action) -> Option<State> {
        let mut n = s.clone();
        let entry = match action {
            Action::Prepare(e) => {
                let w = usize::from(e.signer == Key::Bob);
                n.pending[w] = Some(e);
                n.confirmed[w] = false;
                return Some(n);
            }
            Action::Crash(w) => {
                n.crashed[w] = true;
                return Some(n);
            }
            Action::Reconcile(w) => {
                let p = n.pending[w]?;
                n.crashed[w] = false;
                // An unchanged head is not a rejection receipt. Retry exactly the staged bytes.
                if s.log.len() == p.parent && *self != Protocol::DiscardUncertain {
                    return Some(n);
                }
                n.pending[w] = None;
                // A confirmed ancestor is committed even if the remote advanced after losing our ACK.
                n.confirmed[w] = if *self == Protocol::TipOnlyRecovery {
                    s.log.last() == Some(&p)
                } else {
                    s.log.get(p.parent) == Some(&p)
                };
                return Some(n);
            }
            Action::SendPending(w) => s.pending[w]?,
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
            Change::Append(b) | Change::Rewrite(b) | Change::Merge(b, _) => {
                n.refs.tips[b] = Some(id)
            }
            Change::PublishExisting(b, id) => n.refs.tips[b] = Some(id),
            Change::Delete(b) => n.refs.tips[b] = None,
            Change::RemoveBob | Change::RotateAlice => n.refs.epoch += 1,
        }
        if *self != Protocol::SplitWrite {
            n.log.push(entry);
        }
        n.receipts.push(entry);
        if let Action::SendPending(w) = action {
            n.crashed[w] = true;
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
            Property::always("reject stale or divergent views", |m, s: &State| {
                let Some((last, parent)) = s.log.split_last() else {
                    return true;
                };
                let available = [true; LIMIT];
                let mut fork = State {
                    log: parent.to_vec(),
                    ..State::default()
                };
                let Some(refs) = fork.replay() else {
                    return false;
                };
                fork.refs = refs;
                if m.accepts(&s.log, &fork, &available) {
                    return false;
                }
                // A separately authorized sibling may be accepted from the common ancestor only.
                let other = fork
                    .proposals(last.signer)
                    .into_iter()
                    .find(|e| e != last)
                    .unwrap();
                let sibling = m.next_state(&fork, Action::Publish(other)).unwrap();
                m.accepts(parent, &sibling, &available) && !m.accepts(&s.log, &sibling, &available)
            }),
            Property::always("missing historical objects block replay", |m, s: &State| {
                s.log.iter().enumerate().all(|(i, e)| {
                    let mut available = [true; LIMIT];
                    available[i] = false;
                    !e.change.creates_commit() || !m.accepts(&[], s, &available)
                })
            }),
            Property::always("branch substitution rejected", |m, s: &State| {
                for b in BRANCHES {
                    let mut offered = s.clone();
                    offered.refs.tips[b] = s.refs.tips[1 - b];
                    if offered.refs != s.refs && m.accepts(&[], &offered, &[true; LIMIT]) {
                        return false;
                    }
                }
                true
            }),
            Property::always("retry resolves from exact parent", |m, s: &State| {
                (0..2).all(|w| {
                    let Some(p) = s.pending[w] else { return true };
                    let Some(after) = m.next_state(s, Action::Reconcile(w)) else {
                        return false;
                    };
                    if p.parent == s.log.len() {
                        return after.pending[w] == Some(p) && !after.crashed[w];
                    }
                    after.pending[w].is_none()
                        && after.pending[1 - w] == s.pending[1 - w]
                        && after.refs == s.refs
                        && after.log == s.log
                        && after.confirmed[w] == s.receipts.contains(&p)
                })
            }),
            Property::always("surviving writer can refresh and retry", |m, s: &State| {
                (0..2).all(|w| {
                    let Some(p) = s.pending[w] else { return true };
                    if !s.active(p.signer) || s.log.len() >= LIMIT {
                        return true;
                    }
                    let Some(clear) = m.next_state(s, Action::Reconcile(w)) else {
                        return false;
                    };
                    if p.parent == s.log.len() {
                        return m
                            .next_state(&clear, Action::SendPending(w))
                            .is_some_and(|next| next.log.last() == Some(&p));
                    }
                    if clear.confirmed[w] {
                        return true;
                    }
                    let mut actions = Vec::new();
                    m.actions(&clear, &mut actions);
                    BRANCHES.into_iter().all(|b| {
                        actions.iter().any(|&a| {
                            matches!(a, Action::Publish(e)
                        if e.signer == p.signer && e.change == Change::Append(b)
                        && m.next_state(&clear, a).is_some_and(|next| next.log.last() == Some(&e)))
                        })
                    })
                })
            }),
            Property::sometimes("stale Bob races removal", |_, s: &State| {
                s.pending[1].is_some_and(|p| !s.active(p.signer) && !s.log.contains(&p))
            }),
            Property::sometimes("both writers pending during retirement", |_, s: &State| {
                s.pending.iter().all(Option::is_some) && !s.active(Key::Bob)
            }),
            Property::sometimes("lost ACK followed by retirement", |_, s: &State| {
                s.crashed[1]
                    && s.pending[1].is_some_and(|p| s.log.contains(&p) && !s.active(p.signer))
            }),
            Property::sometimes("merge after rewrite", |_, s: &State| {
                s.log.iter().any(|e| matches!(e.change, Change::Rewrite(_)))
                    && s.log
                        .iter()
                        .any(|e| matches!(e.change, Change::Merge(_, _)))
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
        (Protocol::HeightOnlyPin, "reject stale or divergent views"),
        (
            Protocol::DiscardUncertain,
            "retry resolves from exact parent",
        ),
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
    let push = |parent: &str, tip: &str, dst: &str, old: Option<&str>, new: Option<&str>| {
        let intent = mlsgit_publication::Transition {
            group: "test".into(),
            signer: "alice".into(),
            epoch: base.clone(),
            destination: dst.into(),
            parent: parent.into(),
            old: old.map(String::from),
            new: new.map(String::from),
        };
        let args = intent
            .push_args("remote.git", tip, parent.is_empty())
            .unwrap();
        run(&args.iter().map(String::as_str).collect::<Vec<_>>())
            .status
            .success()
    };
    assert!(push("", &base, branch, None, Some(&base)));
    assert!(push(&base, &winner, epoch, Some(&base), Some(&winner)));
    assert!(!push(&base, &loser, branch, Some(&base), Some(&loser)));
    assert!(!push(&winner, &loser, branch, Some(&winner), Some(&loser)));
    let read = |name: &str| git(&["--git-dir=remote.git", "rev-parse", name]);
    assert_eq!(read(branch), base);
    assert_eq!(read(log), winner);
    assert_eq!(read(epoch), winner);
    assert!(push(&winner, &loser, branch, Some(&base), Some(&loser)));
    assert_eq!(read(branch), loser);
    assert_eq!(read(log), loser);

    // An extra publication parent, not a textual OID, retains the deleted branch's objects.
    let tree = git(&["rev-parse", "HEAD^{tree}"]);
    let node = |parents: &[&str], msg: &str| {
        let mut args = vec![
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.org",
            "commit-tree",
            &tree,
            "-m",
            msg,
        ];
        for parent in parents {
            args.extend(["-p", parent]);
        }
        git(&args)
    };
    let topic = node(&[], "independent code root");
    let publish = node(&[&loser, &topic], "publish topic");
    let delete = node(&[&publish], "delete topic");
    assert!(push(&loser, &publish, branch, Some(&loser), Some(&topic)));
    assert!(push(&publish, &delete, branch, Some(&topic), None));
    assert!(
        !run(&["--git-dir=remote.git", "rev-parse", "--verify", branch])
            .status
            .success()
    );
    git(&["--git-dir=remote.git", "gc", "--prune=now"]);
    git(&[
        "--git-dir=remote.git",
        "merge-base",
        "--is-ancestor",
        &topic,
        log,
    ]);
    assert_eq!(read(&format!("{log}~2")), loser);
}
