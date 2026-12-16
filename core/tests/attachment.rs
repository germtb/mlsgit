//! Two-file restart model; the policy is production code, not a copy of the filter.
use mlsgit_core::policy::{worktree_action, WorktreeAction};
use stateright::{Checker, Model, Property};

const RAW: u8 = 0;
const PLAIN: u8 = 1;
const EDIT: u8 = 2;

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct Checkout {
    disk: [u8; 2],
    cursor: usize,
    pending: bool,
    overwritten: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    Step,
    Restart,
    Edit(usize),
}

struct Attachment;

impl Model for Attachment {
    type State = Checkout;
    type Action = Action;

    fn init_states(&self) -> Vec<Checkout> {
        vec![Checkout {
            disk: [RAW; 2],
            cursor: 0,
            pending: true,
            overwritten: false,
        }]
    }

    fn actions(&self, s: &Checkout, actions: &mut Vec<Action>) {
        if s.pending {
            actions.extend([
                Action::Step,
                Action::Restart,
                Action::Edit(0),
                Action::Edit(1),
            ]);
        }
    }

    fn next_state(&self, s: &Checkout, action: Action) -> Option<Checkout> {
        let mut n = s.clone();
        match action {
            Action::Restart => n.cursor = 0,
            Action::Edit(i) => n.disk[i] = EDIT,
            Action::Step if s.cursor == s.disk.len() => {
                // The final renormalization must reproduce every index entry before clearing the marker.
                if s.disk.iter().all(|v| {
                    worktree_action(true, &[*v], &[RAW], &[PLAIN]) == WorktreeAction::Reuse
                }) {
                    n.pending = false;
                }
            }
            Action::Step => {
                let v = s.disk[s.cursor];
                match worktree_action(true, &[v], &[RAW], &[PLAIN]) {
                    WorktreeAction::Hydrate => {
                        n.overwritten |= v == EDIT;
                        n.disk[s.cursor] = PLAIN;
                    }
                    WorktreeAction::Reuse => {}
                    _ => return None,
                }
                n.cursor += 1;
            }
        }
        Some(n)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("no ciphertext encrypted again", |_, s: &Checkout| {
                s.disk.iter().all(|v| {
                    let a = worktree_action(s.pending, &[*v], &[RAW], &[PLAIN]);
                    a != WorktreeAction::Encrypt || (!s.pending && *v == EDIT)
                })
            }),
            Property::always(
                "edits survive and completion means plaintext",
                |_, s: &Checkout| !s.overwritten && (s.pending || s.disk == [PLAIN; 2]),
            ),
            Property::always("restart converges without edits", |m, s: &Checkout| {
                if !s.pending || s.disk.contains(&EDIT) {
                    return true;
                }
                let mut next = m.next_state(s, Action::Restart).unwrap();
                for _ in 0..=s.disk.len() {
                    let Some(step) = m.next_state(&next, Action::Step) else {
                        return false;
                    };
                    next = step;
                }
                !next.pending && next.disk == [PLAIN; 2]
            }),
            Property::sometimes("restart with mixed disk", |_, s: &Checkout| {
                s.cursor == 0 && s.disk == [PLAIN, RAW]
            }),
        ]
    }
}

#[test]
fn attachment_restart() {
    let checker = Attachment.checker().spawn_bfs().join();
    checker.assert_properties();
}
