//! Exhaustive state-machine model checking via Stateright (TLA+-equivalent in Rust).
//!
//! Verifies all reachable concurrent interleavings of:
//!   1. Git-as-DS CAS epoch linearizability, rollback safety, and post-removal lockout.
//!   2. Git `filter.mlsgit.process` pkt-line v2 handshake & request/response deadlock-freedom.

use stateright::{Checker, Model, Property};

// =========================================================================
// 1. Concurrent Git-as-DS CAS Epoch State Machine
// =========================================================================

const NUM_MEMBERS: usize = 3; // 0 = Alice, 1 = Bob, 2 = Carol
const MAX_EPOCHS: u8 = 4;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum EpochOp {
    Add(usize),
    Remove(usize),
    Update(usize),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct MemberLocal {
    joined: bool,
    local_epoch: u8,
    evicted_at: Option<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CasState {
    remote_epoch: u8,
    /// Commit log on origin/main: index i stores the op transitioning epoch i -> i+1.
    commits: Vec<EpochOp>,
    /// Active roster on origin/main at `remote_epoch`.
    remote_roster: [bool; NUM_MEMBERS],
    /// Local state of each member's clone (`.git/mlsgit/mls.sqlite` + `identity.toml`).
    members: [MemberLocal; NUM_MEMBERS],
    /// Tracks whether a concurrent CAS conflict + rollback occurred in this trace.
    saw_cas_rollback: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum CasAction {
    /// Member `actor` attempts an epoch-advancing op (`Add`/`Remove`/`Update`) + CAS push.
    AttemptEpochOp { actor: usize, op: EpochOp },
    /// Member `actor` runs `sync` / `git pull` to apply commits from origin/main.
    Sync { actor: usize },
    /// Welcomed member completes Phase 2 join at current `remote_epoch`.
    CompleteJoin { actor: usize },
}

struct GitCasModel;

impl Model for GitCasModel {
    type State = CasState;
    type Action = CasAction;

    fn init_states(&self) -> Vec<Self::State> {
        let mut roster = [false; NUM_MEMBERS];
        roster[0] = true; // Alice initializes group at epoch 0
        let members = [
            MemberLocal { joined: true, local_epoch: 0, evicted_at: None },
            MemberLocal { joined: false, local_epoch: 0, evicted_at: None },
            MemberLocal { joined: false, local_epoch: 0, evicted_at: None },
        ];
        vec![CasState {
            remote_epoch: 0,
            commits: Vec::new(),
            remote_roster: roster,
            members,
            saw_cas_rollback: false,
        }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        for actor in 0..NUM_MEMBERS {
            let m = &state.members[actor];

            // Unjoined member who is in the remote roster can complete Phase 2 join.
            if !m.joined && state.remote_roster[actor] {
                actions.push(CasAction::CompleteJoin { actor });
            }

            // Joined member behind remote_epoch can sync (even if evicted, to test eviction handling).
            if m.joined && m.local_epoch < state.remote_epoch && m.evicted_at.is_none() {
                actions.push(CasAction::Sync { actor });
            }

            // Joined, non-evicted member can attempt epoch-advancing ops (including when stale -> CAS race!).
            if m.joined && m.evicted_at.is_none() && state.remote_epoch < MAX_EPOCHS {
                actions.push(CasAction::AttemptEpochOp {
                    actor,
                    op: EpochOp::Update(actor),
                });
                for target in 0..NUM_MEMBERS {
                    if target == actor {
                        continue;
                    }
                    if !state.remote_roster[target] && !state.members[target].joined {
                        actions.push(CasAction::AttemptEpochOp {
                            actor,
                            op: EpochOp::Add(target),
                        });
                    }
                    if state.remote_roster[target] {
                        actions.push(CasAction::AttemptEpochOp {
                            actor,
                            op: EpochOp::Remove(target),
                        });
                    }
                }
            }
        }
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next = state.clone();
        match action {
            CasAction::CompleteJoin { actor } => {
                next.members[actor].joined = true;
                next.members[actor].local_epoch = state.remote_epoch;
                Some(next)
            }
            CasAction::Sync { actor } => {
                let mut cur_ep = next.members[actor].local_epoch;
                while cur_ep < next.remote_epoch {
                    let op = &next.commits[cur_ep as usize];
                    if matches!(op, EpochOp::Remove(target) if *target == actor) {
                        // Evicted! Local SQLite stays at last authorized epoch (`cur_ep`),
                        // while `evicted_at` records `cur_ep + 1`.
                        next.members[actor].evicted_at = Some(cur_ep + 1);
                        break;
                    }
                    cur_ep += 1;
                    next.members[actor].local_epoch = cur_ep;
                }
                Some(next)
            }
            CasAction::AttemptEpochOp { actor, op } => {
                // Local mutation advances actor's snapshot, then attempts CAS push to origin/main.
                if next.members[actor].local_epoch == next.remote_epoch && next.remote_roster[actor] {
                    // CAS push succeeds: origin/main advances linearly by 1.
                    match op {
                        EpochOp::Add(t) => next.remote_roster[t] = true,
                        EpochOp::Remove(t) => next.remote_roster[t] = false,
                        EpochOp::Update(_) => {}
                    }
                    next.commits.push(op);
                    next.remote_epoch += 1;
                    next.members[actor].local_epoch = next.remote_epoch;
                } else {
                    // CAS push rejected (stale epoch or evicted): EpochRollbackGuard rolls back
                    // local_epoch unchanged!
                    next.saw_cas_rollback = true;
                }
                Some(next)
            }
        }
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("linear_commit_log_matches_remote_epoch", |_, s: &CasState| {
                s.commits.len() == s.remote_epoch as usize
            }),
            Property::always("no_member_exceeds_remote_epoch", |_, s: &CasState| {
                s.members.iter().all(|m| m.local_epoch <= s.remote_epoch)
            }),
            Property::always("evicted_member_keeps_pre_removal_epoch", |_, s: &CasState| {
                s.members.iter().all(|m| match m.evicted_at {
                    Some(ev_ep) => m.local_epoch < ev_ep,
                    None => true,
                })
            }),
            Property::always("removed_member_never_syncs_past_removal", |_, s: &CasState| {
                // Any member currently excluded from remote_roster who was removed at ep R
                // can never advance their local_epoch >= R.
                for target in 0..NUM_MEMBERS {
                    if !s.remote_roster[target] {
                        if let Some(last_rem_idx) = s
                            .commits
                            .iter()
                            .rposition(|op| matches!(op, EpochOp::Remove(t) if *t == target))
                        {
                            let removal_ep = (last_rem_idx + 1) as u8;
                            if s.members[target].local_epoch >= removal_ep {
                                return false;
                            }
                        }
                    }
                }
                true
            }),
            Property::sometimes("concurrent_cas_rollback_and_recovery_reachable", |_, s: &CasState| {
                s.saw_cas_rollback && s.remote_epoch == MAX_EPOCHS
            }),
        ]
    }
}

#[test]
fn model_check_git_cas_epoch_machine() {
    let checker = GitCasModel.checker().spawn_bfs().join();
    checker.assert_properties();
    assert!(checker.unique_state_count() > 100);
}

// =========================================================================
// 2. Git `filter.mlsgit.process` Protocol v2 State Machine (Deadlock-Freedom)
// =========================================================================

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum ClientPhase {
    SendGreeting,
    WaitServerGreeting,
    SendCaps,
    WaitServerCaps,
    SendRequest(u8),
    WaitResponse(u8),
    Done,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum ServerPhase {
    WaitClientGreeting,
    WaitClientCaps,
    WaitRequest,
    FlushedResponse,
    Done,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct FilterProtoState {
    client: ClientPhase,
    server: ServerPhase,
    /// Buffered bytes pending flush from server -> client.
    server_unflushed: bool,
    client_to_server_msg: Option<&'static str>,
    server_to_client_msg: Option<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum FilterProtoAction {
    ClientStep,
    ServerStep,
    ServerFlush,
}

struct FilterProcessModel;

impl Model for FilterProcessModel {
    type State = FilterProtoState;
    type Action = FilterProtoAction;

    fn init_states(&self) -> Vec<Self::State> {
        vec![FilterProtoState {
            client: ClientPhase::SendGreeting,
            server: ServerPhase::WaitClientGreeting,
            server_unflushed: false,
            client_to_server_msg: None,
            server_to_client_msg: None,
        }]
    }

    fn actions(&self, s: &Self::State, actions: &mut Vec<Self::Action>) {
        if s.server_unflushed {
            actions.push(FilterProtoAction::ServerFlush);
        }
        // Client can step when sending or when a flushed server message arrived.
        let client_ready = match s.client {
            ClientPhase::SendGreeting | ClientPhase::SendCaps | ClientPhase::SendRequest(_) => {
                s.client_to_server_msg.is_none()
            }
            ClientPhase::WaitServerGreeting
            | ClientPhase::WaitServerCaps
            | ClientPhase::WaitResponse(_) => s.server_to_client_msg.is_some() && !s.server_unflushed,
            ClientPhase::Done => false,
        };
        if client_ready {
            actions.push(FilterProtoAction::ClientStep);
        }

        // Server can step when a client message arrived.
        let server_ready = match s.server {
            ServerPhase::WaitClientGreeting
            | ServerPhase::WaitClientCaps
            | ServerPhase::WaitRequest => s.client_to_server_msg.is_some(),
            ServerPhase::FlushedResponse | ServerPhase::Done => false,
        };
        if server_ready {
            actions.push(FilterProtoAction::ServerStep);
        }
    }

    fn next_state(&self, s: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut n = s.clone();
        match action {
            FilterProtoAction::ServerFlush => {
                n.server_unflushed = false;
                if n.server == ServerPhase::FlushedResponse {
                    n.server = ServerPhase::WaitRequest;
                }
            }
            FilterProtoAction::ClientStep => match n.client {
                ClientPhase::SendGreeting => {
                    n.client_to_server_msg = Some("greeting");
                    n.client = ClientPhase::WaitServerGreeting;
                }
                ClientPhase::WaitServerGreeting => {
                    assert_eq!(n.server_to_client_msg.take(), Some("server_greeting"));
                    n.client = ClientPhase::SendCaps;
                }
                ClientPhase::SendCaps => {
                    n.client_to_server_msg = Some("caps");
                    n.client = ClientPhase::WaitServerCaps;
                }
                ClientPhase::WaitServerCaps => {
                    assert_eq!(n.server_to_client_msg.take(), Some("server_caps"));
                    n.client = ClientPhase::SendRequest(0);
                }
                ClientPhase::SendRequest(k) if k < 2 => {
                    n.client_to_server_msg = Some("req");
                    n.client = ClientPhase::WaitResponse(k);
                }
                ClientPhase::SendRequest(_) => {
                    n.client_to_server_msg = Some("eof");
                    n.client = ClientPhase::Done;
                }
                ClientPhase::WaitResponse(k) => {
                    assert_eq!(n.server_to_client_msg.take(), Some("resp"));
                    n.client = ClientPhase::SendRequest(k + 1);
                }
                ClientPhase::Done => {}
            },
            FilterProtoAction::ServerStep => match n.server {
                ServerPhase::WaitClientGreeting => {
                    assert_eq!(n.client_to_server_msg.take(), Some("greeting"));
                    n.server_to_client_msg = Some("server_greeting");
                    n.server_unflushed = true; // matches BufWriter::flush() required after greeting!
                    n.server = ServerPhase::WaitClientCaps;
                }
                ServerPhase::WaitClientCaps => {
                    assert_eq!(n.client_to_server_msg.take(), Some("caps"));
                    n.server_to_client_msg = Some("server_caps");
                    n.server_unflushed = true;
                    n.server = ServerPhase::WaitRequest;
                }
                ServerPhase::WaitRequest => match n.client_to_server_msg.take() {
                    Some("req") => {
                        n.server_to_client_msg = Some("resp");
                        n.server_unflushed = true;
                        n.server = ServerPhase::FlushedResponse;
                    }
                    Some("eof") => {
                        n.server = ServerPhase::Done;
                    }
                    other => panic!("unexpected client msg: {:?}", other),
                },
                ServerPhase::FlushedResponse | ServerPhase::Done => {}
            },
        }
        Some(n)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            // No non-terminal state can ever deadlock (every non-Done state has an enabled action).
            Property::always("no_protocol_deadlock", |model, s: &FilterProtoState| {
                if s.client == ClientPhase::Done && s.server == ServerPhase::Done {
                    return true;
                }
                let mut acts = Vec::new();
                model.actions(s, &mut acts);
                !acts.is_empty()
            }),
            Property::sometimes("clean_termination_after_requests", |_, s: &FilterProtoState| {
                s.client == ClientPhase::Done && s.server == ServerPhase::Done
            }),
        ]
    }
}

#[test]
fn model_check_filter_process_deadlock_free() {
    let checker = FilterProcessModel.checker().spawn_bfs().join();
    checker.assert_properties();
}
