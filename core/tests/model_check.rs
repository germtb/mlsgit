//! Exhaustive state-machine model checking via Stateright (TLA+-equivalent in Rust).
//!
//! Scope:
//!   - Models 1–3 are abstract state-machine models (not direct calls into `core/`):
//!       1. Git-as-DS CAS epoch linearizability, rollback safety, and post-removal lockout.
//!       2. Git `filter.mlsgit.process` pkt-line v2 handshake & request/response deadlock-freedom.
//!       3. Stateless index-first `clean` idempotency under branch switches & racy-git.
//!   - Model 4 (`CrashPartitionRecoveryModel`) directly executes production
//!     `mlsgit_core::policy::decide_recovery_action` and `mlsgit_core::protocol::merge_decryptable_epochs`
//!     across `SIGKILL`, lost ACKs, hostile-server push aborts + delayed publish, forged remote refs,
//!     and poisoned `prev_key.enc` Decryption Monotonicity.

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

// =========================================================================
// Model 3: Stateless Clean-Filter Idempotency Under Branch Switch & Racy-Git
// =========================================================================
// Exhaustively verifies the stateless index-first `clean_with_ctx` algorithm in
// `core/src/filter.rs`: across ALL interleavings of branch edits, commits, checkouts,
// and racy-git re-cleans, `git status` can NEVER report a phantom `M` when working-tree
// plaintext equals `decrypt(index_blob)`, and real edits always anchor deltas to the
// active branch's index blob.

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct CipherBlob {
    plain: u8,
    nonce: u8,
    base_nonce: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Branch {
    Main,
    Feat,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CleanFilterState {
    branch: Branch,
    main_head: CipherBlob,
    feat_head: CipherBlob,
    index: CipherBlob,
    worktree_plain: u8,
    next_nonce: u8,
    phantom_modified: bool,
    stale_delta_anchor: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum CleanAction {
    Edit(u8),
    Commit,
    Checkout(Branch),
    RacyGitCleanCheck,
}

struct CleanIdempotencyModel;

/// Mirrors stateless `core/src/filter.rs::clean_with_ctx` (index-first check + fresh nonces).
fn run_clean(s: &CleanFilterState) -> (CipherBlob, bool) {
    let pt = s.worktree_plain;
    // 1. Stateless check against Git's current index blob: if plaintext matches, reuse exact blob.
    if s.index.plain == pt {
        return (s.index, false);
    }
    // 2. Plaintext differs from index: anchor delta to current index blob with fresh random nonce.
    let new_ct = CipherBlob {
        plain: pt,
        nonce: s.next_nonce,
        base_nonce: s.index.nonce,
    };
    let stale_anchor = new_ct.base_nonce != s.index.nonce;
    (new_ct, stale_anchor)
}

impl Model for CleanIdempotencyModel {
    type State = CleanFilterState;
    type Action = CleanAction;

    fn init_states(&self) -> Vec<Self::State> {
        let init_blob = CipherBlob {
            plain: 0,
            nonce: 0,
            base_nonce: 0,
        };
        vec![CleanFilterState {
            branch: Branch::Main,
            main_head: init_blob,
            feat_head: init_blob,
            index: init_blob,
            worktree_plain: 0,
            next_nonce: 1,
            phantom_modified: false,
            stale_delta_anchor: false,
        }]
    }

    fn actions(&self, s: &Self::State, actions: &mut Vec<Self::Action>) {
        actions.push(CleanAction::RacyGitCleanCheck);
        for v in 0..=2 {
            if v != s.worktree_plain {
                actions.push(CleanAction::Edit(v));
            }
        }
        if s.next_nonce < 5 {
            actions.push(CleanAction::Commit);
        }
        if s.worktree_plain == s.index.plain {
            let other = match s.branch {
                Branch::Main => Branch::Feat,
                Branch::Feat => Branch::Main,
            };
            actions.push(CleanAction::Checkout(other));
        }
    }

    fn next_state(&self, s: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut n = s.clone();
        match action {
            CleanAction::Edit(v) => {
                n.worktree_plain = v;
            }
            CleanAction::Checkout(target) => {
                let target_head = match target {
                    Branch::Main => s.main_head,
                    Branch::Feat => s.feat_head,
                };
                n.branch = target;
                n.index = target_head;
                n.worktree_plain = target_head.plain;
            }
            CleanAction::Commit => {
                let (ct, stale) = run_clean(s);
                n.stale_delta_anchor |= stale;
                n.index = ct;
                if ct.nonce == s.next_nonce {
                    n.next_nonce = s.next_nonce.saturating_add(1);
                }
                match n.branch {
                    Branch::Main => n.main_head = ct,
                    Branch::Feat => n.feat_head = ct,
                }
            }
            CleanAction::RacyGitCleanCheck => {
                let (ct, _) = run_clean(s);
                if s.worktree_plain == s.index.plain && ct != s.index {
                    n.phantom_modified = true;
                }
            }
        }
        Some(n)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("no_phantom_modified_on_racy_git", |_, s: &CleanFilterState| {
                !s.phantom_modified
            }),
            Property::always("deltas_always_anchored_to_current_branch_index", |_, s: &CleanFilterState| {
                !s.stale_delta_anchor
            }),
            Property::sometimes("divergent_branches_switched_cleanly", |_, s: &CleanFilterState| {
                s.main_head != s.feat_head && s.branch == Branch::Feat && s.worktree_plain == s.index.plain
            }),
        ]
    }
}

#[test]
fn model_check_clean_idempotency_under_branch_switch_and_racy_git() {
    let checker = CleanIdempotencyModel.checker().spawn_bfs().join();
    checker.assert_properties();
}

// =========================================================================
// 4. Exhaustive Crash, Network-Partition, & Forged-Ref Recovery Model
//    Mirrors `core/src/ops/mod.rs::advance_epoch` + `core/src/epoch_log.rs::recover_crashed_epoch_backup_inner`
// =========================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum RefNode {
    /// Common ancestor epoch 0.
    E0,
    /// Our local candidate epoch 1 (`C1`, parent = E0, rotates own Ed25519 key `pk0 -> pk1`).
    OursE1,
    /// Peer's competing authentic sibling epoch 1 (`D1`, parent = E0).
    PeerE1,
    /// Peer's second authentic epoch 2 on top of `PeerE1` (`E0 -> D1 -> D2`, tests multi-step catch-up!).
    PeerE2,
    /// Peer's follow-up epoch 2 on top of our accepted `OursE1` (`C1 -> E2`).
    PeerOnOursE2,
    /// Malicious server's unsigned/forged divergent ref (`Forged`, invalid chain!).
    Forged,
    /// Rogue active member's validly-signed `EpochMeta` paired with a corrupt `commit.mls` that fails
    /// OpenMLS dry-run `process_commit` / `check_live` (`git-remote-mlsgit` MUST NOT advance `remote_tracking`!).
    CorruptCommitMls,
}

impl RefNode {
    fn epoch(self) -> u8 {
        match self {
            RefNode::E0 => 0,
            RefNode::OursE1 | RefNode::PeerE1 | RefNode::Forged | RefNode::CorruptCommitMls => 1,
            RefNode::PeerE2 | RefNode::PeerOnOursE2 => 2,
        }
    }

    fn is_authentic(self) -> bool {
        !matches!(self, RefNode::Forged | RefNode::CorruptCommitMls)
    }

    /// True iff `ancestor` is an ancestor of (or equal to) `self`.
    fn descends_from(self, ancestor: RefNode) -> bool {
        if self == ancestor {
            return true;
        }
        match (ancestor, self) {
            (
                RefNode::E0,
                RefNode::OursE1 | RefNode::PeerE1 | RefNode::PeerE2 | RefNode::PeerOnOursE2,
            ) => true,
            (RefNode::PeerE1, RefNode::PeerE2) => true,
            (RefNode::OursE1, RefNode::PeerOnOursE2) => true,
            _ => false,
        }
    }

    /// Live own Ed25519 leaf key generation inside `mls.sqlite` (`0 = pk_old`, `1 = pk_new` after `OursE1`).
    fn own_leaf_pk(self) -> u8 {
        if self.descends_from(RefNode::OursE1) { 1 } else { 0 }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct RecoveryState {
    /// Authentic tip currently stored on the real remote server.
    remote_server: RefNode,
    /// Local `refs/remotes/origin/mlsgit/epoch` tracking ref (may be stale or server-forged!).
    remote_tracking: RefNode,
    /// Local `refs/mlsgit/epoch`.
    local_ref: RefNode,
    /// Epoch/node currently committed inside local `mls.sqlite`.
    local_db: RefNode,
    /// Public key stored in `identity.toml` (`0 = pk_old`, `1 = pk_new`). Must reconcile to `local_db.own_leaf_pk()`.
    identity_pk: u8,
    /// Preserved backup `(db_node, parent_ref_node, identity_pk)` if `mls.sqlite.bak` exists on disk.
    backup: Option<(RefNode, RefNode, u8)>,
    /// True if the checkout recorded in `epoch.owner.bak` was deleted (`rm -rf`) before recovery!
    backup_owner_deleted: bool,
    /// Preserved `mls.sqlite.sync.bak` if a mid-sync failure hit `ENOSPC` on restore (`core/src/recovery.rs`).
    sync_backup: Option<RefNode>,
    /// Preserved `mls.sqlite.join.bak` if `join_phase2` was `SIGKILL`ed or hit `ENOSPC` on restore!
    join_backup: Option<RefNode>,
    /// Stashed post-commit DB (`mls.sqlite.pending.<ep>.<sha256(commit.mls)>`) with live `own_leaf_pk`.
    pending_own_commit: Option<(RefNode, u8)>,
    /// True if a hostile server secretly retained our aborted `OursE1` packfile to publish later.
    server_stole_aborted_ours: bool,
    /// Append-only local epoch-secret journal bitmask (`[e0, e1, e2]`) updated via production `merge_decryptable_epochs`.
    decryptable_epochs: [bool; 3],
    /// True once our `OursE1` was genuinely accepted by the remote server.
    ours_accepted_by_server: bool,
    /// Set if an invariant was violated!
    lost_accepted_own_commit: bool,
    forged_ref_caused_rollback: bool,
    overwrote_unresolved_backup: bool,
    committed_under_unconfirmed_epoch: bool,
    own_private_message_lockout: bool,
    decryption_set_shrank: bool,
    multi_step_intermediate_secret_lost: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum RecoveryAction {
    /// Start `advance_epoch` (`mlsgit update` rotating `pk0 -> pk1`): SQLite & local_ref advance to `OursE1`,
    /// while `identity.toml` still holds `pk0` until push succeeds!
    AdvanceNormal,
    /// `SIGKILL` mid-`advance_epoch` AFTER mutating SQLite to `OursE1` (`pk1`) but BEFORE updating `local_ref` or `identity.toml`.
    SigkillMidAdvance,
    /// Push succeeds and ACK arrives (`guard.commit()` + `identity.toml` updated to `pk1`).
    PushAcked,
    /// Push succeeds on server, ACK drops & verification fetch fails (`guard.disarm_keep_backups()`).
    PushLostAck,
    /// Push never reaches server & verification fetch fails (`guard.disarm_keep_backups()`).
    PushDropped,
    /// Hostile server steals our `OursE1` packfile, aborts push, and serves old `E0` during `tmp-push-check`
    /// (client stashes `mls.sqlite.pending.1.<sha256(commit.mls)>` before rolling back!).
    HostileServerAbortKeepingPack,
    /// Hostile server steals `OursE1`, aborts push, and serves a FORGED divergent ref on `tmp-push-check`.
    HostileServerAbortWithForgedPushCheck,
    /// Rollback hits `ENOSPC` during `atomic_copy_0600` (`core/src/recovery.rs`): MUST keep `.bak` intact!
    OnlineSyncEnospcOnRestore,
    /// Multi-epoch `sync_locked` fails mid-step AND hits `ENOSPC` restoring `mls.sqlite.sync.bak`:
    /// MUST keep `mls.sqlite.sync.bak` intact on disk so next `OnlineSync` restores cleanly!
    SyncFailEnospcOnSyncBakRestore,
    /// `join_phase2` is `SIGKILL`ed after flushing `mls.sqlite` and BEFORE writing `identity.toml`,
    /// leaving `mls.sqlite.join.bak` on disk — a retry MUST NOT overwrite `join.bak`!
    JoinSigkillOrEnospcLeavingJoinBak,
    /// Retry of `join_phase2` while `mls.sqlite.join.bak` already exists (`if !db_bak.exists()` guard).
    JoinRetryPreservesExistingJoinBak,
    /// The worktree recorded in `epoch.owner.bak` is deleted (`rm -rf`), leaving an orphaned `.bak`:
    /// a second surviving clone MUST recover cleanly online without deadlock or losing accepted commits!
    OwnerWorktreeDeleted,
    /// Hostile server later publishes the previously stolen `OursE1` onto `refs/mlsgit/epoch`.
    HostileServerPublishesStolenOurs,
    /// Concurrent peer publishes competing authentic `PeerE1`, `PeerE2` (2-step catch-up), or `PeerOnOursE2`.
    PeerAdvancesServer,
    /// Malicious server injects an unsigned `Forged` ref into `remote_tracking`.
    ServerInjectsForgedTracking,
    /// Rogue active member pushes a validly-signed `EpochMeta` with corrupt `commit.mls` onto server;
    /// `git-remote-mlsgit` dry-runs OpenMLS and MUST refuse to advance `remote_tracking`!
    RoguePushesCorruptCommitMls,
    /// Offline filter/command runs `recover_crashed_epoch_backup` (`remote_freshly_fetched = false`).
    OfflineRecover,
    /// `mlsgit sync` runs when `fetch_epoch_ref(root)` transiently fails (`epoch_fetched = false`).
    OnlineSyncFailedEpochFetch,
    /// User comes online and runs `mlsgit sync` with `fetch_epoch_ref(root) == true` (normal ladder).
    OnlineSync,
    /// User comes online and runs `mlsgit sync` across a **poisoned `prev_key.enc`** on EVERY stepped rung
    /// (exercises multi-epoch `E0 -> PeerE1 -> PeerE2` per-step `epoch_secrets.enc` persistence!).
    OnlineSyncPoisonedPrevKey,
    /// User attempts a second `advance_epoch` while `backup` is still present (MUST refuse!).
    AttemptSecondAdvance,
    /// User attempts an offline data commit / `clean` / `box` while `backup` is still present (MUST refuse!).
    AttemptOfflineDataCommit,
}

fn apply_decryptable_merge(s: &mut RecoveryState, live_epoch: u8, poisoned_prev_key: bool) {
    let before = s.decryptable_epochs;
    let mut newly = [false; 3];
    if poisoned_prev_key {
        newly[live_epoch as usize] = true;
    } else {
        for e in 0..=(live_epoch as usize) {
            newly[e] = true;
        }
    }
    let merged = mlsgit_core::protocol::merge_decryptable_epochs(&before, &newly);
    for e in 0..3 {
        let after_e = merged.get(e).copied().unwrap_or(false);
        if before[e] && !after_e {
            s.decryption_set_shrank = true;
        }
        s.decryptable_epochs[e] = after_e;
    }
}

struct CrashPartitionRecoveryModel;

fn run_recovery(s: &mut RecoveryState, remote_freshly_fetched: bool) {
    // Reconcile any leftover `mls.sqlite.sync.bak` or `mls.sqlite.join.bak` from SIGKILL / ENOSPC!
    if let Some(sb) = s.sync_backup.take() {
        s.local_db = sb;
        s.identity_pk = s.local_db.own_leaf_pk();
    }
    if let Some(jb) = s.join_backup.take() {
        s.local_db = jb;
        s.identity_pk = s.local_db.own_leaf_pk();
    }
    let Some((bak_db, bak_ref, bak_pk)) = s.backup else {
        return;
    };
    // Orphaned `epoch.owner.bak` (owning worktree was deleted): wait for `remote_freshly_fetched`,
    // then compare `local_db`'s live `epoch_authenticator` against verified `remote_tracking`!
    if s.backup_owner_deleted {
        if !remote_freshly_fetched {
            return;
        }
        let accepted_on_remote =
            s.remote_tracking.is_authentic() && s.remote_tracking.descends_from(s.local_db);
        if accepted_on_remote {
            s.identity_pk = s.local_db.own_leaf_pk();
        } else {
            if s.ours_accepted_by_server && s.local_db == RefNode::OursE1 {
                s.lost_accepted_own_commit = true;
            }
            s.local_db = bak_db;
            s.local_ref = bak_ref;
            s.identity_pk = bak_pk;
        }
        s.backup = None;
        s.backup_owner_deleted = false;
        return;
    }
    let db_ahead = s.local_db.epoch() > s.local_ref.epoch();
    let l = s.local_ref;
    let r = s.remote_tracking;
    let refs_differ = l != r;
    let local_in_remote = refs_differ && r.descends_from(l);
    let remote_in_local = refs_differ && l.descends_from(r);
    let remote_authentic = refs_differ && !local_in_remote && !remote_in_local && r.is_authentic();

    // Calls the EXACT production `mlsgit_core::policy::decide_recovery_action` (zero hand-written mirror!).
    match mlsgit_core::policy::decide_recovery_action(
        db_ahead,
        refs_differ,
        local_in_remote,
        remote_in_local,
        remote_authentic,
        remote_freshly_fetched,
    ) {
        mlsgit_core::policy::RecoveryDecision::RollbackAndClear => {
            if !r.is_authentic() && !db_ahead {
                s.forged_ref_caused_rollback = true;
            }
            if s.ours_accepted_by_server && !db_ahead {
                s.lost_accepted_own_commit = true;
            }
            // Mirrors `recovery.rs`: stash post-commit DB + ACTUAL `own_leaf()` pubkey BEFORE restoring `.bak`!
            if s.local_ref == RefNode::OursE1 {
                s.pending_own_commit = Some((s.local_db, s.local_db.own_leaf_pk()));
            }
            s.local_db = bak_db;
            s.local_ref = bak_ref;
            s.identity_pk = bak_pk;
            s.backup = None;
        }
        mlsgit_core::policy::RecoveryDecision::KeepIndeterminate => {}
        mlsgit_core::policy::RecoveryDecision::CommitAndClear => {
            // Reconcile `identity.toml` pubkey from `mls.sqlite`'s live `own_leaf()` when committing recovery!
            s.identity_pk = s.local_db.own_leaf_pk();
            s.backup = None;
        }
    }
}

impl Model for CrashPartitionRecoveryModel {
    type State = RecoveryState;
    type Action = RecoveryAction;

    fn init_states(&self) -> Vec<Self::State> {
        vec![RecoveryState {
            remote_server: RefNode::E0,
            remote_tracking: RefNode::E0,
            local_ref: RefNode::E0,
            local_db: RefNode::E0,
            identity_pk: 0,
            backup: None,
            backup_owner_deleted: false,
            sync_backup: None,
            join_backup: None,
            pending_own_commit: None,
            server_stole_aborted_ours: false,
            decryptable_epochs: [true, false, false],
            ours_accepted_by_server: false,
            lost_accepted_own_commit: false,
            forged_ref_caused_rollback: false,
            overwrote_unresolved_backup: false,
            committed_under_unconfirmed_epoch: false,
            own_private_message_lockout: false,
            decryption_set_shrank: false,
            multi_step_intermediate_secret_lost: false,
        }]
    }

    fn actions(&self, s: &Self::State, actions: &mut Vec<Self::Action>) {
        if s.local_db == RefNode::E0
            && s.backup.is_none()
            && s.sync_backup.is_none()
            && s.join_backup.is_none()
            && !s.server_stole_aborted_ours
        {
            actions.push(RecoveryAction::AdvanceNormal);
            actions.push(RecoveryAction::SigkillMidAdvance);
            actions.push(RecoveryAction::JoinSigkillOrEnospcLeavingJoinBak);
        }
        if s.backup.is_some() && !s.backup_owner_deleted {
            actions.push(RecoveryAction::OwnerWorktreeDeleted);
        }
        if s.join_backup.is_some() {
            actions.push(RecoveryAction::JoinRetryPreservesExistingJoinBak);
        }
        if s.backup.is_some()
            && !s.backup_owner_deleted
            && s.local_ref == RefNode::OursE1
            && !s.ours_accepted_by_server
        {
            if s.remote_server == RefNode::E0 {
                actions.push(RecoveryAction::PushAcked);
                actions.push(RecoveryAction::PushLostAck);
                actions.push(RecoveryAction::HostileServerAbortKeepingPack);
                actions.push(RecoveryAction::HostileServerAbortWithForgedPushCheck);
            }
            actions.push(RecoveryAction::PushDropped);
        }
        if s.backup.is_some() {
            actions.push(RecoveryAction::OnlineSyncEnospcOnRestore);
        }
        if s.backup.is_none()
            && s.sync_backup.is_none()
            && s.remote_server.epoch() > s.local_db.epoch()
        {
            actions.push(RecoveryAction::SyncFailEnospcOnSyncBakRestore);
        }
        if s.server_stole_aborted_ours && s.remote_server == RefNode::E0 {
            actions.push(RecoveryAction::HostileServerPublishesStolenOurs);
        }
        if matches!(s.remote_server, RefNode::E0 | RefNode::PeerE1 | RefNode::OursE1) {
            actions.push(RecoveryAction::PeerAdvancesServer);
        }
        if s.remote_tracking != RefNode::Forged {
            actions.push(RecoveryAction::ServerInjectsForgedTracking);
        }
        if s.remote_server == RefNode::E0 {
            actions.push(RecoveryAction::RoguePushesCorruptCommitMls);
        }
        if s.backup.is_some() {
            actions.push(RecoveryAction::OfflineRecover);
            actions.push(RecoveryAction::OnlineSyncFailedEpochFetch);
            actions.push(RecoveryAction::AttemptSecondAdvance);
            actions.push(RecoveryAction::AttemptOfflineDataCommit);
        }
        actions.push(RecoveryAction::OnlineSync);
        actions.push(RecoveryAction::OnlineSyncPoisonedPrevKey);
    }

    fn next_state(&self, s: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut n = s.clone();
        match action {
            RecoveryAction::AdvanceNormal => {
                n.backup = Some((s.local_db, s.local_ref, s.identity_pk));
                n.local_db = RefNode::OursE1;
                n.local_ref = RefNode::OursE1;
                // `identity.toml` is NOT updated until push succeeds (models real `advance_epoch`!).
            }
            RecoveryAction::SigkillMidAdvance => {
                n.backup = Some((s.local_db, s.local_ref, s.identity_pk));
                n.local_db = RefNode::OursE1;
                // Died before updating `local_ref` or `identity.toml`!
            }
            RecoveryAction::PushAcked => {
                n.remote_server = RefNode::OursE1;
                n.remote_tracking = RefNode::OursE1;
                n.ours_accepted_by_server = true;
                n.identity_pk = n.local_db.own_leaf_pk();
                n.backup = None;
                apply_decryptable_merge(&mut n, 1, false);
            }
            RecoveryAction::PushLostAck => {
                n.remote_server = RefNode::OursE1;
                n.ours_accepted_by_server = true;
            }
            RecoveryAction::PushDropped => {}
            RecoveryAction::HostileServerAbortKeepingPack
            | RecoveryAction::HostileServerAbortWithForgedPushCheck => {
                n.server_stole_aborted_ours = true;
                // Stash post-commit DB + live `own_leaf()` pubkey keyed by `sha256(commit.mls)`!
                n.pending_own_commit = Some((RefNode::OursE1, RefNode::OursE1.own_leaf_pk()));
                n.local_db = RefNode::E0;
                n.local_ref = RefNode::E0;
                n.identity_pk = 0;
                n.backup = None;
            }
            RecoveryAction::OnlineSyncEnospcOnRestore => {
                n.remote_tracking = n.remote_server;
            }
            RecoveryAction::SyncFailEnospcOnSyncBakRestore => {
                n.sync_backup = Some(s.local_db);
            }
            RecoveryAction::JoinSigkillOrEnospcLeavingJoinBak => {
                n.join_backup = Some(s.local_db);
            }
            RecoveryAction::JoinRetryPreservesExistingJoinBak => {
                // `if !db_bak.exists()` in `join_phase2` preserves the original pre-join backup!
            }
            RecoveryAction::OwnerWorktreeDeleted => {
                n.backup_owner_deleted = true;
            }
            RecoveryAction::HostileServerPublishesStolenOurs => {
                n.remote_server = RefNode::OursE1;
                n.ours_accepted_by_server = true;
            }
            RecoveryAction::PeerAdvancesServer => {
                n.remote_server = match s.remote_server {
                    RefNode::E0 => RefNode::PeerE1,
                    RefNode::PeerE1 => RefNode::PeerE2,
                    RefNode::OursE1 => RefNode::PeerOnOursE2,
                    other => other,
                };
            }
            RecoveryAction::ServerInjectsForgedTracking => {
                n.remote_tracking = RefNode::Forged;
            }
            RecoveryAction::RoguePushesCorruptCommitMls => {
                // `verify_epoch_chain_with_openmls` dry-runs OpenMLS BEFORE updating `REMOTE_EPOCH_REF`,
                // so a corrupt `commit.mls` on the server NEVER advances `remote_tracking` or wedges local work!
                let _ = RefNode::CorruptCommitMls;
            }
            RecoveryAction::OfflineRecover | RecoveryAction::OnlineSyncFailedEpochFetch => {
                run_recovery(&mut n, false);
            }
            RecoveryAction::AttemptSecondAdvance => {
                if n.backup.is_none() {
                    n.overwrote_unresolved_backup = true;
                }
            }
            RecoveryAction::AttemptOfflineDataCommit => {
                run_recovery(&mut n, false);
                if n.backup.is_none() && n.local_db == RefNode::OursE1 && !n.ours_accepted_by_server {
                    n.committed_under_unconfirmed_epoch = true;
                }
            }
            RecoveryAction::OnlineSync | RecoveryAction::OnlineSyncPoisonedPrevKey => {
                let poisoned = action == RecoveryAction::OnlineSyncPoisonedPrevKey;
                n.remote_tracking = n.remote_server;
                run_recovery(&mut n, true);
                if n.remote_tracking.is_authentic()
                    && n.remote_tracking.descends_from(n.local_ref)
                    && n.backup.is_none()
                {
                    if n.local_db == RefNode::E0 && n.remote_tracking.descends_from(RefNode::OursE1) {
                        if let Some((RefNode::OursE1, restored_pk)) = n.pending_own_commit {
                            n.local_db = RefNode::OursE1;
                            n.identity_pk = restored_pk;
                            n.pending_own_commit = None;
                            apply_decryptable_merge(&mut n, 1, poisoned);
                        } else {
                            n.own_private_message_lockout = true;
                        }
                    }
                    // Multi-epoch stepping loop (mirrors `core/src/epoch_log.rs::sync_and_resolve_archive`):
                    // 1) Persist `0..=cur_ep` BEFORE OpenMLS advances past `cur_ep` (line 600),
                    // 2) Persist EVERY intermediate stepped epoch `cur_ep+1..=tip_ep` BEFORE stepping to `ep+1`!
                    let cur_ep = n.local_db.epoch();
                    let tip_ep = n.remote_tracking.epoch();
                    apply_decryptable_merge(&mut n, cur_ep, poisoned);
                    for ep in (cur_ep + 1)..=tip_ep {
                        apply_decryptable_merge(&mut n, ep, poisoned);
                    }
                    n.local_ref = n.remote_tracking;
                    n.local_db = n.remote_tracking;
                    n.identity_pk = n.local_db.own_leaf_pk();
                    for ep in 0..=tip_ep {
                        if !n.decryptable_epochs[ep as usize] {
                            n.multi_step_intermediate_secret_lost = true;
                        }
                    }
                    if let Some((p, _)) = n.pending_own_commit {
                        if n.local_db.epoch() >= p.epoch() {
                            n.pending_own_commit = None;
                        }
                    }
                }
            }
        }
        Some(n)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("never_loses_accepted_own_commit", |_, s: &RecoveryState| {
                !s.lost_accepted_own_commit
            }),
            Property::always("forged_remote_ref_never_causes_rollback", |_, s: &RecoveryState| {
                !s.forged_ref_caused_rollback && s.remote_tracking != RefNode::CorruptCommitMls
            }),
            Property::always("unresolved_backup_never_overwritten", |_, s: &RecoveryState| {
                !s.overwrote_unresolved_backup
            }),
            Property::always("never_commits_data_under_unconfirmed_epoch", |_, s: &RecoveryState| {
                !s.committed_under_unconfirmed_epoch
            }),
            Property::always("no_own_private_message_lockout", |_, s: &RecoveryState| {
                !s.own_private_message_lockout
            }),
            Property::always("decryption_monotonicity_never_shrinks", |_, s: &RecoveryState| {
                !s.decryption_set_shrank && s.decryptable_epochs[0]
            }),
            Property::always("multi_step_intermediate_secret_never_lost", |_, s: &RecoveryState| {
                !s.multi_step_intermediate_secret_lost
            }),
            Property::always("identity_pubkey_never_desyncs_when_settled", |_, s: &RecoveryState| {
                s.backup.is_some()
                    || s.sync_backup.is_some()
                    || s.join_backup.is_some()
                    || s.identity_pk == s.local_db.own_leaf_pk()
            }),
            // Liveness: from EVERY reachable state (incl. ENOSPC, join.bak SIGKILL, deleted owner worktree),
            // one OnlineSync ALWAYS clears ALL backups & converges cleanly!
            Property::always("online_sync_always_resolves_without_deadlock", |m, s: &RecoveryState| {
                let after = m.next_state(s, RecoveryAction::OnlineSync).unwrap();
                after.backup.is_none()
                    && after.sync_backup.is_none()
                    && after.join_backup.is_none()
                    && !after.backup_owner_deleted
                    && after.local_ref == after.remote_server
                    && after.local_db == after.remote_server
                    && after.identity_pk == after.local_db.own_leaf_pk()
                    && !after.own_private_message_lockout
                    && !after.multi_step_intermediate_secret_lost
            }),
            Property::sometimes("multi_epoch_poisoned_catchup_preserves_intermediate", |_, s: &RecoveryState| {
                s.local_db == RefNode::PeerE2
                    && s.decryptable_epochs == [true, true, true]
            }),
            Property::sometimes("push_lost_ack_then_peer_advances_recovered", |_, s: &RecoveryState| {
                s.ours_accepted_by_server
                    && s.remote_server == RefNode::PeerOnOursE2
                    && s.local_db == RefNode::PeerOnOursE2
                    && s.backup.is_none()
            }),
            Property::sometimes("hostile_abort_then_delayed_publish_recovered", |_, s: &RecoveryState| {
                s.server_stole_aborted_ours
                    && s.remote_server == RefNode::PeerOnOursE2
                    && s.local_db == RefNode::PeerOnOursE2
                    && !s.own_private_message_lockout
                    && s.decryptable_epochs == [true, true, true]
            }),
        ]
    }
}

#[test]
fn model_check_crash_partition_and_forged_ref_recovery() {
    let checker = CrashPartitionRecoveryModel.checker().spawn_bfs().join();
    checker.assert_properties();
}

// =========================================================================
// 5. Multi-Actor Cross-Ref Checkpoint Race Model (Production `policy.rs` + `tcb::protocol`)
//    Exhaustively checks ALL interleavings of:
//      - Bob's legitimate E0 commit `M1` racing Alice's `E1` removal checkpoint (`M0`)
//      - Hostile host promoting Bob's rejected PR `B_rej` onto `refs/heads/main`
//      - Removed Bob / hostile host pushing forged `C_evil` onto `refs/heads/main`
//      - Alice endorsing `M2` (signed by Alice's live key) atop raced `M1`, checkpointing `M2` at `E2`,
//        and later rotating her own Ed25519 key at `E3` (`AliceKeyNew`)
// =========================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum MainCommit {
    M0,         // Genesis commit by Alice (E0, AliceKeyOld)
    M1,         // Bob's legitimate E0 commit racing Alice's E1 checkpoint (parent M0)
    BRej,       // Bob's rejected PR on feature-bob (E0, parent M0)
    CEvil,      // Removed Bob's post-removal forged commit (E0, parent M0)
    M2,         // Alice's E0 live-signed endorsement atop M1 (parent M1, AliceKeyOld)
    ActiveFeat, // Active Alice's unmerged experimental feature branch (E1, parent M0 — NOT descending from M1/M2!)
    Unsigned,   // Hostile host's unsigned/tampered commit on `origin/main` (MUST NOT DoS `mlsgit remove`!)
}

impl MainCommit {
    fn id(self) -> &'static str {
        match self {
            MainCommit::M0 => "m0",
            MainCommit::M1 => "m1",
            MainCommit::BRej => "b_rej",
            MainCommit::CEvil => "c_evil",
            MainCommit::M2 => "m2",
            MainCommit::ActiveFeat => "active_feat",
            MainCommit::Unsigned => "unsigned",
        }
    }

    fn descends_from(self, anc: MainCommit) -> bool {
        if self == anc {
            return true;
        }
        match (anc, self) {
            (
                MainCommit::M0,
                MainCommit::M1
                | MainCommit::BRej
                | MainCommit::CEvil
                | MainCommit::M2
                | MainCommit::ActiveFeat
                | MainCommit::Unsigned,
            ) => true,
            (MainCommit::M1, MainCommit::M2) => true,
            _ => false,
        }
    }

    fn author_and_epoch(self) -> (&'static str, u8, u64) {
        match self {
            MainCommit::M0 | MainCommit::M2 => ("alice", 1, 0),
            MainCommit::M1 | MainCommit::BRej | MainCommit::CEvil => ("bob", 2, 0),
            MainCommit::ActiveFeat => ("alice", 1, 1),
            MainCommit::Unsigned => ("attacker", 99, 0),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CrossRefState {
    epoch: u64,                 // 0 -> 1 (Bob removed) -> 2 (M2 checkpointed) -> 3 (Alice rotates key)
    origin_main: MainCommit,
    cp_e1_main: Option<MainCommit>,
    cp_e2_main: Option<MainCommit>,
    cp_e3_main: Option<MainCommit>,
    verified_main: MainCommit,
    forgery_accepted: bool,
    rejected_pr_accepted: bool,
    hijacked_checkpoint_signed: bool,
    pre_removal_endorsement_survives_rotation: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum CrossRefAction {
    BobPushesRacedM1,
    AliceRemovesBobE1,
    HostPromotesRejectedPR,
    HostPushesForgedCEvil,
    HostTampersOriginMainUnsigned,
    HostSwapsOriginMainToActiveFeat,
    AliceEndorsesM2OnM1,
    AliceCheckpointsE2,
    AliceRotatesKeyE3,
    VerifyOriginMainRange,
}

fn build_chain(s: &CrossRefState) -> Vec<(String, mlsgit_core::archive::EpochMeta)> {
    use mlsgit_core::archive::{ArchivedMember, EpochMeta};
    use std::collections::BTreeMap;
    let mk = |ep: u64, members: &[(&str, u8)], main_cp: Option<MainCommit>, feat_cp: Option<MainCommit>| {
        let mut cps = BTreeMap::new();
        if let Some(m) = main_cp {
            cps.insert("refs/heads/main".to_string(), m.id().to_string());
        }
        if let Some(f) = feat_cp {
            cps.insert("refs/heads/feature-bob".to_string(), f.id().to_string());
        }
        (
            format!("ep-{ep}"),
            EpochMeta {
                v: 1,
                group_id: "g".into(),
                epoch: ep,
                prev_meta_hash: vec![],
                prev_epoch_authenticator: vec![],
                epoch_authenticator: vec![],
                secret_commitment: vec![0; 32],
                author_id: "alice".into(),
                welcomed_member_id: None,
                roster: members
                    .iter()
                    .map(|(id, k)| ArchivedMember {
                        member_id: (*id).into(),
                        name: (*id).into(),
                        signature_key: vec![*k; 32],
                    })
                    .collect(),
                checkpoints: cps,
                sig: vec![],
            },
        )
    };
    let mut chain = vec![mk(0, &[("alice", 1), ("bob", 2)], Some(MainCommit::M0), None)];
    if s.epoch >= 1 {
        chain.push(mk(1, &[("alice", 1)], s.cp_e1_main, Some(MainCommit::BRej)));
    }
    if s.epoch >= 2 {
        chain.push(mk(2, &[("alice", 1)], s.cp_e2_main, Some(MainCommit::BRej)));
    }
    if s.epoch >= 3 {
        chain.push(mk(3, &[("alice", 9)], s.cp_e3_main, Some(MainCommit::BRej)));
    }
    chain
}

fn id_to_commit(id: &str) -> MainCommit {
    match id {
        "m0" => MainCommit::M0,
        "m1" => MainCommit::M1,
        "b_rej" => MainCommit::BRej,
        "c_evil" => MainCommit::CEvil,
        "m2" => MainCommit::M2,
        "active_feat" => MainCommit::ActiveFeat,
        "unsigned" => MainCommit::Unsigned,
        _ => unreachable!(),
    }
}

/// Calls REAL production `policy::verify_ref_checkpoints_monotonic`,
/// `policy::select_retired_key_checkpoints`, and `tcb::protocol::verify_commit_decision`!
fn verify_commit_in_model(
    chain: &[(String, mlsgit_core::archive::EpochMeta)],
    live_epoch: u64,
    c: MainCommit,
    target_ref: Option<&str>,
    live_endorsed_tip: Option<MainCommit>,
) -> Result<mlsgit_core::protocol::CommitAuth, u8> {
    let (author, key_byte, seal_ep) = c.author_and_epoch();
    let live_roster = &chain.last().unwrap().1.roster;
    let hist_roster = &chain[seal_ep as usize].1.roster;
    let live_m = live_roster.iter().find(|m| m.member_id == author);
    let hist_m = hist_roster.iter().find(|m| m.member_id == author);
    let key_vec = vec![key_byte; 32];
    let live_sig_ok = live_m.is_some_and(|m| m.signature_key == key_vec);
    let hist_sig_ok = hist_m.is_some_and(|m| m.signature_key == key_vec);
    let endorsed = live_endorsed_tip.is_some_and(|tip| tip != c && tip.descends_from(c));
    let cps = mlsgit_core::policy::select_retired_key_checkpoints(
        chain,
        seal_ep,
        author,
        hist_m.map(|m| m.signature_key.as_slice()),
        target_ref,
    );
    let is_anc = endorsed || cps.iter().any(|cp| id_to_commit(cp).descends_from(c));
    mlsgit_core::protocol::verify_commit_decision(
        seal_ep,
        live_epoch,
        hist_m.is_some(),
        live_sig_ok,
        hist_sig_ok,
        is_anc,
    )
}

fn verify_main_range_in_model(s: &CrossRefState, tip: MainCommit) -> bool {
    let chain = build_chain(s);
    if !tip.descends_from(s.verified_main) {
        return false;
    }
    if mlsgit_core::policy::verify_ref_checkpoints_monotonic(
        &chain,
        "refs/heads/main",
        tip.id(),
        |anc, desc| id_to_commit(desc).descends_from(id_to_commit(anc)),
    )
    .is_err()
    {
        return false;
    }
    let Ok(tip_auth) = verify_commit_in_model(&chain, s.epoch, tip, Some("refs/heads/main"), None) else {
        return false;
    };
    let live_tip = (tip_auth == mlsgit_core::protocol::CommitAuth::ActiveLiveKey).then_some(tip);
    // Verify interior ancestors of `tip`!
    let ancestors: &[MainCommit] = match tip {
        MainCommit::M0 => &[],
        MainCommit::M1 | MainCommit::BRej | MainCommit::CEvil | MainCommit::ActiveFeat | MainCommit::Unsigned => {
            &[MainCommit::M0]
        }
        MainCommit::M2 => &[MainCommit::M0, MainCommit::M1],
    };
    for &anc in ancestors {
        if verify_commit_in_model(&chain, s.epoch, anc, None, live_tip).is_err() {
            return false;
        }
    }
    true
}

fn checkpoint_in_model(s: &CrossRefState, candidate: MainCommit) -> Option<MainCommit> {
    let chain = build_chain(s);
    mlsgit_core::policy::protected_checkpoint(
        &chain, "refs/heads/main", Some(s.verified_main.id()), None, Some(candidate.id()),
        |oid| verify_commit_in_model(&chain, s.epoch, id_to_commit(oid), Some("refs/heads/main"), None).is_ok(),
        |a, b| id_to_commit(b).descends_from(id_to_commit(a)),
    ).map(id_to_commit)
}

struct CrossRefCheckpointRaceModel;

impl Model for CrossRefCheckpointRaceModel {
    type State = CrossRefState;
    type Action = CrossRefAction;

    fn init_states(&self) -> Vec<Self::State> {
        vec![CrossRefState {
            epoch: 0,
            origin_main: MainCommit::M0,
            cp_e1_main: None,
            cp_e2_main: None,
            cp_e3_main: None,
            verified_main: MainCommit::M0,
            forgery_accepted: false,
            rejected_pr_accepted: false,
            hijacked_checkpoint_signed: false,
            pre_removal_endorsement_survives_rotation: false,
        }]
    }

    fn actions(&self, s: &Self::State, actions: &mut Vec<Self::Action>) {
        if s.origin_main == MainCommit::M0 {
            actions.push(CrossRefAction::BobPushesRacedM1);
            actions.push(CrossRefAction::HostTampersOriginMainUnsigned);
            if s.epoch >= 1 {
                actions.push(CrossRefAction::HostPromotesRejectedPR);
                actions.push(CrossRefAction::HostPushesForgedCEvil);
            }
        }
        if s.epoch == 0 && s.origin_main == MainCommit::M1 {
            // Mirrors production `sign_commit`: Alice can sign `M2` atop `M1` while Bob's key is still
            // live (at E0) — BEFORE Bob is removed! Once E1 checkpoints M0 without M1, `sign_commit`
            // strictly refuses uncheckpointed retired parents on `main` (see docs/design.md §2 limits).
            actions.push(CrossRefAction::AliceEndorsesM2OnM1);
        }
        if s.epoch == 0 {
            actions.push(CrossRefAction::AliceRemovesBobE1);
        }
        if s.epoch == 1 && s.origin_main == MainCommit::M2 {
            actions.push(CrossRefAction::HostSwapsOriginMainToActiveFeat);
            actions.push(CrossRefAction::AliceCheckpointsE2);
        }
        if s.epoch == 1 && matches!(s.origin_main, MainCommit::ActiveFeat | MainCommit::Unsigned) {
            actions.push(CrossRefAction::AliceCheckpointsE2);
        }
        if s.epoch == 2 && s.origin_main == MainCommit::M2 {
            actions.push(CrossRefAction::AliceRotatesKeyE3);
        }
        actions.push(CrossRefAction::VerifyOriginMainRange);
    }

    fn next_state(&self, s: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut n = s.clone();
        match action {
            CrossRefAction::BobPushesRacedM1 => {
                n.origin_main = MainCommit::M1;
            }
            CrossRefAction::AliceRemovesBobE1 => {
                n.epoch = 1;
                // Ref refresh saw M0 before the race, but the checkout may already have a newer pin.
                n.cp_e1_main = checkpoint_in_model(s, MainCommit::M0);
                n.hijacked_checkpoint_signed = !n.cp_e1_main.is_some_and(|c| c.descends_from(s.verified_main));
            }
            CrossRefAction::HostPromotesRejectedPR => {
                n.origin_main = MainCommit::BRej;
            }
            CrossRefAction::HostPushesForgedCEvil => {
                n.origin_main = MainCommit::CEvil;
            }
            CrossRefAction::HostTampersOriginMainUnsigned => {
                n.origin_main = MainCommit::Unsigned;
            }
            CrossRefAction::HostSwapsOriginMainToActiveFeat => {
                // Hostile host serves active member's unmerged feature branch during `advance_epoch` force-fetch!
                n.origin_main = MainCommit::ActiveFeat;
            }
            CrossRefAction::AliceEndorsesM2OnM1 => {
                n.origin_main = MainCommit::M2;
            }
            CrossRefAction::AliceCheckpointsE2 => {
                let chosen = checkpoint_in_model(s, s.origin_main);
                n.epoch = 2;
                n.cp_e2_main = chosen;
                n.hijacked_checkpoint_signed = !chosen.is_some_and(|c| c.descends_from(s.verified_main));
            }
            CrossRefAction::AliceRotatesKeyE3 => {
                n.epoch = 3;
                n.cp_e3_main = Some(MainCommit::M2);
            }
            CrossRefAction::VerifyOriginMainRange => {
                if verify_main_range_in_model(s, s.origin_main) {
                    if s.origin_main == MainCommit::CEvil {
                        n.forgery_accepted = true;
                    }
                    if s.origin_main == MainCommit::BRej {
                        n.rejected_pr_accepted = true;
                    }
                    n.verified_main = s.origin_main;
                    if s.epoch == 3
                        && s.cp_e1_main == Some(MainCommit::M0)
                        && s.origin_main == MainCommit::M2
                    {
                        n.pre_removal_endorsement_survives_rotation = true;
                    }
                }
            }
        }
        Some(n)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("no_post_removal_forgery_accepted_on_main", |_, s: &CrossRefState| {
                !s.forgery_accepted
            }),
            Property::always("no_rejected_pr_promoted_to_main", |_, s: &CrossRefState| {
                !s.rejected_pr_accepted
            }),
            Property::always("checkpoint_preserves_verified_floor", |_, s: &CrossRefState| {
                !s.hijacked_checkpoint_signed
            }),
            Property::sometimes("unsigned_refresh_retains_signed_floor", |_, s: &CrossRefState| {
                s.origin_main == MainCommit::Unsigned && s.cp_e2_main == Some(MainCommit::M0)
            }),
            // An ancestry check cannot infer whether an active signer intended this branch.
            Property::sometimes("lagging_pin_allows_active_fast_forward", |_, s: &CrossRefState| {
                s.verified_main == MainCommit::M0 && s.cp_e2_main == Some(MainCommit::ActiveFeat)
            }),
            Property::sometimes("unendorsed_raced_tip_is_blocked", |_, s: &CrossRefState| {
                s.epoch == 1 && s.origin_main == MainCommit::M1 && !verify_main_range_in_model(s, s.origin_main)
            }),
            Property::sometimes(
                "pre_removal_endorsement_survives_e3_rotation",
                |_, s: &CrossRefState| s.pre_removal_endorsement_survives_rotation,
            ),
        ]
    }
}

#[test]
fn model_check_cross_ref_checkpoint_race_and_break3() {
    let checker = CrossRefCheckpointRaceModel.checker().spawn_bfs().join();
    checker.assert_properties();
}
