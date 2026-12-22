//! Pure, zero-I/O protocol security decision state machine (`mlsgit-tcb`).
//!
//! Selected decisions are extracted via hax into Lean 4. Rust adapters supply
//! the input bytes and facts such as signature validity and roster membership.
//! See docs/assumptions.md for the limits of the proofs.

/// Byte equality over two 32-byte hashes (not a constant-time comparison).
pub fn bytes_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut i: usize = 0;
    while i < 32 {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Result of authorizing a `CommitSeal` signature against the live roster and authenticated publications.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitAuth {
    /// Signed by an active member's current live Ed25519 signing key at `live_epoch`.
    ActiveLiveKey,
    /// Signed by a retired (rotated) or removed Ed25519 key at `seal_epoch < live_epoch`,
    /// verified when first published.
    PublishedHistoricalKey,
}

/// Pure CommitSeal authorization decision (single source of truth for `verify`, `audit`, and `log`).
/// Enforces `author_in_seal_epoch_roster` so newly joined members cannot backdate commits to pre-join epochs!
pub fn verify_commit_decision(
    seal_epoch: u64,
    live_epoch: u64,
    author_in_seal_epoch_roster: bool,
    live_sig_ok: bool,
    hist_sig_ok: bool,
    previously_published: bool,
) -> Result<CommitAuth, u8> {
    if seal_epoch > live_epoch {
        return Err(1);
    }
    if !author_in_seal_epoch_roster {
        return Err(3);
    }
    if live_sig_ok {
        return Ok(CommitAuth::ActiveLiveKey);
    }
    if seal_epoch < live_epoch && hist_sig_ok && previously_published {
        return Ok(CommitAuth::PublishedHistoricalKey);
    }
    Err(2)
}

/// Real 32-byte cryptographic hashes and facts for a single commit `C_i` on `refs/mlsgit/epoch`.
/// Hash chaining (`oid_hash`, `parent_oid_hash`, `meta_hash`, `prev_meta_hash`, `auth_hash`, `prev_auth_hash`)
/// is checked directly inside `tcb/` — NEVER via pre-computed booleans from `core/`!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochStepData {
    pub epoch: u64,
    pub oid_hash: [u8; 32],
    pub has_single_parent: bool,
    pub parent_oid_hash: [u8; 32],
    pub meta_hash: [u8; 32],
    pub prev_meta_hash_empty: bool,
    pub prev_meta_hash: [u8; 32],
    pub auth_hash: [u8; 32],
    pub prev_auth_empty: bool,
    pub prev_auth_hash: [u8; 32],
    pub author_in_expected_roster: bool,
    pub sig_valid: bool,
    pub tree_whitelist_ok: bool,
}

/// Pure verifier over an entire `refs/mlsgit/epoch` chain `C_0 .. C_{N-1}` comparing ACTUAL 32-byte hashes.
pub fn verify_epoch_chain_decision(
    steps: &[EpochStepData],
    require_genesis_pin: bool,
    pinned_genesis_hash: &[u8; 32],
) -> Result<u64, u8> {
    if steps.is_empty() {
        return Err(1);
    }
    let mut i: usize = 0;
    while i < steps.len() {
        let s = &steps[i];
        if !s.tree_whitelist_ok {
            return Err(2);
        }
        if s.epoch != i as u64 {
            return Err(3);
        }
        if i == 0 {
            if require_genesis_pin && !bytes_eq_32(&s.oid_hash, pinned_genesis_hash) {
                return Err(4);
            }
            if !s.prev_meta_hash_empty || !s.prev_auth_empty {
                return Err(5);
            }
        } else {
            let prev = &steps[i - 1];
            if !s.has_single_parent || !bytes_eq_32(&s.parent_oid_hash, &prev.oid_hash) {
                return Err(6);
            }
            if s.prev_meta_hash_empty || !bytes_eq_32(&s.prev_meta_hash, &prev.meta_hash) {
                return Err(7);
            }
            if s.prev_auth_empty || !bytes_eq_32(&s.prev_auth_hash, &prev.auth_hash) {
                return Err(8);
            }
        }
        if !s.author_in_expected_roster {
            return Err(9);
        }
        if !s.sig_valid {
            return Err(10);
        }
        i += 1;
    }
    Ok((steps.len() - 1) as u64)
}

/// Result of authorizing a `box` envelope on `unbox`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnboxAuth {
    /// Sender is active AND envelope was verified by sender's CURRENT live Ed25519 signing key.
    ActiveLiveKey,
    /// Sender was removed OR rotated; accepted only when anchored (CommitSeal/publication or live chain tip).
    HistoricalRetiredKey,
}

/// Pure anchored `unbox` authorization decision (used by CommitLogSession for published commit messages).
pub fn verify_unbox_decision(
    env_epoch: u64, live_epoch: u64, has_evicted_at: bool, evicted_at: u64,
    key_is_live: bool, sig_valid: bool, anchored: bool,
) -> Result<UnboxAuth, u8> {
    if has_evicted_at && env_epoch >= evicted_at { return Err(1); }
    if env_epoch > live_epoch { return Err(2); }
    if !sig_valid { return Err(3); }
    if key_is_live { return Ok(UnboxAuth::ActiveLiveKey); }
    if !anchored { return Err(4); }
    Ok(UnboxAuth::HistoricalRetiredKey)
}

/// Inputs for one node in an anchored SHA-256 `prev` DAG of `box` envelopes (topologically ordered).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoxDagNode {
    pub epoch: u64,
    pub key_is_live: bool,
    pub sig_valid: bool,
    pub context_matches: bool,
    pub self_hash: [u8; 32],
}

/// One resolved `prev` hash edge in a `box` DAG (`parent < child`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoxDagEdge {
    pub child: usize,
    pub parent: usize,
    pub prev_hash: [u8; 32],
}

fn propagate_anchor(anchored: &mut [bool], child: usize, parent: usize) {
    if anchored[child] { anchored[parent] = true; }
}

/// Pure anchored DAG `unbox` decision: accepts retired-key envelopes ONLY if every node reaches
/// at least one live-key node along verified, epoch-monotonic, exact 32-byte SHA-256 `prev` edges.
pub fn verify_box_dag_decision(
    nodes: &[BoxDagNode], edges: &[BoxDagEdge], live_epoch: u64, has_evicted_at: bool, evicted_at: u64,
) -> Result<usize, u8> {
    if nodes.is_empty() { return Err(1); }
    let mut anchored = Vec::new();
    let (mut i, mut err): (usize, u8) = (0, 0);
    while i < nodes.len() && err == 0 {
        let cur = &nodes[i];
        if has_evicted_at && cur.epoch >= evicted_at { err = 2; }
        else if cur.epoch > live_epoch { err = 3; }
        else if !cur.context_matches { err = 4; }
        else if !cur.sig_valid { err = 5; }
        else { anchored.push(cur.key_is_live); i += 1; }
    }
    if err != 0 { return Err(err); }
    let mut k: usize = 0;
    while k < edges.len() && err == 0 {
        let e = &edges[k];
        if e.child >= nodes.len() || e.parent >= e.child { err = 6; }
        else if nodes[e.child].epoch < nodes[e.parent].epoch { err = 7; }
        else if !bytes_eq_32(&e.prev_hash, &nodes[e.parent].self_hash) { err = 8; }
        else { propagate_anchor(&mut anchored, e.child, e.parent); k += 1; }
    }
    if err != 0 { return Err(err); }
    let mut j: usize = 0;
    while j < anchored.len() && err == 0 {
        if !anchored[j] { err = 9; } else { j += 1; }
    }
    if err != 0 { return Err(err); }
    Ok(nodes.len())
}

/// Outcome of attempting to unwrap a single backward `prev_key.enc` rung `E -> E-1`,
/// comparing REAL 32-byte `secret_commitment` arrays inside `tcb/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LadderRungData {
    pub decrypt_ok: bool,
    pub has_commitment: bool,
    pub computed_commitment: [u8; 32],
    pub expected_commitment: [u8; 32],
}

/// Pure non-bricking backward key-ladder decision verified against the immutable 32-byte `secret_commitment`.
pub fn unwrap_ladder_decision(rungs: &[LadderRungData]) -> usize {
    let mut accepted: usize = 0;
    while accepted < rungs.len() {
        let r = &rungs[accepted];
        let prev_ok = r.decrypt_ok
            && (!r.has_commitment || bytes_eq_32(&r.computed_commitment, &r.expected_commitment));
        if !prev_ok {
            break;
        }
        accepted += 1;
    }
    accepted
}

/// Pure `join` onboarding security decision enforcing transitive authentication of `refs/mlsgit/epoch`
/// (`C_0 .. C_{welcomed_epoch}`) via the OpenMLS-authenticated `welcome_sender` and REAL 32-byte genesis hashes.
pub fn verify_join_decision(
    welcomed_epoch: u64,
    group_epoch: u64,
    welcome_sender_signed_epoch_meta: bool,
    has_config_genesis: bool,
    chain_genesis_hash: &[u8; 32],
    config_genesis_hash: &[u8; 32],
    accepted_rungs: u64,
) -> Result<(), u8> {
    if welcomed_epoch != group_epoch {
        return Err(1);
    }
    if !welcome_sender_signed_epoch_meta {
        return Err(2);
    }
    if !has_config_genesis || !bytes_eq_32(chain_genesis_hash, config_genesis_hash) {
        return Err(3);
    }
    if accepted_rungs != welcomed_epoch {
        return Err(4);
    }
    Ok(())
}

fn has_duplicate_after(member_id_hashes: &[[u8; 32]], i: usize) -> bool {
    let mut j: usize = i + 1;
    while j < member_id_hashes.len() {
        if bytes_eq_32(&member_id_hashes[i], &member_id_hashes[j]) {
            return true;
        }
        j += 1;
    }
    false
}

/// Full-list specification for pairwise distinct 32-byte member ID hashes.
/// Production validates incremental roster edits instead of scanning all members.
pub fn validate_roster_unique(member_id_hashes: &[[u8; 32]]) -> bool {
    let mut i: usize = 0;
    while i < member_id_hashes.len() {
        if has_duplicate_after(member_id_hashes, i) {
            return false;
        }
        i += 1;
    }
    true
}

/// Compare the authenticated transition against the exact replay cursor and destination value.
pub fn publication_step(
    parent: &[u8; 32], expected_parent: &[u8; 32],
    epoch: &[u8; 32], expected_epoch: &[u8; 32],
    old: &[u8; 32], current: &[u8; 32], new: &[u8; 32],
    authorized: bool,
) -> bool {
    let parent_ok = bytes_eq_32(parent, expected_parent);
    let epoch_ok = bytes_eq_32(epoch, expected_epoch);
    let old_ok = bytes_eq_32(old, current);
    let unchanged = bytes_eq_32(old, new);
    authorized && parent_ok && epoch_ok && old_ok && !unchanged
}

/// Pure, Lean-verified push-freshness decision: succeeds iff the commit's `CommitSeal`, optional
/// encrypted commit message, AND every added/modified file blob's latest block are ALL at `>= required_epoch`.
pub fn verify_outgoing_epochs_decision(
    required_epoch: u64,
    seal_epoch: u64,
    has_msg_epoch: bool,
    msg_epoch: u64,
    changed_blob_epochs: &[u64],
) -> Result<(), u8> {
    if seal_epoch < required_epoch {
        return Err(1);
    }
    if has_msg_epoch && msg_epoch < required_epoch {
        return Err(2);
    }
    let mut i: usize = 0;
    while i < changed_blob_epochs.len() {
        if changed_blob_epochs[i] < required_epoch {
            return Err(3);
        }
        i += 1;
    }
    Ok(())
}

/// Decision returned by `decide_recovery_action` for an existing `mls.sqlite.bak`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryDecision {
    /// Restore `mls.sqlite.bak` + `identity.toml.bak` + `epoch.parent.bak` and delete backups.
    RollbackAndClear,
    /// Remote accepted our commit (or refs match): keep current DB and securely delete backups.
    CommitAndClear,
    /// Outcome is still unknown (offline or forged remote ref): keep current DB AND preserve `.bak`.
    KeepIndeterminate,
}

/// Pure, Lean-verified crash/network-partition backup recovery decision — called directly by
/// production `core/src/recovery.rs` AND Stateright `CrashPartitionRecoveryModel`!
#[allow(clippy::too_many_arguments)]
pub fn decide_recovery_action(
    db_ahead: bool,
    refs_differ: bool,
    local_in_remote: bool,
    remote_in_local: bool,
    remote_authentic: bool,
    remote_freshly_fetched: bool,
) -> RecoveryDecision {
    let (should_rollback, still_indeterminate) = if refs_differ {
        if local_in_remote {
            (false, false)
        } else if remote_in_local {
            (remote_freshly_fetched, !remote_freshly_fetched)
        } else {
            (remote_authentic, !remote_authentic)
        }
    } else {
        (false, false)
    };

    if db_ahead || should_rollback {
        RecoveryDecision::RollbackAndClear
    } else if still_indeterminate {
        RecoveryDecision::KeepIndeterminate
    } else {
        RecoveryDecision::CommitAndClear
    }
}

/// Pure, Lean-verified Decryption Monotonicity merger: combines commitment-verified epochs already
/// known in the local append-only journal (`known_before`) with newly unwrapped epochs (`newly_unwrapped`)
/// from `prev_key.enc` + live MLS state.
///
/// Formally proven in Lean 4 (`decryption_monotonicity`):
///   - `∀ e < known_before.len(), known_before[e] = true → out[e] = true`
///   - `∀ e < newly_unwrapped.len(), newly_unwrapped[e] = true → out[e] = true`
/// Guaranteeing NO epoch sync, update, crash, or poisoned `prev_key.enc` can ever shrink an honest
/// member's historical decryption capability (`S_before ⊆ S_after`).
pub fn merge_decryptable_epochs(known_before: &[bool], newly_unwrapped: &[bool]) -> Vec<bool> {
    let n = if known_before.len() >= newly_unwrapped.len() {
        known_before.len()
    } else {
        newly_unwrapped.len()
    };
    let mut out = Vec::with_capacity(n);
    let mut i: usize = 0;
    while i < n {
        let a = if i < known_before.len() {
            known_before[i]
        } else {
            false
        };
        let b = if i < newly_unwrapped.len() {
            newly_unwrapped[i]
        } else {
            false
        };
        out.push(a || b);
        i += 1;
    }
    out
}

/// Pure, Lean-verified exact canonical tree validator for `refs/mlsgit/epoch` commits.
/// Tag encoding: `0 = epoch_meta.json`, `1 = commit.mls`, `2 = prev_key.enc`, `3 = welcome.mls`,
/// `4+ = unknown`. Rejects any non-`100644` mode, unknown path, duplicate path, missing required
/// blob, or extra 0-byte optional blob (e.g., `welcome.mls` when `expect_welcome == false`).
pub fn check_epoch_tree_canonical(
    entries: &[(bool, u8)],
    epoch: u64,
    expect_welcome: bool,
) -> bool {
    let mut seen_meta = false;
    let mut seen_commit = false;
    let mut seen_prev = false;
    let mut seen_welcome = false;
    let mut i: usize = 0;
    while i < entries.len() {
        let (is_100644, tag) = entries[i];
        if !is_100644 {
            return false;
        }
        if tag == 0 {
            if seen_meta {
                return false;
            }
            seen_meta = true;
        } else if tag == 1 {
            if seen_commit {
                return false;
            }
            seen_commit = true;
        } else if tag == 2 {
            if seen_prev {
                return false;
            }
            seen_prev = true;
        } else if tag == 3 {
            if seen_welcome {
                return false;
            }
            seen_welcome = true;
        } else {
            return false;
        }
        i += 1;
    }
    let expect_step = epoch > 0;
    seen_meta
        && (seen_commit == expect_step)
        && (seen_prev == expect_step)
        && (seen_welcome == expect_welcome)
}

fn push_bytes(out: &mut Vec<u8>, src: &[u8]) {
    let mut i: usize = 0;
    while i < src.len() {
        out.push(src[i]);
        i += 1;
    }
}

/// Pure, Lean-verified canonical Git commit byte builder for `refs/mlsgit/epoch` commits.
/// Fixed author/committer (`0 +0000`) + fixed subject (`mlsgit: epoch <n>\n`) make the commit
/// object strictly injective in `(tree_oid, has_parent, parent_oid, epoch_decimal)`.
pub fn canonical_epoch_commit_bytes(
    tree_oid: &[u8],
    has_parent: bool,
    parent_oid: &[u8],
    epoch_decimal: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    push_bytes(&mut out, b"tree ");
    push_bytes(&mut out, tree_oid);
    out.push(b'\n');
    if has_parent {
        push_bytes(&mut out, b"parent ");
        push_bytes(&mut out, parent_oid);
        out.push(b'\n');
    }
    push_bytes(
        &mut out,
        b"author mlsgit <mlsgit@local> 0 +0000\ncommitter mlsgit <mlsgit@local> 0 +0000\n\nmlsgit: epoch ",
    );
    push_bytes(&mut out, epoch_decimal);
    out.push(b'\n');
    out
}

/// Pure, Lean-verified anti-resurrection invariant for `(member_id, signature_key)` pairs across
/// `refs/mlsgit/epoch` (`0..=E`). Once a `(member_id, signature_key)` has been active (`true`)
/// and later retired/removed (`false`), it MUST NEVER reappear (`true`) in any later epoch —
/// preventing re-welcome attacks from turning `live_key_matches_seal_epoch` back on for backdating!
pub fn validate_key_never_resurrected(present_in_epoch: &[bool]) -> bool {
    // 0 = never seen, 1 = active, 2 = retired, 3 = resurrected (invalid)
    let mut state: u8 = 0;
    let mut i: usize = 0;
    while i < present_in_epoch.len() {
        let active = present_in_epoch[i];
        state = if state == 0 {
            if active { 1 } else { 0 }
        } else if state == 1 {
            if active { 1 } else { 2 }
        } else if state == 2 {
            if active { 3 } else { 2 }
        } else {
            3
        };
        i += 1;
    }
    state != 3
}

/// Verification returns all code parents; the adapter owns Git, the epoch and the replay set.
pub trait ImportGraph<Id, Error> {
    fn known(&self, id: &Id) -> bool;
    fn verify(&self, id: &Id) -> Result<Vec<Id>, Error>;
    fn mark(&mut self, id: Id);
}

/// On error the caller must discard the entire tentative replay.
pub fn walk_import<Id, Error, G: ImportGraph<Id, Error>>(
    graph: &mut G,
    tip: Id,
) -> Result<(), Error> {
    let mut pending = Vec::new();
    pending.push(tip);
    while let Some(id) = pending.pop() {
        if !graph.known(&id) {
            match graph.verify(&id) {
                Ok(mut parents) => {
                    pending.append(&mut parents);
                    graph.mark(id);
                }
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

/// Exact comparison for public lengths and local file content, not cryptographic keys.
pub fn same_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Check the decoded wire script against the intended bytes, independent of the diff generator.
pub fn valid_translation(old: &[u8], ops: &[crate::delta::EditOp], intended: &[u8]) -> bool {
    match crate::delta::apply_ops_bytes(old, ops) {
        Ok(out) => same_bytes(&out, intended),
        Err(_) => false,
    }
}

/// Count only a contiguous, byte-identical inherited prefix, never matching later blocks in isolation.
pub fn common_prefix(matches: &[bool]) -> usize {
    let mut i = 0;
    while i < matches.len() && matches[i] {
        i += 1;
    }
    i
}

/// An epoch occupies exactly one complete 32-byte slot of an authenticated MLSR1 body.
pub fn archive_offset(len: usize, epoch: u64) -> Option<usize> {
    if len % 32 != 0 || epoch >= (len / 32) as u64 {
        return None;
    }
    Some((epoch as usize) * 32)
}

/// Classification against an authenticated Git blob, shared by attachment and clean filters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorktreeAction {
    Reuse,
    Hydrate,
    Encrypt,
    Conflict,
}

pub fn worktree_action(pending: bool, disk: &[u8], raw: &[u8], plain: &[u8]) -> WorktreeAction {
    match (same_bytes(disk, plain), same_bytes(disk, raw), pending) {
        (true, _, _) => WorktreeAction::Reuse,
        (_, true, _) => WorktreeAction::Hydrate,
        (_, _, true) => WorktreeAction::Conflict,
        _ => WorktreeAction::Encrypt,
    }
}

/// Append exactly the epochs beyond the longest single-parent match to the commit's checks.
pub fn append_new_epochs(out: &mut Vec<u64>, epochs: &[u64], prefixes: &[usize]) {
    let mut start = 0;
    let mut i = 0;
    while i < prefixes.len() {
        if prefixes[i] > start {
            start = prefixes[i];
        }
        i += 1;
    }
    while start < epochs.len() {
        out.push(epochs[start]);
        start += 1;
    }
}

/// Append one contiguous MLSR1 slot only when its public commitment matches the verified chain.
pub fn append_archive_key(
    body: &mut Vec<u8>,
    epoch: u64,
    secret: &[u8],
    computed: &[u8],
    expected: &[u8],
) -> bool {
    let len = body.len();
    if len % 32 != 0 || (len / 32) as u64 != epoch || len > usize::MAX - 32 {
        return false;
    }
    if secret.len() != 32 || expected.len() != 32 || !same_bytes(computed, expected) {
        return false;
    }
    let mut i = 0;
    while i < 32 {
        body.push(secret[i]);
        i += 1;
    }
    true
}

/// Return only the epoch of the checked record. Empty link denotes the first block.
#[allow(clippy::too_many_arguments)]
pub fn checked_epoch(
    path: &[u8],
    expected: &[u8],
    seq: u64,
    index: u64,
    link: &[u8],
    previous: &[u8],
    delta: bool,
    binary: bool,
    last: bool,
    epoch: u64,
    floor: u64,
    iv: usize,
    ct: usize,
) -> Option<u64> {
    let bound = same_bytes(path, expected);
    let linked = same_bytes(link, previous);
    if bound
        && linked
        && seq == index
        && delta == (index != 0)
        && (!binary || last)
        && epoch >= floor
        && iv == 12
        && ct >= 16
    {
        Some(epoch)
    } else {
        None
    }
}

/// Bind the signed transition to the verifying member and, for advances, the MLS successor.
#[allow(clippy::too_many_arguments)]
pub fn publication_evidence(
    group: &[u8],
    expected: &[u8],
    signer: &[u8],
    member: &[u8],
    verified: bool,
    membership: bool,
    new: &[u8],
    next: &[u8],
    author: &[u8],
) -> bool {
    let group_ok = same_bytes(group, expected);
    let member_ok = same_bytes(signer, member);
    let target_ok = same_bytes(new, next);
    let author_ok = same_bytes(signer, author);
    verified && group_ok && member_ok && (!membership || (target_ok && author_ok))
}

pub trait Finalize<E> {
    fn identity(&mut self) -> Result<(), E>;
    fn journal(&mut self) -> Result<(), E>;
    fn sync(&mut self) -> Result<(), E>;
    fn clear(&mut self) -> Result<(), E>;
}

/// Only the last operation can remove the recovery marker.
pub fn finalize<E, F: Finalize<E>>(io: &mut F) -> Result<(), E> {
    if let Err(e) = io.identity() {
        return Err(e);
    }
    if let Err(e) = io.journal() {
        return Err(e);
    }
    if let Err(e) = io.sync() {
        return Err(e);
    }
    io.clear()
}

pub enum MergeChoice {
    Ours,
    Theirs,
    Both,
}

/// Absence of a merge base is not the same as an encrypted empty file.
pub fn merge_choice(base: &[u8], present: bool, ours: &[u8], theirs: &[u8]) -> MergeChoice {
    if same_bytes(ours, theirs) || (present && same_bytes(theirs, base)) {
        MergeChoice::Ours
    } else if present && same_bytes(ours, base) {
        MergeChoice::Theirs
    } else {
        MergeChoice::Both
    }
}

pub struct RefEdit<R, I> {
    pub name: R,
    pub old: Option<I>,
    pub new: Option<I>,
}

pub struct PushPlan<R, I> {
    pub log: RefEdit<R, I>,
    pub destination: RefEdit<R, I>,
    pub genesis: Option<RefEdit<R, I>>,
}

/// Every lease and its refspec are rendered from the same edit, including deletion.
#[allow(clippy::too_many_arguments)]
pub fn push_plan<R, I>(
    log: R,
    epoch: R,
    parent: I,
    tip: I,
    current: I,
    edit: RefEdit<R, I>,
    membership: bool,
    bootstrap: bool,
) -> Option<PushPlan<R, I>> {
    if bootstrap && (membership || edit.old.is_some() || edit.new.is_none()) {
        return None;
    }
    let old = if bootstrap { None } else { Some(parent) };
    let genesis = if bootstrap {
        Some(RefEdit {
            name: epoch,
            old: None,
            new: Some(current),
        })
    } else {
        None
    };
    Some(PushPlan {
        log: RefEdit {
            name: log,
            old,
            new: Some(tip),
        },
        destination: edit,
        genesis,
    })
}

/// A repeated Git OID is only a lookup hint. Bind the observed bytes and path again.
pub fn reuse_content(
    path: &[u8],
    checked_path: &[u8],
    digest: &[u8; 32],
    checked_digest: &[u8; 32],
    highest: u64,
    ceiling: u64,
) -> bool {
    let bound = same_bytes(path, checked_path);
    let intact = bytes_eq_32(digest, checked_digest);
    bound && intact && highest <= ceiling
}

/// MSB-first, strictly descending radix walk. Each accepted fork consumes at least one bit.
pub fn radix_slot(min: usize, bit: usize) -> Option<(usize, usize, usize)> {
    if bit < min || bit >= 256 {
        return None;
    }
    Some((bit / 8, 7 - bit % 8, bit + 1))
}

/// Reuse requires both an unchanged entry in the previous tree and actual inheritance.
pub fn untouched(current: &[u8], previous: &[u8], parent: &[u8]) -> bool {
    let unchanged = same_bytes(current, previous);
    let inherited = same_bytes(current, parent);
    unchanged && inherited
}

pub trait EpochStore<E> {
    fn preserve(&mut self, epoch: u64) -> Result<(), E>;
    fn advance(&mut self, epoch: u64) -> Result<(), E>;
}

/// Preserve each checked key before stepping; staged keys must commit before installing the device.
pub fn catch_up<E, S: EpochStore<E>>(store: &mut S, mut live: u64, tip: u64) -> Result<(), E> {
    while live < tip {
        if let Err(e) = store.preserve(live) {
            return Err(e);
        }
        live += 1;
        if let Err(e) = store.advance(live) {
            return Err(e);
        }
    }
    store.preserve(live)
}

/// Advance the freshness floor: 0 at genesis, unchanged on pure additions, `epoch` on removals/rotations.
pub fn next_freshness_floor(prev: u64, epoch: u64, addition_only: bool) -> u64 {
    if epoch == 0 { 0 } else if addition_only { prev } else { epoch }
}

fn is_ascii_ws(b: u8) -> bool {
    if b == b' ' || b == b'\t' || b == b'\n' || b == b'\r' || b == 0x0c { return true; }
    false
}

/// Byte span `(start, end)` of the first nonempty trimmed line, ignoring an optional UTF-8 BOM.
pub fn first_line_span(raw: &[u8]) -> (usize, usize) {
    let n = raw.len();
    let mut start: usize = 0;
    if n >= 3 && raw[0] == 0xef && raw[1] == 0xbb && raw[2] == 0xbf { start = 3; }
    while start < n && is_ascii_ws(raw[start]) { start += 1; }
    let mut end: usize = start;
    while end < n && raw[end] != b'\n' && raw[end] != b'\r' { end += 1; }
    while end > start && is_ascii_ws(raw[end - 1]) { end -= 1; }
    (start, end)
}

pub const MAX_MEMBER_ID_BYTES: usize = 64;
pub const MAX_MEMBER_NAME_BYTES: usize = 128;
pub const MAX_KEY_PACKAGE_BYTES: usize = 16_384;
pub const MAX_WIRE_OBJECT_BYTES: usize = 128 * 1024 * 1024;

fn is_member_id_byte(b: u8) -> bool {
    if b >= b'a' && b <= b'z' { return true; }
    if b >= b'A' && b <= b'Z' { return true; }
    if b >= b'0' && b <= b'9' { return true; }
    if b == b'-' || b == b'_' { return true; }
    false
}

fn is_bad_name_pair(b0: u8, b1: u8) -> bool {
    if b0 == 0xc2 && b1 >= 0x80 && b1 <= 0x9f { return true; }
    if b0 == 0xd8 && b1 == 0x9c { return true; }
    false
}

fn is_bad_name_triple(b0: u8, b1: u8, b2: u8) -> bool {
    if b0 != 0xe2 { return false; }
    if b1 == 0x80 && (b2 == 0x8e || b2 == 0x8f || (b2 >= 0xa8 && b2 <= 0xae)) { return true; }
    if b1 == 0x81 && b2 >= 0xa6 && b2 <= 0xa9 { return true; }
    false
}

/// Pure member-ID validator: 1..=64 bytes of `[A-Za-z0-9_-]`.
pub fn is_valid_member_id_bytes(id: &[u8]) -> bool {
    if id.is_empty() || id.len() > MAX_MEMBER_ID_BYTES { return false; }
    let mut i: usize = 0;
    while i < id.len() {
        if !is_member_id_byte(id[i]) { return false; }
        i += 1;
    }
    true
}

/// Pure UTF-8 display-name validator: 1..=128 bytes, non-blank, no ASCII C0/DEL, no UTF-8 C1
/// controls (including 8-bit CSI), and no Unicode Bidi or line-separator spoofing sequences.
pub fn is_valid_member_name_bytes(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > MAX_MEMBER_NAME_BYTES { return false; }
    let mut i: usize = 0;
    let mut has_non_space = false;
    while i < name.len() {
        let b = name[i];
        if b < 0x20 || b == 0x7f { return false; }
        if b != b' ' { has_non_space = true; }
        if i + 1 < name.len() && is_bad_name_pair(b, name[i + 1]) { return false; }
        if i + 2 < name.len() && is_bad_name_triple(b, name[i + 1], name[i + 2]) { return false; }
        i += 1;
    }
    has_non_space
}

/// Pure terminal-line sanitizer: maps `\t` to `' '` and replaces ASCII C0/DEL, UTF-8 C1 controls
/// (incl. 8-bit CSI), and Unicode Bidi/line-separator sequences with `'?'` (`0x3f`).
pub fn sanitize_terminal_line(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i: usize = 0;
    while i < input.len() {
        let b = input[i];
        if b == b'\t' {
            out.push(b' ');
            i += 1;
        } else if b < 0x20 || b == 0x7f {
            out.push(b'?');
            i += 1;
        } else if i + 1 < input.len() && is_bad_name_pair(b, input[i + 1]) {
            out.push(b'?');
            i += 2;
        } else if i + 2 < input.len() && is_bad_name_triple(b, input[i + 1], input[i + 2]) {
            out.push(b'?');
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    out
}
