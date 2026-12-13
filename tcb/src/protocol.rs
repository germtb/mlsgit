//! Pure, zero-I/O protocol security decision state machine (`mlsgit-tcb`).
//!
//! All critical security decisions operate directly on **real byte hashes and epoch-chain tables**
//! (NOT pre-computed `*_matches: bool` flags from `core/`) and are extracted via `hax` (`Charon` + `Aeneas`)
//! directly into Lean 4 (`tcb/proofs/lean/`) where end-to-end security theorems are proved with zero `sorry`.

/// Constant-structure byte-for-byte equality over two 32-byte hashes (proved exact iff in Lean 4).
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

/// Result of authorizing a `CommitSeal` signature against the live roster and signed checkpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitAuth {
    /// Signed by an active member's current live Ed25519 signing key at `live_epoch`.
    ActiveLiveKey,
    /// Signed by a retired (rotated) or removed Ed25519 key at `seal_epoch < live_epoch`,
    /// verified as an ancestor of a signed branch checkpoint recorded at retirement/removal.
    CheckpointedHistoricalKey,
}

/// Pure CommitSeal authorization decision (single source of truth for `verify`, `audit`, and `log`).
/// Enforces `author_in_seal_epoch_roster` so newly joined members cannot backdate commits to pre-join epochs!
pub fn verify_commit_decision(
    seal_epoch: u64,
    live_epoch: u64,
    author_in_seal_epoch_roster: bool,
    live_sig_ok: bool,
    hist_sig_ok: bool,
    is_ancestor_of_checkpoint: bool,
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
    if seal_epoch < live_epoch && hist_sig_ok && is_ancestor_of_checkpoint {
        return Ok(CommitAuth::CheckpointedHistoricalKey);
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

/// Per-epoch collab-checkpoint record handed directly from `refs/mlsgit/epoch` into `tcb/`
/// (eliminates pre-computed `checkpoint_missing: bool` and makes fail-open `return Ok(())` impossible!).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CollabCheckpointStep {
    pub epoch: u64,
    pub key_still_live: bool,
    pub has_collab_checkpoint: bool,
    pub envelope_in_checkpoint: bool,
}

/// Fail-closed walk over `chain` to find the FIRST epoch `> env_epoch` where the sender's key was
/// removed or rotated, and verify that a `collab_checkpoint` existed AND contained the envelope.
pub fn verify_collab_checkpoint_decision(
    env_epoch: u64,
    steps: &[CollabCheckpointStep],
) -> Result<(), u8> {
    let mut i: usize = 0;
    while i < steps.len() {
        let s = &steps[i];
        if s.epoch > env_epoch && !s.key_still_live {
            if !s.has_collab_checkpoint {
                return Err(6);
            }
            if !s.envelope_in_checkpoint {
                return Err(7);
            }
            return Ok(());
        }
        i += 1;
    }
    Err(5)
}

/// Result of authorizing a `box` envelope on `unbox`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnboxAuth {
    /// Sender is active AND envelope was verified by sender's CURRENT live Ed25519 signing key.
    ActiveLiveKey,
    /// Sender was removed OR rotated their Ed25519 key; accepted only with `allow_removed = true`
    /// and (for non-commit-message contexts) fail-closed `verify_collab_checkpoint_decision`.
    HistoricalRetiredKey,
}

/// Pure general `unbox` authorization decision: NEVER skips `verify_collab_checkpoint_decision`
/// for any removed or rotated key (removes `is_commit_msg_context` bypass class completely!).
pub fn verify_unbox_decision(
    env_epoch: u64,
    live_epoch: u64,
    has_evicted_at: bool,
    evicted_at: u64,
    key_is_live: bool,
    sig_valid: bool,
    allow_removed: bool,
    collab_steps: &[CollabCheckpointStep],
) -> Result<UnboxAuth, u8> {
    if has_evicted_at && env_epoch >= evicted_at {
        return Err(1);
    }
    if env_epoch > live_epoch {
        return Err(2);
    }
    if !sig_valid {
        return Err(3);
    }
    if key_is_live {
        return Ok(UnboxAuth::ActiveLiveKey);
    }
    if !allow_removed {
        return Err(4);
    }
    match verify_collab_checkpoint_decision(env_epoch, collab_steps) {
        Ok(()) => Ok(UnboxAuth::HistoricalRetiredKey),
        Err(e) => Err(e),
    }
}

/// Outcome of attempting to unwrap a single backward `prev_key.enc` rung `E -> E-1`
/// (with optional self-healing fallback from a later commit's `heal_keys.enc`), comparing REAL
/// 32-byte `secret_commitment` arrays inside `tcb/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LadderRungData {
    pub decrypt_ok: bool,
    pub heal_ok: bool,
    pub has_commitment: bool,
    pub computed_commitment: [u8; 32],
    pub heal_commitment: [u8; 32],
    pub expected_commitment: [u8; 32],
}

/// Pure non-bricking backward key-ladder decision supporting self-healing `heal_keys.enc` rungs
/// verified against the immutable 32-byte `secret_commitment` inside `tcb/`.
pub fn unwrap_ladder_decision(rungs: &[LadderRungData]) -> usize {
    let mut accepted: usize = 0;
    while accepted < rungs.len() {
        let r = &rungs[accepted];
        let prev_ok = r.decrypt_ok
            && (!r.has_commitment || bytes_eq_32(&r.computed_commitment, &r.expected_commitment));
        let healed_ok = r.heal_ok
            && (!r.has_commitment || bytes_eq_32(&r.heal_commitment, &r.expected_commitment));
        if !prev_ok && !healed_ok {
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

/// Candidate historical secret from `heal_keys.enc` (epoch + precomputed 32-byte `secret_commitment`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HealCandidate {
    pub epoch: u64,
    pub commitment: [u8; 32],
}

/// Pure, Lean-verified anti-shadowing heal selector: returns the first candidate matching BOTH
/// `target_epoch` AND actual 32-byte `expected_commitment` (garbage entries can NEVER shadow honest ones!).
pub fn select_verified_heal(
    candidates: &[HealCandidate],
    target_epoch: u64,
    expected_commitment: &[u8; 32],
) -> Option<usize> {
    let mut i: usize = 0;
    while i < candidates.len() {
        let c = &candidates[i];
        if c.epoch == target_epoch && bytes_eq_32(&c.commitment, expected_commitment) {
            return Some(i);
        }
        i += 1;
    }
    None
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

/// Pure, Lean-verified roster uniqueness check: returns `true` iff ALL 32-byte `member_id` hashes
/// are pairwise distinct (eliminates RFC 9420 duplicate-BasicCredential signing-key shadowing!).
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
