//! Pure, zero-I/O protocol security decision state machine (`mlsgit-tcb`).
//!
//! All critical security decisions (commit-seal PCS/checkpoint authorization, `refs/mlsgit/epoch`
//! chain integrity & genesis pinning, `unbox` retired-key & collab-checkpoint gating, and
//! non-bricking verifiable backward key-ladder unwrapping) live here and are extracted via
//! `hax` (`Charon` + `Aeneas`) directly into Lean 4 (`tcb/proofs/lean/`) where end-to-end
//! security theorems are proved with zero `sorry`.

/// Result of authorizing a `CommitSeal` signature against the live roster and signed `main_checkpoint`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitAuth {
    /// Signed by an active member's current live Ed25519 signing key at `live_epoch`.
    ActiveLiveKey,
    /// Signed by a retired (rotated) or removed Ed25519 key at `seal_epoch < live_epoch`,
    /// verified as an ancestor of the signed `main_checkpoint` recorded at retirement/removal.
    CheckpointedHistoricalKey,
}

/// Pure CommitSeal authorization decision (single source of truth for BOTH `verify` and stateless `audit`).
///
/// Enforces:
/// - `seal_epoch <= live_epoch` (no future-epoch claims)
/// - Any key NOT currently active at `live_epoch` (removed member OR retired key after `mlsgit update`)
///   is accepted ONLY if `seal_epoch < live_epoch && hist_sig_ok && is_ancestor_of_checkpoint`.
pub fn verify_commit_decision(
    seal_epoch: u64,
    live_epoch: u64,
    live_sig_ok: bool,
    hist_sig_ok: bool,
    is_ancestor_of_checkpoint: bool,
) -> Result<CommitAuth, u8> {
    if seal_epoch > live_epoch {
        return Err(1);
    }
    if live_sig_ok {
        return Ok(CommitAuth::ActiveLiveKey);
    }
    if seal_epoch < live_epoch && hist_sig_ok && is_ancestor_of_checkpoint {
        return Ok(CommitAuth::CheckpointedHistoricalKey);
    }
    Err(2)
}

/// Pre-checked pure boolean facts for a single commit `C_i` on `refs/mlsgit/epoch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochStepInput {
    pub epoch: u64,
    pub oid_matches_pinned_genesis: bool,
    pub parent_matches_prev_oid: bool,
    pub prev_meta_hash_empty: bool,
    pub prev_auth_empty: bool,
    pub prev_meta_hash_matches: bool,
    pub prev_auth_matches: bool,
    pub author_in_expected_roster: bool,
    pub sig_valid: bool,
    pub tree_whitelist_ok: bool,
}

/// Pure verifier over an entire `refs/mlsgit/epoch` control-plane chain `C_0 .. C_{N-1}`.
///
/// Enforces non-empty chain, pinned `genesis_oid` at `C_0` when `require_genesis_pin` is true,
/// strict tree whitelist, exact sequential epochs `0 .. N-1`, empty predecessor hashes on `C_0`,
/// single-parent linearity + `prev_meta_hash` + `prev_epoch_authenticator` chaining on `i > 0`,
/// predecessor-roster membership, and Ed25519 signature validity at every step.
pub fn verify_epoch_chain_decision(
    steps: &[EpochStepInput],
    require_genesis_pin: bool,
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
            if require_genesis_pin && !s.oid_matches_pinned_genesis {
                return Err(4);
            }
            if !s.prev_meta_hash_empty || !s.prev_auth_empty {
                return Err(5);
            }
        } else {
            if !s.parent_matches_prev_oid {
                return Err(6);
            }
            if !s.prev_meta_hash_matches {
                return Err(7);
            }
            if !s.prev_auth_matches {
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
    /// Sender was removed OR rotated their Ed25519 key; accepted only with `allow_removed = true`
    /// and (for non-commit-message contexts) checkpoint verification.
    HistoricalRetiredKey,
}

/// Pure `unbox` authorization decision enforcing post-removal & post-PCS signing-key isolation.
pub fn verify_unbox_decision(
    env_epoch: u64,
    live_epoch: u64,
    has_evicted_at: bool,
    evicted_at: u64,
    key_is_live: bool,
    sig_valid: bool,
    allow_removed: bool,
    is_commit_msg_context: bool,
    checkpoint_required_and_missing: bool,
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
    if !is_commit_msg_context && checkpoint_required_and_missing {
        return Err(5);
    }
    Ok(UnboxAuth::HistoricalRetiredKey)
}

/// Outcome of attempting to unwrap a single backward `prev_key.enc` rung `E -> E-1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LadderRungInput {
    pub decrypt_ok: bool,
    pub has_commitment: bool,
    pub commitment_matches: bool,
}

/// Pure non-bricking backward key-ladder decision over `rungs[0..N]` (newest -> oldest).
///
/// Returns the exact count `k <= N` of contiguous verified historical rungs accepted before
/// hitting any corrupt/poisoned/mismatched rung. Never fails or bricks live epoch `E`.
pub fn unwrap_ladder_decision(rungs: &[LadderRungInput]) -> usize {
    let mut accepted: usize = 0;
    while accepted < rungs.len() {
        let r = &rungs[accepted];
        if !r.decrypt_ok {
            break;
        }
        if r.has_commitment && !r.commitment_matches {
            break;
        }
        accepted += 1;
    }
    accepted
}

/// Pure `join` onboarding security decision enforcing transitive authentication of `refs/mlsgit/epoch`
/// (`C_0 .. C_{welcomed_epoch}`) via the OpenMLS-authenticated `welcome_sender`!
///
/// Enforces (defeating external-server joiner hijacking — Break 1):
/// - `chain[welcomed_epoch]` was authored & signed by `welcome_sender` (whose Ed25519 key signed GroupInfo,
///   transitively authenticating `prev_meta_hash` all the way back to `C_0`!),
/// - `chain[0]` matches `.mlsgit/config.toml`'s `genesis_oid`,
/// - `welcomed_epoch` equals OpenMLS's post-Welcome group epoch,
/// - every historical backward key-ladder rung `0..welcomed_epoch` unwrapped cleanly (`accepted_rungs == welcomed_epoch`).
pub fn verify_join_decision(
    welcomed_epoch: u64,
    group_epoch: u64,
    welcome_sender_signed_epoch_meta: bool,
    genesis_matches_config: bool,
    accepted_rungs: u64,
) -> Result<(), u8> {
    if welcomed_epoch != group_epoch {
        return Err(1);
    }
    if !welcome_sender_signed_epoch_meta {
        return Err(2);
    }
    if !genesis_matches_config {
        return Err(3);
    }
    if accepted_rungs != welcomed_epoch {
        return Err(4);
    }
    Ok(())
}
