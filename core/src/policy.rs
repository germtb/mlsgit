//! Pure, zero-I/O protocol policy engine (inspired by `jj`'s separation of storage I/O vs pure policy).
//!
//! Zero Git subprocesses, zero filesystem calls: `core/`'s I/O layer reads immutable snapshots
//! from Git and delegates every security-critical decision here. Both `proptest` and Stateright
//! model checks execute these EXACT production functions directly (no hand-written mirrors!).

use crate::archive::EpochMeta;

/// True iff `canonical_ref` is a protected append-only branch (`refs/heads/main` or `refs/heads/master`).
pub fn is_protected_branch_ref(canonical_ref: &str) -> bool {
    canonical_ref == "refs/heads/main" || canonical_ref == "refs/heads/master"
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

/// Pure crash/network-partition backup recovery decision — called BOTH by production
/// `epoch_log::recover_crashed_epoch_backup_inner` AND directly by Stateright `CrashPartitionRecoveryModel`!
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
            // Remote already contains our local commit (possibly with peer commits on top).
            (false, false)
        } else if remote_in_local {
            // Local is ahead of remote tracking ref: only roll back if remote was freshly fetched.
            (remote_freshly_fetched, !remote_freshly_fetched)
        } else {
            // Diverged sibling: only roll back if remote tip passes authentic signed epoch-chain verification.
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

/// Verify `candidate_oid` descends from EVERY historical signed checkpoint for `canonical_ref`
/// in `chain`, delegating directly to Lean-verified `protocol::verify_all_checkpoints_decision`.
pub fn verify_ref_checkpoints_monotonic(
    chain: &[(String, EpochMeta)],
    canonical_ref: &str,
    candidate_oid: &str,
    mut is_ancestor: impl FnMut(&str, &str) -> bool,
) -> Result<(), (u64, String)> {
    let checks: Vec<crate::protocol::CheckpointCheck> = chain
        .iter()
        .map(|(_, meta)| match meta.checkpoints.get(canonical_ref).map(String::as_str) {
            Some(chk_oid) => crate::protocol::CheckpointCheck {
                epoch: meta.epoch,
                has_checkpoint: true,
                is_ancestor: chk_oid == candidate_oid || is_ancestor(chk_oid, candidate_oid),
            },
            None => crate::protocol::CheckpointCheck {
                epoch: meta.epoch,
                has_checkpoint: false,
                is_ancestor: true,
            },
        })
        .collect();
    if let Err(failed_ep) = crate::protocol::verify_all_checkpoints_decision(&checks) {
        let chk_oid = chain
            .iter()
            .find(|(_, m)| m.epoch == failed_ep)
            .and_then(|(_, m)| m.checkpoints.get(canonical_ref))
            .cloned()
            .unwrap_or_else(|| "?".to_string());
        return Err((failed_ep, chk_oid));
    }
    Ok(())
}

/// Break-4 defense: before signing a checkpoint for a protected ref (`refs/heads/main` / `master`)
/// into a new `EpochMeta`, verify `candidate_oid` descends from EVERY prior signed checkpoint for
/// that ref so a hostile host serving a divergent `M_alt` to a lagging member can NEVER stall `main`!
pub fn is_monotonic_checkpoint_candidate(
    chain: &[(String, EpochMeta)],
    canonical_ref: &str,
    candidate_oid: &str,
    is_ancestor: impl FnMut(&str, &str) -> bool,
) -> bool {
    if !is_protected_branch_ref(canonical_ref) {
        return true;
    }
    verify_ref_checkpoints_monotonic(chain, canonical_ref, candidate_oid, is_ancestor).is_ok()
}

/// Break-3 + cross-ref race defense: return signed checkpoint OIDs across ALL epochs `> target_epoch`
/// starting from the first epoch where `(author_id, retired_sig_key)` left the live roster.
/// - When `target_ref` is `Some(protected)` (e.g. `"refs/heads/main"`), returns ONLY checkpoints
///   recorded for `target_ref` — NEVER arbitrary unmerged feature-branch checkpoints (blocks a
///   hostile host from fast-forwarding `main` onto a removed member's rejected PR branch!).
/// - Including subsequent active-member-signed epochs (`E2 > E1`) ensures that if a legitimate commit
///   `M1` raced `E1`'s `M0` checkpoint and an active member later endorses `M2` atop `M1` (checkpointed
///   at `E2`), `M1` remains verifiable even after `M2`'s author rotates keys at `E3`!
pub fn select_retired_key_checkpoints(
    chain: &[(String, EpochMeta)],
    target_epoch: u64,
    author_id: &str,
    retired_sig_key: Option<&[u8]>,
    target_ref: Option<&str>,
) -> Vec<String> {
    let mut retired = false;
    let mut out = Vec::new();
    for (_, meta) in chain {
        if meta.epoch <= target_epoch {
            continue;
        }
        if !retired {
            let key_still_live = meta.roster.iter().any(|m| {
                m.member_id == author_id
                    && match retired_sig_key {
                        Some(k) => m.signature_key.as_slice() == k,
                        None => true,
                    }
            });
            if !key_still_live {
                retired = true;
            }
        }
        if retired {
            if let Some(tref) = target_ref.filter(|r| is_protected_branch_ref(r)) {
                if let Some(cp) = meta.checkpoints.get(tref) {
                    if !out.contains(cp) {
                        out.push(cp.clone());
                    }
                }
            } else {
                for (k, v) in &meta.checkpoints {
                    if k.starts_with("refs/heads/") && !out.contains(v) {
                        out.push(v.clone());
                    }
                }
            }
        }
    }
    out
}

/// Error returned by `validate_outgoing_commit_freshness`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutgoingFreshnessError {
    StaleSeal { seal_epoch: u64, required_epoch: u64 },
    StaleCommitMessage { msg_epoch: u64, required_epoch: u64 },
    StaleBlobBlock { file_path: String, block_epoch: u64, required_epoch: u64 },
}

/// Return the epochs of ONLY those blocks in `cur_blocks` that were NOT already present as a
/// byte-for-byte identical prefix of any parent blob already reachable from `origin/*`.
/// - Appending an epoch-2 delta onto an ALREADY-PUSHED epoch-1 file on `origin/*` -> returns `[2]`.
/// - Appending an epoch-2 delta onto an UNPUSHED epoch-1 base (Break 1!) -> returns `[1, 2]`.
/// - Inheriting an unchanged file from `origin/main` in a cross-epoch merge -> returns `[]`.
pub fn uninherited_block_epochs(
    cur_raw_blocks: &[&str],
    cur_epochs: &[u64],
    origin_parent_raw_blocks: &[Vec<&str>],
) -> Vec<u64> {
    let inherited_prefix = origin_parent_raw_blocks
        .iter()
        .map(|parent_blocks| {
            cur_raw_blocks
                .iter()
                .zip(parent_blocks.iter())
                .take_while(|(a, b)| a.trim() == b.trim())
                .count()
        })
        .max()
        .unwrap_or(0);
    cur_epochs[inherited_prefix.min(cur_epochs.len())..].to_vec()
}

/// Break-1 defense: verify outgoing commit freshness across `CommitSeal`, optional encrypted
/// commit message, AND **EVERY** block (not just `.last()`!) of every uninherited added/modified
/// content file — blocks leaking an unpushed epoch-E base block via an epoch-(E+1) delta append!
pub fn validate_outgoing_commit_freshness(
    required_epoch: u64,
    seal_epoch: u64,
    msg_epoch: Option<u64>,
    uninherited_file_blocks: &[(String, Vec<u64>)],
) -> Result<(), OutgoingFreshnessError> {
    let mut flat_epochs = Vec::new();
    let mut flat_owners: Vec<(&str, u64)> = Vec::new();
    for (path, epochs) in uninherited_file_blocks {
        for &ep in epochs {
            flat_epochs.push(ep);
            flat_owners.push((path.as_str(), ep));
        }
    }
    match crate::protocol::verify_outgoing_epochs_decision(
        required_epoch,
        seal_epoch,
        msg_epoch.is_some(),
        msg_epoch.unwrap_or(0),
        &flat_epochs,
    ) {
        Ok(()) => Ok(()),
        Err(1) => Err(OutgoingFreshnessError::StaleSeal { seal_epoch, required_epoch }),
        Err(2) => Err(OutgoingFreshnessError::StaleCommitMessage {
            msg_epoch: msg_epoch.unwrap_or(0),
            required_epoch,
        }),
        Err(_) => {
            let (file_path, block_epoch) = flat_owners
                .into_iter()
                .find(|(_, ep)| *ep < required_epoch)
                .map(|(p, e)| (p.to_string(), e))
                .unwrap_or_else(|| ("?".to_string(), 0));
            Err(OutgoingFreshnessError::StaleBlobBlock {
                file_path,
                block_epoch,
                required_epoch,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::ArchivedMember;
    use proptest::prelude::*;
    use std::collections::BTreeMap;

    fn mk_meta(epoch: u64, members: &[(&str, u8)], checkpoints: &[(&str, &str)]) -> (String, EpochMeta) {
        let roster = members
            .iter()
            .map(|(id, kb)| ArchivedMember {
                member_id: (*id).to_string(),
                name: (*id).to_string(),
                signature_key: vec![*kb; 32],
            })
            .collect();
        let mut cp = BTreeMap::new();
        for (k, v) in checkpoints {
            cp.insert((*k).to_string(), (*v).to_string());
        }
        (
            format!("oid-{epoch}"),
            EpochMeta {
                v: 9,
                group_id: "gid".to_string(),
                epoch,
                prev_meta_hash: Vec::new(),
                prev_epoch_authenticator: Vec::new(),
                epoch_authenticator: Vec::new(),
                secret_commitment: vec![0u8; 32],
                author_id: "alice".to_string(),
                welcomed_member_id: None,
                roster,
                checkpoints: cp,
                sig: Vec::new(),
            },
        )
    }

    #[test]
    fn break1_unpushed_base_plus_fresh_delta_is_rejected() {
        // Epoch-1 base block + Epoch-2 delta block when required_epoch = 2 -> MUST fail!
        let err = validate_outgoing_commit_freshness(
            2,
            2,
            Some(2),
            &[("secret.txt".to_string(), vec![1, 2])],
        )
        .unwrap_err();
        assert_eq!(
            err,
            OutgoingFreshnessError::StaleBlobBlock {
                file_path: "secret.txt".to_string(),
                block_epoch: 1,
                required_epoch: 2,
            }
        );
        // Full re-encrypt at epoch 2 -> passes!
        assert!(validate_outgoing_commit_freshness(
            2,
            2,
            Some(2),
            &[("secret.txt".to_string(), vec![2, 2])],
        )
        .is_ok());

        // Appending epoch-2 delta onto an ALREADY-PUSHED epoch-0 base on origin/* -> only `[2]` is new!
        let new_eps = uninherited_block_epochs(&["b0", "b1"], &[0, 2], &[vec!["b0"]]);
        assert_eq!(new_eps, vec![2]);
        // Appending epoch-2 delta onto an UNPUSHED epoch-1 base (no origin/* parent has b0) -> `[1, 2]`!
        let unpushed_eps = uninherited_block_epochs(&["b0_unpushed", "b1"], &[1, 2], &[]);
        assert_eq!(unpushed_eps, vec![1, 2]);
    }

    #[test]
    fn break3_rejected_pr_checkpoint_cannot_authorize_main() {
        let chain = vec![
            mk_meta(0, &[("alice", 1), ("bob", 2)], &[("refs/heads/main", "M1")]),
            mk_meta(
                1,
                &[("alice", 1)], // Bob removed; both main=M1 and bob's rejected PR feature-x=B1 checkpointed
                &[("refs/heads/main", "M1"), ("refs/heads/feature-x", "B1")],
            ),
        ];
        // Verifying `refs/heads/main` MUST return ONLY ["M1"], NEVER "B1"!
        let main_cps = select_retired_key_checkpoints(
            &chain,
            0,
            "bob",
            Some(&[2u8; 32]),
            Some("refs/heads/main"),
        );
        assert_eq!(main_cps, vec!["M1".to_string()]);
        // Verifying a non-main branch still sees both checkpoints so feature-x history remains verifiable.
        let feat_cps = select_retired_key_checkpoints(
            &chain,
            0,
            "bob",
            Some(&[2u8; 32]),
            Some("refs/heads/feature-x"),
        );
        assert!(feat_cps.contains(&"B1".to_string()));
    }

    #[test]
    fn break4_divergent_main_checkpoint_candidate_rejected() {
        let chain = vec![
            mk_meta(0, &[("alice", 1)], &[("refs/heads/main", "M0")]),
            mk_meta(1, &[("alice", 1)], &[("refs/heads/main", "M_prev")]),
        ];
        // M_alt descends from M0, NOT from M_prev -> MUST NOT be signed as a new main checkpoint!
        let ok_alt = is_monotonic_checkpoint_candidate(
            &chain,
            "refs/heads/main",
            "M_alt",
            |anc, desc| matches!((anc, desc), ("M0", "M_alt") | ("M0", "M_prev")),
        );
        assert!(!ok_alt, "divergent M_alt must never be signed into refs/heads/main checkpoints");
        // M_next descends from both M0 and M_prev -> accepted!
        let ok_next = is_monotonic_checkpoint_candidate(
            &chain,
            "refs/heads/main",
            "M_next",
            |anc, desc| matches!((anc, desc), ("M0", "M_next") | ("M_prev", "M_next")),
        );
        assert!(ok_next);
    }

    proptest! {
        #[test]
        fn prop_outgoing_freshness_iff_all_blocks_and_headers_fresh(
            req in 0u64..10,
            seal in 0u64..10,
            msg in proptest::option::of(0u64..10),
            files in proptest::collection::vec(proptest::collection::vec(0u64..10, 1..6), 0..5),
        ) {
            let named: Vec<(String, Vec<u64>)> = files
                .iter()
                .enumerate()
                .map(|(i, eps)| (format!("f{i}.txt"), eps.clone()))
                .collect();
            let res = validate_outgoing_commit_freshness(req, seal, msg, &named);
            let expected_ok = seal >= req
                && msg.is_none_or(|m| m >= req)
                && files.iter().all(|eps| eps.iter().all(|&e| e >= req));
            prop_assert_eq!(res.is_ok(), expected_ok);
        }

        #[test]
        fn prop_protected_ref_retired_checkpoints_never_leak_other_branches(
            other_branches in proptest::collection::vec(("[a-z]{3,8}", "[a-f0-9]{8}"), 1..6),
        ) {
            let mut cps: Vec<(String, String)> = other_branches
                .into_iter()
                .map(|(b, oid)| (format!("refs/heads/{b}"), oid))
                .collect();
            cps.push(("refs/heads/main".to_string(), "MAIN_OID".to_string()));
            let refs: Vec<(&str, &str)> = cps.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            let chain = vec![
                mk_meta(0, &[("alice", 1), ("bob", 2)], &[("refs/heads/main", "MAIN_OID")]),
                mk_meta(1, &[("alice", 1)], &refs),
            ];
            let got = select_retired_key_checkpoints(&chain, 0, "bob", Some(&[2u8; 32]), Some("refs/heads/main"));
            prop_assert_eq!(got, vec!["MAIN_OID".to_string()]);
        }
    }
}
