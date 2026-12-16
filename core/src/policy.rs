//! Pure, zero-I/O protocol policy engine (inspired by `jj`'s separation of storage I/O vs pure policy).
//!
//! Zero Git subprocesses, zero filesystem calls: `core/`'s I/O layer reads immutable snapshots
//! from Git and delegates every security-critical decision here. Both `proptest` and Stateright
//! model checks execute these EXACT production functions directly (no hand-written mirrors!).

/// Re-export Lean-verified crash/partition recovery decision from `mlsgit-tcb`.
pub use crate::protocol::{decide_recovery_action, RecoveryDecision};

/// Classification against an authenticated Git blob, shared by attachment and clean filters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorktreeAction {
    Reuse,
    Hydrate,
    Encrypt,
    Conflict,
}

pub fn worktree_action(pending: bool, disk: &[u8], raw: &[u8], plain: &[u8]) -> WorktreeAction {
    match (disk == plain, disk == raw, pending) {
        (true, _, _) => WorktreeAction::Reuse,
        (_, true, _) => WorktreeAction::Hydrate,
        (_, _, true) => WorktreeAction::Conflict,
        _ => WorktreeAction::Encrypt,
    }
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
    use proptest::prelude::*;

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

    }
}
