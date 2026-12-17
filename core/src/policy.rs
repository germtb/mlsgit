//! Pure, zero-I/O protocol policy engine (inspired by `jj`'s separation of storage I/O vs pure policy).
//!
//! Zero Git subprocesses, zero filesystem calls: `core/`'s I/O layer reads immutable snapshots
//! from Git and delegates every security-critical decision here. Both `proptest` and Stateright
//! model checks execute these EXACT production functions directly (no hand-written mirrors!).

pub use crate::protocol::{
    decide_recovery_action, worktree_action, RecoveryDecision, WorktreeAction,
};

/// The freshness guard distinguishes seal, message and file failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutgoingFreshnessError {
    StaleSeal {
        seal_epoch: u64,
        required_epoch: u64,
    },
    StaleCommitMessage {
        msg_epoch: u64,
        required_epoch: u64,
    },
    StaleBlobBlock {
        file_path: String,
        block_epoch: u64,
        required_epoch: u64,
    },
}

/// Only non-inherited files need offsets for stale-block diagnostics.
#[derive(Default)]
pub struct Outgoing {
    inherited: usize,
    epochs: Vec<u64>,
    ends: Vec<(usize, String)>,
}

impl Outgoing {
    pub fn add(
        &mut self,
        path: &str,
        blocks: &[&str],
        epochs: &[u64],
        parents: &[Vec<&str>],
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            blocks.len() == epochs.len(),
            "block/epoch count mismatch for {path}"
        );
        let prefixes: Vec<_> = parents
            .iter()
            .map(|parent| {
                let matches: Vec<_> = blocks
                    .iter()
                    .zip(parent)
                    .map(|(a, b)| crate::protocol::same_bytes(a.as_bytes(), b.as_bytes()))
                    .collect();
                crate::protocol::common_prefix(&matches)
            })
            .collect();
        crate::protocol::append_new_epochs(&mut self.epochs, epochs, &prefixes);
        self.ends.push((self.epochs.len(), path.to_owned()));
        Ok(())
    }

    pub(crate) fn inherited(&mut self, count: usize) {
        self.inherited += count;
    }

    pub fn file_count(&self) -> usize {
        self.ends.len() + self.inherited
    }

    pub fn check(
        &self,
        required_epoch: u64,
        seal_epoch: u64,
        msg_epoch: Option<u64>,
    ) -> Result<(), OutgoingFreshnessError> {
        use OutgoingFreshnessError::*;
        match crate::protocol::verify_outgoing_epochs_decision(
            required_epoch,
            seal_epoch,
            msg_epoch.is_some(),
            msg_epoch.unwrap_or(0),
            &self.epochs,
        ) {
            Ok(()) => Ok(()),
            Err(1) => Err(StaleSeal {
                seal_epoch,
                required_epoch,
            }),
            Err(2) => Err(StaleCommitMessage {
                msg_epoch: msg_epoch.unwrap_or(0),
                required_epoch,
            }),
            Err(_) => {
                let (path, block_epoch) = self
                    .epochs
                    .iter()
                    .enumerate()
                    .find(|(_, ep)| **ep < required_epoch)
                    .and_then(|(i, &ep)| {
                        self.ends
                            .iter()
                            .find(|(end, _)| i < *end)
                            .map(|(_, path)| (path.as_str(), ep))
                    })
                    .unwrap_or(("?", 0));
                Err(StaleBlobBlock {
                    file_path: path.to_string(),
                    block_epoch,
                    required_epoch,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn only_an_exact_parent_prefix_is_inherited() {
        let mut changes = Outgoing::default();
        changes
            .add("old", &["b0", "b1"], &[0, 2], &[vec!["b0"]])
            .unwrap();
        assert_eq!(changes.epochs, [2]);
        assert!(changes.check(2, 2, Some(2)).is_ok());
        changes
            .add("secret.txt", &["b0", "b1"], &[1, 2], &[vec!["b0 ", "b1"]])
            .unwrap();
        assert_eq!(changes.epochs, [2, 1, 2]);
        assert_eq!(
            changes.check(2, 2, Some(2)),
            Err(OutgoingFreshnessError::StaleBlobBlock {
                file_path: "secret.txt".into(),
                block_epoch: 1,
                required_epoch: 2,
            })
        );
    }

    proptest! {
        #[test]
        fn every_uninherited_epoch_reaches_the_guard(
            req in 0u64..10,
            seal in 0u64..10,
            msg in proptest::option::of(0u64..10),
            files in proptest::collection::vec((
                proptest::collection::vec(0u64..10, 1..6),
                proptest::collection::vec(proptest::collection::vec(any::<bool>(), 0..7), 0..4),
            ), 0..5),
        ) {
            let mut changes = Outgoing::default();
            let mut expected = vec![];
            for (epochs, masks) in files {
                let parents: Vec<Vec<_>> = masks.iter().map(|mask| {
                    mask.iter().map(|same| if *same { "block" } else { "other" }).collect()
                }).collect();
                changes.add("file", &vec!["block"; epochs.len()], &epochs, &parents).unwrap();
                for (i, e) in epochs.into_iter().enumerate() {
                    if !masks.iter().any(|m| m.len() > i && m[..=i].iter().all(|b| *b)) {
                        expected.push(e);
                    }
                }
            }
            prop_assert_eq!(&changes.epochs, &expected);
            let fresh = seal >= req && msg.is_none_or(|m| m >= req) && expected.iter().all(|&e| e >= req);
            prop_assert_eq!(changes.check(req, seal, msg).is_ok(), fresh);
        }
    }
}
