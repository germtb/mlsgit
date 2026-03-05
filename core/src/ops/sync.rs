use crate::crypto::encoding::b64_encode;
use crate::filter;
use crate::git;
use crate::mls::epoch_archive::EpochKeyArchive;
use crate::mls::group::MlsGroup;
use crate::paths::MlsGitPaths;
use crate::storage;

/// Sync local state: fetch, pull, process MLS commits, update epoch keys, re-decrypt.
pub fn sync(root: &std::path::Path) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);

    if !paths.mls_state().exists() {
        anyhow::bail!("not a member of this group (no local MLS state)");
    }

    // Fetch and pull
    let _ = git::git_run(root, &["fetch", "--all"]);
    let _ = git::git_run(root, &["pull", "--ff-only"]);

    // Load MLS group
    let mls_state_b64 = storage::state::read_mls_state(&paths.mls_state())?;
    let signing_key_bytes = std::fs::read(paths.signing_key_bin())?;
    let signing_key_b64 = b64_encode(&signing_key_bytes, false);
    let group = MlsGroup::from_state(mls_state_b64, signing_key_b64.clone());

    let old_epoch = group.group_info()?.epoch;

    // Sync from commits (does NOT write mls_state)
    let group = filter::sync_from_commits(&paths, group)?;
    let new_epoch = group.group_info()?.epoch;

    // Update epoch archive and local state if epoch advanced
    if new_epoch > old_epoch {
        let export = group.export_epoch_secret()?;
        let mut archive = if paths.epoch_keys().exists() {
            let encrypted = storage::epoch_keys::read_epoch_keys(&paths.epoch_keys())?;
            EpochKeyArchive::decrypt(&encrypted, &export.secret)?
        } else {
            EpochKeyArchive::new_with_secret(export.epoch, export.secret.clone())
        };
        archive.add(export.epoch, export.secret.clone());
        let encrypted_archive = archive.encrypt(&export.secret)?;

        // Write tracked epoch_keys first, then untracked mls_state (crash-safe order)
        storage::epoch_keys::write_epoch_keys(&paths.epoch_keys(), &encrypted_archive)?;
        storage::state::write_mls_state(&paths.mls_state(), &group.state_b64)?;

        // Re-checkout files to re-decrypt with updated keys
        let files = git::git_ls_files(root)?;
        for file in &files {
            let file_path = root.join(file);
            if file_path.exists() {
                let _ = std::fs::remove_file(&file_path);
            }
        }
        let _ = git::git_run(root, &["checkout", "--", "."]);

        println!("Synced: epoch {} → {}", old_epoch, new_epoch);
    } else {
        println!("Already up to date (epoch {})", new_epoch);
    }

    Ok(())
}
