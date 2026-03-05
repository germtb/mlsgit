use crate::crypto::encoding::b64_encode;
use crate::mls::epoch_archive::EpochKeyArchive;
use crate::mls::group::MlsGroup;
use crate::paths::MlsGitPaths;
use crate::storage;

/// Remove a member from the group.
pub fn remove(root: &std::path::Path, member_id: &str) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);

    // Load identity and verify not removing self
    let identity = storage::identity::read_identity(&paths.identity_toml())?;
    if identity.member_id == member_id {
        anyhow::bail!("cannot remove yourself from the group");
    }

    // Verify member exists
    let member_path = paths.member_toml(member_id);
    if !member_path.exists() {
        anyhow::bail!("member '{}' not found", member_id);
    }
    let member_info = storage::members::read_member(&member_path)?;

    // Load MLS group
    let mls_state_b64 = storage::state::read_mls_state(&paths.mls_state())?;
    let signing_key_bytes = std::fs::read(paths.signing_key_bin())?;
    let signing_key_b64 = b64_encode(&signing_key_bytes, false);
    let group = MlsGroup::from_state(mls_state_b64, signing_key_b64.clone());

    // Find the member's index in the MLS group
    let info = group.group_info()?;
    let member_index = info
        .members
        .iter()
        .find(|m| m.identity == member_info.identity)
        .map(|m| m.index)
        .ok_or_else(|| anyhow::anyhow!("member '{}' not found in MLS group", member_id))?;

    // Load epoch archive
    let export = group.export_epoch_secret()?;
    let mut archive = if paths.epoch_keys().exists() {
        let encrypted = storage::epoch_keys::read_epoch_keys(&paths.epoch_keys())?;
        EpochKeyArchive::decrypt(&encrypted, &export.secret)?
    } else {
        EpochKeyArchive::new_with_secret(export.epoch, export.secret.clone())
    };

    // Remove member
    let result = group.remove_member(member_index)?;

    // Update epoch archive with new epoch secret
    let updated_group = MlsGroup::from_state(result.state_b64.clone(), signing_key_b64);
    let new_export = updated_group.export_epoch_secret()?;
    archive.add(new_export.epoch, new_export.secret.clone());
    let encrypted_archive = archive.encrypt(&new_export.secret)?;

    // Write tracked files first (crash-safe order: tracked before untracked)
    storage::state::write_group_state(&paths.group_state(), &result.state_b64)?;
    storage::epoch::write_epoch(
        &paths.epoch_toml(),
        &storage::epoch::EpochInfo {
            current: result.epoch,
        },
    )?;
    storage::epoch_keys::write_epoch_keys(&paths.epoch_keys(), &encrypted_archive)?;

    // Write commit file
    storage::commits::write_commit(&paths.commit_file(result.epoch), &result.commit_b64)?;

    // Write untracked local state last (recoverable from group_state if crash occurs)
    storage::state::write_mls_state(&paths.mls_state(), &result.state_b64)?;

    // Delete member files
    let _ = std::fs::remove_file(paths.member_toml(member_id));
    let _ = std::fs::remove_file(paths.member_keypackage(member_id));
    let _ = std::fs::remove_file(paths.welcome_file(member_id));

    // Invalidate filter cache
    storage::cache::invalidate_all(&paths)?;

    // Auto-commit MLS metadata changes
    crate::git::git_commit_mlsgit_changes(root, &format!("mlsgit: remove member {}", member_id));

    println!("Removed member '{}' ({})", member_info.name, member_id);
    println!("  New epoch: {}", result.epoch);

    Ok(())
}
