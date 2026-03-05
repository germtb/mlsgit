use crate::config::MlsGitConfig;
use crate::crypto::encoding::b64_decode;
use crate::delta::{differ, pipeline};
use crate::mls::epoch_archive::EpochKeyArchive;
use crate::mls::group::MlsGroup;
use crate::paths::MlsGitPaths;
use crate::storage;

/// Loaded filter state — everything needed for clean/smudge operations.
pub struct FilterState {
    pub member_id: String,
    pub epoch_secret: Vec<u8>,
    pub epoch: u64,
    pub archive: EpochKeyArchive,
    pub config: MlsGitConfig,
    pub mls_state_b64: String,
}

/// Load all state needed for filter operations.
/// Returns None if the user hasn't joined (passthrough mode).
pub fn load_state(paths: &MlsGitPaths) -> anyhow::Result<Option<FilterState>> {
    // Check if local MLS state exists
    if !paths.mls_state().exists() {
        return Ok(None);
    }

    // Read identity
    let identity = storage::identity::read_identity(&paths.identity_toml())?;

    // Read signing key (needed for MLS group state loading)
    let signing_key_bytes = std::fs::read(paths.signing_key_bin())?;

    // Load MLS state
    let mls_state_b64 = storage::state::read_mls_state(&paths.mls_state())?;
    let signing_key_b64 = crate::crypto::encoding::b64_encode(&signing_key_bytes, false);
    let group = MlsGroup::from_state(mls_state_b64.clone(), signing_key_b64.clone());
    let local_epoch = group.group_info()?.epoch;

    // Sync from commits if needed (does NOT write mls_state).
    // sync_from_commits may fail (e.g., processing own commits), so catch errors
    // and fall through to recovery.
    let (group, synced_epoch) = match sync_from_commits(paths, group) {
        Ok(g) => {
            let ep = g.group_info()?.epoch;
            (g, ep)
        }
        Err(_) => {
            // Recreate group from mls_state for recovery path
            let g = MlsGroup::from_state(mls_state_b64.clone(), signing_key_b64.clone());
            (g, local_epoch)
        }
    };

    // Recovery: if local epoch is still behind committed epoch, copy group_state → mls_state
    let group = if synced_epoch <= local_epoch && paths.epoch_toml().exists() {
        let committed = storage::epoch::read_epoch(&paths.epoch_toml())?;
        if committed.current > synced_epoch && paths.group_state().exists() {
            let group_state_b64 = storage::state::read_group_state(&paths.group_state())?;
            storage::state::write_mls_state(&paths.mls_state(), &group_state_b64)?;
            MlsGroup::from_state(group_state_b64, signing_key_b64)
        } else {
            group
        }
    } else {
        group
    };

    // Write mls_state if epoch advanced (from sync or recovery)
    let final_epoch = group.group_info()?.epoch;
    if final_epoch > local_epoch {
        storage::state::write_mls_state(&paths.mls_state(), &group.state_b64)?;
    }

    // Export epoch secret
    let export = group.export_epoch_secret()?;
    let epoch_secret = export.secret;
    let epoch = export.epoch;

    // Load epoch key archive
    let archive = if paths.epoch_keys().exists() {
        let encrypted = storage::epoch_keys::read_epoch_keys(&paths.epoch_keys())?;
        EpochKeyArchive::decrypt(&encrypted, &epoch_secret)?
    } else {
        EpochKeyArchive::new_with_secret(epoch, epoch_secret.clone())
    };

    // Load config
    let config = if paths.config_toml().exists() {
        let content = std::fs::read_to_string(paths.config_toml())?;
        let file: crate::config::ConfigFile = toml::from_str(&content)?;
        file.mlsgit
    } else {
        MlsGitConfig::default()
    };

    Ok(Some(FilterState {
        member_id: identity.member_id,
        epoch_secret,
        epoch,
        archive,
        config,
        mls_state_b64: group.state_b64,
    }))
}

/// Sync from commit files with epoch > local epoch.
pub fn sync_from_commits(paths: &MlsGitPaths, mut group: MlsGroup) -> anyhow::Result<MlsGroup> {
    let local_info = group.group_info()?;
    let local_epoch = local_info.epoch;

    let commit_epochs = storage::commits::list_commit_epochs(&paths.commits_dir())?;
    for epoch in commit_epochs {
        if epoch > local_epoch {
            let commit_b64 = storage::commits::read_commit(&paths.commit_file(epoch))?;
            let result = group.process_commit(&commit_b64)?;
            group.update_state(result.state_b64);
        }
    }

    Ok(group)
}

/// Clean filter: plaintext -> ciphertext (called on `git add`).
pub fn clean(
    file_path: &str,
    stdin_data: &[u8],
    paths: &MlsGitPaths,
) -> anyhow::Result<Vec<u8>> {
    let state = match load_state(paths)? {
        Some(s) => s,
        None => return Ok(stdin_data.to_vec()), // passthrough
    };

    let cached_plain = storage::cache::get_plaintext(paths, file_path);
    let cached_ct = storage::cache::get_ciphertext(paths, file_path);

    let ciphertext = match (cached_plain, cached_ct) {
        (Some(old_plain), Some(old_ct)) if old_plain == stdin_data => {
            // Content unchanged, return cached ciphertext
            old_ct
        }
        (Some(old_plain), Some(old_ct)) => {
            // Content changed, compute delta
            let old_text = String::from_utf8_lossy(&old_plain);
            let new_text = String::from_utf8_lossy(stdin_data);
            let delta_count = pipeline::count_deltas(&old_ct);

            if delta_count >= state.config.compaction_threshold {
                // Too many deltas, re-encrypt as base block
                pipeline::encrypt_base_block(
                    stdin_data,
                    &state.epoch_secret,
                    file_path,
                    state.epoch,
                    &state.member_id,
                )?
            } else {
                let delta = differ::compute_delta(&old_text, &new_text);
                pipeline::encrypt_delta(
                    &delta,
                    &state.epoch_secret,
                    file_path,
                    state.epoch,
                    delta_count + 1,
                    &state.member_id,
                    &old_ct,
                )?
            }
        }
        _ => {
            // No cache, encrypt as base block
            pipeline::encrypt_base_block(
                stdin_data,
                &state.epoch_secret,
                file_path,
                state.epoch,
                &state.member_id,
            )?
        }
    };

    // Update cache
    storage::cache::put(paths, file_path, stdin_data, &ciphertext)?;

    Ok(ciphertext.into_bytes())
}

/// Smudge filter: ciphertext -> plaintext (called on `git checkout`).
pub fn smudge(
    file_path: &str,
    stdin_data: &[u8],
    paths: &MlsGitPaths,
) -> anyhow::Result<Vec<u8>> {
    let state = match load_state(paths)? {
        Some(s) => s,
        None => return Ok(stdin_data.to_vec()), // passthrough
    };

    let input_str = String::from_utf8_lossy(stdin_data);

    if !looks_like_ciphertext(&input_str) {
        return Ok(stdin_data.to_vec()); // passthrough
    }

    let archive = state.archive;
    let plaintext = pipeline::decrypt_chain(
        &input_str,
        &|epoch| {
            archive
                .get(epoch)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("no epoch secret for epoch {}", epoch))
        },
        file_path,
    )?;

    let plaintext_bytes = plaintext.as_bytes().to_vec();

    // Update cache
    let ct_str = input_str.to_string();
    storage::cache::put(paths, file_path, &plaintext_bytes, &ct_str)?;

    Ok(plaintext_bytes)
}

/// Check if data looks like mlsgit ciphertext.
/// Tries to decode the first block as URL-safe base64 -> JSON with "epoch", "ct", "iv" keys.
pub fn looks_like_ciphertext(data: &str) -> bool {
    let first_block = data.split(crate::config::DELTA_SEPARATOR).next().unwrap_or("");
    let first_block = first_block.trim();
    if first_block.is_empty() {
        return false;
    }
    // Try to decode as URL-safe base64
    let json_bytes = match b64_decode(first_block, true) {
        Ok(b) => b,
        Err(_) => return false,
    };
    // Try to parse as JSON and check for expected keys
    let value: serde_json::Value = match serde_json::from_slice(&json_bytes) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let obj = match value.as_object() {
        Some(o) => o,
        None => return false,
    };
    obj.contains_key("epoch") && obj.contains_key("ct") && obj.contains_key("iv")
}
