use crate::crypto::encoding::b64_encode;
use crate::git;
use crate::mls::epoch_archive::EpochKeyArchive;
use crate::mls::group::MlsGroup;
use crate::paths::MlsGitPaths;
use crate::storage;

/// Welcome a member into the group by processing their pending request.
pub fn welcome(root: &std::path::Path, member_id: &str) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);

    // Load identity
    let identity = storage::identity::read_identity(&paths.identity_toml())?;

    // Find pending request (local first, then remote welcome branch)
    let (request, from_branch) = find_pending_request(root, &paths, member_id)?;

    // Load MLS group
    let mls_state_b64 = storage::state::read_mls_state(&paths.mls_state())?;
    let signing_key_bytes = std::fs::read(paths.signing_key_bin())?;
    let signing_key_b64 = b64_encode(&signing_key_bytes, false);
    let group = MlsGroup::from_state(mls_state_b64, signing_key_b64.clone());

    // Load epoch archive
    let export = group.export_epoch_secret()?;
    let mut archive = if paths.epoch_keys().exists() {
        let encrypted = storage::epoch_keys::read_epoch_keys(&paths.epoch_keys())?;
        EpochKeyArchive::decrypt(&encrypted, &export.secret)?
    } else {
        EpochKeyArchive::new_with_secret(export.epoch, export.secret.clone())
    };

    // Add member
    let result = group.add_member(&request.keypackage)?;

    // Get new member's public key from updated group info
    let updated_group = crate::mls::group::MlsGroup::from_state(
        result.state_b64.clone(),
        signing_key_b64.clone(),
    );
    let updated_info = updated_group.group_info()?;
    let new_member_public_key = updated_info
        .members
        .iter()
        .find(|m| m.identity == request.name)
        .map(|m| m.public_key_b64.clone());

    // Write member TOML
    storage::members::write_member(
        &paths.member_toml(member_id),
        &storage::members::MemberInfo {
            name: request.name.clone(),
            identity: request.name.clone(),
            joined_epoch: result.epoch,
            added_by: identity.member_id.clone(),
            public_key: new_member_public_key,
        },
    )?;

    // Delete local pending request if it was local
    let pending_path = paths.pending_request(member_id);
    if pending_path.exists() {
        let _ = std::fs::remove_file(&pending_path);
    }

    // Save updated group state and archive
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

    // Invalidate filter cache
    storage::cache::invalidate_all(&paths)?;

    // Write welcome to welcome branch if request came from there
    if let Some(branch) = from_branch {
        commit_welcome_to_branch(root, member_id, &result.welcome_b64, &branch)?;
    } else {
        // Write welcome file directly
        storage::welcome::write_welcome(
            &paths.welcome_file(member_id),
            &result.welcome_b64,
        )?;
    }

    // Auto-commit MLS metadata changes
    git::git_commit_mlsgit_changes(root, &format!("mlsgit: welcome member {}", member_id));

    println!("Welcomed member '{}' ({})", request.name, member_id);
    println!("  New epoch: {}", result.epoch);

    Ok(())
}

/// Find a pending request, checking locally first, then remote welcome branches.
fn find_pending_request(
    root: &std::path::Path,
    paths: &MlsGitPaths,
    member_id: &str,
) -> anyhow::Result<(storage::pending::PendingRequestInfo, Option<String>)> {
    // Try local first
    let local_path = paths.pending_request(member_id);
    if local_path.exists() {
        let request = storage::pending::read_pending(&local_path)?;
        return Ok((request, None));
    }

    // Try remote welcome branch
    let branch = format!("welcome/{}", member_id);

    // Fetch welcome branches
    let _ = git::git_run(root, &["fetch", "origin", &format!("refs/heads/{}:refs/remotes/origin/{}", branch, branch)]);

    // Try to read the pending request from the branch
    let spec = format!("origin/{}:.mlsgit/pending/{}.request.toml", branch, member_id);
    let content = git::git_run(root, &["show", &spec])
        .map_err(|_| anyhow::anyhow!("no pending request found for member '{}'", member_id))?;

    let file: toml::Value = toml::from_str(&content)?;
    let request_table = file
        .get("request")
        .ok_or_else(|| anyhow::anyhow!("invalid request TOML"))?;

    let request = storage::pending::PendingRequestInfo {
        member_id: request_table
            .get("member_id")
            .and_then(|v| v.as_str())
            .unwrap_or(member_id)
            .to_string(),
        name: request_table
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("missing name in request"))?
            .to_string(),
        keypackage: request_table
            .get("keypackage")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("missing keypackage in request"))?
            .to_string(),
        timestamp: request_table
            .get("timestamp")
            .and_then(|v| v.as_integer())
            .unwrap_or(0) as u64,
    };

    Ok((request, Some(branch)))
}

/// Commit the welcome file to the welcome branch using a git worktree.
fn commit_welcome_to_branch(
    root: &std::path::Path,
    member_id: &str,
    welcome_b64: &str,
    branch: &str,
) -> anyhow::Result<()> {
    // Create a temporary worktree
    let worktree_path = root.join(".git").join("mlsgit-worktree-tmp");
    let _ = std::fs::remove_dir_all(&worktree_path);

    // Try to add worktree for the branch
    let remote_branch = format!("origin/{}", branch);
    let worktree_result = git::git_run(
        root,
        &["worktree", "add", &worktree_path.to_string_lossy(), &remote_branch],
    );

    if worktree_result.is_err() {
        // Branch might be local only
        let _ = git::git_run(
            root,
            &["worktree", "add", &worktree_path.to_string_lossy(), branch],
        );
    }

    // Write welcome file in worktree
    let wt_paths = MlsGitPaths::new(&worktree_path);
    std::fs::create_dir_all(wt_paths.welcome_dir())?;
    storage::welcome::write_welcome(&wt_paths.welcome_file(member_id), welcome_b64)?;

    // Commit in worktree
    git::git_run(
        &worktree_path,
        &["add", &format!(".mlsgit/group/welcome/{}.welcome.b64", member_id)],
    )?;
    git::git_run(
        &worktree_path,
        &["commit", "-m", &format!("welcome for {}", member_id)],
    )?;

    // Push
    let _ = git::git_run(&worktree_path, &["push", "origin", branch]);

    // Clean up worktree
    let _ = git::git_run(root, &["worktree", "remove", &worktree_path.to_string_lossy(), "--force"]);
    let _ = std::fs::remove_dir_all(&worktree_path);

    Ok(())
}
