use crate::crypto::encoding::b64_encode;
use crate::git;
use crate::mls::epoch_archive::EpochKeyArchive;
use crate::mls::group::MlsGroup;
use crate::paths::MlsGitPaths;
use crate::storage;

/// Join an mlsgit-enabled repository.
///
/// Phase 1 (create request): When identity doesn't exist yet.
/// Phase 2 (process welcome): When identity exists but MLS state doesn't.
pub fn join(root: &std::path::Path, name: Option<&str>) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);

    if !paths.mlsgit_dir().exists() {
        anyhow::bail!("this repository is not initialized with mlsgit");
    }

    let has_identity = paths.identity_toml().exists();
    let has_mls_state = paths.mls_state().exists();

    if has_mls_state {
        anyhow::bail!("you are already a member of this group");
    }

    if !has_identity {
        // Phase 1: Create join request
        let name = name.ok_or_else(|| anyhow::anyhow!("--name is required for initial join"))?;
        phase1_create_request(root, &paths, name)?;
    } else {
        // Phase 2: Process welcome
        phase2_process_welcome(root, &paths)?;
    }

    Ok(())
}

/// Phase 1: Generate key package, create join request, create welcome branch.
fn phase1_create_request(
    root: &std::path::Path,
    paths: &MlsGitPaths,
    name: &str,
) -> anyhow::Result<()> {
    // Ensure local and committed dirs exist (empty dirs may not survive clone)
    std::fs::create_dir_all(paths.local_dir())?;
    std::fs::create_dir_all(paths.pending_dir())?;

    // Generate member ID
    let member_id = super::init::generate_member_id(name);

    // Generate key package via mls-rs
    let (key_package_b64, key_state_b64, signing_key_b64) =
        MlsGroup::generate_key_package(name)?;

    // Save signing key locally
    let signing_key_bytes = crate::crypto::encoding::b64_decode(&signing_key_b64, false)?;
    std::fs::write(paths.signing_key_bin(), &signing_key_bytes)?;

    // Save key state locally (needed for Welcome processing)
    storage::state::write_mls_state(&paths.key_state(), &key_state_b64)?;

    // Save identity
    storage::identity::write_identity(
        &paths.identity_toml(),
        &storage::identity::IdentityInfo {
            member_id: member_id.clone(),
            name: name.to_string(),
        },
    )?;

    // Write pending request
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    storage::pending::write_pending(
        &paths.pending_request(&member_id),
        &storage::pending::PendingRequestInfo {
            member_id: member_id.clone(),
            name: name.to_string(),
            keypackage: key_package_b64,
            timestamp,
        },
    )?;

    // Create welcome branch
    let branch_name = format!("welcome/{}", member_id);
    git::git_run(root, &["checkout", "-b", &branch_name])?;

    println!("Join request created for '{}'", name);
    println!("  Member ID: {}", member_id);
    println!("  Branch:    {}", branch_name);
    println!();
    println!("Next steps:");
    println!("  1. git add .mlsgit/pending/{}.request.toml", member_id);
    println!("  2. git commit -m 'join request for {}'", name);
    println!("  3. git push -u origin {}", branch_name);
    println!("  4. Wait for an existing member to approve with: mlsgit welcome {}", member_id);

    Ok(())
}

/// Phase 2: Process welcome message and join the group.
fn phase2_process_welcome(
    root: &std::path::Path,
    paths: &MlsGitPaths,
) -> anyhow::Result<()> {
    let identity = storage::identity::read_identity(&paths.identity_toml())?;
    let member_id = &identity.member_id;

    // Read welcome file
    let welcome_path = paths.welcome_file(member_id);
    if !welcome_path.exists() {
        anyhow::bail!(
            "no welcome file found for {}. Has an existing member run 'mlsgit add {}'?",
            member_id,
            member_id
        );
    }

    let welcome_b64 = storage::welcome::read_welcome(&welcome_path)?;

    // Read key state
    let key_state_b64 = storage::state::read_mls_state(&paths.key_state())?;

    // Join from welcome
    let result = MlsGroup::join_from_welcome(&welcome_b64, &key_state_b64)?;

    // Save signing key from join result
    let signing_key_bytes = crate::crypto::encoding::b64_decode(&result.signing_key_b64, false)?;
    std::fs::write(paths.signing_key_bin(), &signing_key_bytes)?;

    // Export epoch secret and write epoch_keys (tracked) before mls_state (untracked)
    let group = MlsGroup::from_state(result.state_b64, b64_encode(&signing_key_bytes, false));
    let export = group.export_epoch_secret()?;
    let archive = EpochKeyArchive::new_with_secret(export.epoch, export.secret.clone());
    let encrypted_archive = archive.encrypt(&export.secret)?;
    storage::epoch_keys::write_epoch_keys(&paths.epoch_keys(), &encrypted_archive)?;

    // Write untracked local state last (recoverable from group_state if crash occurs)
    storage::state::write_mls_state(&paths.mls_state(), &group.state_b64)?;

    // Delete welcome file
    let _ = std::fs::remove_file(&welcome_path);

    // Delete key state (no longer needed)
    let _ = std::fs::remove_file(paths.key_state());

    // Install filter config and git hooks
    git::install_filter_config(root)?;
    git::install_hooks(root)?;

    // Handle welcome branch workflow
    let current_branch = git::get_current_branch(root)?;
    if current_branch.starts_with("welcome/") {
        let main_branch = git::get_main_branch(root)?;

        // Stage and commit on welcome branch
        git::git_run(root, &["add", "-A"])?;
        let _ = git::git_run(root, &["commit", "-m", "process welcome"]);

        // Switch to main and merge
        git::git_run(root, &["checkout", &main_branch])?;

        // Squash merge to keep welcome file out of main history
        let _ = git::git_run(root, &["merge", "--squash", &current_branch]);
        let _ = git::git_run(root, &["commit", "-m", &format!("member {} joined", member_id)]);

        // Delete welcome branch (local and remote)
        let _ = git::git_run(root, &["branch", "-D", &current_branch]);
        git::git_delete_remote_branch(root, &current_branch);
    }

    // Force re-checkout to decrypt working tree
    let files = git::git_ls_files(root)?;
    for file in &files {
        let file_path = root.join(file);
        if file_path.exists() {
            let _ = std::fs::remove_file(&file_path);
        }
    }
    let _ = git::git_run(root, &["checkout", "--", "."]);

    println!("Successfully joined the group!");
    println!("  Member ID:    {}", member_id);
    println!("  Epoch:        {}", result.epoch);
    println!("  Member count: {}", result.member_count);

    Ok(())
}
