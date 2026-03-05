use sha2::{Digest, Sha256};
use std::time::SystemTime;

use crate::config::{ConfigFile, MlsGitConfig};
use crate::git;
use crate::mls::epoch_archive::EpochKeyArchive;
use crate::mls::group::MlsGroup;
use crate::paths::MlsGitPaths;
use crate::storage;

/// Initialize mlsgit in a git repository.
pub fn init(root: &std::path::Path, name: &str) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);

    // Verify .mlsgit/ doesn't exist
    if paths.mlsgit_dir().exists() {
        anyhow::bail!("mlsgit already initialized in this repository");
    }

    // Create directory structure
    paths.ensure_dirs()?;

    // Generate member ID: SHA256(name + timestamp)[:12] as hex
    let member_id = generate_member_id(name);

    // Generate group ID: "mlsgit-" + SHA256(root_path)[:17]
    let group_id = generate_group_id(root);

    // Create MLS group
    let group = MlsGroup::create(&group_id, name)?;

    // Save signing key (raw bytes from mls-rs)
    let signing_key_bytes = group.signing_key_bytes()?;
    std::fs::write(paths.signing_key_bin(), &signing_key_bytes)?;

    // Export epoch secret
    let export = group.export_epoch_secret()?;
    let epoch = export.epoch;
    let epoch_secret = export.secret;

    // Create epoch key archive
    let archive = EpochKeyArchive::new_with_secret(epoch, epoch_secret.clone());
    let encrypted_archive = archive.encrypt(&epoch_secret)?;

    // Write identity.toml
    storage::identity::write_identity(
        &paths.identity_toml(),
        &storage::identity::IdentityInfo {
            member_id: member_id.clone(),
            name: name.to_string(),
        },
    )?;

    // Write local MLS state
    storage::state::write_mls_state(&paths.mls_state(), &group.state_b64)?;

    // Write config.toml
    let config = MlsGitConfig::default();
    let config_content = toml::to_string_pretty(&ConfigFile {
        mlsgit: config,
    })?;
    std::fs::write(paths.config_toml(), config_content)?;

    // Write epoch.toml
    storage::epoch::write_epoch(
        &paths.epoch_toml(),
        &storage::epoch::EpochInfo { current: epoch },
    )?;

    // Get own public key from MLS group info
    let info = group.group_info()?;
    let own_public_key = info
        .members
        .first()
        .map(|m| m.public_key_b64.clone());

    // Write member TOML
    storage::members::write_member(
        &paths.member_toml(&member_id),
        &storage::members::MemberInfo {
            name: name.to_string(),
            identity: name.to_string(),
            joined_epoch: epoch,
            added_by: "self".to_string(),
            public_key: own_public_key,
        },
    )?;

    // Write committed group state
    storage::state::write_group_state(&paths.group_state(), &group.state_b64)?;

    // Write epoch key archive
    storage::epoch_keys::write_epoch_keys(&paths.epoch_keys(), &encrypted_archive)?;

    // Install clean/smudge filter
    git::install_filter_config(root)?;

    // Install git hooks for automatic seal/verify
    git::install_hooks(root)?;

    // Create root .gitattributes
    std::fs::write(
        paths.root_gitattributes(),
        "* filter=mlsgit diff=mlsgit\n.gitattributes filter= diff=\n.gitignore filter= diff=\n",
    )?;

    // Create .mlsgit/.gitattributes (disable filter for metadata)
    std::fs::write(paths.mlsgit_gitattributes(), "* -filter\n")?;

    // Update .gitignore
    let gitignore_path = paths.gitignore();
    let mut gitignore = if gitignore_path.exists() {
        std::fs::read_to_string(&gitignore_path)?
    } else {
        String::new()
    };
    let entries = [".git/mlsgit/", "*.plain", "*.ct"];
    for entry in &entries {
        if !gitignore.contains(entry) {
            if !gitignore.is_empty() && !gitignore.ends_with('\n') {
                gitignore.push('\n');
            }
            gitignore.push_str(entry);
            gitignore.push('\n');
        }
    }
    std::fs::write(&gitignore_path, gitignore)?;

    println!("Initialized mlsgit for '{}'", name);
    println!("  Member ID: {}", member_id);
    println!("  Group ID:  {}", group_id);
    println!("  Epoch:     {}", epoch);

    Ok(())
}

/// Generate a member ID: SHA256(name + timestamp)[:12] as hex.
pub fn generate_member_id(name: &str) -> String {
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap();
    let input = format!("{}-{}.{}", name, now.as_secs(), now.subsec_nanos());
    let hash = Sha256::digest(input.as_bytes());
    hex_encode(&hash)[..12].to_string()
}

/// Generate a group ID: "mlsgit-" + SHA256(root_path)[:17].
fn generate_group_id(root: &std::path::Path) -> String {
    let hash = Sha256::digest(root.to_string_lossy().as_bytes());
    let hex = hex_encode(&hash);
    format!("mlsgit-{}", &hex[..17])
}

fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}
