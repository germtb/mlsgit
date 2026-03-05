use crate::paths::MlsGitPaths;
use crate::storage;

/// List members of the group.
pub fn ls(root: &std::path::Path) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);

    if !paths.mlsgit_dir().exists() {
        anyhow::bail!("this repository is not initialized with mlsgit");
    }

    // Load current identity for "(you)" marker
    let my_id = if paths.identity_toml().exists() {
        storage::identity::read_identity(&paths.identity_toml())
            .ok()
            .map(|i| i.member_id)
    } else {
        None
    };

    // List members
    let member_ids = storage::members::list_member_ids(&paths.members_dir())?;
    if member_ids.is_empty() {
        println!("No members.");
        return Ok(());
    }

    println!("Members:");
    for id in &member_ids {
        let info = storage::members::read_member(&paths.member_toml(id))?;
        let you_marker = if my_id.as_deref() == Some(id) {
            " (you)"
        } else {
            ""
        };
        println!(
            "  {} - {} (joined epoch {}, added by {}){}",
            id, info.name, info.joined_epoch, info.added_by, you_marker
        );
    }

    // Show pending count
    let pending_ids = storage::pending::list_pending_ids(&paths.pending_dir())?;
    if !pending_ids.is_empty() {
        println!("\n{} pending request(s)", pending_ids.len());
    }

    Ok(())
}
