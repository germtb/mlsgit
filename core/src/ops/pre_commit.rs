use std::path::Path;

use crate::delta;
use crate::filter;
use crate::git;
use crate::paths::MlsGitPaths;

/// Pre-commit helper: transparently re-encrypts staged `git mv` / renamed content files under their new path.
pub fn pre_commit(root: &Path) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    if !paths.config_toml().exists() || !paths.identity_toml().exists() {
        return Ok(());
    }

    // Check staged added/copied/renamed files; fast exit if none exist.
    let out = git::git_run(
        root,
        &["diff", "--cached", "--diff-filter=ACR", "--name-only", "-z"],
    )
    .unwrap_or_default();
    let candidates: Vec<&str> = out
        .split('\0')
        .filter(|s| !s.is_empty() && git::is_content_file(s))
        .collect();
    if candidates.is_empty() {
        return Ok(());
    }

    // Identify any staged content file whose ciphertext blob still carries a DIFFERENT embedded path
    // (happens on `git mv old.txt new.txt` because Git reuses the blob OID without calling clean).
    let mut needs_reencrypt = Vec::new();
    for path in candidates {
        if let Ok(blob) = git::show_index_blob(root, path) {
            if let Some(embedded) = delta::peek_path(&blob) {
                if embedded != path {
                    needs_reencrypt.push(path);
                }
            }
        }
    }
    if needs_reencrypt.is_empty() {
        return Ok(());
    }

    let ctx = filter::load_context(&paths)?;
    for path in needs_reencrypt {
        let disk_path = root.join(path);
        if !disk_path.is_file() {
            continue;
        }
        let plaintext = std::fs::read(&disk_path)?;
        let ct = delta::encrypt_full(&plaintext, &ctx.epoch_secret, &ctx.group_id, path, ctx.epoch)?;
        let oid = git::hash_object_write(root, ct.as_bytes())?;
        let mode = git::index_file_mode(root, path)?;
        git::git_run(
            root,
            &["update-index", "--cacheinfo", &format!("{},{},{}", mode, oid, path)],
        )?;
        delta::cache_put(&paths, path, &plaintext, &ct)?;
    }
    Ok(())
}
