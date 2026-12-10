use std::fs::OpenOptions;
use std::path::Path;
use std::process::Command;

use crate::archive::EpochKeyArchive;
use crate::config::{LocalIdentity, RepoConfig};
use crate::delta;
use crate::git;
use crate::mls;
use crate::ops::sync;
use crate::paths::MlsGitPaths;

/// State needed by clean, smudge, textconv, merge, and commit verification.
pub struct FilterContext {
    pub group_id: Vec<u8>,
    pub epoch: u64,
    pub epoch_secret: Vec<u8>,
    pub archive: EpochKeyArchive,
    pub compaction_threshold: usize,
    /// Set if an incoming commit evicted us (so pre-removal epochs remain restorable via `git reset`).
    pub evicted_at: Option<u64>,
}

/// Load MLS & archive state, auto-applying any newer authenticated commits under a file lock.
pub fn load_context(paths: &MlsGitPaths) -> anyhow::Result<FilterContext> {
    if !paths.mls_sqlite().exists() || !paths.identity_toml().exists() {
        anyhow::bail!("not an active mlsgit member (no local MLS state; run `mlsgit join`)");
    }
    let config = RepoConfig::read(&paths.config_toml())?;
    let group_id = config.group_id_bytes()?;
    let identity = LocalIdentity::read(&paths.identity_toml())?;
    if identity.group_id != config.group_id {
        anyhow::bail!("local identity group_id does not match .mlsgit/config.toml");
    }

    let provider = mls::SqliteProvider::open(&paths.mls_sqlite())?;
    let mut group = mls::load_group(&provider, &group_id)?;
    let mut identity = identity;
    let mut evicted_at = identity.evicted_at_epoch;

    // Silently apply newer authenticated MLS commits unless we already recorded eviction.
    if evicted_at.is_none() && has_newer_commits(paths, group.epoch().as_u64()) {
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(paths.sync_lock())?;
        lock_file.lock()?;
        // Reload identity & group after lock in case a sibling process already synced or recorded eviction.
        identity = LocalIdentity::read(&paths.identity_toml())?;
        evicted_at = identity.evicted_at_epoch;
        group = mls::load_group(&provider, &group_id)?;
        let sync_res = if evicted_at.is_none() {
            (|| -> anyhow::Result<()> {
                sync::apply_commits_from_disk(paths, &provider, &mut group)?;
                if let Ok(main_branch) = git::get_main_branch(&paths.root) {
                    let remote_main = format!("origin/{}", main_branch);
                    if git::git_run(&paths.root, &["rev-parse", "--verify", &remote_main]).is_ok() {
                        sync::apply_commits_from_ref(&paths.root, &provider, &mut group, &remote_main)?;
                    }
                }
                if git::git_run(&paths.root, &["rev-parse", "--verify", "FETCH_HEAD"]).is_ok() {
                    sync::apply_commits_from_ref(&paths.root, &provider, &mut group, "FETCH_HEAD")?;
                }
                Ok(())
            })()
        } else {
            Ok(())
        };

        if let Err(err) = sync_res {
            if let Some(ev) = err.downcast_ref::<mls::EvictedError>() {
                evicted_at = Some(ev.0);
                identity.evicted_at_epoch = Some(ev.0);
                let _ = identity.write(&paths.identity_toml());
            } else {
                lock_file.unlock()?;
                return Err(err);
            }
        }
        lock_file.unlock()?;
    }

    let local_epoch = group.epoch().as_u64();
    let epoch_secret = mls::export_epoch_secret(&provider, &group)?;
    let archive = load_archive_for_epoch(paths, &group_id, local_epoch, &epoch_secret)?;

    Ok(FilterContext {
        group_id,
        epoch: local_epoch,
        epoch_secret,
        archive,
        compaction_threshold: config.compaction_threshold,
        evicted_at,
    })
}

fn has_newer_commits(paths: &MlsGitPaths, local_epoch: u64) -> bool {
    if let Ok(epochs) = paths.list_commit_epochs() {
        if epochs.last().is_some_and(|&e| e > local_epoch) {
            return true;
        }
    }
    if let Ok(main_branch) = git::get_main_branch(&paths.root) {
        let remote_main = format!("origin/{}", main_branch);
        if max_commit_epoch_in_ref(&paths.root, &remote_main).is_some_and(|e| e > local_epoch) {
            return true;
        }
    }
    max_commit_epoch_in_ref(&paths.root, "FETCH_HEAD").is_some_and(|e| e > local_epoch)
}

fn max_commit_epoch_in_ref(root: &Path, rev: &str) -> Option<u64> {
    let out = git::git_run(
        root,
        &["ls-tree", "-r", "-z", "--name-only", rev, "--", ".mlsgit/commits"],
    )
    .ok()?;
    out.split('\0')
        .filter_map(|p| p.rsplit('/').next()?.strip_suffix(".mls")?.parse::<u64>().ok())
        .max()
}

/// Clean filter: plaintext -> SGitChar ciphertext (called by `git add`).
pub fn clean(file_path: &str, plaintext: &[u8], paths: &MlsGitPaths) -> anyhow::Result<Vec<u8>> {
    let ctx = load_context(paths)?;

    let ciphertext = match delta::cache_get(paths, file_path) {
        Some((old_plain, old_ct)) if old_plain == plaintext => old_ct,
        Some((old_plain, old_ct)) => {
            let delta_count = delta::count_deltas(&old_ct);
            match (
                std::str::from_utf8(&old_plain),
                std::str::from_utf8(plaintext),
            ) {
                (Ok(old_text), Ok(new_text)) if delta_count < ctx.compaction_threshold => {
                    delta::encrypt_delta(
                        old_text,
                        new_text,
                        &old_ct,
                        &ctx.epoch_secret,
                        &ctx.group_id,
                        file_path,
                        ctx.epoch,
                        (delta_count + 1) as u64,
                    )?
                }
                _ => delta::encrypt_full(
                    plaintext,
                    &ctx.epoch_secret,
                    &ctx.group_id,
                    file_path,
                    ctx.epoch,
                )?,
            }
        }
        None => {
            // Cache miss (e.g. after epoch change): compare against index blob so unchanged files stay clean.
            if let Ok(index_ct) = git::show_index_blob(&paths.root, file_path) {
                if let Ok(index_plain) = decrypt_with_ctx(&ctx, file_path, &index_ct) {
                    if index_plain == plaintext {
                        if let Ok(ct_str) = std::str::from_utf8(&index_ct) {
                            let _ = delta::cache_put(paths, file_path, plaintext, ct_str);
                        }
                        return Ok(index_ct);
                    }
                }
            }
            delta::encrypt_full(
                plaintext,
                &ctx.epoch_secret,
                &ctx.group_id,
                file_path,
                ctx.epoch,
            )?
        }
    };

    delta::cache_put(paths, file_path, plaintext, &ciphertext)?;
    Ok(ciphertext.into_bytes())
}

/// Smudge filter: SGitChar ciphertext -> plaintext (called by `git checkout`). Fail-closed.
pub fn smudge(file_path: &str, ciphertext: &[u8], paths: &MlsGitPaths) -> anyhow::Result<Vec<u8>> {
    // Allow non-members (e.g. initial clone before `mlsgit join`) to check out raw ciphertext.
    if !paths.mls_sqlite().exists() || !paths.identity_toml().exists() {
        return Ok(ciphertext.to_vec());
    }
    let identity = LocalIdentity::read(&paths.identity_toml())?;
    if identity.group_id.is_empty() {
        return Ok(ciphertext.to_vec());
    }

    let ctx = load_context(paths)?;
    let plaintext = decrypt_with_ctx(&ctx, file_path, ciphertext)?;
    let ct_str = std::str::from_utf8(ciphertext)?;
    delta::cache_put(paths, file_path, &plaintext, ct_str)?;
    Ok(plaintext)
}

/// Read-only `git diff` / `git show` textconv driver: decrypt ciphertext blobs, pass worktree plaintext.
pub fn textconv(file_on_disk: &Path, paths: &MlsGitPaths) -> anyhow::Result<Vec<u8>> {
    let raw = std::fs::read(file_on_disk)?;
    let Some(embedded_path) = delta::peek_path(&raw) else {
        // Working-tree file is already decrypted plaintext.
        return Ok(raw);
    };
    let ctx = load_context(paths)?;
    decrypt_with_ctx(&ctx, &embedded_path, &raw)
}

/// Verify a blob is authentic mlsgit ciphertext bound to `file_path` (blocks plaintext leaks).
pub fn validate_ciphertext(ctx: &FilterContext, file_path: &str, blob: &[u8]) -> anyhow::Result<()> {
    decrypt_with_ctx(ctx, file_path, blob)?;
    Ok(())
}

/// Custom 3-way merge driver (`%O %A %B %P`). Returns true on clean merge, false on conflict.
pub fn merge_driver(
    base_path: &Path,
    ours_path: &Path,
    theirs_path: &Path,
    repo_file_path: &str,
    paths: &MlsGitPaths,
) -> anyhow::Result<bool> {
    let ctx = load_context(paths)?;

    let base_pt = decrypt_or_empty(&ctx, repo_file_path, &std::fs::read(base_path)?)?;
    let ours_pt = decrypt_or_empty(&ctx, repo_file_path, &std::fs::read(ours_path)?)?;
    let theirs_pt = decrypt_or_empty(&ctx, repo_file_path, &std::fs::read(theirs_path)?)?;

    // Binary files cannot be 3-way text-merged; report conflict with ours encrypted for smudge.
    if std::str::from_utf8(&base_pt).is_err()
        || std::str::from_utf8(&ours_pt).is_err()
        || std::str::from_utf8(&theirs_pt).is_err()
    {
        let ct = delta::encrypt_full(
            &ours_pt,
            &ctx.epoch_secret,
            &ctx.group_id,
            repo_file_path,
            ctx.epoch,
        )?;
        std::fs::write(ours_path, ct.as_bytes())?;
        return Ok(false);
    }

    let tmp_base = base_path.with_extension("mlsgit-base");
    let tmp_ours = ours_path.with_extension("mlsgit-ours");
    let tmp_theirs = theirs_path.with_extension("mlsgit-theirs");
    std::fs::write(&tmp_base, &base_pt)?;
    std::fs::write(&tmp_ours, &ours_pt)?;
    std::fs::write(&tmp_theirs, &theirs_pt)?;

    let output = Command::new("git")
        .args(["merge-file", "-p"])
        .arg(&tmp_ours)
        .arg(&tmp_base)
        .arg(&tmp_theirs)
        .output()?;

    let _ = std::fs::remove_file(&tmp_base);
    let _ = std::fs::remove_file(&tmp_ours);
    let _ = std::fs::remove_file(&tmp_theirs);

    if output.status.success() {
        let ct = delta::encrypt_full(
            &output.stdout,
            &ctx.epoch_secret,
            &ctx.group_id,
            repo_file_path,
            ctx.epoch,
        )?;
        delta::cache_put(paths, repo_file_path, &output.stdout, &ct)?;
        std::fs::write(ours_path, ct.as_bytes())?;
        Ok(true)
    } else if output.status.code().is_some_and(|c| c > 0 && c < 128) {
        // Encrypt conflict markers so fail-closed smudge decrypts them into the worktree.
        let ct = delta::encrypt_full(
            &output.stdout,
            &ctx.epoch_secret,
            &ctx.group_id,
            repo_file_path,
            ctx.epoch,
        )?;
        std::fs::write(ours_path, ct.as_bytes())?;
        Ok(false)
    } else {
        anyhow::bail!(
            "git merge-file failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

fn load_archive_for_epoch(
    paths: &MlsGitPaths,
    group_id: &[u8],
    local_epoch: u64,
    epoch_secret: &[u8],
) -> anyhow::Result<EpochKeyArchive> {
    if let Ok(disk_data) = std::fs::read(paths.epoch_keys()) {
        if EpochKeyArchive::header_epoch(&disk_data).ok() == Some(local_epoch) {
            return EpochKeyArchive::decrypt(&disk_data, group_id, local_epoch, epoch_secret);
        }
    }
    // Check refs (handles mid-`git pull` and historical checkouts).
    let mut candidate_refs = Vec::new();
    if let Ok(main_branch) = git::get_main_branch(&paths.root) {
        candidate_refs.push(format!("origin/{}", main_branch));
        candidate_refs.push(main_branch);
    }
    candidate_refs.push("FETCH_HEAD".to_string());

    for rev in &candidate_refs {
        if let Ok(data) = git::show_rev_blob(&paths.root, rev, ".mlsgit/epoch_keys.enc") {
            if EpochKeyArchive::header_epoch(&data).ok() == Some(local_epoch) {
                return EpochKeyArchive::decrypt(&data, group_id, local_epoch, epoch_secret);
            }
        }
    }

    anyhow::bail!(
        "no epoch_keys.enc found matching local MLS epoch {} (run `mlsgit sync`)",
        local_epoch
    )
}

fn decrypt_with_ctx(
    ctx: &FilterContext,
    file_path: &str,
    ciphertext: &[u8],
) -> anyhow::Result<Vec<u8>> {
    delta::decrypt_chain(
        ciphertext,
        &|epoch| {
            if let Some(secret) = ctx.archive.get(epoch) {
                return Ok(secret.to_vec());
            }
            if let Some(evicted_ep) = ctx.evicted_at {
                if epoch >= evicted_ep {
                    return Err(mls::EvictedError(evicted_ep).into());
                }
            }
            anyhow::bail!("missing epoch {} secret in epoch_keys.enc", epoch)
        },
        &ctx.group_id,
        file_path,
    )
}

fn decrypt_or_empty(
    ctx: &FilterContext,
    file_path: &str,
    bytes: &[u8],
) -> anyhow::Result<Vec<u8>> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    decrypt_with_ctx(ctx, file_path, bytes)
}
