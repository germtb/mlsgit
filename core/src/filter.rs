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

    let storage_key = crate::keychain::resolve_storage_key(paths, &identity)?;
    let provider = mls::SqliteProvider::open(&paths.mls_sqlite(), &storage_key)?;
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
    clean_with_ctx(&ctx, file_path, plaintext, paths)
}

fn clean_with_ctx(
    ctx: &FilterContext,
    file_path: &str,
    plaintext: &[u8],
    paths: &MlsGitPaths,
) -> anyhow::Result<Vec<u8>> {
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
                if let Ok(index_plain) = decrypt_with_ctx(ctx, file_path, &index_ct) {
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
    if is_unjoined_clone(paths)? {
        return Ok(ciphertext.to_vec());
    }
    let ctx = load_context(paths)?;
    smudge_with_ctx(&ctx, file_path, ciphertext, paths)
}

fn is_unjoined_clone(paths: &MlsGitPaths) -> anyhow::Result<bool> {
    if !paths.mls_sqlite().exists() || !paths.identity_toml().exists() {
        return Ok(true);
    }
    let identity = LocalIdentity::read(&paths.identity_toml())?;
    Ok(identity.group_id.is_empty())
}

fn smudge_with_ctx(
    ctx: &FilterContext,
    file_path: &str,
    ciphertext: &[u8],
    paths: &MlsGitPaths,
) -> anyhow::Result<Vec<u8>> {
    let plaintext = decrypt_with_ctx(ctx, file_path, ciphertext)?;
    let ct_str = std::str::from_utf8(ciphertext)?;
    delta::cache_put(paths, file_path, &plaintext, ct_str)?;
    Ok(plaintext)
}

/// Git long-running filter process protocol v2 (`filter.mlsgit.process`).
/// Keeps MLS SQLite + EpochKeyArchive loaded in memory across all files in a Git invocation.
pub fn run_process(
    paths: &MlsGitPaths,
    reader: &mut impl std::io::Read,
    writer: &mut impl std::io::Write,
) -> anyhow::Result<()> {
    // 1. Handshake: expect git-filter-client + version=2 + flush.
    let mut saw_client = false;
    let mut saw_v2 = false;
    while let Some(pkt) = read_pkt_line(reader)? {
        if pkt == b"git-filter-client\n" {
            saw_client = true;
        } else if pkt == b"version=2\n" {
            saw_v2 = true;
        }
    }
    if !saw_client || !saw_v2 {
        anyhow::bail!("unexpected git filter process handshake");
    }
    write_pkt_line(writer, b"git-filter-server\n")?;
    write_pkt_line(writer, b"version=2\n")?;
    write_flush(writer)?;
    writer.flush()?;

    // 2. Capabilities negotiation.
    let mut caps = Vec::new();
    while let Some(pkt) = read_pkt_line(reader)? {
        if pkt == b"capability=clean\n" || pkt == b"capability=smudge\n" {
            caps.push(pkt);
        }
    }
    for cap in &caps {
        write_pkt_line(writer, cap)?;
    }
    write_flush(writer)?;
    writer.flush()?;

    // 3. Process file requests in a loop with cached FilterContext.
    let mut cached_ctx: Option<FilterContext> = None;
    loop {
        let headers = match read_header_lines(reader)? {
            Some(h) => h,
            None => break, // EOF
        };
        let mut command = String::new();
        let mut pathname = String::new();
        for line in headers {
            let trimmed = line.trim_end_matches('\n');
            if let Some(val) = trimmed.strip_prefix("command=") {
                command = val.to_string();
            } else if let Some(val) = trimmed.strip_prefix("pathname=") {
                pathname = val.to_string();
            }
        }

        // Read all content pkt-lines until flush.
        let mut content = Vec::new();
        while let Some(chunk) = read_pkt_line(reader)? {
            content.extend_from_slice(&chunk);
        }

        let res = (|| -> anyhow::Result<Vec<u8>> {
            if command == "smudge" && is_unjoined_clone(paths)? {
                return Ok(content.clone());
            }
            if cached_ctx.is_none() {
                cached_ctx = Some(load_context(paths)?);
            }
            let ctx = cached_ctx.as_ref().unwrap();
            match command.as_str() {
                "clean" => clean_with_ctx(ctx, &pathname, &content, paths),
                "smudge" => smudge_with_ctx(ctx, &pathname, &content, paths),
                other => anyhow::bail!("unsupported filter command '{}'", other),
            }
        })();

        match res {
            Ok(out) => {
                write_pkt_line(writer, b"status=success\n")?;
                write_flush(writer)?;
                for chunk in out.chunks(65516) {
                    write_pkt_line(writer, chunk)?;
                }
                write_flush(writer)?;
                write_flush(writer)?; // empty trailing status list keeps "success"
                writer.flush()?;
            }
            Err(e) => {
                eprintln!("Error: {}", e);
                write_pkt_line(writer, b"status=error\n")?;
                write_flush(writer)?;
                writer.flush()?;
            }
        }
    }
    Ok(())
}

/// Encode one pkt-line frame into a byte vector (pure helper for Kani + `write_pkt_line`).
pub(crate) fn encode_pkt_line(payload: &[u8]) -> Result<Vec<u8>, &'static str> {
    let total = payload.len().checked_add(4).ok_or("pkt-line length overflow")?;
    if total > 65520 {
        return Err("pkt-line payload exceeds 65516 bytes");
    }
    let hex_digits = b"0123456789abcdef";
    let mut out = Vec::with_capacity(total);
    out.push(hex_digits[(total >> 12) & 0xf]);
    out.push(hex_digits[(total >> 8) & 0xf]);
    out.push(hex_digits[(total >> 4) & 0xf]);
    out.push(hex_digits[total & 0xf]);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decode one pkt-line frame from a byte slice, returning `(Option<payload>, remaining)`.
#[cfg(kani)]
pub(crate) fn decode_pkt_line(input: &[u8]) -> Result<(Option<&[u8]>, &[u8]), &'static str> {
    if input.len() < 4 {
        return Err("truncated pkt-line header");
    }
    let mut len: usize = 0;
    for &b in &input[..4] {
        let nib = match b {
            b'0'..=b'9' => (b - b'0') as usize,
            b'a'..=b'f' => (b - b'a' + 10) as usize,
            b'A'..=b'F' => (b - b'A' + 10) as usize,
            _ => return Err("invalid hex in pkt-line length"),
        };
        len = (len << 4) | nib;
    }
    if len == 0 {
        return Ok((None, &input[4..]));
    }
    if len < 4 || len > input.len() {
        return Err("invalid or truncated pkt-line payload");
    }
    Ok((Some(&input[4..len]), &input[len..]))
}

/// Read one pkt-line; returns Ok(None) on flush (`0000`).
pub(crate) fn read_pkt_line(reader: &mut impl std::io::Read) -> anyhow::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let len = usize::from_str_radix(std::str::from_utf8(&len_buf)?, 16)?;
    if len == 0 {
        return Ok(None);
    }
    if len < 4 {
        anyhow::bail!("invalid pkt-line length: {}", len);
    }
    let mut data = vec![0u8; len - 4];
    reader.read_exact(&mut data)?;
    Ok(Some(data))
}

/// Read header lines until flush, returning Ok(None) cleanly on EOF before first packet.
fn read_header_lines(reader: &mut impl std::io::Read) -> anyhow::Result<Option<Vec<String>>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let mut lines = Vec::new();
    let len = usize::from_str_radix(std::str::from_utf8(&len_buf)?, 16)?;
    if len == 0 {
        return Ok(Some(lines));
    }
    if len < 4 {
        anyhow::bail!("invalid pkt-line length: {}", len);
    }
    let mut first = vec![0u8; len - 4];
    reader.read_exact(&mut first)?;
    lines.push(String::from_utf8(first)?);
    while let Some(pkt) = read_pkt_line(reader)? {
        lines.push(String::from_utf8(pkt)?);
    }
    Ok(Some(lines))
}

pub(crate) fn write_pkt_line(writer: &mut impl std::io::Write, payload: &[u8]) -> anyhow::Result<()> {
    let encoded = encode_pkt_line(payload).map_err(|e| anyhow::anyhow!(e))?;
    writer.write_all(&encoded)?;
    Ok(())
}

fn write_flush(writer: &mut impl std::io::Write) -> anyhow::Result<()> {
    writer.write_all(b"0000")?;
    Ok(())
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
