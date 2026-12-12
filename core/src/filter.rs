use std::fs::OpenOptions;
use std::path::Path;
use std::process::Command;

use crate::archive::EpochKeyArchive;
use crate::config::{LocalIdentity, RepoConfig};
use crate::delta;
use crate::git;
use crate::mls;
use crate::ops::session;
use crate::paths::MlsGitPaths;

/// State needed by clean, smudge, textconv, merge, and commit verification.
pub struct FilterContext {
    pub group_id: Vec<u8>,
    pub epoch: u64,
    pub epoch_secret: Vec<u8>,
    pub archive: EpochKeyArchive,
    pub compaction_threshold: usize,
    pub evicted_at: Option<u64>,
    pub config: RepoConfig,
}

// --- Local per-checkout diff cache (<git_dir>/mlsgit/cache/) ---

pub fn cache_get(paths: &MlsGitPaths, file_path: &str) -> Option<(Vec<u8>, String)> {
    let plain = std::fs::read(paths.cache_plain(file_path)).ok()?;
    let ct = std::fs::read_to_string(paths.cache_ct(file_path)).ok()?;
    Some((plain, ct))
}

pub fn cache_put(
    paths: &MlsGitPaths,
    file_path: &str,
    plaintext: &[u8],
    ciphertext: &str,
) -> anyhow::Result<()> {
    let p_plain = paths.cache_plain(file_path);
    if let Some(parent) = p_plain.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(p_plain, plaintext)?;
    std::fs::write(paths.cache_ct(file_path), ciphertext)?;
    Ok(())
}

pub fn cache_invalidate_all(paths: &MlsGitPaths) -> anyhow::Result<()> {
    let dir = paths.cache_dir();
    if dir.exists() {
        std::fs::remove_dir_all(&dir)?;
    }
    std::fs::create_dir_all(&dir)?;
    Ok(())
}

/// Load MLS & archive state, auto-applying any newer authenticated commits under a file lock.
pub fn load_context(paths: &MlsGitPaths) -> anyhow::Result<FilterContext> {
    if !paths.mls_sqlite().exists() || !paths.identity_toml().exists() {
        anyhow::bail!("not an active mlsgit member (no local MLS state; run `mlsgit join`)");
    }
    let config = RepoConfig::read(&paths.config_toml())?;
    let group_id = config.group_id_bytes()?;
    let mut identity = LocalIdentity::read(&paths.identity_toml())?;
    if identity.group_id != config.group_id {
        anyhow::bail!("local identity group_id does not match .mlsgit/config.toml");
    }

    let storage_key = crate::keychain::resolve_storage_key(&identity)?;
    let provider = mls::SqliteProvider::open(&paths.mls_sqlite(), &storage_key)?;
    let mut group = mls::load_group(&provider, &group_id)?;
    let mut evicted_at = identity.evicted_at_epoch;

    if evicted_at.is_none() && has_newer_commits(paths, group.epoch().as_u64()) {
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(paths.sync_lock())?;
        lock_file.lock()?;
        identity = LocalIdentity::read(&paths.identity_toml())?;
        evicted_at = identity.evicted_at_epoch;
        group = mls::load_group(&provider, &group_id)?;

        // Snapshot mls.sqlite before applying remote MLS commits so a tampered archive or
        // server-injected split-brain commit can never permanently brick local MLS state.
        let sync_bak = paths.state_dir().join("mls.sqlite.sync.bak");
        std::fs::copy(paths.mls_sqlite(), &sync_bak)?;

        let sync_res = if evicted_at.is_none() {
            (|| -> anyhow::Result<()> {
                session::apply_commits_from_disk(paths, &provider, &mut group)?;
                if let Ok(main_branch) = git::get_main_branch(&paths.root) {
                    for rev in [format!("origin/{}", main_branch), main_branch] {
                        if git::git_run(&paths.root, &["rev-parse", "--verify", &rev]).is_ok() {
                            session::apply_commits_from_ref(&paths.root, &provider, &mut group, &rev)?;
                        }
                    }
                }
                if git::git_run(&paths.root, &["rev-parse", "--verify", "FETCH_HEAD"]).is_ok() {
                    session::apply_commits_from_ref(&paths.root, &provider, &mut group, "FETCH_HEAD")?;
                }
                let ep = group.epoch().as_u64();
                let sec = mls::export_epoch_secret(&provider, &group)?;
                let arch = load_archive_for_epoch(paths, &group_id, ep, &sec)?;
                crate::ops::verify_and_pin_archive_continuity(
                    &mut identity,
                    &paths.identity_toml(),
                    &group,
                    &arch,
                )?;
                Ok(())
            })()
        } else {
            Ok(())
        };

        if let Err(err) = sync_res {
            if let Some(ev) = err.downcast_ref::<mls::EvictedError>() {
                let _ = std::fs::remove_file(&sync_bak);
                evicted_at = Some(ev.0);
                identity.evicted_at_epoch = Some(ev.0);
                let _ = identity.write(&paths.identity_toml());
            } else {
                let _ = std::fs::copy(&sync_bak, paths.mls_sqlite());
                let _ = std::fs::remove_file(&sync_bak);
                lock_file.unlock()?;
                return Err(err);
            }
        } else {
            let _ = std::fs::remove_file(&sync_bak);
        }
        lock_file.unlock()?;
    }

    let local_epoch = group.epoch().as_u64();
    let epoch_secret = mls::export_epoch_secret(&provider, &group)?;
    let archive = load_archive_for_epoch(paths, &group_id, local_epoch, &epoch_secret)?;
    if evicted_at.is_none() {
        crate::ops::verify_and_pin_archive_continuity(
            &mut identity,
            &paths.identity_toml(),
            &group,
            &archive,
        )?;
    }

    Ok(FilterContext {
        group_id,
        epoch: local_epoch,
        epoch_secret,
        archive,
        compaction_threshold: config.compaction_threshold,
        evicted_at,
        config,
    })
}

/// Highest MLS commit epoch visible across working tree, `origin/<main>`, `<main>`, and `FETCH_HEAD`.
pub(crate) fn latest_repo_epoch(paths: &MlsGitPaths) -> u64 {
    let mut best = paths
        .list_commit_epochs()
        .ok()
        .and_then(|v| v.last().copied())
        .unwrap_or(0);
    if let Ok(main_branch) = git::get_main_branch(&paths.root) {
        for rev in [format!("origin/{}", main_branch), main_branch] {
            if let Some(e) = max_commit_epoch_in_ref(&paths.root, &rev) {
                best = best.max(e);
            }
        }
    }
    if let Some(e) = max_commit_epoch_in_ref(&paths.root, "FETCH_HEAD") {
        best = best.max(e);
    }
    best
}

fn has_newer_commits(paths: &MlsGitPaths, local_epoch: u64) -> bool {
    latest_repo_epoch(paths) > local_epoch
}

fn max_commit_epoch_in_ref(root: &Path, rev: &str) -> Option<u64> {
    let out = git::git_run(root, &["ls-tree", "-r", "-z", "--name-only", rev, "--", ".mlsgit/commits"]).ok()?;
    out.split('\0')
        .filter_map(|p| p.rsplit('/').next()?.strip_suffix(".mls")?.parse::<u64>().ok())
        .max()
}

pub fn clean(file_path: &str, plaintext: &[u8], paths: &MlsGitPaths) -> anyhow::Result<Vec<u8>> {
    clean_with_ctx(&load_context(paths)?, file_path, plaintext, paths)
}

fn encrypt_next(
    ctx: &FilterContext,
    file_path: &str,
    old_plain: &[u8],
    old_ct: &str,
    plaintext: &[u8],
) -> anyhow::Result<String> {
    let delta_count = delta::count_deltas(old_ct);
    match (std::str::from_utf8(old_plain), std::str::from_utf8(plaintext)) {
        (Ok(old_text), Ok(new_text)) if delta_count < ctx.compaction_threshold => {
            delta::encrypt_delta(
                old_text,
                new_text,
                old_ct,
                &ctx.epoch_secret,
                &ctx.group_id,
                file_path,
                ctx.epoch,
                (delta_count + 1) as u64,
            )
        }
        _ => delta::encrypt_full(plaintext, &ctx.epoch_secret, &ctx.group_id, file_path, ctx.epoch),
    }
}

fn clean_with_ctx(
    ctx: &FilterContext,
    file_path: &str,
    plaintext: &[u8],
    paths: &MlsGitPaths,
) -> anyhow::Result<Vec<u8>> {
    if ctx.config.is_plaintext_allowed(file_path) {
        return Ok(plaintext.to_vec());
    }
    let cached = cache_get(paths, file_path);

    // Check the current index blob first so racy-git stat ties and branch switches return
    // the exact existing ciphertext verbatim (avoiding phantom `M <file>` in `git status`)
    // while keeping randomized-nonce IND-CPA encryption.
    if let Ok(index_ct) = git::show_index_blob(&paths.root, file_path) {
        if let Some((ref old_plain, ref old_ct)) = cached {
            if old_plain == plaintext && old_ct.as_bytes() == index_ct.as_slice() {
                return Ok(index_ct);
            }
        }
        if let Ok(index_plain) = decrypt_with_ctx(ctx, file_path, &index_ct) {
            if index_plain == plaintext {
                if let Ok(ct_str) = std::str::from_utf8(&index_ct) {
                    let _ = cache_put(paths, file_path, plaintext, ct_str);
                }
                return Ok(index_ct);
            }
            if let Ok(old_ct_str) = std::str::from_utf8(&index_ct) {
                let ciphertext = encrypt_next(ctx, file_path, &index_plain, old_ct_str, plaintext)?;
                cache_put(paths, file_path, plaintext, &ciphertext)?;
                return Ok(ciphertext.into_bytes());
            }
        }
    }

    let ciphertext = match cached {
        Some((old_plain, old_ct)) if old_plain == plaintext => old_ct,
        Some((old_plain, old_ct)) => encrypt_next(ctx, file_path, &old_plain, &old_ct, plaintext)?,
        None => delta::encrypt_full(plaintext, &ctx.epoch_secret, &ctx.group_id, file_path, ctx.epoch)?,
    };
    cache_put(paths, file_path, plaintext, &ciphertext)?;
    Ok(ciphertext.into_bytes())
}

pub fn smudge(file_path: &str, ciphertext: &[u8], paths: &MlsGitPaths) -> anyhow::Result<Vec<u8>> {
    if is_unjoined_clone(paths)? {
        return Ok(ciphertext.to_vec());
    }
    smudge_with_ctx(&load_context(paths)?, file_path, ciphertext, paths)
}

fn is_unjoined_clone(paths: &MlsGitPaths) -> anyhow::Result<bool> {
    if !paths.mls_sqlite().exists() || !paths.identity_toml().exists() {
        return Ok(true);
    }
    Ok(LocalIdentity::read(&paths.identity_toml())?.group_id.is_empty())
}

fn smudge_with_ctx(
    ctx: &FilterContext,
    file_path: &str,
    ciphertext: &[u8],
    paths: &MlsGitPaths,
) -> anyhow::Result<Vec<u8>> {
    if ctx.config.is_plaintext_allowed(file_path) {
        return Ok(ciphertext.to_vec());
    }
    let plaintext = match decrypt_with_ctx(ctx, file_path, ciphertext) {
        Ok(pt) => pt,
        Err(err) if err.to_string().contains("ciphertext path mismatch") => {
            // Allow `git mv old new` followed by `git diff`/`git stash` before commit ONLY if
            // the local staged index explicitly records a pending rename `old -> file_path`.
            if let Some(old_path) = delta::peek_path(ciphertext) {
                if has_staged_rename(&paths.root, &old_path, file_path) {
                    return decrypt_with_ctx(ctx, &old_path, ciphertext);
                }
            }
            return Err(err);
        }
        Err(err) => return Err(err),
    };
    cache_put(paths, file_path, &plaintext, std::str::from_utf8(ciphertext)?)?;
    Ok(plaintext)
}

/// True iff the local staged index currently contains a pending rename `old_path -> new_path`.
fn has_staged_rename(root: &Path, old_path: &str, new_path: &str) -> bool {
    let Ok(out) = git::git_run(
        root,
        &["diff", "--cached", "--diff-filter=R", "--name-status", "-z"],
    ) else {
        return false;
    };
    let mut parts = out.split('\0').filter(|s| !s.is_empty());
    while let Some(status) = parts.next() {
        if status.starts_with('R') {
            if let (Some(src), Some(dst)) = (parts.next(), parts.next()) {
                if src == old_path && dst == new_path {
                    return true;
                }
            }
        }
    }
    false
}

/// Read-only `git diff` / `git show` textconv driver.
pub fn textconv(file_on_disk: &Path, paths: &MlsGitPaths) -> anyhow::Result<Vec<u8>> {
    let raw = std::fs::read(file_on_disk)?;
    let Some(embedded_path) = delta::peek_path(&raw) else {
        return Ok(raw);
    };
    decrypt_with_ctx(&load_context(paths)?, &embedded_path, &raw)
}

/// Verify a blob is authentic mlsgit ciphertext bound to `file_path`.
pub fn validate_ciphertext(ctx: &FilterContext, file_path: &str, blob: &[u8]) -> anyhow::Result<()> {
    decrypt_with_ctx(ctx, file_path, blob)?;
    Ok(())
}

/// Custom 3-way encrypted merge driver (`%O %A %B %P`). Returns true on clean merge, false on conflict.
pub fn merge_driver(
    base_path: &Path,
    ours_path: &Path,
    theirs_path: &Path,
    repo_file_path: &str,
    paths: &MlsGitPaths,
) -> anyhow::Result<bool> {
    let ctx = load_context(paths)?;
    if ctx.config.is_plaintext_allowed(repo_file_path) {
        let status = Command::new("git")
            .args([
                "merge-file",
                &ours_path.to_string_lossy(),
                &base_path.to_string_lossy(),
                &theirs_path.to_string_lossy(),
            ])
            .status()?;
        return Ok(status.success());
    }
    let base_pt = decrypt_or_empty(&ctx, repo_file_path, &std::fs::read(base_path)?)?;
    let ours_pt = decrypt_or_empty(&ctx, repo_file_path, &std::fs::read(ours_path)?)?;
    let theirs_pt = decrypt_or_empty(&ctx, repo_file_path, &std::fs::read(theirs_path)?)?;

    if std::str::from_utf8(&base_pt).is_err()
        || std::str::from_utf8(&ours_pt).is_err()
        || std::str::from_utf8(&theirs_pt).is_err()
    {
        let ct = delta::encrypt_full(&ours_pt, &ctx.epoch_secret, &ctx.group_id, repo_file_path, ctx.epoch)?;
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
        let ct = delta::encrypt_full(&output.stdout, &ctx.epoch_secret, &ctx.group_id, repo_file_path, ctx.epoch)?;
        cache_put(paths, repo_file_path, &output.stdout, &ct)?;
        std::fs::write(ours_path, ct.as_bytes())?;
        Ok(true)
    } else if output.status.code().is_some_and(|c| c > 0 && c < 128) {
        let ct = delta::encrypt_full(&output.stdout, &ctx.epoch_secret, &ctx.group_id, repo_file_path, ctx.epoch)?;
        std::fs::write(ours_path, ct.as_bytes())?;
        Ok(false)
    } else {
        anyhow::bail!("git merge-file failed: {}", String::from_utf8_lossy(&output.stderr));
    }
}

/// Git long-running filter process protocol v2 (`filter.mlsgit.process`).
pub fn run_process(
    paths: &MlsGitPaths,
    reader: &mut impl std::io::Read,
    writer: &mut impl std::io::Write,
) -> anyhow::Result<()> {
    let (mut saw_client, mut saw_v2) = (false, false);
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
    writer.write_all(b"0000")?;
    writer.flush()?;

    let mut caps = Vec::new();
    while let Some(pkt) = read_pkt_line(reader)? {
        if pkt == b"capability=clean\n" || pkt == b"capability=smudge\n" {
            caps.push(pkt);
        }
    }
    for cap in &caps {
        write_pkt_line(writer, cap)?;
    }
    writer.write_all(b"0000")?;
    writer.flush()?;

    let mut cached_ctx: Option<FilterContext> = None;
    while let Some(headers) = read_header_lines(reader)? {
        let (mut command, mut pathname) = (String::new(), String::new());
        for line in headers {
            let trimmed = line.trim_end_matches('\n');
            if let Some(val) = trimmed.strip_prefix("command=") {
                command = val.to_string();
            } else if let Some(val) = trimmed.strip_prefix("pathname=") {
                pathname = val.to_string();
            }
        }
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
                writer.write_all(b"0000")?;
                for chunk in out.chunks(65516) {
                    write_pkt_line(writer, chunk)?;
                }
                writer.write_all(b"00000000")?;
                writer.flush()?;
            }
            Err(e) => {
                eprintln!("Error: {}", e);
                write_pkt_line(writer, b"status=error\n")?;
                writer.write_all(b"0000")?;
                writer.flush()?;
            }
        }
    }
    Ok(())
}

pub(crate) fn encode_pkt_line(payload: &[u8]) -> Result<Vec<u8>, &'static str> {
    let total = payload.len().checked_add(4).ok_or("pkt-line length overflow")?;
    if total > 65520 {
        return Err("pkt-line payload exceeds 65516 bytes");
    }
    let hex = b"0123456789abcdef";
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&[
        hex[(total >> 12) & 0xf],
        hex[(total >> 8) & 0xf],
        hex[(total >> 4) & 0xf],
        hex[total & 0xf],
    ]);
    out.extend_from_slice(payload);
    Ok(out)
}

fn read_pkt_line(reader: &mut impl std::io::Read) -> anyhow::Result<Option<Vec<u8>>> {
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

fn read_header_lines(reader: &mut impl std::io::Read) -> anyhow::Result<Option<Vec<String>>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = usize::from_str_radix(std::str::from_utf8(&len_buf)?, 16)?;
    let mut lines = Vec::new();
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

fn write_pkt_line(writer: &mut impl std::io::Write, payload: &[u8]) -> anyhow::Result<()> {
    writer.write_all(&encode_pkt_line(payload).map_err(|e| anyhow::anyhow!(e))?)?;
    Ok(())
}

pub(crate) fn load_archive_for_epoch(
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
    let mut refs = Vec::new();
    if let Ok(main_branch) = git::get_main_branch(&paths.root) {
        refs.push(format!("origin/{}", main_branch));
        refs.push(main_branch);
    }
    refs.push("FETCH_HEAD".to_string());

    for rev in &refs {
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
            if let Some(ev_ep) = ctx.evicted_at {
                if epoch >= ev_ep {
                    return Err(mls::EvictedError(ev_ep).into());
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
