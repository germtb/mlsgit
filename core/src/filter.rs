use std::path::Path;
use std::process::Command;

use zeroize::Zeroizing;

use crate::archive::EpochKeyArchive;
use crate::config::LocalIdentity;
use crate::delta;
use crate::epoch_log;
use crate::git;
use crate::mls;
use crate::paths::MlsGitPaths;

/// State needed by clean, smudge, textconv, merge, and commit verification.
pub(crate) struct FilterContext {
    pub group_id: Vec<u8>,
    pub epoch: u64,
    pub epoch_secret: Zeroizing<Vec<u8>>,
    pub archive: EpochKeyArchive,
    indexed: Option<(
        crate::ops::index::Index,
        MlsGitPaths,
        crate::keychain::StorageKey,
    )>,
    pub compaction_threshold: usize,
    pub evicted_at: Option<u64>,
}

/// Load MLS & verified backward-ladder archive exclusively from `refs/mlsgit/epoch`
/// (auto-applying newer authenticated MLS commits under `sync.lock` with SQLite rollback protection).
pub(crate) fn load_context(paths: &MlsGitPaths) -> anyhow::Result<FilterContext> {
    if !paths.mls_sqlite().exists() || !paths.identity_toml().exists() {
        anyhow::bail!("not an active mlsgit member (no local MLS state; run `mlsgit join`)");
    }
    load_session(&crate::ops::RepoSession::open(&paths.root)?)
}

pub(crate) fn load_session(sess: &crate::ops::RepoSession) -> anyhow::Result<FilterContext> {
    Ok(snapshot(sess, false)?.0)
}

pub(crate) fn verified(sess: &crate::ops::RepoSession) -> anyhow::Result<(FilterContext, crate::ops::publication::History)> {
    let (ctx, loaded) = snapshot(sess, true)?;
    Ok((ctx, crate::ops::publication::pinned(sess, loaded)?))
}

fn snapshot(sess: &crate::ops::RepoSession, keep: bool) -> anyhow::Result<(FilterContext, Option<crate::ops::publication::History>)> {
    let paths = &sess.paths;
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(paths.sync_lock())?;
    lock.lock_shared()?;
    if let Some((h, epoch_secret)) = crate::ops::index::current(sess)? {
        let epoch = h.epoch_meta.epoch;
        let (index, loaded) = if keep { (h.index.clone(), Some(h)) } else { (h.index, None) };
        return Ok((FilterContext {
            group_id: sess.group_id.clone(),
            epoch,
            epoch_secret,
            archive: Default::default(),
            indexed: Some((index, paths.clone(), sess.storage_key.clone())),
            compaction_threshold: sess.config.compaction_threshold,
            evicted_at: None,
        }, loaded));
    }
    drop(lock);
    let (provider, group, identity, archive) =
        epoch_log::sync_locked(paths, &sess.storage_key, &sess.group_id, sess.genesis(), true)?;
    let epoch = group.epoch().as_u64();
    let epoch_secret = Zeroizing::new(mls::export_epoch_secret(&provider, &group)?);

    Ok((FilterContext {
        group_id: sess.group_id.clone(),
        epoch,
        epoch_secret,
        archive,
        indexed: None,
        compaction_threshold: sess.config.compaction_threshold,
        evicted_at: identity.evicted_at_epoch,
    }, None))
}

/// Promote a verified private candidate only against its unchanged device and publication.
pub(crate) fn incoming(
    sess: &crate::ops::RepoSession,
    h: &mut crate::ops::publication::History,
) -> anyhow::Result<FilterContext> {
    let Some(mut batch) = h.prepared.take() else { return load_session(sess) };
    let Some((&live, first)) = batch.keys.first_key_value() else { return load_session(sess) };
    if (h.covered || h.epochs.first().is_some_and(|(_, m)| m.epoch == 0))
        && h.epoch_meta.roster.get(&sess.identity.member_id)?.is_some()
    {
        let p = &sess.paths;
        let _lock = crate::paths::SyncLock::exclusive(&p.sync_lock())?;
        let (oid, _) = mlsgit_publication::at(&h.epochs, live).ok_or_else(|| anyhow::anyhow!("missing batch base"))?;
        if !p.state_dir().join("mls.sqlite.bak").try_exists()?
            && !p.state_dir().join("mls.sqlite.sync.bak").try_exists()?
            && !crate::recovery::has_pending(p)?
            && epoch_log::resolve_ref(&p.root, epoch_log::EPOCH_REF).as_ref() == Some(oid)
            && epoch_log::resolve_ref(&p.root, epoch_log::REMOTE_EPOCH_REF).as_ref()
                == Some(&h.epoch_oid)
            && epoch_log::resolve_ref(&p.root, crate::ops::publication::LOG).as_ref()
                == Some(&h.view.tip)
        {
            let sk = &sess.storage_key;
            let gid = &sess.group_id;
            anyhow::ensure!(batch.provider.unchanged(&p.mls_sqlite(), sk)? && LocalIdentity::read(&p.identity_toml())? == sess.identity,
                "MLS state advanced; retry");
            let epoch_secret = Zeroizing::new(mls::export_epoch_secret(&batch.provider, &batch.group)?);
            epoch_log::check_epoch(&batch.group, &h.epoch_meta, &epoch_secret, gid)?;
            if !h.covered {
                // Preserve reachable history before passing the cold device cursor, even across a bad new rung.
                let (old, _) = epoch_log::unwrap_key_ladder_counted(&p.root, &h.epochs, live, first.clone(), gid)?;
                batch.keys.extend(old.iter_secrets().map(|(i, k)| (i, k.to_vec())));
            }
            epoch_log::with_sync_backup(p, || {
                epoch_log::persist_epoch_secrets_journal(p, sk, &batch.keys)?;
                batch.provider.install(&batch.group, &h.epoch_oid)
            })?;
            git::git_run(
                &p.root,
                &["update-ref", epoch_log::EPOCH_REF, &h.epoch_oid, oid],
            )?;
            return Ok(FilterContext {
                group_id: gid.clone(),
                epoch: h.epoch_meta.epoch,
                epoch_secret,
                archive: Default::default(),
                indexed: Some((h.index.clone(), p.clone(), sk.clone())),
                compaction_threshold: sess.config.compaction_threshold,
                evicted_at: None,
            });
        }
    }
    load_session(sess)
}

/// Highest MLS epoch visible on `refs/mlsgit/epoch` / `refs/mlsgit/observed-epoch`.
pub(crate) fn latest_repo_epoch(paths: &MlsGitPaths) -> u64 {
    epoch_log::latest_epoch_number(&paths.root)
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

// cat-file re-resolves refs but holds the index it first read. Git replaces indexes by rename.
struct FilterReader {
    objects: git::ObjectReader,
    index_path: std::path::PathBuf,
    index: Option<same_file::Handle>,
    packed_path: std::path::PathBuf,
    packed: Option<same_file::Handle>,
    published_head: Option<(String, bool)>,
}

impl FilterReader {
    fn index(path: &Path) -> anyhow::Result<Option<same_file::Handle>> {
        match same_file::Handle::from_path(path) {
            Ok(h) => Ok(Some(h)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn open(paths: &MlsGitPaths) -> anyhow::Result<Self> {
        // Git knows the alternate index of a partial commit and the per-worktree index.
        let git_path = |name: &str| -> anyhow::Result<_> {
            let raw = git::git_run_bytes(&paths.root, &["rev-parse", "--git-path", name])?;
            Ok(paths.root.join(std::str::from_utf8(
                raw.strip_suffix(b"\n").unwrap_or(&raw),
            )?))
        };
        let index_path = git_path("index")?;
        let packed_path = git_path("packed-refs")?;
        Ok(Self {
            packed: Self::index(&packed_path)?,
            packed_path,
            index: Self::index(&index_path)?,
            index_path,
            objects: git::ObjectReader::open(&paths.root)?,
            published_head: None,
        })
    }

    // Long-lived cat-file can retain a packed ref after Git replaces packed-refs.
    fn epochs(&mut self, root: &Path) -> anyhow::Result<[Option<String>; 2]> {
        let packed = Self::index(&self.packed_path)?;
        if packed != self.packed {
            self.objects = git::ObjectReader::open(root)?;
            self.packed = packed;
        }
        Ok([
            self.objects.commit_id(epoch_log::EPOCH_REF)?,
            self.objects.commit_id(epoch_log::REMOTE_EPOCH_REF)?,
        ])
    }

    // Compaction hint only. The publication guard always checks actual parent bytes.
    fn published(&mut self, root: &Path) -> anyhow::Result<bool> {
        let Some(head) = self.objects.commit_id("HEAD")? else {
            return Ok(false);
        };
        if let Some((id, answer)) = &self.published_head {
            if *id == head {
                return Ok(*answer);
            }
        }
        let answer = git::git_run(root, &["branch", "-r", "--contains", &head])
            .is_ok_and(|out| out.lines().any(|l| l.trim().starts_with("origin/")));
        self.published_head = Some((head, answer));
        Ok(answer)
    }
}

fn clean_with_ctx(
    reader: &mut FilterReader,
    ctx: &FilterContext,
    file_path: &str,
    plaintext: &[u8],
    paths: &MlsGitPaths,
) -> anyhow::Result<Vec<u8>> {
    // 2C defense: refuse encrypting new edits under an unconfirmed tentative epoch (preserved `.bak`)
    // so offline commits can NEVER become permanently undecryptable if that epoch push rolls back!
    if paths.state_dir().join("mls.sqlite.bak").try_exists()? {
        anyhow::bail!(
            "cannot encrypt edits while a previous epoch push is unresolved (mls.sqlite.bak exists); run `mlsgit sync` once online first"
        );
    }
    // Re-staging an existing version may reuse it. Refuse any new input whose first block authenticates here.
    let fresh = || -> anyhow::Result<()> {
        let (start, end) = crate::protocol::first_line_span(plaintext);
        let line = &plaintext[start..end];
        let nested = line.starts_with(b"{\"v\":")
            && delta::peek_path(line).is_some_and(|p| decrypt_with_ctx(ctx, &p, line).is_ok());
        anyhow::ensure!(!nested, "{file_path} contains MLSGit ciphertext, not file content; use `git restore --source=<rev> -- <path>`");
        Ok(())
    };
    // Stateless index-first clean: check Git's own immutable index blob so racy-git stat ties
    // and branch switches return the exact existing ciphertext verbatim (zero on-disk cache state!).
    let index = FilterReader::index(&reader.index_path)?;
    if reader.index != index {
        reader.objects = git::ObjectReader::open(&paths.root)?;
        reader.index = index;
    }
    if let Some(index_ct) = reader.objects.blob(&paths.root, ":0", file_path)? {
        if let Ok((index_plain, renamed, epochs)) = decrypt_checkout(ctx, file_path, &index_ct, paths) {
            use crate::policy::{worktree_action, WorktreeAction::*};
            match worktree_action(
                paths.attaching().try_exists()?,
                plaintext,
                &index_ct,
                &index_plain,
            ) {
                Reuse => return Ok(index_ct),
                Hydrate => anyhow::bail!("{file_path} contains index ciphertext; refusing to encrypt twice"),
                Conflict => anyhow::bail!("attachment incomplete; save your edits and run `mlsgit sync`"),
                Encrypt => {}
            }
            // `reset --refresh` (including `stash pop --index`) compares against HEAD
            // before it writes the new index. Reuse only authenticated, identical bytes.
            if let Some(head) = reader.objects.blob(&paths.root, "HEAD", file_path)? {
                if head != index_ct && decrypt_with_ctx(ctx, file_path, &head).is_ok_and(|p| p == plaintext) {
                    return Ok(head);
                }
            }
            fresh()?;
            // Never append a new-path delta to an old-path base.
            if renamed {
                return Ok(delta::encrypt_full(plaintext, &ctx.epoch_secret, &ctx.group_id, file_path, ctx.epoch)?.into_bytes());
            }
            // Break-1 defense: if the index blob contains any pre-current-epoch block from an
            // unpushed local commit (not yet on origin/*), compact to a fresh `ctx.epoch` base block
            // instead of appending an epoch-E delta onto an unpushed epoch-(E-1) base!
            let has_stale_block = epochs.iter().any(|&e| e < ctx.epoch);
            if has_stale_block && !reader.published(&paths.root)? {
                return Ok(delta::encrypt_full(plaintext, &ctx.epoch_secret, &ctx.group_id, file_path, ctx.epoch)?.into_bytes());
            }
            if let Ok(old_ct_str) = std::str::from_utf8(&index_ct) {
                return Ok(encrypt_next(ctx, file_path, &index_plain, old_ct_str, plaintext)?.into_bytes());
            }
        } else if plaintext == index_ct && delta::peek_path(&index_ct).is_some() {
            anyhow::bail!(
                "{file_path} contains unreadable index ciphertext; refusing to encrypt twice"
            );
        }
    } else if let Some(head) = reader.objects.blob(&paths.root, "HEAD", file_path)? {
        if plaintext == head && delta::peek_path(&head).is_some() {
            anyhow::bail!("{file_path} contains HEAD ciphertext; refusing to encrypt twice");
        }
        // During `stash pop --index`, reset compares the old path after staging its move.
        paths.require_attached()?;
        if moved(&paths.root, file_path, None, false)
            && decrypt_with_ctx(ctx, file_path, &head).is_ok_and(|p| p == plaintext)
        {
            return Ok(head);
        }
    }
    paths.require_attached()?;
    fresh()?;
    Ok(delta::encrypt_full(plaintext, &ctx.epoch_secret, &ctx.group_id, file_path, ctx.epoch)?.into_bytes())
}

pub fn smudge(file_path: &str, ciphertext: &[u8], paths: &MlsGitPaths) -> anyhow::Result<Vec<u8>> {
    if is_unjoined_clone(paths)? {
        return Ok(ciphertext.to_vec());
    }
    Ok(decrypt_checkout(&load_context(paths)?, file_path, ciphertext, paths)?.0)
}

fn is_unjoined_clone(paths: &MlsGitPaths) -> anyhow::Result<bool> {
    if !paths.mls_sqlite().exists() || !paths.identity_toml().exists() {
        return Ok(true);
    }
    Ok(LocalIdentity::read(&paths.identity_toml())?.group_id.is_empty())
}

/// Return plaintext, staged-rename status and authenticated block epochs.
fn decrypt_checkout(
    ctx: &FilterContext,
    file_path: &str,
    ciphertext: &[u8],
    paths: &MlsGitPaths,
) -> anyhow::Result<(Vec<u8>, bool, Vec<u64>)> {
    match decrypt_with_blocks(ctx, file_path, ciphertext) {
        Ok((pt, (_, epochs))) => Ok((pt, false, epochs)),
        Err(err) => {
            if let Some(old) = delta::peek_path(ciphertext) {
                let root = &paths.root;
                if old != file_path
                    && git::show_rev_blob(root, "HEAD", &old).is_ok_and(|b| b == ciphertext)
                    && (moved(root, &old, Some(file_path), false)
                        || moved(root, &old, Some(file_path), true))
                {
                    let (pt, (_, epochs)) = decrypt_with_blocks(ctx, &old, ciphertext)?;
                    return Ok((pt, true, epochs));
                }
            }
            Err(err)
        }
    }
}

/// A plain stash pop installs the worktree first, then stages the destination as a copy.
fn moved(root: &Path, old: &str, new: Option<&str>, stash: bool) -> bool {
    let mut args = vec!["diff", "--name-status", "-z"];
    if stash {
        args.extend(["--find-renames=100%", "--diff-filter=R", "HEAD", "refs/stash^2"]);
    } else {
        args.extend(["--cached", "--find-copies=100%", "--find-copies-harder", "--diff-filter=RC"]);
    }
    args.push("--");
    let Ok(out) = git::git_run(root, &args) else { return false };
    let mut parts = out.split_terminator('\0');
    while let (Some(kind), Some(src), Some(dst)) = (parts.next(), parts.next(), parts.next()) {
        if src == old && new.is_none_or(|name| name == dst) && matches!(kind, "R100" | "C100") {
            return true;
        }
    }
    false
}

/// Git smudges a blob before textconv. Decoding again would display content no checkout contains.
pub fn textconv(file_on_disk: &Path) -> anyhow::Result<Vec<u8>> {
    Ok(std::fs::read(file_on_disk)?)
}

/// Verify a blob is authentic mlsgit ciphertext bound to `file_path`.
pub(crate) fn validate_ciphertext<'a>(
    ctx: &FilterContext,
    file_path: &str,
    blob: &'a [u8],
) -> anyhow::Result<delta::CheckedBlocks<'a>> {
    Ok(decrypt_with_blocks(ctx, file_path, blob)?.1)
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
    let (base_pt, base_name) = read_merge_input(&ctx, base_path)?;
    let (ours_pt, ours_name) = read_merge_input(&ctx, ours_path)?;
    let (theirs_pt, _) = read_merge_input(&ctx, theirs_path)?;

    // Re-encrypting unchanged ours makes Git see a spurious edit, even on conflict.
    let finish = |result: &[u8], clean| -> anyhow::Result<bool> {
        if result != ours_pt || ours_name.as_deref() != Some(repo_file_path) {
            let ct = delta::encrypt_full(result, &ctx.epoch_secret, &ctx.group_id, repo_file_path, ctx.epoch)?;
            std::fs::write(ours_path, ct.as_bytes())?;
        }
        Ok(clean)
    };
    // Git's trivial three-way cases must compare authenticated plaintext, not random nonces.
    use crate::protocol::MergeChoice;
    match crate::protocol::merge_choice(&base_pt, base_name.is_some(), &ours_pt, &theirs_pt) {
        MergeChoice::Ours => return finish(&ours_pt, true),
        MergeChoice::Theirs => return finish(&theirs_pt, true),
        MergeChoice::Both => {}
    }
    // NUL is valid UTF-8 but makes git merge-file abort instead of recording a conflict.
    if [&base_pt, &ours_pt, &theirs_pt].iter().any(|p| {
        p[..p.len().min(8000)].contains(&0) || std::str::from_utf8(p).is_err()
    }) {
        return finish(&ours_pt, false);
    }

    let tmp_dir = paths.tmp_dir();
    std::fs::create_dir_all(&tmp_dir)?;
    let tag = crate::crypto::hex_encode(&crate::crypto::random_bytes::<8>());
    let tmp_base = tmp_dir.join(format!("{tag}.base"));
    let tmp_ours = tmp_dir.join(format!("{tag}.ours"));
    let tmp_theirs = tmp_dir.join(format!("{tag}.theirs"));
    struct MergeTmpGuard([std::path::PathBuf; 3]);
    impl Drop for MergeTmpGuard {
        fn drop(&mut self) {
            for p in &self.0 {
                let _ = std::fs::remove_file(p);
            }
        }
    }
    let tmp_guard = MergeTmpGuard([tmp_base.clone(), tmp_ours.clone(), tmp_theirs.clone()]);
    for (p, data) in [(&tmp_base, &base_pt), (&tmp_ours, &ours_pt), (&tmp_theirs, &theirs_pt)] {
        crate::paths::write_file_0600(p, data)?;
    }

    let output = Command::new("git")
        .args(["merge-file", "-p", "-L", "ours", "-L", "base", "-L", "theirs"])
        .arg(&tmp_ours)
        .arg(&tmp_base)
        .arg(&tmp_theirs)
        .output()?;
    drop(tmp_guard);

    if !matches!(output.status.code(), Some(0..=127)) {
        anyhow::bail!("git merge-file failed: {}", String::from_utf8_lossy(&output.stderr));
    }
    finish(&output.stdout, output.status.success())
}

/// Git long-running filter process protocol v2 (`filter.mlsgit.process`).
pub fn run_process(
    paths: &MlsGitPaths,
    reader: &mut impl std::io::BufRead,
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

    let mut batch = FilterReader::open(paths)?;
    let mut cached = None;
    while !reader.fill_buf()?.is_empty() {
        let (mut command, mut pathname) = (String::new(), String::new());
        let mut blob_id = None;
        while let Some(pkt) = read_pkt_line(reader)? {
            let line = std::str::from_utf8(&pkt)?;
            // Only the framing LF belongs to Git. Other trailing LFs belong to the path.
            let trimmed = line.strip_suffix('\n').unwrap_or(line);
            if let Some(val) = trimmed.strip_prefix("command=") {
                command = val.to_string();
            } else if let Some(val) = trimmed.strip_prefix("pathname=") {
                pathname = val.to_string();
            } else if let Some(val) = trimmed.strip_prefix("blob=") {
                blob_id = Some(val.to_owned());
            }
        }
        let (mut content, mut oversized) = (Vec::new(), false);
        while let Some(chunk) = read_pkt_line(reader)? {
            if oversized || content.len().saturating_add(chunk.len()) > crate::protocol::MAX_WIRE_OBJECT_BYTES {
                oversized = true;
                content.clear();
            } else {
                content.extend_from_slice(&chunk);
            }
        }

        let res = (|| -> anyhow::Result<Vec<u8>> {
            anyhow::ensure!(!oversized, "file '{pathname}' exceeds maximum wire size");
            if command == "smudge" && is_unjoined_clone(paths)? {
                return Ok(content.clone());
            }
            if command == "smudge" {
                if let Some(id) = blob_id {
                    git::check_oid("blob", &id, &content)?;
                }
            }
            let refs = batch.epochs(&paths.root)?;
            if !matches!(&cached, Some((key, _)) if key == &refs) {
                let ctx = load_context(paths)?;
                cached = Some((refs, ctx));
            }
            let ctx = &cached.as_ref().unwrap().1;
            match command.as_str() {
                "clean" => clean_with_ctx(&mut batch, ctx, &pathname, &content, paths),
                "smudge" => Ok(decrypt_checkout(ctx, &pathname, &content, paths)?.0),
                other => anyhow::bail!("unsupported filter command '{}'", other),
            }
        })();

        match res {
            Ok(out) => {
                #[cfg(all(feature = "fs-faults", debug_assertions))]
                crate::faults::step(Path::new(&pathname), &command, || Ok(()))?;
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

fn write_pkt_line(writer: &mut impl std::io::Write, payload: &[u8]) -> anyhow::Result<()> {
    writer.write_all(&encode_pkt_line(payload).map_err(|e| anyhow::anyhow!(e))?)?;
    Ok(())
}

pub(crate) fn decrypt_with_ctx(
    ctx: &FilterContext,
    file_path: &str,
    ciphertext: &[u8],
) -> anyhow::Result<Vec<u8>> {
    Ok(decrypt_with_blocks(ctx, file_path, ciphertext)?.0)
}

fn decrypt_with_blocks<'a>(
    ctx: &FilterContext,
    file_path: &str,
    ciphertext: &'a [u8],
) -> anyhow::Result<(Vec<u8>, delta::CheckedBlocks<'a>)> {
    #[cfg(all(feature = "fs-faults", debug_assertions))]
    crate::faults::step(Path::new(file_path), "open-block", || Ok(()))?;
    delta::decrypt_with_blocks(
        ciphertext,
        &|epoch| ctx.secret(epoch),
        &ctx.group_id,
        file_path,
    )
}

fn read_merge_input(ctx: &FilterContext, path: &Path) -> anyhow::Result<(Vec<u8>, Option<String>)> {
    let raw = std::fs::read(path)?;
    // Git supplies zero bytes for a missing ancestor. An encrypted empty file has a path.
    if raw.is_empty() {
        return Ok((Vec::new(), None));
    }
    let name = delta::peek_path(&raw).ok_or_else(|| anyhow::anyhow!("invalid encrypted merge input"))?;
    Ok((decrypt_with_ctx(ctx, &name, &raw)?, Some(name)))
}

// Exercise actual SGitChar bytes and Git index reads, not an abstract nonce model.
#[test]
fn clean_across_head_index_and_worktree_states() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    git::git_run(root, &["init", "-b", "main"])?;
    let paths = MlsGitPaths::new(root);
    let ctx = FilterContext {
        group_id: vec![1; 16],
        epoch: 0,
        epoch_secret: Zeroizing::new(vec![2; 32]),
        indexed: None,
        archive: EpochKeyArchive::with_secret(0, vec![2; 32]),
        compaction_threshold: 50,
        evicted_at: None,
    };
    let encrypt = |text: &str| delta::encrypt_full(text.as_bytes(), &ctx.epoch_secret, &ctx.group_id, "f", 0);
    let stage = |ct: &str| {
        let oid = git::hash_object_write(root, ct.as_bytes())?;
        git::git_run(root, &["update-index", "--add", "--cacheinfo", "100644", &oid, "f"])
    };
    let mut reader = FilterReader::open(&paths)?;
    for head in ["a", "b"] {
        let committed = encrypt(head)?;
        stage(&committed)?;
        git::git_run(root, &["-c", "user.name=test", "-c", "user.email=test@example.org", "commit", "--no-gpg-sign", "-m", head])?;
        let id = git::head_commit(root);
        git::git_run(root, &["update-ref", epoch_log::EPOCH_REF, &id])?;
        git::git_run(root, &["pack-refs", "--all"])?;
        assert_eq!(reader.epochs(root)?[0], Some(id));
        for staged in ["a", "b"] {
            let index = encrypt(staged)?;
            stage(&index)?;
            for disk in ["a", "b", "c"] {
                let raw = clean_with_ctx(&mut reader, &ctx, "f", disk.as_bytes(), &paths)?;
                assert_eq!(decrypt_with_ctx(&ctx, "f", &raw)?, disk.as_bytes());
                if disk == staged {
                    assert_eq!(raw, index.as_bytes());
                } else if disk == head {
                    assert_eq!(raw, committed.as_bytes());
                } else {
                    assert!(raw.starts_with(index.as_bytes()));
                }
            }
        }
    }
    Ok(())
}

impl FilterContext {
    pub(crate) fn secret(&self, epoch: u64) -> anyhow::Result<Vec<u8>> {
        if self.evicted_at.is_some_and(|ev| epoch >= ev) {
            return Err(mls::EvictedError(self.evicted_at.unwrap()).into());
        }
        if epoch == self.epoch {
            return Ok(self.epoch_secret.to_vec());
        }
        if let Some(secret) = self.archive.get(epoch) {
            return Ok(secret.to_vec());
        }
        if let Some((index, paths, sk)) = &self.indexed {
            anyhow::ensure!(epoch < self.epoch, "future epoch");
            let meta = index.meta(epoch)?;
            if let Some(secret) = epoch_log::journal_secret(paths, sk, epoch)? {
                anyhow::ensure!(
                    crate::archive::compute_secret_commitment(&secret, &self.group_id, epoch)
                        == meta.secret_commitment,
                    "journal commitment mismatch"
                );
                return Ok(secret);
            }
            // A missing slot is recoverable only from the verified ladder.
            // Push validation can already hold sync.lock. Recovery here must be read-only.
            let tip = epoch_log::resolve_ref(&paths.root, epoch_log::EPOCH_REF)
                .ok_or_else(|| anyhow::anyhow!("missing MLS epoch"))?;
            let chain = epoch_log::verify_epoch_chain(
                &paths.root,
                &tip,
                &self.group_id,
                Some(&index.genesis),
            )?;
            let (archive, _) = epoch_log::unwrap_key_ladder_counted(
                &paths.root,
                &chain,
                self.epoch,
                self.epoch_secret.to_vec(),
                &self.group_id,
            )?;
            if let Some(secret) = archive.get(epoch) {
                anyhow::ensure!(
                    crate::archive::compute_secret_commitment(secret, &self.group_id, epoch)
                        == meta.secret_commitment,
                    "recovered secret mismatch"
                );
                return Ok(secret.to_vec());
            }
        }
        anyhow::bail!("missing epoch {} secret in epoch_keys.enc", epoch)
    }

    pub(crate) fn member(&self, epoch: u64, id: &str) -> anyhow::Result<Option<crate::archive::ArchivedMember>> {
        if epoch > self.epoch { return Ok(None); }
        if let Some((index, _, _)) = &self.indexed {
            return index.meta(epoch)?.roster.get(id);
        }
        self.archive.rosters.get(&epoch).map(|r| r.get(id)).transpose().map(Option::flatten)
    }
}
