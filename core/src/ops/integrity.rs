use std::path::Path;

use base64::{engine::general_purpose::STANDARD as B64, Engine};

use crate::config::{LocalIdentity, RepoConfig, PROTOCOL_VERSION};
use crate::crypto::{
    compute_leaf_with_mode, compute_merkle_root, parse_git_commit, seal_payload_v2, verify_ed25519,
    CommitSeal, LeafKind,
};
use crate::delta;
use crate::epoch_log;
use crate::filter::{self, FilterContext};
use crate::git;
use crate::mls::{self, SqliteProvider};

enum TreeValidation<'a> {
    /// Authenticated AEAD decryption check (used by `sign_commit` and `verify`).
    Full(&'a FilterContext),
    /// Stateless ciphertext structure check (no keys needed — used by CI/server `audit`).
    Stateless,
}

/// Shared tree validator & domain-separated SHA-256 MerkleDAG builder for `sign`, `verify`, and `audit`.
/// Every content file MUST be encrypted (only strict hardcoded metadata files are unencrypted).
/// When `max_block_epoch` is `Some(ep)`, every encrypted block's epoch MUST satisfy `block.epoch <= ep`
/// (prevents sealing future-epoch file blocks inside a backdated commit seal!).
fn inspect_tree(
    root: &Path,
    tree_oid: &str,
    mode: TreeValidation<'_>,
    max_block_epoch: Option<u64>,
) -> anyhow::Result<(String, usize)> {
    // Bug #1 fix: strict UTF-8 tree enumeration + read every blob directly by its exact Git OID
    // (eliminates lossy-UTF-8 filename aliasing attacks!).
    let entries = git::ls_tree_entries_with_oid(root, tree_oid)?;
    let mut blobs = git::ObjectReader::open(root)?;
    let mut leaves = Vec::new();
    let mut content_count = 0usize;

    for (file_mode, blob_oid, path) in &entries {
        if !git::is_regular_file_mode(file_mode) {
            anyhow::bail!(
                "forbidden non-regular git entry '{}' (mode {}); symlinks and submodules are not permitted",
                path,
                file_mode
            );
        }
        if is_forbidden_private_path(path) {
            anyhow::bail!("forbidden private mlsgit file '{}'", path);
        }
        if path.starts_with(".mlsgit/") && !is_allowed_mlsgit_path(path) {
            anyhow::bail!(
                "forbidden unencrypted file '{}' inside .mlsgit/ (only tracked mlsgit metadata is permitted)",
                path
            );
        }
        if git::is_content_file(path) {
            let blob = blobs.read("blob", blob_oid)?;
            match mode {
                TreeValidation::Full(ctx) => {
                    filter::validate_ciphertext(ctx, path, &blob).map_err(|e| {
                        let err_str = e.to_string();
                        if err_str.contains("ciphertext path mismatch") {
                            anyhow::anyhow!(
                                "mlsgit blocked commit: renamed file '{}' is still encrypted under its old path ({})\n\
                                 To re-encrypt under the new path, run:\n\
                                   git rm --cached -f -- '{}' && git add -- '{}'",
                                path, err_str, path, path
                            )
                        } else {
                            anyhow::anyhow!(
                                "mlsgit blocked plaintext commit: '{}' is not encrypted ({})\n\
                                 Enforced at commit signing (even with --no-verify).\n\
                                 To fix: ensure .gitattributes has `* filter=mlsgit`, then re-stage:\n\
                                   git restore --staged -- '{}' && git add -- '{}'",
                                path, err_str, path, path
                            )
                        }
                    })?;
                }
                TreeValidation::Stateless => {
                    delta::validate_ciphertext_structure(&blob, path).map_err(|e| {
                        anyhow::anyhow!("unencrypted or invalid content file '{}': {}", path, e)
                    })?;
                }
            }
            if let Some(max_ep) = max_block_epoch {
                for b_ep in delta::block_epochs(&blob)? {
                    if b_ep > max_ep {
                        anyhow::bail!(
                            "file '{}' contains block encrypted at epoch {} > commit seal epoch {}",
                            path,
                            b_ep,
                            max_ep
                        );
                    }
                }
            }
            leaves.push(compute_leaf_with_mode(LeafKind::File, file_mode, path, &blob));
            content_count += 1;
        } else if git::is_merkle_meta_file(path) {
            let blob = blobs.read("blob", blob_oid)?;
            leaves.push(compute_leaf_with_mode(LeafKind::Meta, file_mode, path, &blob));
        }
    }

    blobs.finish()?;
    let root_hash = compute_merkle_root(leaves);
    if root_hash.is_empty() {
        anyhow::bail!("empty tree: nothing to seal or verify");
    }
    Ok((root_hash, content_count))
}

/// Shared Ed25519 CommitSeal signature & publication verifier used by `verify_revision`, `audit`, and `mlsgit log`.
/// Delegates the authorization decision to the Lean-verified `mlsgit_tcb::protocol::verify_commit_decision`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_commit_seal_sig(
    _root: &Path,
    rev: &str,
    group_id: &[u8],
    seal: &CommitSeal,
    unsigned_payload: &[u8],
    epoch_chain: &[(String, crate::archive::EpochMeta)],
    live_epoch: u64,
    live_roster: &[crate::archive::ArchivedMember],
    published: bool,
) -> anyhow::Result<(String, crate::protocol::CommitAuth)> {
    let payload = seal_payload_v2(
        seal.v,
        group_id,
        seal.epoch,
        &seal.author_id,
        &seal.parents,
        seal.file_count,
        &seal.root_hash,
        unsigned_payload,
    );
    let sig_bytes = seal.signature_bytes()?;
    let live_member = live_roster.iter().find(|m| m.member_id == seal.author_id);
    let hist_member = epoch_chain
        .iter()
        .find(|(_, m)| m.epoch == seal.epoch)
        .and_then(|(_, m)| m.roster.iter().find(|r| r.member_id == seal.author_id));

    // Live key can only authorize `seal.epoch` if that EXACT key was the author's key at `seal.epoch`
    // (blocks a rotated key from backdating a new commit to claim an older pre-rotation `seal.epoch`!).
    let live_key_matches_seal_epoch = match (live_member, hist_member) {
        (Some(m), Some(hm)) => m.signature_key == hm.signature_key,
        (Some(_), None) => seal.epoch == live_epoch && epoch_chain.is_empty(),
        _ => false,
    };
    let live_sig_ok = match live_member {
        Some(m) if live_key_matches_seal_epoch => verify_ed25519(&m.signature_key, &payload, &sig_bytes)?,
        _ => false,
    };
    let hist_sig_ok = match hist_member {
        Some(hm) => verify_ed25519(&hm.signature_key, &payload, &sig_bytes)?,
        None => false,
    };
    let author_in_seal_epoch_roster = hist_member.is_some();
    match crate::protocol::verify_commit_decision(
        seal.epoch,
        live_epoch,
        author_in_seal_epoch_roster,
        live_sig_ok,
        hist_sig_ok,
        published,
    ) {
        Ok(auth @ crate::protocol::CommitAuth::ActiveLiveKey) => {
            Ok((live_member.map(|m| m.name.clone()).unwrap_or_default(), auth))
        }
        Ok(auth @ crate::protocol::CommitAuth::PublishedHistoricalKey) => {
            Ok((hist_member.map(|m| m.name.clone()).unwrap_or_default(), auth))
        }
        Err(3) => {
            anyhow::bail!(
                "commit {} author '{}' was NOT a member at claimed epoch {} (pre-join epoch backdating rejected)",
                rev,
                seal.author_id,
                seal.epoch
            );
        }
        Err(_) => {
            if seal.epoch < live_epoch && !published && (live_member.is_none() || hist_sig_ok) {
                anyhow::bail!(
                    "commit {} author '{}' used a removed or retired key and commit is NOT an ancestor of the authenticated publication log (epoch {}) — rejecting potential post-removal/post-PCS forgery!",
                    rev,
                    seal.author_id,
                    seal.epoch
                );
            }
            if live_member.is_none() && hist_member.is_none() {
                anyhow::bail!(
                    "commit {} author '{}' is not an active member in the MLS roster (epoch {})",
                    rev,
                    seal.author_id,
                    seal.epoch
                );
            }
            anyhow::bail!("Ed25519 signature verification FAILED on {}", rev)
        }
    }
}

fn is_forbidden_private_path(path: &str) -> bool {
    path.ends_with("mls.sqlite")
        || path.ends_with("identity.toml")
        || path == ".mlsgit/group/state.b64"
}

/// Strict whitelist for tracked paths under `.mlsgit/` on code branches.
fn is_allowed_mlsgit_path(path: &str) -> bool {
    matches!(
        path,
        ".mlsgit/.gitattributes" | ".mlsgit/README.md" | ".mlsgit/config.toml"
    )
}

/// True iff `rev` or any of its ancestors ever contained `.mlsgit/config.toml` (detects single-parent
/// `C_1 -> C_bridge (stripped config) -> C_2` attacks — Break 2b!).
fn ever_had_mlsgit_config(root: &Path, rev: &str) -> bool {
    git::show_rev_blob(root, rev, ".mlsgit/config.toml").is_ok()
        || !git::git_run(root, &["log", "--full-history", "-1", "--format=%H", rev, "--", ".mlsgit/config.toml"])
            .is_ok_and(|s| s.trim().is_empty())
}

/// Shared parent-epoch monotonicity & anti-`C_bridge` check (used by BOTH `verify_revision` and `audit`).
fn verify_parents_monotonic(
    root: &Path,
    rev: &str,
    seal_epoch: u64,
    parents: &[String],
) -> anyhow::Result<()> {
    for parent_sha in parents {
        let p_raw = git::cat_file_commit(root, parent_sha)?;
        let p_parsed = parse_git_commit(&p_raw)?;
        match p_parsed.gpgsig.as_deref() {
            Some(p_armor) => {
                let p_seal = CommitSeal::from_pgp_armor(p_armor).map_err(|e| {
                    anyhow::anyhow!(
                        "parent commit {} has invalid mlsgit seal: {}",
                        &parent_sha[..8.min(parent_sha.len())],
                        e
                    )
                })?;
                if seal_epoch < p_seal.epoch {
                    anyhow::bail!(
                        "commit {} claims stale epoch {} behind parent {} epoch {} (backdated forgery)",
                        rev,
                        seal_epoch,
                        &parent_sha[..8.min(parent_sha.len())],
                        p_seal.epoch
                    );
                }
            }
            None if parents.len() > 1 || ever_had_mlsgit_config(root, parent_sha) => {
                anyhow::bail!(
                    "parent commit {} is an unsigned commit after mlsgit init (possible C_bridge ancestry/merge bypass)",
                    &parent_sha[..8.min(parent_sha.len())]
                );
            }
            None => {} // Legitimate pre-mlsgit migrated ancestor before `mlsgit init`.
        }
    }
    Ok(())
}
fn commit_message_body(unsigned_payload: &[u8]) -> Option<&str> {
    unsigned_payload
        .windows(2)
        .position(|w| w == b"\n\n")
        .and_then(|pos| std::str::from_utf8(&unsigned_payload[pos + 2..]).ok())
        .map(str::trim)
}

/// Validate that a commit message is either a strict `mlsgit:box:<valid BoxEnvelope JSON>` (returning
/// `Ok(Some(epoch))`) or Git's exact 2-line `Revert "mlsgit:box:<valid BoxEnvelope JSON>"\n\nThis reverts commit <hex>.`
/// boilerplate (returning `Ok(None)`). Rejects plaintext, malformed JSON, unknown fields, wrong group_id/context, and trailing plaintext!
fn validate_encrypted_commit_message(
    body: &str,
    expected_group_id: &str,
    auth_ctx: Option<(&[u8], u64, &[(String, crate::archive::EpochMeta)])>,
) -> Result<Option<u64>, &'static str> {
    if let Some(raw_env) = body.strip_prefix(super::hooks::COMMIT_MSG_PREFIX) {
        let env = crate::box_env::validate_structure(
            raw_env.trim().as_bytes(),
            PROTOCOL_VERSION,
            expected_group_id,
            None,
        )
        .map_err(|_| "malformed or invalid mlsgit:box commit message envelope")?;
        if env.context != super::hooks::COMMIT_MSG_CONTEXT {
            return Err("invalid mlsgit:box commit message context");
        }
        if let Some((group_id, seal_epoch, chain)) = auth_ctx {
            if env.epoch > seal_epoch {
                return Err("commit message box envelope epoch exceeds commit seal epoch");
            }
            let Some((_, ep_meta)) = chain.get(env.epoch as usize) else {
                return Err("commit message box envelope epoch not found on refs/mlsgit/epoch");
            };
            let Some(sender) = ep_meta.roster.iter().find(|m| m.member_id == env.sender_id) else {
                return Err("commit message box sender not in MLS roster at envelope epoch");
            };
            if !crate::box_env::verify_envelope_sig(&env, group_id, &sender.signature_key)
                .unwrap_or(false)
            {
                return Err("commit message box Ed25519 signature verification failed");
            }
        }
        return Ok(Some(env.epoch));
    }
    if let Some(rest) = body.strip_prefix("Revert \"mlsgit:box:") {
        let mut lines = rest.lines();
        let Some(first) = lines.next().and_then(|l| l.strip_suffix('"')) else {
            return Err("malformed Revert mlsgit:box subject");
        };
        let env = crate::box_env::validate_structure(
            first.trim().as_bytes(),
            PROTOCOL_VERSION,
            expected_group_id,
            None,
        )
        .map_err(|_| "malformed or invalid Revert mlsgit:box envelope")?;
        if env.context != super::hooks::COMMIT_MSG_CONTEXT {
            return Err("invalid Revert mlsgit:box context");
        }
        // Allow ONLY Git's standard `This reverts commit <sha>.` trailer (zero trailing secret plaintext!).
        for line in lines {
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            let valid_trailer = t
                .strip_prefix("This reverts commit ")
                .and_then(|s| s.strip_suffix('.'))
                .is_some_and(|hex| {
                    (hex.len() == 40 || hex.len() == 64)
                        && hex.bytes().all(|b| b.is_ascii_hexdigit())
                });
            if !valid_trailer {
                return Err("plaintext text after Revert mlsgit:box header is not permitted");
            }
        }
        return Ok(None);
    }
    Err("plaintext commit message")
}

/// Parse a Git commit object and decode its canonical `CommitSeal` `gpgsig` in one shared step.
pub(crate) fn parse_signed_commit(
    root: &Path,
    rev: &str,
) -> anyhow::Result<(mlsgit_tcb::seal::ParsedCommit, CommitSeal)> {
    let parsed = parse_git_commit(&git::cat_file_commit(root, rev)?)?;
    let armor = parsed
        .gpgsig
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("commit {} is missing mlsgit signature (gpgsig)", rev))?;
    let seal = CommitSeal::from_pgp_armor(armor)?;
    Ok((parsed, seal))
}

/// Shared commit verifier used by BOTH stateful `verify_revision_loaded` and stateless `audit_with_pins`
/// so `verify` and `audit` can NEVER drift on seal, parent, MerkleDAG, or commit-message checks!
#[allow(clippy::too_many_arguments)]
fn verify_commit_seal_tree_and_msg(
    root: &Path,
    rev: &str,
    expected_group_id_b64: &str,
    group_id: &[u8],
    parsed: &mlsgit_tcb::seal::ParsedCommit,
    seal: &CommitSeal,
    epoch_chain: &[(String, crate::archive::EpochMeta)],
    live_epoch: u64,
    live_roster: &[crate::archive::ArchivedMember],
    published: bool,
    tree_mode: TreeValidation<'_>,
) -> anyhow::Result<(String, crate::protocol::CommitAuth)> {
    if seal.v != PROTOCOL_VERSION {
        anyhow::bail!("unsupported mlsgit seal version: {}", seal.v);
    }
    if seal.group_id != expected_group_id_b64 {
        anyhow::bail!("seal group_id mismatch: commit={}, local={}", seal.group_id, expected_group_id_b64);
    }
    if seal.parents != parsed.parents {
        anyhow::bail!("seal parents mismatch on {}", rev);
    }
    if seal.signature_bytes()?.len() != 64 {
        anyhow::bail!("invalid Ed25519 signature length on {}", rev);
    }
    verify_parents_monotonic(root, rev, seal.epoch, &parsed.parents)?;
    if epoch_chain.is_empty() {
        anyhow::bail!("cannot verify CommitSeal on {}: verified refs/mlsgit/epoch chain is empty", rev);
    }
    let (signer_name, auth) = verify_commit_seal_sig(
        root,
        rev,
        group_id,
        seal,
        &parsed.unsigned_payload,
        epoch_chain,
        live_epoch,
        live_roster,
        published,
    )?;
    let (computed_root, content_count) =
        inspect_tree(root, &parsed.tree, tree_mode, Some(seal.epoch))?;
    if computed_root != seal.root_hash || content_count != seal.file_count {
        anyhow::bail!(
            "Merkle mismatch on {}: computed=({}, {}), seal=({}, {})",
            rev,
            computed_root,
            content_count,
            seal.root_hash,
            seal.file_count
        );
    }
    let msg_body = commit_message_body(&parsed.unsigned_payload).unwrap_or("");
    if let Err(reason) = validate_encrypted_commit_message(
        msg_body,
        expected_group_id_b64,
        Some((group_id, seal.epoch, epoch_chain)),
    ) {
        anyhow::bail!("commit {} failed commit-message check: {}", rev, reason);
    }
    Ok((signer_name, auth))
}

/// Sign a Git commit payload (invoked via `gpg.program`), enforcing file & commit-message airlocks
/// and verifying sealed parent commits so forged server branches cannot be laundered.
pub fn sign_commit(root: &Path, commit_payload: &[u8]) -> anyhow::Result<String> {
    let sess = super::RepoSession::open(root)?;
    let paths = &sess.paths;
    paths.require_attached()?;
    let config = &sess.config;
    let group_id = &sess.group_id;
    let parsed = parse_git_commit(commit_payload)?;
    for parent in &parsed.parents {
        let parent_has_config = git::show_rev_blob(root, parent, ".mlsgit/config.toml").is_ok();
        if !parent_has_config && (parsed.parents.len() > 1 || ever_had_mlsgit_config(root, parent)) {
            anyhow::bail!(
                "refusing to sign commit with unsigned parent {} lacking .mlsgit/config.toml (C_bridge ciphertext laundering rejected)",
                &parent[..8.min(parent.len())]
            );
        }
        if parent_has_config {
            verify_revision(root, parent, false, false).map_err(|e| {
                anyhow::anyhow!(
                    "refusing to sign commit on top of unverified parent {}: {}",
                    &parent[..8.min(parent.len())],
                    e
                )
            })?;
        }
    }

    let ctx = filter::load_context(paths)?;
    if paths.state_dir().join("mls.sqlite.bak").exists() {
        anyhow::bail!(
            "refusing to sign commit while a previous epoch push is unresolved (mls.sqlite.bak exists); run `mlsgit sync` once online first"
        );
    }
    let (root_hash, content_count) =
        inspect_tree(root, &parsed.tree, TreeValidation::Full(&ctx), Some(ctx.epoch))?;

    let msg_body = commit_message_body(&parsed.unsigned_payload).unwrap_or("");
    let tip = epoch_log::latest_epoch_ref(root).ok_or_else(|| anyhow::anyhow!("missing epoch"))?;
    let sign_chain = epoch_log::verify_epoch_chain(root, &tip, group_id, sess.genesis())?;
    let sign_auth_ctx = Some((group_id.as_slice(), ctx.epoch, sign_chain.as_slice()));
    if let Err(reason) = validate_encrypted_commit_message(msg_body, &config.group_id, sign_auth_ctx) {
        anyhow::bail!(
            "refusing to sign commit ({}; did you pass --no-verify or override core.hooksPath?).\nDrop --no-verify so mlsgit's commit-msg hook encrypts it, or if you must skip other hooks:\n  git commit --no-verify -m \"mlsgit:box:$(printf 'your message' | mlsgit box --context mlsgit-commit-msg-v1)\"",
            reason
        );
    }

    let identity = LocalIdentity::read(&paths.identity_toml())?;
    let provider = SqliteProvider::open(&paths.mls_sqlite(), &sess.storage_key)?;
    let keys = mls::load_signing_keys(&provider, &identity.public_key_bytes()?)?;

    let payload = seal_payload_v2(
        PROTOCOL_VERSION,
        group_id,
        ctx.epoch,
        &identity.member_id,
        &parsed.parents,
        content_count,
        &root_hash,
        &parsed.unsigned_payload,
    );
    let sig = mls::sign_bytes(&keys, &payload)?;

    CommitSeal {
        v: PROTOCOL_VERSION,
        group_id: config.group_id.clone(),
        epoch: ctx.epoch,
        author_id: identity.member_id.clone(),
        parents: parsed.parents,
        file_count: content_count,
        root_hash,
        sig: B64.encode(&sig),
    }
    .to_pgp_armor()
}

/// Verify HEAD's embedded `gpgsig` CommitSeal fail-closed against the authenticated OpenMLS roster.
pub fn verify(root: &Path) -> anyhow::Result<()> {
    verify_revision(root, "HEAD", true, false)
}

struct LoadedVerifyState {
    history: super::publication::History,
    config: RepoConfig,
    local_group_id: Vec<u8>,
    identity: LocalIdentity,
    ctx: FilterContext,
    epoch_chain: Vec<(String, crate::archive::EpochMeta)>,
    live_epoch: u64,
    live_roster: Vec<crate::archive::ArchivedMember>,
}

impl LoadedVerifyState {
    fn load(root: &Path) -> anyhow::Result<Self> {
        let sess = super::RepoSession::open(root)?;
        let ctx = filter::load_context(&sess.paths)?;
        let ep_tip = epoch_log::latest_epoch_ref(root)
            .ok_or_else(|| anyhow::anyhow!("missing control-plane ref refs/mlsgit/epoch"))?;
        let epoch_chain =
            epoch_log::verify_epoch_chain(root, &ep_tip, &sess.group_id, sess.genesis())?;
        let live_epoch = ctx.epoch;
        let live_roster = epoch_chain
            .get(live_epoch as usize)
            .map(|(_, m)| m.roster.clone())
            .ok_or_else(|| anyhow::anyhow!("missing live MLS roster at epoch {}", live_epoch))?;
        Ok(Self {
            history: super::publication::local(root, &epoch_chain)?,
            config: sess.config,
            local_group_id: sess.group_id,
            identity: sess.identity,
            ctx,
            epoch_chain,
            live_epoch,
            live_roster,
        })
    }
}

/// Resolve named tips only. Detached HEAD, raw OIDs and ancestry expressions are history queries.
fn named_tip(root: &Path, rev: &str) -> anyhow::Result<Option<String>> {
    if mlsgit_tcb::seal::is_valid_git_oid_bytes(rev.as_bytes()) {
        return Ok(None);
    }
    let resolved = git::git_run(root, &["rev-parse", "--symbolic-full-name", "--verify", rev])?;
    let name = resolved.trim();
    if let Some(branch) = name.strip_prefix("refs/remotes/origin/") {
        return Ok(Some(format!("refs/heads/{branch}")));
    }
    Ok((name.starts_with("refs/heads/") || name.starts_with("refs/tags/")).then(|| name.to_owned()))
}

fn check_tip(
    root: &Path,
    history: &super::publication::History,
    name: Option<&str>,
    oid: &str,
    exact: bool,
) -> anyhow::Result<()> {
    let Some(name) = name else { return Ok(()) };
    let exact = exact || history.published.contains(oid) && history.view.heads.contains_key(name);
    if let Some(expected) = history.view.heads.get(name) {
        if expected == oid {
            return Ok(());
        }
        if !exact && git::git_run(root, &["merge-base", "--is-ancestor", expected, oid]).is_ok() {
            return Ok(());
        }
    } else if !exact {
        return Ok(());
    }
    anyhow::bail!("publication mismatch or rollback blocked on {name}: {oid}")
}

/// A local branch switch may visit its own published ancestor without declaring it current.
pub(super) fn verify_checkout(root: &Path) -> anyhow::Result<()> {
    let st = LoadedVerifyState::load(root)?;
    let oid = git::head_commit(root);
    if let Some(name) = named_tip(root, "HEAD")? {
        if let Some(tip) = st.history.view.heads.get(&name) {
            if tip != &oid
                && st.history.destinations.contains(&(name, oid.clone()))
                && git::git_run(root, &["merge-base", "--is-ancestor", &oid, tip]).is_ok()
            {
                verify_revision_loaded(root, &st, &oid, None, false, false)?;
                eprintln!("mlsgit: local branch is behind its published tip; run `mlsgit sync`");
                return Ok(());
            }
        }
    }
    verify_revision_loaded(root, &st, "HEAD", None, false, false).map(|_| ())
}

/// Verify a specific commit's `gpgsig` seal, MerkleDAG, ciphertext blobs, parents, rollback, and signer.
pub fn verify_revision(root: &Path, rev: &str, verbose: bool, json: bool) -> anyhow::Result<()> {
    crate::paths::MlsGitPaths::new(root).require_attached()?;
    verify_revision_for_ref(root, rev, None, verbose, json)
}

/// Verify a commit with an explicit `explicit_target_ref` (e.g. `Some("refs/heads/main")` from
/// `git-remote-mlsgit` / `sync` / `join`) to require an exact published tip
/// even when verifying staging refs or raw commit SHAs!
pub fn verify_revision_for_ref(
    root: &Path,
    rev: &str,
    explicit_target_ref: Option<&str>,
    verbose: bool,
    json: bool,
) -> anyhow::Result<()> {
    let loaded = LoadedVerifyState::load(root)?;
    verify_revision_loaded(root, &loaded, rev, explicit_target_ref, verbose, json).map(|_| ())
}

fn verify_revision_loaded(
    root: &Path,
    st: &LoadedVerifyState,
    rev: &str,
    explicit_target_ref: Option<&str>,
    verbose: bool,
    json: bool,
) -> anyhow::Result<crate::protocol::CommitAuth> {
    let config = &st.config;
    let local_group_id = &st.local_group_id;
    let identity = &st.identity;
    let ctx = &st.ctx;
    let oid = epoch_log::resolve_ref(root, rev).ok_or_else(|| anyhow::anyhow!("unknown commit"))?;
    let (parsed, seal) = parse_signed_commit(root, &oid)?;

    // Validate `rev:.mlsgit/config.toml` directly from the target commit (NOT just working tree)
    // so pre-checkout verification catches tampered config/genesis/ciphersuite BEFORE checkout!
    let rev_cfg_blob = git::show_rev_blob(root, &oid, ".mlsgit/config.toml")
        .map_err(|_| anyhow::anyhow!("commit {} is missing .mlsgit/config.toml", rev))?;
    let rev_cfg = RepoConfig::parse_bytes(&rev_cfg_blob)?;
    identity.verify_against_config(&rev_cfg)?;

    if seal.v != PROTOCOL_VERSION {
        anyhow::bail!("unsupported mlsgit seal version: {}", seal.v);
    }
    if let Some(ev_ep) = ctx.evicted_at {
        if seal.epoch >= ev_ep {
            return Err(mls::EvictedError(ev_ep).into());
        }
    }
    if seal.epoch > ctx.epoch {
        anyhow::bail!(
            "commit {} claims future epoch {} (local MLS state is at epoch {}; run `mlsgit sync`)",
            rev,
            seal.epoch,
            ctx.epoch
        );
    }
    let target = match explicit_target_ref {
        Some(name) => Some(name.to_owned()),
        None => named_tip(root, rev)?,
    };
    let exact = explicit_target_ref.is_some() || rev != "HEAD";
    check_tip(root, &st.history, target.as_deref(), &oid, exact)?;
    let (signer_name, auth) = verify_commit_seal_tree_and_msg(
        root,
        rev,
        &config.group_id,
        local_group_id,
        &parsed,
        &seal,
        &st.epoch_chain,
        st.live_epoch,
        &st.live_roster,
        st.history.published.contains(&oid),
        TreeValidation::Full(ctx),
    )?;

    if json {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "rev": rev,
                "author_id": seal.author_id,
                "author_name": signer_name,
                "epoch": seal.epoch,
                "files": seal.file_count,
                "merkle_root": seal.root_hash,
            })
        );
    } else if verbose {
        println!("Verification OK ({})", rev);
        println!("  Author:      {} ({})", signer_name, seal.author_id);
        println!("  Epoch:       {}", seal.epoch);
        println!("  Files:       {}", seal.file_count);
        println!("  Merkle root: {}", seal.root_hash);
    }
    Ok(auth)
}

/// Validate every new commit at its first publication, not at the reader's current epoch.
pub(super) fn verify_import(
    root: &Path,
    parent: &str,
    tip: &str,
    chain: &mlsgit_publication::Chain,
    epoch: usize,
    published: &mut std::collections::HashSet<String>,
) -> anyhow::Result<()> {
    let mut graph = CodeImport {
        root,
        bootstrap: parent == chain[0].0,
        chain,
        epoch,
        gid: B64.decode(&chain[epoch].1.group_id)?,
        published,
    };
    crate::protocol::walk_import(&mut graph, tip.to_owned())
}

struct CodeImport<'a> {
    root: &'a Path,
    bootstrap: bool,
    chain: &'a mlsgit_publication::Chain,
    epoch: usize,
    gid: Vec<u8>,
    published: &'a mut std::collections::HashSet<String>,
}

impl crate::protocol::ImportGraph<String, anyhow::Error> for CodeImport<'_> {
    fn known(&self, id: &String) -> bool {
        self.published.contains(id)
    }

    fn mark(&mut self, id: String) {
        self.published.insert(id);
    }

    fn verify(&self, id: &String) -> anyhow::Result<Vec<String>> {
        let root = self.root;
        let chain = self.chain;
        let meta = &chain[self.epoch].1;
        let sha = id.as_str();
        let raw = git::show_rev_blob(root, sha, ".mlsgit/config.toml")
            .map_err(|_| anyhow::anyhow!("missing .mlsgit/config.toml on publication commit {sha}"))?;
        let cfg = RepoConfig::parse_bytes(&raw)?;
        anyhow::ensure!(
            cfg.group_id == meta.group_id && cfg.genesis_oid == chain[0].0,
            "publication config mismatch"
        );
        let (parsed, seal) = parse_signed_commit(root, sha)?;
        verify_commit_seal_tree_and_msg(
            root,
            sha,
            &meta.group_id,
            &self.gid,
            &parsed,
            &seal,
            chain,
            meta.epoch,
            &meta.roster,
            false,
            TreeValidation::Stateless,
        )?;
        let msg = commit_message_body(&parsed.unsigned_payload).unwrap_or("");
        let msg_ep_opt = validate_encrypted_commit_message(msg, &meta.group_id, None)
            .map_err(anyhow::Error::msg)?;
        let req_ep = meta.epoch;
        let seal_ep = seal.epoch;
        let label = "publication";
        let short = &sha[..8];
        let mut changed_files: Vec<(String, Vec<u64>)> = Vec::new();
        let changed = git::git_run(
            root,
            &[
                "diff-tree",
                "-z",
                "-m",
                "--no-commit-id",
                "--name-only",
                "-r",
                "--diff-filter=AM",
                "--root",
                sha,
            ],
        )?;
        let mut seen_paths = std::collections::HashSet::new();
        for fpath in changed
            .split('\0')
            .filter(|p| !p.is_empty() && git::is_content_file(p))
        {
            if !seen_paths.insert(fpath) {
                continue;
            }
            let blob = git::show_rev_blob(root, sha, fpath)?;
            let blob_str = std::str::from_utf8(&blob)
                .map_err(|_| anyhow::anyhow!("{} blocked commit {}: non-UTF8 ciphertext in '{}'", label, short, fpath))?;
            let cur_raw: Vec<&str> = blob_str
                .split(mlsgit_tcb::DELTA_SEPARATOR)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            let all_epochs = delta::block_epochs(&blob)?;
            let parent_blobs: Vec<String> = parsed
                .parents
                .iter()
                .filter_map(|p| git::show_rev_blob(root, p, fpath).ok())
                .filter_map(|b| String::from_utf8(b).ok())
                .collect();
            let parent_raw: Vec<Vec<&str>> = parent_blobs
                .iter()
                .map(|s| {
                    s.split(mlsgit_tcb::DELTA_SEPARATOR)
                        .map(str::trim)
                        .filter(|part| !part.is_empty())
                        .collect()
                })
                .collect();
            let new_epochs =
                crate::policy::uninherited_block_epochs(&cur_raw, &all_epochs, &parent_raw);
            if !new_epochs.is_empty() {
                changed_files.push((fpath.to_string(), new_epochs));
            }
        }
        if let Err(err) = crate::policy::validate_outgoing_commit_freshness(
            req_ep,
            seal_ep,
            msg_ep_opt,
            &changed_files,
        ) {
            match err {
                crate::policy::OutgoingFreshnessError::StaleSeal {
                    seal_epoch,
                    required_epoch,
                } => {
                    anyhow::bail!(
                        "{} blocked commit {}: encrypted at stale epoch {} < current epoch {} (removed members could read it); re-encrypt/rebase after `mlsgit sync` before pushing",
                        label, short, seal_epoch, required_epoch
                    );
                }
                crate::policy::OutgoingFreshnessError::StaleCommitMessage {
                    msg_epoch,
                    required_epoch,
                } => {
                    anyhow::bail!(
                        "{} blocked commit {}: encrypted commit message is still at stale epoch {} < current epoch {} (rebased message reuse — removed members could read it!); re-encrypt via `git commit --amend` before pushing",
                        label, short, msg_epoch, required_epoch
                    );
                }
                crate::policy::OutgoingFreshnessError::StaleBlobBlock {
                    file_path,
                    block_epoch,
                    required_epoch,
                } => {
                    anyhow::bail!(
                        "{} blocked commit {}: modified file '{}' contains block encrypted at stale epoch {} < current epoch {} (unpushed base or rebased/amended/merged blob reuse — removed members could read it!)\n\
                         Re-encrypt before pushing: git rm --cached -f -- '{}' && git add -- '{}' && git commit --amend --no-edit",
                        label, short, file_path, block_epoch, required_epoch, file_path, file_path
                    );
                }
            }
        }
        let mut parents = parsed.parents;
        // Only the bootstrap publication may end at verified pre-init history.
        if self.bootstrap {
            parents.retain(|p| ever_had_mlsgit_config(root, p));
        }
        Ok(parents)
    }
}

pub(super) fn verify_import_content(
    root: &Path,
    sha: &str,
    ctx: &FilterContext,
) -> anyhow::Result<()> {
    let (parsed, seal) = parse_signed_commit(root, sha)?;
    inspect_tree(
        root,
        &parsed.tree,
        TreeValidation::Full(ctx),
        Some(seal.epoch),
    )?;
    Ok(())
}

pub fn verify_commit_range(
    root: &Path,
    shas: &[String],
    tip: &str,
    name: &str,
) -> anyhow::Result<()> {
    let st = LoadedVerifyState::load(root)?;
    verify_revision_loaded(root, &st, tip, Some(name), false, false)?;
    for sha in shas {
        if st.history.published.contains(sha) {
            verify_revision_loaded(root, &st, sha, None, false, false)?;
        } else if ever_had_mlsgit_config(root, sha) {
            anyhow::bail!("unpublished ancestor {sha}");
        }
    }
    Ok(())
}

/// Stateless audit for CI / bare Git servers (no private keys needed).
pub fn audit(root: &Path, rev_or_range: &str, full_history: bool) -> anyhow::Result<usize> {
    audit_with_pins(root, rev_or_range, full_history, None, None)
}

/// Stateless audit with optional external CI trust anchors (`--expect-group-id`, `--expect-genesis`).
pub fn audit_with_pins(
    root: &Path,
    rev_or_range: &str,
    full_history: bool,
    expect_group_id: Option<&str>,
    expect_genesis: Option<&str>,
) -> anyhow::Result<usize> {
    if expect_group_id.is_none() || expect_genesis.is_none() {
        eprintln!(
            "mlsgit warning: auditing without both --expect-group-id and --expect-genesis trusts .mlsgit/config.toml from the repository (pin both in CI to block full-repo replacement)"
        );
    }
    let shas: Vec<String> = if rev_or_range.contains("..") || full_history {
        git::git_run(root, &["rev-list", rev_or_range])
            .map_err(|_| {
                anyhow::anyhow!(
                    "revision '{}' not found (repository or branch may have no commits yet)",
                    rev_or_range
                )
            })?
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect()
    } else {
        vec![git::git_run(root, &["rev-parse", "--verify", rev_or_range])
            .map_err(|_| {
                anyhow::anyhow!(
                    "revision '{}' not found (repository or branch may have no commits yet)",
                    rev_or_range
                )
            })?
            .trim()
            .to_string()]
    };

    if shas.is_empty() {
        println!("Audit OK (0 commits in range)");
        return Ok(0);
    }

    let cfg_blob = git::show_rev_blob(root, &shas[0], ".mlsgit/config.toml")
        .map_err(|_| anyhow::anyhow!("audit failed: missing .mlsgit/config.toml on {}", &shas[0][..8.min(shas[0].len())]))?;
    let cfg = RepoConfig::parse_bytes(&cfg_blob)?;
    if let Some(exp_gid) = expect_group_id.filter(|s| !s.is_empty()) {
        if cfg.group_id != exp_gid {
            anyhow::bail!(
                "audit failed: .mlsgit/config.toml group_id '{}' does not match --expect-group-id '{}'",
                cfg.group_id,
                exp_gid
            );
        }
    }
    let pinned_genesis = match expect_genesis.filter(|s| !s.is_empty()) {
        Some(exp_gen) => {
            if cfg.genesis_oid != exp_gen {
                anyhow::bail!(
                    "audit failed: .mlsgit/config.toml genesis_oid '{}' does not match --expect-genesis '{}'",
                    cfg.genesis_oid,
                    exp_gen
                );
            }
            exp_gen
        }
        None => {
            if cfg.genesis_oid.is_empty() {
                anyhow::bail!(
                    "audit failed: .mlsgit/config.toml is missing required genesis_oid (refusing unpinned control plane)"
                );
            }
            cfg.genesis_oid.as_str()
        }
    };
    let gid = cfg.group_id_bytes()?;
    let epoch_chain = match epoch_log::latest_epoch_ref(root) {
        Some(tip) => epoch_log::verify_epoch_chain(root, &tip, &gid, Some(pinned_genesis))?,
        None => {
            anyhow::bail!(
                "audit failed: missing refs/mlsgit/epoch (fetch it in CI with: git fetch origin refs/mlsgit/epoch:refs/mlsgit/epoch)"
            );
        }
    };
    let history = super::publication::local(root, &epoch_chain)?;
    let target = if rev_or_range.contains("..") {
        None
    } else {
        named_tip(root, rev_or_range)?
    };
    check_tip(root, &history, target.as_deref(), &shas[0], true)
        .map_err(|e| anyhow::anyhow!("audit failed: {e}"))?;
    let latest_epoch = epoch_chain.last().map(|(_, m)| m.epoch).unwrap_or(0);
    let latest_roster = epoch_chain.last().map(|(_, m)| m.roster.as_slice()).unwrap_or(&[]);

    for sha in &shas {
        let short = &sha[..8.min(sha.len())];
        // Validate `.mlsgit/config.toml` on EVERY commit in the audited range (not just `shas[0]`)!
        let sha_cfg_blob = git::show_rev_blob(root, sha, ".mlsgit/config.toml")
            .map_err(|_| anyhow::anyhow!("audit failed on {}: missing .mlsgit/config.toml", short))?;
        let sha_cfg = RepoConfig::parse_bytes(&sha_cfg_blob)
            .map_err(|e| anyhow::anyhow!("audit failed on {}: invalid .mlsgit/config.toml ({})", short, e))?;
        if sha_cfg.group_id != cfg.group_id {
            anyhow::bail!(
                "audit failed on {}: .mlsgit/config.toml group_id mismatch (commit={}, repo={})",
                short, sha_cfg.group_id, cfg.group_id
            );
        }
        if sha_cfg.genesis_oid != pinned_genesis {
            anyhow::bail!(
                "audit failed on {}: .mlsgit/config.toml genesis_oid mismatch (commit='{}', pinned='{}')",
                short, sha_cfg.genesis_oid, pinned_genesis
            );
        }
        let (parsed, seal) = parse_signed_commit(root, sha)
            .map_err(|e| anyhow::anyhow!("audit failed on {}: {}", short, e))?;
        anyhow::ensure!(
            history.published.contains(sha),
            "audit failed: unpublished commit {sha}"
        );
        verify_commit_seal_tree_and_msg(
            root,
            sha,
            &cfg.group_id,
            &gid,
            &parsed,
            &seal,
            &epoch_chain,
            latest_epoch,
            latest_roster,
            true,
            TreeValidation::Stateless,
        )
        .map_err(|e| anyhow::anyhow!("audit failed on {}: {}", short, e))?;
    }

    println!(
        "Audit OK ({} commit(s) in range checked — all content encrypted, valid Ed25519 seals & Merkle roots; control plane verified)",
        shas.len()
    );
    Ok(shas.len())
}

pub fn verify_content<'a>(
    root: &Path,
    commits: impl Iterator<Item = &'a String>,
) -> anyhow::Result<()> {
    let ctx = filter::load_context(&crate::paths::MlsGitPaths::new(root))?;
    for oid in commits {
        verify_import_content(root, oid, &ctx)?;
    }
    Ok(())
}
