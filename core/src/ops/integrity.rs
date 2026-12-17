use sha2::{Digest, Sha256};
use std::{cell::RefCell, collections::HashMap, path::Path, rc::Rc};

use base64::{engine::general_purpose::STANDARD as B64, Engine};

use crate::config::{LocalIdentity, RepoConfig, PROTOCOL_VERSION};
use crate::crypto::{
    compute_leaf_with_mode, parse_git_commit, seal_payload_v3, verify_ed25519,
    CommitSeal, LeafKind,
};
use crate::delta;
use crate::epoch_log;
use crate::filter::{self, FilterContext};
use crate::git;
use crate::mls::{self, SqliteProvider};

/// Command-local Git objects and validation evidence; never retain decrypted output or keys.
pub(super) struct Replay {
    pub objects: git::ObjectReader,
    recent: HashMap<String, (&'static str, Rc<Vec<u8>>)>,
    retained: usize,
    trees: git::Trees,
    pub snapshot: Option<super::merkle::Snapshot>,
    content: HashMap<String, Content>,
}

impl Replay {
    pub fn open(root: &Path) -> anyhow::Result<Self> {
        Ok(Self {
            objects: git::ObjectReader::open(root)?,
            recent: HashMap::new(),
            retained: 0,
            trees: Default::default(),
            snapshot: None,
            content: HashMap::new(),
        })
    }

    fn file(&mut self, tree: &str, path: &str) -> anyhow::Result<Option<(&'static str, String)>> {
        self.trees.file(&mut self.objects, tree, path)
    }

    // Only immutable OIDs. Eviction costs another read, never a skipped check.
    fn read(&mut self, kind: &'static str, id: &str) -> anyhow::Result<Rc<Vec<u8>>> {
        if let Some((actual, data)) = self.recent.get(id) {
            anyhow::ensure!(*actual == kind, "expected {kind} {id}, found {actual}");
            return Ok(data.clone());
        }
        let data = Rc::new(self.objects.read(kind, id)?);
        const LIMIT: usize = 32 * 1024 * 1024;
        let cost = data.capacity().saturating_add(id.len() + 64);
        if cost <= LIMIT {
            if self.retained + cost > LIMIT {
                self.recent.clear();
                self.retained = 0;
            }
            self.retained += cost;
            self.recent.insert(id.to_owned(), (kind, data.clone()));
        }
        Ok(data)
    }
}

struct Content {
    path: String,
    digest: [u8; 32],
    highest: u64,
}

impl Content {
    fn check(&self, path: &str, digest: &[u8; 32], seal: u64) -> anyhow::Result<()> {
        anyhow::ensure!(
            crate::protocol::reuse_content(
                path.as_bytes(),
                self.path.as_bytes(),
                digest,
                &self.digest,
                self.highest,
                seal
            ),
            "content changed, path mismatch or block newer than seal: {path}"
        );
        Ok(())
    }
}

enum TreeValidation<'a> {
    // Only signing can carry an opaque version. Direct verification always opens every file.
    Files(
        &'a FilterContext,
        Option<(&'a super::publication::History, &'a [String])>,
    ),
    Publication {
        outgoing: Option<&'a FilterContext>,
        parent_trees: &'a [String],
        changes: &'a mut crate::policy::Outgoing,
    },
}

/// Shared tree validator & domain-separated SHA-256 MerkleDAG builder for `sign`, `verify`, and `audit`.
/// Every content file MUST be encrypted (only strict hardcoded metadata files are unencrypted).
fn inspect_tree(
    replay: &mut Replay,
    root: &Path,
    tree_oid: &str,
    mut mode: TreeValidation<'_>,
    ceiling: u64,
) -> anyhow::Result<(String, usize)> {
    // Signing supplies only a snapshot matching its first parent. Publication
    // compares an arbitrary Merkle base against all actual parent trees.
    let previous = replay.snapshot.as_ref().filter(|s| s.ceiling <= ceiling);
    let edits = match (&mode, previous) {
        (TreeValidation::Files(_, Some(_)), Some(old)) => replay.trees.edits(
            &mut replay.objects, tree_oid, Some(&old.tree), std::slice::from_ref(&old.tree),
        )?,
        (TreeValidation::Files(..), _) => None,
        (TreeValidation::Publication { parent_trees, .. }, old) => replay.trees.edits(
            &mut replay.objects, tree_oid, old.map(|s| s.tree.as_str()), parent_trees,
        )?,
    };
    let mut base = None;
    let entries = if let Some(edits) = edits {
        if previous.is_some() {
            base = replay.snapshot.take().map(|s| (s, edits.removed));
        }
        edits.files
    } else {
        // Direct verification or a deep tree requiring recursive Git enumeration.
        let mut parents = HashMap::<String, Vec<String>>::new();
        if let TreeValidation::Publication { parent_trees, .. } = &mode {
            for tree in *parent_trees {
                for (_, oid, path) in git::ls_tree_entries_with_oid(root, tree)? {
                    parents.entry(path).or_default().push(oid);
                }
            }
        }
        git::ls_tree_entries_with_oid(root, tree_oid)?
            .into_iter()
            .map(|row| {
                let ids = parents.remove(&row.2).unwrap_or_default();
                (row, ids)
            })
            .collect()
    };
    let mut leaves = Vec::new();
    let mut content_count = 0usize;

    for (entry @ (file_mode, blob_oid, path), ids) in &entries {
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
            let blob = replay.read("blob", blob_oid)?;
            let digest = Sha256::digest(blob.as_slice()).into();
            leaves.push(crate::seal::leaf_from_digest(
                LeafKind::File,
                file_mode,
                path,
                digest,
            ));
            content_count += 1;
            let epochs = match &mut mode {
                TreeValidation::Files(ctx, carry) => {
                    let mut checked = filter::validate_ciphertext(ctx, path, &blob);
                    if let Err(error) = &checked {
                        if let Ok(structural) = delta::validate_ciphertext_structure(&blob, path) {
                            let Some((history, parents)) = carry else {
                                anyhow::bail!("cannot authenticate '{path}': {error}");
                            };
                            anyhow::ensure!(
                                carried(replay, history, parents, entry)?,
                                "cannot authenticate new version of '{path}': {error}"
                            );
                            checked = Ok(structural);
                        }
                    }
                    checked.map_err(|e| {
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
                    })?.1
                }
                TreeValidation::Publication { changes, outgoing, .. } => {
                    let prior = replay.content.get(blob_oid);
                    if let Some(checked) = prior {
                        checked.check(path, &digest, ceiling)?;
                        if ids.contains(blob_oid) {
                            changes.inherited(1);
                            continue;
                        }
                    }
                    // A reintroduction still needs its exact new suffix, even on a content hit.
                    let (blocks, epochs) = match outgoing {
                        Some(ctx) if !ids.contains(blob_oid) => {
                            filter::validate_ciphertext(ctx, path, &blob)
                        }
                        _ => delta::validate_ciphertext_structure(&blob, path),
                    }.map_err(|e| anyhow::anyhow!("unencrypted or invalid content file '{path}': {e}"))?;
                    if ids.contains(blob_oid) {
                        changes.inherited(1);
                    } else {
                        let mut prior = Vec::new();
                        for oid in ids {
                            prior.push(replay.read("blob", oid)?);
                        }
                        let mut prefixes = Vec::new();
                        for raw in &prior {
                            prefixes.push(std::str::from_utf8(raw)?.split(mlsgit_tcb::DELTA_SEPARATOR).collect());
                        }
                        changes.add(path, &blocks, &epochs, &prefixes)?;
                    }
                    epochs
                }
            };
            let highest = epochs
                .into_iter()
                .max()
                .ok_or_else(|| anyhow::anyhow!("empty ciphertext"))?;
            anyhow::ensure!(highest <= ceiling, "file '{path}' contains block encrypted at epoch {highest} > commit seal epoch {ceiling}");
            if matches!(mode, TreeValidation::Publication { .. }) {
                replay
                    .content
                    .entry(blob_oid.clone())
                    .or_insert_with(|| Content {
                        path: path.clone(),
                        digest,
                        highest,
                    });
            }
        } else if git::is_merkle_meta_file(path) {
            let blob = replay.read("blob", blob_oid)?;
            leaves.push(compute_leaf_with_mode(LeafKind::Meta, file_mode, path, &blob));
        }
    }

    let snapshot = if let Some((old, removed)) = base {
        let updated = old.update(tree_oid, ceiling, leaves, removed)?;
        let skipped = updated
            .files
            .checked_sub(content_count)
            .ok_or_else(|| anyhow::anyhow!("invalid incremental file count"))?;
        if let TreeValidation::Publication { changes, .. } = mode {
            changes.inherited(skipped);
        }
        updated
    } else {
        super::merkle::Snapshot::build(tree_oid, ceiling, content_count, leaves)?
    };
    let result = (snapshot.root(), snapshot.files);
    replay.snapshot = Some(snapshot);
    Ok(result)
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
    index: &super::index::Index,
    live_epoch: u64,
    live_roster: &[crate::archive::ArchivedMember],
    published: bool,
) -> anyhow::Result<(String, crate::protocol::CommitAuth)> {
    let payload = seal_payload_v3(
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
    let historical;
    let hist_member = if seal.epoch == live_epoch {
        live_member
    } else {
        historical = index.meta(seal.epoch)?;
        historical
            .roster
            .iter()
            .find(|r| r.member_id == seal.author_id)
    };

    // Live key can only authorize `seal.epoch` if that EXACT key was the author's key at `seal.epoch`
    // (blocks a rotated key from backdating a new commit to claim an older pre-rotation `seal.epoch`!).
    let live_key_matches_seal_epoch = match (live_member, hist_member) {
        (Some(m), Some(hm)) => m.signature_key == hm.signature_key,
        _ => false,
    };
    let live_sig_ok = match live_member {
        Some(m) if live_key_matches_seal_epoch => verify_ed25519(&m.signature_key, &payload, &sig_bytes)?,
        _ => false,
    };
    let hist_sig_ok = match hist_member {
        Some(_) if live_key_matches_seal_epoch => live_sig_ok,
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
    replay: &mut Replay,
    root: &Path,
    rev: &str,
    seal_epoch: u64,
    parents: &[String],
) -> anyhow::Result<()> {
    for parent_sha in parents {
        let p_raw = replay.read("commit", parent_sha)?;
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
    auth_ctx: Option<(&[u8], u64, &super::index::Index)>,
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
        if let Some((group_id, seal_epoch, index)) = auth_ctx {
            if env.epoch > seal_epoch {
                return Err("commit message box envelope epoch exceeds commit seal epoch");
            }
            let ep_meta = index
                .meta(env.epoch)
                .map_err(|_| "commit message box envelope epoch not found on refs/mlsgit/epoch")?;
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
    signed_commit(rev, parse_git_commit(&git::cat_file_commit(root, rev)?)?)
}

fn signed_commit(
    rev: &str,
    parsed: mlsgit_tcb::seal::ParsedCommit,
) -> anyhow::Result<(mlsgit_tcb::seal::ParsedCommit, CommitSeal)> {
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
    replay: &mut Replay,
    root: &Path,
    rev: &str,
    expected_group_id_b64: &str,
    group_id: &[u8],
    parsed: &mlsgit_tcb::seal::ParsedCommit,
    seal: &CommitSeal,
    index: &super::index::Index,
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
    verify_parents_monotonic(replay, root, rev, seal.epoch, &parsed.parents)?;
    let (signer_name, auth) = verify_commit_seal_sig(
        root,
        rev,
        group_id,
        seal,
        &parsed.unsigned_payload,
        index,
        live_epoch,
        live_roster,
        published,
    )?;
    let (computed_root, content_count) =
        inspect_tree(replay, root, &parsed.tree, tree_mode, seal.epoch)?;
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
        Some((group_id, seal.epoch, index)),
    ) {
        anyhow::bail!("commit {} failed commit-message check: {}", rev, reason);
    }
    Ok((signer_name, auth))
}

// On a failed open, require byte-for-byte continuity at this path through local
// first parents back to a published version. No copies, reintroductions or deltas.
fn carried(
    replay: &mut Replay,
    history: &super::publication::History,
    parents: &[String],
    (mode, oid, path): &git::TreeEntry,
) -> anyhow::Result<bool> {
    let mut next = parents.first().cloned();
    while let Some(id) = next {
        let parent = parse_git_commit(&replay.read("commit", &id)?)?;
        if !replay
            .file(&parent.tree, path)?
            .is_some_and(|(m, id)| m == mode && id == *oid)
        {
            return Ok(false);
        }
        if history.contains(&id)? {
            return Ok(true);
        }
        next = parent.parents.into_iter().next();
    }
    Ok(false)
}

/// Sign a Git commit payload (invoked via `gpg.program`), enforcing file & commit-message airlocks
/// and verifying sealed parent commits so forged server branches cannot be laundered.
pub fn sign_commit(root: &Path, commit_payload: &[u8]) -> anyhow::Result<String> {
    let parsed = parse_git_commit(commit_payload)?;
    let sess = super::RepoSession::open(root)?;
    sess.paths.require_attached()?;
    let mut st = LoadedVerifyState::from_session(sess)?;
    let sess = &st.session;
    let paths = &sess.paths;
    let config = &sess.config;
    let group_id = &sess.group_id;
    let current = st.ctx.evicted_at.is_none() && st.history.epoch_meta.epoch == st.ctx.epoch;
    let mut replay = Replay::open(root)?;
    for parent in &parsed.parents {
        let parent_has_config = git::show_rev_blob(root, parent, ".mlsgit/config.toml").is_ok();
        if !parent_has_config && (parsed.parents.len() > 1 || ever_had_mlsgit_config(root, parent)) {
            anyhow::bail!(
                "refusing to sign commit with unsigned parent {} lacking .mlsgit/config.toml (C_bridge ciphertext laundering rejected)",
                &parent[..8.min(parent.len())]
            );
        }
        if parent_has_config && current && st.history.contains(parent)? {
            let tree = parse_git_commit(&replay.read("commit", parent)?)?.tree;
            // A snapshot from a sibling cannot authorize importing its unreadable files.
            if parsed.parents.first() == Some(parent) {
                replay.snapshot = st
                    .history
                    .snapshot
                    .take()
                    .filter(|s| s.tree == tree && s.ceiling <= st.ctx.epoch);
            }
        } else if parent_has_config {
            let purpose = if current {
                Purpose::SigningParent
            } else {
                Purpose::Read
            };
            verify_revision_loaded(root, &st, parent, None, purpose, false, false).map_err(
                |e| {
                    anyhow::anyhow!(
                        "refusing to sign commit on top of unverified parent {}: {}",
                        &parent[..8.min(parent.len())],
                        e
                    )
                },
            )?;
        }
    }

    let ctx = &st.ctx;
    if paths.state_dir().join("mls.sqlite.bak").try_exists()? {
        anyhow::bail!(
            "refusing to sign commit while a previous epoch push is unresolved (mls.sqlite.bak exists); run `mlsgit sync` once online first"
        );
    }
    let (root_hash, content_count) = inspect_tree(
        &mut replay,
        root,
        &parsed.tree,
        TreeValidation::Files(ctx, current.then_some((&st.history, &parsed.parents))),
        ctx.epoch,
    )?;
    replay.objects.finish()?;

    let msg_body = commit_message_body(&parsed.unsigned_payload).unwrap_or("");
    let tip = epoch_log::latest_epoch_ref(root).ok_or_else(|| anyhow::anyhow!("missing epoch"))?;
    anyhow::ensure!(
        st.history.epoch_oid == tip,
        "epoch changed while signing; retry"
    );
    let sign_auth_ctx = Some((group_id.as_slice(), ctx.epoch, &st.history.index));
    if let Err(reason) = validate_encrypted_commit_message(msg_body, &config.group_id, sign_auth_ctx) {
        anyhow::bail!(
            "refusing to sign commit ({}; did you pass --no-verify or override core.hooksPath?).\nDrop --no-verify so mlsgit's commit-msg hook encrypts it, or if you must skip other hooks:\n  git commit --no-verify -m \"mlsgit:box:$(printf 'your message' | mlsgit box --context mlsgit-commit-msg-v1)\"",
            reason
        );
    }

    let identity = LocalIdentity::read(&paths.identity_toml())?;
    let provider = SqliteProvider::open(&paths.mls_sqlite(), &sess.storage_key)?;
    let keys = mls::load_signing_keys(&provider, &identity.public_key_bytes()?)?;

    let payload = seal_payload_v3(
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
pub(super) fn verify(root: &Path) -> anyhow::Result<()> {
    verify_revision(root, "HEAD", true, false)
}

struct LoadedVerifyState {
    history: super::publication::History,
    session: super::RepoSession,
    ctx: FilterContext,
    live_epoch: u64,
    live_roster: Vec<crate::archive::ArchivedMember>,
}

impl LoadedVerifyState {
    fn load(root: &Path) -> anyhow::Result<Self> {
        Self::from_session(super::RepoSession::open(root)?)
    }

    fn from_session(sess: super::RepoSession) -> anyhow::Result<Self> {
        let ctx = filter::load_session(&sess)?;
        let history = super::publication::pinned(&sess)?;
        let live_epoch = ctx.epoch;
        let live_roster = history.index.meta(live_epoch)?.roster;
        Ok(Self {
            history,
            session: sess,
            ctx,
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
    let exact = exact || history.contains(oid)? && history.view.heads.contains_key(name);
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
                && st.history.destination(&name, &oid)?
                && git::git_run(root, &["merge-base", "--is-ancestor", &oid, tip]).is_ok()
            {
                verify_revision_loaded(root, &st, &oid, None, Purpose::Read, false, false)?;
                eprintln!("mlsgit: local branch is behind its published tip; run `mlsgit sync`");
                return Ok(());
            }
        }
    }
    verify_revision_loaded(root, &st, "HEAD", None, Purpose::Read, false, false).map(|_| ())
}

/// Verify a specific commit's `gpgsig` seal, MerkleDAG, ciphertext blobs, parents, rollback, and signer.
pub fn verify_revision(root: &Path, rev: &str, verbose: bool, json: bool) -> anyhow::Result<()> {
    crate::paths::MlsGitPaths::new(root).require_attached()?;
    verify_revision_for_ref(root, rev, None, verbose, json)
}

/// Verify a commit with an explicit `explicit_target_ref` (e.g. `Some("refs/heads/main")` from
/// `git-remote-mlsgit` / `sync` / `join`) to require an exact published tip
/// even when verifying staging refs or raw commit SHAs!
pub(super) fn verify_revision_for_ref(
    root: &Path,
    rev: &str,
    explicit_target_ref: Option<&str>,
    verbose: bool,
    json: bool,
) -> anyhow::Result<()> {
    let loaded = LoadedVerifyState::load(root)?;
    verify_revision_loaded(
        root,
        &loaded,
        rev,
        explicit_target_ref,
        Purpose::Read,
        verbose,
        json,
    )
    .map(|_| ())
}

enum Purpose {
    Read,
    SigningParent,
}

fn verify_revision_loaded(
    root: &Path,
    st: &LoadedVerifyState,
    rev: &str,
    explicit_target_ref: Option<&str>,
    purpose: Purpose,
    verbose: bool,
    json: bool,
) -> anyhow::Result<crate::protocol::CommitAuth> {
    let config = &st.session.config;
    let local_group_id = &st.session.group_id;
    let identity = &st.session.identity;
    let ctx = &st.ctx;
    let oid = epoch_log::resolve_ref(root, rev).ok_or_else(|| anyhow::anyhow!("unknown commit"))?;
    let mut replay = Replay::open(root)?;
    let (parsed, seal) = signed_commit(&oid, parse_git_commit(&replay.read("commit", &oid)?)?)?;

    // Validate `rev:.mlsgit/config.toml` directly from the target commit (NOT just working tree)
    // so pre-checkout verification catches tampered config/genesis/ciphersuite BEFORE checkout!
    let (_, cfg_oid) = replay
        .file(&parsed.tree, ".mlsgit/config.toml")?
        .ok_or_else(|| anyhow::anyhow!("commit {} is missing .mlsgit/config.toml", rev))?;
    let rev_cfg_blob = replay.read("blob", &cfg_oid)?;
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
        &mut replay,
        root,
        rev,
        &config.group_id,
        local_group_id,
        &parsed,
        &seal,
        &st.history.index,
        st.live_epoch,
        &st.live_roster,
        st.history.contains(&oid)?,
        TreeValidation::Files(
            ctx,
            matches!(purpose, Purpose::SigningParent).then_some((&st.history, &parsed.parents)),
        ),
    )?;
    replay.objects.finish()?;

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
#[allow(clippy::too_many_arguments)]
pub(super) fn verify_import(
    replay: &mut Replay,
    root: &Path,
    parent: &str,
    tip: &str,
    chain: &mlsgit_publication::Chain,
    epoch: usize,
    published: &mut std::collections::HashSet<String>,
    index: &super::index::Index,
    outgoing: Option<&FilterContext>,
) -> anyhow::Result<()> {
    let mut graph = CodeImport {
        replay: RefCell::new(replay),
        root,
        bootstrap: parent == index.genesis,
        chain,
        epoch,
        gid: B64.decode(&chain[0].1.group_id)?,
        published,
        index,
        failed: std::cell::Cell::new(false),
        outgoing,
    };
    crate::protocol::walk_import(&mut graph, tip.to_owned())
}

struct CodeImport<'a> {
    // Verification can populate the read cache, but only mark() changes the verified set.
    replay: RefCell<&'a mut Replay>,
    root: &'a Path,
    bootstrap: bool,
    chain: &'a mlsgit_publication::Chain,
    epoch: usize,
    gid: Vec<u8>,
    published: &'a mut std::collections::HashSet<String>,
    index: &'a super::index::Index,
    failed: std::cell::Cell<bool>,
    outgoing: Option<&'a FilterContext>,
}

impl crate::protocol::ImportGraph<String, anyhow::Error> for CodeImport<'_> {
    fn known(&self, id: &String) -> bool {
        self.published.contains(id)
            || self.index.code(id).unwrap_or_else(|_| {
                self.failed.set(true);
                false
            })
    }

    fn mark(&mut self, id: String) {
        self.published.insert(id);
    }

    fn verify(&self, id: &String) -> anyhow::Result<Vec<String>> {
        anyhow::ensure!(!self.failed.get(), "invalid publication index");
        let root = self.root;
        let chain = self.chain;
        let meta = &mlsgit_publication::at(chain, self.epoch as u64)
            .ok_or_else(|| anyhow::anyhow!("unknown import epoch"))?
            .1;
        let sha = id.as_str();
        let mut replay = self.replay.borrow_mut();
        let parsed = parse_git_commit(&replay.read("commit", sha)?)?;
        let (_, config) = replay
            .file(&parsed.tree, ".mlsgit/config.toml")?
            .ok_or_else(|| {
                anyhow::anyhow!("missing .mlsgit/config.toml on publication commit {sha}")
            })?;
        let raw = replay.read("blob", &config)?;
        let cfg = RepoConfig::parse_bytes(&raw)?;
        anyhow::ensure!(
            cfg.group_id == meta.group_id && cfg.genesis_oid == self.index.genesis,
            "publication config mismatch"
        );
        let (parsed, seal) = signed_commit(sha, parsed)?;
        // Pre-init parents supply neither encrypted history nor inherited blocks.
        let mut changes = crate::policy::Outgoing::default();
        let mut parent_trees = Vec::new();
        let mut parents_to_verify = Vec::new();
        for parent in &parsed.parents {
            if self.bootstrap
                && replay
                    .objects
                    .blob(root, parent, ".mlsgit/config.toml")?
                    .is_none()
                && !ever_had_mlsgit_config(root, parent)
            {
                continue;
            }
            let commit = parse_git_commit(&replay.read("commit", parent)?)?;
            parent_trees.push(commit.tree);
            parents_to_verify.push(parent.clone());
        }
        verify_commit_seal_tree_and_msg(
            &mut replay,
            root,
            sha,
            &meta.group_id,
            &self.gid,
            &parsed,
            &seal,
            self.index,
            meta.epoch,
            &meta.roster,
            false,
            TreeValidation::Publication {
                parent_trees: &parent_trees,
                changes: &mut changes,
                outgoing: self.outgoing,
            },
        )?;
        let msg = commit_message_body(&parsed.unsigned_payload).unwrap_or("");
        let msg_ep_opt = validate_encrypted_commit_message(msg, &meta.group_id, None)
            .map_err(anyhow::Error::msg)?;
        let req_ep = meta.epoch;
        let seal_ep = seal.epoch;
        let label = "publication";
        let short = &sha[..8];
        anyhow::ensure!(changes.file_count() == seal.file_count, "incomplete freshness inspection");
        if let Err(err) = changes.check(req_ep, seal_ep, msg_ep_opt) {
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
        Ok(parents_to_verify)
    }
}

pub(super) fn verify_commit_range(
    root: &Path,
    shas: &[String],
    tip: &str,
    name: &str,
) -> anyhow::Result<()> {
    let st = LoadedVerifyState::load(root)?;
    verify_revision_loaded(root, &st, tip, Some(name), Purpose::Read, false, false)?;
    for sha in shas {
        if !st.history.contains(sha)? && ever_had_mlsgit_config(root, sha) {
            anyhow::bail!("unpublished ancestor {sha}");
        }
    }
    Ok(())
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
    // Replay marks a commit only after checking its config, seal, message, parents and full tree.
    if let Some(sha) = shas.iter().find(|sha| !history.published.contains(*sha)) {
        if git::show_rev_blob(root, sha, ".mlsgit/config.toml").is_err() {
            anyhow::bail!("audit failed on {sha}: missing .mlsgit/config.toml (possibly pre-init history)");
        }
        anyhow::bail!("audit failed: unpublished commit {sha}");
    }

    println!(
        "Audit OK ({} commit(s) in range checked — all content encrypted, valid Ed25519 seals & Merkle roots; control plane verified)",
        shas.len()
    );
    Ok(shas.len())
}

#[test]
fn replay_hit_is_not_inheritance() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    git::git_run(root, &["init"])?;
    let tree = |path: &str, raw: &str| -> anyhow::Result<_> {
        let id = git::hash_object_write(root, raw.as_bytes())?;
        let line = format!("100644 blob {id}\t{path}\n");
        let tree = git::git_run_stdin(root, &["mktree"], line.as_bytes())?;
        Ok((tree.trim().to_owned(), id))
    };
    let old = |text: &[u8]| delta::encrypt_full(text, &[7; 32], b"group", "file", 2);
    let raw = old(b"a")?;
    let (a, id) = tree("file", &raw)?;
    let (b, _) = tree("file", &old(b"b")?)?;
    let (c, _) = tree("file", &old(b"c")?)?;
    let (moved, _) = tree("other", &raw)?;
    let delta = delta::encrypt_delta("a", "ab", &raw, &[8; 32], b"group", "file", 3, 1)?;
    let (extended, _) = tree("file", &delta)?;
    let mut replay = Replay::open(root)?;
    let mut visit = |tree: &str, parents: &[String], seal| -> anyhow::Result<_> {
        let mut changes = crate::policy::Outgoing::default();
        let (hash, count) = inspect_tree(
            &mut replay,
            root,
            tree,
            TreeValidation::Publication {
                parent_trees: parents,
                changes: &mut changes,
                outgoing: None,
            },
            seal,
        )?;
        assert_eq!(count, 1);
        assert_eq!(changes.file_count(), 1);
        Ok((hash, changes.check(seal, seal, None).is_ok()))
    };
    let (first, fresh) = visit(&a, &[], 2)?;
    assert!(fresh);
    assert!(visit(&a, std::slice::from_ref(&a), 3)?.1);
    // Same as the verified snapshot, but not inherited from the actual parent.
    assert!(!visit(&a, std::slice::from_ref(&b), 3)?.1);
    // Exact inheritance does not imply the Merkle root can be reused.
    let (second, fresh) = visit(&b, std::slice::from_ref(&b), 3)?;
    assert!(fresh);
    assert_ne!(first, second);
    assert_eq!(first, visit(&a, std::slice::from_ref(&a), 3)?.0);
    // Identical snapshot, but only the first merge has a parent supplying the old prefix.
    assert!(visit(&extended, &[b.clone(), a.clone()], 3)?.1);
    assert!(!visit(&extended, &[b, c], 3)?.1);
    assert!(visit(&a, std::slice::from_ref(&a), 1).is_err());
    assert!(visit(&moved, std::slice::from_ref(&moved), 3).is_err());
    assert!(replay.content[&id].check("file", &[0; 32], 3).is_err());
    replay.objects.finish()
}

/// Both commits are already authenticated. Authenticate the versions about to enter the checkout.
pub(super) fn check_edits(
    root: &Path,
    old: &str,
    tip: &str,
    ctx: &FilterContext,
) -> anyhow::Result<bool> {
    let mut r = Replay::open(root)?;
    let before = parse_git_commit(&r.read("commit", old)?)?.tree;
    let after = parse_git_commit(&r.read("commit", tip)?)?.tree;
    let Some(edits) = r.trees.edits(
        &mut r.objects,
        &after,
        Some(&before),
        std::slice::from_ref(&before),
    )?
    else {
        return Ok(false);
    };
    for ((_, id, path), _) in edits.files {
        let raw = r.read("blob", &id)?;
        if git::is_content_file(&path) {
            filter::validate_ciphertext(ctx, &path, &raw)?;
        }
    }
    r.objects.finish()?;
    Ok(true)
}
