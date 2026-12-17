//! Decoupled MLS control plane stored on a strictly linear orphan ref (`refs/mlsgit/epoch`).
//!
//! Each commit `C_E` (parent = `C_{E-1}`) carries:
//!   - `epoch_meta.json`: signed metadata (`prev_meta_hash`, `prev_epoch_authenticator`, `epoch_authenticator`,
//!                        `secret_commitment`, `author_id`, `roster`)
//!   - `commit.mls`     : OpenMLS Commit bytes transitioning `E-1 -> E` (`E > 0`)
//!   - `prev_key.enc`   : `epoch_secret[E-1]` wrapped under `epoch_secret[E]` (`E > 0`)
//!   - `welcome.mls`    : HPKE-encrypted OpenMLS Welcome (on `welcome` / recovery epochs)

use std::path::Path;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use openmls::prelude::MlsGroup;
use openmls_basic_credential::SignatureKeyPair;

use crate::archive::{
    compute_secret_commitment, hash_meta_bytes, unwrap_prev_epoch_secrets, ArchivedMember,
    EpochKeyArchive, EpochMeta,
};
use crate::config::PROTOCOL_VERSION;
use crate::crypto::verify_ed25519;
use crate::git;
use crate::keychain::StorageKey;
use crate::mls::{self, SqliteProvider};
use crate::paths::MlsGitPaths;

pub const EPOCH_REF: &str = "refs/mlsgit/epoch";
pub const REMOTE_EPOCH_REF: &str = "refs/mlsgit/observed-epoch";

fn sha256_32(data: &[u8]) -> [u8; 32] {
    hash_meta_bytes(data).try_into().unwrap_or([0u8; 32])
}

fn to_arr_32(bytes: &[u8]) -> [u8; 32] {
    if bytes.len() == 32 {
        bytes.try_into().unwrap_or([0u8; 32])
    } else {
        sha256_32(bytes)
    }
}

pub fn resolve_ref(root: &Path, ref_name: &str) -> Option<String> {
    git::git_run(root, &["rev-parse", "--verify", "--quiet", ref_name])
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn read_epoch_meta(root: &Path, rev: &str) -> anyhow::Result<EpochMeta> {
    Ok(serde_json::from_slice(&git::show_rev_blob(root, rev, "epoch_meta.json")?)?)
}

pub fn latest_epoch_ref(root: &Path) -> Option<String> {
    match (resolve_ref(root, EPOCH_REF), resolve_ref(root, REMOTE_EPOCH_REF)) {
        (Some(l), Some(r)) => {
            let le = read_epoch_meta(root, &l).map(|m| m.epoch).unwrap_or(0);
            let re = read_epoch_meta(root, &r).map(|m| m.epoch).unwrap_or(0);
            if re >= le { Some(r) } else { Some(l) }
        }
        (None, Some(r)) => Some(r),
        (Some(l), None) => Some(l),
        (None, None) => None,
    }
}

pub fn latest_epoch_number(root: &Path) -> u64 {
    latest_epoch_ref(root)
        .and_then(|r| read_epoch_meta(root, &r).ok())
        .map(|m| m.epoch)
        .unwrap_or(0)
}

/// Build the canonical, non-malleable Git commit object bytes for a `refs/mlsgit/epoch` commit
/// via Lean-verified `tcb::protocol::canonical_epoch_commit_bytes`.
fn canonical_epoch_commit_bytes(tree_oid: &str, parent_oid: Option<&str>, epoch: u64) -> Vec<u8> {
    let ep_str = epoch.to_string();
    crate::protocol::canonical_epoch_commit_bytes(
        tree_oid.as_bytes(),
        parent_oid.is_some(),
        parent_oid.unwrap_or("").as_bytes(),
        ep_str.as_bytes(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn write_epoch_commit(
    root: &Path,
    parent_oid: Option<&str>,
    meta: &EpochMeta,
    commit_mls: Option<&[u8]>,
    welcome_mls: Option<&[u8]>,
    prev_key_enc: Option<&[u8]>,
) -> anyhow::Result<String> {
    let mut tree_lines = vec![format!(
        "100644 blob {}\tepoch_meta.json",
        git::hash_object_write(root, &serde_json::to_vec(meta)?)?
    )];
    for (name, data) in [
        ("commit.mls", commit_mls),
        ("welcome.mls", welcome_mls),
        ("prev_key.enc", prev_key_enc),
    ] {
        if let Some(bytes) = data {
            tree_lines.push(format!("100644 blob {}\t{}", git::hash_object_write(root, bytes)?, name));
        }
    }
    tree_lines.sort();
    let tree_oid = git::git_run_stdin(root, &["mktree"], format!("{}\n", tree_lines.join("\n")).as_bytes())?
        .trim()
        .to_string();

    let commit_bytes = canonical_epoch_commit_bytes(&tree_oid, parent_oid, meta.epoch);
    let commit_oid = git::git_run_stdin(root, &["hash-object", "-t", "commit", "-w", "--stdin"], &commit_bytes)?
        .trim()
        .to_string();
    match parent_oid {
        Some(old) => git::git_run(root, &["update-ref", EPOCH_REF, &commit_oid, old])?,
        None => git::git_run(root, &["update-ref", EPOCH_REF, &commit_oid])?,
    };
    Ok(commit_oid)
}

#[allow(clippy::too_many_arguments)]
pub fn build_and_write_epoch_commit(
    root: &Path,
    parent_oid: Option<&str>,
    group_id: &[u8],
    epoch: u64,
    prev_auth: &[u8],
    auth: &[u8],
    epoch_secret: &[u8],
    author_id: &str,
    keys: &SignatureKeyPair,
    mut roster: Vec<ArchivedMember>,
    commit_mls: Option<&[u8]>,
    welcome_mls: Option<(&str, &[u8])>,
    prev_key_enc: Option<&[u8]>,
) -> anyhow::Result<String> {
    roster.sort_by(|a, b| a.member_id.cmp(&b.member_id));
    let prev_meta_hash = match parent_oid {
        Some(p) => hash_meta_bytes(&git::show_rev_blob(root, p, "epoch_meta.json")?),
        None => Vec::new(),
    };
    let welcome_bytes = welcome_mls.map(|(_, b)| b);
    let mut meta = EpochMeta {
        v: PROTOCOL_VERSION,
        group_id: B64.encode(group_id),
        epoch,
        prev_meta_hash,
        prev_epoch_authenticator: prev_auth.to_vec(),
        epoch_authenticator: auth.to_vec(),
        secret_commitment: compute_secret_commitment(epoch_secret, group_id, epoch),
        author_id: author_id.to_string(),
        roster,
        welcomed_member_id: welcome_mls.map(|(m, _)| m.to_string()),
        sig: Vec::new(),
    };
    let payload = meta.signing_payload_for_blobs(
        group_id,
        commit_mls.unwrap_or(&[]),
        welcome_bytes.unwrap_or(&[]),
        prev_key_enc.unwrap_or(&[]),
    );
    meta.sig = mls::sign_bytes(keys, &payload)?;
    write_epoch_commit(root, parent_oid, &meta, commit_mls, welcome_bytes, prev_key_enc)
}

/// Walk and cryptographically verify the linear control-plane chain `C_0 .. C_E` at `tip_rev`
/// using Lean-verified `mlsgit_tcb::protocol::verify_epoch_chain_decision` over real 32-byte hashes.
pub fn verify_epoch_chain(
    root: &Path,
    tip_rev: &str,
    expected_group_id: &[u8],
    expected_genesis_oid: Option<&str>,
) -> anyhow::Result<Vec<(String, EpochMeta)>> {
    verify_suffix(root, tip_rev, expected_group_id, expected_genesis_oid, None)
}

/// Include the sealed predecessor in a suffix, so the first new link uses exactly the cold checks.
pub(crate) fn verify_suffix(
    root: &Path,
    tip_rev: &str,
    expected_group_id: &[u8],
    expected_genesis_oid: Option<&str>,
    base: Option<&crate::ops::publication::History>,
) -> anyhow::Result<Vec<(String, EpochMeta)>> {
    let expected_gid_b64 = B64.encode(expected_group_id);
    let mut chain: Vec<(String, EpochMeta)> = Vec::new();
    let mut steps = Vec::new();
    let mut pin = expected_genesis_oid;
    let mut offset = 0;
    if let Some(h) = base {
        let m = &h.epoch_meta;
        anyhow::ensure!(
            pin == Some(h.index.genesis.as_str()) && m.group_id == expected_gid_b64,
            "wrong epoch prefix"
        );
        chain.push((h.epoch_oid.clone(), m.clone()));
        if h.epoch_oid == tip_rev {
            return Ok(chain);
        }
        offset = m.epoch;
        pin = Some(&h.epoch_oid);
        // Rebase only the decision's indices. The predecessor was verified before sealing;
        // every new signature, Git object and TLS message still uses absolute epoch numbers.
        steps.push(crate::protocol::EpochStepData {
            epoch: 0,
            oid_hash: sha256_32(h.epoch_oid.as_bytes()),
            has_single_parent: false,
            parent_oid_hash: [0; 32],
            meta_hash: sha256_32(&serde_json::to_vec(m)?),
            prev_meta_hash_empty: true,
            prev_meta_hash: [0; 32],
            auth_hash: to_arr_32(&m.epoch_authenticator),
            prev_auth_empty: true,
            prev_auth_hash: [0; 32],
            author_in_expected_roster: true,
            sig_valid: true,
            tree_whitelist_ok: true,
        });
    }
    let pinned_genesis_hash = pin.map(|g| sha256_32(g.as_bytes())).unwrap_or([0u8; 32]);
    let mut objects = git::ObjectReader::open(root)?;
    let oids = if let Some(h) = base {
        let mut ids = Vec::new();
        let mut next = tip_rev.to_owned();
        while next != h.epoch_oid {
            let parsed = crate::seal::parse_git_commit(&objects.read("commit", &next)?)?;
            anyhow::ensure!(parsed.parents.len() == 1, "epoch prefix is not an ancestor");
            ids.push(next);
            next = parsed.parents[0].clone();
        }
        ids.reverse();
        ids
    } else {
        git::git_run(root, &["rev-list", "--reverse", tip_rev])?
            .lines()
            .map(str::to_owned)
            .collect()
    };
    for oid in &oids {
        let idx = chain.len();
        let raw_commit = objects.read("commit", oid)?;
        let parsed = crate::seal::parse_git_commit(&raw_commit)?;
        anyhow::ensure!(parsed.tree.len() == oid.len(), "wrong epoch tree OID length");
        let tree_entries = git::ls_tree_entries_with_oid(root, &parsed.tree)?;
        let mut blob = |name: &str| {
            let (_, id, _) = tree_entries.iter().find(|(_, _, p)| p == name)
                .ok_or_else(|| anyhow::anyhow!("missing {name} on {oid}"))?;
            objects.read("blob", id)
        };
        let meta_raw = blob("epoch_meta.json")?;
        let meta: EpochMeta = serde_json::from_slice(&meta_raw)?;
        if meta.v != PROTOCOL_VERSION || meta.group_id != expected_gid_b64 {
            anyhow::bail!("epoch_meta.json version or group_id mismatch on {}", &oid[..8]);
        }
        // Strict canonical JSON + sorted roster check: blocks hostile-host whitespace/key/roster
        // re-serialization malleability on tip `epoch_meta.json` (which would otherwise mint C_E' != C_E
        // with the exact same Ed25519 signature, causing split-brain or OwnPrivateMessage lockout!).
        if !meta.roster.windows(2).all(|w| w[0].member_id < w[1].member_id)
            || meta_raw != serde_json::to_vec(&meta)?
        {
            anyhow::bail!(
                "non-canonical epoch_meta.json on refs/mlsgit/epoch commit {} (possible JSON malleability)",
                &oid[..8.min(oid.len())]
            );
        }
        // Strict Lean-verified exact tree-entry & mode check (`100644`, zero duplicates/unknowns,
        // exact presence of `epoch_meta.json`, `commit.mls`, `prev_key.enc`, `welcome.mls`).
        let expect_welcome = meta.welcomed_member_id.is_some();
        let tagged_entries: Vec<(bool, u8)> = tree_entries
            .iter()
            .map(|(mode, _, path)| {
                let tag = match path.as_str() {
                    "epoch_meta.json" => 0,
                    "commit.mls" => 1,
                    "prev_key.enc" => 2,
                    "welcome.mls" => 3,
                    _ => 4,
                };
                (mode == "100644", tag)
            })
            .collect();
        let tree_whitelist_ok = crate::protocol::check_epoch_tree_canonical(
            &tagged_entries,
            meta.epoch,
            expect_welcome,
        );
        if !tree_whitelist_ok {
            anyhow::bail!(
                "non-canonical tree on refs/mlsgit/epoch commit {} (possible mode/0-byte blob malleability)",
                &oid[..8.min(oid.len())]
            );
        }
        let welcome_mls = if expect_welcome { blob("welcome.mls")? } else { Vec::new() };
        if expect_welcome && welcome_mls.is_empty() {
            anyhow::bail!("empty welcome.mls on refs/mlsgit/epoch commit {}", &oid[..8]);
        }
        if meta.secret_commitment.len() != 32 {
            anyhow::bail!("epoch {} on refs/mlsgit/epoch is missing 32-byte secret_commitment", meta.epoch);
        }
        // Reject duplicate `member_id` via Lean-verified `validate_roster_unique` (prevents key shadowing!).
        let id_hashes: Vec<[u8; 32]> = meta
            .roster
            .iter()
            .map(|m| sha256_32(m.member_id.as_bytes()))
            .collect();
        if !crate::protocol::validate_roster_unique(&id_hashes) {
            anyhow::bail!(
                "duplicate member_id in refs/mlsgit/epoch roster at epoch {}",
                meta.epoch
            );
        }
        // Enforce exact byte-for-byte canonical commit object on `refs/mlsgit/epoch`:
        // blocks both plaintext message smuggling AND hostile-host timestamp/header re-commit
        // malleability (which could otherwise fork `refs/mlsgit/epoch` or forge `genesis_oid`!).
        let expected_parent = chain.last().map(|(oid, _)| oid.as_str());
        let expected_raw = canonical_epoch_commit_bytes(&parsed.tree, expected_parent, meta.epoch);
        if raw_commit != expected_raw {
            anyhow::bail!(
                "non-canonical or malleable commit object on refs/mlsgit/epoch commit {} (possible host re-commit tampering)",
                &oid[..8.min(oid.len())]
            );
        }

        let commit_mls = if idx == 0 {
            Vec::new()
        } else {
            let cm = blob("commit.mls")?;
            mls::validate_commit_wire(&cm, expected_group_id, chain[idx - 1].1.epoch)?;
            cm
        };
        let prev_key_enc = if idx == 0 { Vec::new() } else { blob("prev_key.enc")? };
        let parents = parsed.parents;
        let (has_single_parent, parent_oid_hash) = if parents.len() == 1 {
            (true, sha256_32(parents[0].as_bytes()))
        } else {
            (false, [0u8; 32])
        };

        let roster_src = if idx == 0 { &meta.roster } else { &chain[idx - 1].1.roster };
        let signer_key = roster_src
            .iter()
            .find(|m| m.member_id == meta.author_id)
            .map(|m| m.signature_key.clone());

        let payload = meta.signing_payload_for_blobs(
            expected_group_id,
            &commit_mls,
            &welcome_mls,
            &prev_key_enc,
        );
        let sig_valid = match &signer_key {
            Some(sk) => verify_ed25519(sk, &payload, &meta.sig)?,
            None => false,
        };

        steps.push(crate::protocol::EpochStepData {
            epoch: meta
                .epoch
                .checked_sub(offset)
                .ok_or_else(|| anyhow::anyhow!("epoch rollback"))?,
            oid_hash: sha256_32(oid.as_bytes()),
            has_single_parent,
            parent_oid_hash,
            meta_hash: sha256_32(&meta_raw),
            prev_meta_hash_empty: meta.prev_meta_hash.is_empty(),
            prev_meta_hash: to_arr_32(&meta.prev_meta_hash),
            auth_hash: to_arr_32(&meta.epoch_authenticator),
            prev_auth_empty: meta.prev_epoch_authenticator.is_empty(),
            prev_auth_hash: to_arr_32(&meta.prev_epoch_authenticator),
            author_in_expected_roster: signer_key.is_some(),
            sig_valid,
            tree_whitelist_ok,
        });
        chain.push((oid.clone(), meta));
    }
    objects.finish()?;

    if let Err(code) =
        crate::protocol::verify_epoch_chain_decision(&steps, pin.is_some(), &pinned_genesis_hash)
    {
        let msg = match code {
            1 => "refs/mlsgit/epoch is empty",
            2 => "unexpected entry inside refs/mlsgit/epoch commit",
            3 => "non-sequential epoch on refs/mlsgit/epoch",
            4 => "refs/mlsgit/epoch genesis mismatch against pinned genesis_oid (possible history rewrite!)",
            5 => "genesis epoch 0 must have empty prev hashes",
            6 => "non-linear parent on refs/mlsgit/epoch",
            7 => "prev_meta_hash chain break on refs/mlsgit/epoch",
            8 => "prev_epoch_authenticator chain break on refs/mlsgit/epoch",
            9 => "epoch author not in predecessor roster",
            _ => "epoch signature verification FAILED on refs/mlsgit/epoch",
        };
        anyhow::bail!("{}", msg);
    }
    check_retirement(&chain, base.map(|h| &h.index))?;
    Ok(chain)
}

// The prefix includes the overlapping predecessor. Only arrivals after absence need a lookup.
fn check_retirement(
    chain: &mlsgit_publication::Chain,
    base: Option<&crate::ops::index::Index>,
) -> anyhow::Result<()> {
    let mut seen = std::collections::HashSet::new();
    for (i, (_, meta)) in chain.iter().enumerate().skip(usize::from(base.is_some())) {
        for m in &meta.roster {
            let pair = (&m.member_id, &m.signature_key);
            let previous = i.checked_sub(1).map(|j| &chain[j].1.roster);
            let active = previous
                .and_then(|r| {
                    r.binary_search_by(|p| p.member_id.cmp(&m.member_id))
                        .ok()
                        .map(|j| &r[j])
                })
                .is_some_and(|p| p.signature_key == m.signature_key);
            if active {
                continue;
            }
            let known = !seen.insert(pair)
                || match base {
                    Some(index) => index.seen(m)?,
                    None => false,
                };
            anyhow::ensure!(
                crate::protocol::validate_key_never_resurrected(&[known, active, true]),
                "retired signing key for member '{}' was resurrected on refs/mlsgit/epoch",
                m.member_id
            );
        }
    }
    Ok(())
}

/// Dry-run OpenMLS validation of a candidate `refs/mlsgit/epoch` tip inside an isolated read-only
/// in-memory copy of `mls.sqlite` (NEVER modifies disk state!). Blocks a rogue insider's corrupt
/// `commit.mls` or forged `secret_commitment` BEFORE `git-remote-mlsgit` advances `REMOTE_EPOCH_REF`
/// so honest members' local checkouts (`diff`, `checkout`, `verify`, `unbox`) are never wedged!
pub(crate) fn verify_epoch_chain_with_openmls(
    root: &Path,
    paths: &MlsGitPaths,
    sk: &StorageKey,
    group_id: &[u8],
    candidate_tip: &str,
    expected_genesis_oid: Option<&str>,
    base: Option<&crate::ops::publication::History>,
) -> anyhow::Result<Vec<(String, EpochMeta)>> {
    let chain = verify_suffix(root, candidate_tip, group_id, expected_genesis_oid, base)?;
    let mut provider = SqliteProvider::open_readonly_memory(&paths.mls_sqlite(), sk)?;
    let mut group = mls::load_group(&provider, group_id)?;
    let mut cur = group.epoch().as_u64();
    // A competing membership change may have the same epoch number as our tentative DB.
    if !mlsgit_publication::at(&chain, cur)
        .is_some_and(|(_, m)| m.epoch_authenticator == mls::tree_hash(&group))
    {
        provider =
            SqliteProvider::open_readonly_memory(&paths.state_dir().join("mls.sqlite.bak"), sk)?;
        group = mls::load_group(&provider, group_id)?;
        cur = group.epoch().as_u64();
    }
    let current = mlsgit_publication::at(&chain, cur)
        .ok_or_else(|| anyhow::anyhow!("remote epoch rollback"))?;
    check_live(
        &group,
        &current.1,
        &mls::export_epoch_secret(&provider, &group)?,
        group_id,
    )?;
    // If a delayed own commit snapshot (`mls.sqlite.pending.<cur+1>.<sha256(commit.mls)>`) exists,
    // start the read-only dry-run from that stashed post-commit DB (avoids false OwnPrivateMessage!).
    if let Some((next_oid, next_meta)) = mlsgit_publication::at(&chain, cur + 1) {
        if let Ok(cm) = git::show_rev_blob(root, next_oid, "commit.mls") {
            let key = crate::aead::hex_encode(&sha256_32(&cm));
            let pending_db = paths.state_dir().join(format!("mls.sqlite.pending.{}.{}", cur + 1, key));
            if pending_db.exists() {
                if let Ok(p2) = SqliteProvider::open_readonly_memory(&pending_db, sk) {
                    if let Ok(g2) = mls::load_group(&p2, group_id) {
                        anyhow::ensure!(g2.epoch().as_u64() == cur + 1, "pending epoch mismatch");
                        check_live(
                            &g2,
                            next_meta,
                            &mls::export_epoch_secret(&p2, &g2)?,
                            group_id,
                        )?;
                        provider = p2;
                        group = g2;
                        cur = group.epoch().as_u64();
                    }
                }
            }
        }
    }
    for (oid, meta) in &chain {
        if meta.epoch <= cur {
            continue;
        }
        let commit_bytes = git::show_rev_blob(root, oid, "commit.mls")?;
        match mls::process_commit(&provider, &mut group, &commit_bytes) {
            Ok(_) => {}
            // Legitimate eviction of this member is a valid MLS Commit (not a corrupt commit.mls!).
            Err(e) if e.downcast_ref::<mls::EvictedError>().is_some() => return Ok(chain),
            Err(e) => {
                anyhow::bail!(
                    "OpenMLS rejected commit.mls at epoch {} (refusing to advance REMOTE_EPOCH_REF): {}",
                    meta.epoch,
                    e
                );
            }
        }
        let stepped_sec = mls::export_epoch_secret(&provider, &group)?;
        check_live(&group, meta, &stepped_sec, group_id)?;
    }
    Ok(chain)
}

pub(crate) fn check_live(
    group: &MlsGroup,
    meta: &EpochMeta,
    secret: &[u8],
    group_id: &[u8],
) -> anyhow::Result<()> {
    if group.epoch().as_u64() != meta.epoch
        || mls::tree_hash(group) != meta.epoch_authenticator
        || snapshot_roster(group)? != meta.roster
    {
        anyhow::bail!(
            "OpenMLS state at epoch {} diverged from signed epoch_meta.json",
            meta.epoch
        );
    }
    if compute_secret_commitment(secret, group_id, meta.epoch) != meta.secret_commitment {
        anyhow::bail!(
            "OpenMLS epoch {} secret_commitment mismatch in epoch_meta.json",
            meta.epoch
        );
    }
    Ok(())
}

pub(crate) fn snapshot_roster(group: &MlsGroup) -> anyhow::Result<Vec<ArchivedMember>> {
    let mut members: Vec<ArchivedMember> = mls::roster(group)?
        .into_iter()
        .map(|m| ArchivedMember {
            member_id: m.member_id,
            name: m.name,
            signature_key: m.signature_key,
        })
        .collect();
    members.sort();
    Ok(members)
}

/// Verify `chain[epoch]` was genuinely signed by `(sender_id, sender_sig_key)` (transitive join anti-hijack).
pub fn verify_epoch_signed_by_key(
    root: &Path,
    chain: &[(String, EpochMeta)],
    epoch: u64,
    group_id: &[u8],
    sender_id: &str,
    sender_sig_key: &[u8],
) -> anyhow::Result<bool> {
    let Some((oid, meta)) = chain.get(epoch as usize) else {
        return Ok(false);
    };
    if meta.epoch != epoch || meta.author_id != sender_id {
        return Ok(false);
    }
    let commit_mls = if epoch == 0 { Vec::new() } else { git::show_rev_blob(root, oid, "commit.mls")? };
    let prev_key_enc = if epoch == 0 { Vec::new() } else { git::show_rev_blob(root, oid, "prev_key.enc")? };
    let welcome_mls = git::show_rev_blob(root, oid, "welcome.mls").unwrap_or_default();
    let payload = meta.signing_payload_for_blobs(group_id, &commit_mls, &welcome_mls, &prev_key_enc);
    verify_ed25519(sender_sig_key, &payload, &meta.sig)
}

// --- Self-Healing Verifiable Backward Key Ladder (`prev_key.enc`) ---

pub fn unwrap_key_ladder_counted(
    root: &Path,
    chain: &[(String, EpochMeta)],
    local_epoch: u64,
    live_secret: Vec<u8>,
    group_id: &[u8],
) -> anyhow::Result<(EpochKeyArchive, usize)> {
    if (local_epoch as usize) >= chain.len() {
        anyhow::bail!(
            "MLS epoch {} exceeds refs/mlsgit/epoch chain length {}",
            local_epoch,
            chain.len()
        );
    }
    let mut archive = EpochKeyArchive::with_secret(local_epoch, live_secret);
    for (_, m) in chain.iter().take((local_epoch as usize) + 1) {
        archive.insert_roster(m.epoch, m.roster.clone());
    }

    // Walk backward `local_epoch -> 1`. Each rung `e` decrypts a canonical bundle of
    // `(target_epoch, secret)` entries (always `e - 1`, plus any self-healing repair entries
    // `< e - 1` packed by an honest member!). Every entry is checked against `chain[k].secret_commitment`
    // before entering `archive`, so repaired epochs require zero trust in the repairer!
    for e in (1..=local_epoch as usize).rev() {
        let Some(cur_secret) = archive.get(e as u64).map(|s| s.to_vec()) else {
            continue;
        };
        let (oid_e, meta_e) = &chain[e];
        let (_, meta_prev) = &chain[e - 1];
        let Ok(blob) = git::show_rev_blob(root, oid_e, "prev_key.enc") else {
            continue;
        };
        let Ok(entries) = unwrap_prev_epoch_secrets(
            &blob,
            group_id,
            meta_e.epoch,
            &meta_prev.epoch_authenticator,
            &cur_secret,
        ) else {
            continue;
        };
        for (target_ep, candidate_sec) in entries {
            let idx = target_ep as usize;
            if idx >= e || archive.get(target_ep).is_some() {
                continue;
            }
            let target_meta = &chain[idx].1;
            let has_commitment = !target_meta.secret_commitment.is_empty();
            let expected = to_arr_32(&target_meta.secret_commitment);
            let computed = to_arr_32(&compute_secret_commitment(&candidate_sec, group_id, target_ep));
            if !has_commitment || crate::protocol::bytes_eq_32(&computed, &expected) {
                archive.insert(target_ep, candidate_sec);
            }
        }
    }

    // Evaluate final coverage via Lean-verified `unwrap_ladder_decision`.
    let mut rungs = Vec::with_capacity(local_epoch as usize);
    for e in (1..=local_epoch as usize).rev() {
        let target_ep = (e - 1) as u64;
        let meta_prev = &chain[e - 1].1;
        let has_commitment = !meta_prev.secret_commitment.is_empty();
        let expected_commitment = to_arr_32(&meta_prev.secret_commitment);
        let (decrypt_ok, computed_commitment) = match archive.get(target_ep) {
            Some(s) => (true, to_arr_32(&compute_secret_commitment(s, group_id, target_ep))),
            None => (false, [0u8; 32]),
        };
        rungs.push(crate::protocol::LadderRungData {
            decrypt_ok,
            has_commitment,
            computed_commitment,
            expected_commitment,
        });
    }
    let accepted = crate::protocol::unwrap_ladder_decision(&rungs);
    if accepted < rungs.len() {
        eprintln!(
            "mlsgit warning: poisoned prev_key.enc at epoch {}; live epoch {} remains operational and next epoch advance will auto-heal from local journal",
            local_epoch - (accepted as u64),
            local_epoch
        );
    }
    Ok((archive, accepted))
}

/// Detect any historical epochs `0..old_epoch` that are currently unreachable on the on-chain
/// `refs/mlsgit/epoch` ladder (e.g. after a rogue member pushed a poisoned `prev_key.enc`) and
/// return commitment-verified repair entries `(epoch, secret)` from our local `epoch_secrets.d`
/// journal in strictly descending order so the next epoch commit self-heals onboarding automatically.
#[allow(clippy::too_many_arguments)]
pub fn collect_ladder_repairs(
    root: &Path,
    paths: &MlsGitPaths,
    sk: &StorageKey,
    parent_oid: &str,
    old_epoch: u64,
    old_secret: &[u8],
    group_id: &[u8],
    expected_genesis_oid: Option<&str>,
) -> Vec<(u64, Vec<u8>)> {
    if old_epoch == 0 {
        return Vec::new();
    }
    let Ok(chain) = verify_epoch_chain(root, parent_oid, group_id, expected_genesis_oid) else {
        return Vec::new();
    };
    let Ok((on_chain, accepted)) =
        unwrap_key_ladder_counted(root, &chain, old_epoch, old_secret.to_vec(), group_id)
    else {
        return Vec::new();
    };
    if accepted >= old_epoch as usize {
        return Vec::new();
    }
    let Ok(journal) = load_epoch_secrets_journal(paths, sk) else {
        return Vec::new();
    };
    let mut repairs = Vec::new();
    for ep in (0..old_epoch).rev() {
        if on_chain.get(ep).is_some() {
            continue;
        }
        if let Some(sec) = journal.get(&ep) {
            if let Some((_, m)) = chain.get(ep as usize) {
                let expected = to_arr_32(&m.secret_commitment);
                let computed = to_arr_32(&compute_secret_commitment(sec, group_id, ep));
                if m.secret_commitment.is_empty() || crate::protocol::bytes_eq_32(&computed, &expected)
                {
                    repairs.push((ep, sec.clone()));
                }
            }
        }
    }
    repairs
}

mod journal;
pub use journal::{load_epoch_secrets_journal, persist_epoch_secrets_journal};
pub(crate) use journal::journal_secret;

/// Merge commitment-verified cached journal secrets with the unwrapped ladder using the Lean-verified
/// `merge_decryptable_epochs` decision so no poisoned `prev_key.enc` can shrink historical decryption.
fn merge_archive_with_journal(
    paths: &MlsGitPaths,
    sk: &StorageKey,
    chain: &[(String, EpochMeta)],
    group_id: &[u8],
    local_epoch: u64,
    archive: &mut EpochKeyArchive,
    persist: bool,
) -> anyhow::Result<()> {
    let journal = load_epoch_secrets_journal(paths, sk)?;
    let len = (local_epoch as usize) + 1;
    let mut known_before = vec![false; len];
    let mut newly_unwrapped = vec![false; len];

    for e in 0..len {
        let ep = e as u64;
        newly_unwrapped[e] = archive.get(ep).is_some();
        known_before[e] = journal.get(&ep).is_some_and(|sec| {
            chain.get(e).is_some_and(|(_, m)| {
                compute_secret_commitment(sec, group_id, ep) == m.secret_commitment
            })
        });
    }

    let merged_mask = crate::protocol::merge_decryptable_epochs(&known_before, &newly_unwrapped);
    let mut to_persist = std::collections::BTreeMap::new();
    for (e, &keep) in merged_mask.iter().enumerate() {
        if !keep {
            continue;
        }
        let ep = e as u64;
        if let Some(secret) = archive.get(ep) {
            if persist && !known_before[e] {
                to_persist.insert(ep, secret.to_vec());
            }
        } else if known_before[e] {
            archive.insert(ep, journal[&ep].clone());
        }
    }
    if persist { persist_epoch_secrets_journal(paths, sk, &to_persist)?; }
    Ok(())
}

pub(crate) fn apply_steps(
    paths: &MlsGitPaths,
    sk: &StorageKey,
    provider: &SqliteProvider,
    group: &mut MlsGroup,
    group_id: &[u8],
    chain: &mlsgit_publication::Chain,
) -> anyhow::Result<()> {
    let root = &paths.root;
    let cur = group.epoch().as_u64();
    for (oid, meta) in chain {
        if meta.epoch <= cur {
            continue;
        }
        let commit_bytes = git::show_rev_blob(root, oid, "commit.mls")?;
        mls::process_commit(provider, group, &commit_bytes)?;
        let stepped_sec = mls::export_epoch_secret(provider, group)?;
        check_live(group, meta, &stepped_sec, group_id)?;
        // Persist EVERY intermediate epoch secret into `epoch_secrets.d` BEFORE OpenMLS steps
        // to `meta.epoch + 1` and erases it (defends multi-epoch catch-up against poisoned `prev_key.enc`!).
        persist_epoch_secrets_journal(
            paths,
            sk,
            &std::collections::BTreeMap::from([(meta.epoch, stepped_sec)]),
        )?;
    }
    if group.epoch().as_u64() > cur {
        provider.flush()?;
    }

    Ok(())
}

pub fn sync_and_resolve_archive(
    root: &Path,
    paths: &MlsGitPaths,
    sk: &StorageKey,
    provider: &SqliteProvider,
    group: &mut MlsGroup,
    group_id: &[u8],
    expected_genesis_oid: Option<&str>,
) -> anyhow::Result<(EpochKeyArchive, u64)> {
    let tip = latest_epoch_ref(root)
        .ok_or_else(|| anyhow::anyhow!("missing control plane ref `{}` (run `mlsgit sync` or `mlsgit init`)", EPOCH_REF))?;
    if let Some(local_oid) = resolve_ref(root, EPOCH_REF) {
        if local_oid != tip && git::git_run(root, &["merge-base", "--is-ancestor", &local_oid, &tip]).is_err() {
            anyhow::bail!("refs/mlsgit/epoch history rewrite detected: remote tip is NOT a fast-forward descendant of local verified ref");
        }
    }
    let chain = verify_epoch_chain(root, &tip, group_id, expected_genesis_oid)?;
    let tip_epoch = chain.last().map(|(_, m)| m.epoch).unwrap_or(0);
    let cur = group.epoch().as_u64();
    if tip_epoch < cur {
        anyhow::bail!("epoch rollback detected: remote epoch {}, local epoch {}", tip_epoch, cur);
    }

    // Decryption Monotonicity guard: BEFORE OpenMLS advances past `cur` (destroying `epoch_secret[cur]`),
    // unwrap and persist `0..=cur` into our append-only `epoch_secrets.d` journal (failing closed on
    // disk/write error so OpenMLS NEVER destroys a secret that wasn't safely persisted first!).
    if tip_epoch > cur {
        let cur_sec = mls::export_epoch_secret(provider, group)?;
        let (mut pre_archive, _) =
            unwrap_key_ladder_counted(root, &chain, cur, cur_sec, group_id)?;
        merge_archive_with_journal(paths, sk, &chain, group_id, cur, &mut pre_archive, true)?;
    }

    apply_steps(paths, sk, provider, group, group_id, &chain)?;

    let local_epoch = group.epoch().as_u64();
    let (local_oid, local_meta) = chain
        .get(local_epoch as usize)
        .ok_or_else(|| anyhow::anyhow!("local MLS epoch {} not found on refs/mlsgit/epoch", local_epoch))?;
    let live_secret = mls::export_epoch_secret(provider, group)?;
    check_live(group, local_meta, &live_secret, group_id)?;
    let _ = git::git_run(root, &["update-ref", EPOCH_REF, local_oid]);
    let (mut archive, _) = unwrap_key_ladder_counted(root, &chain, local_epoch, live_secret, group_id)?;
    merge_archive_with_journal(paths, sk, &chain, group_id, local_epoch, &mut archive, true)?;
    Ok((archive, tip_epoch))
}

pub(crate) fn local_archive(
    paths: &MlsGitPaths,
    sk: &StorageKey,
    provider: &SqliteProvider,
    group: &MlsGroup,
    group_id: &[u8],
    genesis: Option<&str>,
) -> anyhow::Result<EpochKeyArchive> {
    let tip = latest_epoch_ref(&paths.root).ok_or_else(|| anyhow::anyhow!("missing refs/mlsgit/epoch"))?;
    let chain = verify_epoch_chain(&paths.root, &tip, group_id, genesis)?;
    let secret = mls::export_epoch_secret(provider, group)?;
    let local_epoch = group.epoch().as_u64();
    let (_, meta) = chain.get(local_epoch as usize).ok_or_else(|| anyhow::anyhow!("local MLS state ahead of checkout"))?;
    check_live(group, meta, &secret, group_id)?;
    let (mut archive, _) = unwrap_key_ladder_counted(&paths.root, &chain, local_epoch, secret, group_id)?;
    let _ = merge_archive_with_journal(paths, sk, &chain, group_id, local_epoch, &mut archive, false);
    Ok(archive)
}

// Re-export isolated crash/partition recovery helpers from `crate::recovery`.
pub use crate::recovery::{
    atomic_copy_0600, recover_crashed_epoch_backup, recover_crashed_epoch_backup_online,
    save_pending_own_commit_db, sync_locked, try_restore_pending_own_commit_db, with_sync_backup,
    EpochTx,
};

pub fn find_welcome_for_member(
    root: &Path,
    group_id: &[u8],
    expected_genesis_oid: Option<&str>,
    member_id: &str,
) -> anyhow::Result<(u64, Vec<u8>)> {
    let tip = latest_epoch_ref(root)
        .ok_or_else(|| anyhow::anyhow!("no refs/mlsgit/epoch found (has an existing member welcomed you?)"))?;
    let chain = verify_epoch_chain(root, &tip, group_id, expected_genesis_oid)?;
    for (oid, meta) in chain.into_iter().rev() {
        if meta.welcomed_member_id.as_deref() == Some(member_id) {
            return Ok((meta.epoch, git::show_rev_blob(root, &oid, "welcome.mls")?));
        }
    }
    anyhow::bail!("no Welcome found for '{}' on refs/mlsgit/epoch (has a member run `mlsgit welcome {}`?)", member_id, member_id)
}

// Every five-epoch sequence of absence, key A or key B for the same member, at every valid cut.
#[test]
fn indexed_retirement_matches_whole_timelines() -> anyhow::Result<()> {
    for pattern in 0..3usize.pow(5) {
        let states = (0..5)
            .map(|i| pattern / 3usize.pow(i) % 3)
            .collect::<Vec<_>>();
        let valid = |keys: &[usize]| {
            [1, 2].into_iter().all(|k| {
                let bits = keys.iter().map(|&v| v == k).collect::<Vec<_>>();
                crate::protocol::validate_key_never_resurrected(&bits)
            })
        };
        let mut chain = Vec::new();
        for (i, &state) in states.iter().enumerate() {
            let mut m: EpochMeta = serde_json::from_value(serde_json::json!({
                "v":1,"group_id":"g","epoch":i,"prev_epoch_authenticator":"",
                "epoch_authenticator":"","secret_commitment":"","author_id":"a","roster":[],"sig":""
            }))?;
            if state != 0 {
                m.roster.push(ArchivedMember {
                    member_id: "a".into(),
                    name: "alice".into(),
                    signature_key: vec![state as u8; 32],
                });
            }
            chain.push((String::new(), m));
        }
        let mut index = crate::ops::index::Index::default();
        assert_eq!(check_retirement(&chain, None).is_ok(), valid(&states));
        for i in 0..chain.len() {
            if !valid(&states[..=i]) {
                break;
            }
            index.remember(&chain[i].1)?;
            assert_eq!(
                check_retirement(&chain[i..], Some(&index)).is_ok(),
                valid(&states),
                "{states:?} cut {i}"
            );
        }
    }
    Ok(())
}
