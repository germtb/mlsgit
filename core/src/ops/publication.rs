//! Git adapter for the publication state machine. The epoch genesis is the initial log head.
use crate::{
    config::{LocalIdentity, RepoConfig},
    epoch_log::{self, resolve_ref, EPOCH_REF, REMOTE_EPOCH_REF},
    git::{self, git_run},
    mls,
    paths::MlsGitPaths,
};
use anyhow::{ensure, Context, Result};
pub use mlsgit_publication::{is_code_ref, LOG, REQUESTS};
use mlsgit_publication::{Chain, Signed, Transition, View};
use openmls_basic_credential::SignatureKeyPair;
use std::{collections::HashSet, path::Path};

use super::index::{self, Index};
use crate::{archive::EpochMeta, keychain::StorageKey};

pub struct History {
    // Only the suffix in memory; every historical query also checks the authenticated prefix.
    pub(super) spine: Vec<String>,
    pub(crate) epoch_oid: String,
    pub(crate) epoch_meta: EpochMeta,
    pub(crate) epochs: Vec<(String, EpochMeta)>,
    pub(crate) covered: bool,
    pub view: View,
    pub published: HashSet<String>,
    pub(super) destinations: HashSet<(String, String)>,
    pub(crate) index: Index,
    pub(super) snapshot: Option<super::merkle::Snapshot>,
}

impl History {
    pub(super) fn live(
        &self,
        s: &super::RepoSession,
    ) -> Result<(zeroize::Zeroizing<Vec<u8>>, SignatureKeyPair)> {
        let m = &self.epoch_meta;
        let db = s.paths.mls_sqlite();
        let sk = &s.storage_key;
        // The verified epoch selects the signer and slot, never the reverse.
        let cached = || -> Result<_> {
            let signer = mls::live_signer(&db, sk, &self.epoch_oid)?;
            let secret = zeroize::Zeroizing::new(
                epoch_log::journal_secret(&s.paths, sk, m.epoch)?.context("missing slot")?,
            );
            ensure!(
                crate::archive::compute_secret_commitment(&secret, &s.group_id, m.epoch)
                    == m.secret_commitment,
                "wrong epoch slot"
            );
            Ok((secret, signer))
        };
        let (secret, signer) = cached().or_else(|_| -> Result<_> {
            let p = mls::SqliteProvider::open_readonly_memory(&db, sk)?;
            let g = mls::load_group(&p, &s.group_id)?;
            let secret = zeroize::Zeroizing::new(mls::export_epoch_secret(&p, &g)?);
            epoch_log::check_live(&g, m, &secret, &s.group_id)?;
            Ok((
                secret,
                mls::load_signing_keys(
                    &p,
                    g.own_leaf()
                        .context("not active")?
                        .signature_key()
                        .as_slice(),
                )?,
            ))
        })?;
        let i = m
            .roster
            .binary_search_by(|r| r.member_id.cmp(&s.identity.member_id))
            .ok()
            .context("not active")?;
        ensure!(
            signer.public() == m.roster[i].signature_key
                && signer.public() == s.identity.public_key_bytes()?,
            "signing identity mismatch"
        );
        Ok((secret, signer))
    }

    pub(super) fn signer(
        &self,
        sess: &super::RepoSession,
        ctx: &crate::filter::FilterContext,
    ) -> Result<SignatureKeyPair> {
        let (secret, signer) = self.live(sess)?;
        ensure!(
            ctx.evicted_at.is_none()
                && self.epoch_meta.epoch == ctx.epoch
                && secret == ctx.epoch_secret,
            "epoch changed while signing; retry"
        );
        Ok(signer)
    }

    pub(super) fn promote(&mut self, sess: &super::RepoSession) -> Result<()> {
        if self.spine.is_empty() {
            return Ok(());
        }
        let root = &sess.paths.root;
        let ctx = crate::filter::incoming(sess, self)?;
        if ctx.evicted_at.is_none() && ctx.epoch == self.epoch_meta.epoch {
            let _ = index::save(root, &sess.storage_key, &sess.config.genesis_oid, self);
        }
        Ok(())
    }

    pub(super) fn includes(&self, id: &str) -> Result<bool> {
        Ok(self.spine.iter().any(|p| p == id) || self.index.log(id)?)
    }
    pub(super) fn contains(&self, id: &str) -> Result<bool> {
        Ok(self.published.contains(id) || self.index.code(id)?)
    }
    pub(super) fn destination(&self, name: &str, id: &str) -> Result<bool> {
        Ok(self
            .destinations
            .contains(&(name.to_owned(), id.to_owned()))
            || self.index.destination(name, id)?)
    }
}

fn empty_tree(root: &Path) -> Result<String> {
    Ok(git::git_run_stdin(root, &["mktree"], b"")?
        .trim()
        .to_owned())
}

/// Full replay for audit and independent comparisons, never accelerated by device state.
pub fn local(root: &Path, chain: &Chain) -> Result<History> {
    let head = resolve_ref(root, LOG)
        .context("missing refs/mlsgit/publications; fetch the publication history")?;
    replay(root, chain, &head, None, None)
}

pub(super) fn pinned(sess: &super::RepoSession) -> Result<History> {
    let root = &sess.paths.root;
    let tip =
        epoch_log::latest_epoch_ref(root).context("missing control-plane ref refs/mlsgit/epoch")?;
    if let Ok(h) = index::load(root, &sess.storage_key, &sess.config.genesis_oid) {
        if h.epoch_oid == tip && resolve_ref(root, LOG).as_ref() == Some(&h.view.tip) {
            return Ok(h);
        }
    }
    let chain = epoch_log::verify_epoch_chain(root, &tip, &sess.group_id, sess.genesis())?;
    verified(root, &chain, &sess.storage_key)
}

pub(super) fn verified(root: &Path, chain: &Chain, sk: &StorageKey) -> Result<History> {
    let head = resolve_ref(root, LOG).context("missing publication pin")?;
    let genesis = &chain.first().context("empty epoch chain")?.0;
    resume(
        root,
        chain,
        &head,
        Some(&head),
        index::load(root, sk, genesis).ok(),
    )
}

fn resume(
    root: &Path,
    chain: &Chain,
    head: &str,
    pin: Option<&str>,
    cached: Option<History>,
) -> Result<History> {
    if let Some(h) = cached {
        if let Ok(result) = replay(root, chain, head, pin, Some(h)) {
            return Ok(result);
        }
    }
    replay(root, chain, head, pin, None)
}

pub(super) fn replay(
    root: &Path,
    chain: &Chain,
    head: &str,
    pin: Option<&str>,
    cached: Option<History>,
) -> Result<History> {
    let (first, meta) = chain.first().context("empty epoch chain")?;
    ensure!(
        cached.is_some() || meta.epoch == 0,
        "missing verified epoch prefix"
    );
    let genesis = cached.as_ref().map_or(first, |h| &h.index.genesis).clone();
    let mut h = cached.unwrap_or_else(|| History {
        view: View::genesis(&genesis),
        spine: vec![genesis.clone()],
        published: HashSet::new(),
        destinations: HashSet::new(),
        epoch_oid: genesis.clone(),
        epoch_meta: meta.clone(),
        epochs: Vec::new(),
        covered: false,
        snapshot: None,
        index: Index::default(),
    });
    h.index.genesis = genesis.clone();
    ensure!(
        mlsgit_publication::at(chain, h.view.epoch as u64)
            .is_some_and(|(oid, _)| oid == &h.epoch_oid),
        "wrong indexed epoch"
    );
    let start = h.view.epoch - meta.epoch as usize;
    h.epochs = chain[start..].to_vec();
    for (_, m) in h.epochs.iter().skip(usize::from(h.spine.is_empty())) {
        h.index.remember(m)?;
    }
    let mut reader = super::integrity::Replay::open(root)?;
    reader.snapshot = h.snapshot.take();
    let tree = empty_tree(root)?;
    // Walk signed first parents, never `rev-list --not` or code/retention parents.
    let mut next = head.to_owned();
    let mut suffix = Vec::new();
    let mut seen = HashSet::new();
    while next != h.view.tip {
        ensure!(
            next != genesis && seen.insert(next.clone()),
            "publication rollback or fork"
        );
        let entry = Signed::parse(&reader.objects.read("commit", &next)?, &tree)?;
        let parent = entry.transition.parent.clone();
        suffix.push((next, entry));
        next = parent;
    }
    ensure!(
        pin.is_none_or(|id| id == next || seen.contains(id)),
        "publication rollback or fork"
    );
    for (oid, entry) in suffix.into_iter().rev() {
        let t = &entry.transition;
        if t.destination != EPOCH_REF {
            if !h.view.heads.contains_key(&t.destination) {
                git_run(root, &["check-ref-format", &t.destination])?;
            }
            if let Some(id) = &t.new {
                h.destinations.insert((t.destination.clone(), id.clone()));
            }
        }
        h.view.apply(chain, &oid, entry, |parent, new, epoch| {
            super::integrity::verify_import(
                &mut reader,
                root,
                parent,
                new,
                chain,
                epoch,
                &mut h.published,
                &h.index,
                None,
            )
        })?;
        h.spine.push(oid);
    }
    reader.objects.finish()?;
    ensure!(
        h.view.tip == head && h.view.epoch as u64 == chain.last().unwrap().1.epoch,
        "publication and epoch tips disagree"
    );
    (h.epoch_oid, h.epoch_meta) = chain.last().unwrap().clone();
    h.snapshot = reader.snapshot;
    Ok(h)
}

pub(super) fn origin(root: &Path) -> Result<String> {
    let url = git_run(root, &["remote", "get-url", "origin"])?;
    Ok(url
        .trim()
        .strip_prefix("mlsgit::")
        .unwrap_or(url.trim())
        .to_owned())
}

pub(super) fn pin(root: &Path, old: Option<&str>, head: &str, epoch: &str) -> Result<()> {
    let old = old
        .map(String::from)
        .unwrap_or_else(|| "0".repeat(head.len()));
    git::git_run_stdin(
        root,
        &["update-ref", "--stdin"],
        format!("update {LOG} {head} {old}\nupdate {REMOTE_EPOCH_REF} {epoch}\n").as_bytes(),
    )?;
    Ok(())
}

/// Fetch immutable objects first. Do not let a code branch update either trusted ref.
pub fn refresh(root: &Path, url: &str, joining: bool) -> Result<History> {
    refresh_with(root, url, joining, None)
}

fn refresh_with(root: &Path, url: &str, joining: bool, listed: Option<History>) -> Result<History> {
    let paths = MlsGitPaths::new(root);
    let config = RepoConfig::read(&paths.config_toml())?;
    let gid = config.group_id_bytes()?;
    let identity = LocalIdentity::read(&paths.identity_toml())?;
    if !joining {
        identity.verify_against_config(&config)?;
        if let Some(epoch) = identity.evicted_at_epoch {
            return Err(mls::EvictedError(epoch).into());
        }
    } else {
        ensure!(identity.group_id.is_empty(), "already joined");
    }
    let pin_oid = resolve_ref(root, LOG);
    let remote = git_run(root, &["ls-remote", "--refs", url, LOG, EPOCH_REF])?;
    let lookup = |name: &str| {
        remote
            .lines()
            .filter_map(|l| l.split_once('\t'))
            .find(|(_, n)| *n == name)
            .map(|(id, _)| id)
    };
    let head = lookup(LOG).context("missing remote publication log")?;
    let epoch = lookup(EPOCH_REF).context("missing remote MLS epoch")?;
    for oid in [head, epoch] {
        ensure!(
            crate::seal::is_valid_git_oid_bytes(oid.as_bytes()),
            "invalid remote object id"
        );
    }
    if pin_oid.as_deref() != Some(head) {
        git_run(
            root,
            &[
                "fetch",
                "--quiet",
                "--no-write-fetch-head",
                "--no-tags",
                "--no-recurse-submodules",
                url,
                LOG,
            ],
        )?;
    }
    ensure!(!config.genesis_oid.is_empty(), "missing pinned genesis");
    let history = if joining {
        let chain = epoch_log::verify_epoch_chain(root, epoch, &gid, Some(&config.genesis_oid))?;
        replay(root, &chain, head, pin_oid.as_deref(), None)?
    } else {
        let sk = crate::keychain::resolve_storage_key(&identity)?;
        let cached = pin_oid
            .as_ref()
            .and_then(|_| index::load(root, &sk, &config.genesis_oid).ok());
        let sess = super::RepoSession {
            paths,
            config,
            group_id: gid,
            identity,
            storage_key: sk,
        };
        // A stale index can seed normal replay, but cannot select a live credential.
        if cached
            .as_ref()
            .is_some_and(|h| h.epoch_oid == epoch && Some(&h.view.tip) == pin_oid.as_ref())
            && resolve_ref(root, EPOCH_REF).as_deref() == Some(epoch)
            && !sess.paths.state_dir().join("mls.sqlite.bak").try_exists()?
            && !sess
                .paths
                .state_dir()
                .join("mls.sqlite.sync.bak")
                .try_exists()?
        {
            let h = cached.unwrap();
            h.live(&sess)?;
            if h.view.tip == head {
                h
            } else {
                let chain = [(h.epoch_oid.clone(), h.epoch_meta.clone())];
                replay(root, &chain, head, pin_oid.as_deref(), Some(h))?
            }
        } else {
            let check = |base: Option<History>| -> Result<History> {
                let chain = epoch_log::verify_epoch_chain_with_openmls(
                    root,
                    &sess.paths,
                    &sess.storage_key,
                    &sess.group_id,
                    epoch,
                    sess.genesis(),
                    base.as_ref(),
                )?;
                replay(root, &chain, head, pin_oid.as_deref(), base)
            };
            match listed {
                Some(h)
                    if pin_oid.as_deref() == Some(head)
                        && h.view.tip == head
                        && h.epoch_oid == epoch =>
                {
                    h
                }
                _ => match cached {
                    Some(h) => check(Some(h)).or_else(|_| check(None))?,
                    None => check(None)?,
                },
            }
        }
    };
    pin(root, pin_oid.as_deref(), head, epoch)?;
    // A process may have died after acceptance but before cleaning its durable proposal.
    for name in git_run(
        root,
        &[
            "for-each-ref",
            "--format=%(refname)",
            "refs/mlsgit/pending/",
        ],
    )?
    .lines()
    {
        if let Some(id) = name.strip_prefix("refs/mlsgit/pending/") {
            if history.includes(id)? {
                let _ = git_run(root, &["update-ref", "-d", name, id]);
            }
        }
    }
    Ok(history)
}

/// Admit the signed history and MLS state, never a claim of plaintext readability.
pub fn for_fetch(root: &Path, url: &str) -> Result<History> {
    let mut history = refresh(root, url, false)?;
    if !history.spine.is_empty() {
        history.promote(&super::RepoSession::open(root)?)?;
    }
    Ok(history)
}

fn prepare(root: &Path, transition: Transition, keys: &SignatureKeyPair) -> Result<String> {
    let signature = mls::sign_bytes(keys, &transition.payload()?)?;
    let raw = Signed {
        transition,
        signature,
    }
    .commit(&empty_tree(root)?)?;
    Ok(git::git_run_stdin(
        root,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        &raw,
    )?
    .trim()
    .to_owned())
}

pub fn prepare_epoch(
    root: &Path,
    group: &str,
    signer: &str,
    keys: &SignatureKeyPair,
    epoch: &str,
    new: &str,
    parent: &str,
) -> Result<String> {
    prepare(
        root,
        Transition {
            group: group.into(),
            signer: signer.into(),
            parent: parent.into(),
            epoch: epoch.into(),
            destination: EPOCH_REF.into(),
            old: Some(epoch.into()),
            new: Some(new.into()),
        },
        keys,
    )
}

/// A single immutable proposal; never push the publication or its destination separately.
pub(super) fn send(root: &Path, url: &str, next: &str, bootstrap: bool) -> Result<()> {
    let signed = Signed::parse(&git::cat_file_commit(root, next)?, &empty_tree(root)?)?;
    let args = signed.transition.push_args(url, next, bootstrap)?;
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    // Keep the complete signed object reachable across process death or a lost ACK.
    let staged = format!("refs/mlsgit/pending/{next}");
    git_run(root, &["update-ref", &staged, next])?;
    #[cfg(all(feature = "fs-faults", debug_assertions))]
    crate::faults::boundary("send");
    if let Err(err) = git_run(root, &args) {
        let observed = refresh(root, url, false);
        if !observed.and_then(|h| h.includes(next)).unwrap_or(false) {
            return Err(err);
        }
    }
    #[cfg(all(feature = "fs-faults", debug_assertions))]
    crate::faults::boundary("accepted");
    let _ = git_run(root, &["update-ref", "-d", &staged, next]);
    Ok(())
}

pub fn push_code(
    root: &Path,
    url: &str,
    name: &str,
    new: Option<&str>,
    force: bool,
    advertised: &std::collections::BTreeMap<String, String>,
    listed: Option<History>,
) -> Result<()> {
    ensure!(is_code_ref(name), "unsupported publication destination");
    git_run(root, &["check-ref-format", name])?;
    let sess = super::RepoSession::open(root)?;
    sess.paths.require_attached()?;
    let bootstrap = !advertised.contains_key(LOG)
        && !advertised.contains_key(EPOCH_REF)
        && resolve_ref(root, REMOTE_EPOCH_REF).is_none();
    let mut history = if bootstrap {
        let epoch = resolve_ref(root, EPOCH_REF).context("missing genesis")?;
        let chain = epoch_log::verify_epoch_chain(root, &epoch, &sess.group_id, sess.genesis())?;
        local(root, &chain)?
    } else {
        refresh_with(root, url, false, listed)?
    };
    let parent = history.view.tip.clone();
    let old = history.view.heads.get(name).map(String::as_str);
    ensure!(
        bootstrap || advertised.get(LOG) == Some(&parent),
        "publication changed after advertisement; retry"
    );
    ensure!(
        advertised.get(name).map(String::as_str) == old,
        "remote destination disagrees with publication; retry"
    );
    ensure!(old != new, "no publication change");
    if let (Some(a), Some(b)) = (old, new) {
        if !force {
            git_run(root, &["merge-base", "--is-ancestor", a, b])
                .context("non-fast-forward publication")?;
        }
    }
    let ctx = crate::filter::incoming(&sess, &history)?;
    // The read-only eviction fallback intentionally stays behind the published epoch.
    if let Some(epoch) = ctx.evicted_at {
        anyhow::bail!("cannot push: removed from this mlsgit group at epoch {epoch}");
    }
    if let Some(id) = new {
        if history.contains(id)? {
            super::integrity::verify_revision(root, id, false, false)?;
        }
    }
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(sess.paths.sync_lock())?;
    lock.lock()?;
    ensure!(
        !sess.paths.state_dir().join("mls.sqlite.bak").try_exists()?,
        "unresolved MLS update"
    );
    let epoch = resolve_ref(root, EPOCH_REF).context("missing MLS epoch")?;
    let chain = [(history.epoch_oid.clone(), history.epoch_meta.clone())];
    ensure!(
        history.epoch_oid == epoch
            && history.view.epoch == ctx.epoch as usize
            && history.epoch_meta.epoch == ctx.epoch,
        "stale publication; sync first"
    );
    let keys = history.signer(&sess, &ctx)?;
    let next = prepare(
        root,
        Transition {
            group: sess.config.group_id,
            signer: sess.identity.member_id,
            parent: parent.clone(),
            epoch: epoch.clone(),
            destination: name.into(),
            old: old.map(String::from),
            new: new.map(String::from),
        },
        &keys,
    )?;
    // Extend the exact verified prefix by one signed object. Drop the tentative state on error.
    let entry = Signed::parse(&git::cat_file_commit(root, &next)?, &empty_tree(root)?)?;
    ensure!(
        entry.transition.destination == name,
        "proposal destination mismatch"
    );
    let mut replay = super::integrity::Replay::open(root)?;
    replay.snapshot = history.snapshot.take();
    history
        .view
        .apply(&chain, &next, entry, |parent, new, epoch| {
            super::integrity::verify_import(
                &mut replay,
                root,
                parent,
                new,
                &chain,
                epoch,
                &mut history.published,
                &history.index,
                Some(&ctx),
            )
        })?;
    replay.objects.finish()?;
    history.snapshot = replay.snapshot;
    history.spine.push(next.clone());
    if let Some(id) = new {
        history
            .destinations
            .insert((name.to_owned(), id.to_owned()));
    }
    send(root, url, &next, bootstrap)?;
    if resolve_ref(root, LOG).as_deref() == Some(&parent) {
        pin(root, Some(&parent), &next, &epoch)?;
        let _ = index::save(
            root,
            &sess.storage_key,
            &sess.config.genesis_oid,
            &mut history,
        );
    }
    Ok(())
}

#[cfg(all(test, debug_assertions))]
mod scale;
