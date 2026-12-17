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

pub struct History {
    pub spine: Vec<String>,
    epoch_oid: String,
    content: std::collections::HashMap<String, super::integrity::Content>,
    pub view: View,
    pub published: HashSet<String>,
    pub(super) destinations: HashSet<(String, String)>,
}

impl History {
    pub fn verify_content(&self, root: &Path) -> Result<()> {
        super::integrity::verify_content(root, &self.content)
    }
}

fn empty_tree(root: &Path) -> Result<String> {
    Ok(git::git_run_stdin(root, &["mktree"], b"")?
        .trim()
        .to_owned())
}

pub fn local(root: &Path, chain: &Chain) -> Result<History> {
    let head = resolve_ref(root, LOG)
        .context("missing refs/mlsgit/publications; fetch the publication history")?;
    replay(root, chain, &head, None)
}

fn replay(root: &Path, chain: &Chain, head: &str, pin: Option<&str>) -> Result<History> {
    let genesis = &chain.first().context("empty epoch chain")?.0;
    let spine = git_run(root, &["rev-list", "--first-parent", "--reverse", head])?;
    let mut ids = spine.lines();
    ensure!(ids.next() == Some(genesis), "wrong publication genesis");
    if let Some(pin) = pin {
        ensure!(
            spine.lines().any(|id| id == pin),
            "publication rollback or fork"
        );
    }
    let tree = empty_tree(root)?;
    let mut view = View::genesis(genesis);
    let mut published = HashSet::new();
    let mut destinations = HashSet::new();
    let mut replay = super::integrity::Replay::open(root)?;
    for oid in ids {
        let entry = Signed::parse(&replay.objects.read("commit", oid)?, &tree)?;
        if entry.transition.destination != EPOCH_REF {
            if !view.heads.contains_key(&entry.transition.destination) {
                git_run(root, &["check-ref-format", &entry.transition.destination])?;
            }
            if let Some(id) = &entry.transition.new {
                destinations.insert((entry.transition.destination.clone(), id.clone()));
            }
        }
        view.apply(chain, oid, entry, |parent, new, epoch| {
            super::integrity::verify_import(
                &mut replay,
                root,
                parent,
                new,
                chain,
                epoch,
                &mut published,
                None,
            )
        })?;
    }
    replay.objects.finish()?;
    ensure!(
        view.tip == head && view.epoch + 1 == chain.len(),
        "publication and epoch tips disagree"
    );
    Ok(History {
        content: replay.content,
        epoch_oid: chain[view.epoch].0.clone(),
        view,
        published,
        destinations,
        spine: spine.lines().map(str::to_owned).collect(),
    })
}

pub fn origin(root: &Path) -> Result<String> {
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
    let genesis = Some(config.genesis_oid.as_str());
    let chain = if joining {
        epoch_log::verify_epoch_chain(root, epoch, &gid, genesis)?
    } else {
        let sk = crate::keychain::resolve_storage_key(&identity)?;
        epoch_log::verify_epoch_chain_with_openmls(root, &paths, &sk, &gid, epoch, genesis)?
    };
    // Only reuse this helper's own verified advertisement, never a previous command's pin.
    let history = match listed {
        Some(h)
            if pin_oid.as_deref() == Some(head) && h.view.tip == head && h.epoch_oid == epoch =>
        {
            h
        }
        _ => replay(root, &chain, head, pin_oid.as_deref())?,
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
            if history.spine.iter().any(|p| p == id) {
                let _ = git_run(root, &["update-ref", "-d", name, id]);
            }
        }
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
        if !observed.is_ok_and(|h| h.spine.iter().any(|id| id == next)) {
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
    let ctx = crate::filter::load_context(&sess.paths)?;
    // The read-only eviction fallback intentionally stays behind the published epoch.
    if let Some(epoch) = ctx.evicted_at {
        anyhow::bail!("cannot push: removed from this mlsgit group at epoch {epoch}");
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
    let chain = epoch_log::verify_epoch_chain(root, &epoch, &sess.group_id, sess.genesis())?;
    ensure!(
        history.epoch_oid == epoch
            && history.view.epoch == ctx.epoch as usize
            && chain.len() == history.view.epoch + 1,
        "stale publication; sync first"
    );
    let provider =
        mls::SqliteProvider::open_readonly_memory(&sess.paths.mls_sqlite(), &sess.storage_key)?;
    let group = mls::load_group(&provider, &sess.group_id)?;
    ensure!(
        group.epoch().as_u64() == ctx.epoch,
        "MLS state advanced; retry"
    );
    let keys = mls::load_signing_keys(
        &provider,
        group
            .own_leaf()
            .context("not active")?
            .signature_key()
            .as_slice(),
    )?;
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
                Some(&ctx),
            )
        })?;
    replay.objects.finish()?;
    send(root, url, &next, bootstrap)?;
    if resolve_ref(root, LOG).as_deref() == Some(&parent) {
        pin(root, Some(&parent), &next, &epoch)?;
    }
    Ok(())
}

#[cfg(all(test, debug_assertions))]
mod scale;
