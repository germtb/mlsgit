//! Disposable replay acceleration. The Git publication ref, not this database, is the pin.
use super::{merkle::Snapshot, publication::History};
use crate::{crypto, keychain::StorageKey, paths::MlsGitPaths};
use anyhow::{ensure, Context, Result};
use mlsgit_tcb::{radix::{Hash, Source, Trie}, roster::Pages};
use rusqlite::{params, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    rc::Rc,
};

const DOMAIN: &[u8] = b"mlsgit-verified-v3-structure\0";

#[derive(Serialize, Deserialize)]
struct Header {
    tip: String,
    epoch: usize,
    floor: u64,
    epoch_oid: String,
    epoch_meta: crate::archive::EpochMeta,
    covered: bool,
    heads: BTreeMap<String, String>,
    facts: Option<Hash>,
    snapshot: Option<(String, u64, usize, Hash)>,
}

struct Store {
    db: Connection,
    root: PathBuf,
    genesis: String,
    tip: String,
    epoch: String,
    group: Vec<u8>,
    recent: std::cell::RefCell<BTreeMap<Hash, Vec<u8>>>,
    repaired: std::cell::OnceCell<std::collections::HashMap<Hash, Vec<u8>>>,
}

impl Source for Store {
    fn read(&self, id: &Hash) -> Result<Vec<u8>> {
        // Only digest-checked public pages, scoped to this sealed index handle.
        if let Some(raw) = self.recent.borrow().get(id) { return Ok(raw.clone()); }
        let query = || -> Result<Vec<u8>> {
            Ok(self
                .db
                .prepare_cached("SELECT data FROM nodes WHERE id=?1")?
                .query_row([id], |r| r.get(0))?)
        };
        if let Ok(raw) = query() {
            if Hash::from(Sha256::digest(&raw)) == *id {
                if raw.len() <= 1024 && self.recent.borrow().len() < 4096 {
                    self.recent.borrow_mut().insert(*id, raw.clone());
                }
                return Ok(raw);
            }
        }
        // Reconstruct the *sealed* prefix without the index. Trie::read independently
        // checks the requested digest. Never grant membership for an absent record.
        if self.repaired.get().is_none() {
            let chain = crate::epoch_log::verify_epoch_chain(
                &self.root,
                &self.epoch,
                &self.group,
                Some(&self.genesis),
            )?;
            let mut h = super::publication::replay(&self.root, &chain, &self.tip, None, None)?;
            collect(&mut h)?;
            let nodes = records(&h).map(|(id, raw)| (*id, raw)).collect();
            // The header is unchanged. Only content-addressed records are repopulated.
            if let Ok(mut db) =
                Connection::open_with_flags(path(&self.root), OpenFlags::SQLITE_OPEN_READ_WRITE)
            {
                let _ = store_nodes(&mut db, &h, None);
            }
            let _ = self.repaired.set(nodes);
        }
        self.repaired
            .get()
            .and_then(|map| map.get(id))
            .cloned()
            .context("cannot reconstruct verified node")
    }
}

fn path(root: &Path) -> PathBuf {
    MlsGitPaths::new(root).local_dir().join("verified.sqlite")
}

fn key(sk: &StorageKey, genesis: &str) -> StorageKey {
    let mut out = StorageKey::new([0; 32]);
    hkdf::Hkdf::<Sha256>::new(Some(DOMAIN), sk.as_slice())
        .expand(genesis.as_bytes(), out.as_mut())
        .unwrap();
    out
}

fn fact(tag: u8, oid: &str, name: &str) -> Hash {
    let mut h = Sha256::new();
    h.update([tag]);
    crypto::hash_len_prefixed(&mut h, oid.as_bytes());
    h.update(name.as_bytes());
    h.finalize().into()
}

#[derive(Default, Clone)]
pub(crate) struct Index {
    facts: Trie,
    store: Option<Rc<Store>>,
    metadata: BTreeMap<Hash, Vec<u8>>,
    pages: Rc<Pages>,
    floor: u64,
    pub(crate) genesis: String,
}

fn pair(id: &str, key: &[u8]) -> Hash {
    fact(4, id, &crypto::hex_encode(key))
}

impl Index {
    pub fn code(&self, id: &str) -> Result<bool> {
        Ok(self.facts.get(fact(0, id, ""))?.is_some())
    }
    pub fn log(&self, id: &str) -> Result<bool> {
        Ok(self.facts.get(fact(1, id, ""))?.is_some())
    }
    pub fn destination(&self, name: &str, id: &str) -> Result<bool> {
        Ok(self.facts.get(fact(2, id, name))?.is_some())
    }
    pub(crate) fn seen(&self, id: &str, key: &[u8]) -> Result<bool> {
        Ok(self.facts.get(pair(id, key))?.is_some())
    }

    pub(crate) fn remember(&mut self, meta: &crate::archive::EpochMeta) -> Result<()> {
        let raw = serde_json::to_vec(meta)?;
        let digest = Sha256::digest(&raw).into();
        self.metadata.insert(digest, raw);
        self.floor = crate::protocol::next_freshness_floor(self.floor, meta.epoch, !meta.welcomed().is_empty());
        let mut floor_leaf = [0u8; 32];
        floor_leaf[..8].copy_from_slice(&self.floor.to_be_bytes());
        self.facts.set(fact(3, &meta.epoch.to_string(), ""), Some(digest))?;
        self.facts.set(fact(5, &meta.epoch.to_string(), ""), Some(floor_leaf))?;
        self.pages = meta.roster.pages.clone();
        for m in meta.roster.change.puts() {
            self.facts.set(pair(&m.member_id, &m.signature_key), Some([0; 32]))?;
        }
        Ok(())
    }

    pub(crate) fn floor(&self, epoch: u64) -> Result<u64> {
        let leaf = self.facts.get(fact(5, &epoch.to_string(), ""))?.context("unknown epoch floor")?;
        Ok(u64::from_be_bytes(leaf[..8].try_into()?))
    }

    pub(crate) fn meta(&self, epoch: u64) -> Result<crate::archive::EpochMeta> {
        let hash = self
            .facts
            .get(fact(3, &epoch.to_string(), ""))?
            .context("unknown epoch")?;
        let raw = match self.metadata.get(&hash) {
            Some(raw) => raw.clone(),
            None => self
                .store
                .as_ref()
                .context("missing epoch store")?
                .read(&hash)?,
        };
        ensure!(
            Hash::from(Sha256::digest(&raw)) == hash,
            "epoch record mismatch"
        );
        let mut m: crate::archive::EpochMeta = serde_json::from_slice(&raw)?;
        m.roster.pages = self.pages.clone();
        ensure!(m.epoch == epoch, "misplaced epoch record");
        Ok(m)
    }
}

pub(crate) fn load(root: &Path, sk: &StorageKey, genesis: &str) -> Result<History> {
    let conn = Connection::open_with_flags(path(root), OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    conn.execute_batch("PRAGMA trusted_schema=OFF;")?;
    let data: Vec<u8> = conn.query_row("SELECT data FROM state WHERE id=1", [], |r| r.get(0))?;
    let (nonce, ct) = data
        .split_at_checked(crypto::NONCE_SIZE)
        .context("short index header")?;
    let mut header: Header = serde_json::from_slice(&crypto::aead_siv_decrypt(
        &key(sk, genesis),
        nonce,
        ct,
        DOMAIN,
    )?)?;
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    let db = Rc::new(Store {
        db: conn,
        root: root.to_owned(),
        genesis: genesis.to_owned(),
        tip: header.tip.clone(),
        epoch: header.epoch_oid.clone(),
        group: B64.decode(&header.epoch_meta.group_id)?,
        recent: Default::default(),
        repaired: Default::default(),
    });
    header.epoch_meta.roster.pages = Rc::new(Pages {base: Some(db.clone()), ..Default::default()});
    let index = Index {
        pages: header.epoch_meta.roster.pages.clone(),
        facts: Trie::open(header.facts, db.clone()),
        store: Some(db.clone()),
        floor: header.floor,
        genesis: genesis.to_owned(),
        metadata: Default::default(),
    };
    ensure!(index.facts.root().is_some(), "invalid publication index");
    index.facts.check_root()?;
    let snapshot = header.snapshot.map(|(tree, ceiling, files, id)| Snapshot {
        tree,
        ceiling,
        files,
        trie: Trie::open(Some(id), db),
    });
    if let Some(s) = &snapshot {
        s.trie.check_root()?;
    }
    Ok(History {
        prepared: None,
        view: mlsgit_publication::View {
            tip: header.tip,
            epoch: header.epoch,
            heads: header.heads,
        },
        epoch_oid: header.epoch_oid,
        epoch_meta: header.epoch_meta,
        epochs: Vec::new(),
        covered: header.covered,
        index,
        snapshot,
        spine: vec![],
        published: Default::default(),
        destinations: Default::default(),
    })
}

fn collect(h: &mut History) -> Result<()> {
    h.index.metadata.extend(h.index.pages.nodes.borrow().iter().map(|(k,v)| (*k,v.clone())));
    let facts = &mut h.index.facts;
    for id in &h.published {
        facts.set(fact(0, id, ""), Some([0; 32]))?;
    }
    for id in &h.spine {
        facts.set(fact(1, id, ""), Some([0; 32]))?;
    }
    for (name, id) in &h.destinations {
        facts.set(fact(2, id, name), Some([0; 32]))?;
    }
    Ok(())
}

fn records(h: &History) -> impl Iterator<Item = (&Hash, Vec<u8>)> {
    std::iter::once(&h.index.facts)
        .chain(h.snapshot.iter().map(|s| &s.trie))
        .flat_map(Trie::records)
        .chain(h.index.metadata.iter().map(|(id, raw)| (id, raw.clone())))
}

// A verified immediate link extends complete coverage. A repair bundle after a gap
// must prove coverage from scratch, not merely demonstrate local journal possession.
fn ladder(root: &Path, sk: &StorageKey, h: &History) -> Result<bool> {
    use crate::archive::{compute_secret_commitment, unwrap_prev_epoch_secret};
    use crate::epoch_log::{journal_secret, unwrap_key_ladder_counted, verify_epoch_chain};
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    if h.epochs.len() < 2 {
        return Ok(h.covered || h.epoch_meta.epoch == 0);
    }
    let gid = B64.decode(&h.epoch_meta.group_id)?;
    let epoch = h.epoch_meta.epoch;
    let mut secret =
        journal_secret(&MlsGitPaths::new(root), sk, epoch)?.context("missing epoch slot")?;
    ensure!(
        compute_secret_commitment(&secret, &gid, epoch) == h.epoch_meta.secret_commitment,
        "invalid epoch slot"
    );
    if !h.covered && h.epochs[0].1.epoch != 0 {
        let chain = verify_epoch_chain(root, &h.epoch_oid, &gid, Some(&h.index.genesis))?;
        return Ok(unwrap_key_ladder_counted(root, &chain, epoch, secret, &gid)?.1 as u64 == epoch);
    }
    let mut objects = crate::git::ObjectReader::open(root)?;
    for pair in h.epochs.windows(2).rev() {
        let prev = &pair[0].1;
        let (id, m) = &pair[1];
        let raw = objects.blob(root, id, "prev_key.enc")?.context("missing ladder link")?;
        let Ok(key) =
            unwrap_prev_epoch_secret(&raw, &gid, m.epoch, &prev.epoch_authenticator, &secret)
        else {
            return Ok(false);
        };
        if compute_secret_commitment(&key, &gid, prev.epoch) != prev.secret_commitment {
            return Ok(false);
        }
        secret = key;
    }
    objects.finish()?;
    Ok(true)
}

// Cache public verification and MLS evidence only. A cache hit never authorizes plaintext.
pub(super) fn save(root: &Path, sk: &StorageKey, genesis: &str, h: &mut History) -> Result<()> {
    if h.spine.is_empty() {
        return Ok(());
    }
    let file = path(root);
    // Build a cold replacement separately, even if the old SQLite file is unreadable.
    let replacement = if h.index.store.is_some() {
        None
    } else {
        Some(tempfile::NamedTempFile::new_in(file.parent().unwrap())?)
    };
    collect(h)?;
    let header = Header {
        tip: h.view.tip.clone(),
        epoch: h.view.epoch,
        floor: h.index.floor,
        epoch_oid: h.epoch_oid.clone(),
        epoch_meta: h.epoch_meta.clone(),
        covered: ladder(root, sk, h)?,
        heads: h.view.heads.clone(),
        facts: h.index.facts.root(),
        snapshot: h
            .snapshot
            .as_ref()
            .map(|s| (s.tree.clone(), s.ceiling, s.files, s.trie.root().unwrap())),
    };
    let (nonce, ct) =
        crypto::aead_siv_encrypt(&key(sk, genesis), &serde_json::to_vec(&header)?, DOMAIN)?;
    let mut db = Connection::open(replacement.as_ref().map_or(file.as_path(), |f| f.path()))?;
    store_nodes(&mut db, h, Some([&nonce[..], &ct].concat()))?;
    drop(db);
    if let Some(temp) = replacement {
        temp.persist(file)?;
    }
    Ok(())
}

fn store_nodes(db: &mut Connection, h: &History, header: Option<Vec<u8>>) -> Result<()> {
    db.execute_batch("PRAGMA trusted_schema=OFF; CREATE TABLE IF NOT EXISTS state(id INTEGER PRIMARY KEY,data BLOB); CREATE TABLE IF NOT EXISTS nodes(id BLOB PRIMARY KEY,data BLOB) WITHOUT ROWID;")?;
    let tx = db.transaction()?;
    {
        let mut stmt = tx.prepare("INSERT OR REPLACE INTO nodes VALUES(?1,?2)")?;
        for (id, raw) in records(h) {
            stmt.execute(params![id, raw])?;
        }
    }
    if let Some(sealed) = header {
        tx.execute("INSERT OR REPLACE INTO state VALUES(1,?1)", [sealed])?;
    }
    tx.commit()?;
    Ok(())
}

/// Neither the index nor a stale checkout may select the live MLS epoch.
pub(crate) fn current(
    sess: &super::RepoSession,
) -> Result<Option<(History, zeroize::Zeroizing<Vec<u8>>)>> {
    use crate::epoch_log::{resolve_ref, EPOCH_REF, REMOTE_EPOCH_REF};
    let p = &sess.paths;
    if sess.identity.evicted_at_epoch.is_some()
        || crate::recovery::has_pending(p)?
        || p.state_dir().join("mls.sqlite.bak").try_exists()?
        || p.state_dir().join("mls.sqlite.sync.bak").try_exists()?
    {
        return Ok(None);
    }
    let Some(epoch) = resolve_ref(&p.root, EPOCH_REF) else {
        return Ok(None);
    };
    if resolve_ref(&p.root, REMOTE_EPOCH_REF).as_ref() != Some(&epoch) {
        return Ok(None);
    }
    // Losing the disposable index must not force every historical key to open.
    // Legacy migration and enrollment still need the full journal transaction.
    let h = match load(&p.root, &sess.storage_key, &sess.config.genesis_oid) {
        Ok(h) => h,
        Err(_)
            if p.attaching().try_exists()?
                || p.state_dir().join("epoch_secrets.enc").try_exists()? =>
        {
            return Ok(None)
        }
        Err(_) => super::publication::pinned(sess, None)?,
    };
    if h.epoch_oid != epoch {
        return Ok(None);
    }
    let (secret, _) = h.live(sess)?;
    Ok(Some((h, secret)))
}
