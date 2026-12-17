//! Disposable replay acceleration. The Git publication ref, not this database, is the pin.
use super::{merkle::Snapshot, publication::History};
use crate::{crypto, keychain::StorageKey, paths::MlsGitPaths};
use anyhow::{ensure, Context, Result};
use mlsgit_tcb::radix::{Hash, Source, Trie};
use rusqlite::{params, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    rc::Rc,
};

const DOMAIN: &[u8] = b"mlsgit-verified-v3\0";

#[derive(Serialize, Deserialize)]
struct Header {
    tip: String,
    epoch: usize,
    epoch_oid: String,
    epoch_meta: crate::archive::EpochMeta,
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
    repaired: std::cell::OnceCell<std::collections::HashMap<Hash, Vec<u8>>>,
}

impl Source for Store {
    fn read(&self, id: &Hash) -> Result<Vec<u8>> {
        let query = || -> Result<Vec<u8>> {
            Ok(self
                .db
                .prepare_cached("SELECT data FROM nodes WHERE id=?1")?
                .query_row([id], |r| r.get(0))?)
        };
        if let Ok(raw) = query() {
            if Hash::from(Sha256::digest(&raw)) == *id {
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

#[derive(Default)]
pub(super) struct Index {
    facts: Trie,
    loaded: bool,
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
    pub fn loaded(&self) -> bool {
        self.loaded
    }
}

pub(super) fn load(root: &Path, sk: &StorageKey, genesis: &str) -> Result<History> {
    let conn = Connection::open_with_flags(path(root), OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    conn.execute_batch("PRAGMA trusted_schema=OFF;")?;
    let data: Vec<u8> = conn.query_row("SELECT data FROM state WHERE id=1", [], |r| r.get(0))?;
    let (nonce, ct) = data
        .split_at_checked(crypto::NONCE_SIZE)
        .context("short index header")?;
    let header: Header = serde_json::from_slice(&crypto::aead_siv_decrypt(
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
        repaired: Default::default(),
    });
    let index = Index {
        facts: Trie::open(header.facts, db.clone()),
        loaded: true,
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
        view: mlsgit_publication::View {
            tip: header.tip,
            epoch: header.epoch,
            heads: header.heads,
        },
        epoch_oid: header.epoch_oid,
        epoch_meta: header.epoch_meta,
        index,
        snapshot,
        spine: vec![],
        published: Default::default(),
        destinations: Default::default(),
        content: Default::default(),
    })
}

fn collect(h: &mut History) -> Result<()> {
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
}

// Never save a structural-only replay. A failed write must not change the pin or fail a push.
pub(super) fn save(root: &Path, sk: &StorageKey, genesis: &str, h: &mut History) -> Result<()> {
    if h.spine.is_empty() {
        return Ok(());
    }
    let file = path(root);
    // Build a cold replacement separately, even if the old SQLite file is unreadable.
    let replacement = if h.index.loaded() {
        None
    } else {
        Some(tempfile::NamedTempFile::new_in(file.parent().unwrap())?)
    };
    collect(h)?;
    let header = Header {
        tip: h.view.tip.clone(),
        epoch: h.view.epoch,
        epoch_oid: h.epoch_oid.clone(),
        epoch_meta: h.epoch_meta.clone(),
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
