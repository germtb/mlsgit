//! One signed edit per epoch. All roots in a replay share immutable, content-addressed pages.
use crate::{
    archive::ArchivedMember,
    radix::{Hash, Source, Trie},
};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{cell::RefCell, collections::HashMap, rc::Rc};

#[derive(Default)]
pub struct Pages {
    pub nodes: RefCell<HashMap<Hash, Vec<u8>>>,
    pub base: Option<Rc<dyn Source>>,
}

impl Source for Pages {
    fn read(&self, id: &Hash) -> Result<Vec<u8>> {
        if let Some(raw) = self.nodes.borrow().get(id) {
            return Ok(raw.clone());
        }
        self.base.as_ref().context("missing roster page")?.read(id)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub enum Change {
    Put(ArchivedMember),
    Remove(String),
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Roster {
    pub root: Hash,
    pub count: u64,
    pub change: Change,
    #[serde(skip)]
    pub pages: Rc<Pages>,
}

fn key(id: &str) -> Hash {
    Sha256::digest(id.as_bytes()).into()
}

impl Roster {
    pub fn get(&self, id: &str) -> Result<Option<ArchivedMember>> {
        let trie = Trie::open(Some(self.root), self.pages.clone());
        let Some(hash) = trie.get(key(id))? else {
            return Ok(None);
        };
        let raw = self.pages.read(&hash)?;
        ensure!(Hash::from(Sha256::digest(&raw)) == hash, "wrong roster page");
        let m: ArchivedMember = serde_json::from_slice(&raw)?;
        ensure!(m.member_id == id, "wrong roster member");
        Ok(Some(m))
    }

    pub fn next(prev: Option<&Self>, author: &str, change: Change) -> Result<Self> {
        let pages = prev.map(|p| p.pages.clone()).unwrap_or_default();
        let mut tree = Trie::open(prev.map(|p| p.root), pages.clone());
        let mut count = prev.map_or(0, |p| p.count);
        match &change {
            Change::Put(m) => {
                ensure!(m.signature_key.len() == 32 && !m.member_id.is_empty(), "invalid member");
                let raw = serde_json::to_vec(m)?;
                let hash = Sha256::digest(&raw).into();
                let present = tree.set(key(&m.member_id), Some(hash))?;
                if let Some(p) = prev {
                    ensure!(present == (m.member_id == author), "duplicate member or missing author");
                    if present {
                        ensure!(
                            p.get(author)?.context("missing signer")?.signature_key != m.signature_key,
                            "unchanged signing key"
                        );
                    }
                } else {
                    ensure!(m.member_id == author, "wrong founder");
                }
                count += u64::from(!present);
                pages.nodes.borrow_mut().insert(hash, raw);
            }
            Change::Remove(id) => {
                ensure!(id != author && tree.set(key(id), None)?, "invalid removal");
                count -= 1;
            }
        }
        pages.nodes.borrow_mut().extend(tree.records().map(|(k, v)| (*k, v)));
        Ok(Self {
            root: tree.root().context("empty roster")?,
            count,
            change,
            pages,
        })
    }

    pub fn matches(&self, members: impl Iterator<Item = ArchivedMember>) -> Result<bool> {
        let mut trie = Trie::default();
        let mut n = 0;
        for m in members {
            let hash = Sha256::digest(serde_json::to_vec(&m)?).into();
            ensure!(!trie.set(key(&m.member_id), Some(hash))?, "duplicate MLS member");
            n += 1;
        }
        Ok(n == self.count && trie.root() == Some(self.root))
    }

    pub fn verify(&mut self, prev: Option<&Self>, author: &str) -> Result<()> {
        let next = Self::next(prev, author, self.change.clone())?;
        ensure!(
            self.root == next.root && self.count == next.count,
            "roster root or count mismatch"
        );
        self.pages = next.pages;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(n: usize) -> ArchivedMember {
        ArchivedMember {
            member_id: format!("{n:032x}"),
            name: "user".into(),
            signature_key: Sha256::digest(n.to_string()).to_vec(),
        }
    }

    #[test]
    fn persistent_roots_and_point_cost() -> Result<()> {
        let founder = member(0);
        let author = &founder.member_id;
        let mut r = Roster::next(None, author, Change::Put(founder.clone()))?;
        let mut members = vec![founder.clone()];
        for n in 2..=1000 {
            members.push(member(n - 1));
            r = Roster::next(Some(&r), author, Change::Put(member(n - 1)))?;
            if !matches!(n, 10 | 100 | 1000) {
                continue;
            }
            assert!(r.matches(members.iter().cloned())?);
            let mut rotated = founder.clone();
            rotated.signature_key = member(n + 1000).signature_key;
            let before = r.pages.nodes.borrow().len();
            let new = Roster::next(Some(&r), author, Change::Put(rotated.clone()))?;
            let written = r.pages.nodes.borrow().len() - before;
            let bytes = serde_json::to_vec(&new)?;
            let old = serde_json::to_vec(&members)?.len();
            eprintln!(
                "members={n} snapshot_bytes={old} signed_roster_bytes={} new_pages={written}",
                bytes.len()
            );
            assert!(bytes.len() < 512 && written <= 258);
            let mut replay: Roster = serde_json::from_slice(&bytes)?;
            replay.verify(Some(&r), author)?;
            assert_eq!(replay.get(author)?, Some(rotated));
            assert_eq!(r.get(author)?, Some(founder.clone()));
            let id = &members[1].member_id;
            let removed = Roster::next(Some(&new), author, Change::Remove(id.clone()))?;
            assert_eq!(removed.get(id)?, None);
            assert_eq!(r.get(id)?, Some(members[1].clone()));
        }
        Ok(())
    }

    #[test]
    fn altered_proofs_are_not_absence() -> Result<()> {
        let a = member(0);
        let id = &a.member_id;
        let base = Roster::next(None, id, Change::Put(a.clone()))?;
        let mut next = Roster::next(Some(&base), id, Change::Put(member(1)))?;
        assert!(Roster::next(Some(&next), id, Change::Put(member(1))).is_err());
        assert!(Roster::next(Some(&next), id, Change::Remove(id.clone())).is_err());
        next.count += 1;
        assert!(next.verify(Some(&base), id).is_err());
        next.count -= 1;
        next.root = base.root;
        assert!(next.verify(Some(&base), id).is_err());
        base.pages.nodes.borrow_mut().remove(&base.root);
        assert!(base.get(id).is_err());
        Ok(())
    }
}
