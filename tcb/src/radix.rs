//! Canonical compressed binary trie. Only hashes are stored; no I/O or private keys.
use anyhow::{ensure, Result};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, rc::Rc};

pub type Hash = [u8; 32];

/// Untrusted content-addressed records from an earlier authenticated root.
pub trait Source {
    fn read(&self, id: &Hash) -> Result<Vec<u8>>;
}

#[derive(Clone, Copy)]
enum Node {
    Leaf(Hash, Hash),
    Fork(Hash, u8, [Hash; 2]),
}

impl Node {
    fn encode(self) -> Vec<u8> {
        match self {
            Self::Leaf(key, value) => [&[3u8][..], &key, &value].concat(),
            Self::Fork(prefix, bit, [l, r]) => {
                let mut raw = crate::seal::merkle_node_preimage(&l, &r);
                raw.push(bit);
                raw.extend_from_slice(&prefix);
                raw
            }
        }
    }

    fn parse(raw: &[u8]) -> Result<Self> {
        match (raw.first(), raw.len()) {
            (Some(3), 65) => Ok(Self::Leaf(raw[1..33].try_into()?, raw[33..].try_into()?)),
            (Some(1), 98) => Ok(Self::Fork(
                raw[66..].try_into()?,
                raw[65],
                [raw[1..33].try_into()?, raw[33..65].try_into()?],
            )),
            _ => anyhow::bail!("invalid radix node"),
        }
    }

    fn position(self) -> (Hash, usize) {
        match self {
            Self::Leaf(k, _) => (k, 256),
            Self::Fork(k, b, _) => (k, b as usize),
        }
    }
}

fn route(key: &Hash, min: usize, bit: usize) -> Result<(usize, usize)> {
    let (byte, shift, next) = crate::protocol::radix_slot(min, bit)
        .ok_or_else(|| anyhow::anyhow!("invalid radix depth"))?;
    Ok((((key[byte] >> shift) & 1) as usize, next))
}

fn common(a: &Hash, b: &Hash) -> usize {
    for i in 0..32 {
        if a[i] != b[i] {
            return 8 * i + (a[i] ^ b[i]).leading_zeros() as usize;
        }
    }
    256
}

/// Only new or replaced nodes are resident. Child hashes authenticate lazy reads.
#[derive(Default, Clone)]
pub struct Trie {
    root: Option<Hash>,
    changed: HashMap<Hash, Node>,
    source: Option<Rc<dyn Source>>,
}

impl Trie {
    pub fn open(root: Option<Hash>, source: Rc<dyn Source>) -> Self {
        Self {
            root,
            source: Some(source),
            ..Self::default()
        }
    }

    pub fn root(&self) -> Option<Hash> {
        self.root
    }

    /// Authenticate only the root; descendants are checked on demand.
    pub fn check_root(&self) -> Result<()> {
        if let Some(id) = self.root {
            self.read(id)?;
        }
        Ok(())
    }

    pub fn records(&self) -> impl Iterator<Item = (&Hash, Vec<u8>)> {
        self.changed.iter().map(|(id, node)| (id, node.encode()))
    }

    fn read(&self, id: Hash) -> Result<Node> {
        if let Some(node) = self.changed.get(&id) {
            return Ok(*node);
        }
        let raw = self
            .source
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("missing radix node"))?
            .read(&id)?;
        ensure!(
            Hash::from(Sha256::digest(&raw)) == id,
            "radix node mismatch"
        );
        Node::parse(&raw)
    }

    fn put(&mut self, node: Node) -> Hash {
        let id = Sha256::digest(node.encode()).into();
        self.changed.insert(id, node);
        id
    }

    pub fn get(&self, key: Hash) -> Result<Option<Hash>> {
        let Some(mut id) = self.root else {
            return Ok(None);
        };
        let mut min = 0;
        loop {
            match self.read(id)? {
                Node::Leaf(k, value) => return Ok((key == k).then_some(value)),
                Node::Fork(_, bit, children) => {
                    let (i, next) = route(&key, min, bit as usize)?;
                    min = next;
                    id = children[i];
                }
            }
        }
    }

    /// Returns whether the key was present. Discard the tentative trie on any error.
    pub fn set(&mut self, key: Hash, value: Option<Hash>) -> Result<bool> {
        let mut path = Vec::new();
        let mut min = 0;
        let mut cursor = self.root;
        let mut present = false;
        let mut next = value.map(|v| self.put(Node::Leaf(key, v)));
        while let Some(id) = cursor {
            let node = self.read(id)?;
            let (k, depth) = node.position();
            let split = common(&key, &k);
            if split < depth {
                let Some(leaf) = next else { return Ok(false) };
                let mut prefix = key;
                prefix[split / 8] &= !(0xff >> (split % 8));
                prefix[split / 8 + 1..].fill(0);
                let children = if route(&key, min, split)?.0 == 0 {
                    [leaf, id]
                } else {
                    [id, leaf]
                };
                next = Some(self.put(Node::Fork(prefix, split as u8, children)));
                break;
            }
            match node {
                Node::Leaf(..) => {
                    present = true;
                    if next == Some(id) {
                        return Ok(true);
                    }
                    self.changed.remove(&id);
                    break;
                }
                Node::Fork(prefix, bit, children) => {
                    let (i, bound) = route(&key, min, depth)?;
                    min = bound;
                    path.push((id, prefix, bit, children, i));
                    cursor = Some(children[i]);
                }
            }
        }
        for (id, prefix, bit, mut children, i) in path.into_iter().rev() {
            self.changed.remove(&id);
            next = Some(match next {
                None => children[1 - i],
                Some(child) => {
                    children[i] = child;
                    self.put(Node::Fork(prefix, bit, children))
                }
            });
        }
        self.root = next;
        Ok(present)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn side(key: &Hash, bit: usize) -> usize {
        ((key[bit / 8] >> (7 - bit % 8)) & 1) as usize
    }

    // Independent sorted-range reconstruction, including long common prefixes.
    fn rebuild(rows: &[(Hash, Hash)]) -> Option<Hash> {
        match rows {
            [] => None,
            [(k, v)] => Some(Sha256::digest([&[3u8][..], k, v].concat()).into()),
            _ => {
                let bit = (0..256)
                    .find(|&b| side(&rows[0].0, b) != side(&rows.last().unwrap().0, b))
                    .unwrap();
                let mid = rows.partition_point(|(k, _)| side(k, bit) == 0);
                let mut prefix = [0u8; 32];
                for i in 0..bit {
                    prefix[i / 8] |= (side(&rows[0].0, i) as u8) << (7 - i % 8);
                }
                let l = rebuild(&rows[..mid]).unwrap();
                let r = rebuild(&rows[mid..]).unwrap();
                Some(Sha256::digest([&[1u8][..], &l, &r, &[bit as u8], &prefix].concat()).into())
            }
        }
    }

    struct Disk(HashMap<Hash, Vec<u8>>);
    impl Source for Disk {
        fn read(&self, id: &Hash) -> Result<Vec<u8>> {
            self.0
                .get(id)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("missing page"))
        }
    }

    #[test]
    fn lazy_restart_and_substitution() -> Result<()> {
        let mut tree = Trie::default();
        for i in 0..=255 {
            tree.set([i; 32], Some([i; 32]))?;
        }
        let mut disk: HashMap<_, _> = tree.records().map(|(id, raw)| (*id, raw)).collect();
        let mut next = Trie::open(tree.root(), Rc::new(Disk(disk.clone())));
        assert!(next.set([99; 32], None)?);
        assert!(next.set([100; 32], Some([1; 32]))?);
        assert!(next.records().count() <= 16);
        disk.extend(next.records().map(|(id, raw)| (*id, raw)));
        let restored = Trie::open(next.root(), Rc::new(Disk(disk.clone())));
        assert_eq!(restored.get([99; 32])?, None);
        assert_eq!(restored.get([100; 32])?, Some([1; 32]));
        assert_eq!(restored.get([10; 32])?, Some([10; 32]));
        let bad = disk
            .values_mut()
            .find(|b| **b == Node::Leaf([10; 32], [10; 32]).encode())
            .unwrap();
        *bad = Node::Leaf([99; 32], [8; 32]).encode();
        let damaged = Trie::open(next.root(), Rc::new(Disk(disk)));
        assert!(damaged.get([10; 32]).is_err());
        Ok(())
    }

    #[test]
    fn canonical_under_churn() {
        let mut trie = Trie::default();
        let mut refs = BTreeMap::new();
        for i in 0..300u32 {
            let j = (i * 29) % 61;
            let mut key = [0; 32];
            key[31] = j as u8;
            if j % 2 == 0 {
                key = Sha256::digest(key).into();
            }
            let v = (i % 3 != 0).then(|| Sha256::digest(i.to_be_bytes()).into());
            let old = match v {
                Some(v) => refs.insert(key, v),
                None => refs.remove(&key),
            };
            assert_eq!(trie.set(key, v).unwrap(), old.is_some());
            assert_eq!(trie.get(key).unwrap(), v);
            assert_eq!(
                trie.root(),
                rebuild(&refs.iter().map(|(&k, &v)| (k, v)).collect::<Vec<_>>())
            );
            assert_eq!(trie.records().count(), (2 * refs.len()).saturating_sub(1));
        }
    }
}
