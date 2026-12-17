//! Benchmark-only path updates. No persistent cache, keys, tree parser or protocol change.
use mlsgit_tcb::{
    aead::hex_encode,
    seal::{self, LeafKind, MerkleLeaf},
};
use sha2::{Digest, Sha256};
use std::time::Instant;

type Hash = [u8; 32];

fn pair(left: &Hash, right: &Hash) -> Hash {
    Sha256::digest(seal::merkle_node_preimage(left, right)).into()
}

// The input order is fixed at (kind, mode:path). An unpaired node is its own sibling.
pub(super) fn levels(leaves: &[MerkleLeaf]) -> Vec<Vec<Hash>> {
    let mut tree: Vec<Vec<Hash>> = vec![leaves.iter().map(|l| l.hash).collect()];
    while tree.last().unwrap().len() > 1 {
        let next = tree
            .last()
            .unwrap()
            .chunks(2)
            .map(|p| pair(&p[0], p.last().unwrap()))
            .collect();
        tree.push(next);
    }
    tree
}

pub(super) fn replace(tree: &mut [Vec<Hash>], mut i: usize, mut hash: Hash) -> Hash {
    for layer in tree {
        layer[i] = hash;
        if layer.len() == 1 {
            break;
        }
        let left = i & !1;
        hash = pair(&layer[left], layer.get(left + 1).unwrap_or(&layer[left]));
        i /= 2;
    }
    hash
}

fn leaf(i: usize, version: usize) -> MerkleLeaf {
    seal::compute_leaf_with_mode(
        LeafKind::File,
        "100644",
        &format!("dir/{i:09}"),
        &version.to_be_bytes(),
    )
}

#[test]
fn updates_match_full_roots() {
    for n in [1usize, 2, 3, 5, 7, 8, 9, 31, 32, 33] {
        let mut leaves: Vec<_> = (0..n).map(|i| leaf(i, 0)).collect();
        let mut tree = levels(&leaves);
        for i in (0..n).rev() {
            leaves[i] = leaf(i, 1);
            let root = replace(&mut tree, i, leaves[i].hash);
            let expected = (0..n).map(|j| leaf(j, usize::from(j >= i))).collect();
            assert_eq!(hex_encode(&root), seal::compute_merkle_root(expected));
        }
    }
}

#[test]
#[ignore = "timings, not CI thresholds"]
fn point_cost() {
    for n in [100usize, 1000, 10000, 20000, 100000] {
        let mut leaves: Vec<_> = (0..n).map(|i| leaf(i, 0)).collect();
        let mut tree = levels(&leaves);
        let updates: Vec<_> = (1..=1024)
            .map(|v| {
                let i = (v * 7919) % n;
                let l = leaf(i, v);
                leaves[i].hash = l.hash;
                (i, l.hash)
            })
            .collect();
        let start = Instant::now();
        for &(i, h) in &updates {
            std::hint::black_box(replace(&mut tree, i, h));
        }
        let point_ns = start.elapsed().as_nanos() / updates.len() as u128;
        let start = Instant::now();
        let root = seal::compute_merkle_root(leaves);
        let full_ns = start.elapsed().as_nanos();
        assert_eq!(hex_encode(&tree.last().unwrap()[0]), root);
        eprintln!(
            "files={n} hashes={} point_ns={point_ns} rebuild_ns={full_ns}",
            tree.len() - 1
        );
    }
}
