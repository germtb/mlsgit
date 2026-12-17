//! Measure the same trie used in publication replay, without Git I/O.
use mlsgit_tcb::radix::Trie;
use sha2::{Digest, Sha256};
use std::time::Instant;

#[test]
#[ignore = "timings, not CI thresholds"]
fn point_cost() {
    for n in [100usize, 1000, 10000, 20000, 100000] {
        let key = |i: usize| Sha256::digest(i.to_be_bytes()).into();
        let mut trie = Trie::default();
        for i in 0..n {
            trie.set(key(i), Some([0; 32])).unwrap();
        }
        let start = Instant::now();
        for i in 0..1024 {
            trie.set(key((i * 7919) % n), Some(key(i))).unwrap();
        }
        let point = start.elapsed().as_nanos() / 1024;
        let root = trie.root();
        let start = Instant::now();
        for i in 0..1024 {
            trie.set(key(n + i), Some(key(i))).unwrap();
        }
        let insert = start.elapsed().as_nanos() / 1024;
        let start = Instant::now();
        for i in 0..1024 {
            assert!(trie.set(key(n + i), None).unwrap());
        }
        let delete = start.elapsed().as_nanos() / 1024;
        assert_eq!(root, trie.root());
        eprintln!("files={n} replace_ns={point} insert_ns={insert} delete_ns={delete}");
    }
}
