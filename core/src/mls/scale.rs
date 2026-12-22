//! Isolate the OpenMLS provider from Git, replay, and join transport.
use super::*;
fn open_bench(db: &Path, sk: &StorageKey) -> anyhow::Result<SqliteProvider> {
    let lock = crate::paths::SyncLock::exclusive(&db.with_extension("lock"))?;
    SqliteProvider::open_locked(db, sk, &lock)
}
use anyhow::{ensure, Result};
use std::{
    fs,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
    time::Instant,
};

pub(super) static ENCODED: AtomicUsize = AtomicUsize::new(0);
pub(super) static DECODED: AtomicUsize = AtomicUsize::new(0);

fn cpu_us() -> i64 {
    let mut ts = std::mem::MaybeUninit::uninit();
    // SAFETY: clock_gettime initializes the supplied timespec on success.
    let t = unsafe {
        assert_eq!(
            libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, ts.as_mut_ptr()),
            0
        );
        ts.assume_init()
    };
    t.tv_sec as i64 * 1_000_000 + t.tv_nsec as i64 / 1_000
}

fn sample<T>(n: usize, op: &str, f: impl FnOnce() -> Result<T>) -> Result<T> {
    ENCODED.store(0, Relaxed);
    DECODED.store(0, Relaxed);
    let start = Instant::now();
    let cpu = cpu_us();
    let value = f()?;
    let used = cpu_us() - cpu;
    eprintln!(
        "members={n} op={op} cpu_us={used} wall_us={} encoded={} decoded={}",
        start.elapsed().as_micros(),
        ENCODED.load(Relaxed),
        DECODED.load(Relaxed)
    );
    Ok(value)
}

#[test]
#[ignore = "make bench-mls"]
fn members() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let db = tmp.path().join("writer");
    let sk = Zeroizing::new([1; 32]);
    let gid = crate::crypto::random_bytes::<16>();
    let credential = |n| MemberCredential {
        member_id: format!("{n:032x}"),
        name: format!("user{n}"),
    };
    let requests = open_bench(&tmp.path().join("requests"), &Zeroizing::new([2; 32]))?;
    let p = open_bench(&db, &sk)?;
    let mut k = generate_signing_keys(&p)?;
    let mut g = create_group(&p, &k, &gid, &credential(1))?;
    for n in 2..=1000 {
        let key = generate_signing_keys(&requests)?;
        let raw = generate_key_package(&requests, &key, &credential(n))?;
        let (kp, _) = parse_key_package(&p, &raw)?;
        if !matches!(n, 10 | 100 | 1000) {
            add_checked(&p, &mut g, &k, &[kp])?;
            continue;
        }
        let (commit, welcome, _) = sample(n, "add", || add_checked(&p, &mut g, &k, &[kp]))?;
        ensure!(g.members().count() == n);
        eprintln!(
            "members={n} commit={} welcome={}",
            commit.len(),
            welcome.len()
        );
        for _ in 0..3 {
            let (update, _, pk) = sample(n, "rotate", || {
                self_update_with_new_signer(&p, &mut g, &k, &credential(1))
            })?;
            k = load_signing_keys(&p, &pk)?;
            let oid = format!("{:040x}", g.epoch().as_u64());
            sample(n, "flush", || p.flush_live(&g, &oid))?;
            let signer = sample(n, "signer", || live_signer(&db, &sk, &oid))?;
            ensure!(signer.public() == pk);
            let reader = sample(n, "open", || SqliteProvider::open_readonly_memory(&db, &sk))?;
            let loaded = sample(n, "load", || load_group(&reader, &gid))?;
            ensure!(
                loaded.epoch() == g.epoch()
                    && export_epoch_secret(&reader, &loaded)? == export_epoch_secret(&p, &g)?
            );
            eprintln!(
                "members={n} update={} db={}",
                update.len(),
                fs::metadata(&db)?.len()
            );
        }
    }
    Ok(())
}

// Stock OpenMLS only, excluding request collection and publication.
#[test]
#[ignore = "make bench-mls-batch"]
fn batches() -> Result<()> {
    const N: usize = 100;
    for size in [1, 10, N] {
        let tmp = tempfile::tempdir()?;
        let db = tmp.path().join("sponsor");
        let sk = Zeroizing::new([1; 32]);
        let gid = crate::crypto::random_bytes::<16>();
        let p = open_bench(&db, &sk)?;
        let k = generate_signing_keys(&p)?;
        let cred = |i| MemberCredential {
            member_id: format!("{i:032x}"),
            name: format!("user{i}"),
        };
        let mut g = create_group(&p, &k, &gid, &cred(0))?;
        let requests =
            open_bench(&tmp.path().join("requests"), &Zeroizing::new([2; 32]))?;
        let peer = open_bench(&tmp.path().join("peer"), &Zeroizing::new([3; 32]))?;
        let mut packages = Vec::new();
        for i in 1..=N {
            let device = if i == N { &peer } else { &requests };
            let raw = generate_key_package(device, &generate_signing_keys(device)?, &cred(i))?;
            packages.push(parse_key_package(&p, &raw)?.0);
        }
        let mut welcome = Vec::new();
        let mut removed = Vec::new();
        for op in ["add", "remove"] {
            let mut wire = 0;
            let mut persisted = 0;
            sample(N, op, || {
                for i in (0..N).step_by(size) {
                    let range = i..i + size;
                    let commit = if op == "add" {
                        let (commit, w, _) = g.add_members(&p, &k, &packages[range])?;
                        welcome = w.to_bytes()?;
                        wire += welcome.len();
                        commit
                    } else {
                        g.remove_members(&p, &k, &removed[range])?.0
                    };
                    wire += commit.to_bytes()?.len();
                    g.merge_pending_commit(&p)?;
                    p.flush()?;
                    persisted += fs::metadata(&db)?.len();
                }
                Ok(())
            })?;
            let reader = SqliteProvider::open_readonly_memory(&db, &sk)?;
            let loaded = load_group(&reader, &gid)?;
            let secret = export_epoch_secret(&p, &g)?;
            ensure!(export_epoch_secret(&reader, &loaded)? == secret);
            if op == "add" {
                let (joined, _) = join_from_welcome(&peer, &welcome)?;
                ensure!(export_epoch_secret(&peer, &joined)? == secret);
                removed = g
                    .members()
                    .map(|m| m.index)
                    .filter(|&i| i != g.own_leaf_index())
                    .collect();
                ensure!(removed.len() == N);
            } else {
                ensure!(g.members().count() == 1 && g.own_leaf().is_some());
            }
            let commits = N / size;
            ensure!(g.epoch().as_u64() == (commits * if op == "add" { 1 } else { 2 }) as u64);
            eprintln!("op={op} batch={size} commits={commits} wire_bytes={wire} db_bytes_written={persisted}");
        }
    }
    Ok(())
}
