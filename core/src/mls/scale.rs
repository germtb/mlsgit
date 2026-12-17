//! Isolate the OpenMLS provider from Git, replay, and join transport.
use super::*;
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
    let requests = SqliteProvider::open(&tmp.path().join("requests"), &Zeroizing::new([2; 32]))?;
    let p = SqliteProvider::open(&db, &sk)?;
    let mut k = generate_signing_keys(&p)?;
    let mut g = create_group(&p, &k, &gid, &credential(1))?;
    for n in 2..=1000 {
        let key = generate_signing_keys(&requests)?;
        let raw = generate_key_package(&requests, &key, &credential(n))?;
        let (kp, _) = parse_key_package(&p, &raw)?;
        if !matches!(n, 10 | 100 | 1000) {
            add_member(&p, &mut g, &k, kp)?;
            continue;
        }
        let (commit, welcome, _) = sample(n, "add", || add_member(&p, &mut g, &k, kp))?;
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
