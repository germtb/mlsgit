//! Opt-in child-process fault injection. Never log bytes or key material.
use std::{
    io,
    path::Path,
    sync::atomic::{AtomicUsize, Ordering},
};

pub fn step<T>(path: &Path, op: &str, run: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    static INDEX: AtomicUsize = AtomicUsize::new(0);
    let Ok(spec) = std::env::var("MLSGIT_FS_TEST") else {
        return run();
    };
    let mut parts = spec.split(':');
    if std::env::args_os().nth(1).as_deref() != parts.next().map(std::ffi::OsStr::new) {
        return run();
    }
    let index = INDEX.fetch_add(1, Ordering::Relaxed);
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let name = if path.parent().and_then(Path::file_name) == Some("epoch_secrets.d".as_ref()) {
        "epoch_secrets.enc"
    } else if name.starts_with("mls.sqlite.pending.") {
        "sender"
    } else {
        &name
    };
    let point = format!("{op}:{name}");
    let mode = parts.next().unwrap_or_default();
    let target = parts.collect::<Vec<_>>().join(":");
    if target == point || target.parse::<usize>() == Ok(index) {
        eprintln!("fs-fault {index} {point} {mode}");
        match mode {
            "pause" => {
                let _ = io::stdin().read_line(&mut String::new());
                std::process::exit(86);
            }
            "crash" => std::process::exit(86), // no unwinding, no Rust Drop guards
            "full" => return Err(io::ErrorKind::StorageFull.into()),
            "error" => return Err(io::Error::other("injected I/O failure")),
            _ => panic!("invalid test fault"),
        }
    }
    let result = run()?;
    eprintln!("fs-ok {index} {point}");
    Ok(result)
}

pub fn boundary(op: &str) {
    step(Path::new("publication"), op, || Ok(())).expect("only crash faults at network boundaries");
}
