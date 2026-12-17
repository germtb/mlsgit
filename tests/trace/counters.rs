//! Only compiled in the disposable benchmark checkout. Record counts, never paths or data.
use std::{collections::BTreeMap, io::Write, path::Path, sync::Mutex};

static TOTALS: Mutex<BTreeMap<&'static str, usize>> = Mutex::new(BTreeMap::new());

pub fn count(event: &'static str, n: usize) {
    *TOTALS.lock().unwrap().entry(event).or_default() += n;
}

pub fn read(path: impl AsRef<Path>) -> std::io::Result<Vec<u8>> {
    count("read_attempts", 1);
    let data = std::fs::read(path)?;
    count("read_bytes", data.len());
    Ok(data)
}

pub fn read_to_string(path: impl AsRef<Path>) -> std::io::Result<String> {
    String::from_utf8(read(path)?).map_err(|_| std::io::ErrorKind::InvalidData.into())
}

pub struct Report;
impl Drop for Report {
    fn drop(&mut self) {
        let Some(path) = std::env::var_os("MLSGIT_COSTS") else {
            return;
        };
        #[cfg(target_os = "macos")]
        {
            let mut t = std::mem::MaybeUninit::<libc::proc_taskinfo>::uninit();
            let size = std::mem::size_of_val(&t) as i32;
            // SAFETY: query this process only; require the complete struct before reading it.
            let info = unsafe {
                assert_eq!(
                    libc::proc_pidinfo(
                        libc::getpid(),
                        libc::PROC_PIDTASKINFO,
                        0,
                        t.as_mut_ptr().cast(),
                        size
                    ),
                    size
                );
                t.assume_init()
            };
            count("unix_syscalls", info.pti_syscalls_unix as usize);
            count("mach_syscalls", info.pti_syscalls_mach as usize);
        }
        count("helpers", 1);
        let mut line = serde_json::to_vec(&*TOTALS.lock().unwrap()).unwrap();
        line.push(b'\n');
        std::fs::OpenOptions::new()
            .append(true)
            .open(path)
            .unwrap()
            .write_all(&line)
            .unwrap();
    }
}
