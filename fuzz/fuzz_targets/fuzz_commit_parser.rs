#![no_main]
use libfuzzer_sys::fuzz_target;
use mlsgit_core::crypto::{parse_git_commit, CommitSeal};

fuzz_target!(|data: &[u8]| {
    if let Ok(parsed) = parse_git_commit(data) {
        if let Some(armor) = parsed.gpgsig {
            let _ = CommitSeal::from_pgp_armor(&armor);
        }
    }
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = CommitSeal::from_pgp_armor(s);
    }
});
