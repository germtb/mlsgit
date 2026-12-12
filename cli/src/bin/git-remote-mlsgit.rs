//! Git remote helper (`git-remote-mlsgit`) for `mlsgit::<url>` remotes.
//! Verifies `refs/mlsgit/epoch` + `CommitSeal` + MerkleDAG BEFORE `git fetch`/`git pull` updates refs
//! or smudges files, and enforces the push airlock even under `git push --no-verify`.

use std::io::{self, BufReader, BufWriter};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let real_url = args
        .get(2)
        .or_else(|| args.get(1))
        .map(String::as_str)
        .unwrap_or("");
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = BufWriter::new(stdout.lock());
    if let Err(e) = mlsgit_core::remote_helper::run(real_url, &mut reader, &mut writer) {
        eprintln!("git-remote-mlsgit error: {:#}", e);
        std::process::exit(1);
    }
}
