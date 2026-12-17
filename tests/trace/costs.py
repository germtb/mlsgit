"""Build instrumented history binaries in a disposable copy, not the production tree."""

import re
import shutil
import subprocess
import tempfile
from pathlib import Path


def build(root):
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copy(name, root)
    for package in ("cli", "core", "publication", "tcb", "recovery"):
        src = Path(package)
        shutil.copytree(src / "src", root / src / "src")
        shutil.copy(src / "Cargo.toml", root / src)

    def patch(name, old, new):
        path = root / name
        text = path.read_text()
        if text.count(old) != 1:
            raise ValueError(f"missing or ambiguous counter: {name}: {old}")
        path.write_text(text.replace(old, new))

    patch("tcb/Cargo.toml", "[dependencies]", '[dependencies]\nlibc = "0.2"')
    patch("tcb/src/lib.rs", "pub mod aead;", "pub mod counters;\npub mod aead;")
    shutil.copy(Path(__file__).with_name("counters.rs"), root / "tcb/src/counters.rs")
    patch(
        "core/src/lib.rs",
        "pub mod config;",
        "pub use mlsgit_tcb::counters;\npub mod config;",
    )
    patch(
        "core/src/lib.rs",
        "        #[cfg(not(all(feature",
        "        crate::counters::count($label, 1);\n        #[cfg(not(all(feature",
    )
    for path in (root / "core/src").rglob("*.rs"):
        path.write_text(
            path.read_text()
            .replace("std::fs::read(", "crate::counters::read(")
            .replace("std::fs::read_to_string(", "crate::counters::read_to_string(")
        )
    for path in ["main.rs", "bin/git-remote-mlsgit.rs", "bin/mlsgit-backup.rs"]:
        target = root / "cli/src" / path
        main = re.search(r"fn main\(\).*?\{", target.read_text()).group()
        patch(target, main, main + "\n    let _report = mlsgit_core::counters::Report;")
    for module, names in {
        "core/src/mls": "open_inner load_group process_commit sign_bytes live_signer persist",
        "core/src/ops/index": "load store_nodes",
        "core/src/keychain": "resolve_storage_key",
        "core/src/ops/publication": "replay",
        "tcb/src/aead": "aead_siv_encrypt aead_siv_decrypt derive_file_key derive_box_key",
        "tcb/src/seal": "verify_ed25519",
    }.items():
        path = root / (module + ".rs")
        for name in names.split():
            signature = re.search(rf"fn {name}\([^{{]+\{{", path.read_text()).group()
            patch(
                path,
                signature,
                signature + f'\n    crate::counters::count("{name}", 1);',
            )
    for module, anchor, event, size in [
        ("git", "check_oid(actual, oid, &data)?;", "git_object_bytes", "data.len()"),
        (
            "paths",
            'io_step!(path, "write", f.write_all(data))?;',
            "write_bytes",
            "data.len()",
        ),
        ("mls", "db.read_exact(&mut tag)?;", "read_bytes", "head.len()+tag.len()"),
        (
            "mls",
            "let data = self.conn.serialize(MAIN_DB)?;",
            "db_serialized",
            "data.len()",
        ),
        (
            "mls",
            "let bytes = serde_json::to_vec(value).map_err(|e| CodecError(e.to_string()))?;",
            "codec_encoded",
            "bytes.len()",
        ),
        (
            "mls",
            "let receive = provider.conn.unchecked_transaction()?;",
            "receive_tx",
            "1",
        ),
        ("ops/index", "let tx = db.transaction()?;", "index_tx", "1"),
    ]:
        patch(
            f"core/src/{module}.rs",
            anchor,
            anchor + f' crate::counters::count("{event}", {size});',
        )
    subprocess.run(
        [
            "cargo",
            "build",
            "--offline",
            "--profile",
            "history",
            "--bins",
            "--target-dir",
            str(Path("target/measured").resolve()),
        ],
        cwd=root,
        check=True,
    )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        build(Path(tmp))
