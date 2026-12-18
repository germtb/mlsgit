"""Read a frozen format-4 MLSR1 fixture and republish its content in a new group."""

import base64
import json
from pathlib import Path
import tempfile

from run import command, git, rev, setup
from spec import require


# Public synthetic fixture; no device state, original Git refs, or OS Keychain.
fixture = json.loads(Path(__file__).with_name("legacy.json").read_text())
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    legacy = root / "legacy.git"
    git(root, "init", "--bare", "--object-format=sha1", legacy.name)
    archive = root / "archive"
    archive.write_bytes(base64.b64decode(fixture.pop("archive")))
    for oid, raw in fixture.items():
        result = command(
            legacy, "git", "hash-object", "-w", "--stdin", data=base64.b64decode(raw)
        )
        require(result.stdout.decode().strip() == oid, "legacy object mismatch")
    _, _, writer, _, _ = setup(root, False)
    revisions = []
    for oid, text in [
        ("12834d0fbb8b4475cd5125932db5f3bf8c1e11e1", b"first\n"),
        ("4fddaf18c0d8cc5d94e04bd050f54d2f699d9e4a", b"first\nsecond\n"),
    ]:
        for name, blob, expected in [
            ("notes", oid, text),
            ("data", "798509479591ecdec6076f910da27cdd70374188", b"\0\xff\1"),
        ]:
            recovered = command(
                legacy, "mlsgit-recover", archive, blob, name, data=b"42" * 32
            )
            require(recovered.stdout == expected, "legacy plaintext mismatch")
            (writer / name).write_bytes(recovered.stdout)
        git(writer, "add", ".")
        git(writer, "commit", "-m", "recovered snapshot")
        revisions.append((rev(writer, "HEAD"), text))
    git(writer, "push", "origin", "main")
    command(writer, "mlsgit", "audit", "--history", "main")
    for oid, expected in revisions:
        require(
            git(writer, "cat-file", "--filters", oid + ":notes") == expected,
            "migrated text",
        )
        require(
            git(writer, "cat-file", "--filters", oid + ":data") == b"\0\xff\1",
            "migrated binary",
        )
