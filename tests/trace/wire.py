"""Observe synthetic pushes before receive-pack accepts, rejects or discards objects."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import secrets
import tempfile
import time

from run import command, git, identity, rev, setup
from spec import require


def inspect(origin, capture, expected, markers):
    # Decode the client request independently of what survived quarantine on the server.
    streams = list(capture.glob("wire.*"))
    require(len(streams) == 1, "missing or extra receive-pack stream")
    wire = streams[0].read_bytes()
    tips = []
    pos = 0
    while True:
        size = int(wire[pos : pos + 4], 16)
        if size == 0:
            pos += 4
            break
        require(size >= 4, "bad pkt-line")
        _, tip, ref = wire[pos + 4 : pos + size].split(b"\0", 1)[0].split()
        require(
            ref in (b"refs/heads/main", b"refs/mlsgit/epoch", b"refs/mlsgit/publications")
            or ref.startswith(b"refs/heads/welcome/"),
            "unexpected destination",
        )
        tips.append(tip.decode())
        pos += size
    require(wire[pos:].startswith(b"PACK"), "missing pack")
    git(capture, "init", "--bare", "-q")
    # Fix thin deltas against receiver bases. Do not enumerate the alternate afterwards.
    bases = {"GIT_ALTERNATE_OBJECT_DIRECTORIES": str(origin / "objects")}
    command(
        capture,
        "git",
        "index-pack",
        "--stdin",
        "--fix-thin",
        data=wire[pos:],
        extra=bases,
    )
    objects = git(capture, "cat-file", "--batch-all-objects", "--batch")
    ids = git(capture, "cat-file", "--batch-all-objects", "--batch-check=%(objectname)").decode().splitlines()
    require(set(expected) <= set(ids), "missing expected object")
    closure = command(capture, "git", "rev-list", "--objects", "--no-object-names", *tips, extra=bases)
    require(set(ids) <= set(closure.stdout.decode().splitlines()), "pack outside requested history")
    return {name for name, value in markers.items() if value in wire or value in objects}


def run(root):
    origin, plain, alice, bob, _ = setup(root, False)
    markers = {
        k: secrets.token_hex(24).encode() for k in ("text", "binary", "message", "delta", "local", "fresh")
    }
    hook = origin / "hooks/pre-receive"
    hook.write_text("""#!/bin/sh
if grep -q ' refs/heads/main$' && test -f race; then
    touch received
    for i in $(seq 1 150); do test -f race || exit 0; sleep 1; done
    exit 1
fi
test ! -f refuse
""")
    hook.chmod(0o700)
    refuse = origin / "refuse"
    shim = root / "git-receive-pack"
    shim.write_text('#!/bin/sh\ntee "$CAPTURE/wire.$$" | git receive-pack "$@"\n')
    shim.chmod(0o700)

    def observe(repo, args, expected, success=True, leaks=()):
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            env = {"GIT_EXEC_PATH": str(root), "CAPTURE": tmp}
            result = command(repo, *args, extra=env, check=False)
            require(
                (result.returncode == 0) == success,
                result.stderr.decode(errors="replace")[-300:],
            )
            if expected is None:
                expected = [rev(origin, name) for name in ("refs/mlsgit/epoch", "refs/mlsgit/publications")]
            if not expected:
                require(
                    not list(Path(tmp).glob("wire.*")),
                    "unexpected transport for refused input",
                )
                return
            hits = inspect(origin, Path(tmp), expected, markers)
            require(hits == set(leaks), f"wire canaries: {hits}")

    def commit(repo):
        (repo / "notes").write_bytes(b"line\n" * 400 + markers["text"] + b"\n")
        (repo / "data.bin").write_bytes(b"\x00\xff" + markers["binary"])
        git(repo, "add", ".")
        git(repo, "commit", "-m", markers["message"].decode())
        return [rev(repo, name) for name in ("HEAD", "HEAD:notes", "HEAD:data.bin")]

    # Positive control: a rejected ordinary push still discloses all three values.
    refuse.touch()
    observe(
        plain,
        ["git", "push", str(origin), "main"],
        commit(plain),
        False,
        ("text", "binary", "message"),
    )
    refuse.unlink()
    push = ["git", "push", "origin", "main"]
    observe(alice, push, commit(alice))
    charlie = root / "charlie"
    for peer in (bob, charlie):
        git(root, "clone", str(origin), peer.name)
        command(peer, "mlsgit", "join", "--name", peer.name)
        member = identity(peer)
        observe(peer, ["git", "push", "origin", "welcome/" + member], [rev(peer, "HEAD")])
        observe(alice, ["mlsgit", "welcome", member], None)
        command(peer, "mlsgit", "join")
    with (alice / "notes").open("ab") as f:
        f.write(markers["delta"] + b"\n")
    git(alice, "commit", "-am", markers["message"].decode())
    require(b"---MLSGIT-DELTA---" in git(alice, "show", "HEAD:notes"), "missing delta")
    sent = [rev(alice, "HEAD"), rev(alice, "HEAD:notes")]
    git(alice, "tag", "-a", "private", "-m", markers["local"].decode())
    git(alice, "gc")
    before = rev(origin, "main")
    refuse.touch()
    observe(alice, push, sent, False)
    require(rev(origin, "main") == before, "refusal advanced main")
    refuse.unlink()
    observe(alice, push, sent)
    # Let removal win AFTER the old-epoch pack is already at the host.
    command(bob, "mlsgit", "sync")
    command(charlie, "mlsgit", "sync")
    (charlie / "notes").write_bytes(markers["local"])
    git(charlie, "commit", "-am", markers["message"].decode())
    losing = [rev(charlie, "HEAD"), rev(charlie, "HEAD:notes")]
    race = origin / "race"
    race.touch()
    with ThreadPoolExecutor(1) as pool:
        upload = pool.submit(observe, charlie, push, losing, False)
        try:
            deadline = time.monotonic() + 120
            while not (origin / "received").exists():
                require(
                    not upload.done() and time.monotonic() < deadline,
                    "missed receive barrier",
                )
                time.sleep(0.05)
            observe(alice, ["mlsgit", "remove", identity(bob)], None)
        finally:
            race.unlink()
        upload.result()
    require(rev(origin, "main") == sent[0], "stale transaction accepted")
    observe(bob, ["git", "push", "--no-verify", "origin", "HEAD:refs/heads/late"], [], False)

    def disclosed(raw):
        obj = command(bob, "git", "hash-object", "-w", "--stdin", data=raw).stdout.decode().strip()
        return command(bob, "git", "cat-file", "--filters", "--path=notes", obj, check=False)

    # The refused pack contained this exact blob. A lease cannot recall old-key bytes.
    stale = disclosed(git(charlie, "cat-file", "blob", losing[1]))
    require(not stale.returncode and stale.stdout == markers["local"], "missing old-epoch control")
    # A fresh edit must be unreadable even if Bob gets the actual blob after removal.
    (alice / "notes").write_bytes(markers["fresh"])
    git(alice, "commit", "-am", markers["message"].decode())
    observe(alice, push, [rev(alice, "HEAD"), rev(alice, "HEAD:notes")])
    read = disclosed(git(origin, "cat-file", "blob", "main:notes"))
    require(
        read.returncode and not read.stdout and b"removed" in read.stderr,
        "removed reader",
    )
    git(alice, "commit", "--no-gpg-sign", "--no-verify", "--allow-empty", "-m", markers["local"].decode())
    observe(alice, ["git", "push", "--no-verify", "origin", "main"], [], False)
    print("wire: raw control, bootstrap, request, refused delta, retry, racing removal, eviction passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp))
