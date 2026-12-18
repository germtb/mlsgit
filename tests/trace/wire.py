"""Observe synthetic pushes before receive-pack accepts, rejects or discards objects."""

from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json
from pathlib import Path
import secrets
import tempfile
import time

from run import command, git, identity, rev, setup
from spec import EPOCH, LOG, MAIN, require


def proposal(history, capture, read, edits, intent):
    # Trace2 observes the client's immutable pending proposal before transport.
    oid = staged = None
    ready = False
    for line in (capture / "events").read_text().splitlines():
        event = json.loads(line)
        if event["event"] == "exit" and event["sid"] == staged:
            ready = event["code"] == 0
        if event["event"] != "start":
            continue
        args = event["argv"][1:]
        if len(args) == 3 and args[0] == "update-ref" and args[1].startswith("refs/mlsgit/pending/"):
            require(oid is None and args[1] == "refs/mlsgit/pending/" + args[2], "ambiguous pending proposal")
            oid, staged = args[2], event["sid"]
        if args[:2] == ["push", "--atomic"]:
            require(ready, "proposal not staged before send")
            break
    else:
        require(False, "missing atomic push")
    bootstrap = history.previous is None
    if bootstrap:
        history.epoch(read, history.tip, None)
    prev = history.tip
    destination = EPOCH if intent[1] in ("remove", "welcome") else intent[1]
    old = history.refs.get(destination)
    require(history.apply(read, oid) == intent, "proposal disagrees with intent")
    expected = {LOG: (None if bootstrap else prev, oid), destination: (old, history.refs[destination])}
    if bootstrap:
        expected[EPOCH] = (None, prev)
    require(edits == expected, "wire edits disagree with proposal")


def inspect(origin, capture, expected, markers, history, intent):
    # Decode the client request independently of what survived quarantine on the server.
    streams = list(capture.glob("wire.*"))
    require(len(streams) == 1, "missing or extra receive-pack stream")
    wire = streams[0].read_bytes()
    edits = {}
    pos = 0
    while True:
        size = int(wire[pos : pos + 4], 16)
        if size == 0:
            pos += 4
            break
        require(size >= 4, "bad pkt-line")
        line, _, caps = wire[pos + 4 : pos + size].partition(b"\0")
        if not edits and isinstance(intent, list):
            require(b"atomic" in caps.split(), "non-atomic publication")
        old, tip, ref = line.decode().split()
        require(ref not in edits, "duplicate wire destination")
        edits[ref] = (None if old == "0" * len(tip) else old, tip)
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

    def read(*args):
        return command(capture, "git", *args, extra=bases).stdout

    if isinstance(intent, list):
        proposal(history, capture, read, edits, intent)
    else:
        require(edits == {intent: (None, expected[0])}, "unsigned transfer mismatch")
    objects = git(capture, "cat-file", "--batch-all-objects", "--batch")
    ids = git(capture, "cat-file", "--batch-all-objects", "--batch-check=%(objectname)").decode().splitlines()
    require(set(expected).union(tip for _, tip in edits.values()) <= set(ids), "missing expected object")
    closure = read("rev-list", "--objects", "--no-object-names", *(tip for _, tip in edits.values()))
    require(set(ids) <= set(closure.decode().splitlines()), "pack outside requested history")
    return {name for name, value in markers.items() if value in wire or value in objects}


def run(root):
    origin, plain, alice, bob, history = setup(root, False)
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
        nonlocal history
        candidate = deepcopy(history)
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            candidate.scratch = Path(tmp)
            if repo == plain:
                intent = MAIN
            elif args[0] == "mlsgit":
                intent = [identity(repo), *args[1:]]
            elif args[-1].startswith("welcome/"):
                intent = "refs/heads/" + args[-1]
            elif expected:
                intent = [identity(repo), MAIN, expected[0]]
            env = {"GIT_EXEC_PATH": str(root), "CAPTURE": tmp, "GIT_TRACE2_EVENT": str(Path(tmp) / "events")}
            result = command(repo, *args, extra=env, check=False)
            require(
                (result.returncode == 0) == success,
                result.stderr.decode(errors="replace")[-300:],
            )
            if expected == []:
                require(
                    not list(Path(tmp).glob("wire.*")),
                    "unexpected transport for refused input",
                )
                return
            hits = inspect(origin, Path(tmp), expected or [], markers, candidate, intent)
            if success and isinstance(intent, list):
                candidate.observe(lambda *args: git(origin, *args), [])
                history = candidate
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
    # A valid descendant contains every requested object, but is not the requested tip.
    git(alice, "commit", "--allow-empty", "-m", "local only")
    explicit = ["git", "push", "origin", sent[0] + ":" + MAIN]
    refuse.touch()
    observe(alice, explicit, sent, False)
    history.observe(lambda *args: git(origin, *args), [])
    refuse.unlink()
    observe(alice, explicit, sent)
    git(alice, "reset", "--hard", sent[0])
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
    history.observe(lambda *args: git(origin, *args), [])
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
