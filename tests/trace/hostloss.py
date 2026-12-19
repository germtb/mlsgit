"""Host restored from an older backup. Recovery republishes a member's signed pins; no new signatures."""

from copy import deepcopy
import json
from pathlib import Path
import shutil
import tempfile

from run import command, enroll, git, identity, rev, setup
from spec import EPOCH, LOG, MAIN, require


def pinned(repo, history):
    # Independently replay the member's own pinned log to the refs it implies.
    h = deepcopy(history)

    def read(*args):
        return git(repo, *args)

    h.epoch(read, h.tip, None)
    for oid in read("rev-list", "--reverse", "--first-parent", f"{h.tip}..{LOG}").decode().split():
        h.apply(read, oid)
    return {**h.refs, LOG: h.tip}


def republish(repo, origin, refs):
    # Host administration from a member replica: exact objects, leases on what the host holds now.
    current = dict(
        line.split()[::-1]
        for line in git(origin, "for-each-ref", "--format=%(objectname) %(refname)").decode().splitlines()
        if not line.split()[1].startswith("refs/heads/welcome/")
    )
    names = sorted(refs.keys() | current.keys())
    leases = [f"--force-with-lease={n}:{current.get(n, '')}" for n in names]
    specs = [f"{refs.get(n, '')}:{n}" for n in names]
    git(repo, "push", "--atomic", "--no-verify", *leases, str(origin), *specs)


def run(root):
    origin, _, alice, bob, history = setup(root, False)
    (alice / "base.md").write_text("before backup\n")
    git(alice, "add", ".")
    git(alice, "commit", "-m", "init")
    git(alice, "push", "-u", "origin", "main")
    dave = root / "dave"
    for peer in (bob, dave):
        enroll(origin, peer, alice, lambda op: command(op[0], *op[2]))
    for repo in (alice, bob, dave):
        command(repo, "mlsgit", "sync")
    nightly = root / "nightly.git"
    shutil.copytree(origin, nightly)

    def work(repo, name, text, extra=None):
        (repo / name).write_text(text)
        command(repo, "git", "add", name, extra=extra)
        command(repo, "git", "commit", "-m", name, extra=extra)

    # After the backup: a rotation, published work and a branch that is later deleted.
    command(alice, "mlsgit", "update")
    work(alice, "design.md", "alice design\n")
    git(alice, "push", "origin", "main")
    git(alice, "push", "origin", "main:refs/heads/topic")
    topic = rev(alice, "main")
    git(alice, "push", "origin", ":refs/heads/topic")
    command(bob, "mlsgit", "sync")
    expected = pinned(alice, history)
    require(pinned(bob, history) == expected, "members disagree before restore")

    def restore():
        shutil.rmtree(origin)
        shutil.copytree(nightly, origin)

    def refused(repo):
        out = command(repo, "mlsgit", "sync", check=False)
        require(out.returncode and b"publication rollback or fork" in out.stderr, "accepted rollback")

    # 1. Honest restore before anyone writes: the longest pin serves everyone.
    restore()
    refused(alice)
    refused(bob)
    republish(alice, origin, expected)
    for repo in (alice, bob):
        command(repo, "mlsgit", "sync")
    require(command(bob, "mlsgit", "verify", topic).returncode == 0, "lost deleted branch")
    print("hostloss: restore without writes recovered by republication", flush=True)

    # 2. Restore, then an offline member advances the older log: a genuine fork.
    restore()
    command(dave, "mlsgit", "update")
    work(dave, "fork-note.md", "dave fork work\n")
    git(dave, "push", "origin", "main")
    refused(alice)
    refused(bob)
    old = identity(dave)
    republish(alice, origin, expected)
    for repo in (alice, bob):
        command(repo, "mlsgit", "sync")
    refused(dave)

    # A fresh clone reusing the forked local state must fail closed rather than overwrite it.
    home = {"MLSGIT_HOME": str(root / "dave-state")}
    fresh = root / "dave-again"
    git(root, "clone", str(origin), fresh.name)
    blocked = command(fresh, "mlsgit", "join", "--name", "dave", extra=home, check=False)
    require(blocked.returncode != 0, "reused forked MLS state")

    # Move the forked state aside: both pre-fork and forked encrypted files stay readable.
    group = next((root / "dave-state/groups").iterdir())
    aside = root / "dave-fork/groups" / group.name
    aside.parent.mkdir(parents=True)
    group.rename(aside)
    fork = {"MLSGIT_HOME": str(root / "dave-fork")}
    require(
        command(dave, "git", "cat-file", "--filters", "HEAD:base.md", extra=fork).stdout
        == b"before backup\n",
        "pre-fork encrypted content unreadable",
    )
    salvaged = command(dave, "git", "cat-file", "--filters", "HEAD:fork-note.md", extra=fork).stdout
    require(salvaged == b"dave fork work\n", "forked encrypted content unreadable")

    # Enroll as a fresh device on the canonical history and republish the salvaged work.
    command(fresh, "mlsgit", "join", "--name", "dave", extra=home)
    new = json.loads(command(fresh, "mlsgit", "status", "--json", extra=home).stdout)["member_id"]
    command(fresh, "git", "push", "origin", f"welcome/{new}", extra=home)
    command(alice, "mlsgit", "remove", old)
    command(alice, "mlsgit", "welcome", new)
    command(fresh, "mlsgit", "join", extra=home)
    require((fresh / "design.md").read_text() == "alice design\n", "rejoined device misses history")
    work(fresh, "fork-note.md", salvaged.decode(), extra=home)
    command(fresh, "git", "push", "origin", "main", extra=home)
    command(bob, "mlsgit", "sync")
    require((bob / "fork-note.md").read_text() == "dave fork work\n", "peer misses salvaged work")
    audit = [
        "mlsgit",
        "audit",
        "--history",
        "--expect-group-id",
        history.group,
        "--expect-genesis",
        history.tip,
        "main",
    ]
    command(bob, *audit)
    require(pinned(alice, history)[EPOCH] == rev(origin, EPOCH), "host and member differ")
    require(rev(origin, MAIN) == rev(bob, "HEAD"), "main differs")
    print("hostloss: fork recovered; losing device re-enrolled, old state readable aside", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp))
