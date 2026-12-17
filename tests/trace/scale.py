"""Count audit process launches as files, commits and epochs grow. No timing thresholds."""

import json
import sqlite3
import tempfile
import tomllib
from pathlib import Path

from bench import measure as cost
from run import audit_cost, command, enroll, git, identity, rev, setup
from spec import EPOCH, LOG, require


def warm_device():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        origin, _, repo, peer, _ = setup(root, False)
        git(repo, "add", ".")
        git(repo, "commit", "-m", "base")
        git(repo, "push", "origin", "main")
        db = next((root / "alice-state/groups").glob("*/mls.sqlite"))
        old = db.read_bytes()
        enroll(origin, peer, repo, lambda op: command(op[0], *op[2]))
        # Build the joiner's disposable verification index.
        git(peer, "fetch", "origin")
        require((peer / ".git/mlsgit/verified.sqlite").is_file(), "cold peer")
        current = db.read_bytes()
        deny = {"MLSGIT_TEST_DENY_MLS_OPEN": "1"}
        control = command(repo, "mlsgit", "ls", extra=deny, check=False)
        require(
            control.returncode and b"test blocked MLS open" in control.stderr,
            "missing MLS probe",
        )
        (repo / "file").write_bytes(b"payload")
        for args in (
            ("add", "file"),
            ("commit", "-m", "edit"),
            ("push", "origin", "main"),
        ):
            command(repo, "git", *args, extra=deny)
        command(peer, "mlsgit", "sync", extra=deny)
        require((peer / "file").read_bytes() == b"payload", "wrong fast-forward")
        command(peer, "mlsgit", "verify", "HEAD", extra=deny)
        log = command(peer, "mlsgit", "log", "--oneline", "-n", "1", extra=deny)
        require(b"edit" in log.stdout, "missing commit message")
        identity_file = db.with_name("identity.toml")
        saved = identity_file.read_text()
        other = next((root / "bob-state/groups").glob("*/identity.toml"))
        identity_file.write_text(
            saved.replace(
                tomllib.loads(saved)["public_key"],
                tomllib.loads(other.read_text())["public_key"],
            )
        )
        bad = command(repo, "mlsgit", "verify", "HEAD", check=False)
        require(
            bad.returncode and b"signing identity mismatch" in bad.stderr,
            "wrong signer accepted",
        )
        identity_file.write_text(saved)
        # Same signer on either side of an Add: an old DB must not unlock the new slot.
        db.write_bytes(old)
        require(
            command(repo, "mlsgit", "verify", "HEAD", check=False).returncode,
            "stale DB accepted",
        )
        db.write_bytes(current)
        command(repo, "mlsgit", "verify", "HEAD", extra=deny)
        for _ in range(3):
            command(repo, "mlsgit", "update")
        profile = cost(peer, root / "catchup.trace", "fetch", "origin")
        require(rev(peer, EPOCH) == rev(origin, EPOCH), "incomplete epoch catch-up")
        require(
            not profile["verbs"]["ls-tree"] and not profile["verbs"]["show"],
            "unbatched epoch reads",
        )
        command(peer, "mlsgit", "verify", "HEAD", extra=deny)


def welcome(depth):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        origin, _, repo, peer, _ = setup(root, False)
        git(repo, "add", ".")
        git(repo, "commit", "-m", "base")
        git(repo, "push", "origin", "main")
        for _ in range(depth):
            command(repo, "mlsgit", "update")
        git(root, "clone", str(origin), peer.name)
        command(peer, "mlsgit", "join", "--name", peer.name)
        member = identity(peer)
        git(peer, "push", "origin", f"welcome/{member}")
        previous = set(git(repo, "log", "--format=%T", EPOCH).decode().splitlines())
        trace = root / "welcome.trace"
        args = ("mlsgit", "welcome", member)
        command(repo, *args, extra={"GIT_TRACE2_EVENT": str(trace)})
        starts = [
            e["argv"]
            for e in map(json.loads, trace.read_text().splitlines())
            if e["event"] == "start"
        ]
        trees = [a for a in starts if "ls-tree" in a]
        walks = sum("rev-list" in a and "--reverse" in a for a in starts)
        print(
            f"welcome at epoch {depth}: {len(starts)} Git starts, {len(trees)} trees, {walks} walks"
        )
        require(starts and len(trees) <= 2 and not walks, "welcome replayed history")
        require(
            all(previous.isdisjoint(a) for a in trees), "welcome reread an old epoch"
        )
        # Leave the original request on the remote and try to reuse the retired key.
        command(repo, "mlsgit", "remove", member)
        tip = rev(origin, LOG)
        for cold in (False, True):
            if cold:
                (repo / ".git/mlsgit/verified.sqlite").unlink()
            result = command(repo, *args, check=False)
            require(
                result.returncode and b"retired" in result.stderr,
                "retired key accepted",
            )
            require(rev(origin, LOG) == tip, "retired key published")


def measure(width, steps):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        origin, _, repo, _, _ = setup(root, False)
        (repo / "fixed").mkdir()
        for n in range(1, width):
            (repo / "fixed" / f"file{n}").write_text(f"{n}\n")
        costs, staging, fetches = [], [], []
        for i in range(steps):
            if i:
                command(repo, "mlsgit", "update")
            (repo / "file0").write_text(f"edit {i}\n")
            staging.append(cost(repo, root / "add.trace", "add", ".")["git"])
            git(repo, "commit", "-m", "edit")
            git(repo, "push", "origin", "main")
            costs.append(audit_cost(origin))
            fetches.append(cost(repo, root / "fetch.trace", "fetch", "origin")["verbs"])
            trace = root / f"sync{i}.trace"
            command(repo, "mlsgit", "sync", extra={"GIT_TRACE2_EVENT": str(trace)})
            verbs = {
                json.loads(line).get("name") for line in trace.read_text().splitlines()
            }
            require(
                not verbs.intersection({"cat-file", "ls-tree", "show"}),
                "warm sync replay",
            )
        # Swapping a valid slot does not affect current operations but must fail on use.
        slots = next((root / "alice-state/groups").glob("*/epoch_secrets.d"))
        old = slots / "0"
        saved = old.read_bytes()
        old.write_bytes((slots / "1").read_bytes())
        git(repo, "fetch", "origin")
        bad = command(repo, "mlsgit", "verify", "HEAD~2", check=False)
        require(
            bad.returncode and b"decryption failed" in bad.stderr, "slot swap accepted"
        )
        old.unlink()
        command(repo, "mlsgit", "verify", "HEAD~2")  # authenticated ladder fallback
        old.write_bytes(saved)
        # A cache hit must not walk the log or enumerate Git trees. Force both
        # authenticated-header rejection and lazy node repair on a real database.
        require(
            all(not f["cat-file"] and not f["ls-tree"] for f in fetches), "warm replay"
        )
        db = repo / ".git/mlsgit/verified.sqlite"
        require(db.is_file(), "no verified index")
        for table in ("state", "nodes"):
            conn = sqlite3.connect(db)
            with conn:
                conn.execute(f"UPDATE {table} SET data=zeroblob(length(data))")
            conn.close()
            repaired = cost(repo, root / "repair.trace", "fetch", "origin")["verbs"]
            require(repaired["cat-file"] > 0, "corrupt cache accepted")
            require(
                not cost(repo, root / "warm.trace", "fetch", "origin")["verbs"][
                    "cat-file"
                ],
                "repair not retained",
            )
        print(f"{width} files, audit: {costs}, add: {staging}")
        return costs, staging, fetches


if __name__ == "__main__":
    warm_device()
    welcome(3)
    narrow, few, small_fetch = measure(2, 3)
    wide, many, large_fetch = measure(32, 3)
    require(many[0] == few[0], "per-file add subprocess regression")
    # ObjectReader batches both the current tree and same-path parent reads.
    require(wide == narrow, "per-file subprocess regression")
    for verb in ("cat-file", "ls-tree", "show"):
        require(
            [s[verb] for s in small_fetch] == [s[verb] for s in large_fetch],
            "fetch width regression",
        )
    require(
        large_fetch[-1]["cat-file"] == large_fetch[0]["cat-file"], "per-commit cat-file"
    )
    for sample in (narrow, wide):
        require(
            all(y - x <= 30 for x, y in zip(sample, sample[1:])), "replay process slope"
        )
