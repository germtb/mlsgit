"""Work counters across Git hooks, filter processes, the remote helper and MLSGit."""

import argparse
from collections import Counter
import json
from pathlib import Path
import resource
import subprocess
import tempfile
import time

import run
from run import command, enroll, environment, git, rev, setup
from spec import EPOCH, LOG, require


def sample(repo, label, *args):
    trace = repo.parent / "trace"
    counters = repo.parent / "counts"
    trace.unlink(missing_ok=True)
    counters.write_bytes(b"")
    env = environment(repo) | {
        "GIT_TRACE2_EVENT": str(trace),
        "MLSGIT_COSTS": str(counters),
    }
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.monotonic()
    subprocess.run(
        args, cwd=repo, env=env, stdout=subprocess.DEVNULL, check=True, timeout=900
    )
    wall = time.monotonic() - start
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
    totals = Counter()
    for line in counters.read_text().splitlines():
        totals.update(json.loads(line))
    require(totals["helpers"] > 0, "missing counters; build with tests/trace/costs.py")
    starts = [
        e["argv"]
        for e in map(json.loads, trace.read_text().splitlines())
        if e["event"] == "start"
    ]
    print(
        json.dumps(
            dict(
                op=label,
                ms=round(wall * 1000),
                cpu_ms=round(cpu * 1000),
                git=len(starts),
                trees=sum("ls-tree" in a for a in starts),
                show=sum("show" in a for a in starts),
                **totals,
            )
        ),
        flush=True,
    )
    return totals


def edits(root):
    _, _, a, _, _ = setup(root, False)
    for i in range(100):
        (a / str(i)).write_bytes(bytes(1024))
    git(a, "add", ".")
    git(a, "commit", "-m", "base")
    git(a, "push", "origin", "main")
    for width in (1, 100):
        for i in range(width):
            (a / str(i)).write_bytes(bytes([width]) * 1024)
        sample(a, f"add-{width}", "git", "add", ".")
        sample(a, f"commit-{width}", "git", "commit", "-m", "edit")
        sample(a, f"push-{width}", "git", "push", "origin", "main")
        require(
            git(a, "cat-file", "--filters", "HEAD:0") == bytes([width]) * 1024,
            "wrong plaintext",
        )
    sample(a, "fetch", "git", "fetch", "origin")
    sample(a, "sync", "mlsgit", "sync")


def offline(root, kind, depth):
    origin, _, a, b, _ = setup(root, True)
    (a / "f").write_text("base")
    git(a, "add", ".")
    git(a, "commit", "-m", "base")
    git(a, "push", "origin", "main")
    enroll(origin, b, a, lambda op: command(op[0], *op[2]))
    git(b, "fetch", "origin")
    for i in range(1, depth + 1):
        if kind == "epochs":
            command(a, "mlsgit", "update")
        else:
            (a / "f").write_text(str(i))
            git(a, "commit", "-am", str(i))
            git(a, "push", "origin", "main")
    catchup(root, kind, depth)


def catchup(root, kind, depth):
    b = root / "bob"
    totals = sample(b, f"fetch-{depth}-{kind}", "git", "fetch", "origin")
    if kind == "epochs" and depth:
        require(totals["process_commit"] == depth, "repeated MLS processing")
        require(totals["batch-durable"] == 1, "unbatched journal")
    for name in (LOG, EPOCH):
        require(rev(b, name) == rev(root / "origin.git", name), "incomplete catch-up")
    require(rev(b, "origin/main") == rev(root / "origin.git", "main"), "missing edit")
    require(
        git(b, "cat-file", "--filters", "origin/main:f").decode()
        == (str(depth) if kind == "commits" else "base"),
        "wrong fetched bytes",
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", type=Path, default=Path("target/measured/history"))
    parser.add_argument("--depth", type=int, default=100)
    parser.add_argument("case", choices=["edits", "commits", "epochs"])
    args = parser.parse_args()
    run.BIN = args.bin.resolve()
    with tempfile.TemporaryDirectory() as tmp:
        if args.case == "edits":
            edits(Path(tmp))
        else:
            offline(Path(tmp), args.case, args.depth)
