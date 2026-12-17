"""Paired native/encrypted local Git measurements. Run against debug builds only."""

import argparse
import json
import math
import resource
import statistics
import sys
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path

from run import command, git, setup


def measure(repo, trace, *args):
    trace.unlink(missing_ok=True)
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.monotonic_ns()
    command(repo, "git", *args, extra={"GIT_TRACE2_EVENT": str(trace)})
    elapsed = time.monotonic_ns() - start
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    events = [json.loads(row) for row in trace.read_text().splitlines()]
    verbs = Counter(e["name"] for e in events if e["event"] == "cmd_name")
    cpu = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
    return dict(
        ms=round(elapsed / 1e6, 1),
        cpu_ms=round(cpu * 1000, 1),
        git=sum(e["event"] == "start" for e in events),
        verbs=verbs,
    )


def run(root, args):
    _, plain, encrypted, _, _ = setup(root, False)
    git(root, "init", "--bare", "-b", "main", "plain.git")
    git(plain, "remote", "add", "origin", str(root / "plain.git"))
    for kind, repo in [("git", plain), ("mlsgit", encrypted)]:
        timings = defaultdict(list)

        def sample(label, *cmd):
            row = measure(repo, root / "trace", *cmd)
            print(json.dumps(dict(kind=kind, op=label, **row)), flush=True)
            timings[label].append(row["ms"])

        for i in range(args.files):
            prefix = f"{i}:".encode() + (b"\xff" if args.binary else b"")
            (repo / str(i)).write_bytes(prefix.ljust(args.size, b"x")[: args.size])
        sample("initial-add", "add", ".")
        sample("initial-commit", "commit", "-m", "base")
        sample("initial-push", "push", "origin", "main")
        for i in range(args.history):
            with (repo / "0").open("ab") as out:
                out.write(f"prior {i}\n".encode())
            git(repo, "commit", "-am", str(i))
        if args.history:
            sample("history-push", "push", "origin", "main")
        if kind == "mlsgit":
            for _ in range(args.rotations):
                command(repo, "mlsgit", "update")
        for i in range(args.repeat):
            sample("status", "status", "--porcelain")
            with (repo / "0").open("ab") as out:
                out.write(f"edit {i}\n".encode())
            sample("one-add", "add", "0")
            sample("one-commit", "commit", "-m", "edit")
            sample("one-push", "push", "origin", "main")
            sample("fetch", "fetch", "origin")
        for i in range(args.files):
            with (repo / str(i)).open("ab") as out:
                out.write(b"change\n")
        sample("wide-add", "add", ".")
        sample("restore", "restore", "--source=HEAD", "--staged", "--worktree", ".")
        assert not git(repo, "status", "--porcelain")
        for label, times in timings.items():
            if len(times) > 1:
                print(
                    json.dumps(
                        dict(
                            kind=kind,
                            op=label,
                            samples=len(times),
                            median_ms=statistics.median(times),
                            p95_ms=sorted(times)[math.ceil(0.95 * len(times)) - 1],
                        )
                    )
                )
        tree = git(repo, "ls-tree", "-rlz", "HEAD").split(b"\0")[:-1]
        sizes = [
            int(entry.split(b"\t")[0].split()[3])
            for entry in tree
            if entry.split(b"\t")[1].isdigit()
        ]
        print(
            json.dumps(dict(kind=kind, content_blob_bytes=sum(sizes), files=len(sizes)))
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for name, default in [
        ("files", 16),
        ("size", 1024),
        ("history", 0),
        ("rotations", 0),
        ("repeat", 1),
    ]:
        parser.add_argument("--" + name, type=int, default=default)
    parser.add_argument("--binary", action="store_true")
    options = parser.parse_args()
    if (
        min(options.files, options.repeat) < 1
        or min(options.size, options.history, options.rotations) < 0
    ):
        parser.error(
            "positive files and repeats, nonnegative size/history/rotations required"
        )
    print(json.dumps(vars(options)))
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp), options)
    peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    print(
        json.dumps(
            dict(child_peak_kib=peak // 1024 if sys.platform == "darwin" else peak)
        )
    )
