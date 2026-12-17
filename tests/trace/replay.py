"""No-change fetch on packed history, optionally alternating with an older debug build."""

import argparse
import json
import statistics
import tempfile
from pathlib import Path

import run
from bench import measure
from run import git, rev, setup
from spec import LOG, require


def compare(root, args):
    origin, _, repo, _, _ = setup(root, True)
    for i in range(args.files):
        path = repo / f"dir{i % args.dirs}" / str(i)
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(f"{i}:".encode().ljust(4096, b"a"))
    for i in range(args.depth):
        (repo / "dir0/0").write_text(f"edit {i}\n")
        git(repo, "add", ".")
        git(repo, "commit", "-m", "edit")
        if (i + 1) % args.batch == 0 or i + 1 == args.depth:
            git(repo, "push", "origin", "main")
    pin = rev(origin, LOG)
    git(repo, "fetch", "origin")
    git(repo, "gc", "--prune=now")
    builds = {"current": run.BIN}
    if args.baseline:
        builds["baseline"] = args.baseline.resolve()
    for directory in builds.values():
        require(
            (directory / "git-remote-mlsgit").is_file(),
            f"missing helper in {directory}",
        )
    samples = {label: [] for label in builds}
    try:
        for n in range(args.repeat):
            for label in reversed(builds) if n % 2 else builds:
                run.BIN = builds[label]
                row = measure(repo, root / "fetch.json", "fetch", "origin")
                require(rev(repo, LOG) == pin, "unexpected publication change")
                samples[label].append(row)
    finally:
        run.BIN = builds["current"]
    for label, rows in samples.items():
        result = {
            k: statistics.median(row[k] for row in rows)
            for k in ("git", "ms", "cpu_ms")
        }
        print(
            json.dumps(dict(build=label, median=result, commands=rows[0]["verbs"])),
            flush=True,
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for name, default in [
        ("files", 64),
        ("depth", 8),
        ("dirs", 4),
        ("batch", 8),
        ("repeat", 3),
    ]:
        parser.add_argument("--" + name, type=int, default=default)
    parser.add_argument(
        "--baseline", type=Path, help="directory containing previous debug binaries"
    )
    args = parser.parse_args()
    if min(args.files, args.depth, args.dirs, args.batch, args.repeat) < 1:
        parser.error("all numeric arguments must be positive")
    with tempfile.TemporaryDirectory() as tmp:
        compare(Path(tmp), args)
