"""Measure epoch dependence of real operations on a two-member repository."""

import argparse
import json
import tempfile
import time
from pathlib import Path

import run
from run import command, enroll, git, rev, setup
from spec import EPOCH, require


def measure(root, depths, files):
    origin, _, writer, peer, _ = setup(root, True)
    path = writer / "file"
    path.write_bytes(bytes(1024))
    for i in range(1, files):
        (writer / str(i)).write_bytes(bytes(1024))
    git(writer, "add", ".")
    git(writer, "commit", "-m", "base")
    git(writer, "push", "origin", "main")
    enroll(origin, peer, writer, lambda op: command(op[0], *op[2]))
    epoch = 1

    def sample(repo, op, *args):
        trace = root / "trace"
        trace.unlink(missing_ok=True)
        start = time.monotonic()
        command(repo, *args, extra={"GIT_TRACE2_EVENT": str(trace)})
        ms = round(1000 * (time.monotonic() - start))
        starts = [
            e["argv"]
            for e in map(json.loads, trace.read_text().splitlines())
            if e["event"] == "start"
        ]
        require(starts, "no trace")
        chains = sum("rev-list" in a and "--reverse" in a for a in starts)
        trees = sum("ls-tree" in a for a in starts)
        destination_scans = sum("ls-tree" in a and tree in a for a in starts)
        ladder = sum(any(x.endswith(":prev_key.enc") for x in a) for a in starts)
        print(
            json.dumps(
                dict(
                    epoch=epoch,
                    files=files,
                    op=op,
                    ms=ms,
                    git=len(starts),
                    chains=chains,
                    trees=trees,
                    destination_scans=destination_scans,
                    ladder=ladder,
                )
            ),
            flush=True,
        )
        new_epochs = int(op in {"rotate", "fetch-rotation"})
        require(
            not chains
            and not destination_scans
            and trees <= new_epochs
            and ladder <= new_epochs,
            f"{op} reread history",
        )

    for depth in depths:
        while epoch < depth:
            command(writer, "mlsgit", "update")
            epoch += 1
        for repo in (writer, peer):
            git(repo, "fetch", "origin")
            require(
                int(git(repo, "rev-list", "--count", EPOCH)) == epoch + 1, "epoch depth"
            )
        tree = rev(writer, "HEAD^{tree}")
        sample(peer, "warm-sync", "mlsgit", "sync")
        path.write_bytes(epoch.to_bytes(4, "big") * 256)
        sample(writer, "add", "git", "add", "file")
        sample(writer, "commit", "git", "commit", "-m", "edit")
        tree = rev(writer, "HEAD^{tree}")
        sample(writer, "push", "git", "push", "origin", "main")
        sample(peer, "fetch-edit", "git", "fetch", "origin")
        require(
            rev(peer, "origin/main") == rev(writer, "HEAD") != rev(peer, "HEAD"),
            "expected pending fast-forward",
        )
        sample(peer, "fast-forward", "mlsgit", "sync")
        require(
            rev(peer, "HEAD") == rev(writer, "HEAD")
            and (peer / "file").read_bytes() == path.read_bytes(),
            "sync mismatch",
        )
        sample(peer, "warm-fetch", "git", "fetch", "origin")
        sample(writer, "rotate", "mlsgit", "update")
        epoch += 1
        sample(peer, "fetch-rotation", "git", "fetch", "origin")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("depths", type=int, nargs="+")
    parser.add_argument("--files", type=int, default=1)
    args = parser.parse_args()
    if args.files < 1:
        parser.error("positive file count required")
    if args.depths != sorted(set(args.depths)) or args.depths[0] < 1:
        parser.error("positive, increasing epoch depths required")
    run.BIN = run.BIN.parent / "history"
    with tempfile.TemporaryDirectory() as tmp:
        measure(Path(tmp), args.depths, args.files)
