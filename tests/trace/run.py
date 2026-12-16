"""Run only generated test operations in fresh local repositories. Never record keys or file bytes."""

import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import random
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
import tomllib

from spec import History, MAIN, Violation, require

BIN = Path(os.getenv("CARGO_TARGET_DIR", "target")).resolve() / "debug"


def environment(cwd):
    env = {
        **{k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "MLSGIT_"))},
        "PATH": str(BIN) + os.pathsep + os.environ["PATH"],
        "MLSGIT_BIN": str(BIN / "mlsgit"),
        "MLSGIT_HOME": str(cwd.parent / (cwd.name + "-state")),
        "MLSGIT_MOCK_KEYCHAIN_DIR": str(cwd.parent / "kc"),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_AUTHOR_NAME": "Trace",
        "GIT_AUTHOR_EMAIL": "trace@example.org",
        "GIT_COMMITTER_NAME": "Trace",
        "GIT_COMMITTER_EMAIL": "trace@example.org",
    }
    return env


def command(cwd, *args, data=None, extra=None, check=True):
    result = subprocess.run(
        args, cwd=cwd, env=environment(cwd) | (extra or {}), input=data, capture_output=True, timeout=180
    )
    if check and result.returncode:
        raise RuntimeError(f"{args[:2]}: {result.stderr.decode(errors='replace')[-400:]}")
    return result


def git(cwd, *args):
    return command(cwd, "git", *args).stdout


def rev(cwd, name):
    return git(cwd, "rev-parse", "--verify", name).decode().strip()


def identity(repo):
    state = repo.parent / (repo.name + "-state") / "groups"
    return tomllib.loads(next(state.glob("*/identity.toml")).read_text())["member_id"]


def setup(root, compact):
    for binary in ("git-remote-mlsgit", "mlsgit", "mlsgit-backup", "mlsgit-recover"):
        if not os.access(BIN / binary, os.X_OK):
            raise FileNotFoundError(BIN / binary)
    origin, plain, a, b = (root / n for n in ("origin.git", "plain", "alice", "bob"))
    git(root, "init", "--bare", "-b", "main", "origin.git")
    for repo in (plain, a):
        git(root, "init", "-b", "main", repo.name)
        git(repo, "config", "core.autocrlf", "false")
    git(a, "remote", "add", "origin", str(origin))
    command(a, "mlsgit", "init", "--name", "alice")
    config = a / ".mlsgit/config.toml"
    cfg = tomllib.loads(config.read_text())
    if compact:
        config.write_text(
            config.read_text().replace(
                f"compaction_threshold = {cfg['compaction_threshold']}", "compaction_threshold = 0"
            )
        )
    return origin, plain, a, b, History(root, cfg["genesis_oid"], cfg["group_id"])


def audit_cost(repo):
    with tempfile.TemporaryDirectory() as tmp:
        trace = Path(tmp) / "git.json"
        command(repo, "mlsgit", "audit", "--history", "main", extra={"GIT_TRACE2_EVENT": str(trace)})
        starts = sum(json.loads(row)["event"] == "start" for row in trace.read_text().splitlines())
        require(starts > 0, "missing Git Trace2 data")
        return starts


def execute(plan, root, compact, record):
    origin, plain, a, b, history = setup(root, compact)
    record("anchor", dict(genesis=history.tip, group=history.group))
    ledger = []
    depths = []

    def publish(*ops):
        barrier = threading.Barrier(len(ops))

        def invoke(op):
            repo, action, args = op
            actor = identity(repo)
            barrier.wait(timeout=30)
            start = time.monotonic_ns()
            result = command(repo, *args, check=False)
            return dict(
                operation=[actor, *action],
                start=start,
                end=time.monotonic_ns(),
                result="ok" if not result.returncode else "rejected",
            )

        with concurrent.futures.ThreadPoolExecutor(len(ops)) as pool:
            calls = list(pool.map(invoke, ops))
        record("calls", calls)
        if len(calls) > 1:
            require(
                max(c["start"] for c in calls) < min(c["end"] for c in calls), "writers did not overlap"
            )
        accepted = history.observe(lambda *args: git(origin, *args), calls)
        record("accepted", dict(tip=history.tip, order=accepted))
        require(any(c["result"] == "ok" for c in calls), "no successful writer")

    def commit(value, branch=MAIN):
        files = {
            "text": ("α\n" * 128 + str(value) + "\n").encode(),
            "data.bin": bytes([0, 255]) + value.to_bytes(4, "big"),
        }
        expected = {p: hashlib.sha256(v).hexdigest() for p, v in files.items()}
        record("intent", expected)
        for repo in (plain, a):
            for path, data in files.items():
                (repo / path).write_bytes(data)
            git(repo, "add", ".")
            git(repo, "commit", "-m", f"revision {len(ledger)}")
        oid = rev(a, "HEAD")
        for path, data in files.items():
            require(git(a, "cat-file", "--filters", oid + ":" + path) == data, "live plaintext")
        depth = git(a, "cat-file", "blob", oid + ":text").count(b"\n---MLSGIT-DELTA---\n")
        depths.append(depth)
        publish((a, [branch, oid], ["git", "push", "origin", f"HEAD:{branch}"]))
        ledger.append((rev(plain, "HEAD"), oid, expected))
        record("revision", dict(oid=oid, epoch=history.number, depth=depth))

    commit(0)
    git(root, "clone", str(origin), "bob")
    command(b, "mlsgit", "join", "--name", "bob")
    bob = identity(b)
    git(b, "push", "-u", "origin", f"welcome/{bob}")
    publish((a, ["welcome", bob], ["mlsgit", "welcome", bob]))
    command(b, "mlsgit", "join")
    for i, action in enumerate(plan, 1):
        record("action", action)
        if action == "edit":
            commit(i)
        elif action == "branch":
            name = f"refs/heads/draft-{i}"
            for repo in (plain, a):
                git(repo, "checkout", "-b", f"draft-{i}")
            commit(i, name)
            for repo in (plain, a):
                git(repo, "checkout", "main")
            publish((a, [name, None], ["git", "push", "origin", "--delete", f"draft-{i}"]))
        elif action in ("rotate", "race"):
            writers = (a, b) if action == "race" else (a,)
            publish(*[(repo, ["rotate"], ["mlsgit", "update"]) for repo in writers])
            for repo in writers:
                command(repo, "mlsgit", "sync")
        elif action == "gc":
            git(origin, "gc", "--prune=now")
        else:
            raise ValueError("unknown test action")
    command(b, "mlsgit", "sync")
    # A code publication by an outgoing member must either precede removal or fail.
    name = "refs/heads/frozen"
    head = rev(b, "HEAD")
    publish(
        (b, [name, head], ["git", "push", "origin", f"HEAD:{name}"]),
        (a, ["remove", bob], ["mlsgit", "remove", bob]),
    )
    if bob in history.keys:
        command(a, "mlsgit", "sync")
        publish((a, ["remove", bob], ["mlsgit", "remove", bob]))
    require(bob not in history.keys, "removal not applied")
    # Bob has now lost write access, but his already published history remains readable.
    denied = command(b, "git", "push", "origin", "HEAD:refs/heads/after-removal", check=False)
    history.observe(lambda *args: git(origin, *args), [])
    require(denied.returncode != 0, "removed writer not refused")
    require(b"removed from this mlsgit group" in denied.stderr, "misleading removal error")
    # Read each original revision through both members before discarding all private state.
    key = secrets.token_hex(32).encode()
    archive = root / "archive"
    coverage = command(a, "mlsgit-backup", archive, data=key).stdout.decode().split()
    require(f"epochs=0..{history.number}" in coverage, "archive coverage")
    mirror = root / "mirror.git"
    git(root, "clone", "--mirror", "--no-local", str(origin), "mirror.git")
    git(mirror, "gc", "--prune=now")
    git(mirror, "fsck", "--full")
    processes = audit_cost(mirror)
    record("cost", {"git_processes": processes, "epochs": history.number + 1, "revisions": len(ledger)})
    require(processes <= 40 + 35 * len(ledger) + 8 * history.number, "audit process budget")
    recovered = []
    for original, oid, expected in ledger:
        for path, sha in expected.items():
            require(
                hashlib.sha256(git(plain, "cat-file", "blob", original + ":" + path)).hexdigest() == sha,
                "git plaintext",
            )
            for repo in (a, b):
                observed = git(repo, "cat-file", "--filters", oid + ":" + path)
                require(hashlib.sha256(observed).hexdigest() == sha, "live plaintext")
    for path in (a, b, origin, root / "alice-state", root / "bob-state", root / "kc"):
        shutil.rmtree(path)
    for _, oid, expected in ledger:
        for path, sha in expected.items():
            blob = rev(mirror, oid + ":" + path)
            restored = command(mirror, "mlsgit-recover", archive, blob, path, data=key, check=False)
            recovered.append(hashlib.sha256(restored.stdout).hexdigest())
            require(restored.returncode == 0 and recovered[-1] == sha, "offline plaintext")
        record("recovered", oid)
    return recovered, depths


def run(plan, output, compare):
    def record(event, value):
        if output:
            print(json.dumps({event: value}), file=output, flush=True)

    record("plan", plan)
    record("compare", compare)
    with tempfile.TemporaryDirectory() as tmp:
        expected, depths = execute(plan, Path(tmp), False, record)
    if compare:
        record("variant", "compact")
        with tempfile.TemporaryDirectory() as tmp:
            actual, flat = execute(plan, Path(tmp), True, record)
            require(actual == expected, "representation mismatch")
            require(not any(flat) and (len(depths) == 1 or any(depths)), "compaction not exercised")
    record("passed", True)


def shrink(plan, reproduces):
    """Delete contiguous chunks down to single operations; only retain matching failures."""
    size = len(plan)
    while size:
        for i in range(0, len(plan), size):
            trial = plan[:i] + plan[i + size :]
            if reproduces(trial):
                plan = trial
                break
        else:
            size //= 2
    return plan


def main():
    actions = ["edit", "branch", "rotate", "race", "gc"]
    parser = argparse.ArgumentParser()
    inputs = parser.add_mutually_exclusive_group()
    inputs.add_argument("--plan", nargs="*", choices=actions)
    inputs.add_argument("--seed", type=int)
    inputs.add_argument("--replay", type=Path)
    parser.add_argument("--steps", type=int, default=6)
    parser.add_argument("--trace", type=Path, default=Path("target/history.jsonl"))
    parser.add_argument("--compare", action="store_true")
    parser.add_argument("--minimize", action="store_true")
    args = parser.parse_args()
    plan = args.plan
    if args.seed is not None:
        plan = random.Random(args.seed).choices(actions, k=args.steps)
    elif args.replay:
        with args.replay.open() as stream:
            plan = json.loads(next(stream))["plan"]
            args.compare |= json.loads(next(stream))["compare"]
        if args.replay.resolve() == args.trace.resolve():
            parser.error("choose a different --trace for replay")
    elif plan is None:
        plan = ["edit", "race", "branch", "rotate", "edit", "gc"]
    if not isinstance(plan, list) or not all(x in actions for x in plan):
        parser.error("unknown action")
    print("plan:", plan, "trace:", args.trace, flush=True)
    try:
        with args.trace.open("w") as out:
            run(plan, out, args.compare)
    except Violation as failure:
        with args.trace.open("a") as out:
            print(json.dumps({"failure": str(failure)}), file=out)
        if args.minimize:
            signature = failure.args

            def reproduces(trial):
                try:
                    run(trial, None, args.compare)
                except Violation as observed:
                    return observed.args == signature
                return False

            minimal = shrink(plan, reproduces)
            path = args.trace.with_suffix(".min.jsonl")
            try:
                with path.open("w") as out:
                    run(minimal, out, args.compare)
            except Violation as observed:
                if observed.args == signature:
                    print("minimized:", path, minimal)
                    raise
            path.unlink()
            print("failure did not reproduce; retained original trace")
        raise


if __name__ == "__main__":
    main()
