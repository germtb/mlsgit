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


def enroll(origin, repo, sponsor, publish):
    git(repo.parent, "clone", str(origin), repo.name)
    command(repo, "mlsgit", "join", "--name", repo.name)
    member = identity(repo)
    git(repo, "push", "-u", "origin", f"welcome/{member}")
    publish((sponsor, ["welcome", member], ["mlsgit", "welcome", member]))
    command(repo, "mlsgit", "join")


def invoke(op, barrier=None):
    repo, action, args = op
    actor = identity(repo)
    if barrier:
        barrier.wait(timeout=30)
    start = time.monotonic_ns()
    result = command(repo, *args, check=False)
    end = time.monotonic_ns()
    if result.returncode and barrier is not None and barrier.parties == 1:
        print(f"{repo.name} {action}: {result.stderr.decode(errors='replace')[-900:]}", flush=True)
    return dict(
        operation=[actor, *action],
        start=start,
        end=end,
        result="ok" if not result.returncode else "rejected",
    )


def audit_cost(repo):
    with tempfile.TemporaryDirectory() as tmp:
        trace = Path(tmp) / "git.json"
        command(repo, "mlsgit", "audit", "--history", "main", extra={"GIT_TRACE2_EVENT": str(trace)})
        starts = sum(json.loads(row)["event"] == "start" for row in trace.read_text().splitlines())
        require(starts > 0, "missing Git Trace2 data")
        return starts


def execute(plan, root, compact, record, writers):
    origin, plain, a, b, history = setup(root, compact)
    record("anchor", dict(genesis=history.tip, group=history.group))
    if "interrupt" in plan:
        import composition

    ledger = []
    depths = []

    def publish(*ops):
        barrier = threading.Barrier(len(ops))

        with concurrent.futures.ThreadPoolExecutor(len(ops)) as pool:
            calls = list(pool.map(lambda op: invoke(op, barrier), ops))
        record("calls", calls)
        if len(calls) > 1:
            require(
                max(c["start"] for c in calls) < min(c["end"] for c in calls), "writers did not overlap"
            )
        accepted = history.observe(lambda *args: git(origin, *args), calls)
        record("accepted", dict(tip=history.tip, order=accepted))
        require(any(c["result"] == "ok" for c in calls), "no successful writer")

    def prepare(writer, branch=MAIN):
        value = len(ledger)
        files = {
            "text": ("α\n" * 128 + str(value) + "\n").encode(),
            "data.bin": bytes([0, 255]) + value.to_bytes(4, "big"),
        }
        expected = {p: hashlib.sha256(v).hexdigest() for p, v in files.items()}
        record("intent", expected)
        for repo in (plain, writer):
            if branch != MAIN:
                git(repo, "checkout", "-b", branch.removeprefix("refs/heads/"))
            for path, data in files.items():
                (repo / path).write_bytes(data)
            git(repo, "add", ".")
            git(repo, "commit", "-m", f"revision {len(ledger)}")
        oid = rev(writer, "HEAD")
        for path, data in files.items():
            require(git(writer, "cat-file", "--filters", oid + ":" + path) == data, "live plaintext")
        blocks = git(writer, "cat-file", "blob", oid + ":text").split(b"\n---MLSGIT-DELTA---\n")
        epoch = json.loads(blocks[-1])["epoch"]
        require(epoch == max(0, history.number), "writer used stale epoch")
        depth = len(blocks) - 1
        depths.append(depth)
        ledger.append((rev(plain, "HEAD"), oid, expected))
        record("revision", dict(oid=oid, epoch=epoch, depth=depth))

        if branch != MAIN:
            for repo in (plain, writer):
                git(repo, "checkout", "main")
        return writer, [branch, oid], ["git", "push", "origin", f"{oid}:{branch}"]

    active = [a, b] + [root / f"writer-{n}" for n in range(2, writers)]
    retired = {}

    def retire(peer):
        member = identity(peer)
        command(peer, "mlsgit", "sync")
        name = f"refs/heads/frozen-{peer.name}"
        removal = (a, ["remove", member], ["mlsgit", "remove", member])
        publish((peer, [name, rev(peer, "HEAD")], ["git", "push", "origin", f"HEAD:{name}"]), removal)
        if member in history.keys:
            command(a, "mlsgit", "sync")
            publish(removal)
        require(member not in history.keys, "removal not applied")
        denied = command(peer, "git", "push", "origin", "HEAD:refs/heads/after-removal", check=False)
        history.observe(lambda *args: git(origin, *args), [])
        require(denied.returncode != 0, "removed writer not refused")
        require(b"removed from this mlsgit group" in denied.stderr, "misleading removal error")
        retired[peer] = len(ledger)

    publish(prepare(a))
    for peer in active[1:]:
        enroll(origin, peer, a, publish)
    for i, action in enumerate(plan, 1):
        record("action", action)
        if action == "edit":
            publish(prepare(a))
        elif action == "peer":
            writer = active[1 + (i - 1) % (writers - 1)]
            command(writer, "mlsgit", "sync")
            publish(prepare(writer))
            command(a, "mlsgit", "sync")
        elif action in ("branch", "fanout"):
            # Race genuinely different code on distinct refs. Retry each loser with its exact OID.
            batch = []
            for writer in active if action == "fanout" else [a]:
                if writer != a:
                    command(writer, "mlsgit", "sync")
                batch.append(prepare(writer, f"refs/heads/draft-{i}-{writer.name}"))
            publish(*batch)
            for op in batch:
                _, (name, oid), _ = op
                if name not in history.refs:
                    publish(op)
                require(history.refs.get(name) == oid, "missing raced code")
            for _, (name, _), _ in batch:
                publish((a, [name, None], ["git", "push", "origin", f":{name}"]))
        elif action in ("rotate", "race", "mixed"):
            batch = []
            for n, writer in enumerate(active if action != "rotate" else [a]):
                if action == "mixed" and n % 2:
                    name = f"refs/heads/mixed-{i}-{n}"
                    batch.append(
                        (writer, [name, rev(writer, "HEAD")], ["git", "push", "origin", f"HEAD:{name}"])
                    )
                else:
                    batch.append((writer, ["rotate"], ["mlsgit", "update"]))
            publish(*batch)
            for writer, _, _ in batch:
                command(writer, "mlsgit", "sync")
        elif action == "merge":
            # Both versions predate the rotation. Each must come from a different real parent.
            side = f"refs/heads/side-{i}"
            publish(prepare(a, side))
            publish(prepare(a))
            publish((a, ["rotate"], ["mlsgit", "update"]))
            expected = {"text": ledger[-1][2]["text"], "data.bin": ledger[-2][2]["data.bin"]}
            record("intent", expected)
            for repo in (plain, a):
                git(repo, "merge", "--no-ff", "--no-commit", "-s", "ours", side)
                git(repo, "restore", "--source", side, "--staged", "--worktree", "--", "data.bin")
                git(repo, "commit", "-m", f"revision {len(ledger)}")
            oid = rev(a, "HEAD")
            require([rev(a, "HEAD^1"), rev(a, "HEAD^2")] == [ledger[-1][1], ledger[-2][1]], "merge parents")
            for path, parent in (("text", "HEAD^1"), ("data.bin", "HEAD^2")):
                require(rev(a, f"HEAD:{path}") == rev(a, f"{parent}:{path}"), "lost inherited version")
            ledger.append((rev(plain, "HEAD"), oid, expected))
            record("revision", dict(oid=oid, epoch=history.number, merge=True))
            publish((a, [MAIN, oid], ["git", "push", "origin", f"{oid}:{MAIN}"]))
            publish((a, [side, None], ["git", "push", "origin", f":{side}"]))
        elif action == "batch":
            peers = [root / f"batch-{i}-{n}" for n in range(2)]
            for peer in peers:
                git(root, "clone", str(origin), peer.name)
                command(peer, "mlsgit", "join", "--name", peer.name)
                git(peer, "push", "origin", f"welcome/{identity(peer)}")
            ids = sorted(map(identity, peers), reverse=True)
            pending = json.loads(command(a, "mlsgit", "ls", "--json").stdout)["pending"]
            fps = {m["member_id"]: m["fingerprint"] for m in pending}
            pins = [arg for mid in ids for arg in ("--expect-fp", fps[mid])]

            def reject(*args):
                result = command(a, "mlsgit", *args, check=False)
                require(result.returncode != 0, "accepted invalid batch")
                history.observe(lambda *args: git(origin, *args), [])

            reject("welcome", *ids, *pins[:-2])
            reject("welcome", *ids, *pins[:-1], "wrong")
            reject("welcome", ids[0], ids[0])
            publish((a, ["welcome", *sorted(ids)], ["mlsgit", "welcome", *ids, *pins]))
            command(active[1], "mlsgit", "sync")
            publish(prepare(a))
            for peer in peers:
                command(peer, "mlsgit", "join")
            reject("remove", ids[0], ids[0])
            reject("remove", ids[0], identity(a))
            reject("remove", ids[0], "unknown")
            publish((a, ["remove", *sorted(ids)], ["mlsgit", "remove", *ids]))
            for peer in peers:
                result = command(peer, "mlsgit", "sync", check=False)
                require(result.returncode and b"removed" in result.stderr, "batch eviction missing")
                retired[peer] = len(ledger)
            command(active[1], "mlsgit", "sync")
            publish(prepare(a))
        elif action == "interrupt":
            # Make the eventual backup writer miss a whole epoch containing a real edit.
            peer = active[1]
            command(peer, "mlsgit", "sync")
            rotate = peer, ["rotate"], ["mlsgit", "update"]
            publish(rotate)
            publish(prepare(peer))
            publish(rotate)
            for fault in ("full:write:epoch_secrets.enc", "crash:rename:mls.sqlite"):
                result = command(a, "mlsgit", "sync", extra={"MLSGIT_FS_TEST": "sync:" + fault}, check=False)
                mode, event = fault.split(":", 1)
                require(any(line.startswith(b"fs-fault ") and line.endswith(f" {event} {mode}".encode())
                            for line in result.stderr.splitlines()), "missed fault (build with fs-faults)")
                require(result.returncode == (86 if fault.startswith("crash:") else 1), "wrong fault outcome")
                record("fault", fault)
            (a / ".git/mlsgit/verified.sqlite").unlink()
            publish(rotate)
            command(a, "mlsgit", "sync")
            require(rev(a, "HEAD") == rev(peer, "HEAD"), "incomplete restart")
            publish(prepare(a))
        elif action == "churn":
            peer = active.pop(1)
            retire(peer)
            replacement = root / f"replacement-{i}"
            enroll(origin, replacement, a, publish)
            active.append(replacement)
        elif action == "gc":
            git(origin, "gc", "--prune=now")
        else:
            raise ValueError("unknown test action")
    retire(active.pop(1))
    for writer in active:
        command(writer, "mlsgit", "sync")
    if "interrupt" in plan:
        # Compare the independent signed replay to actual Rust results, including deleted tips.
        index = a / ".git/mlsgit/verified.sqlite"
        for mode in ("warm", "rebuilt"):
            if mode == "rebuilt":
                index.unlink()
                git(a, "fetch", "origin")
            require(index.is_file(), "no verified index")
            for oid, expected in history.published.items():
                result = json.loads(command(a, "mlsgit", "verify", "--json", oid).stdout)
                require(result["ok"] and result["rev"] == oid and expected.items() <= result.items(),
                        f"{mode} adapter disagrees with signed replay")
            record(mode, len(history.published))
    # Check every revision available to each device, including before it joined.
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
    # Git reports ciphertext sizes even with --filters. Compare complete framed output
    # against the independent plaintext oracle, not a parser using those sizes.
    inputs, outputs = [], []
    for original, oid, expected in ledger:
        request, response = bytearray(), bytearray()
        for path, sha in expected.items():
            data = git(plain, "cat-file", "blob", original + ":" + path)
            require(hashlib.sha256(data).hexdigest() == sha, "git plaintext")
            request.extend(f"{oid}:{path} {path}\n".encode())
            response.extend(rev(mirror, oid + ":" + path).encode() + b"\n" + data + b"\n")
        inputs.append(request)
        outputs.append(response)
    readers = {repo: len(ledger) for repo in active} | retired
    for repo, limit in readers.items():
        live = command(
            repo, "git", "cat-file", "--filters", "--batch=%(objectname)", data=b"".join(inputs[:limit])
        )
        require(live.stdout == b"".join(outputs[:limit]), "live plaintext")
        for _, oid, expected in ledger[limit:]:
            for path in expected:
                # Supply the actual object; absence from the clone would be a false positive.
                raw = git(mirror, "cat-file", "blob", oid + ":" + path)
                obj = command(repo, "git", "hash-object", "-w", "--stdin", data=raw).stdout.decode().strip()
                result = command(repo, "git", "cat-file", "--filters", f"--path={path}", obj, check=False)
                require(
                    result.returncode != 0 and not result.stdout and b"removed" in result.stderr,
                    "post-removal read",
                )
    record(
        "coverage",
        {repo.name: dict(readable=limit, denied=len(ledger) - limit) for repo, limit in readers.items()},
    )
    for repo in readers:
        shutil.rmtree(repo)
        shutil.rmtree(root / (repo.name + "-state"))
    for path in (origin, root / "kc", plain):
        shutil.rmtree(path)
    if "interrupt" in plan:
        composition.check(lambda *args: git(mirror, *args), archive.read_bytes(), key, history, ledger)
        record("independent", dict(epochs=history.number + 1, revisions=len(ledger)))
    recovered = []
    for _, oid, expected in ledger:
        for path, sha in expected.items():
            blob = rev(mirror, oid + ":" + path)
            restored = command(mirror, "mlsgit-recover", archive, blob, path, data=key, check=False)
            recovered.append(hashlib.sha256(restored.stdout).hexdigest())
            require(restored.returncode == 0 and recovered[-1] == sha, "offline plaintext")
        record("recovered", oid)
    return recovered, depths


def run(plan, output, compare, writers):
    def record(event, value):
        if output:
            print(json.dumps({event: value}), file=output, flush=True)

    record("plan", plan)
    record("compare", compare)
    record("writers", writers)
    with tempfile.TemporaryDirectory() as tmp:
        expected, depths = execute(plan, Path(tmp), False, record, writers)
    if compare:
        record("variant", "compact")
        with tempfile.TemporaryDirectory() as tmp:
            actual, flat = execute(plan, Path(tmp), True, record, writers)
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
    actions = ["edit", "branch", "rotate", "race", "gc", "fanout", "peer", "churn", "mixed"]
    explicit = actions + ["interrupt", "merge", "batch"]
    parser = argparse.ArgumentParser()
    inputs = parser.add_mutually_exclusive_group()
    inputs.add_argument("--plan", nargs="*", choices=explicit)
    inputs.add_argument("--seed", type=int)
    inputs.add_argument("--replay", type=Path)
    parser.add_argument("--writers", type=int, default=2)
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
            args.writers = json.loads(next(stream, "{}")).get("writers", 2)
        if args.replay.resolve() == args.trace.resolve():
            parser.error("choose a different --trace for replay")
    elif plan is None:
        plan = ["edit", "race", "branch", "rotate", "edit", "gc"]
    if type(args.writers) is not int or not 2 <= args.writers <= 16:
        parser.error("expected 2 to 16 writers")
    if not isinstance(plan, list) or not all(x in explicit for x in plan):
        parser.error("unknown action")
    print("writers:", args.writers, "plan:", plan, "trace:", args.trace, flush=True)
    try:
        with args.trace.open("w") as out:
            run(plan, out, args.compare, args.writers)
    except Violation as failure:
        with args.trace.open("a") as out:
            print(json.dumps({"failure": str(failure)}), file=out)
        if args.minimize:
            signature = failure.args

            def reproduces(trial):
                try:
                    run(trial, None, args.compare, args.writers)
                except Violation as observed:
                    return observed.args == signature
                return False

            minimal = shrink(plan, reproduces)
            path = args.trace.with_suffix(".min.jsonl")
            try:
                with path.open("w") as out:
                    run(minimal, out, args.compare, args.writers)
            except Violation as observed:
                if observed.args == signature:
                    print("minimized:", path, minimal)
                    raise
            path.unlink()
            print("failure did not reproduce; retained original trace")
        raise


if __name__ == "__main__":
    main()
