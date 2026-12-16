"""Run on an isolated, bounded volume. Never fill the host volume."""

import errno
from itertools import product
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from run import command, git, rev, setup, environment, identity, enroll, invoke
from spec import EPOCH, MAIN, require


def drill(root, volume, remount):
    # Only persistent identity state lives on the test volume. Git and mock keychain survive.
    (root / "alice-state").symlink_to(volume, target_is_directory=True)
    origin, _, a, peer, history = setup(root, False)
    original = b"\0before crash\xff"
    (a / "data").write_bytes(original)
    git(a, "add", ".")
    git(a, "commit", "-m", "initial")

    def observe(calls):
        return history.observe(lambda *args: git(origin, *args), calls)

    def publish(op):
        call = invoke(op)
        observe([call])
        require(call["result"] == "ok", "setup or recovery publication failed")

    def push():
        publish((a, [MAIN, rev(a, "HEAD")], ["git", "push", "-u", "origin", "main"]))

    push()
    enroll(origin, peer, a, publish)
    marker = origin / "blocked"
    release = origin / "release"
    for kind, phase, fault in product(("branch", "rotate"), ("post", "pre"), ("full", "kill")):
        command(peer, "mlsgit", "sync")
        if kind == "rotate":
            competing = peer, ["rotate"], ["mlsgit", "update"]
        else:
            name = f"refs/heads/{phase}-{fault}"
            competing = peer, [name, rev(peer, "HEAD")], ["git", "push", "origin", f"HEAD:{name}"]
        hook = origin / f"hooks/{phase}-receive"
        # Only block the first receive. The second writer must complete before release.
        hook.write_text("""#!/bin/sh
cat >/dev/null
mkdir blocked 2>/dev/null || exit 0
for i in $(seq 1 1800); do test -f release && exit 0; sleep .1; done
exit 1
""")
        hook.chmod(0o700)
        before = rev(origin, EPOCH)
        filler = volume / "padding"
        start = time.monotonic_ns()
        with subprocess.Popen(
            ["mlsgit", "update"],
            cwd=a,
            env=environment(a),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        ) as writer:
            try:
                limit = time.monotonic() + 120
                while not marker.exists() and writer.poll() is None and time.monotonic() < limit:
                    time.sleep(0.05)
                require(
                    marker.exists() and (rev(origin, EPOCH) != before) == (phase == "post"),
                    "wrong acceptance boundary",
                )
                other = invoke(competing)
                require(other["result"] == "ok" and writer.poll() is None, "peer did not overtake writer")
                if fault == "kill":
                    writer.kill()
                else:
                    require(
                        os.path.ismount(volume) and shutil.disk_usage(volume).total <= 64 * 1024**2,
                        "unsafe test volume",
                    )
                    with filler.open("xb", buffering=0) as f:
                        try:
                            for _ in range(16385):
                                f.write(bytes(4096))
                            raise AssertionError("expected ENOSPC")
                        except OSError as err:
                            if err.errno != errno.ENOSPC:
                                raise
            finally:
                release.touch()
            _, stderr = writer.communicate(timeout=60)
            require(writer.returncode != 0, "writer reported success")
            if fault == "full":
                require(any(volume.glob("groups/*/mls.sqlite.bak")), "missing recovery marker on full disk")
                require(b"os error 28" in stderr or b"No space left" in stderr, "expected writer ENOSPC")
                if phase == "pre":
                    require(
                        b"local rollback failed" in stderr and b"Rolled back" not in stderr,
                        "false rollback confirmation",
                    )
                filler.unlink()
        actor = identity(a)
        order = observe(
            [
                dict(operation=[actor, "rotate"], start=start, end=time.monotonic_ns(), result="unknown"),
                other,
            ]
        )
        expected = [[actor, "rotate"]] if phase == "post" else []
        require(order == expected + [other["operation"]], "wrong race winner")
        remount()
        command(a, "mlsgit", "sync")
        require(rev(a, EPOCH) == rev(origin, EPOCH), "epoch after remount")
        require(git(a, "cat-file", "--filters", "HEAD:data") == original, "lost historical plaintext")
        hook.unlink()
        marker.rmdir()
        release.unlink()
        git(a, "commit", "--allow-empty", "-m", f"after {phase} {fault}")
        push()
        print(f"{phase}-receive {fault}: racing {kind}, recovery and republish passed", flush=True)
    command(origin, "mlsgit", "audit", "--history", "main")


def main():
    if sys.platform != "darwin":
        raise SystemExit("requires macOS hdiutil")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        volume = root / "disk"
        image = root / "test.dmg"

        def disk(*args):
            subprocess.run(["hdiutil", *args, "-quiet"], check=True)

        def mount():
            disk("attach", "-mountpoint", volume, "-nobrowse", "-noautoopen", image)

        def remount():
            disk("detach", volume)
            mount()

        disk("create", "-size", "32m", "-fs", "HFS+", "-volname", "MLSGitTest", image)
        mount()
        try:
            drill(root, volume, remount)
        finally:
            if os.path.ismount(volume):
                disk("detach", volume)


if __name__ == "__main__":
    main()
