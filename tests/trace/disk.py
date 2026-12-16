"""Run on an isolated, bounded volume. Never fill the host volume."""

import errno
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from run import command, git, rev, setup, environment, identity
from spec import EPOCH, MAIN, require


def drill(root, volume, remount):
    # Only persistent identity state lives on the test volume. Git and mock keychain survive.
    (root / "alice-state").symlink_to(volume, target_is_directory=True)
    origin, _, a, _, history = setup(root, False)
    original = b"\0before crash\xff"
    (a / "data").write_bytes(original)
    git(a, "add", ".")
    git(a, "commit", "-m", "initial")

    def observe(action, start, result):
        calls = [
            dict(operation=[identity(a), *action], start=start, end=time.monotonic_ns(), result=result)
        ]
        history.observe(lambda *args: git(origin, *args), calls)

    start = time.monotonic_ns()
    git(a, "push", "-u", "origin", "main")
    observe([MAIN, rev(a, "HEAD")], start, "ok")
    marker = origin / "accepted"
    release = origin / "release"
    hook = origin / "hooks/post-receive"
    hook.write_text(
        "#!/bin/sh\ncat >/dev/null\ntouch accepted\nfor i in $(seq 1 600); do test -f release && exit 0; sleep .1; done\nexit 1\n"
    )
    hook.chmod(0o700)
    for fault in ["full", "kill"]:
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
                limit = time.monotonic() + 40
                while not marker.exists() and writer.poll() is None and time.monotonic() < limit:
                    time.sleep(0.05)
                require(marker.exists() and rev(origin, EPOCH) != before, "no acceptance barrier")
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
                require(b"os error 28" in stderr or b"No space left" in stderr, "expected writer ENOSPC")
                filler.unlink()
        observe(["rotate"], start, "unknown")
        remount()
        command(a, "mlsgit", "sync")
        require(rev(a, EPOCH) == rev(origin, EPOCH), "epoch after remount")
        require(git(a, "cat-file", "--filters", "HEAD:data") == original, "lost historical plaintext")
        print(f"{fault}: post-acceptance recovery passed", flush=True)
        marker.unlink()
        release.unlink()
    hook.unlink()
    git(a, "commit", "--allow-empty", "-m", "after faults")
    start = time.monotonic_ns()
    git(a, "push", "origin", "main")
    observe([MAIN, rev(a, "HEAD")], start, "ok")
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
