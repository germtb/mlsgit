"""Compile one regression at a time in a throwaway source AND target directory."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
MUTANTS = [
    (
        "tcb/src/delta.rs",
        "compute_ops(old_text, new_text)",
        "compute_ops(old_text, old_text)",
        "delta does not reconstruct intended content",
    ),
    ("core/src/filter.rs", "                new_text,", "                old_text,", "live plaintext"),
    ("recovery/src/main.rs", "write_all(&plain)?", "write_all(&plain[1..])?", "offline plaintext"),
    (
        "core/src/ops/publication.rs",
        "    send(root, url, &next, bootstrap)?;",
        "    // lost write despite client success",
        "missing acknowledged publication",
    ),
]


def main():
    with tempfile.TemporaryDirectory() as tmp:
        tree = Path(tmp)
        for name in ["Cargo.toml", "Cargo.lock"]:
            shutil.copy(ROOT / name, tree)
        for name in ["core", "tcb", "publication", "recovery", "cli"]:
            shutil.copytree(
                ROOT / name, tree / name, ignore=shutil.ignore_patterns("proofs", "target", ".git")
            )
        env = {**os.environ, "CARGO_TARGET_DIR": str(tree / "target")}
        for path, old, new, reason in MUTANTS:
            src = tree / path
            original = src.read_text()
            if original.count(old) != 1:
                raise ValueError("ambiguous mutation: " + path)
            src.write_text(original.replace(old, new))
            subprocess.run(
                ["cargo", "build", "--quiet", "--locked", "--offline", "--bins"],
                cwd=tree,
                env=env,
                check=True,
            )
            src.write_text(original)
            args = [sys.executable, "-B", str(ROOT / "tests/trace/run.py"), "--plan", "gc", "edit", "gc"]
            if reason == "live plaintext":
                args.append("--minimize")
            result = subprocess.run(args, cwd=tree, env=env, capture_output=True, text=True)
            # Bad diff output must fail during staging, before the independent readback oracle.
            expected = "Error: " + reason if path == "tcb/src/delta.rs" else "Violation: " + reason
            if result.returncode != 1 or expected + "\n" not in result.stderr:
                raise RuntimeError(f"{path} survived or failed for wrong reason: {result.stderr[-900:]}")
            print("caught:", reason, flush=True)
            if "--minimize" in args:
                plan = json.loads((tree / "target/history.min.jsonl").read_text().splitlines()[0])["plan"]
                if plan != ["edit"]:
                    raise AssertionError(f"unexpected reduction: {plan}")
                print("minimized:", plan, flush=True)


if __name__ == "__main__":
    main()
