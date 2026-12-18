"""Compile one regression at a time in a throwaway source AND target directory."""

import argparse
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

# All edits are confined to generated test builds. Each oracle must reject for its own invariant.
REFINEMENT = [
    (
        "cli/src/remote_helper.rs",
        "Some(epoch_log::resolve_ref(root, src)",
        'Some(epoch_log::resolve_ref(root, "HEAD")',
        "proposal disagrees with intent",
        "wire.py",
    ),
    (
        "core/src/filter.rs",
        "epoch_log::persist_epoch_secrets_journal(p, sk, &batch.keys)?;\n                batch.provider.install(&batch.group, &h.epoch_oid)",
        "batch.provider.install(&batch.group, &h.epoch_oid)?;\n                epoch_log::persist_epoch_secrets_journal(p, sk, &batch.keys)",
        "device advanced before slot commit",
        "restart.py",
    ),
    (
        "core/src/ops/hooks.rs",
        "let plaintext = filter::decrypt_with_ctx(&ctx, &old_path, &staged_ct)?;",
        "let plaintext = std::fs::read(root.join(path))?;",
        "index: renamed",
        "differential::rename_abort_preserves_staged_bytes_and_mode",
    ),
]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--refinement", action="store_true")
    refinement = parser.parse_args().refinement
    with tempfile.TemporaryDirectory() as tmp:
        tree = Path(tmp)
        for name in ["Cargo.toml", "Cargo.lock"]:
            shutil.copy(ROOT / name, tree)
        for name in ["core", "tcb", "publication", "recovery", "cli"]:
            shutil.copytree(
                ROOT / name, tree / name, ignore=shutil.ignore_patterns("proofs", "target", ".git")
            )
        env = {**os.environ, "CARGO_TARGET_DIR": str(tree / "target")}
        cases = REFINEMENT if refinement else [(*m, "run.py") for m in MUTANTS]
        for path, old, new, reason, oracle in cases:
            src = tree / path
            original = src.read_text()
            if original.count(old) != 1:
                raise ValueError("ambiguous mutation: " + path)
            src.write_text(original.replace(old, new))
            cargo = ["--quiet", "--locked", "--offline"]
            if refinement:
                cargo.extend(["--features", "fs-faults"])
            if oracle.startswith("differential::"):
                args = ["cargo", "test", *cargo, "-p", "mlsgit", "--test", "e2e", "--", "--exact", oracle]
                result = subprocess.run(args, cwd=tree, env=env, capture_output=True, text=True)
                caught = (
                    result.returncode == 101
                    and f"assertion `left == right` failed: {reason}" in result.stdout
                )
            else:
                subprocess.run(["cargo", "build", *cargo, "--bins"], cwd=tree, env=env, check=True)
                args = [sys.executable, "-B", str(ROOT / "tests/trace" / oracle)]
                if oracle == "run.py":
                    args.extend(["--plan", "gc", "edit", "gc"])
                if reason == "live plaintext":
                    args.append("--minimize")
                result = subprocess.run(args, cwd=tree, env=env, capture_output=True, text=True)
                expected = "Error: " + reason if path == "tcb/src/delta.rs" else "Violation: " + reason
                caught = result.returncode == 1 and expected + "\n" in result.stderr
            src.write_text(original)
            if not caught:
                raise RuntimeError(f"{path} survived or failed for wrong reason: {result.stderr[-900:]}")
            print("caught:", reason, flush=True)
            if "--minimize" in args:
                plan = json.loads((tree / "target/history.min.jsonl").read_text().splitlines()[0])["plan"]
                if plan != ["edit"]:
                    raise AssertionError(f"unexpected reduction: {plan}")
                print("minimized:", plan, flush=True)


if __name__ == "__main__":
    main()
