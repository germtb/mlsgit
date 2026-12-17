"""Count audit process launches as files, commits and epochs grow. No timing thresholds."""

import tempfile
from pathlib import Path

from bench import measure as cost
from run import audit_cost, command, git, setup
from spec import require


def measure(width, steps):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        origin, _, repo, _, _ = setup(root, False)
        (repo / "fixed").mkdir()
        for n in range(1, width):
            (repo / "fixed" / f"file{n}").write_text(f"{n}\n")
        costs, staging, fetches = [], [], []
        for i in range(steps):
            if i:
                command(repo, "mlsgit", "update")
            (repo / "file0").write_text(f"edit {i}\n")
            staging.append(cost(repo, root / "add.trace", "add", ".")["git"])
            git(repo, "commit", "-m", "edit")
            git(repo, "push", "origin", "main")
            costs.append(audit_cost(origin))
            fetches.append(cost(repo, root / "fetch.trace", "fetch", "origin")["verbs"])
        print(f"{width} files, audit: {costs}, add: {staging}")
        return costs, staging, fetches


if __name__ == "__main__":
    narrow, few, small_fetch = measure(2, 3)
    wide, many, large_fetch = measure(32, 3)
    require(many[0] == few[0], "per-file add subprocess regression")
    # ObjectReader batches both the current tree and same-path parent reads.
    require(wide == narrow, "per-file subprocess regression")
    for verb in ("cat-file", "ls-tree", "show"):
        require(
            [s[verb] for s in small_fetch] == [s[verb] for s in large_fetch],
            "fetch width regression",
        )
    require(
        large_fetch[-1]["cat-file"] == large_fetch[0]["cat-file"], "per-commit cat-file"
    )
    for sample in (narrow, wide):
        require(
            all(y - x <= 30 for x, y in zip(sample, sample[1:])), "replay process slope"
        )
