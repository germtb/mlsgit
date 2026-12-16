"""Count audit process launches as files, commits and epochs grow. No timing thresholds."""

from pathlib import Path
import tempfile

from run import audit_cost, command, git, setup
from spec import require


def measure(width, steps):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        origin, _, repo, _, _ = setup(root, False)
        for n in range(width):
            (repo / f"file{n}").write_text(f"{n}\n")
        costs = []
        for i in range(steps):
            if i:
                command(repo, "mlsgit", "update")
            (repo / "file0").write_text(f"edit {i}\n")
            git(repo, "add", ".")
            git(repo, "commit", "-m", "edit")
            git(repo, "push", "origin", "main")
            costs.append(audit_cost(origin))
        print(f"{width} files, successive commits: {costs}")
        return costs


if __name__ == "__main__":
    narrow, wide = measure(2, 3), measure(32, 3)
    # First import reads each changed path. Later commits only change one file.
    require(wide[-1] - narrow[-1] <= 32, "per-tree subprocess regression")
    for sample in (narrow, wide):
        require(all(y - x <= 30 for x, y in zip(sample, sample[1:])), "replay process slope")
