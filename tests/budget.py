"""Review guard for handwritten Rust, not a measure of compiled code or verification coverage."""

from pathlib import Path

lines = public = 0
for path in Path(".").glob("*/src/**/*.rs"):
    if path.name == "faults.rs" or "scale" in path.parts or path.name == "scale.rs":
        continue
    test = False
    for line in path.read_text().splitlines():
        # Top-level test functions/modules in the repository's current Rust style.
        if line.startswith(("#[test]", "#[cfg(test)]", "#[cfg(all(test,")):
            test = True
        if test:
            if line == "}" or line.startswith("mod ") and line.endswith(";"):
                test = False
            continue
        if line.strip() and not line.lstrip().startswith("//"):
            lines += 1
        if path.parts[0] == "core" and line.startswith("pub fn "):
            public += 1

print(f"{lines} production Rust lines, {public} core pub free functions")
if not 0 < lines <= 11183 or not 0 < public <= 57:
    raise SystemExit(
        "Review implementation size and public API before changing the baseline"
    )
