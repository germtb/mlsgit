"""Root-only experiment for bench-history's fixed SHA-1 fixture. Not a verifier."""

import base64
import hashlib
import io
import json
import subprocess
import sys
import time

from spec import LOG, digest, framed, require


def git(*args, data=None):
    return subprocess.check_output(["git", *args], input=data)


def leaf(tag, key, raw):
    return digest(b"\0" + tag + framed(key) + digest(raw))


def parent(level, i):
    return digest(b"\1" + level[i] + level[min(i + 1, len(level) - 1)])


def sweep():
    ids = git("rev-list", "--objects", "--no-object-names", LOG)
    stream = io.BytesIO(git("cat-file", "--batch", data=ids))
    objects = {}
    for ref in ids.splitlines():
        oid, kind, length = stream.readline().split()
        raw = stream.read(int(length))
        require(oid == ref and stream.read(1) == b"\n", "batch framing")
        actual = hashlib.sha1(kind + b" " + length + b"\0" + raw).hexdigest().encode()
        require(actual == oid, "object ID")
        objects[oid] = raw
    return objects


def initial(objects, first):
    leaves = []
    for entry in git("ls-tree", "-rz", first).split(b"\0")[:-1]:
        info, path = entry.split(b"\t", 1)
        mode, kind, oid = info.split()
        require(kind == b"blob", "expected regular file")
        key = mode + b":" + path
        tag = b"\2" if path.startswith(b".") else b"\1"
        leaves.append((tag, key, leaf(tag, key, objects[oid])))
    leaves.sort()
    slot = next(i for i, (_, key, _) in enumerate(leaves) if key == b"100644:hot")
    tree = [[h for _, _, h in leaves]]
    while len(tree[-1]) > 1:
        tree.append([parent(tree[-1], j) for j in range(0, len(tree[-1]), 2)])
    return tree, slot


def compare(files, depth):
    start = time.monotonic()
    objects = sweep()
    order = git("rev-list", "--reverse", "main").splitlines()
    require(len(order) == depth, "history depth")
    scanned = time.monotonic()
    tree, slot = initial(objects, order[0])
    built = time.monotonic()
    hashes = 0
    for i, oid in enumerate(order):
        headers = objects[oid].split(b"\n\n", 1)[0]
        unsigned, armor = headers.split(b"\ngpgsig ", 1)
        seal = json.loads(base64.b64decode(b"".join(armor.splitlines()[1:-1])))
        raw = objects[unsigned.splitlines()[0][5:]]
        # The last entry is 'hot'. Reject any other change, including a changed subtree ID.
        if not i:
            prefix = raw[:-20]
            require(prefix.endswith(b"100644 hot\0"), "fixture layout")
        else:
            require(raw[:-20] == prefix, "non-point edit")
            tree[0][slot] = leaf(
                b"\1", b"100644:hot", objects[raw[-20:].hex().encode()]
            )
            j = slot
            for layer, up in zip(tree, tree[1:]):
                up[j // 2] = parent(layer, j & ~1)
                j //= 2
                hashes += 1
        require(
            seal["file_count"] == files and tree[-1][0].hex() == seal["root_hash"],
            "root mismatch",
        )
    end = time.monotonic()
    print(
        f"roots_only={depth} update_hashes={hashes} scan_s={scanned - start:.3f} first_s={built - scanned:.3f} updates_s={end - built:.3f} total_s={end - start:.3f}"
    )


if __name__ == "__main__":
    compare(int(sys.argv[1]), int(sys.argv[2]))
