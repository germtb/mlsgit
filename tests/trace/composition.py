"""Independent reader for run.py's generated fixtures, never a recovery tool."""

import base64
import json
from struct import pack

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from spec import EPOCH, decode, digest, framed, require, roster_step


def u64(n):
    return pack(">Q", n)


def derive(secret, salt, info):
    return HKDF(hashes.SHA256(), 32, salt, info).derive(secret)


def unpad(raw):
    n = int.from_bytes(raw[:4], "big")
    require(len(raw) == 1 << max(8, (n + 3).bit_length()), "padding bucket")
    require(not any(raw[4 + n :]), "padding bytes")
    return raw[4 : 4 + n]


def epochs(git, archive, key, group, expected_tip):
    ids = git("rev-list", "--reverse", EPOCH).splitlines()
    require(ids[-1].decode() == expected_tip, "epoch tip")
    header = b"MLSR1" + group + bytes([len(ids[0])]) + ids[0] + ids[-1]
    require(archive.startswith(header), "archive context")
    body = archive[len(header) :]
    raw = AESGCMSIV(bytes.fromhex(key.decode())).decrypt(body[:12], body[12:], header)
    require(len(raw) == 32 * len(ids), "archive coverage")
    keys = [raw[i : i + 32] for i in range(0, len(raw), 32)]
    rosters = []
    members = {}
    for i, oid in enumerate(ids):
        meta = json.loads(git("show", oid.decode() + ":epoch_meta.json"))
        commitment = derive(keys[i], group, b"mlsgit-secret-commit-v1" + u64(i))
        require(commitment == decode(meta["secret_commitment"]), "epoch commitment")
        keys_at_epoch = roster_step(members, meta["roster"])
        rosters.append({k: decode(v) for k, v in keys_at_epoch.items()})
        if i:
            blob = git("show", oid.decode() + ":prev_key.enc")
            label = b"mlsgit-prev-key-v1"
            aad = (
                label
                + framed(group)
                + u64(i)
                + framed(decode(meta["prev_epoch_authenticator"]))
            )
            wrap = derive(keys[i], group, label + u64(i))
            rung = AESGCMSIV(wrap).decrypt(blob[:12], blob[12:], aad)
            # Healthy generated histories need only the immediate predecessor.
            require(rung == u64(i - 1) + keys[i - 1], "ladder and journal disagree")
    return keys, rosters


def apply(old, script):
    result = bytearray()
    offset = 0
    for op in json.loads(script):
        ((kind, arg),) = op.items()
        if kind == "i":
            result.extend(arg.encode())
        else:
            require(kind in ("e", "d") and 0 <= arg <= len(old) - offset, "edit range")
            if kind == "e":
                result.extend(old[offset : offset + arg])
            offset += arg
    require(offset == len(old), "incomplete edit")
    return bytes(result)


def content(raw, path, group, keys):
    value = previous = b""
    for seq, block in enumerate(raw.split(b"\n---MLSGIT-DELTA---\n")):
        record = json.loads(block)
        epoch = record["epoch"]
        require(
            record["v"] == 1
            and record["seq"] == seq
            and record["path"].encode() == path,
            "block header",
        )
        require(0 <= epoch < len(keys), "block epoch")
        key = derive(keys[epoch], path, b"mlsgit-file-key" + framed(group) + u64(epoch))
        kind = record["kind"].encode()
        aad = (
            b"mlsgit-block-v1"
            + pack(">I", 1)
            + framed(kind)
            + framed(group)
            + framed(path)
            + u64(epoch)
            + u64(seq)
        )
        if seq:
            aad += framed(base64.urlsafe_b64encode(digest(previous)).rstrip(b"="))
        plain = unpad(
            AESGCMSIV(key).decrypt(decode(record["iv"]), decode(record["ct"]), aad)
        )
        value = apply(value, plain) if seq else plain
        previous = block
    return value


def message(raw, group, keys, rosters):
    env = json.loads(raw.split(b"\n\n", 1)[1].removeprefix(b"mlsgit:box:"))
    context = b"mlsgit-commit-msg-v1"
    author, epoch = env["sender_id"], env["epoch"]
    require(
        env["v"] == 1
        and decode(env["group_id"]) == group
        and env["context"].encode() == context
        and env["pad"] is True
        and "prev" not in env
        and 0 <= epoch < len(keys),
        "message header",
    )
    info = b"mlsgit-box-key-v2" + framed(group) + framed(author.encode()) + u64(epoch)
    key = derive(keys[epoch], context, info)
    aad = (
        b"mlsgit-box-v1"
        + framed(group)
        + u64(epoch)
        + framed(context)
        + framed(author.encode())
        + b"\x01\x00"
    )
    nonce, ct, sig = (
        base64.b64decode(env[f], validate=True) for f in ("nonce", "ct", "sig")
    )
    signed = b"mlsgit-box-sig-v1" + framed(aad) + framed(nonce) + framed(ct)
    Ed25519PublicKey.from_public_bytes(rosters[epoch][author]).verify(sig, signed)
    return unpad(AESGCMSIV(key).decrypt(nonce, ct, aad))


def rejects(error, fn, *args):
    try:
        fn(*args)
    except error:
        return
    raise AssertionError(f"negative control passed: {fn.__name__}")


def check(git, archive, key, history, ledger):
    group = decode(history.group)
    keys, rosters = epochs(git, archive, key, group, history.refs[EPOCH])
    altered = archive[:-1] + bytes([archive[-1] ^ 1])
    rejects(InvalidTag, epochs, git, altered, key, group, history.refs[EPOCH])
    require(
        {oid for _, oid, _ in ledger} == history.published.keys(),
        "incomplete revision ledger",
    )
    for n, (_, oid, files) in enumerate(ledger):
        raw = git("cat-file", "commit", oid)
        require(
            message(raw, group, keys, rosters) == f"revision {n}".encode(),
            "message plaintext",
        )
        if n == 0:
            header, body = raw.split(b"\n\nmlsgit:box:", 1)
            env = json.loads(body)
            env["sig"] = base64.b64encode(bytes(64)).decode()
            rejects(
                InvalidSignature,
                message,
                header + b"\n\nmlsgit:box:" + json.dumps(env).encode(),
                group,
                keys,
                rosters,
            )
        for path, expected in files.items():
            raw = git("cat-file", "blob", f"{oid}:{path}")
            if n == 0:
                rejects(
                    InvalidTag,
                    content,
                    raw,
                    path.encode(),
                    bytes([group[0] ^ 1]) + group[1:],
                    keys,
                )
            require(
                digest(content(raw, path.encode(), group, keys)).hex() == expected,
                "independent plaintext",
            )
