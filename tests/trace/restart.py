"""Read only ephemeral mock-keychain fixtures. Never print or persist decrypted state."""

from contextlib import closing
from copy import deepcopy
import json
from pathlib import Path
import shutil
import sqlite3
import tempfile
import tomllib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

from composition import derive, u64
from run import command, enroll, git, identity, rev, setup
from spec import EPOCH, LOG, MAIN, decode, digest, require


def expand(secret, label, context=b""):
    # RFC 9420 KDFLabel for these short fixture fields and the 32-byte suite hash.
    label = b"MLS 1.0 " + label
    info = b"\0\x20" + bytes([len(label)]) + label + bytes([len(context)]) + context
    return HKDFExpand(hashes.SHA256(), 32, info).derive(secret)


def image(raw, cipher, reference, member):
    meta = json.loads(reference.previous)
    body = raw[101:]
    require(raw[:5] == b"MLSE4" and body[:5] == b"MLSE3", "device format")
    with closing(sqlite3.connect(":memory:")) as db:
        db.deserialize(cipher.decrypt(body[5:17], body[17:], b"mlsgit-sqlite-v3"))
        state = {
            k: json.loads(v) for k, v in db.execute("SELECT data_type, group_data FROM openmls_group_data")
        }
        signers = [
            json.loads(row[0]) for row in db.execute("SELECT signature_key FROM openmls_signature_keys")
        ]
    ctx = state["context"]
    require(ctx["epoch"] == reference.number, "device advanced before slot commit")
    group = decode(reference.group)
    require(bytes(ctx["group_id"]["value"]["vec"]) == group, "wrong group")
    secrets = state["group_epoch_secrets"]
    auth = bytes(secrets["epoch_authenticator"]["secret"]["value"]["vec"])
    require(auth == decode(meta["epoch_authenticator"]), "wrong epoch authenticator")
    exporter = bytes(secrets["exporter_secret"]["secret"]["value"]["vec"])
    key = expand(expand(exporter, b"mlsgit-epoch-secret"), b"exported", digest(b""))
    require(
        derive(key, group, b"mlsgit-secret-commit-v1" + u64(reference.number))
        == decode(meta["secret_commitment"]),
        "device exporter",
    )
    aad = b"mlsgit-live-v1\0" + u64(len(body)) + body[:17] + body[-16:] + reference.refs[EPOCH].encode()
    signer = cipher.decrypt(raw[5:17], raw[17:101], aad)
    leaves = state["tree"]["tree"]["leaf_nodes"]
    roster = {}
    own = None
    for i, leaf in enumerate(leaves):
        if leaf["node"] is None:
            continue
        payload = leaf["node"]["payload"]
        mid = json.loads(bytes(payload["credential"]["serialized_credential_content"]["vec"]))["member_id"]
        require(mid not in roster, "duplicate private member")
        roster[mid] = bytes(payload["signature_key"]["value"]["vec"])
        if i == state["own_leaf_index"]:
            own = mid
    require(own == member, "wrong private member")
    require(roster == {k: decode(v) for k, v in reference.keys.items()}, "private roster")
    public = Ed25519PrivateKey.from_private_bytes(signer[1:33]).public_key().public_bytes_raw()
    require(public == signer[34:66] == roster[member], "live signer")
    require(
        any(bytes(s["public"]) == public and bytes(s["private"]) == signer[1:33] for s in signers),
        "stored signer",
    )


def journal(path, cipher, history):
    slots = {int(p.name): p.read_bytes() for p in path.iterdir() if p.name.isdecimal()}
    if (path / "batch.sqlite").exists():
        # Roll back any hot journal in a disposable copy, not in the tested device.
        with tempfile.TemporaryDirectory() as tmp:
            for p in path.glob("batch.sqlite*"):
                shutil.copy(p, tmp)
            with closing(sqlite3.connect(Path(tmp) / "batch.sqlite")) as db:
                for n, sealed in db.execute("SELECT epoch, sealed FROM slots"):
                    require(n not in slots, "duplicate journal slot")
                    slots[n] = sealed
    require(set(slots) == set(range(history.number + 1)), "incomplete durable journal")
    for epoch, sealed in slots.items():
        secret = cipher.decrypt(sealed[:12], sealed[12:], b"mlsgit-epoch-secret-v2\0" + u64(epoch))
        commitment = derive(secret, decode(history.group), b"mlsgit-secret-commit-v1" + u64(epoch))
        require(commitment == history.commitments[epoch], "wrong durable key")


def crash(repo, op, event):
    out = command(repo, "mlsgit", op, extra={"MLSGIT_FS_TEST": f"{op}:crash:{event}"}, check=False)
    require(out.returncode == 86 and f" {event} crash".encode() in out.stderr, "missed cut: " + event)


def run(root):
    origin, _, a, b, history = setup(root, False)
    git(a, "add", ".")
    git(a, "commit", "-m", "initial")
    aid = identity(a)
    genesis = history.tip
    directory = root / "alice-state/groups" / decode(history.group).hex()
    ident = directory / "identity.toml"
    account = tomllib.loads(ident.read_text())["keychain_account"]
    cipher = AESGCMSIV(bytes.fromhex((root / "kc" / account).read_text()))

    def check(live, durable, local, backup=None):
        image((directory / "mls.sqlite").read_bytes(), cipher, live, aid)
        journal(directory / "epoch_secrets.d", cipher, durable)
        me = tomllib.loads(ident.read_text())
        require(
            me["member_id"] == aid
            and me["genesis_oid"] == genesis
            and me["group_id"] == history.group
            and me["keychain_account"] == account,
            "identity binding",
        )
        require(decode(me["public_key"]) == decode(local.keys[aid]), "identity key")
        # Refresh pins the signed log and observed epoch together, before MLS promotion.
        require(rev(a, LOG) == history.tip, "publication pin")
        require(rev(a, "refs/mlsgit/observed-epoch") == history.refs[EPOCH], "observed epoch")
        pending = list(directory.glob("mls.sqlite.pending.*"))
        if backup:
            image((directory / backup).read_bytes(), cipher, local, aid)
        if backup == "mls.sqlite.bak":
            oid = live.refs[EPOCH]
            name = digest(git(a, "show", oid + ":commit.mls")).hex()
            require(pending == [directory / f"mls.sqlite.pending.{live.number}.{name}"], "pending sender")
            require(pending[0].read_bytes() == (directory / "mls.sqlite").read_bytes(), "sender image")
        else:
            require(not pending, "unresolved sender")
            oid = local.refs[EPOCH]
        require(rev(a, EPOCH) == oid, "device epoch pin")
        if not backup:
            require(not list(directory.glob("mls.sqlite*.bak")), "unresolved backup")

    def publish(op):
        repo, action, args = op
        command(repo, *args)
        history.observe(
            lambda *a: git(origin, *a),
            [dict(operation=[identity(repo), *action], start=0, end=1, result="ok")],
        )

    publish((a, [MAIN, rev(a, "HEAD")], ["git", "push", "origin", "main"]))
    enroll(origin, b, a, publish)
    check(history, history, history)
    rotate = b, ["rotate"], ["mlsgit", "update"]
    for cut in ("batch-commit:epoch_secrets.enc", "batch-durable:epoch_secrets.enc", "dir-sync:mls.sqlite"):
        base = deepcopy(history)
        publish(rotate)
        publish(rotate)
        crash(a, "sync", cut)
        check(
            history if cut.startswith("dir-sync") else base,
            base if cut.startswith("batch-commit") else history,
            base,
            "mls.sqlite.sync.bak",
        )
        command(a, "mlsgit", "sync")
        check(history, history, history)
        print("restart:", cut, flush=True)

    def proposals():
        return set(
            git(a, "for-each-ref", "--format=%(objectname)", "refs/mlsgit/pending/").decode().splitlines()
        )

    for cut in ("send:publication", "accepted:publication"):
        # Losing Git proposals can remain reachable even after their private snapshot is retired.
        previous = proposals()
        crash(a, "update", cut)
        (proposal,) = proposals() - previous
        tentative = deepcopy(history)
        require(tentative.apply(lambda *args: git(a, *args), proposal) == [aid, "rotate"], "sender intent")
        check(tentative, history, history, "mls.sqlite.bak")
        if cut.startswith("send"):
            publish(rotate)
            require(
                history.number == tentative.number and history.refs[EPOCH] != tentative.refs[EPOCH],
                "missing sibling",
            )
        else:
            require(
                rev(origin, LOG) == proposal and rev(origin, EPOCH) == tentative.refs[EPOCH],
                "missing accepted sender",
            )
            history = tentative
        command(a, "mlsgit", "sync")
        check(history, history, history)
        print("restart:", cut, flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp))
