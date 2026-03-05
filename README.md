# mlsgit

A working prototype of ["End-to-End Encrypted Git Services"](https://eprint.iacr.org/2025/1208) (IACR 2025/1208). The paper describes a protocol for encrypting git repos so the server never sees plaintext; this implements it.

It works as a git clean/smudge filter. `git add` encrypts, `git checkout` decrypts. Your working tree is plaintext, git objects are ciphertext. Members form an MLS group — adding or removing someone rotates the encryption key. Edits are encrypted at the delta level so git history stays meaningful.

This is a prototype, not production software.

## Prerequisites

- [Rust](https://www.rust-lang.org/tools/install) (1.70+)
- Git

## Install

```bash
# build (release binary in target/release/mlsgit)
cargo build --release

# or install into ~/.cargo/bin
cargo install --path cli
```

You can also use the Makefile shortcuts:

```bash
make build    # cargo build --release
make test     # cargo test
make clean    # cargo clean
```

## Usage

```bash
# start an encrypted repo
git init myproject && cd myproject
mlsgit init --name alice
git add . && git commit -m "init mlsgit"

# files are now encrypted automatically
echo "secret" > notes.txt
git add notes.txt && git commit -m "add notes"
```

Adding a collaborator:

```bash
# bob clones and requests to join
git clone <url> && cd repo
mlsgit join --name bob
git add .mlsgit/pending/ && git commit && git push

# alice approves
git pull
mlsgit welcome <bob-id>
git push

# bob completes the join
git pull && mlsgit join
```

Removing a member:

```bash
mlsgit remove <member-id>
git push
```

## Commands

| Command | Description |
|---|---|
| `mlsgit init --name <name>` | Initialize mlsgit in a git repo |
| `mlsgit join --name <name>` | Create a join request (phase 1) |
| `mlsgit join` | Process welcome and join the group (phase 2) |
| `mlsgit welcome <member-id>` | Approve a pending join request |
| `mlsgit remove <member-id>` | Remove a member from the group |
| `mlsgit ls` | List group members |
| `mlsgit review` | List pending join requests |
| `mlsgit seal` | Compute and sign Merkle root over encrypted files |
| `mlsgit verify` | Verify Merkle root and signature |
| `mlsgit sync` | Fetch, process MLS commits, and re-decrypt |

## Testing

```bash
cargo test          # all tests
make test           # same thing
```

## References

- [End-to-End Encrypted Git Services](https://eprint.iacr.org/2025/1208)
- [RFC 9420: Messaging Layer Security](https://www.rfc-editor.org/rfc/rfc9420)
