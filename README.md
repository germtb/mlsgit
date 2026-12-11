# mlsgit

End-to-end encrypted Git combining **`SGitChar`** ([IACR 2025/1208](https://eprint.iacr.org/2025/1208)) with **RFC 9420 MLS** (`openmls`).

- **`SGitChar` encrypted deltas:** Text edits are stored as append-only encrypted char-level deltas (binary files whole) with AES-256-GCM + AAD, sealed by a domain-separated SHA-256 Merkle root.
- **MLS for group key lifecycle:** Dynamic add/remove, forward secrecy after removal, and PCS leaf key rotation (`mlsgit update`).
- **Git as the MLS Delivery Service:** `KeyPackage`s, HPKE-encrypted `Welcome`s, and `Commit`s travel inside the repo over standard `git push`/`git pull` — no external key server required.
- **OS Keychain at rest:** Local `~/.mlsgit/groups/<gid>/mls.sqlite` is encrypted at rest (AES-256-GCM-SIV) under a 32-byte key stored in macOS Keychain, Linux Secret Service, or Windows Credential Manager.
- **Silent & agent-proof Git workflow:** Day-to-day `git add`, `git commit` (even `--no-verify`), `git diff`, `git pull`, `git merge`, `git rebase`, `git cherry-pick`, and `git push` work natively. Every commit is checked against plaintext leaks and sealed in its `gpgsig` header, backed by a `pre-push` airlock and stateless `mlsgit audit` for CI/servers.

See [docs/design.md](docs/design.md) for the specification, threat model, and formal proofs.

## Install

Requires Rust **1.91+** and Git.

```bash
cargo install --path cli
```

## Usage

```bash
# Initialize an encrypted repo
git init myproject && cd myproject
mlsgit init --name alice
git add . && git commit -m "init mlsgit"

# Standard git commands work transparently
echo "secret" > notes.txt
git add notes.txt && git commit -m "add notes"
git push
```

Adding a collaborator:

```bash
# Bob clones and publishes a KeyPackage on welcome/<member-id>
git clone <url> && cd repo
mlsgit join --name bob
git push -u origin welcome/<member-id>

# Alice verifies Bob's fingerprint out-of-band and welcomes him
mlsgit review
mlsgit welcome <member-id>

# Bob completes join, verifies Alice's fingerprint, and decrypts history
mlsgit join --expect-member-fp <alice-fp>
```

Backup, recovery, rotation, and signed envelopes:

```bash
mlsgit backup [--show-key]             # commits .mlsgit/recovery/<id>.enc + saves 32B key in OS Keychain
mlsgit restore [--recovery-key <hex>]  # restores into a fresh clone
mlsgit remove <member-id> [--reencrypt]
mlsgit update
mlsgit verify [rev]
echo "LGTM" | mlsgit box --context pr-comment-v1 | mlsgit unbox --context pr-comment-v1 --json
```

## Commands

| Command | Description |
|---|---|
| `mlsgit init --name <name>` | Initialize mlsgit (encrypted OpenMLS store in `~/.mlsgit/` + OS Keychain key + git filters/hooks; migrates existing tracked files) |
| `mlsgit join --name <name>` | Publish KeyPackage on `welcome/<member-id>` (phase 1) |
| `mlsgit join [--expect-member-fp <fp>]` | Process Welcome, verify welcomer fp, join group, decrypt history (phase 2; auto-attaches same-machine re-clones) |
| `mlsgit attach` | Re-attach a fresh clone on this machine to existing `~/.mlsgit/` group state |
| `mlsgit status [--json]` | Show local membership, epoch, keychain status, and next steps |
| `mlsgit backup [--show-key]` | Enroll a revocable Cold Recovery MLS device, commit `.mlsgit/recovery/<id>.enc`, save 32-byte key in OS Keychain |
| `mlsgit restore [--recovery-key <hex>]` | Restore Cold Recovery MLS device from `.mlsgit/recovery/` into a fresh clone |
| `mlsgit box [--context <domain>]` | Encrypt and Ed25519-sign arbitrary stdin bytes into an authenticated envelope |
| `mlsgit unbox [--context <domain>] [--json]` | Verify sender against the MLS roster and decrypt a `box` envelope from stdin |
| `mlsgit review [--json]` | List pending and welcomed (awaiting join) requests with KeyPackage fingerprints |
| `mlsgit welcome <member-id>` | Approve pending KeyPackage and deliver Welcome |
| `mlsgit remove <member-id> [--reencrypt]` | Remove member and advance epoch for forward secrecy |
| `mlsgit update` | Rotate own MLS leaf keypair (PCS) |
| `mlsgit ls [--json]` | List active members from the OpenMLS roster |
| `mlsgit sync` | Explicitly fetch, apply new MLS commits, pull, verify, decrypt |
| `mlsgit verify [rev] [--json]` | Verify commit `gpgsig` Merkle seal, ciphertext, and MLS roster signature |
| `mlsgit audit [--history] [range]` | Stateless CI/server audit (no keys needed; rejects plaintext, symlinks, missing seals) |

## Verification

```bash
make test     # Rust unit, proptest, Stateright model checks, E2E & adversarial tests
make tamarin  # Tamarin Prover (10 unbounded symbolic protocol lemmas)
make lean     # hax -> Lean 4 extraction + 10 zero-sorry unbounded TCB theorems
```
