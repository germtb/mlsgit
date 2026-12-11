# mlsgit

End-to-end encrypted Git combining **`SGitChar`** ([IACR 2025/1208](https://eprint.iacr.org/2025/1208)) with **RFC 9420 MLS** (`openmls`).

- **`SGitChar` encrypted deltas:** Text edits are stored as append-only encrypted char-level deltas (binary files whole) with AES-256-GCM + AAD, sealed by a domain-separated SHA-256 Merkle root.
- **MLS for group key lifecycle:** Dynamic add/remove, forward secrecy after removal, and PCS leaf key rotation (`mlsgit update`).
- **Git as the MLS Delivery Service:** `KeyPackage`s, HPKE-encrypted `Welcome`s, and `Commit`s travel inside the repo over standard `git push`/`git pull` — no external key server required.
- **OS Keychain & biometric unlock:** Local `.git/mlsgit/mls.sqlite` is encrypted at rest (AES-256-GCM-SIV) under a key stored in macOS Keychain, Linux Secret Service, or Windows Credential Manager. Pass `--touchid` (or run `mlsgit lock`/`unlock`) for Touch ID / biometric-gated sessions cached in a RAM-only agent so coding agents keep working silently.
- **Silent & agent-proof Git workflow:** Once initialized/joined (and unlocked if using `--touchid`), day-to-day `git add`, `git commit` (even `--no-verify`), `git diff`, `git pull`, `git merge`, `git rebase`, `git cherry-pick`, and `git push` work natively. Every commit is validated against plaintext leaks and sealed in its `gpgsig` header, with a `pre-push` airlock and stateless `mlsgit audit` for CI/servers.

See [docs/design.md](docs/design.md) for the full specification and threat model.

## Install

Requires Rust **1.91+** and Git.

```bash
cargo build --release
# or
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

# Bob completes join, decrypts history, and installs local filters/hooks
mlsgit join
```

Removing a member / rotating keys / verifying:

```bash
mlsgit remove <member-id> [--reencrypt]
mlsgit update
mlsgit verify [rev]
```

## Commands

| Command | Description |
|---|---|
| `mlsgit init --name <name> [--touchid]` | Initialize mlsgit (encrypted OpenMLS store in `~/.mlsgit/` + OS Keychain key + git filters/hooks; migrates existing tracked files) |
| `mlsgit join --name <name> [--touchid]` | Publish KeyPackage on `welcome/<member-id>` (phase 1) |
| `mlsgit join [--expect-member-fp <fp>]` | Process Welcome, verify welcomer fp, join group, decrypt history (phase 2; auto-attaches on same-machine re-clones) |
| `mlsgit attach` | Re-attach a fresh clone on this machine to existing `~/.mlsgit/` group state |
| `mlsgit status` | Show local membership, epoch, keychain/lock status, and next steps |
| `mlsgit backup --out <file> [--passphrase]` | Enroll a revocable Cold Recovery MLS device and export Argon2id + AES-256-GCM backup (never goes stale across future commits) |
| `mlsgit restore <file> [--passphrase] [--touchid]` | Restore Cold Recovery MLS device from backup into a fresh clone |
| `mlsgit unlock [--ttl <secs>]` | Biometric / Touch ID unlock into a RAM-only session agent (default 8h) |
| `mlsgit lock` | Zeroize RAM agent immediately and require `mlsgit unlock` on next access |
| `mlsgit review` | List pending and welcomed (awaiting join) requests with KeyPackage fingerprints |
| `mlsgit welcome <member-id>` | Approve pending KeyPackage and deliver Welcome |
| `mlsgit remove <member-id> [--reencrypt]` | Remove member and advance epoch for forward secrecy |
| `mlsgit update` | Rotate own MLS leaf keypair (PCS) |
| `mlsgit ls` | List active members from the OpenMLS roster |
| `mlsgit sync` | Explicitly fetch, apply new MLS commits, pull, verify, decrypt |
| `mlsgit verify [rev]` | Verify commit `gpgsig` Merkle seal, ciphertext, and MLS roster signature |
| `mlsgit audit [--history] [range]` | Stateless CI/server audit (no keys needed; rejects plaintext, symlinks, missing seals; `--history` scans full ancestry) |

## Testing

```bash
cargo test --all-targets
```
