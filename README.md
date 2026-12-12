# mlsgit

End-to-end encrypted Git combining **`SGitChar`** ([IACR 2025/1208](https://eprint.iacr.org/2025/1208)) with **RFC 9420 MLS** (`openmls`).

- **`SGitChar` hash-chained encrypted deltas:** Text edits are stored as append-only SHA-256-chained encrypted char-level deltas (binary files whole) with AES-256-GCM + AAD, sealed by a domain-separated SHA-256 Merkle root (including file modes).
- **Decoupled MLS control plane (`refs/mlsgit/epoch`):** All MLS state stays locally in `~/.mlsgit/groups/<gid>/mls.sqlite`; `refs/mlsgit/epoch` carries signed `epoch_meta.json`, `commit.mls`, atomic `welcome.mls`, `prev_key.enc` backward key ladder, and `recovery/<id>.enc` — keeping `main` pure encrypted code and compatible with strict branch protection.
- **Full PCS & post-removal security:** Dynamic add/remove with signed `main_checkpoint` + `collab_checkpoints`, pinned `genesis_oid`, and atomic Ed25519 + HPKE key rotation (`mlsgit update`).
- **Encrypted commit messages & OS Keychain at rest:** Commit messages are encrypted by default (`mlsgit log` / `mlsgit rebase`); local `mls.sqlite` rows are encrypted at rest with RFC 8452 AES-256-GCM-SIV under a 32-byte OS Keychain key (or optional `~/.mlsgit/agent.sock` client vault).
- **Silent & agent-proof Git workflow:** Day-to-day `git add`, `git commit` (even `--no-verify`), `git diff`, `git pull`, `git merge`, `git rebase`, `git cherry-pick`, and `git push` work natively. `$GIT_DIR/info/attributes`, `gpg.program`, `pre-push`, and stateless Ed25519 `mlsgit audit` enforce zero plaintext leaks.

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
mlsgit log --oneline
git push
```

Adding a collaborator:

```bash
# Bob clones and publishes a KeyPackage on welcome/<member-id>
git clone <url> && cd repo
mlsgit join --name bob
git push -u origin welcome/<member-id>

# Alice verifies Bob's KeyPackage fingerprint out-of-band and welcomes him
mlsgit review
mlsgit welcome <member-id> --expect-fp <bob-kp-fp>

# Bob completes join, verifies Alice's signing fingerprint, and decrypts history
mlsgit join --expect-member-fp <alice-fp>
```

Backup, recovery, rotation, plaintext allowlist, and signed envelopes:

```bash
mlsgit backup [--show-key]             # writes recovery/<id>.enc on refs/mlsgit/epoch + saves 32B key in Keychain
mlsgit restore [--recovery-key <hex>]  # restores into a fresh clone
mlsgit remove <member-id> [--reencrypt]
mlsgit update                          # rotates both HPKE encryption + Ed25519 signing keys
mlsgit plaintext .github/workflows/*.yml
mlsgit verify [rev]
mlsgit log [--oneline]
echo "LGTM" | mlsgit box --context pr-comment-v1 | mlsgit unbox --context pr-comment-v1 --json
```

## Commands

| Command | Description |
|---|---|
| `mlsgit init --name <name>` | Initialize mlsgit (encrypted OpenMLS store in `~/.mlsgit/`, `refs/mlsgit/epoch` genesis + pinned `genesis_oid`, `$GIT_DIR/info/attributes` + hooks) |
| `mlsgit join --name <name>` | Publish KeyPackage on `welcome/<member-id>` (phase 1) |
| `mlsgit join [--expect-member-fp <fp>]` | Process atomic Welcome on `refs/mlsgit/epoch`, verify `welcome_sender` fp, join group, decrypt history (phase 2; auto-attaches same-machine re-clones) |
| `mlsgit attach` | Re-attach a fresh clone on this machine to existing `~/.mlsgit/` group state |
| `mlsgit status [--json]` | Show local membership, epoch, keychain status, and next steps |
| `mlsgit backup [--show-key]` | Enroll a revocable Cold Recovery MLS device on `refs/mlsgit/epoch` and save 32-byte key in OS Keychain |
| `mlsgit restore [--recovery-key <hex>]` | Restore Cold Recovery MLS device from `refs/mlsgit/epoch` into a fresh clone |
| `mlsgit box [--context <domain>] [--prev <hash>]` | Pad (`>=256B`), encrypt, and Ed25519-sign stdin bytes into an authenticated envelope |
| `mlsgit unbox [--context <domain>] [--allow-removed] [--json]` | Verify sender (and `collab_checkpoints` if removed) and decrypt a `box` envelope |
| `mlsgit review [--json]` | List pending and welcomed join requests with KeyPackage fingerprints |
| `mlsgit welcome <member-id> [--expect-fp <fp>]` | Approve pending KeyPackage and publish Commit + atomic Welcome on `refs/mlsgit/epoch` |
| `mlsgit remove <member-id> [--reencrypt]` | Remove member, sign `main_checkpoint` + `collab_checkpoints`, and advance epoch |
| `mlsgit update` | Rotate own MLS HPKE leaf key and Ed25519 signing keypair (full PCS) |
| `mlsgit plaintext <patterns...>` | Set authenticated plaintext allowlist on `refs/mlsgit/epoch` (rejects broad globs) |
| `mlsgit ls [--json]` | List active members from the OpenMLS roster |
| `mlsgit sync` | Fetch, verify fast-forward `refs/mlsgit/epoch` chain, pull, verify, decrypt |
| `mlsgit log [git-log-args...]` | Display commit history with encrypted commit messages decrypted & seal-checked |
| `mlsgit rebase [git-rebase-args...]` | Rebase wrapper with decrypted commit subjects during interactive rebase |
| `mlsgit verify [rev] [--json]` | Verify commit `gpgsig` Merkle seal, ciphertext, `main_checkpoint`, and Ed25519 signature |
| `mlsgit audit [--history] [range]` | Stateless CI/server audit (no keys needed; verifies `refs/mlsgit/epoch` + real Ed25519 `CommitSeal` signatures + Merkle roots) |

## Verification

```bash
make test     # 37 Rust unit, proptest, Stateright BFS model checks, E2E & adversarial tests
make tamarin  # 20 Tamarin Prover theorems (mlsgit.spthy 10 + mlsgit_box.spthy 6 + mlsgit_ladder.spthy 4)
make lean     # hax -> Lean 4 extraction + zero-sorry TCB proofs directly on extracted production Rust
```
