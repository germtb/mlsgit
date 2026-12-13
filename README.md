# mlsgit

End-to-end encrypted Git combining **`SGitChar`** ([IACR 2025/1208](https://eprint.iacr.org/2025/1208)) with **RFC 9420 MLS** (`openmls`).

- **`SGitChar` hash-chained encrypted deltas:** Every tracked content file is encrypted (append-only SHA-256-chained char-level deltas for text, whole for binary) with AES-256-GCM + AAD, sealed by a domain-separated SHA-256 Merkle root (including file modes).
- **Decoupled MLS control plane (`refs/mlsgit/epoch`):** All MLS state stays locally in `~/.mlsgit/groups/<gid>/mls.sqlite`; `refs/mlsgit/epoch` carries signed `epoch_meta.json`, `commit.mls`, atomic `welcome.mls`, and `prev_key.enc` backward key ladder — keeping `main` pure encrypted code and compatible with strict branch protection.
- **Full PCS & post-removal security:** Dynamic add/remove with signed `main_checkpoint` + `collab_checkpoints`, pinned `genesis_oid`, and atomic Ed25519 + HPKE key rotation (`mlsgit update`).
- **Encrypted commit messages & OS Keychain at rest:** Commit messages are encrypted by default (`mlsgit log` / `mlsgit rebase`); local `mls.sqlite` rows are encrypted at rest with RFC 8452 AES-256-GCM-SIV under a 32-byte OS Keychain key (or optional `~/.mlsgit/agent.sock` client vault).
- **Silent Git workflow & airlocks:** Day-to-day `git add`, `git commit` (even `--no-verify`), `git diff`, `git pull`, `git merge`, `git rebase`, `git cherry-pick`, and `git push` work natively. `$GIT_DIR/info/attributes`, `gpg.program`, `pre-push`, `git-remote-mlsgit` (`mlsgit::<url>`, non-bypassable with `--no-verify`), and stateless Ed25519 `mlsgit audit` enforce plaintext airlocks. *(Note: on plain HTTPS remotes, explicitly passing both `--no-gpg-sign` and `--no-verify` bypasses local Git hooks; use `mlsgit::<url>` + CI `mlsgit audit` to block that.)*

## Explicit Trade-offs & Non-Goals

These are deliberate design choices, not missing features:

- **No historical forward secrecy:** New members *should* read full Git history from epoch 0 (`prev_key.enc` chains past secrets backward). Leaking a future epoch secret therefore reveals past epochs; post-removal confidentiality applies to *future* epochs against removed members.
- **No admin / role / quorum model:** Like normal decentralized Git, every active member has equal membership rights (add/remove/rotate). A poisoned `prev_key.enc` self-heals via `heal_keys.enc`; if a rogue insider vandalizes `refs/mlsgit/epoch` with a corrupt MLS commit or forged `secret_commitment`, honest members reject it without corrupting local state and recover via decentralized local copies (re-seeding a clean repo from any honest member's decrypted tree).
- **No automatic defense against active first-join MITM or split-view equivocation:** Like Signal/WhatsApp without a trusted PKI, an active Git host can MITM onboarding or serve split views unless members verify fingerprints out-of-band (`mlsgit welcome --expect-fp`, `mlsgit join --expect-member-fp`, or comparing `mlsgit status` `genesis_oid` / `epoch_authenticator`).
- **Pre-init history on migrated repos:** Running `mlsgit init` on an existing Git repository encrypts the current tree and all *subsequent* commits; pre-init historical commits remain plaintext (use `mlsgit audit --history` to verify clean history or start from a fresh repo).

See [docs/design.md](docs/design.md) for the specification, threat model, and formal proofs.

## Install

Requires Rust **1.91+** and Git.

```bash
cargo install --path cli
```

### Desktop Client

For encrypted Pull Request reviews, inline diffs, Touch ID / biometric RAM key caching (`~/.mlsgit/agent.sock`), and team management on macOS & Linux, download **`mlsgit-client`** from [GitHub Releases](https://github.com/germtb/mlsgit-client/releases).

- `mlsgit` (CLI & protocol) is open source.
- `mlsgit-client` (desktop GUI) is licensed under the [PolyForm Noncommercial License 1.0.0](https://polyformproject.org/licenses/noncommercial/1.0.0/) — free for personal and non-commercial use; commercial use requires a separate commercial license.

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

Adding a collaborator (or a second device):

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

Rotation, removal, verification, and signed envelopes:

```bash
mlsgit remove <member-id> [--reencrypt]
mlsgit update                          # rotates both HPKE encryption + Ed25519 signing keys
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
| `mlsgit box [--context <domain>] [--prev <hash>]` | Pad (`>=256B`), encrypt, and Ed25519-sign stdin bytes into an authenticated envelope |
| `mlsgit unbox [--context <domain>] [--allow-removed] [--json]` | Verify sender (and `collab_checkpoints` if removed) and decrypt a `box` envelope |
| `mlsgit review [--json]` | List pending and welcomed join requests with KeyPackage fingerprints |
| `mlsgit welcome <member-id> [--expect-fp <fp>]` | Approve pending KeyPackage and publish Commit + atomic Welcome on `refs/mlsgit/epoch` |
| `mlsgit remove <member-id> [--reencrypt]` | Remove member, sign `main_checkpoint` + `collab_checkpoints`, and advance epoch |
| `mlsgit update` | Rotate own MLS HPKE leaf key and Ed25519 signing keypair (full PCS) |
| `mlsgit ls [--json]` | List active members from the OpenMLS roster |
| `mlsgit sync` | Fetch, verify fast-forward `refs/mlsgit/epoch` chain + `origin/<main>`, pull, verify, decrypt |
| `mlsgit log [git-log-args...]` | Display commit history with encrypted commit messages decrypted & seal-checked |
| `mlsgit rebase [git-rebase-args...]` | Rebase wrapper with decrypted commit subjects during interactive rebase |
| `mlsgit verify [rev] [--json]` | Verify commit `gpgsig` Merkle seal, ciphertext, checkpoints, and Ed25519 signature |
| `mlsgit audit [--history] [--expect-group-id <b64>] [--expect-genesis <oid>] [range]` | Stateless CI/server audit (no keys needed; verifies `refs/mlsgit/epoch`, Ed25519 seals, encrypted commit messages & Merkle roots) |
| `git-remote-mlsgit` | Git remote helper for `mlsgit::<url>` remotes (verify-before-decrypt fetch/pull & unconditional push airlock) |

## Verification

```bash
make test     # 35 Rust unit, proptest, Stateright BFS model checks, E2E & adversarial tests
make tamarin  # 20 Tamarin Prover theorems (mlsgit.spthy 10 + mlsgit_box.spthy 5 + mlsgit_ladder.spthy 5)
make lean     # hax -> Lean 4 extraction + zero-sorry TCB proofs directly on extracted production Rust
```
