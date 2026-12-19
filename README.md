# mlsgit

End-to-end encrypted Git combining **`SGitChar`** ([IACR 2025/1208](https://eprint.iacr.org/2025/1208)) with **post-quantum hybrid RFC 9420 MLS** (`openmls` + `libcrux-ml-kem`, X-Wing `ML-KEM-768 + X25519`).

- **Layer 1 — Hybrid MLS (`refs/mlsgit/epoch`):** Standard unmodified OpenMLS (`0x004D`: X-Wing `ML-KEM-768 + X25519` for post-quantum confidentiality + classical Ed25519 for authenticity, ChaCha20-Poly1305, SHA-256) using Git itself as the Delivery Service (zero external servers). Local state stays in AES-256-GCM-SIV encrypted SQLite with a sealed live signer (`MLSE4`) + append-only `epoch_secrets.d` keyed by OS Keychain or `~/.mlsgit/agent.sock`.
- **Layer 2 — Backward key ladder (`prev_key.enc`):** Wraps `epoch_secret[E-1]` under `epoch_secret[E]` with signed `secret_commitment`, plus dual-key PCS (`mlsgit update` rotates both HPKE and Ed25519).
- **Layer 3 — Padded `SGitChar` data plane (`mlsgit-tcb`, selected functions verified in Lean 4):** Every tracked content file is encrypted as `>= 256B` power-of-two bucket-padded, SHA-256 hash-chained **AES-256-GCM-SIV** (nonce-misuse resistant) deltas, sealed by a domain-separated SHA-256 `MerkleDAG` (including file modes) and Ed25519 `CommitSeal` v3.
- **Layer 4 — Stateless payload crypto (`mlsgit box` / `unbox`):** One stateless encrypt/decrypt primitive (`>= 256B` bucket-padded, sender-separated AEAD + Ed25519) using Layer 2's keys. Zero custom collab refs, zero logs, zero DB.
- **Layer 5 — CLI & client UX:** `commit-msg` hook automatically encrypts commit messages via Layer 4 `box` (`mlsgit log` / `mlsgit rebase -i` decrypt transparently). `$GIT_DIR/info/attributes`, `gpg.program`, `pre-push`, `git-remote-mlsgit` (`mlsgit::<url>`), and stateless Ed25519 `mlsgit audit` enforce plaintext airlocks.

## Design Axioms (Intentional Goals — Not Missing Features)

These are **explicit requirements of the protocol**, not flaws or oversights:

1. **Full history readability for new members (intentionally NO historical forward secrecy):** A Git repo where new collaborators cannot run `git log` or `git blame` from commit 0 is unusable. `prev_key.enc` intentionally chains secrets backward so new joiners decrypt epochs `0..E`. Post-removal confidentiality protects *future* epochs `>= E_rem` against removed members, and Layer 1 X-Wing (`ML-KEM-768 + X25519`) defends the backward ladder against harvest-now-decrypt-later quantum adversaries.
2. **Peer membership (no MLSGit admin, RBAC or quorum):** The Git host controls repository access. MLSGit independently enforces signed publications and cryptographic membership. Any active member can add, remove or rotate; a hosting account is not an MLS identity. [Offboarding requires both layers](docs/publication.md#offboarding).
3. **Zero external servers / out-of-band key verification (intentionally NO PKI or transparency log):** Using Git itself as the Delivery Service with zero external infrastructure is a core contribution. Like Signal/WhatsApp, defense against an active first-join MITM or split-view host requires out-of-band fingerprint comparison (`--expect-fp`, `--expect-member-fp`, or comparing `mlsgit status` `genesis_oid` / `epoch_authenticator`).
4. **Git-compatible structural metadata & hook boundaries (intentionally native Git):** File paths, directory tree, pushed branch names, commit DAG (`parents`/`tree`), and Git `author`/`committer`/`timestamp` headers stay plaintext so standard Git hosting and plumbing work unmodified. Only regular files are permitted (symlinks, submodules, and annotated tags are intentionally rejected). Because `mlsgit` wraps native Git rather than building a custom VCS, file encryption is enforced in the clean filter + `gpg.program` + `pre-push`/`git-remote-mlsgit`, and commit-message encryption is enforced in `gpg.program` + `pre-push` (blocking `git commit --no-verify` plaintext leaks; passing both `--no-verify --no-gpg-sign` still requires `pre-push` / `git-remote-mlsgit` or `mlsgit audit` to block).
5. **Pre-init history on migrated repos:** Running `mlsgit init` on an existing repo encrypts the current tree and all subsequent commits; pre-init commits remain plaintext (use `mlsgit audit --history` to verify clean history or start fresh).

**Repository format 5 is incompatible with formats 1–4.** Start a new group; keep old binaries, device state and repositories for old history. Do not change the version field by hand.

**[Roster](docs/publication.md#roster):** Each epoch signs one membership batch, the resulting authenticated root and the active count. Git retains the edits; the disposable index shares unchanged paths between epochs.

**[Publication](docs/publication.md):** One signed log orders every code branch, lightweight tag and MLS change. Push one destination at a time with `git-remote-mlsgit` on PATH. The host must support atomic pushes and both `refs/mlsgit/{epoch,publications}`. A signed publication proves member authorization, not review or global freshness.

**Local safety:** Retry an interrupted `mlsgit init` in the same checkout. It encrypts staged content, not unstaged edits. Re-enrollment keeps the removed identity and historical keys while the replacement is pending. Keep the entire device directory and its credential-store records.

**File sizes:** New encrypted content blobs must be smaller than 100 MiB. Every new file version, including a delta, holds at most 64 MiB minus four bytes, so it can always be rewritten in full. Oversized delta chains compact automatically. This is not a guarantee that a particular host will accept a push.

**Verification:** Fetch checks signed history, trees and ciphertext structure. It does **not** certify that every file decrypts. File reads authenticate before returning plaintext; an unreadable version need not block unrelated edits. Use `mlsgit verify HEAD` for the current tree and `mlsgit audit main` for independent replay including deleted branches. The [local index](docs/publication.md#verified-prefix) is disposable, not a backup.

**Recovery:** Do not rely on a single device or a clone of `main`. Enroll an independent reserve device and back up both custom refs with all reachable objects, including deleted branches. Test the restore. A stale copy of your writing device cannot replay its own later MLS advances. For file recovery without membership, [export an independent key archive](recovery/README.md) after each epoch change. [Recovery limits and client responsibilities](docs/design.md#recovery-boundary).

See [docs/design.md](docs/design.md) for the specification, threat model, and formal proofs.

## Install

Requires Rust **1.91+** and Git.

```bash
cargo install --path cli --locked
cargo install --path recovery --locked  # standalone offline reader
```

### Desktop Client

For encrypted Pull Request reviews, inline diffs, Touch ID / biometric RAM key caching (`~/.mlsgit/agent.sock`), and team management on macOS & Linux, download **`mlsgit-client`** from [GitHub Releases](https://github.com/germtb/mlsgit-client/releases).

- `mlsgit` (CLI & protocol) is open source.
- `mlsgit-client` (desktop GUI) is licensed under the [PolyForm Noncommercial License 1.0.0](https://polyformproject.org/licenses/noncommercial/1.0.0/) — free for personal and non-commercial use; commercial use requires a separate commercial license.

## Usage

```bash
# Initialize an encrypted repo (add `origin` first so `mlsgit::<url>` and epoch auto-fetch wire up automatically;
# if adding an empty origin later, use git remote add origin mlsgit::<url>)
git init -b main myproject && cd myproject
git remote add origin https://github.com/you/myproject.git
mlsgit init --name alice
git add . && git commit -m "init mlsgit"

# Standard git commands work transparently
echo "secret" > notes.txt
git add notes.txt && git commit -m "add notes"
mlsgit log --oneline
git push -u origin main
```

Adding a collaborator (or a second device):

```bash
# Bob clones and publishes a KeyPackage on welcome/<member-id>
git clone <url> && cd repo
mlsgit join --name bob
git push -u origin welcome/<member-id>

# Alice verifies Bob's KeyPackage fingerprint out-of-band and welcomes him
mlsgit ls
mlsgit welcome <member-id> --expect-fp <bob-kp-fp>

# Bob completes join, verifies Alice's signing fingerprint, and decrypts history
mlsgit join --expect-member-fp <alice-fp>
```

To welcome several devices in one epoch, supply the fingerprints in **the same order as the IDs**:

```bash
mlsgit welcome "$BOB" "$CAROL" --expect-fp "$BOB_FP" --expect-fp "$CAROL_FP"
```

Supply all fingerprints or omit all for TOFU. Each recipient runs `mlsgit join` independently. One invalid request rejects the entire batch. There is no automatic batching.

Rotation, removal, verification, and signed envelopes:

```bash
# Revoke host access first. Remove all enrolled devices, then sync writers.
mlsgit remove "$LAPTOP" "$PHONE"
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
| `mlsgit join [--expect-member-fp <fp>]` | Complete join from `refs/mlsgit/epoch` (phase 2), or re-attach a fresh clone on the same machine |
| `mlsgit status [--json]` | Show local membership, epoch, keychain status, and next steps |
| `mlsgit box [--context <domain>] [--prev <hash>]` | Pad (`>=256B`), encrypt, and Ed25519-sign stdin bytes into an authenticated envelope |
| `mlsgit unbox [--context <domain>] [--allow-removed] [--json]` | Verify sender against MLS roster and decrypt a stateless Layer-4 `box` envelope |
| `mlsgit welcome <member-id>... [--expect-fp <fp>]...` | Publish one Commit and one shared Welcome on `refs/mlsgit/epoch` |
| `mlsgit remove <member-id>...` | Remove all listed devices atomically in one epoch |
| `mlsgit update` | Rotate own MLS HPKE leaf key and Ed25519 signing keypair (full PCS) |
| `mlsgit ls [--json]` | List active MLS members and pending join requests with fingerprints |
| `mlsgit sync` | Fetch, verify fast-forward `refs/mlsgit/epoch` chain + the checked-out branch, pull, verify, decrypt |
| `mlsgit log [git-log-args...]` | Display commit history with encrypted commit messages decrypted & seal-checked |
| `mlsgit rebase [git-rebase-args...]` | Rebase wrapper with decrypted commit subjects during interactive rebase |
| `mlsgit verify [rev] [--json]` | Verify commit `gpgsig` Merkle seal, ciphertext, publication history, and Ed25519 signature |
| `mlsgit audit [--history] [--expect-group-id <b64>] [--expect-genesis <oid>] [range]` | Stateless CI/server audit (no keys needed; verifies `refs/mlsgit/epoch`, Ed25519 `CommitSeal`s, signed publication history & Merkle roots) |
| `git-remote-mlsgit` | Git remote helper for `mlsgit::<url>` remotes (verify-before-decrypt fetch/pull & unconditional push airlock) |

## Verification

[Guarantees](docs/guarantees.md) · [Implementation assumption audit](docs/assumptions.md) · [External trace tests](tests/trace/README.md)

```bash
python3 tests/budget.py  # review production Rust size and core API growth
make test     # Rust unit, proptest, 5 Stateright BFS models, real Git clean-filter state matrix, real-binary chaos fuzzer, E2E & adversarial tests
make test-long # 200 worktree operations, six history-edit rounds and diverged clones vs Git
MLSGIT_DIFF_SEED=42 MLSGIT_DIFF_ROUNDS=3 cargo test -p mlsgit --test e2e -- differential::history_edits differential::diverged_clones --nocapture
make bench    # native Git vs MLSGit, local debug binaries (see tests/trace)
make bench-history FILES=1000 DEPTH=100 # optimized no-change fetch on a generated signed history
make bench-history CASE=mixed FILES=20000 DEPTH=1000 REPEAT=3 # layout churn and merges (slow)
make bench-merkle # compressed trie replacements, insertions and deletions
make bench-costs # instrumented commands in a disposable build; ARGS=epochs or ARGS=commits for offline fetch
make bench-mls-batch # stock OpenMLS, 100 adds/removals, no repository protocol change
make bench-mls # isolated OpenMLS CPU, storage codec bytes and persistence at 10/100/1,000 members (Unix)
make bench-epochs # two members, one edit at increasing MLS epoch depths
make trace    # signed-history replay, plaintext/restore oracle, compaction and cost checks
make trace-recovery # combined faults + independent crypto reader (test-only Python dependency; see tests/trace)
make trace-stress # slow: four-writer races, membership churn and long offline catch-up
make trace-disk # macOS: real ENOSPC and SIGKILL during competing publications
make trace-mutations # slow: build broken variants in a disposable workspace
make recovery-test # restore without the original device, server or MLS state
make faults   # Unix debug binaries: filesystem failures, restarts and crash-prefix model
make faults-full # slow: fresh rotation and lifecycle fixtures per trace point and fault
make tamarin  # symbolic protocol proofs, including offboarding and negative controls
make lean     # hax -> Lean 4 extraction + zero-sorry proofs on 45 extracted Rust entry points in mlsgit-tcb (does not cover core/ Git I/O glue)
```
