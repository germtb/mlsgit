# `mlsgit` → `mlsgit-client` Handoff (Layer 5 PR Reviews & Client Integration)

Current `mlsgit` (`main` @ `2df1da4+`) is structured into **4 stateless/decoupled protocol layers** plus **Layer 5 (clients/CLI)**. All collaboration/review UX lives in Layer 5 (`mlsgit-client`).

---

## 1. Breaking Changes to Know First

- **Post-quantum hybrid MLS ciphersuite (`0x004D`):** Switched from `0x0001` (X25519) to **`MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519` (`0x004D` = X-Wing `ML-KEM-768 + X25519`)**. Existing `0x0001` test repos must be re-initialized.
- **`refs/mlsgit/collab/*` removed from protocol:** `pre-push` and `git-remote-mlsgit` now reject every ref under `refs/mlsgit/*` except `refs/mlsgit/epoch`. Do **not** push orphan `refs/mlsgit/collab/*` refs.
- **Removed CLI commands:** `mlsgit backup`, `mlsgit restore`, and `mlsgit plaintext` are gone. Multi-device / recovery UX belongs in `mlsgit-client` (secondary device or dedicated recovery leaf).
- **SQLite & cache:** `mls.sqlite` is strictly `MLSE2` (AES-256-GCM-SIV). `.git/mlsgit/cache/` (`MLSC1`) was deleted — `filter.rs` is completely stateless.
- **Per-checkout rollback pins:** Stored in `<git_dir>/mlsgit/verified_main` (safe for multiple clones/worktrees on one machine).
- **Hardened remote helper:** Prefer `mlsgit::<url>` (`git-remote-mlsgit`) for verify-before-decrypt fetch & non-bypassable push airlock.

---

## 2. Layer-4 Stateless Crypto API (`mlsgit box` / `mlsgit unbox`)

`mlsgit` exposes **one stateless encrypt/decrypt primitive** backed by Layer 2's backward key ladder (`epoch_secret[0..E]` + historical Ed25519 rosters):

### Encrypt (`mlsgit box`)
```bash
printf '%s' "$JSON_EVENT" | mlsgit box --context pr-comment-v1 [--prev <sha256-hex-of-prev-envelope>]
```
- Uses current `epoch_secret[E]` (auto-syncs `refs/mlsgit/epoch` if needed).
- Sender-separated key (`HKDF(epoch_secret[E], context, gid, sender_id, E)`), `>= 256B` power-of-two bucket padding, Ed25519 signature by sender's live MLS leaf key.
- Outputs a single-line JSON `BoxEnvelope`:
  `{ "v": 1, "group_id": "<b64>", "epoch": 3, "context": "pr-comment-v1", "sender_id": "<32-hex>", "pad": true, "prev": "<opt>", "nonce": "<b64>", "ct": "<b64>", "sig": "<b64>" }`
- Fails closed if `mls.sqlite.bak` exists (unresolved offline epoch push) — prompt user to run `mlsgit sync`.

### Decrypt & Verify (`mlsgit unbox`)
```bash
printf '%s' "$ENVELOPE" | mlsgit unbox --context pr-comment-v1 [--allow-removed] --json
```
- `--context <ctx>`: **always pass** to prevent cross-domain replay (e.g. `pr-comment-v1` vs `pr-approval-v1` vs `issue-v1`).
- `--allow-removed`:
  - Without `--allow-removed`: accepts **only** active members' **current live** Ed25519 key (rejects removed members and keys rotated via `mlsgit update`).
  - With `--allow-removed`: accepts historical envelopes signed by a member's authenticated historical roster key at `env.epoch` (returns `sender_active: false`).
  - **Recommended client policy:** use `--allow-removed` when rendering historical PR threads, display a badge when `sender_active == false`, and **require `sender_active == true`** for live state transitions like PR approval / merge readiness.
- `--json` output fields:
  ```json
  {
    "sender_id": "2f88099e...",
    "sender_name": "alice",
    "sender_active": true,
    "epoch": 3,
    "context": "pr-comment-v1",
    "prev": null,
    "plaintext_b64": "...",
    "plaintext": "..."
  }
  ```

---

## 3. Recommended Layer-5 PR Review Storage Patterns

Pick whichever fits `mlsgit-client`'s UX (both require **zero** protocol changes in `mlsgit`):

### Pattern A — Encrypted GitHub PR Comments (simplest, instant GitHub integration)
- Wrap each comment / review event JSON in `mlsgit box --context pr-review-v1` (optionally setting `--prev <sha256(prev_envelope)>` per PR thread to detect host reordering/truncation!).
- Post the envelope inside a standard GitHub PR comment (e.g., fenced with `mlsgit:box:` prefix).
- On read, scan GitHub PR comments, call `mlsgit unbox --context pr-review-v1 --allow-removed --json`, verify client-side `prev` chain & `pr_number`/`commit_sha` binding inside the JSON payload, and project into the client's local DB/UI.
- **Pros:** Zero Git push/CAS contention, native GitHub notifications, works immediately with existing GitHub PRs.

### Pattern B — Git-Native Encrypted Review Branch (GitHub-independent, replayable event log)
- Maintain a normal Git branch (e.g. `mlsgit-reviews`) initialized with `.mlsgit/config.toml` + `.gitattributes`.
- Store one immutable file per event (e.g. `prs/<pr-id>/<timestamp>-<sender_id>-<rand>.json`) so concurrent reviewers never merge-conflict.
- Commit and push normally: Layer 3 automatically encrypts (`>= 256B` padded SGitChar), seals (`CommitSeal` + `MerkleDAG`), checkpoints, and verifies before decrypting via `git-remote-mlsgit`.
- Replay all files under `prs/<pr-id>/` into `mlsgit-client`'s local SQLite/state store.
- **Pros:** 100% host-agnostic, zero GitHub API dependency, full `CommitSeal` + branch-checkpoint anti-backdating for free.

*(Tip: Regardless of pattern, include `{ "pr": ..., "head_sha": ..., "file": ..., "line": ..., "type": "comment|approve|request_changes", "body": ... }` inside the encrypted payload so the host cannot move an approval onto a different PR or commit SHA!)*

---

## 4. Key Agent Socket (`~/.mlsgit/agent.sock`) & Onboarding UX

- **Protocol (`0600` Unix socket at `${MLSGIT_HOME:-~/.mlsgit}/agent.sock`):**
  - `GET <account>\n` → `OK <64-hex>\n` | `LOCKED\n` | `NOTFOUND\n`
  - `PUT <account> <64-hex>\n` → `OK\n` | `LOCKED\n` | `ERR <msg>\n`
  - Whenever `agent.sock` exists, `mlsgit` **fails closed** on `LOCKED`, `NOTFOUND`, or socket errors (never popping legacy macOS Keychain dialogs).
  - Release binaries compile out `MLSGIT_TEST_KEY_HEX` and `MLSGIT_MOCK_KEYCHAIN_DIR`.
- **Onboarding & OOB fingerprints:**
  - `mlsgit review --json` returns pending members + `fingerprint` (`kp_fp`); pass `--expect-fp <kp_fp>` to `mlsgit welcome <id> --expect-fp <kp_fp>`.
  - `mlsgit status --json` / `mlsgit ls --json` expose member fingerprints; pass `--expect-member-fp <welcomer_fp>` to `mlsgit join --expect-member-fp <fp>` on Phase 2.
  - `mlsgit verify --json` returns `{ ok, rev, author_id, author_name, epoch, files, merkle_root }`.
