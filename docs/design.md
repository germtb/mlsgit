# MLSGit Design

End-to-end encrypted Git combining **`SGitChar`** ([IACR 2025/1208](https://eprint.iacr.org/2025/1208)) with **MLS (RFC 9420)** via `openmls`.

## 1. Core Contributions

1. **Dynamic group key lifecycle (`sgit` §6 open problem):** Replaces `sgit`'s static owner-managed ACL (`f_acs`) with RFC 9420 MLS — dynamic member add/remove, forward secrecy after removal, and post-compromise security (PCS) via leaf key updates.
2. **Zero external infrastructure (Git as Delivery Service):** MLS `KeyPackage`s, `Welcome`s, and `Commit`s travel as ordinary files/branches over standard `git push`/`git pull`.
3. **Silent & agent-proof Git integration:** Standard `git` commands (`add`, `commit`, `commit --no-verify`, `diff`, `pull`, `merge`, `rebase`, `cherry-pick`, `push`) work natively while `gpg.program` and `pre-push` airlocks prevent plaintext leaks.

**Crate split:**
- **`tcb/` (`mlsgit-tcb`, 959 lines):** Pure, zero-I/O Trusted Computing Base (HKDF/AEAD framing, `SGitChar` exact delta codec, `EpochKeyArchive` with per-epoch rosters, SHA-256 `MerkleDAG`, strict `CommitSeal` parser). Zero Git, filesystem, SQLite, or OS Keychain dependencies.
- **`core/` (`mlsgit-core`):** OpenMLS + `libcrux` SQLite adapter, Git filter/merge/hook plumbing, OS Keychain + optional `~/.mlsgit/agent.sock` lookup, and ops (`group`, `integrity`, `session`, `hooks`). Biometrics and vault UX are decoupled into external clients.
- **`cli/` (`mlsgit`):** Thin Clap CLI entrypoint (with `--json` on read commands and `box`/`unbox` envelopes for out-of-band client payloads).

### System Architecture

```text
  CLIENT (optional: desktop / mobile / IDE)           CLI / PROTOCOL (mlsgit)
  ┌────────────────────────────────────────┐          ┌────────────────────────────────────────┐
  │ Biometrics / Passkey / OS Vault        │          │  git add / commit / pull / push        │
  │   └─► RAM key cache (TTL, zeroized     │          │  mlsgit box / unbox / verify / sync    │
  │       on Lock / Quit)                  │          │                                        │
  │   └─► 0600 UNIX socket ────────────────┼── GET ──►│  1. Resolve 32B storage_key for SQLite │
  │       ~/.mlsgit/agent.sock             │◄─ OK / ──│     ├─► query ~/.mlsgit/agent.sock     │
  │                                        │   LOCKED │     │     OK <hex> ──► use RAM key     │
  │ Review / Collaboration UI              │          │     │     LOCKED   ──► fail closed!    │
  │   └─► encrypted events on              │          │     │     absent/NOTFOUND ──► fallback │
  │       refs/mlsgit/* (`box` / `unbox`)  │          │     └─► OS Keychain (standalone CLI)   │
  └────────────────────────────────────────┘          │                                        │
                                                      │  2. Decrypt ~/.mlsgit/groups/<gid>/    │
                                                      │     mls.sqlite (AES-GCM-SIV rows)      │
                                                      └───────────────────┬────────────────────┘
                                                                          │
                                                      epoch_secret[E] = export_secret("mlsgit-epoch-secret")
                                                                          │
                                                                          ▼
                                                      ┌────────────────────────────────────────┐
                                                      │ CRYPTO TCB (mlsgit-tcb, 959 LOC, Lean) │
                                                      │  ├─ SGitChar deltas (HKDF file_key)    │
                                                      │  ├─ EpochKeyArchive (secrets+rosters)  │
                                                      │  ├─ CommitSeal + MerkleDAG (gpgsig)    │
                                                      │  └─ box/unbox envelopes (HKDF box_key) │
                                                      └───────────────────┬────────────────────┘
                                                                          │
                                                                          ▼
                                                      ┌────────────────────────────────────────┐
                                                      │ UNTRUSTED GIT HOST (GitHub / GitLab)   │
                                                      │  ├─ main: encrypted files, .mlsgit/*,  │
                                                      │  │        opt-in `plaintext = [...]`   │
                                                      │  ├─ welcome/<id>: KP + HPKE Welcome    │
                                                      │  └─ refs/mlsgit/*: signed box JSONL    │
                                                      └────────────────────────────────────────┘
```

---

## 2. Threat Model & Boundaries

**Adversary:** Controls the Git server (read, inject, delete, reorder objects and refs) and may compromise or be a revoked member.

**Security guarantees:**
- **Confidentiality:** IND-CPA file encryption; `SGitChar` append-only encrypted deltas hide edit positions and operations.
- **Repository unforgeability & integrity:** Only current authenticated MLS group members can produce valid signed commits or `box` envelopes; file deletion, modification, path swapping, or history rewriting is detected.
- **Forward secrecy (post-removal):** Removed members cannot derive future epoch secrets or decrypt new epochs.
- **Post-compromise security (PCS):** Members rotate leaf keys via `mlsgit update` (MLS `SelfUpdate`).

**Explicit boundaries:**
- **First-join MITM / rogue-Welcome:** Mitigated via mutual out-of-band fingerprint verification: `mlsgit welcome <id> --expect-fp <kp-fp>` prevents `review`→`welcome` KeyPackage substitution, and `mlsgit join --expect-member-fp <welcomer-fp>` checks `staged.welcome_sender()` (the actual `GroupInfo` signer, blocking RFC 9420 §7.2 KeyPackage replay).
- **Equivocation (split-view) & branch protection:** A malicious server can serve divergent linear histories until members compare commit hashes or epoch authenticators; local `max_verified_epoch` detects rollbacks on `main`, and pre-sync `mls.sqlite` snapshots prevent an invalid/tampered remote commit from bricking local state. Linear MLS commits currently live on `main` (incompatible with strict no-direct-push branch protection until moved to a dedicated ref).
- **Governance:** RFC 9420 membership is flat/egalitarian (no admin/writer/reader roles or quorum approvals yet).
- **PCS & Recovery scope:** `mlsgit update` rotates HPKE leaf encryption keys (not the Ed25519 signing key — use `mlsgit remove` to revoke a compromised signer). An active Cold Recovery leaf (`mlsgit backup`) has a static HPKE key until revoked via `mlsgit remove <recovery-id>`, so store recovery keys separately from the live device when containment matters.
- **History access & forward secrecy:** New members receive past epoch secrets via `epoch_keys.enc` to read Git history (so leaking a future epoch secret exposes historical epochs, while post-removal confidentiality holds for future epochs against removed members).
- **Metadata:** File paths, directory structure, commit messages, branch names, author identities, timestamps, and approximate sizes remain visible to the Git host (`mlsgit box` uses >=256B power-of-two bucket padding; `SGitChar` file deltas are unpadded).
- **Fresh unjoined clones:** Plaintext airlocks activate once `mlsgit init`, `join`, `attach`, or `restore` configures `.git/config` and hooks in a checkout.

---

## 3. Cryptographic Stack

Unmodified upstream primitives only:

- **MLS:** `openmls` + `openmls_libcrux_crypto` (HACL*/F* verified primitives) + `openmls_basic_credential` + `openmls_sqlite_storage`
- **Ciphersuite:** `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` (`0x0001`)
- **Symmetric AEAD:** AES-256-GCM (`aes-gcm`)
- **KDF / Hashing:** HKDF-SHA-256 (`hkdf`, `sha2`)
- **Signatures:** Member's MLS Ed25519 signing key (verified strictly against the authenticated MLS roster)
- **Exact text diffing:** `similar` (deterministic coalesced char-level edit scripts with strict bounds + 64 MiB cap)

---

## 4. Identity & Group Addressing

- **`group_id`:** 16 random bytes generated once at `init`, base64-encoded in `.mlsgit/config.toml` and used as the MLS `GroupId`.
- **`member_id`:** 16 random bytes (32 hex chars) generated once at `init`/`join`.
- **MLS `BasicCredential`:** Canonical JSON `{"member_id":"...","name":"..."}`. All roster lookups match on `member_id` (or `signature_key`), never display `name`.
- **Fingerprint:** `SHA-256(bytes)[..16]` grouped hex for KeyPackages and Ed25519 signing keys.

---

## 5. Repository Layout

Private keys and MLS `GroupState` are **never** committed to Git.

### Tracked in Git (`.mlsgit/`)

```text
.mlsgit/
  .gitattributes            # "* -filter !diff !merge"
  README.md                 # plaintext onboarding instructions for unjoined clones
  config.toml               # version, group_id, cipher_suite, compaction_threshold
  epoch_keys.enc            # encrypted archive of epoch secrets {0..E}
  commits/
    00000001.mls            # MLS Commit (TLS bytes) transitioning epoch 0 -> 1
  recovery/
    <recovery_id>.enc       # optional AES-256-GCM Cold Recovery MLS device blob (MLSGK)
  pending/                  # transient, lives on welcome/<member_id> branch only
    <member_id>.kp          # TLS-encoded MLS KeyPackage
  welcome/                  # transient, lives on welcome/<member_id> branch only
    <member_id>.mls         # TLS-encoded MLS Welcome (HPKE-encrypted to joiner)
```

Root `.gitattributes` sets `* -text filter=mlsgit diff=mlsgit merge=mlsgit` (and repo-local `core.autocrlf = false`) so Windows Git never mangles `\n` delta separators.

### Local Only (never tracked)

```text
~/.mlsgit/groups/<group_id_hex>/   (override with MLSGIT_HOME)
  mls.sqlite                # openmls_sqlite_storage DB — every row AES-256-GCM-SIV encrypted at rest
  identity.toml             # member_id, name, group_id, public_key, keychain_account, evicted_at_epoch, max_verified_epoch
  sync.lock                 # exclusive lock for concurrent filter auto-sync

<git_common_dir>/mlsgit/    (per-checkout)
  gpg-sign.sh / .cmd        # repo-local gpg.program wrapper -> `mlsgit filter gpg`
  cache/                    # local (plaintext, ciphertext) cache for delta computation
```

- **At-rest encryption (`core/src/keychain.rs`):** `EncryptedJsonCodec` encrypts every SQLite key and value as `MLSE1 || nonce(12B) || AES-256-GCM(storage_key, nonce, json, AAD="mlsgit-sqlite-v1")` using a deterministic HKDF-derived SIV nonce. `mlsgit` checks an optional `0600` client key agent at `${MLSGIT_HOME:-~/.mlsgit}/agent.sock` (`GET <account>\n` → `OK <hex>` / `LOCKED` fail-closed / `NOTFOUND` fallback) before falling back to the OS Keychain (`keyring` v4).
- **Opt-in plaintext allowlist (`.mlsgit/config.toml`):** `plaintext = [".github/workflows/*.yml"]` lets specific files remain plaintext for CI/forges while still hashing them (`LeafKind::Meta`) into every commit's signed `MerkleDAG` root and rejecting catch-all wildcards (`*`, `**`, root `*.ext`).
- **Historical rosters (`EpochKeyArchive`):** `.mlsgit/epoch_keys.enc` stores both past epoch secrets and per-epoch authenticated MLS rosters so `unbox` and historical `verify` work after member removal while tip/unmerged commits still require the live roster.
- **Multi-device:** Each active laptop/phone joins as its own MLS leaf (`mlsgit join` / `welcome`), enabling independent revocation (`mlsgit remove <device-id>`).
- **Disaster recovery (`mlsgit backup` / `mlsgit restore`):** Enrolls a revocable passive Cold Recovery MLS device (`<name>-recovery`, durable across all future self-authored commits), commits its AES-256-GCM ciphertext (`MLSGK`) to `.mlsgit/recovery/<id>.enc` (covered by the `MerkleDAG` seal and validated by `mlsgit audit`), and stores only its 32-byte recovery key in the OS Keychain (`recovery-<gid_hex>`, or printed via `--show-key` for 1Password / Apple Passwords).

---

## 6. Key Derivation, `SGitChar` Data Plane, & `box`/`unbox`

### Key Schedule

1. **Epoch secret** (32 bytes, per MLS epoch `E`):
   `epoch_secret[E] = MlsGroup::export_secret("mlsgit-epoch-secret", &[], 32)`
2. **Per-file key:** `HKDF-SHA256(ikm=epoch_secret[E], salt=file_path, info="mlsgit-file-key" || lp(group_id) || E_be64)`
3. **Epoch archive key:** `HKDF-SHA256(ikm=epoch_secret[E], salt=group_id, info="mlsgit-epoch-archive" || E_be64)`
4. **Standalone `box` key:** `HKDF-SHA256(ikm=epoch_secret[E], salt=context, info="mlsgit-box-key-v1" || lp(group_id) || E_be64)`

### Ciphertext Chain Format (`SGitChar`)

Blocks are URL-safe base64 JSON separated by `\n---MLSGIT-DELTA---\n`:

```json
{ "v": 1, "kind": "base|delta|binary", "path": "src/main.rs", "epoch": 3, "seq": 0, "iv": "...", "ct": "..." }
```

- **AEAD AAD:** `"mlsgit-block\0" || v || kind || lp(group_id) || lp(file_path) || epoch_be64 || seq_be64`.
- **UTF-8 text files:** base block + appended exact char-level `EditOp` deltas (`similar`), compacted after `compaction_threshold` deltas; hard 64 MiB output cap.
- **Binary files (non-UTF-8):** encrypted whole as `kind = "binary", seq = 0`.
- **Standalone signed+encrypted envelopes (`mlsgit box` / `unbox`):** Encrypt-then-Sign JSON `{ v, group_id, epoch, context, sender_id, nonce, ct, sig }` using `derive_box_key` + Ed25519 over `mlsgit-box-sig-v1 || lp(aad) || lp(nonce) || lp(ct)`, verified against the MLS roster before decrypting.

---

## 7. Integrity, Unforgeability, & Plaintext Airlocks

Mirrors `sgit`'s `MerkleDAG(f_ct, f_acs)` embedded in every commit's `gpgsig` header via `commit.gpgsign = true` + `gpg.program`:

- **Content leaves:** `SHA-256(0x00 || "file\0" || lp(path) || SHA-256(ciphertext_blob))`
- **Metadata leaves** (`.mlsgit/config.toml`, `.mlsgit/epoch_keys.enc`, `.mlsgit/commits/*.mls`, `.mlsgit/recovery/*.enc`, `.gitattributes`): `SHA-256(0x00 || "meta\0" || lp(path) || SHA-256(blob))`
- **Internal nodes:** `SHA-256(0x01 || left || right)` (odd node duplicated).
- **Commit-time airlock (`mlsgit filter gpg`):** Blocks plaintext, symlinks/submodules, and private files even on `git commit --no-verify`, `merge`, `rebase`, `cherry-pick`, and `amend`.
- **Push-time airlock (`pre-push`) & stateless CI (`mlsgit audit [--history]`):** Rejects unsealed commits, invalid ciphertext, symlinks, and invalid `.mlsgit/recovery/` blobs without needing private keys.

---

## 8. Protocol Flows & Concurrency

- **Linear MLS epochs on `main`:** `welcome`, `remove [--reencrypt]`, `update`, and `backup` share `advance_epoch` (snapshots `mls.sqlite` + `HEAD`, commits, CAS-pushes `main`, rolls back atomically on non-fast-forward conflict).
- **Silent `git pull`:** Filter context acquires `sync.lock` and applies sequential MLS commits from disk, `origin/<main>`, or `FETCH_HEAD` before decrypting. Evicted members persist `evicted_at_epoch` and fail closed.
- **Encrypted 3-way merges:** `merge.mlsgit.driver` decrypts `base`/`ours`/`theirs`, runs `git merge-file`, and re-encrypts the result (including encrypted conflict markers).
- **Onboarding (`welcome/<member_id>`):** Joiner pushes `.mlsgit/pending/<id>.kp` (`--no-gpg-sign`); member runs `welcome <id>` (pushes Commit on `main`, then HPKE Welcome on `welcome/<id>`); joiner runs `mlsgit join --expect-member-fp <fp>`, deletes `welcome/<id>`, installs config/hooks, decrypts working tree, and verifies `HEAD`.

---

## 9. Formal Verification & Assurance Stack

Three orthogonal layers enforced in `.github/workflows/verify.yml` (Ubuntu, macOS, Windows), with explicit model boundaries:

1. **Formally verified primitives (`openmls_libcrux_crypto`):** HACL*/F*-extracted Curve25519, Ed25519, SHA-256, HKDF, and AES-GCM inside OpenMLS, plus RFC 8452 `aes-gcm-siv` for local `mls.sqlite` storage.
2. **Protocol security — Tamarin Prover (`formal/mlsgit.spthy` 10/10 + `formal/mlsgit_box.spthy` 5/5 = 15/15 verified):** Models abstracted linear epoch chains (honest CAS, single founder, abstracted TreeKEM), locked-disk theft safety without OS Keychain, post-removal confidentiality for future epochs, PCS, commit/delta unforgeability, `box`/`unbox` context binding, and isolated `.mlsgit/recovery/` secrecy. *(Does not model Byzantine server equivocation, insider archive rewriting, or OpenMLS internal TreeKEM wire parsing.)*
3. **TCB code safety — hax (Charon + Aeneas) → Lean 4 (`tcb/proofs/lean/`, `make lean`):** Extracts 5 core `mlsgit-tcb` functions (`parse_hex_32`, `write_len_prefixed`, `header_epoch_checked`, `is_valid_git_oid_bytes`, `apply_ops_bytes`) into Lean 4.35 with **10 zero-`sorry` unbounded theorems** proving panic-freedom, bounds safety, termination, and the 64 MiB anti-zip-bomb cap. *(Does not prove delta roundtrip functional equivalence or extract `compute_merkle_root`, `parse_git_commit`, or `EpochKeyArchive::decrypt`.)*
4. **Concurrency & adversarial testing (`cargo test --all-targets`):** Stateright exhaustive BFS models (honest-CAS epoch linearizability, `filter.process` deadlock-freedom, index-first `clean` idempotency), `proptest` suites, malicious-server & insider adversarial PoCs (`cli/tests/adversarial.rs`), edge-case matrix (`cli/tests/edge_matrix.rs`), and multi-device/recovery E2E suites (`cli/tests/e2e.rs`, `cli/tests/user_workflows.rs`).
