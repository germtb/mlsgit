# MLSGit Design

End-to-end encrypted Git combining **`SGitChar`** ([IACR 2025/1208](https://eprint.iacr.org/2025/1208)) with **MLS (RFC 9420)** via `openmls`.

## 1. Core Contributions

1. **Dynamic group key lifecycle (`sgit` §6 open problem):** Replaces `sgit`'s static owner-managed ACL (`f_acs`) with RFC 9420 MLS — dynamic member add/remove, forward secrecy after removal, and post-compromise security (PCS) via leaf key updates.
2. **Zero external infrastructure (Git as Delivery Service):** MLS `KeyPackage`s, `Welcome`s, and `Commit`s travel as ordinary files/branches over standard `git push`/`git pull`.
3. **Silent & agent-proof Git integration:** Standard `git` commands (`add`, `commit`, `commit --no-verify`, `diff`, `pull`, `merge`, `rebase`, `cherry-pick`, `push`) work natively while `gpg.program` and `pre-push` airlocks prevent plaintext leaks.

**Three-layer decoupled architecture:**
1. **Layer 1 — Group Key Agreement (`openmls` over dumb queue `refs/mlsgit/epoch`):** All MLS state stays locally in `~/.mlsgit/groups/<gid>/mls.sqlite` (encrypted at rest with RFC 8452 `aes-gcm-siv`, like WhatsApp's local DB). Exports `(E, epoch_secret[E], live_roster)`.
2. **Layer 2 — History Ladder (`prev_key.enc` + signed `epoch_meta.json` on `refs/mlsgit/epoch`):** Independent of MLS internals — linearly chains `prev_epoch_authenticator`, pins `genesis_oid` (`C_0`) in `.mlsgit/config.toml`, signs `main_checkpoint` + `collab_checkpoints`, and wraps `epoch_secret[E-1]` under `epoch_secret[E]`. Exports `(secrets[0..E], verified_rosters[0..E])`.
3. **Layer 3 — SGitChar Data Plane (`mlsgit-tcb`, 1,124 LOC, Lean 4 verified):** Pure zero-I/O TCB (`HKDF`/`AEAD` framing, `SGitChar` hash-chained exact deltas, SHA-256 `MerkleDAG` with file modes, non-malleable `CommitSeal` v2, padded `box`/`unbox` envelopes) — completely ignorant of MLS.

**Crate split:**
- **`tcb/` (`mlsgit-tcb`, 1,124 LOC):** Pure, zero-I/O Trusted Computing Base. Zero Git, filesystem, SQLite, or OS Keychain dependencies.
- **`core/` (`mlsgit-core`):** OpenMLS + `libcrux` SQLite adapter, pure Git plumbing for `refs/mlsgit/epoch`, Git filter/merge/hook plumbing (`$GIT_DIR/info/attributes`), OS Keychain + optional `~/.mlsgit/agent.sock` lookup, and ops (`group`, `integrity`, `session`, `hooks`). Biometrics and vault UX are decoupled into external clients.
- **`cli/` (`mlsgit`, 320 LOC):** Thin Clap CLI entrypoint (`--json`, `box`/`unbox`, `mlsgit log`, `mlsgit rebase`, `mlsgit plaintext`, stateless Ed25519 `mlsgit audit`).

### System Architecture

```text
  CLIENT (optional: desktop / mobile / IDE)           CLI / PROTOCOL (mlsgit)
  ┌────────────────────────────────────────┐          ┌────────────────────────────────────────┐
  │ Biometrics / Passkey / OS Vault        │          │  git add / commit / pull / push        │
  │   └─► RAM key cache (TTL, zeroized     │          │  mlsgit box / unbox / verify / log     │
  │       on Lock / Quit)                  │          │                                        │
  │   └─► 0600 UNIX socket ────────────────┼── GET ──►│  1. Resolve 32B storage_key for SQLite │
  │       ~/.mlsgit/agent.sock             │◄─ OK / ──│     ├─► query ~/.mlsgit/agent.sock     │
  │                                        │   LOCKED │     │     OK <hex> ──► use RAM key     │
  │ Review / Collaboration UI              │          │     │     LOCKED   ──► fail closed!    │
  │   └─► encrypted events on              │          │     │     absent/NOTFOUND ──► fallback │
  │       refs/mlsgit/collab/*             │          │     └─► OS Keychain (standalone CLI)   │
  └────────────────────────────────────────┘          │                                        │
                                                      │  2. Decrypt ~/.mlsgit/groups/<gid>/    │
                                                      │     mls.sqlite (AES-256-GCM-SIV rows)  │
                                                      └───────────────────┬────────────────────┘
                                                                          │
                                                      Layer 1+2: (secrets[0..E], rosters[0..E],
                                                                  main_checkpoint, plaintext[])
                                                                          │
                                                                          ▼
                                                      ┌────────────────────────────────────────┐
                                                      │ LAYER 3 TCB (mlsgit-tcb, 1124 LOC)     │
                                                      │  ├─ SGitChar hash-chained deltas       │
                                                      │  ├─ CommitSeal v2 + MerkleDAG (gpgsig) │
                                                      │  ├─ Encrypted commit msgs (`mlsgit:box`)│
                                                      │  └─ Padded `box`/`unbox` envelopes     │
                                                      └───────────────────┬────────────────────┘
                                                                          │
                                                                          ▼
                                                      ┌────────────────────────────────────────┐
                                                      │ UNTRUSTED GIT HOST (GitHub / GitLab)   │
                                                      │  ├─ main: pure encrypted code +        │
                                                      │  │        .mlsgit/{config.toml,README} │
                                                      │  ├─ refs/mlsgit/epoch: linear signed   │
                                                      │  │        epoch_meta, commit.mls,      │
                                                      │  │        welcome.mls, prev_key.enc,   │
                                                      │  │        recovery/<id>.enc            │
                                                      │  ├─ welcome/<id>: joiner KeyPackage    │
                                                      │  └─ refs/mlsgit/collab/*: box JSONL    │
                                                      └────────────────────────────────────────┘
```

---

## 2. Threat Model, Deliberate Design Decisions, & Non-Goals

**Adversary:** Controls the Git server (read, inject, delete, reorder objects and refs) and may compromise or be a revoked member.

### Deliberate Design Decisions & Non-Goals

These are intentional protocol choices (not accidental gaps):
- **New members can decrypt past history (intentional):** Unlike ephemeral chat (Signal/WhatsApp), Git users need commit history from epoch 0. The immutable `prev_key.enc` backward key ladder on `refs/mlsgit/epoch` intentionally preserves historical epoch secrets so new joiners can read the repo; consequently, backward secrecy of past commits against new joiners or future epoch-secret compromise is relaxed by design.
- **No cryptographic Admin / Writer / Reader roles (intentional non-goal):** Any authorized member with read access can already copy and leak plaintext code out-of-band (inherently unsolvable by cryptography), and forge-level branch protection / PR reviews already handle workflow governance. `mlsgit` is strictly an end-to-end encrypted Git transport over an untrusted public Git backend, not an organizational governance layer.

### Security Guarantees
- **Confidentiality:** IND-CPA file encryption + mandatory encrypted commit messages (`mlsgit:box:` via `commit-msg` + `gpg.program` airlock); `SGitChar` append-only hash-chained (`prev` SHA-256) encrypted deltas hide edit positions and operations.
- **Repository unforgeability & integrity:** Only authenticated MLS group members can produce valid signed commits or `box` envelopes; signed `main_checkpoint` and `collab_checkpoints` in `EpochMeta` prevent removed members from forging fast-forward commits or backdating `box` envelopes; pinned `genesis_oid` + fast-forward `refs/mlsgit/epoch` checks block insider+server history rewrites; stateless `mlsgit audit` verifies real Ed25519 signatures without private keys.
- **Post-removal confidentiality for future epochs:** Removed members cannot derive future epoch secrets or decrypt new epochs.
- **Full post-compromise security (PCS):** `mlsgit update` rotates **both** HPKE leaf encryption keys AND Ed25519 signing keys atomically (`self_update_with_new_signer`).

### Explicit Boundaries
- **First-join MITM / rogue-Welcome:** Mitigated via mutual out-of-band fingerprint verification: `mlsgit welcome <id> --expect-fp <kp-fp>` prevents `review`→`welcome` KeyPackage substitution, and `mlsgit join --expect-member-fp <welcomer-fp>` checks `staged.welcome_sender()` (the actual `GroupInfo` signer, blocking RFC 9420 §7.2 KeyPackage replay).
- **Equivocation (split-view):** A malicious server can serve divergent linear histories to partitioned members until they compare commit hashes or `epoch_authenticator`s out-of-band. Decoupling the control plane onto `refs/mlsgit/epoch` makes `main` fully compatible with strict GitHub/GitLab branch protection and eliminates code-vs-MLS push races.
- **Cold Recovery:** An active Cold Recovery leaf (`mlsgit backup`) has a static HPKE key until revoked via `mlsgit remove <recovery-id>`, so store recovery keys separately from the live device when containment matters.
- **Metadata:** File paths, directory structure, branch names, Git author headers, timestamps, and approximate sizes remain visible to the Git host (commit messages and `mlsgit box` payloads are encrypted with `>=256B` power-of-two bucket padding; `SGitChar` file deltas are unpadded).
- **Fresh unjoined clones:** Plaintext airlocks (`$GIT_DIR/info/attributes`, hooks, `gpg.program`) activate once `mlsgit init`, `join`, `attach`, or `restore` initializes a checkout.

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

### Tracked on `main` (`.mlsgit/`)

```text
.mlsgit/
  .gitattributes            # "* -filter !diff !merge"
  README.md                 # plaintext onboarding instructions for unjoined clones
  config.toml               # version, group_id, cipher_suite, compaction_threshold, genesis_oid
  pending/                  # transient, lives on welcome/<member_id> branch only
    <member_id>.kp          # TLS-encoded MLS KeyPackage
```

### Dedicated Control-Plane Ref (`refs/mlsgit/epoch`, linear orphan chain `C_0 → C_1 → … → C_E`)

```text
epoch_meta.json             # signed epoch, prev_auth, auth, roster, plaintext[], main_checkpoint, collab_checkpoints
commit.mls                  # RFC 9420 MLS Commit transitioning E-1 -> E (for E >= 1)
prev_key.enc                # AEAD(HKDF(secret[E], gid, E), secret[E-1]) backward key ladder (for E >= 1)
welcome.mls                 # atomic HPKE Welcome for new member (when epoch adds a member)
recovery/<id>.enc           # optional AES-256-GCM Cold Recovery MLS leaf state (MLSGK)
```

Local `$GIT_DIR/info/attributes` (non-overridable by tracked `.gitattributes`) locks `* -text filter=mlsgit diff=mlsgit merge=mlsgit` (and repo-local `core.autocrlf = false`) so Windows Git never mangles `\n` delta separators and attackers cannot inject plaintext exemptions via tracked `.gitattributes`.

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
2. **Protocol security — Tamarin Prover (`formal/mlsgit.spthy` 10/10 + `formal/mlsgit_box.spthy` 7/7 = 17/17 verified):** Models abstracted linear epoch chains (honest CAS, single founder, abstracted TreeKEM), locked-disk theft safety without OS Keychain, post-removal confidentiality for future epochs, PCS, commit/delta unforgeability, `box`/`unbox` context binding, isolated `.mlsgit/recovery/` secrecy, `welcome_sender` defense against public KeyPackage replay, and pinned `history_chain_hash` defense against insider archive rewriting. *(Does not model Byzantine server equivocation or OpenMLS internal TreeKEM wire parsing.)*
3. **TCB security proofs — hax (Charon + Aeneas) → Lean 4 (`tcb/proofs/lean/`, `make lean`, zero `sorry`):** Directly on **extracted production Rust code** (no hand-copied models):
   - **Extracted `aead::write_len_prefixed`:** exact byte-for-byte specification and unbounded pair injectivity (`< 2^32`) proving zero AAD/HKDF/Merkle framing collisions.
   - **Extracted `seal::merkle_leaf_preimage` & `seal::merkle_node_preimage`:** exact byte specs, Leaf (`0x00`) vs. Internal (`0x01`) domain separation, `File` (`0x01`) vs. `Meta` (`0x02`) domain separation, and full tuple injectivity.
   - **Extracted `seal::find_commit_body_split`:** overflow-free, panic-free first-`\n\n` boundary proof and **commit-body header-spoofing impossibility** for arbitrary byte slices.
   - **Extracted `delta::apply_ops_bytes`:** full nested loop invariants proving panic-freedom and the 64 MiB anti-zip-bomb cap for arbitrary-length edit scripts (plus `parse_hex_32` and `header_epoch_checked`).
4. **Concurrency & adversarial testing (`cargo test --all-targets`):** Stateright exhaustive BFS models (honest-CAS epoch linearizability, `filter.process` deadlock-freedom, index-first `clean` idempotency), `proptest` suites, malicious-server & insider adversarial PoCs (`cli/tests/adversarial.rs`), edge-case matrix (`cli/tests/edge_matrix.rs`), and multi-device/recovery E2E suites (`cli/tests/e2e.rs`, `cli/tests/user_workflows.rs`).
