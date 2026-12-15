# MLSGit Design

End-to-end encrypted Git combining **`SGitChar`** ([IACR 2025/1208](https://eprint.iacr.org/2025/1208)) with **MLS (RFC 9420)** via `openmls`.

## 1. Core Contributions

1. **Dynamic group key lifecycle (`sgit` §6 open problem):** Replaces `sgit`'s static owner-managed ACL (`f_acs`) with hybrid RFC 9420 MLS (`0x004D`: X-Wing `ML-KEM-768 + X25519` for post-quantum confidentiality + classical Ed25519 for authenticity) — dynamic member add/remove, post-removal future-epoch confidentiality, and dual-key post-compromise security (PCS) via leaf key updates.
2. **Zero external infrastructure (Git as Delivery Service):** MLS `KeyPackage`s, `Welcome`s, and `Commit`s travel as ordinary files/branches over standard `git push`/`git pull`.
3. **Silent & agent-proof Git integration:** Standard `git` commands (`add`, `commit`, `diff`, `pull`, `merge`, `rebase`, `cherry-pick`, `push`) work natively while `gpg.program`, `pre-push`, and `git-remote-mlsgit` block plaintext **file** and **commit-message** leaks (including `git commit --no-verify`; commit messages are encrypted automatically by the CLI Layer-5 `commit-msg` hook).

**Four-layer decoupled protocol (+ Layer 5 clients/CLI):**
1. **Layer 1 — Group Key Agreement (`openmls` over dumb queue `refs/mlsgit/epoch`):** All MLS state stays locally in `~/.mlsgit/groups/<gid>/mls.sqlite` (whole-DB RFC 8452 `aes-gcm-siv`, `MLSE3`). Exports `(E, epoch_secret[E], live_roster)`.
2. **Layer 2 — History Ladder (`prev_key.enc` + signed `epoch_meta.json` on `refs/mlsgit/epoch`):** Linearly chains `prev_meta_hash`, pins `genesis_oid` (`C_0`) in `.mlsgit/config.toml`, signs branch `checkpoints`, and wraps `epoch_secret[E-1]` under `epoch_secret[E]` with `secret_commitment`. Exports `(secrets[0..E], verified_rosters[0..E])`.
3. **Layer 3 — SGitChar Data Plane (`mlsgit-tcb`, Lean 4 verified):** Pure zero-I/O TCB (`HKDF`/`AEAD` framing, `>= 256B` power-of-two bucket-padded `SGitChar` hash-chained deltas, SHA-256 `MerkleDAG` with file modes, non-malleable `CommitSeal` v2) — completely ignorant of MLS and commit messages.
4. **Layer 4 — Stateless Payload Crypto (`tcb/src/box_env.rs` → `mlsgit box`/`unbox`):** One stateless encrypt/decrypt primitive (`>= 256B` bucket-padded, sender-separated AEAD + Ed25519 leaf sig + injective `box_aad`) using Layer 2's keys. Zero custom Git refs, zero logs, zero DB.
5. **Layer 5 — Clients (`mlsgit` CLI hooks/`log`/`rebase -i`, `mlsgit-client`):** Our CLI's `commit-msg` hook automatically encrypts commit messages via Layer 4 `box` and `mlsgit log`/`rebase -i` decrypt via `unbox`; external clients build PR reviews/issues/chat on top of Layer 4 `box`/`unbox` or regular encrypted Git branches.

**Crate split (compiler-enforced layering):**
- **`tcb/` (`mlsgit-tcb`, ~1,770 LOC):** Pure, zero-I/O Trusted Computing Base. Zero Git, filesystem, SQLite, or OS Keychain dependencies.
- **`core/` (`mlsgit-core`, ~6,380 non-test LOC):** Protocol engine only — OpenMLS `MLSE3` adapter (`mls.rs`), linear `refs/mlsgit/epoch` + `prev_key.enc` + `epoch_secrets.enc` (`epoch_log.rs`, zero upward dependency on Layer 3), isolated crash/partition recovery (`recovery.rs`), pure policy (`policy.rs`), Git filter/merge/airlock plumbing, unified `sign`/`verify`/`audit`, and Layer-4 `box`/`unbox`. Zero transport-proxy or interactive-CLI UX code.
- **`cli/` (`mlsgit` + `git-remote-mlsgit`, ~1,160 LOC):** Layer-5 shell strictly on top of `mlsgit-core` — Clap CLI (`main.rs`), `commit-msg` hook + `mlsgit log` / `mlsgit rebase` UX (`ux.rs`), and the `git-remote-mlsgit` verify-before-decrypt transport proxy (`remote_helper.rs`). Biometrics, desktop vault UX, and backup enrollment live in external clients (`mlsgit-client`).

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
  │ Review / Collaboration UI (Layer 5)    │          │     │     LOCKED   ──► fail closed!    │
  │   └─► uses Layer 4 `box` / `unbox`     │          │     │     absent   ──► fallback        │
  │       (or encrypted branches)          │          │     └─► OS Keychain (standalone CLI)   │
  └────────────────────────────────────────┘          │                                        │
                                                      │  2. Decrypt ~/.mlsgit/groups/<gid>/    │
                                                      │     mls.sqlite (whole-DB MLSE3 SIV) +  │
                                                      │     epoch_secrets.enc (append-only)    │
                                                      └───────────────────┬────────────────────┘
                                                                          │
                                                      Layer 1+2: (secrets[0..E], rosters[0..E],
                                                                  branch checkpoints)
                                                                          │
                                                                          ▼
                                                      ┌────────────────────────────────────────┐
                                                      │ LAYER 3+4 TCB (mlsgit-tcb, Lean 4)     │
                                                      │  ├─ Padded SGitChar SIV deltas         │
                                                      │  ├─ CommitSeal v2 + MerkleDAG (gpgsig) │
                                                      │  └─ Stateless `box`/`unbox` envelopes  │
                                                      └───────────────────┬────────────────────┘
                                                                          │
                                                                          ▼
                                                      ┌────────────────────────────────────────┐
                                                      │ UNTRUSTED GIT HOST (GitHub / GitLab)   │
                                                      │  ├─ main: pure encrypted code +        │
                                                      │  │        .mlsgit/{config.toml,README} │
                                                      │  ├─ refs/mlsgit/epoch: linear signed   │
                                                      │  │        epoch_meta, commit.mls,      │
                                                      │  │        welcome.mls, prev_key.enc    │
                                                      │  └─ welcome/<id>: joiner KeyPackage(s) │
                                                      └────────────────────────────────────────┘
```

---

## 2. Threat Model, Deliberate Design Decisions, & Non-Goals

**Adversary:** Controls the Git server (read, inject, delete, reorder objects and refs) and may compromise or be a revoked member.

### Deliberate Design Decisions & Non-Goals

These are intentional protocol choices (not accidental gaps):
- **No historical forward secrecy (intentional):** Unlike ephemeral chat (Signal/WhatsApp), Git users need full commit history from epoch 0. The immutable `prev_key.enc` backward key ladder on `refs/mlsgit/epoch` intentionally preserves historical epoch secrets so new joiners can read the repo. Consequently, leaking a current/future epoch secret exposes past epochs by design; post-removal confidentiality protects *future* epochs against removed members.
- **No cryptographic Admin / Writer / Reader roles or quorum (intentional non-goal):** Just like normal decentralized Git, all active members have equal rights (and any reader can already exfiltrate plaintext code out-of-band). If a rogue insider pushes a poisoned `prev_key.enc`, local `epoch_secrets.enc` preserves existing members' history and the very next honest `remove`/`update`/`welcome` commit **automatically self-heals** the broken rung inside `prev_key.enc` (verified against immutable `secret_commitment`s so future `mlsgit join` onboarding never bricks). If a rogue insider pushes a corrupt `commit.mls`, local `mls.sqlite` rolls back cleanly without corruption and honest members recover via decentralized Git copies (re-seeding a clean repo from any honest member's decrypted tree).
- **Zero-server post-removal epoch-freeze tradeoff (intentional non-goal):** Because the untrusted Git host serves `refs/mlsgit/epoch`, a hostile host colluding with a removed member can withhold the removal epoch from another active member until that member syncs past it (confirm the post-removal `epoch_authenticator` out-of-band if an active host-collusion freeze is in scope).
- **Pre-init commits on migrated repos (intentional):** `mlsgit init` on an existing repo encrypts the current tree and all subsequent commits; pre-init commits remain plaintext (use `mlsgit audit --history` to verify zero pre-init plaintext, or start from a fresh repo).
- **Active first-join MITM & split-view equivocation require out-of-band comparison (inherent E2EE boundary):** Like Signal/WhatsApp without a trusted PKI, `mlsgit` cannot prevent an active Git host from MITMing unverified onboarding or serving partitioned views on its own; security against active MITM relies on users comparing fingerprints out-of-band (`mlsgit welcome <id> --expect-fp <kp-fp>`, `mlsgit join --expect-member-fp <welcomer-fp>`, or comparing commit SHAs / `epoch_authenticator`s).

### Security Guarantees
- **Post-quantum confidentiality / classical authenticity:** IND-CPA `>= 256B` bucket-padded `SGitChar` hash-chained (`prev` SHA-256) file encryption (Layer 3) + Layer-4 stateless `box`/`unbox` (`>= 256B` padded, used automatically by CLI `commit-msg` hook & `mlsgit log`/`rebase -i`). Layer 1 X-Wing (`ML-KEM-768 + X25519`) + 256-bit AEAD protects the backward key ladder against harvest-now-decrypt-later (HNDL) quantum adversaries; signatures (`MLS`, `EpochMeta`, `CommitSeal`, `box`) remain classical Ed25519 (forging signatures requires an active real-time CRQC, not HNDL).
- **Repository unforgeability & integrity:** Only authenticated MLS group members can produce valid signed commits or `box` envelopes; signed branch `checkpoints` in `EpochMeta` prevent removed or key-rotated members from forging or backdating commits; pinned `genesis_oid` (in both `.mlsgit/config.toml` and `LocalIdentity`) + `prev_meta_hash` + fast-forward `refs/mlsgit/epoch` + transitive `welcome_sender` join verification block history rewrites and external-server joiner hijacks; stateless `mlsgit audit` verifies real Ed25519 signatures without private keys.
- **Post-removal confidentiality for future epochs:** Removed members cannot derive future epoch secrets or decrypt new epochs.
- **Full post-compromise security (PCS):** `mlsgit update` rotates **both** the device's HPKE leaf encryption key AND Ed25519 signing key atomically (`self_update_with_new_signer`), deletes retired signing keys from the in-memory SQLite store (`PRAGMA secure_delete = ON`), and atomically rewrites the whole-DB `MLSE3` file.

### Explicit Boundaries & Known Limitations
- **Metadata:** File paths, directory structure, pushed branch names, Git author/committer headers, timestamps, and bucketed sizes remain visible to the Git host (`SGitChar` file blocks, commit messages, and `mlsgit box` payloads are all `>= 256B` power-of-two bucket-padded).
- **Stateless Layer 4 (`box`/`unbox`) `--allow-removed` trade-off:** Layer 4 has no checkpoints or collab refs. Reading historical `box` envelopes signed by a rotated or removed member requires `--allow-removed`, which disables post-removal/post-PCS anti-backdating for standalone Layer 4 envelopes; anchor envelopes inside `CommitSeal`-signed commits if historical anti-backdating is required.
- **Git commit-OID hash in `checkpoints` (SHA-1 vs. SHA-256):** `MerkleDAG` and `EpochMeta` use SHA-256, but branch `checkpoints` and `merge-base --is-ancestor` rely on the repository's Git object hash (SHA-1 by default). A malicious insider with SHA-1 chosen-prefix collision capability before removal, colluding with a hostile host, could swap two pre-computed commits unless using a Git SHA-256 repository (`git init --object-format=sha256`).
- **Protected-branch & remote scope:** Checkpoint anti-rollback and Break-3 retired-key scoping currently apply to `refs/heads/main` and `refs/heads/master` on `origin` (custom protected branch names such as `trunk`/`develop` and secondary remotes are not yet configurable). Running `mlsgit init` before `git remote add origin <url>` requires adding `+refs/mlsgit/epoch:refs/remotes/origin/mlsgit/epoch` and `mlsgit::<url>` once `origin` exists.
- **Read boundary on `git pull`/`checkout`:** Use `mlsgit::<url>` remotes (`git-remote-mlsgit`, auto-configured when on `PATH`) to verify `refs/mlsgit/epoch`, `CommitSeal`, and MerkleDAG *before* updating remote-tracking refs or smudging files to disk; `mlsgit sync` fetches remote refs and verifies `origin/<main>` *before* fast-forwarding the working tree; raw `git pull`/`git checkout` on plain URLs invoke `smudge` before `post-merge`/`post-checkout` run `mlsgit verify HEAD`.
- **Fresh unjoined clones & server-generated commits:** Plaintext airlocks (`$GIT_DIR/info/attributes`, hooks, `gpg.program`, `<git_dir>/mlsgit/group_id`) activate once `mlsgit init` or `mlsgit join` initializes a checkout. Server-side web-UI commits (GitHub/GitLab web merges/edits) lack `CommitSeal` and are intentionally rejected; merges must be performed locally.

---

## 3. Cryptographic Stack

Unmodified upstream primitives only:

- **MLS:** `openmls` + `openmls_libcrux_crypto` (HACL*/F* verified primitives) + `openmls_basic_credential` + `openmls_sqlite_storage`
- **Ciphersuite:** `MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519` (`0x004D` — X-Wing hybrid `ML-KEM-768 + X25519`, 256-bit ChaCha20-Poly1305, SHA-256, Ed25519, backed by Cryspen's formally verified `libcrux-ml-kem`; defends the entire backward key ladder against harvest-now-decrypt-later)
- **Symmetric AEAD:** RFC 8452 AES-256-GCM-SIV (`aes-gcm-siv`, nonce-misuse resistant) uniformly across Layers 2 (`prev_key.enc`), 3 (`SGitChar` blocks), 4 (`box`/`unbox`), `mls.sqlite` (`MLSE3`), and `epoch_secrets.enc` (`MLSK1`)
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
    <member_id>.kp          # TLS-encoded MLS KeyPackage (non-expiring Lifetime 0..u64::MAX)
```

### Dedicated Control-Plane Ref (`refs/mlsgit/epoch`, linear orphan chain `C_0 → C_1 → … → C_E`)

```text
epoch_meta.json             # signed epoch, prev_meta_hash, prev_auth, auth, secret_commitment, roster, checkpoints
commit.mls                  # RFC 9420 MLS Commit transitioning E-1 -> E (for E >= 1)
prev_key.enc                # AEAD(HKDF(secret[E], gid, E), secret[E-1]) backward key ladder (for E >= 1)
welcome.mls                 # atomic HPKE Welcome for new member (when epoch adds a member)
```

Local `$GIT_DIR/info/attributes` (non-overridable by tracked `.gitattributes`) locks `* -text filter=mlsgit diff=mlsgit merge=mlsgit` (and repo-local `core.autocrlf = false`) so Windows Git never mangles `\n` delta separators and attackers cannot inject plaintext exemptions via tracked `.gitattributes`.

### Local Only (never tracked)

```text
~/.mlsgit/groups/<group_id_hex>/   (override with MLSGIT_HOME)
  mls.sqlite                # whole-DB AES-256-GCM-SIV encrypted OpenMLS SQLite store (`MLSE3`)
  epoch_secrets.enc         # append-only AES-256-GCM-SIV epoch-secret journal (`MLSK1`, Decryption Monotonicity)
  identity.toml             # member_id, name, group_id, public_key, keychain_account, evicted_at_epoch
  sync.lock                 # exclusive lock for concurrent filter auto-sync

<git_common_dir>/mlsgit/    (per-checkout)
  group_id                  # local immutable group_id pin (blocks config.toml deletion fail-open)
  verified_main             # per-checkout (max_verified_epoch, last_verified_main_oid) rollback pin
  gpg-sign.sh / .cmd        # repo-local gpg.program wrapper -> `mlsgit filter gpg`
```

- **At-rest encryption (`core/src/mls.rs`, `core/src/keychain.rs`):** `SqliteProvider` runs an isolated in-memory SQLite DB per instance (zero global or thread-local key state) and atomically persists the entire serialized database as `MLSE3 || nonce(12B) || AES-256-GCM-SIV(storage_key, nonce, sqlite_bytes, AAD="mlsgit-sqlite-v3")` via `temp + sync_all + rename` (`0600`), hiding even SQLite table names and row counts on disk. `filter.rs` is completely stateless against Git's own immutable index blobs (zero on-disk filter cache). `mlsgit` checks an optional `0600` client key agent at `${MLSGIT_HOME:-~/.mlsgit}/agent.sock` (`GET`/`PUT` → fails closed on `LOCKED` or `NOTFOUND` when reachable; falls back to OS Keychain only when `agent.sock` is absent). Test-key env overrides (`MLSGIT_TEST_KEY_HEX`, `MLSGIT_MOCK_KEYCHAIN_DIR`) are compiled out of release builds.
- **Zero plaintext exceptions:** Every tracked content file is encrypted (no remote plaintext-allowlist downgrade surface). Only the strict hardcoded metadata whitelist (`.mlsgit/{config.toml,.gitattributes,README.md}`, `.gitattributes`, `.gitignore`) is unencrypted and hashed into `MerkleDAG` (`LeafKind::Meta`).
- **Immutable backward key ladder & Decryption Monotonicity (`refs/mlsgit/epoch` + `epoch_secrets.enc`):** Each epoch commit `C_E` wraps `epoch_secret[E-1]` under `epoch_secret[E]` in `prev_key.enc` and signs `epoch_meta.json` (binding `prev_meta_hash`, `secret_commitment`, `roster`, branch `checkpoints`, `commit.mls`, `welcome.mls`, and `prev_key.enc`). `C_0`'s OID is pinned as `genesis_oid` in `.mlsgit/config.toml`, and `refs/mlsgit/epoch` enforces strict fast-forward ancestry. Before OpenMLS ever advances `mls.sqlite` past epoch `E-1`, existing commitment-verified secrets are persisted into the append-only `epoch_secrets.enc` journal and merged via Lean-verified `merge_decryptable_epochs` — guaranteeing a poisoned `prev_key.enc` never bricks live epoch `E` *or* shrinks historical decryption (`S_before ⊆ S_after`) for existing members.
- **Multi-device & OpenMLS-independent secret journal:** Each laptop/device joins as its own MLS leaf (`mlsgit join` / `welcome`) for independent revocation (`mlsgit remove <device-id>`) and is the recommended disaster-recovery model (restoring a stale solo backup from before a self-authored `update`/`welcome`/`remove` hits OpenMLS `OwnPrivateMessage`). Local `~/.mlsgit/groups/<gid>/epoch_secrets.enc` persists every verified 32-byte `epoch_secret[E]` outside OpenMLS (AES-256-GCM-SIV under `StorageKey`) at every step of multi-epoch sync, protecting existing members against poisoned `prev_key.enc` rungs; external Layer-5+ client vaults own key-backup and offline recovery flows outside the protocol core.

---

## 6. Key Derivation, `SGitChar` Data Plane, & `box`/`unbox`

### Key Schedule

1. **Epoch secret** (32 bytes, per MLS epoch `E`):
   `epoch_secret[E] = MlsGroup::export_secret("mlsgit-epoch-secret", &[], 32)`
2. **Per-file key:** `HKDF-SHA256(ikm=epoch_secret[E], salt=file_path, info="mlsgit-file-key" || lp(group_id) || E_be64)`
3. **Backward key ladder (`prev_key.enc`):** `HKDF-SHA256(ikm=epoch_secret[E], salt=group_id, info="mlsgit-prev-key-v1" || E_be64)` with `prev_epoch_authenticator` bound in AEAD AAD.
4. **Standalone `box` key:** `HKDF-SHA256(ikm=epoch_secret[E], salt=context, info="mlsgit-box-key-v2" || lp(group_id) || lp(sender_id) || E_be64)` (sender-separated AES-256-GCM-SIV key).

### Ciphertext Chain Format (`SGitChar`)

Blocks are single-line canonical JSON separated by `\n---MLSGIT-DELTA---\n` (single Base64URL on `iv`/`ct`, zero double-base64):

```json
{ "v": 1, "kind": "base|delta|binary", "path": "src/main.rs", "epoch": 3, "seq": 1, "iv": "...", "ct": "...", "prev": "<b64url-sha256>" }
```

- **AEAD AAD:** `"mlsgit-block-v1" || v_be32 || lp(kind) || lp(group_id) || lp(file_path) || epoch_be64 || seq_be64 || [lp(prev)]` (where `lp(prev)` is included iff `prev` is present).
- **Padding & AEAD:** Every block payload is padded via `pad_plaintext_bytes` (`4B big-endian length || payload || 0x00*` to power-of-two bucket `>= 256B`) before RFC 8452 `AES-256-GCM-SIV` encryption.
- **Mandatory hash chaining:** Every `seq > 0` delta MUST carry `prev = B64URL(SHA-256(previous_block_wire_bytes))` (validated in both `decode_block` and `validate_wire_fields`, defeating cross-branch delta splicing).
- **UTF-8 text files:** base block + appended exact `EditOp` deltas (`similar`: char-level `<= 256 KiB`, fast line-level `> 256 KiB`), compacted after `compaction_threshold` deltas (or when a delta wouldn't save space); hard 64 MiB output cap.
- **Binary files (non-UTF-8):** encrypted whole as `kind = "binary", seq = 0`.
- **Layer-4 stateless `box`/`unbox` & CLI commit messages:** Encrypt-then-Sign JSON `{ v, group_id, epoch, context, sender_id, pad, prev?, nonce, ct, sig }` with power-of-two bucket padding (`>= 256B`, AAD-bound) + Ed25519 over `mlsgit-box-sig-v1 || lp(aad) || lp(nonce) || lp(ct)`. CLI Layer 5 (`commit-msg` hook) automatically encrypts commit messages as `mlsgit:box:...`, decrypted transparently by `mlsgit log` / `mlsgit rebase -i`. Layer 3 stays completely decoupled from commit messages.
- **Layer-5 hash-chained streams & anti-backdating via `box --prev`:** Higher-layer clients (e.g., `mlsgit-client` PR comments/reviews stored outside Git refs) can pass `--prev SHA-256(parent_envelope)` to form a signed hash-chained DAG/timeline. When an active member later appends a live-key-signed envelope descending from historical entries (e.g., on member removal or thread reply), any retired-key entry (`unbox --allow-removed`) reachable via `prev` is cryptographically anchored *before* that active signature — giving anti-backdating completely outside `mlsgit-core` without adding GitHub API logic or custom refs to core.

---

## 7. Integrity, Unforgeability, & Plaintext Airlocks

Mirrors `sgit`'s `MerkleDAG(f_ct, f_acs)` embedded in every commit's `gpgsig` header (`CommitSeal` v2, `#[serde(deny_unknown_fields)]`, strict Ed25519 `verify_strict`) via `commit.gpgsign = true` + `gpg.program`:

- **Content leaves:** `SHA-256(0x00 || 0x01 || lp("mode:path") || SHA-256(ciphertext_blob))`
- **Metadata leaves** (strict hardcoded whitelist: `.mlsgit/{config.toml,.gitattributes,README.md}`, `.gitattributes`, `.gitignore`): `SHA-256(0x00 || 0x02 || lp("mode:path") || SHA-256(blob))`
- **Internal nodes:** `SHA-256(0x01 || left || right)` (odd node duplicated).
- **Commit-time airlock (`mlsgit filter gpg`):** Blocks plaintext files, plaintext commit messages (allowing `mlsgit:box:` and `Revert "mlsgit:box:...` boilerplate), symlinks/submodules, and unwhitelisted `.mlsgit/*` files even on `git commit --no-verify`, `merge`, `rebase`, `cherry-pick`, and `amend`.
- **Read-boundary protection:** `$GIT_DIR/info/attributes` overrides tracked `.gitattributes`, and `post-checkout` / `post-rewrite` hooks run `mlsgit verify HEAD` (use `mlsgit::<url>` for strict verify-before-decrypt).
- **Historical commit boundary (branch `checkpoints`):** Removed or rotated members' keys may ONLY verify historical commits (`seal.epoch < current_epoch`) that are ancestors of a signed branch checkpoint recorded on `refs/mlsgit/epoch`. For protected tips (`refs/heads/main`, `refs/heads/master`), retired keys are scoped strictly to that ref's own checkpoint (blocking hostile fast-forward onto a rejected PR branch), while interior merged-PR ancestors endorsed by an active member's signed merge commit may match their PR branch checkpoint.
- **Push-time airlock (`pre-push`) & stateless CI (`mlsgit audit [--history]`):** `pre-push` scans new commits (`--not --remotes=origin`), rejects plaintext commit messages, stale-epoch commits, and uninherited stale-epoch blobs (`git rev-list --boundary`), and validates `refs/mlsgit/epoch`; stateless `mlsgit audit` verifies the `refs/mlsgit/epoch` chain + pinned `genesis_oid`, signed `main` checkpoints, Merkle roots, ciphertext headers, AND real Ed25519 `CommitSeal` signatures without needing private keys.

---

## 8. Protocol Flows & Concurrency

- **Decoupled control plane (`refs/mlsgit/epoch`):** `welcome`, `remove`, and `update` share `advance_epoch` (fetches origin branch refs fail-closed for accurate checkpoints, uses `sync_locked` + `build_and_write_epoch_commit`, snapshots `mls.sqlite` + `refs/mlsgit/epoch` OID, writes commit via pure Git plumbing without touching `HEAD`/index/worktree, and CAS-pushes `refs/mlsgit/epoch`). If push fails while the remote still serves our parent epoch, the post-commit DB is stashed as `mls.sqlite.pending.<epoch>.<oid>` before rolling back — defeating hostile-server `OwnPrivateMessage` lockout if the server kept our packfile and publishes it later. Compatible with strict branch protection on `main`.
- **Silent `git pull`:** `remote.origin.fetch` fast-forward fetches `refs/mlsgit/epoch` (no `+` force-fetch). Filter context acquires `sync.lock`, enforces `merge-base --is-ancestor` fast-forward ancestry + pinned `genesis_oid`, cross-checks `epoch_authenticator` and roster against OpenMLS at every intermediate step, persists verified secrets to `epoch_secrets.enc` before advancing, and merges `prev_key.enc`. Evicted members persist `evicted_at_epoch` and fail closed.
- **Encrypted 3-way merges:** `merge.mlsgit.driver` decrypts `base`/`ours`/`theirs` into `0600` temp files under `<git_dir>/mlsgit/tmp/`, runs `git merge-file`, and re-encrypts the result (including encrypted conflict markers).
- **Onboarding (`welcome/<member_id>` + atomic `refs/mlsgit/epoch`):** All `mlsgit` `KeyPackage`s and founder leaf nodes use non-expiring `Lifetime::init(0, u64::MAX)` (and `join_from_welcome` uses `skip_lifetime_validation()`) so long-lived repos and multi-year commit replays never hit OpenMLS's 90-day wall-clock expiry. Joiner pushes `.mlsgit/pending/<id>.kp` (`--no-gpg-sign`); member runs `mlsgit ls` + `mlsgit welcome <id> --expect-fp <kp-fp>` (publishing `commit.mls` + atomic `welcome.mls` in one `refs/mlsgit/epoch` commit); joiner runs `mlsgit join --expect-member-fp <welcomer-fp>` (verifies `staged.welcome_sender()`, `genesis_oid`, full epoch chain, and `origin/<main>` checkpoints/seals before smudging), deletes `welcome/<id>`, installs `$GIT_DIR/info/attributes` + hooks, decrypts working tree, and verifies `HEAD`.

---

## 9. Formal Verification & Assurance Stack

Three orthogonal layers enforced in `.github/workflows/verify.yml` (Ubuntu, macOS, Windows), with explicit model boundaries:

1. **Formally verified primitives (`openmls_libcrux_crypto`):** HACL*/F*-extracted Curve25519, Ed25519, SHA-256, HKDF, ChaCha20-Poly1305, and `libcrux-ml-kem` (X-Wing `ML-KEM-768 + X25519`) inside OpenMLS, plus RFC 8452 `aes-gcm-siv` across Layers 2/3/4 and `mls.sqlite` (`MLSE3`).
2. **Unified untrusted-host symbolic protocol proofs — Tamarin Prover (`formal/mlsgit.spthy`, 10/10 verified, zero warnings, 2-core capped):**
   - **Stateless CI `mlsgit audit` vs stateful member `mlsgit verify`:** Stateless CI (`mlsgit audit --expect-group-id --expect-genesis`) has zero MLS group keys and verifies the Ed25519-signed `refs/mlsgit/epoch` chain + commit seals against member-signed rosters, whereas **full RFC 9420 RatchetTree-to-roster derivation** requires a stateful member (`mlsgit sync` / `mlsgit verify`) holding `mls.sqlite`.
   - **Zero trusted-host axioms & zero `!ActiveE1Signer` shortcuts** (all `meta0..meta2`, commits, welcomes, `box` envelopes, and ladder blobs come strictly from Dolev-Yao `In(...)`).
   - Proves: transitive join anti-hijack (`--expect-member-fp`), dual-key PCS commit authenticity (`mlsgit update` rotating HPKE + Ed25519 even when retired signing key is compromised), real Git parent-hash checkpoint resistance to post-removal/retired-key backdating, **Break-3 multi-branch checkpoint isolation** (`feature-bob` checkpoint `b_rej` can never authorize `refs/heads/main`), backward ladder `prev_key.enc` soundness strictly against the signed `refs/mlsgit/epoch` chain, **non-tautological post-removal & locked-disk SQLite confidentiality** with `~s2` encrypted on the wire in both the joiner Welcome and encrypted SQLite (both `$J`'s HPKE key and OS Keychain are explicitly compromisable), and post-PCS `box` authenticity + context separation + `prev`-chain integrity (plus 2 reachability witnesses).
   - **Explicit boundary:** `formal/mlsgit.spthy` is a **fixed 3-epoch linear symbolic model (`E0 -> E1 -> E2`)** with a single honest epoch author `$A`, depth 0–1 Git ancestry, and symmetric encryption abstracting TreeKEM/HPKE. It does **not** model unbounded epochs, multi-member epoch-freeze partitions, concurrent CAS races, `SGitChar` delta chains, `unbox --allow-removed`, or Git I/O plumbing in `core/`.
3. **Extracted Production-Rust TCB Proofs — hax (Charon + Aeneas) → Lean 4 (`tcb/proofs/lean/`, `make lean`, 1,835 jobs, zero `sorry`, zero warnings):** Proves **28 extracted pure Rust functions** directly from `mlsgit-tcb`:
   - **Extracted `protocol::validate_key_never_resurrected` (Anti-Resurrection — Big Theorem P):** proves exact iff contiguity across `refs/mlsgit/epoch` rosters (`∀ a < b < c, present[a] = true → present[b] = false → present[c] = false`), blocking retired-key re-welcome backdating bypasses across `verify_epoch_chain` and `welcome`.
   - **Extracted `archive::validate_prev_key_bundle_bytes` (Self-Healing Ladder Canonicality — Big Theorem O):** proves non-empty 40-byte `(epoch_u64_be || secret_32B)` framing with every record epoch `< epoch` and strictly descending order (zero duplicate, out-of-range, or reordered repair entries).
   - **Extracted `seal::{canonical_signed_commit_split, unindent_gpgsig_block}` (Total Signed-Commit Non-Malleability — Big Theorems M & N + `signed_commit_total_non_malleability`):** proves bit-for-bit parser injectivity for **both SHA-1 (`gpgsig`) and SHA-256 (`gpgsig-sha256`) Git repos** directly over the extracted Rust commit-header parser — any two raw Git commit buffers yielding equal `(unsigned_payload, unindented_gpgsig)` are **bit-for-bit identical** (`raw1 = raw2`), mathematically eliminating header-reordering, `encoding`/`mergetag` swapping, cross-format `gpgsig`/`gpgsig-sha256` mixing, duplicate headers, and trailing continuation-line malleability forever.
   - **Extracted `protocol::{check_epoch_tree_canonical, canonical_epoch_commit_bytes}` (Non-Malleability Theorems J & K):** proves exact iff canonicality of `refs/mlsgit/epoch` Git trees (`100644` modes, zero duplicates/unknowns, exact blob presence blocking 0-byte optional blobs) AND full 4-tuple injectivity of canonical `refs/mlsgit/epoch` Git commit bytes (`tree_oid, has_parent, parent_oid, epoch_decimal`).
   - **Extracted `box_env::{pad_plaintext_bytes, unpad_plaintext_bytes, box_aad_bytes}` & `delta::block_aad_bytes`:** power-of-two `>= 256B` bucket spec + exact round-trip `unpad(pad(m)) = Ok(m)`, full 7-tuple injectivity for `box_aad_bytes`, and **full 8-tuple injectivity for `delta::block_aad_bytes`** (`version, kind, group_id, file_path, epoch, seq, has_prev, prev`).
   - **Extracted `protocol::{decide_recovery_action, merge_decryptable_epochs}` (Theorems H & L):** proves crash/partition recovery safety (accepted own commit never rolls back; forged divergent ref or offline stale ref never rolls back) AND **multi-step sync Decryption Monotonicity** (`multi_step_sync_decryption_monotonicity`: every initial epoch AND every intermediate stepped epoch `cur < e ≤ tip` survives across arbitrary multi-epoch sync sequences even when every `prev_key.enc` fails).
   - **Extracted `protocol::validate_roster_unique`:** iff pairwise-distinctness anti-shadowing for rosters (called by `epoch_log::verify_epoch_chain` and `mls::process_commit`).
   - **Extracted `protocol::{bytes_eq_32, verify_commit_decision, verify_epoch_chain_decision, verify_unbox_decision, unwrap_ladder_decision, verify_join_decision, verify_all_checkpoints_decision, verify_outgoing_epochs_decision}`:** panic-freedom and exact iff decision invariants over real 32-byte arrays, epoch-chain tables, all-historical-checkpoint monotonicity, and outgoing commit/message/blob push freshness.
   - **Extracted `delta::apply_ops_bytes`, `aead::{write_len_prefixed, parse_hex_32}`, `seal::{merkle_leaf_preimage, merkle_node_preimage, find_commit_body_split, is_valid_git_oid_bytes}`:** byte-exact `evalOps` functional correctness + 64 MiB anti-zip-bomb cap, unbounded pair/tuple injectivity, Leaf/Internal and File/Meta domain separation, and commit-body header-spoofing impossibility.
   - **Explicit boundary:** Lean 4 covers pure `mlsgit-tcb` functions only — **not** the `core/` Git subprocess, filesystem, or `remote_helper.rs` glue that computes inputs to those functions.
4. **Concurrency, crash-recovery, chaos fuzzing & adversarial testing (`cargo test --all-targets`, 48/48 tests):**
   - **5 Stateright exhaustive BFS models (`core/tests/model_check.rs`):** Model 4 (`CrashPartitionRecoveryModel`) directly executes production `tcb::protocol::{decide_recovery_action, merge_decryptable_epochs}` across `SIGKILL`, lost ACKs, `ENOSPC` restore failures across ALL 3 backup types (`mls.sqlite.bak`, `mls.sqlite.sync.bak`, `mls.sqlite.join.bak`), deleted `epoch.owner.bak` owning worktrees, crashed `mlsgit update` key-rotation pubkey reconciliation, hostile-server push aborts + forged push-check refs + delayed publish (`OwnPrivateMessage`), forged remote refs, and **multi-epoch (`E0 -> PeerE1 -> PeerE2`) catch-up across poisoned `prev_key.enc`**. **Model 5 (`CrossRefCheckpointRaceModel`)** directly executes production `policy::{select_retired_key_checkpoints, verify_ref_checkpoints_monotonic, is_monotonic_checkpoint_candidate}` + `tcb::protocol::verify_commit_decision` across `M0`/`M1` cross-ref races, Break-3 rejected-PR promotion, hostile active-feature-branch checkpoint hijacking (bounded by `verified_main`), post-removal forgeries, and active live-tip endorsement surviving key rotation. Models 1–3 (epoch CAS linearizability, `filter.process` deadlock-freedom, stateless index-first `clean` idempotency) are abstract state-machine models.
   - **Family-wide Hostile-Host Non-Malleability Suite (`hostile_host_malleability_all_six_wire_formats_rejected`), real-binary randomized chaos invariant fuzzer (`cli/tests/chaos_fuzzer.rs`), `proptest` suites, malicious-server & insider adversarial PoCs (`cli/tests/adversarial.rs`), edge-case matrix (`cli/tests/edge_matrix.rs`), and multi-device E2E suites (`cli/tests/e2e.rs`, `cli/tests/user_workflows.rs`).**

---

## 10. Future Hardening Possibilities (Out of Core v1)

Potential higher-layer extensions deliberately kept out of the frozen v1 protocol core to preserve minimalism and simplicity:

- **Detecting active-host epoch-freeze via an encrypted activity/heartbeat log (Layer 4/5):** Members periodically append signed, MLS-encrypted heartbeat/action entries (e.g., via `box` envelopes) binding `(epoch, epoch_authenticator, timestamp)` to a dedicated activity log ref. While a colluding host can still withhold the entire log, a normally active log that suddenly stops advancing immediately surfaces a freeze/partition warning to the user.
- **Solo-developer disaster recovery & offline archival decryption outside core (Layer 5+ / client vault):**
  - *Today:* Multi-device enrollment (adding a second laptop/phone/offline device as its own MLS leaf) is the recommended recovery model. Restoring a stale solo backup of `~/.mlsgit/` + Keychain from *before* a self-authored epoch advance (`update`/`welcome`/`remove`) hits OpenMLS `OwnPrivateMessage` (a solo user staying at epoch `0` never hits this, since no self-authored epoch commits exist).
  - *Future Layer-5+ solution via the backward key ladder:* Because `prev_key.enc` chains backward `E → E-1 → ... → 0`, backing up **just the latest 32-byte `epoch_secret[E]`** (e.g., passphrase-wrapped, hardware-key-wrapped, or Shamir-split by a Layer-5 client/vault on each epoch advance) is mathematically sufficient to unwrap the entire history `0..=E` offline — completely independent of OpenMLS `mls.sqlite`, immune to `OwnPrivateMessage`, and durable across future OpenMLS / ciphersuite upgrades.
  - *Alternative static recovery key:* A Layer-5 wrapper could optionally wrap `epoch_secret[E]` under a static out-of-band recovery public key (paper/passphrase/YubiKey) on each epoch commit, trading zero manual backup updates for a single permanent offline recovery key.
- **Local `StorageKey` rotation & in-agent crypto (Layer 5+):** Rotating the OS Keychain / vault `StorageKey` on `mlsgit update` and moving `MLSE3`/`MLSK1` sealing inside `agent.sock` rather than returning raw key bytes on `GET`.
- **Ciphersuite & wire-format evolution:** Versioned migration from draft `0x004D` once IETF finalizes PQ MLS ciphersuites, configurable protected branch patterns beyond `main`/`master`, and single-framed binary blocks to reduce storage overhead.

### Known v1 Operational & Protocol Limits

Explicitly accepted v1 boundaries (not hidden bugs):

- **Protected-branch scope:** Anti-rollback checkpoints and Break-3 retired-key isolation apply to `refs/heads/main` and `refs/heads/master` only; custom branches (`production`, `release/*`, `trunk`) are uncheckpointed in v1.
- **Non-atomic Git multi-ref race (`git push origin main` vs `mlsgit remove`/`update`):** If a removed/rotated member's commit `M1` lands on `origin/main` in the window after `advance_epoch` snapshots `M0`, `M1` is rejected fail-closed (never silently trusted); recover by resetting `origin/main` to `M0` and re-committing `M1` under an active key.
- **Immutable `main` checkpoints:** Historical `main` checkpoints are strictly monotonic and cannot be rebased away without re-initializing the group.
- **Blob size, storage overhead & scaling:** 64 MiB TCB cap + power-of-two bucket padding + single Base64URL gives ~48 MiB effective single-file ceiling on GitHub/GitLab's 100 MiB object limit, 1.33x–2.67x incompressible storage overhead, full copy per edit on binary files (UTF-8 text `> 256 KiB` uses fast line-level deltas), no Git LFS, no shallow clones (`--depth=1`), and `O(E)` epoch-chain verification.
- **Plaintext control-plane & delta metadata (Design Axiom 4):** `epoch_meta.json` on `refs/mlsgit/epoch` is plaintext (exposing rosters, member names, public keys, epoch history, and branch checkpoints), and block headers expose `epoch`, `seq`, `kind`, `path`, and bucketed sizes.
- **Git object & workflow limits:** Migrated repos cannot `git checkout`/`git bisect` pre-init plaintext commits; symlinks, submodules, annotated tags, and web-UI merges are rejected; `git mv` + `git stash` requires committing or unstaging the rename first; multiple local clones sharing `~/.mlsgit/groups/<gid>/mls.sqlite` should run `mlsgit sync` in Clone B after advancing an epoch in Clone A.
- **Airlock setup & `core.hooksPath`:** Add `origin` before `mlsgit init` (or run `mlsgit sync` after adding `origin`) so `mlsgit::<url>` and `refs/mlsgit/epoch` fetch refspecs wire up; global `core.hooksPath` (Husky/lefthook) overrides `.git/hooks/*`; non-`origin` remotes are not auto-guarded.
- **Git host custom-ref requirement:** Hosts and mirrors must allow pushing/fetching `refs/mlsgit/epoch` (`pre-push` fails closed if genesis `refs/mlsgit/epoch` is rejected by the host).
- **Offline write lockout on unresolved `.bak` & large-repo `join` cost:** If an epoch push fails indeterminately (`mls.sqlite.bak` remains), `clean`/`sign_commit`/`box` fail closed until the next online `mlsgit sync` (prevents encrypting under an unconfirmed epoch); `join` performs full-history `O(commits × files)` AEAD verification on `origin/<main>`.
- **Archival & standalone `unbox --allow-removed`:** Pinned to `openmls 0.9` (`0x004D` draft PQ) + JSON SQLite storage with no v1 migration path; standalone `mlsgit unbox --allow-removed` has no built-in branch-checkpoint anti-backdating (Layer-5 clients needing anti-backdating on external threads such as PR comments can hash-chain envelopes via `box --prev` and anchor them under a live-key envelope, see §6).
