# MLSGit Design

End-to-end encrypted Git combining **`SGitChar`** ([IACR 2025/1208](https://eprint.iacr.org/2025/1208)) with **MLS (RFC 9420)** via `openmls`.

## 1. Core Contributions

1. **Dynamic group key lifecycle (`sgit` §6 open problem):** Replaces `sgit`'s static owner-managed ACL (`f_acs`) with post-quantum hybrid RFC 9420 MLS (`0x004D` X-Wing `ML-KEM-768 + X25519`) — dynamic member add/remove, post-removal future-epoch confidentiality, and dual-key post-compromise security (PCS) via leaf key updates.
2. **Zero external infrastructure (Git as Delivery Service):** MLS `KeyPackage`s, `Welcome`s, and `Commit`s travel as ordinary files/branches over standard `git push`/`git pull`.
3. **Silent & agent-proof Git integration:** Standard `git` commands (`add`, `commit`, `commit --no-verify`, `diff`, `pull`, `merge`, `rebase`, `cherry-pick`, `push`) work natively while `gpg.program`, `pre-push`, and `git-remote-mlsgit` prevent plaintext **file** leaks (commit-message encryption is automatic via CLI Layer-5 `commit-msg` hook).

**Four-layer decoupled protocol (+ Layer 5 clients/CLI):**
1. **Layer 1 — Group Key Agreement (`openmls` over dumb queue `refs/mlsgit/epoch`):** All MLS state stays locally in `~/.mlsgit/groups/<gid>/mls.sqlite` (encrypted at rest with RFC 8452 `aes-gcm-siv`). Exports `(E, epoch_secret[E], live_roster)`.
2. **Layer 2 — History Ladder (`prev_key.enc` + signed `epoch_meta.json` on `refs/mlsgit/epoch`):** Linearly chains `prev_meta_hash`, pins `genesis_oid` (`C_0`) in `.mlsgit/config.toml`, signs branch `checkpoints`, and wraps `epoch_secret[E-1]` under `epoch_secret[E]` (with `secret_commitment` & `heal_keys.enc`). Exports `(secrets[0..E], verified_rosters[0..E])`.
3. **Layer 3 — SGitChar Data Plane (`mlsgit-tcb`, Lean 4 verified):** Pure zero-I/O TCB (`HKDF`/`AEAD` framing, `>= 256B` power-of-two bucket-padded `SGitChar` hash-chained deltas, SHA-256 `MerkleDAG` with file modes, non-malleable `CommitSeal` v2) — completely ignorant of MLS and commit messages.
4. **Layer 4 — Stateless Payload Crypto (`tcb/src/box_env.rs` → `mlsgit box`/`unbox`):** One stateless encrypt/decrypt primitive (`>= 256B` bucket-padded, sender-separated AEAD + Ed25519 leaf sig + injective `box_aad`) using Layer 2's keys. Zero custom Git refs, zero logs, zero DB.
5. **Layer 5 — Clients (`mlsgit` CLI hooks/`log`/`rebase -i`, `mlsgit-client`):** Our CLI's `commit-msg` hook automatically encrypts commit messages via Layer 4 `box` and `mlsgit log`/`rebase -i` decrypt via `unbox`; external clients build PR reviews/issues/chat on top of Layer 4 `box`/`unbox` or regular encrypted Git branches.

**Crate split:**
- **`tcb/` (`mlsgit-tcb`, ~1,770 LOC):** Pure, zero-I/O Trusted Computing Base. Zero Git, filesystem, SQLite, or OS Keychain dependencies.
- **`core/` (`mlsgit-core`):** OpenMLS + `libcrux` SQLite adapter, pure Git plumbing for `refs/mlsgit/epoch`, Git filter/merge/hook plumbing (`$GIT_DIR/info/attributes`), OS Keychain + optional `~/.mlsgit/agent.sock` lookup, and ops (`group`, `integrity`, `session`, `hooks`). Biometrics, vault UX, and disaster-recovery enrollment are decoupled into external clients.
- **`cli/` (`mlsgit`, ~340 LOC):** Thin Clap CLI entrypoint (`--json`, `box`/`unbox`, `mlsgit log`, `mlsgit rebase`, stateless Ed25519 `mlsgit audit`).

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
                                                      │     mls.sqlite (AES-256-GCM-SIV rows)  │
                                                      └───────────────────┬────────────────────┘
                                                                          │
                                                      Layer 1+2: (secrets[0..E], rosters[0..E],
                                                                  branch checkpoints)
                                                                          │
                                                                          ▼
                                                      ┌────────────────────────────────────────┐
                                                      │ LAYER 3 TCB (mlsgit-tcb, 1151 LOC)     │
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
                                                      │  │        welcome.mls, prev_key.enc    │
                                                      │  ├─ welcome/<id>: joiner KeyPackage    │
                                                      │  └─ refs/mlsgit/collab/*: box JSONL    │
                                                      └────────────────────────────────────────┘
```

---

## 2. Threat Model, Deliberate Design Decisions, & Non-Goals

**Adversary:** Controls the Git server (read, inject, delete, reorder objects and refs) and may compromise or be a revoked member.

### Deliberate Design Decisions & Non-Goals

These are intentional protocol choices (not accidental gaps):
- **No historical forward secrecy (intentional):** Unlike ephemeral chat (Signal/WhatsApp), Git users need full commit history from epoch 0. The immutable `prev_key.enc` backward key ladder on `refs/mlsgit/epoch` intentionally preserves historical epoch secrets so new joiners can read the repo. Consequently, leaking a current/future epoch secret exposes past epochs by design; post-removal confidentiality protects *future* epochs against removed members.
- **No cryptographic Admin / Writer / Reader roles or quorum (intentional non-goal):** Just like normal decentralized Git, all active members have equal rights (and any reader can already exfiltrate plaintext code out-of-band). A poisoned `prev_key.enc` self-heals automatically via `heal_keys.enc`; if a rogue insider pushes a corrupt `commit.mls` or forged `secret_commitment` on `refs/mlsgit/epoch`, honest members reject it without corrupting local state and recover via decentralized Git copies (re-seeding a clean repo from any honest member's decrypted tree).
- **Pre-init commits on migrated repos (intentional):** `mlsgit init` on an existing repo encrypts the current tree and all subsequent commits; pre-init commits remain plaintext (use `mlsgit audit --history` to verify zero pre-init plaintext, or start from a fresh repo).
- **Active first-join MITM & split-view equivocation require out-of-band comparison (inherent E2EE boundary):** Like Signal/WhatsApp without a trusted PKI, `mlsgit` cannot prevent an active Git host from MITMing unverified onboarding or serving partitioned views on its own; security against active MITM relies on users comparing fingerprints out-of-band (`mlsgit welcome <id> --expect-fp <kp-fp>`, `mlsgit join --expect-member-fp <welcomer-fp>`, or comparing commit SHAs / `epoch_authenticator`s).

### Security Guarantees
- **Confidentiality:** IND-CPA `>= 256B` bucket-padded `SGitChar` hash-chained (`prev` SHA-256) file encryption (Layer 3) + Layer-4 stateless `box`/`unbox` (`>= 256B` padded, used automatically by CLI `commit-msg` hook & `mlsgit log`/`rebase -i`), protected against harvest-now-decrypt-later by Layer 1 X-Wing (`ML-KEM-768 + X25519`).
- **Repository unforgeability & integrity:** Only authenticated MLS group members can produce valid signed commits or `box` envelopes; signed branch `checkpoints` in `EpochMeta` prevent removed or key-rotated members from forging or backdating commits; pinned `genesis_oid` (in both `.mlsgit/config.toml` and `LocalIdentity`) + `prev_meta_hash` + fast-forward `refs/mlsgit/epoch` + transitive `welcome_sender` join verification block history rewrites and external-server joiner hijacks; stateless `mlsgit audit` verifies real Ed25519 signatures without private keys.
- **Post-removal confidentiality for future epochs:** Removed members cannot derive future epoch secrets or decrypt new epochs.
- **Full post-compromise security (PCS):** `mlsgit update` rotates **both** HPKE leaf encryption keys AND Ed25519 signing keys atomically (`self_update_with_new_signer`) and deletes retired signing keys from `mls.sqlite` (`PRAGMA secure_delete = ON`).

### Explicit Boundaries
- **Metadata:** File paths, directory structure, pushed branch names, Git author/committer headers, timestamps, and bucketed sizes remain visible to the Git host (`SGitChar` file blocks, commit messages, and `mlsgit box` payloads are all `>= 256B` power-of-two bucket-padded).
- **Read boundary on `git pull`/`checkout`:** Use `mlsgit::<url>` remotes (`git-remote-mlsgit`) to verify `refs/mlsgit/epoch`, `CommitSeal`, and MerkleDAG *before* updating remote-tracking refs or smudging files to disk; `mlsgit sync` fetches remote refs and verifies `origin/<main>` *before* fast-forwarding the working tree; raw `git pull`/`git checkout` on plain URLs invoke `smudge` before `post-merge`/`post-checkout` run `mlsgit verify HEAD`.
- **Fresh unjoined clones:** Plaintext airlocks (`$GIT_DIR/info/attributes`, hooks, `gpg.program`, `<git_dir>/mlsgit/group_id`) activate once `mlsgit init`, `join`, or `attach` initializes a checkout.

---

## 3. Cryptographic Stack

Unmodified upstream primitives only:

- **MLS:** `openmls` + `openmls_libcrux_crypto` (HACL*/F* verified primitives) + `openmls_basic_credential` + `openmls_sqlite_storage`
- **Ciphersuite:** `MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519` (`0x004D` — X-Wing hybrid `ML-KEM-768 + X25519`, 256-bit ChaCha20-Poly1305, SHA-256, Ed25519, backed by Cryspen's formally verified `libcrux-ml-kem`; defends the entire backward key ladder against harvest-now-decrypt-later)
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
epoch_meta.json             # signed epoch, prev_meta_hash, prev_auth, auth, secret_commitment, roster, checkpoints
commit.mls                  # RFC 9420 MLS Commit transitioning E-1 -> E (for E >= 1)
prev_key.enc                # AEAD(HKDF(secret[E], gid, E), secret[E-1]) backward key ladder (for E >= 1)
welcome.mls                 # atomic HPKE Welcome for new member (when epoch adds a member)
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
```

- **At-rest encryption (`core/src/keychain.rs`):** `EncryptedJsonCodec` encrypts every SQLite key and value as `MLSE2 || nonce(12B) || AES-256-GCM-SIV(storage_key, nonce, json, AAD="mlsgit-sqlite-v2")` using real RFC 8452 `aes-gcm-siv` (and `filter.rs` is completely stateless against Git's own immutable index blobs — zero on-disk filter cache). `mlsgit` checks an optional `0600` client key agent at `${MLSGIT_HOME:-~/.mlsgit}/agent.sock` (`GET`/`PUT` → fails closed on `LOCKED` or `NOTFOUND` when reachable; falls back to OS Keychain only when `agent.sock` is absent). Test-key env overrides (`MLSGIT_TEST_KEY_HEX`, `MLSGIT_MOCK_KEYCHAIN_DIR`) are compiled out of release builds.
- **Zero plaintext exceptions:** Every tracked content file is encrypted (no remote plaintext-allowlist downgrade surface). Only the strict hardcoded metadata whitelist (`.mlsgit/{config.toml,.gitattributes,README.md}`, `.gitattributes`, `.gitignore`) is unencrypted and hashed into `MerkleDAG` (`LeafKind::Meta`).
- **Immutable backward key ladder & historical rosters (`refs/mlsgit/epoch`):** Each epoch commit `C_E` wraps `epoch_secret[E-1]` under `epoch_secret[E]` in `prev_key.enc` and signs `epoch_meta.json` (binding `prev_meta_hash`, `secret_commitment`, `roster`, branch `checkpoints`, `commit.mls`, `welcome.mls`, and `prev_key.enc`). `C_0`'s OID is pinned as `genesis_oid` in `.mlsgit/config.toml`, `refs/mlsgit/epoch` enforces strict fast-forward ancestry, and a poisoned historical `prev_key.enc` rung fails `secret_commitment` gracefully without bricking live epoch `E` or `mlsgit remove` (self-healing via `heal_keys.enc`).
- **Multi-device & client-managed recovery:** Each active laptop/phone joins as its own MLS leaf (`mlsgit join` / `welcome`), enabling independent revocation (`mlsgit remove <device-id>`). Any disaster-recovery UX (secondary device, offline paper key, or dedicated recovery leaf) is handled by external clients rather than built into the CLI protocol.

---

## 6. Key Derivation, `SGitChar` Data Plane, & `box`/`unbox`

### Key Schedule

1. **Epoch secret** (32 bytes, per MLS epoch `E`):
   `epoch_secret[E] = MlsGroup::export_secret("mlsgit-epoch-secret", &[], 32)`
2. **Per-file key:** `HKDF-SHA256(ikm=epoch_secret[E], salt=file_path, info="mlsgit-file-key" || lp(group_id) || E_be64)`
3. **Backward key ladder (`prev_key.enc`):** `HKDF-SHA256(ikm=epoch_secret[E], salt=group_id, info="mlsgit-prev-key-v1" || E_be64)` with `prev_epoch_authenticator` bound in AEAD AAD.
4. **Standalone `box` key:** `HKDF-SHA256(ikm=epoch_secret[E], salt=context, info="mlsgit-box-key-v2" || lp(group_id) || lp(sender_id) || E_be64)` (sender-separated AES-GCM nonce space).

### Ciphertext Chain Format (`SGitChar`)

Blocks are URL-safe base64 JSON separated by `\n---MLSGIT-DELTA---\n`:

```json
{ "v": 1, "kind": "base|delta|binary", "path": "src/main.rs", "epoch": 3, "seq": 1, "prev": "<sha256-hex>", "iv": "...", "ct": "..." }
```

- **AEAD AAD:** `"mlsgit-block-v1\0" || v || kind || lp(group_id) || lp(file_path) || epoch_be64 || seq_be64 || prev_opt`.
- **Mandatory hash chaining:** Every `seq > 0` delta MUST carry `prev = SHA-256(previous_block_wire_bytes)` (validated in both `decode_block` and `validate_wire_fields`, defeating cross-branch delta splicing).
- **UTF-8 text files:** base block + appended exact char-level `EditOp` deltas (`similar`), compacted after `compaction_threshold` deltas; hard 64 MiB output cap.
- **Binary files (non-UTF-8):** encrypted whole as `kind = "binary", seq = 0`.
- **Layer-4 stateless `box`/`unbox` & CLI commit messages:** Encrypt-then-Sign JSON `{ v, group_id, epoch, context, sender_id, pad, prev?, nonce, ct, sig }` with power-of-two bucket padding (`>= 256B`, AAD-bound) + Ed25519 over `mlsgit-box-sig-v1 || lp(aad) || lp(nonce) || lp(ct)`. CLI Layer 5 (`commit-msg` hook) automatically encrypts commit messages as `mlsgit:box:...`, decrypted transparently by `mlsgit log` / `mlsgit rebase -i`. Layer 3 stays completely decoupled from commit messages.

---

## 7. Integrity, Unforgeability, & Plaintext Airlocks

Mirrors `sgit`'s `MerkleDAG(f_ct, f_acs)` embedded in every commit's `gpgsig` header (`CommitSeal` v2, `#[serde(deny_unknown_fields)]`, strict Ed25519 `verify_strict`) via `commit.gpgsign = true` + `gpg.program`:

- **Content leaves:** `SHA-256(0x00 || 0x01 || lp("mode:path") || SHA-256(ciphertext_blob))`
- **Metadata leaves** (strict hardcoded whitelist: `.mlsgit/{config.toml,.gitattributes,README.md}`, `.gitattributes`, `.gitignore`): `SHA-256(0x00 || 0x02 || lp("mode:path") || SHA-256(blob))`
- **Internal nodes:** `SHA-256(0x01 || left || right)` (odd node duplicated).
- **Commit-time airlock (`mlsgit filter gpg`):** Blocks plaintext files, symlinks/submodules, and unwhitelisted `.mlsgit/*` files even on `git commit --no-verify`, `merge`, `rebase`, `cherry-pick`, and `amend`.
- **Read-boundary protection:** `$GIT_DIR/info/attributes` overrides tracked `.gitattributes`, and `post-checkout` / `post-rewrite` hooks run `mlsgit verify HEAD` (use `mlsgit::<url>` for strict verify-before-decrypt).
- **Historical commit boundary (branch `checkpoints`):** Removed or rotated members' keys may ONLY verify historical commits (`seal.epoch < current_epoch`) that are ancestors of a signed branch checkpoint recorded on `refs/mlsgit/epoch`.
- **Push-time airlock (`pre-push`) & stateless CI (`mlsgit audit [--history]`):** `pre-push` scans new commits (`--not --remotes=origin`), rejects stale-epoch commits & rebased/amended stale-epoch blobs, and validates `refs/mlsgit/epoch`; stateless `mlsgit audit` verifies the `refs/mlsgit/epoch` chain + pinned `genesis_oid`, signed `main` checkpoints, Merkle roots, ciphertext headers, AND real Ed25519 `CommitSeal` signatures without needing private keys.

---

## 8. Protocol Flows & Concurrency

- **Decoupled control plane (`refs/mlsgit/epoch`):** `welcome`, `remove [--reencrypt]`, and `update` share `advance_epoch` (uses shared `sync_locked` + `build_and_write_epoch_commit`, snapshots `mls.sqlite` + `refs/mlsgit/epoch` OID, writes commit via pure Git plumbing without touching `HEAD`/index/worktree, CAS-pushes `refs/mlsgit/epoch`, rolls back cleanly after dropping SQLite connection on conflict). Compatible with strict branch protection on `main`.
- **Silent `git pull`:** `remote.origin.fetch` fast-forward fetches `refs/mlsgit/epoch` (no `+` force-fetch). Filter context acquires `sync.lock`, enforces `merge-base --is-ancestor` fast-forward ancestry + pinned `genesis_oid`, cross-checks `epoch_authenticator` and roster against OpenMLS at every intermediate step, and unwraps `prev_key.enc`. Evicted members persist `evicted_at_epoch` and fail closed.
- **Encrypted 3-way merges:** `merge.mlsgit.driver` decrypts `base`/`ours`/`theirs` into `0600` temp files under `<git_dir>/mlsgit/tmp/`, runs `git merge-file`, and re-encrypts the result (including encrypted conflict markers).
- **Onboarding (`welcome/<member_id>` + atomic `refs/mlsgit/epoch`):** Joiner pushes `.mlsgit/pending/<id>.kp` (`--no-gpg-sign`); member runs `mlsgit review` + `mlsgit welcome <id> --expect-fp <kp-fp>` (publishes `commit.mls` + atomic `welcome.mls` in a single `refs/mlsgit/epoch` commit); joiner runs `mlsgit join --expect-member-fp <welcomer-fp>` (verifies `staged.welcome_sender()`, `genesis_oid`, and full epoch chain), deletes `welcome/<id>`, installs `$GIT_DIR/info/attributes` + hooks, decrypts working tree, and verifies `HEAD`.

---

## 9. Formal Verification & Assurance Stack

Three orthogonal layers enforced in `.github/workflows/verify.yml` (Ubuntu, macOS, Windows), with explicit model boundaries:

1. **Formally verified primitives (`openmls_libcrux_crypto`):** HACL*/F*-extracted Curve25519, Ed25519, SHA-256, HKDF, and AES-GCM inside OpenMLS, plus RFC 8452 `aes-gcm-siv` for local `mls.sqlite` storage.
2. **Unified untrusted-host symbolic protocol proofs — Tamarin Prover (`formal/mlsgit.spthy`, 9/9 verified, zero warnings, 2-core capped):**
   - **Stateless CI `mlsgit audit` vs stateful member `mlsgit verify`:** Stateless CI (`mlsgit audit --expect-group-id --expect-genesis`) has zero MLS group keys and verifies the Ed25519-signed `refs/mlsgit/epoch` chain + commit seals against member-signed rosters, whereas **full RFC 9420 RatchetTree-to-roster derivation** requires a stateful member (`mlsgit sync` / `mlsgit verify`) holding `mls.sqlite`.
   - **Zero trusted-host axioms** (no `!PinnedGenesis`, `!IsAncestor`, `!HonestCommitment`, `!RealEpochSecret`, or `!PublishedArchive`; all Git refs/commits/welcomes/ladder blobs come from Dolev-Yao `In(...)`).
   - Proves: transitive join anti-hijack (`--expect-member-fp`), dual-key PCS commit authenticity (`mlsgit update` rotating HPKE + Ed25519 even when retired signing key is compromised), real Git parent-hash checkpoint resistance to post-removal/retired-key backdating, backward ladder & `heal_keys.enc` self-healing soundness strictly against the signed `refs/mlsgit/epoch` chain, **non-tautological post-removal & locked-disk (`MLSE2` SQLite) confidentiality** with `~s2` encrypted on the wire in both the joiner Welcome and encrypted SQLite (both `$J`'s HPKE key and OS Keychain are explicitly compromisable), and post-PCS `box` authenticity + context separation + `prev`-chain integrity (plus 2 reachability witnesses).
   *(Explicit boundary: `formal/mlsgit.spthy` is a 3-epoch symbolic model abstracting TreeKEM, Git ancestry to depth 0–1, and active-signer lookup in `Verify_PostPCS_Commit_E1`/`Verify_Box_Envelope_E1`; it does not model unbounded epochs, concurrent CAS races, malicious active insiders authoring epoch commits, or Git plumbing in `core/`.)*
3. **Extracted Production-Rust TCB Proofs — hax (Charon + Aeneas) → Lean 4 (`tcb/proofs/lean/`, `make lean`, 1,835 jobs, zero `sorry`, zero warnings):** Directly on **extracted pure Rust functions in `mlsgit-tcb`** (not `core/` I/O glue):
   - **Extracted `box_env::{pad_plaintext_bytes, unpad_plaintext_bytes, box_aad_bytes}`:** power-of-two `>= 256B` bucket spec + exact round-trip `unpad(pad(m)) = Ok(m)`, and exact byte spec + full 7-tuple injectivity (`group_id, epoch, context, sender_id, pad, has_prev, prev`).
   - **Extracted `protocol::{select_verified_heal, validate_roster_unique}`:** commitment-verified anti-shadowing completeness for `heal_keys.enc` (called by `epoch_log::unwrap_key_ladder_counted`), and iff pairwise-distinctness anti-shadowing for rosters (called by `epoch_log::verify_epoch_chain` and `mls::process_commit`).
   - **Extracted `protocol::{bytes_eq_32, verify_commit_decision, verify_epoch_chain_decision, verify_unbox_decision, unwrap_ladder_decision, verify_join_decision, verify_all_checkpoints_decision, verify_outgoing_epochs_decision}`:** panic-freedom and exact iff decision invariants over real 32-byte arrays, epoch-chain tables, all-historical-checkpoint monotonicity, and outgoing commit/message/blob push freshness.
   - **Extracted `delta::apply_ops_bytes`, `aead::{write_len_prefixed, parse_hex_32}`, `seal::{merkle_leaf_preimage, merkle_node_preimage, find_commit_body_split, is_valid_git_oid_bytes}`:** byte-exact `evalOps` functional correctness + 64 MiB anti-zip-bomb cap, unbounded pair/tuple injectivity, Leaf/Internal and File/Meta domain separation, and commit-body header-spoofing impossibility.
4. **Concurrency, crash-recovery & adversarial testing (`cargo test --all-targets`, 38/38 tests):** 4 Stateright exhaustive BFS models (epoch CAS linearizability, `filter.process` deadlock-freedom, index-first `clean` idempotency, and crash/`SIGKILL`/lost-ACK/forged-remote-ref recovery safety & liveness), `proptest` suites, malicious-server & insider adversarial PoCs (`cli/tests/adversarial.rs`), edge-case matrix (`cli/tests/edge_matrix.rs`), and multi-device E2E suites (`cli/tests/e2e.rs`, `cli/tests/user_workflows.rs`).
