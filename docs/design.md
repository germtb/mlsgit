# MLSGit Design

End-to-end encrypted Git combining **`SGitChar`** ([IACR 2025/1208](https://eprint.iacr.org/2025/1208)) with **MLS (RFC 9420)** via `openmls`.

**Device loss:** [One healthy enrolled survivor](guarantees.md#device-loss-one-healthy-survivor) can welcome replacements. An offline archive restores covered files only. [One credential and Git](credential.md) is deferred.

## 1. Core Contributions

1. **Dynamic group key lifecycle (`sgit` §6 open problem):** Replaces `sgit`'s static owner-managed ACL (`f_acs`) with hybrid RFC 9420 MLS (`0x004D`: X-Wing `ML-KEM-768 + X25519` for post-quantum confidentiality + classical Ed25519 for authenticity) — dynamic member add/remove, post-removal future-epoch confidentiality, and dual-key post-compromise security (PCS) via leaf key updates.
2. **Zero external infrastructure (Git as Delivery Service):** MLS `KeyPackage`s, `Welcome`s, and `Commit`s travel as ordinary files/branches over standard `git push`/`git pull`.
3. **Silent & agent-proof Git integration:** Standard `git` commands (`add`, `commit`, `diff`, `pull`, `merge`, `rebase`, `cherry-pick`, `push`) work natively while `gpg.program`, `pre-push`, and `git-remote-mlsgit` block plaintext **file** and **commit-message** leaks (including `git commit --no-verify`; commit messages are encrypted automatically by the CLI Layer-5 `commit-msg` hook).

**Protocol layers plus authenticated publication:**
1. **Layer 1 — Group Key Agreement (`openmls` over dumb queue `refs/mlsgit/epoch`):** All MLS state stays locally in `~/.mlsgit/groups/<gid>/mls.sqlite` (whole-DB RFC 8452 `aes-gcm-siv`, `MLSE4`). Exports `(E, epoch_secret[E], live_roster)`.
2. **Layer 2 — History Ladder (`prev_key.enc` + signed `epoch_meta.json` on `refs/mlsgit/epoch`):** Linearly chains `prev_meta_hash`, pins `genesis_oid` (`C_0`) in `.mlsgit/config.toml`, and wraps `epoch_secret[E-1]` under `epoch_secret[E]` with `secret_commitment`. Exports `(secrets[0..E], verified_rosters[0..E])`.
3. **Layer 3 — SGitChar Data Plane (`mlsgit-tcb`, Lean 4 verified):** Pure zero-I/O TCB (`HKDF`/`AEAD` framing, `>= 256B` power-of-two bucket-padded `SGitChar` hash-chained deltas, SHA-256 `MerkleDAG` with file modes, non-malleable `CommitSeal` v3) — completely ignorant of MLS and commit messages.
4. **Layer 4 — Stateless Payload Crypto (`tcb/src/box_env.rs` → `mlsgit box`/`unbox`):** One stateless encrypt/decrypt primitive (`>= 256B` bucket-padded, sender-separated AEAD + Ed25519 leaf sig + injective `box_aad`) using Layer 2's keys. Zero custom Git refs, zero logs, zero DB.
5. **Layer 5 — Clients (`mlsgit` CLI hooks/`log`/`rebase -i`, `mlsgit-client`):** Our CLI's `commit-msg` hook automatically encrypts commit messages via Layer 4 `box` and `mlsgit log`/`rebase -i` decrypt via `unbox`; external clients build PR reviews/issues/chat on top of Layer 4 `box`/`unbox` or regular encrypted Git branches.

**[Publication](publication.md):** `refs/mlsgit/publications` serializes destination changes with membership transitions. The Git adapter in `core/src/ops/publication.rs` coordinates the layers. MLS does not know about Git branches.

**Crate split (compiler-enforced layering):**
- **`publication/` (`mlsgit-publication`):** Canonical signed transitions, first-parent replay state and atomic push plans. Depends on the TCB, not OpenMLS or private storage.
- **`tcb/` (`mlsgit-tcb`, pure Rust):** Pure, zero-I/O Trusted Computing Base. Zero Git, filesystem, SQLite, or OS Keychain dependencies.
- **`core/` (`mlsgit-core`):** Protocol engine only — OpenMLS `MLSE4` adapter (`mls.rs`), linear `refs/mlsgit/epoch` + `prev_key.enc` + `epoch_secrets.d` (`epoch_log.rs`, zero upward dependency on Layer 3), isolated crash/partition recovery (`recovery.rs`), pure policy (`policy.rs`), Git filter/merge/airlock plumbing, unified `sign`/`verify`/`audit`, and Layer-4 `box`/`unbox`. Zero transport-proxy or interactive-CLI UX code.
- **`recovery/` (`mlsgit-recovery`):** Client archive format and `mlsgit-recover` reader depend on the TCB, not `core`, SQLite or OpenMLS. The `mlsgit-backup` adapter in `cli/` bridges the local journal to this format.
- **`cli/` (`mlsgit` + `git-remote-mlsgit`, Git integration):** Layer-5 shell strictly on top of `mlsgit-core` — Clap CLI (`main.rs`), `commit-msg` hook + `mlsgit log` / `mlsgit rebase` UX (`ux.rs`), and the `git-remote-mlsgit` verify-before-decrypt transport proxy (`remote_helper.rs`). Biometrics, desktop vault UX, and backup enrollment live in external clients (`mlsgit-client`).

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
                                                      │     mls.sqlite (whole-DB MLSE4 SIV) +  │
                                                      │     epoch_secrets.d/ (append-only)    │
                                                      └───────────────────┬────────────────────┘
                                                                          │
                                                      Layer 1+2: (secrets[0..E], rosters[0..E],
                                                                  membership history)
                                                                          │
                                                                          ▼
                                                      ┌────────────────────────────────────────┐
                                                      │ LAYER 3+4 TCB (mlsgit-tcb, Lean 4)     │
                                                      │  ├─ Padded SGitChar SIV deltas         │
                                                      │  ├─ CommitSeal v3 + MerkleDAG (gpgsig) │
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
- **Host access and MLS membership are independent.** The Git host decides who can update refs. MLSGit has no privileged administrator, voting key or quorum. The [offboarding progress theorem](publication.md#offboarding) assumes effective host enforcement and eventual service; cryptographic checks do not rely on the host to vouch for a signer or hide ciphertext.
- **Peer membership, no quorum:** Any active member can evict peers or sign unusable control-plane data. An intact journal can repair missing ladder rungs on a later honest advance. It cannot repair invalid MLS commits, invalid publications or divergent MLS transcripts. Preserve both copies before re-enrollment or re-initialization; a new group does not restore old history.
- **Zero-server post-removal epoch-freeze tradeoff (intentional non-goal):** Because the untrusted Git host serves `refs/mlsgit/epoch`, a hostile host colluding with a removed member can withhold the removal epoch from another active member until that member syncs past it (confirm the post-removal `epoch_authenticator` out-of-band if an active host-collusion freeze is in scope).
- **Pre-init commits on migrated repos (intentional):** `mlsgit init` on an existing repo encrypts the current tree and all subsequent commits; pre-init commits remain plaintext (use `mlsgit audit --history` to verify zero pre-init plaintext, or start from a fresh repo).
- **Active first-join MITM & split-view equivocation require out-of-band comparison (inherent E2EE boundary):** Like Signal/WhatsApp without a trusted PKI, `mlsgit` cannot prevent an active Git host from MITMing unverified onboarding or serving partitioned views on its own; security against active MITM relies on users comparing fingerprints out-of-band (`mlsgit welcome <id> --expect-fp <kp-fp>`, `mlsgit join --expect-member-fp <welcomer-fp>`, or comparing commit SHAs / `epoch_authenticator`s).

### Security Guarantees
- **Post-quantum confidentiality / classical authenticity:** IND-CPA `>= 256B` bucket-padded `SGitChar` hash-chained (`prev` SHA-256) file encryption (Layer 3) + Layer-4 stateless `box`/`unbox` (`>= 256B` padded, used automatically by CLI `commit-msg` hook & `mlsgit log`/`rebase -i`). Layer 1 X-Wing (`ML-KEM-768 + X25519`) + 256-bit AEAD protects the backward key ladder against harvest-now-decrypt-later (HNDL) quantum adversaries; signatures (`MLS`, `EpochMeta`, `CommitSeal`, `box`) remain classical Ed25519 (forging signatures requires an active real-time CRQC, not HNDL).
- **Commit integrity:** A seal authenticates content and parents, not a branch name or review approval. A separate publication signature binds branch intent (§7). Stateless audit needs independent group and genesis pins to detect full repository replacement.
- **Removal:** Protection starts for each writer when it adopts the epoch excluding the last device controlled by the departing person. A frozen writer can still publish under an older key. Later detection cannot undo disclosure.
- **Key rotation:** `update` replaces MLS leaf and signing keys, not the local `StorageKey`. Same-user processes with access to the unlocked agent are trusted. A leaked storage key can decrypt subsequent database snapshots obtained by the attacker.

### Explicit Boundaries & Known Limitations
- **Metadata:** File paths, directory structure, pushed branch names, Git author/committer headers, timestamps, and bucketed sizes remain visible to the Git host (`SGitChar` file blocks, commit messages, and `mlsgit box` payloads are all `>= 256B` power-of-two bucket-padded).
- **Stateless Layer 4 (`box`/`unbox`) `--allow-removed` trade-off:** Layer 4 has no checkpoints or collab refs. Reading historical `box` envelopes signed by a rotated or removed member requires `--allow-removed`, which disables post-removal/post-PCS anti-backdating for standalone Layer 4 envelopes; anchor envelopes inside `CommitSeal`-signed commits if historical anti-backdating is required.
- **Object IDs:** Publication links use the repository object format. SHA-1 repositories still rely on Git object collision resistance. SHA-256 repositories require host support.
- **Scope:** All code branches and lightweight tags use one rule. `welcome/*` is reserved for untrusted KeyPackage requests, never code. Use one canonical origin.
- **Read boundary on `git pull`/`checkout`:** Use `mlsgit::<url>` remotes (`git-remote-mlsgit`, auto-configured when on `PATH`) to verify `refs/mlsgit/epoch`, `CommitSeal`, and MerkleDAG *before* updating remote-tracking refs or smudging files to disk; `mlsgit sync` fetches remote refs and verifies the checked-out branch *before* fast-forwarding the working tree; raw Git URLs bypass transport validation. New post-merge hooks reuse the exact pinned destination or fall back to full HEAD verification. Existing `verify` hooks remain safe but still scan the tree.
- **Fresh unjoined clones & server-generated commits:** Plaintext airlocks (`$GIT_DIR/info/attributes`, hooks, `gpg.program`, `<git_dir>/mlsgit/group_id`) activate once `mlsgit init` or `mlsgit join` initializes a checkout. Server-side web-UI commits (GitHub/GitLab web merges/edits) lack `CommitSeal` and are intentionally rejected; merges must be performed locally.

---

## 3. Cryptographic Stack

Unmodified upstream primitives only:

- **MLS:** `openmls` + `openmls_libcrux_crypto` (HACL*/F* verified primitives) + `openmls_basic_credential` + `openmls_sqlite_storage`
- **Ciphersuite:** `MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519` (`0x004D` — X-Wing hybrid `ML-KEM-768 + X25519`, 256-bit ChaCha20-Poly1305, SHA-256, Ed25519, backed by Cryspen's formally verified `libcrux-ml-kem`; defends the entire backward key ladder against harvest-now-decrypt-later)
- **Symmetric AEAD:** RFC 8452 AES-256-GCM-SIV (`aes-gcm-siv`, nonce-misuse resistant) uniformly across Layers 2 (`prev_key.enc`), 3 (`SGitChar` blocks), 4 (`box`/`unbox`), `mls.sqlite` (`MLSE4`), and `epoch_secrets.d` (epoch-bound slots)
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
epoch_meta.json             # signed epoch, prev_meta_hash, prev_auth, auth, secret_commitment, roster root/count/edit
commit.mls                  # RFC 9420 MLS Commit transitioning E-1 -> E (for E >= 1)
prev_key.enc                # AEAD(HKDF(secret[E], gid, E), secret[E-1]) backward key ladder (for E >= 1)
welcome.mls                 # atomic HPKE Welcome for new member (when epoch adds a member)
```

Local `$GIT_DIR/info/attributes` (non-overridable by tracked `.gitattributes`) locks `* -text filter=mlsgit diff=mlsgit merge=mlsgit` (and repo-local `core.autocrlf = false`) so Windows Git never mangles `\n` delta separators and attackers cannot inject plaintext exemptions via tracked `.gitattributes`.

### Local Only (never tracked)

```text
~/.mlsgit/groups/<group_id_hex>/   (override with MLSGIT_HOME)
  mls.sqlite                # whole-DB AES-256-GCM-SIV encrypted OpenMLS SQLite store (`MLSE4`)
  epoch_secrets.d/<epoch>   # singleton AES-256-GCM-SIV slot
  epoch_secrets.d/batch.sqlite # durable multi-epoch slots (not the checkout index)
  identity.toml             # member_id, name, group_id, public_key, keychain_account, evicted_at_epoch
  sync.lock                 # exclusive lock for concurrent filter auto-sync

<git_common_dir>/mlsgit/    (per-checkout)
  group_id                  # local immutable group_id pin (blocks config.toml deletion fail-open)
  # Publication pin: refs/mlsgit/publications in the local Git ref database.
  gpg-sign.sh / .cmd        # repo-local gpg.program wrapper -> `mlsgit filter gpg`
```

- **Initialization:** Run exclusively in one checkout. Preflight the staged index and existing attributes before creating the founder. A local `initializing` file records the durable founder for retry. Create both genesis refs in one Git transaction. Reconcile metadata and hooks, then install the encrypted staged entries with a single `update-index --index-info`. A retry recognizes authenticated current ciphertext. No automatic rollback of config edits; an interruption before the intent file can leave unused private state. Git's own stale-lock recovery rules still apply.
- **Admission vs. checkout:** A verified Welcome, complete ladder and exact signed default-branch history admit the device. A file-open failure still fails `join`, but retains membership and the attachment marker. `mlsgit sync` can process later epochs and retry the published branch without another Welcome. Checkout requires a readable tip and a safe fast-forward; save conflicting local edits first. Signing and membership changes stay blocked until attachment completes.
- **Re-enrollment:** The removed generation remains readable. A fresh KeyPackage, identity and journal live in `next/` under that generation. The completed identity write selects it only after the Welcome, ladder and target history checks. An interrupted attachment resumes with `join`. Keep previous generations and matching credential-store accounts; the whole directory is private, including `next/`.
- **At rest:** `mls.sqlite` is one atomic `0600` file. The independently encrypted `MLSE3 || nonce(12) || AES-GCM-SIV(storage_key, nonce, sqlite_bytes, AAD="mlsgit-sqlite-v3")` body remains readable by itself. Active writes prepend `MLSE4 || nonce(12) || sealed TLS Ed25519 keypair(68+16)`. Its separate AAD is `mlsgit-live-v1\0 || body_length_u64be || body_header(17) || body_tag(16) || epoch_commit_oid`. No signer in the checkout index or key journal. Unprefixed stores use the original path until a verified epoch write.
- **Warm Git:** read both ends of that same file (134 bytes), authenticate the signer against the exact epoch object, check the roster and local identity, then check the authenticated journal slot against the signed commitment. A missing or invalid prefix or slot requires full OpenMLS validation. An unchanged epoch does not exempt new code from signed publication replay. The fast path authenticates the selected credential, not the unread SQLite interior; MLS advancement still opens the whole database and verifies the live group. No protection against rollback of all local state and pins together.
- **Key access:** `filter.rs` is completely stateless against Git's own immutable index blobs (zero on-disk filter cache). `mlsgit` checks an optional `0600` client key agent at `${MLSGIT_HOME:-~/.mlsgit}/agent.sock` (`GET`/`PUT` → fails closed on `LOCKED` or `NOTFOUND` when reachable; falls back to OS Keychain only when `agent.sock` is absent). Test-key env overrides (`MLSGIT_TEST_KEY_HEX`, `MLSGIT_MOCK_KEYCHAIN_DIR`) are compiled out of release builds.
- **Zero plaintext exceptions:** Every tracked content file is encrypted (no remote plaintext-allowlist downgrade surface). Only the strict hardcoded metadata whitelist (`.mlsgit/{config.toml,.gitattributes,README.md}`, `.gitattributes`, `.gitignore`) is unencrypted and hashed into `MerkleDAG` (`LeafKind::Meta`).
- **Immutable backward key ladder & Decryption Monotonicity (`refs/mlsgit/epoch` + `epoch_secrets.d`):** Each epoch commit `C_E` wraps `epoch_secret[E-1]` under `epoch_secret[E]` in `prev_key.enc` and signs `epoch_meta.json` (binding `prev_meta_hash`, `secret_commitment`, `roster`, `commit.mls`, `welcome.mls`, and `prev_key.enc`). `C_0`'s OID is pinned as `genesis_oid` in `.mlsgit/config.toml`, and `refs/mlsgit/epoch` enforces strict fast-forward ancestry. Before OpenMLS ever advances `mls.sqlite` past epoch `E-1`, existing commitment-verified secrets are persisted into the append-only `epoch_secrets.d` journal (cold reconstruction uses `merge_decryptable_epochs`) — guaranteeing a poisoned `prev_key.enc` never bricks live epoch `E` *or* shrinks historical decryption (`S_before ⊆ S_after`) for existing members.
- **Local journal layout:** Singleton files and rows in `epoch_secrets.d/batch.sqlite` use the same 12-byte nonce and sealed 32-byte key with 16-byte tag. A batch commits all missing slots in one SQLite rollback-journal transaction (`synchronous=EXTRA`) before installing the advanced MLS image. The epoch numbers are public, keys never enter SQLite in plaintext. AAD is `mlsgit-epoch-secret-v2` + NUL + epoch (big-endian u64). Authenticate the slot and check its commitment against the indexed epoch metadata before use. A missing slot can fall back to the verified ladder; a malformed or conflicting slot fails closed. Full backup export still requires every slot.
- **Upgrade:** the next journal write copies any existing `MLSK1` file (`epoch_secrets.enc`) into independently durable slots before removing it. Repeated writes require identical values. Back up the whole group directory, not just the old file. Do not alternate old and new binaries on this state.
- **Multi-device & OpenMLS-independent secret journal:** Each laptop/device joins as its own MLS leaf (`mlsgit join` / `welcome`) for independent revocation (`mlsgit remove <device-id>`) and is the recommended disaster-recovery model (restoring a stale solo backup from before a self-authored `update`/`welcome`/`remove` hits OpenMLS `OwnPrivateMessage`). Local `~/.mlsgit/groups/<gid>/epoch_secrets.d/` persists every verified 32-byte `epoch_secret[E]` outside OpenMLS (AES-256-GCM-SIV under `StorageKey`) before making the advanced device cursor durable, protecting existing members against poisoned `prev_key.enc` rungs; external Layer-5+ client vaults own key-backup and offline recovery flows outside the protocol core.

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
- **External threads (`box --prev`):** A client can hash the exact parent envelope bytes, authenticate each link and compare the chain to a trusted head. `unbox` does not walk links. A later reply only establishes order relative to that reply, not that a comment predates removal. That requires a head independently anchored by the removal boundary. Treat unanchored historical comments as undated.

---

## 7. Integrity, Unforgeability, & Plaintext Airlocks

Mirrors `sgit`'s `MerkleDAG(f_ct, f_acs)` embedded in every commit's `gpgsig` header (`CommitSeal` v3, `#[serde(deny_unknown_fields)]`, strict Ed25519 `verify_strict`) via `commit.gpgsign = true` + `gpg.program`:

- **Content leaves:** `SHA-256(0x00 || 0x01 || lp("mode:path") || SHA-256(ciphertext_blob))`
- **Metadata leaves** (strict hardcoded whitelist: `.mlsgit/{config.toml,.gitattributes,README.md}`, `.gitattributes`, `.gitignore`): `SHA-256(0x00 || 0x02 || lp("mode:path") || SHA-256(blob))`
- **Compressed sparse tree:** route on `key = SHA-256(path)` (exact path bytes, MSB first). A terminal is `SHA-256(0x03 || key || leaf)`. Split at the first differing bit. A fork is `SHA-256(0x01 || left || right || bit_u8 || prefix_32)`; zero all prefix bits from the split onward. No empty children or duplicate padding. The signature domain is `mlsgit-seal-v3`; SGitChar, MLS, envelope versions and MLSR1 are unchanged.
- **Commit-time airlock (`mlsgit filter gpg`):** Blocks plaintext files, plaintext commit messages (ordinary and Git revert envelopes use the same signed sender, context and epoch checks), symlinks/submodules, and unwhitelisted `.mlsgit/*` files even on `git commit --no-verify`, `merge`, `rebase`, `cherry-pick`, and `amend`.
- **Read-boundary protection:** `$GIT_DIR/info/attributes` overrides tracked `.gitattributes`, and `post-checkout` / `post-rewrite` hooks run `mlsgit verify HEAD` (use `mlsgit::<url>` for strict verify-before-decrypt).
- **Named tips:** `audit branch` and remote verification require the exact published destination. `verify HEAD` also permits local work; use audit for release authorization. An OID or range is a history query, not proof of branch intent.
- **First publication:** Walk every newly reachable commit against the preceding publication. Validate config, roster, signatures, Merkle root, message and freshness. Reused commits derive their authorization from the original publication, not the latest key. A stateless audit needs both refs and independent group/genesis pins.

---

## 8. Protocol Flows & Concurrency

- **Epoch changes:** `welcome`, `remove` and `update` publish the signed epoch and log together. Keep the sender database before sending and reconcile lost ACKs by first-parent inclusion. A concurrent winner requires a refresh and retry.
- **Fetch:** Joined clients fetch publication objects and validate the epoch chain before updating local pins. The helper checks advertised destinations against replay before exposing code branches to Git. Raw Git URLs bypass this boundary.
- **Encrypted 3-way merges:** `merge.mlsgit.driver` decrypts `base`/`ours`/`theirs` into `0600` temp files under `<git_dir>/mlsgit/tmp/`, runs `git merge-file`, and re-encrypts the result (including encrypted conflict markers).
- **Onboarding (`welcome/<member_id>` + atomic `refs/mlsgit/epoch`):** All `mlsgit` `KeyPackage`s and founder leaf nodes use non-expiring `Lifetime::init(0, u64::MAX)` (and `join_from_welcome` uses `skip_lifetime_validation()`) so long-lived repos and multi-year commit replays never hit OpenMLS's 90-day wall-clock expiry. Joiner pushes `.mlsgit/pending/<id>.kp` (`--no-gpg-sign`); member runs `mlsgit ls` + `mlsgit welcome <id> --expect-fp <kp-fp>` (publishing `commit.mls` + atomic `welcome.mls` in one `refs/mlsgit/epoch` commit); joiner runs `mlsgit join --expect-member-fp <welcomer-fp>` (verifies `staged.welcome_sender()`, `genesis_oid`, full epoch chain, and the published default branch and seals before smudging), deletes `welcome/<id>`, installs `$GIT_DIR/info/attributes` + hooks, decrypts working tree, and verifies `HEAD`.

---

## 9. Formal Verification & Assurance Stack

Three orthogonal layers enforced in `.github/workflows/verify.yml` (Ubuntu, macOS, Windows), with explicit model boundaries:

1. **Formally verified primitives (`openmls_libcrux_crypto`):** HACL*/F*-extracted Curve25519, Ed25519, SHA-256, HKDF, ChaCha20-Poly1305, and `libcrux-ml-kem` (X-Wing `ML-KEM-768 + X25519`) inside OpenMLS, plus RFC 8452 `aes-gcm-siv` across Layers 2/3/4 and `mls.sqlite` (`MLSE4`).
2. **Unified untrusted-host symbolic protocol proofs — Tamarin Prover (`formal/mlsgit.spthy`, 2-core capped):**
   - **Stateless CI `mlsgit audit` vs stateful member `mlsgit verify`:** Stateless CI (`mlsgit audit --expect-group-id --expect-genesis`) has zero MLS group keys and verifies the Ed25519-signed `refs/mlsgit/epoch` chain + commit seals against member-signed rosters, whereas **full RFC 9420 RatchetTree-to-roster derivation** requires a stateful member (`mlsgit sync` / `mlsgit verify`) holding `mls.sqlite`.
   - **Zero trusted-host axioms & zero `!ActiveE1Signer` shortcuts** (all `meta0..meta2`, commits, welcomes, `box` envelopes, and ladder blobs come strictly from Dolev-Yao `In(...)`).
   - `formal/mlsgit.spthy` checks onboarding, key rotation, ladder commitments, post-removal secrecy and box authentication. `formal/publication.spthy` separately checks exact signed intent and retirement with an exposed former key. `formal/history.spthy` separately checks post-removal key wrapping and archival exposure. These are not a composed proof.
   - **Explicit boundary:** `formal/mlsgit.spthy` is a **fixed 3-epoch linear symbolic model (`E0 -> E1 -> E2`)** with a single honest epoch author `$A`, depth 0–1 Git ancestry, and symmetric encryption abstracting TreeKEM/HPKE. It does **not** model unbounded epochs, multi-member epoch-freeze partitions, concurrent CAS races, `SGitChar` delta chains, `unbox --allow-removed`, or Git I/O plumbing in `core/`.
3. **Extracted Production-Rust TCB Proofs — hax (Charon + Aeneas) → Lean 4 (`tcb/proofs/lean/`, `make lean`, zero `sorry`, no admitted proofs):** Checks **44 extracted Rust entry points** from `mlsgit-tcb`. See [guarantees and assumptions](guarantees.md) for composition boundaries.
   - **Extracted `protocol::{same_bytes, valid_translation, common_prefix, append_new_epochs, archive_offset, append_archive_key, worktree_action}`:** exact byte comparisons, validation of decoded delta scripts, exact commit-wide epoch collection from parent prefixes, MLSR1 slot writes and reads, and checkout classification.
   - **Extracted `protocol::walk_import`:** [first-publication authorization](publication.md#code-ancestry-proof) for arbitrary finite parent graphs and histories. The extracted loop, commit decision and freshness guards are checked; Git, the replay set implementation and evidence collection are adapter obligations.
   - **Extracted `protocol::validate_key_never_resurrected` (Anti-Resurrection — Big Theorem P):** proves exact iff contiguity across `refs/mlsgit/epoch` rosters (`∀ a < b < c, present[a] = true → present[b] = false → present[c] = false`), blocking retired-key re-welcome backdating bypasses across `verify_epoch_chain` and `welcome`.
   - **Extracted `archive::validate_prev_key_bundle_bytes` (Self-Healing Ladder Canonicality — Big Theorem O):** proves non-empty 40-byte `(epoch_u64_be || secret_32B)` framing with every record epoch `< epoch` and strictly descending order (zero duplicate, out-of-range, or reordered repair entries).
   - **Extracted `seal::{canonical_signed_commit_split, unindent_gpgsig_block}` (Total Signed-Commit Non-Malleability — Big Theorems M & N + `signed_commit_total_non_malleability`):** proves bit-for-bit parser injectivity for **both SHA-1 (`gpgsig`) and SHA-256 (`gpgsig-sha256`) Git repos** directly over the extracted Rust commit-header parser — any two raw Git commit buffers yielding equal `(unsigned_payload, unindented_gpgsig)` are **bit-for-bit identical** (`raw1 = raw2`), for a fixed object format.
   - **Extracted `protocol::{check_epoch_tree_canonical, canonical_epoch_commit_bytes}` (Non-Malleability Theorems J & K):** proves exact iff canonicality of `refs/mlsgit/epoch` Git trees (`100644` modes, zero duplicates/unknowns, exact blob presence blocking 0-byte optional blobs) AND full 4-tuple injectivity of canonical `refs/mlsgit/epoch` Git commit bytes (`tree_oid, has_parent, parent_oid, epoch_decimal`).
   - **Extracted `box_env::{pad_plaintext_bytes, unpad_plaintext_bytes, box_aad_bytes}` & `delta::block_aad_bytes`:** power-of-two `>= 256B` bucket spec + exact round-trip `unpad(pad(m)) = Ok(m)`, full 7-tuple injectivity for `box_aad_bytes`, and **full 8-tuple injectivity for `delta::block_aad_bytes`** (`version, kind, group_id, file_path, epoch, seq, has_prev, prev`).
   - **Extracted `protocol::{decide_recovery_action, merge_decryptable_epochs}` (Theorems H & L):** proves crash/partition recovery safety (accepted own commit never rolls back; forged divergent ref or offline stale ref never rolls back) AND **multi-step sync Decryption Monotonicity** (`multi_step_sync_decryption_monotonicity` in `PublicationBridge.lean`: every initial or supplied epoch survives any finite sequence of successful extracted Rust merges). `historical_coverage` combines this with publication retention: a previously published tip remains rooted and all supplied epoch dependencies remain covered. This assumes verified inputs, complete object storage and durable journal writes; it does not prove the I/O adapter or plaintext reconstruction.
   - **[Incremental roster](publication.md#roster):** uniqueness by checked insert/replace/delete on the member-ID trie. `validate_roster_unique` remains a proved full-list specification, not a runtime scan.
   - **Extracted `protocol::{bytes_eq_32, verify_commit_decision, verify_epoch_chain_decision, verify_unbox_decision, unwrap_ladder_decision, verify_join_decision, publication_step, verify_outgoing_epochs_decision}`:** panic-freedom and exact iff decision invariants over real 32-byte arrays, epoch-chain tables, publication CAS, and outgoing commit/message/blob push freshness.
   - **Extracted `delta::apply_ops_bytes`, `aead::{write_len_prefixed, parse_hex_32}`, `seal::{merkle_leaf_preimage, merkle_node_preimage, find_commit_body_split, is_valid_git_oid_bytes}`:** byte-exact `evalOps` functional correctness + 64 MiB anti-zip-bomb cap, unbounded pair/tuple injectivity, Leaf/Internal and File/Meta domain separation, and commit-body header-spoofing impossibility.
   - **Explicit boundary:** Lean 4 covers `mlsgit-tcb` functions under their stated contracts — **not** the `core/` Git subprocess, filesystem, or `remote_helper.rs` glue that computes inputs to those functions.
4. **Concurrency, crash-recovery, chaos fuzzing & adversarial testing (`cargo test --all-targets`):**
   - **Stateright:** Two abstract models, the recovery model, the attachment restart model (`core/tests/attachment.rs`, two files, production worktree classification, abstract I/O) and the [publication model](publication.md). Publication replay exercises the production CAS guard. Separate real Git tests race two writers and interrupt an epoch change after server acceptance.
   - **Real Git filter:** test the actual clean function over independently encrypted HEAD/index states and edits. Exact index plaintext wins, then exact authenticated HEAD during reset, otherwise edits use the index as their delta base. The fault suite combines partial staging, stash, rotation, interrupted conflict resolution, merge and rebase aborts.
   - **Differential Git tests:** run identical seeded edits and Git commands against ordinary and encrypted checkouts. Compare success/refusal, branch, status, worktree, file modes, index stages, HEAD and the top stash (including its index). Ignore different object IDs, protocol metadata and driver-specific conflict labels. Seeded history rounds rename and delete files, cherry-pick both commits and revert them. Independent clones diverge, reject stale pushes and reconcile by merge or rebase. Fixed cases check conflict aborts and interrupted rotation.
   - **Family-wide Hostile-Host Non-Malleability Suite (`hostile_host_malleability_all_six_wire_formats_rejected`), real-binary randomized chaos invariant fuzzer (`cli/tests/chaos_fuzzer.rs`), `proptest` suites, malicious-server & insider adversarial PoCs (`cli/tests/adversarial.rs`), edge-case matrix (`cli/tests/edge_matrix.rs`), and multi-device E2E suites (`cli/tests/e2e.rs`, `cli/tests/user_workflows.rs`).**

---

### External trace checks

[Trace runner](../tests/trace/README.md): test-only plans describe operations, never synthetic publication records. Compare the signed history with independently observed calls and refs. Compare pre-commit plaintext hashes with plain Git, both devices and offline restores. The log proves neither user intent nor filesystem durability. No production trace or protocol change.

### Filesystem fault injection and crash model

- Checkouts share the OpenMLS database, not their publication indexes. Catch-up checks the actual device epoch inside the verified suffix and starts there. It confirms the current key before stepping and each successor key before another step or final flush. Cold resolution uses the same verified chain and ladder result for admission and repairs; journal-only keys never count as public ladder coverage.
- A combined fault test interrupts two retries (journal write and database replacement), drops the disposable index, advances a peer and checks intermediate plaintext, staged and unstaged edits, then a new rotation from the recovered device.

`make faults` runs on Linux CI and locally on Unix. Only debug builds with `fs-faults` compile the injector. It intercepts the shared atomic writer, durable unlink and the send/accept boundaries. Faults are scoped to a child command and selected by operation plus filename, or by event number. No key bytes or file contents are recorded.

- **Real processes:** exit without destructors or inject `StorageFull` / I/O errors. Check staged vs unstaged bytes during init, request retry, mixed attachment, Welcome and KeyPackage consumption, removal on both sides of acceptance, multi-epoch catch-up (including a damaged backward ladder), interrupted rollback and delayed publication. A second clone shares the same state directory while the writer pauses before send, then the writer dies. Check the owner backup and retry both clones.
- **Sender recovery:** only the pre-send snapshot may supply a delayed own commit. Rollback never rewrites it. Retry finalization for both the next and already-installed epoch before deleting the snapshot. Tests publish the original signed proposal after rollback or while the parent DB is restored but the ref is still tentative. In the second schedule a peer advances again and sender restoration crashes before signer repair. Restart must still sign, push and pass audit. The bounded recovery model must reject both re-stashing a restored parent and skipping finalization of an installed sender DB.
- **Stateright:** replay the rotation trace with early or delayed persistence of renames/unlinks. For the other traces project each required write and its first dependent action (e.g. durable join backup before replacing the KeyPackage DB). Check every prefix of those projections. Removing the directory barrier must produce a counterexample. This checks ordering, not completeness of the observed traces or arbitrary process interleavings.
- **Extended sweep:** `make faults-full` runs fresh fixtures for each event and applicable fault mode on rotation and nine lifecycle traces. The two-checkout race uses a separate fixed schedule. The sweep is not routine CI.
- **Initialization boundary:** retry covers private-state writes before tracked configuration and index migration. Git operations, later metadata writes and Keychain creation are not one transaction. An interrupted attempt can leave orphaned state or Keychain entries.
- **Limits:** the model tracks storage ordering, not the actual contents of sectors. The subprocess tests check bytes but do not turn off the machine. Neither covers all Git/SQLite internals, arbitrary kernel failures, Windows directory durability, hardware write caches or physical power loss. A storage-level crash harness is still needed for those claims.

### Recovery boundary

- **Checkout correctness belongs in core.** A valid signature authenticates bytes, not whether the author intended to commit them. A checkout-local `attaching` marker records the verified destination before filter installation. `join` and `sync` resume unfinished materialization. Only replace exact ciphertext; skip exact plaintext; stop on changed or missing files. Keep edits separately before retrying. Do not edit or switch branches concurrently with attachment. The worktree and Git directory must support atomic rename between them. File replacement is atomic, not a simultaneous switch of the entire tree.
- **Verification is not a worktree comparison.** `verify HEAD` checks the committed tree and refuses an incomplete attachment. A local checkout hook may visit a previous published tip of the same branch to allow fast-forwarding, without changing the publication pin. `verify HEAD` still rejects that behind tip as current. For an interrupted checkout from before the marker existed, save edits, clone again and reattach. Already published double-encrypted content requires restoration from a known-good revision.
- **Back up the whole graph.** `audit main` replays the global log, including retained tips of deleted branches. Missing unrelated history can block audit or index reconstruction even when `verify HEAD` succeeds using a verified prefix. Restore missing objects from a complete copy, not by dropping log entries. Preserve both custom refs, all reachable objects and the trusted pins. Run `git fsck --full` on an isolated restore and check actual plaintext against known bytes. A current file may need keys from several epochs because of its deltas.
- **Reserve device, not a cloned identity.** Enroll a separate MLS leaf while a writer is healthy. Keep it independently protected, enrolled and periodically tested. A reserve that has not authored subsequent epoch advances can catch up given intact history. It has full member privileges and is not escrow. Losing all usable leaves or their matching Keychain/vault keys may be permanent. Restoring device and Git snapshots from incompatible points can fail in either direction.
- **Durability is conditional.** Sensitive state writes sync file contents before rename and the containing directory afterwards on Unix. The sender snapshot must be written before network publication. This is not an atomic transaction across Git, Keychain and the filesystem. Windows has no equivalent directory barrier here. Process interruption tests do not simulate power loss; filesystem, controller and device crash testing is still required.
- **Client recovery:** [MLSR1](../recovery/README.md) exports verified content keys under an independent recovery key. The offline reader checks an explicitly supplied blob ID and decrypts the original path, not branch authority or freshness. Backup scheduling and off-device custody remain client responsibilities. `epoch_secrets.d` alone is neither a recovery kit nor a membership backup.

## 10. Future Hardening Possibilities (Out of Core)

Potential higher-layer extensions deliberately kept out of the current protocol core to preserve minimalism and simplicity:

- **Possible freeze warning:** A signed heartbeat could flag unexpected silence, but a host can partition writers or suppress the log. Silence is not proof; detection is not guaranteed.
- **Solo-developer disaster recovery & offline archival decryption outside core (Layer 5+ / client vault):**
  - *Today:* Multi-device enrollment (adding a second laptop/phone/offline device as its own MLS leaf) is the recommended recovery model. Restoring a stale solo backup of `~/.mlsgit/` + Keychain from *before* a self-authored epoch advance (`update`/`welcome`/`remove`) hits OpenMLS `OwnPrivateMessage` (a solo user staying at epoch `0` never hits this, since no self-authored epoch commits exist).
  - *Archive coverage:* `mlsgit-backup` requires every journal secret through the local epoch and checks each commitment. This avoids depending on an intact backward ladder during restore. It cannot recover future keys or restore membership. A filesystem backup without its matching Keychain key is insufficient.
  - *Alternative static recovery key:* A Layer-5 wrapper could optionally wrap `epoch_secret[E]` under a static out-of-band recovery public key (paper/passphrase/YubiKey) on each epoch commit, trading zero manual backup updates for a single permanent offline recovery key.
- **Local `StorageKey` rotation & in-agent crypto (Layer 5+):** Rotating the OS Keychain / vault `StorageKey` on `mlsgit update` and moving `MLSE4`/journal sealing inside `agent.sock` rather than returning raw key bytes on `GET`.
- **Ciphersuite & wire-format evolution:** Versioned migration from draft `0x004D` once IETF finalizes PQ MLS ciphersuites, and single-framed binary blocks to reduce storage overhead.

### Known Operational & Protocol Limits

Explicitly accepted boundaries (not hidden bugs):

- **Branch intent:** The publishing member authorizes a specific ref change. This does not imply peer review. Authorized rewrites and deletions change current tips without expunging retained history.
- **Contention:** All writers share one publication CAS. Stale operations must retry. Atomic ref updates do not prevent object transmission before rejection, or a host maintaining split views.
- **Retention:** Every published tip remains reachable through the log. Deleting a branch or force-pushing cannot purge sensitive data. Rotate leaked secrets independently.
- **Blob size:** Newly encrypted file blobs must be strictly below 100 MiB after JSON, Base64URL, tags and delta separators. Over-limit chains compact into one new base. The four-byte length prefix makes 64 MiB minus four bytes the largest full plaintext before jumping to a 128 MiB padding bucket. Reading older history retains the 64 MiB reconstruction limit. No LFS or guarantee about total pack size or lower host limits.
- **Plaintext control-plane & delta metadata (Design Axiom 4):** `epoch_meta.json` on `refs/mlsgit/epoch` is plaintext (exposing rosters, member names, public keys, epoch history, and membership history), and block headers expose `epoch`, `seq`, `kind`, `path`, and bucketed sizes.
- **Git object & workflow limits:** Migrated repos cannot `git checkout`/`git bisect` pre-init plaintext commits; symlinks, submodules, annotated tags, and web-UI merges are rejected; exact `git mv` operations from HEAD can round-trip through the top stash; commit complex renames before stashing; multiple local clones sharing `~/.mlsgit/groups/<gid>/mls.sqlite` should run `mlsgit sync` in Clone B after advancing an epoch in Clone A.
- **Airlock setup:** `init` and `sync` configure `origin` for the helper. A custom `core.hooksPath` overrides local hooks. Raw pushes are not publications.
- **Hosting:** Require atomic updates, both custom refs, full history and the matching helper. Preserve both custom refs in backups.
- **Offline write lockout on unresolved `.bak` & large-repo `join` cost:** If an epoch push fails indeterminately (`mls.sqlite.bak` remains), `clean`/`sign_commit`/`box` fail closed until the next online `mlsgit sync` (prevents encrypting under an unconfirmed epoch); `join` replays the public history and opens every file at the target tip before checkout.
- **Archival:** OpenMLS 0.9, draft suite `0x004D` and internal JSON storage have no migration path. Preserve compatible binaries and test restores before upgrades.

## Publication protocol

[Wire format, verification boundaries and operational requirements](publication.md).
