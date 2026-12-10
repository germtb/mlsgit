# MLSGit Design

End-to-end encrypted Git combining **`SGitChar`** ([IACR 2025/1208](https://eprint.iacr.org/2025/1208)) with **MLS (RFC 9420)** via `openmls`.

## 1. Core Contributions

1. **Dynamic group key lifecycle (`sgit` §6 open problem):** Replaces `sgit`'s static owner-managed ACL (`f_acs`) with RFC 9420 MLS — enabling dynamic member add/remove, forward secrecy after removal, and post-compromise security (PCS) via leaf key updates.
2. **Zero external infrastructure (Git as Delivery Service):** MLS `KeyPackage`s, `Welcome`s, and `Commit`s travel as ordinary files/branches inside the Git repository over standard `git push`/`git pull`. No key server or separate Delivery Service is required.
3. **Silent & agent-proof Git integration:** Day-to-day operations (`git add`, `git commit`, `git commit --no-verify`, `git diff`, `git pull`, `git merge`, `git rebase`, `git cherry-pick`, `git push`) work natively without wrappers, while `gpg.program` and `pre-push` airlocks prevent accidental plaintext leaks.

**Scope & crate split:**
- **`tcb/` (`mlsgit-tcb`, ~830 lines):** Pure, zero-I/O Trusted Computing Base (HKDF/AEAD framing, `SGitChar` exact delta codec, `EpochKeyArchive`, SHA-256 `MerkleDAG`, strict `CommitSeal` parser). Zero Git, filesystem, SQLite, socket, or OS Keychain dependencies.
- **`core/` (`mlsgit-core`):** OpenMLS + `libcrux` SQLite adapter, Git filter/merge/hook plumbing, OS Keychain/Touch ID + RAM agent, and deduplicated ops (`group`, `integrity`, `session`, `hooks`).
- **`cli/` (`mlsgit`):** Thin Clap CLI entrypoint. Web viewer is out of scope for now.

---

## 2. Threat Model & Boundaries

**Adversary:** Controls the Git server (read, inject, delete, reorder objects and refs) and may compromise or be a revoked member.

**Security guarantees:**
- **Confidentiality:** IND-CPA file encryption; `SGitChar` append-only encrypted deltas hide edit positions and operations.
- **Repository unforgeability & integrity:** Only current authenticated MLS group members can produce valid signed commits; file deletion, modification, path swapping, or history rewriting is detected.
- **Forward secrecy (post-removal):** Removed members cannot derive future epoch secrets or decrypt new epochs.
- **Post-compromise security (PCS):** Members rotate leaf keys via `mlsgit update` (MLS `SelfUpdate`).

**Explicit boundaries (inherent to an untrusted Git server):**
- **Authentication Service (first-join MITM / rogue-Welcome):** A malicious server could swap a joiner's `KeyPackage` OR inject a rogue-group `Welcome` with the same `group_id`. Mitigated via **mutual out-of-band fingerprint verification**: existing members verify the joiner's KeyPackage fingerprint in `review`/`welcome`, and joiners verify an existing member's signing-key fingerprint via `mlsgit join --expect-member-fp <fp>` (printed by `init`/`welcome`/`ls`).
- **Equivocation (split-view):** A malicious server can serve divergent linear histories to different members until they compare commit/epoch hashes. Local `max_verified_epoch` detects monotonic epoch rollbacks on `HEAD`.
- **Metadata:** File paths, sizes, commit timestamps, and member counts remain visible.
- **History access:** New members receive past epoch secrets via `epoch_keys.enc` to read Git history; removed members retain access to pre-removal epochs (unavoidable without rewriting Git history).
- **Fresh unjoined clones:** Git never runs remote config/hooks on `git clone`. Plaintext airlocks activate once `mlsgit init` or `mlsgit join` configures `.git/config` and hooks in a checkout (shared automatically across linked git worktrees).

---

## 3. Cryptographic Stack

Unmodified upstream primitives only:

- **MLS:** `openmls` + `openmls_libcrux_crypto` (formally verified HACL*/F* crypto primitives) + `openmls_basic_credential` + `openmls_sqlite_storage`
- **Ciphersuite:** `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` (`0x0001`)
- **Symmetric AEAD:** AES-256-GCM (`aes-gcm`)
- **KDF / Hashing:** HKDF-SHA-256 (`hkdf`, `sha2`)
- **Signatures:** Member's MLS Ed25519 signing key (verified strictly against the authenticated MLS roster)
- **Exact text diffing:** `similar` (deterministic coalesced char-level edit scripts with strict bounds + 64 MiB cap)

---

## 4. Identity & Group Addressing

- **`group_id`:** 16 random bytes generated once at `init`, stored base64-encoded in `.mlsgit/config.toml` and used as the MLS `GroupId`. Never derived from local paths.
- **`member_id`:** 16 random bytes (32 hex chars) generated once at `init`/`join`.
- **MLS `BasicCredential`:** Canonical JSON `{"member_id":"...","name":"..."}`. All roster lookups match on `member_id` (or `signature_key`), never display `name`.
- **KeyPackage fingerprint:** `SHA-256(key_package_tls_bytes)` displayed as grouped hex during `review`/`welcome`.

---

## 5. Repository Layout

Strict separation between **public/ciphertext tracked files** and **private local state**. Private keys and MLS `GroupState` are **never** committed to Git.

### Tracked in Git (`.mlsgit/`)

```text
.mlsgit/
  .gitattributes            # "* -filter !diff !merge"
  config.toml               # version, group_id, cipher_suite, compaction_threshold
  epoch_keys.enc            # encrypted archive of epoch secrets {0..E}
  commits/
    00000001.mls            # MLS Commit (TLS bytes) transitioning epoch 0 -> 1
    00000002.mls            # MLS Commit transitioning epoch 1 -> 2
  pending/                  # transient, lives on welcome/<member_id> branch only
    <member_id>.kp          # TLS-encoded MLS KeyPackage
  welcome/                  # transient, lives on welcome/<member_id> branch only
    <member_id>.mls         # TLS-encoded MLS Welcome (HPKE-encrypted to joiner)
```

No `.mlsgit/group/state.b64`, no `.mlsgit/members/*.toml`, and no `.mlsgit/merkle.toml`:
- The **OpenMLS ratchet tree** is the sole authenticated member roster.
- Commit seals live inside Git's native `gpgsig` commit header (matching `sgit` Figure 6's `f_tag`), avoiding merge conflicts and surviving `merge`/`rebase`/`cherry-pick`.

### Local Only (never tracked)

Persistent per-group state lives outside `.git/` so `rm -rf repo && git clone` or multiple checkouts on the same machine never lose MLS keys (`mlsgit attach` re-binds any fresh clone):

```text
~/.mlsgit/groups/<group_id_hex>/   (override with MLSGIT_HOME)
  mls.sqlite                # openmls_sqlite_storage DB — EVERY row AES-256-GCM-SIV encrypted at rest
  identity.toml             # member_id, name, group_id, public_key, keychain_account, require_touchid, evicted_at_epoch, max_verified_epoch
  sync.lock                 # exclusive lock for concurrent filter auto-sync

/tmp/mlsgit-<hash>.sock     # 0600 RAM-only unlock agent socket (kept <104B for macOS sun_path limit)

<git_common_dir>/mlsgit/    (per-checkout)
  gpg-sign.sh               # repo-local gpg.program wrapper -> `mlsgit filter gpg`
  cache/                    # local (plaintext, ciphertext) cache for delta computation
```

Disaster recovery & multi-machine access:
- **Second live device:** Link via standard `mlsgit join --name <device2>` (separate MLS leaf key per laptop).
- **Offline / disaster recovery (`mlsgit backup` / `mlsgit restore`):** Exports `{identity, storage_key, mls.sqlite}` encrypted with **Argon2id + AES-256-GCM** (AAD bound to `group_id` + random salt) so you can store it in a password manager and restore onto a replacement machine.

### Cross-Platform Keychain & Biometric Unlock (`core/src/keychain.rs`)

- **Encrypted at rest:** `EncryptedJsonCodec` encrypts every SQLite key and value as `MLSE1 || nonce(12B) || AES-256-GCM(storage_key, nonce, json, AAD="mlsgit-sqlite-v1")` using a deterministic HKDF-derived SIV nonce so SQLite primary-key lookups work natively while zero plaintext secrets ever hit disk.
- **OS Keychain (`keyring` v4):** The 32-byte `storage_key` lives in macOS Keychain (`apple-native`), Linux Secret Service (`zbus`), or Windows Credential Manager (`windows-native`).
- **Biometrics (unsigned-binary compatible):** macOS uses `LocalAuthentication` (`LAContext` Touch ID / Watch / passcode via `macos_touchid.m`), Linux uses `fprintd-verify` if installed, Windows uses Windows Hello (`UserConsentVerifier`).
- **Agent-friendly sessions:** `mlsgit unlock [--ttl 28800]` prompts biometrics once and caches `storage_key` in RAM inside a detached `0600` Unix-socket agent (loopback + 256-bit token on Windows) so coding agents run git commands silently until expiry or `mlsgit lock` (which zeroizes RAM immediately). Sensitive ops (`welcome`, `remove`) re-prompt biometrics when `require_touchid = true`.

---

## 6. Key Derivation & `SGitChar` Data Plane

### Key Schedule

1. **Epoch secret** (32 bytes, per MLS epoch `E`):
   ```text
   epoch_secret[E] = MlsGroup::export_secret("mlsgit-epoch-secret", &[], 32)
   ```
2. **Per-file encryption key** (32 bytes):
   ```text
   file_key = HKDF-SHA256(
       ikm  = epoch_secret[E],
       salt = file_path_utf8_bytes,
       info = "mlsgit-file-key" || group_id_bytes || E.to_be_bytes()
   )
   ```
3. **Epoch archive key** (32 bytes):
   ```text
   archive_key = HKDF-SHA256(
       ikm  = epoch_secret[E_current],
       salt = group_id_bytes,
       info = "mlsgit-epoch-archive" || E_current.to_be_bytes()
   )
   ```

### Epoch Key Archive (`.mlsgit/epoch_keys.enc`)

- Wire format: `E_current (u64 BE) || nonce (12B) || AES-256-GCM(archive_key, AAD = "mlsgit-archive-v1\0" || group_id || E_current, JSON({epoch -> b64url(secret)}))`.
- Re-encrypted under `E_current` on every epoch transition (`welcome`, `remove`, `update`).

### Ciphertext Chain Format (`SGitChar`)

Blocks are URL-safe base64 JSON separated by `\n---MLSGIT-DELTA---\n`:

```json
{ "v": 1, "kind": "base|delta|binary", "path": "src/main.rs", "epoch": 3, "seq": 0, "iv": "...", "ct": "..." }
```

- **AEAD AAD:** `"mlsgit-block\0" || v || kind || group_id || file_path || epoch_be64 || seq_be64`.
- **UTF-8 text files:** base block + appended char-level `diff-match-patch` deltas, compacted after `compaction_threshold` deltas.
- **Binary files (non-UTF-8):** encrypted whole as `kind = "binary", seq = 0`.
- **Fail-closed `smudge`:** rejects plaintext or tampered/path-swapped blocks.
- **Plaintext `git diff` / `git show`:** `diff.mlsgit.textconv` reads `path` from block 0 and decrypts read-only for display.

---

## 7. Integrity, Unforgeability, & Plaintext Airlocks

Mirrors `sgit`'s `MerkleDAG(f_ct, f_acs)` embedded in every commit's `gpgsig` header via `commit.gpgsign = true` + `gpg.program = .git/mlsgit/gpg-sign.sh`:

### Merkle Tree (SHA-256, domain-separated)

- **Content leaves:** `SHA-256(0x00 || "file\0" || path || "\0" || SHA-256(ciphertext_blob))`
- **Metadata leaves** (`.mlsgit/config.toml`, `.mlsgit/epoch_keys.enc`, `.mlsgit/commits/*.mls`, `.gitattributes`):
  `SHA-256(0x00 || "meta\0" || path || "\0" || SHA-256(blob))`
- **Internal nodes:** `SHA-256(0x01 || left || right)` (odd node duplicated).

### Embedded `CommitSeal` (PGP-armored JSON in `gpgsig`)

```json
{ "v": 1, "group_id": "...", "epoch": 3, "author_id": "...", "parents": ["..."], "file_count": 12, "root_hash": "...", "sig": "..." }
```

**Signed payload:**
```text
SHA-256("mlsgit-seal-v1\0" || group_id || 0x00 || epoch_be64 || author_id || 0x00 || parents_len || parents... || root_hash || 0x00 || SHA-256(unsigned_commit_object))
```

### Two-Layer Plaintext Airlock

1. **Commit-time (`gpg.program` = `mlsgit filter gpg`):** Runs on `git commit`, `git commit --no-verify`, `git merge`, `git rebase`, `git cherry-pick`, and `git commit --amend`. Refuses to sign (aborting the commit) if any content blob in the tree is plaintext/invalid ciphertext or any private file is present.
2. **Push-time (`pre-push` hook = `mlsgit filter pre-push`):** Scans every commit about to be pushed and rejects the push if any commit lacks a valid MLS-roster seal or contains plaintext/private files (catches `--no-gpg-sign` bypasses).

### Verification (`mlsgit verify [rev]`) — Fail-Closed

1. Extract `gpgsig` and exact unsigned commit payload via `git cat-file commit <rev>`.
2. Check `seal.group_id == local_group_id` and `seal.parents == commit_parents`.
3. Look up `seal.author_id` strictly in the **authenticated OpenMLS roster** (zero fallbacks).
4. Validate every content blob in `<rev>`'s tree is authentic ciphertext, recompute SHA-256 `MerkleDAG`, and assert exact match.
5. Verify Ed25519 signature using the roster member's `signature_key`.

---

## 8. Protocol Flows & Concurrency

- **Linear MLS epochs on `main`:** `welcome`, `remove [--reencrypt]`, and `update` snapshot `mls.sqlite` + `HEAD` before advancing `E → E+1` and pushing `main`. If Git rejects a non-fast-forward push (concurrent epoch change), local `mls.sqlite` and `HEAD` roll back atomically.
- **Silent `git pull`:** When `smudge`/`clean`/`verify` sees newer sequential commits in disk, `origin/<main>`, or `FETCH_HEAD`, it acquires `.git/mlsgit/sync.lock` and applies authenticated MLS commits into `mls.sqlite` before decrypting. Removed members and forged commits fail closed.
- **Encrypted 3-way merges (`sgit` §4.3):** `merge.mlsgit.driver` decrypts `base`/`ours`/`theirs`, runs `git merge-file`, and re-encrypts the result (including encrypted conflict markers on conflict so `smudge` stays fail-closed). Clean merges and conflict resolutions are sealed automatically via `gpg.program`.
- **Onboarding (`welcome/<member_id>`):** Joiner pushes `.mlsgit/pending/<id>.kp` (`--no-gpg-sign`); existing member inspects fingerprint via `review` and runs `welcome <id>` (pushes Commit on `main`, then HPKE-encrypted `.mlsgit/welcome/<id>.mls` on `welcome/<id>`); joiner runs `mlsgit join [--expect-member-fp <fp>]` to join OpenMLS, verify welcomer fingerprint, switch to `main`, verify `epoch_keys.enc` history without overwriting it, delete `welcome/<id>` locally & remotely, install git config/hooks, decrypt working tree, and verify `HEAD`.

---

## 9. Formal Verification & Assurance Stack

Verified across all four layers used for TLS 1.3, Signal, WireGuard, and RFC 9420 MLS (automated in `.github/workflows/verify.yml`):

1. **Formally verified crypto primitives (`openmls_libcrux_crypto`):** Cryspen's HACL*/F*-extracted Curve25519, Ed25519, SHA-256, HKDF, and AES-GCM inside OpenMLS.
2. **Symbolic protocol proofs — Tamarin Prover (`formal/mlsgit.spthy`, 10/10 verified):** Unbounded inductive epoch chains (`Add`, `Remove`, `Update`), delta chains, locked-laptop disk-theft safety (`Steal_Locked_Disk` without OS Keychain), post-removal forward secrecy, PCS, and commit/delta unforgeability. Directly surfaced the rogue-group Welcome injection attack (fixed via `--expect-member-fp`).
3. **Computational cryptographic proofs — CryptoVerif (`formal/mlsgit.ocv`, all queries proved):** Concrete game-hopping advantage bounds (`Pprf`, `Penc`, `Pencctxt`) for IND-CPA left-or-right confidentiality (`query secret b [cv_bit]`) and repository unforgeability (`VerifyAccept ==> AuthorCommit`).
4. **Rust code & concurrency verification:**
   - **AWS Kani (`tcb/src/kani_proofs.rs`, `core/src/kani_proofs.rs`, 6/6 verified):** Symbolic proof of length-prefixed framing injectivity, panic/overflow-free delta application, Git OID validation, `pkt-line` roundtrip/safety, 256-bit storage key hex roundtrip, and archive header parsing directly on production Rust code.
   - **hax (Charon + Aeneas) → Lean 4 (`tcb/proofs/lean/`, `make lean`):** Extracts pure `mlsgit-tcb` Rust functions directly from the Rust AST into Lean 4.35 (`MlsgitTcb/Extraction/Funs.lean`) with **10 zero-`sorry` machine-checked unbounded theorems** in `MlsgitTcb/Verification/ProofObligations.lean` (total & bounded `hex_nibble`, full `parse_hex_32` loop invariant + wrong-length rejection, short-buffer `header_epoch_checked` rejection, full `apply_one_op` + `apply_ops_bytes` inner/outer loop invariants proving end-to-end panic-freedom and the 64 MiB anti-zip-bomb bound for arbitrary-length edit scripts, and unbounded `< 2^32` length-prefixed framing injectivity).
   - **Stateright (`core/tests/model_check.rs`):** Exhaustive BFS model checking of concurrent Git-as-DS CAS epoch races/rollbacks/evictions and `filter.mlsgit.process` deadlock-freedom.
   - **Fuzzing & adversarial E2E (`fuzz/`, `core/tests/proptests.rs`, `cli/tests/adversarial.rs`):** 4 libFuzzer + ASAN targets, `proptest` suites, and 10 real malicious-Git-server attacks.
