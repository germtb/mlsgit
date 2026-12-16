# Recover files without restoring an MLS member

`mlsgit-backup` exports **content keys only**. `mlsgit-recover` reads one encrypted Git blob at a time, without an MLS database, signing keys, network access or the original OS account. Neither changes the protocol. Keep a separate enrolled reserve to continue the group.

## Backup

1. Keep a full Git mirror, including `refs/mlsgit/{epoch,publications}`. Record trusted revision IDs and the paths and blob IDs you want to recover. `git rev-parse HEAD:src/main.rs` gives a blob ID after verifying the checkout.
2. Generate a **random 32-byte key** per repository in an independent vault. Keep an off-device copy separate from the archive. This is not a password; there is no password stretching. The tools accept 64 hex characters on stdin, not arguments or environment variables.
3. From a healthy, synced checkout root, write a **new** archive outside the repo. Example with a separately mounted key file:

```sh
mlsgit-backup /backups/project-001.mlsr --remember < /vault/project.key
```

`--remember` optionally caches that key in the OS credential store and prints a new account ID. Omit it for vault-only use. Later, use `--keychain ACCOUNT` instead of stdin. A local Keychain cache is **not** an independent backup.

4. Compare the reported group, genesis, epoch tip and coverage with the intended snapshot. Export again on each adopted MLS epoch (including welcome, removal and rotation). More commits in the same epoch need newer Git objects, not newer keys. No automatic refresh. Keep the last tested archive until a new one passes a restore drill.

## Restore

From an isolated local mirror, with the original repo-relative path and the **trusted full blob ID**, not a branch name:

```sh
umask 077
mlsgit-recover /backups/project-001.mlsr < /vault/project.key
mlsgit-recover /backups/project-001.mlsr "$blob" src/main.rs < /vault/project.key > recovered.tmp
```

Use a fresh output path: the shell truncates it before the reader runs. Check exit status and compare known plaintext bytes. The reader checks the Git hash, SGitChar chain, path and authenticated encryption before emitting bytes. No filters, checkout, or log replay. A missing unrelated object need not prevent reading an intact blob. A supplied ID does **not** establish author, branch, completeness or freshness. Use normal verification for those claims. This does not restore commit messages, membership or signing authority.

## MLSR1 (repository format 2)

- Authenticated public header: ASCII `MLSR1`, 16 raw group-ID bytes, one byte `N` (40 or 64), then genesis and last covered epoch commit IDs (each `N` lowercase hex bytes).
- 12-byte random nonce, then AES-256-GCM-SIV ciphertext and 16-byte tag. AAD is the entire header. Plaintext is consecutive 32-byte epoch secrets from 0 through the last covered epoch, inclusive. No MLS private state.
- The writer verifies the pinned signed chain and every journal commitment. It decrypts and compares the temporary archive before publishing without overwriting an existing file. The reader needs neither the ladder nor any refs. Archive plus recovery key grants historical content access; protect both.
- `make recovery-test` runs a real restore after writer loss and garbage collection of the control plane. Keep a compatible reader alongside long-term backups.
