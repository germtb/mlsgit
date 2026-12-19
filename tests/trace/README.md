# External execution traces

Run from the workspace root. Python 3.11+, Git and OpenSSL 3+. `interrupt`, `restart.py` and the refinement mutations need the test-only `cryptography` package. Use debug binaries (isolated mock keychain). Never point this harness at real repositories.

```
make trace
make trace-stress  # separate from routine CI
python3 -B tests/trace/run.py --writers 4 --seed 42 --steps 8 --trace target/42.jsonl
python3 -B tests/trace/run.py --replay target/42.jsonl --trace target/retry.jsonl --minimize
python3 -B tests/trace/run.py --plan rotate rotate edit branch gc --compare
```

- `restart.py` (`make trace-recovery`, Python SQLite `deserialize` required) checks five cuts: before and after batch commit, after image rename, before send with a same-height competitor, and after server acceptance before local finalization. Compare the signed reference history to the OpenMLS 0.9 JSON/SQLite image, live signer, epoch-bound slots, refs and pending snapshot before and after restart. Decrypt only in memory with fixture keys. Replay SQLite rollback on a disposable copy. No production keychain, raw secrets or production debug hooks.
- `mutations.py --refinement` builds three isolated regressions: publish HEAD instead of a requested ancestor, install the device before committing slots, and rebind unstaged bytes during rename. Each must fail with its specific mismatch, not just a nonzero exit. Fetch Cargo dependencies first.
- `hostloss.py` (part of `make trace`) restores a host backup before writes and after an offline rotation. Checks atomic pin republication without new signatures, retention of deleted tips, fail-closed rejection of forked local state, decryption of moved-aside forked files, fresh re-enrollment and pinned `audit --history`.
- `wire.py` (part of `make trace`, POSIX) tees the client stream **before** local `git receive-pack`, parses ref commands, reconstructs thin packs with `git index-pack` and checks every decoded object against the requested history. Compare intent, the pending proposal recorded by Git Trace2, independently verified signed history, and exact transmitted old/new edits even when rejected. Search the stream and decoded objects for random plaintext markers. A deliberately rejected plain Git push must expose the markers. The race pauses a third writer in `pre-receive` while removal wins: the rejected pack's old-key blob is still readable by the removed peer; the next fresh blob must fail. Synthetic local pushes only, not arbitrary transports, partial streams or a proof that marker-free bytes are encrypted.
- JSONL starts with the plan, compaction comparison flag and writer count (2–16, default 2). Replay only these inputs in fresh repos. Keys, object IDs, timing and race winners change. Use separate output paths for parallel jobs. Traces contain synthetic data hashes, group/member IDs, Git IDs, outcomes, timings and costs. Never ship traces as protocol evidence.
- `edit` writes text and binary on main. `peer` hands main to another member. `branch` publishes and deletes a temporary branch. `gc` prunes the remote.
- `rotate` advances while peers stay offline. `race` overlaps every writer's rotation. `mixed` races rotations against branch publications. `fanout` races distinct code commits on separate branches, retries each loser by exact OID, then deletes all those branches.
- `batch` welcomes two devices with ordered fingerprint pins, checks independent joins and a surviving peer, removes both together and publishes new bytes. Invalid pins, duplicates, unknown targets and self-removal must leave the signed log unchanged. Run `python3 -B tests/trace/run.py --plan batch`.
- `churn` races a peer's push against removal, then enrolls a fresh replacement. Retired devices must read all earlier revisions and fail to read each subsequent edit even when given its ciphertext. Replacements must recover the entire history, including deleted branches.
- Setup, a final publication/removal race, audit and destructive restore are fixed. The reducer deletes chunks of plan actions and reruns the same invariant before reporting `.min.jsonl`. It cannot force an OS schedule or shrink setup, payloads or arbitrary process errors.
- `spec.py` reads immutable objects from Git, independently constructs signed epoch and publication payloads, verifies Ed25519 with OpenSSL, independently rebuilds roster roots from full member maps, checks transitions, retention parents, leases and final refs. Each batch has distinct operations. The signed order must fit their observed time intervals; acknowledged writes must appear exactly once, rejected writes never, interrupted writes at most once. This checks observed histories, not every intermediate ref snapshot, MLS internals or split views. For generated repos the checker independently enumerates full positive ancestry at every code publication, verifies first-appearance seal epochs, parents and Ed25519 signatures with OpenSSL. It independently rebuilds mode-bound Merkle roots, checks generated message framing, and compares full block prefixes and epoch numbers. It does not independently decrypt AEAD.
- Plaintext hashes are recorded **before** writing files. Check every generated revision, not just HEAD, through ordinary Git, the active writer, the peer that held access, and a garbage-collected mirror plus archive after deleting device state. `--compare` repeats with compaction forced and checks actual delta depths and recovered hashes. Both encrypted readers share SGitChar; ordinary Git and generated bytes do not.
- `scale.py` gates staging, no-change fetch/sync and audit Git process growth for narrow/wide histories using Trace2, not wall time or total algorithmic cost. A warm `welcome` must avoid reverse walks and listings of prior epoch trees. Reusing the same request after removal must fail without advancing the publication log, both before and after index deletion. Trace2 files are temporary.
- `make trace-mutations` builds four isolated source mutations offline after dependencies have been fetched. A compile failure or unrelated test failure is not a kill. The runner must reject incorrect generated scripts, detect lost edits, truncated restores and a false publication acknowledgement.
- `make trace-disk` uses macOS `hdiutil`. Only the writer's group state is on a disposable 32 MiB HFS+ image. A Git receive hook holds a rotation before or after acceptance while a peer publishes a branch or rotates. Fill the volume or kill the writer before releasing the hook. Check the signed order, remount, recover, verify original bytes and publish again after each of the eight cases. A clean remount is **not** a simulated power failure. Git storage, device caches and physical power loss are outside this test.

## Preservation and independent reconstruction

```sh
make test-long
uv run --no-project --with cryptography==51.0.1 make trace-recovery
uv run --no-project --with cryptography==51.0.1 python3 -B tests/trace/mutations.py --refinement
# Same setup, extended run with multiple interruptions and writer races:
uv run --no-project --with cryptography==51.0.1 python3 -B tests/trace/run.py --writers 3 --plan edit branch interrupt fanout churn peer race interrupt edit gc
```

- `make test-long` uses seed 42 against ordinary Git, checking 200 worktree operations, six history-edit rounds and diverged clones. It is opt-in, not routine CI.
- `make trace-recovery` builds the debug binaries with `fs-faults` and runs the three-writer scenario used in Linux CI. `interrupt` makes the backup writer miss two rotations with an intervening commit, injects `StorageFull` at a key-slot write and exits at MLS DB replacement on retry. Delete the verification index, advance the peer again, recover and republish. Both injection points must fire. No real disk is filled.
- `merge` takes text from one parent and binary from the other after rotating keys. Both blobs must retain their exact parent OIDs. `interrupt` and `merge` are explicit actions so existing seeded plans are unchanged.
- The fault run compares `verify --json` to the independent signed replay for every revision before and after rebuilding the index. Then it deletes the original repos, device state and mock keychain. [composition.py](composition.py) independently opens the generated MLSR1 archive, checks each commitment and direct ladder link, verifies and decrypts commit messages and reconstructs SGitChar files. It is a test oracle, not a recovery command. Use `--compare` to repeat with forced compaction.

## Local adoption benchmark

```
make bench ARGS="--files 100 --history 10 --rotations 2 --repeat 5"
make bench ARGS="--binary --size 1048576 --files 8"
```

- macOS/Linux, debug binaries, isolated keychain, local bare remotes. Native Git then MLSGit, same generated worktree edits. `--history` builds unpublished commits and pushes them together; each repeat then adds one more commit.
- JSONL: wall and child CPU time, Trace2 Git launches by command, repeated-operation median/p95, HEAD content blob bytes and whole-run child RSS high-water mark. No secrets, file contents or persistent instrumentation.
- Not release latency, network measurements, per-operation memory or a controlled cold-cache run. Status may rehash racily timestamped entries. Gate process growth, not timing. Large histories are opt-in.

### Command costs and batching

```sh
cargo fetch --locked
make bench-costs                    # one-file and 100-file edits, push, fetch, sync
make bench-costs ARGS=commits       # peer missed 100 single-commit pushes
make bench-costs ARGS=epochs        # peer missed 100 rotations
make bench-mls-batch                # stock OpenMLS only
```

`costs.py` inserts counters into a temporary source copy and builds offline into `target/measured/history`. No instrumentation or profiling flags in the shipped binaries. Run `python3 -B tests/trace/batching.py epochs --depth 10` to reuse the build. Unix, local remotes and mock Keychain. The offline cases generate the history before timing one fetch, then check publication/epoch pins, branch tip and plaintext.

- Wall and child CPU include Git and its children. Trace2 counts Git starts. Darwin `proc_pidinfo` counts Unix and Mach calls by the measured MLSGit helpers only, not Git. Instrumentation adds work. Counters are not latency thresholds.
- `read_attempts` counts whole-file reads attempted in core. `read_bytes` includes those successful reads and the live signer reads; `write_bytes` counts atomic file payloads. `git_object_bytes` only covers the batch reader. These are not physical disk totals. `file-sync`, `dir-sync` and `rename` count durability calls. `index_tx` and `receive_tx` count explicit transactions, not SQLite internals.
- `load` counts verified index loads. `resolve_storage_key` measures mock credential resolutions. Other counters include database opens, loads, serialization bytes, storage codec output, commit processing, and application signature, AEAD and key-derivation calls. They do not count primitives internal to OpenMLS.

Local macOS samples against `7c37bd9` (before → after). Same offline histories restored for each binary; separate generated edit fixtures. Substantial competing load. Git may rerun filters or maintenance.

| Operation | Git starts | Helper Unix calls | Child CPU ms | Wall ms |
|---|---:|---:|---:|---:|
| Commit one file | 28 → 21 | 3,601 → 3,153 | 508 → 375 | 1,035 → 661 |
| Commit 100 files | 23 → 16 | 4,847 → 4,429 | 502 → 360 | 1,103 → 607 |
| Fetch 100 commits | 24 → 23 | 22,843 → 2,456 | 578 → 630 | 1,321 → 1,388 |
| Fetch 100 epochs | 426 → 29 | 20,996 → 6,959 | 7,324 → 1,323 | 14,855 → 3,675 |

Before single-pass promotion, the batched Git fetch still processed 200 MLS commits (dry-run plus application), performed 200 Ed25519 checks, 102 file syncs and 104 directory syncs. No transaction or durability barriers were removed. Commit replay kept 300 Ed25519 checks. Each open verified store reuses at most 4,096 digest-checked public records of at most 1 KiB each. No cross-command secret cache.

### Single-pass MLS catch-up

`make bench-costs ARGS=epochs` requires one private application per missed commit and one successful durable key transaction. Counts for `file-sync` and `dir-sync` cover explicit MLSGit calls only, **not** SQLite's internal barriers. The disposable checkout index and durable key transaction are separate. Invalidated candidates, revocation and recovery can take the slower path.

On the same two-member, 100-rotation fixture as above, single-pass promotion changed `process_commit` 200 → 100, group loads 2 → 1, codec output 6,038,999 → 3,019,695 bytes, explicit file/directory sync calls 102/104 → 3/5, and helper Unix calls 6,959 → 5,119. Both runs checked 200 Ed25519 signatures. One measured comparison: CPU 1,323 → 991 ms; elapsed 3,675 → 10,425 ms under different competing loads. No elapsed-time improvement established.

### Membership batching experiment

One sponsor, 100 fresh KeyPackages generated and validated outside the timed region. Each chunk calls stock OpenMLS, serializes the Commit and any Welcome, merges and flushes the encrypted DB. Check the final invitee's exporter, reload the sponsor after each phase and remove all invitees. Removing everyone except the sponsor is particularly favorable to batching. Format 5 publishes one homogeneous batch per epoch.

| Batch | Commits per phase | Add CPU ms | Remove CPU ms | Add wire bytes | Remove wire bytes |
|---:|---:|---:|---:|---:|---:|
| 1 | 100 | 2,377 | 2,448 | 15,233,697 | 6,221,031 |
| 10 | 10 | 304 | 251 | 1,897,853 | 567,205 |
| 100 | 1 | 134 | 24 | 561,775 | 2,302 |

Wire bytes are serialized once, not multiplied by recipient count. No Git, publication, journal or network costs. Process CPU includes worker threads.

### Roster scaling (format 5)

`cargo test --locked -p mlsgit-tcb --lib roster::tests -- --nocapture`. Deterministic fixture: fixed-width IDs, four-byte names, one founder rotation. Counts only the JSON roster field and newly allocated content-addressed roster pages, not the entire MLS Commit, epoch object or SQLite writes.

| Members | Full array bytes | Root, count and edit bytes | New pages |
|---:|---:|---:|---:|
| 10 | 1,251 | 279 | 5 |
| 100 | 12,501 | 281 | 7 |
| 1,000 | 125,001 | 280 | 12 |

### Isolated OpenMLS costs

`make bench-mls` (Unix, optimized `history` profile). One sponsor, sequential single-member additions from fresh KeyPackages, no Git or join transport. At each size measure the final add, then three rotations, each followed by an atomic flush, live signer read and independent DB reopen. Compare signing public keys, epochs and exported secrets. `encoded`/`decoded` count JSON bytes at the storage codec, not physical I/O. CPU is process-wide including worker threads; wall time includes scheduling and disk waits.

Local macOS sample, process CPU milliseconds (one add, other columns medians of three; concurrent load):

| Members | Add | Rotate | Flush | Open DB | Load group | Read signer | Rotation encoded bytes | DB bytes |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 10 | 7.45 | 7.15 | 4.82 | 3.58 | 0.56 | 0.137 | 157,919 | 299,142 |
| 100 | 25.46 | 22.89 | 10.67 | 9.20 | 3.21 | 0.219 | 702,762 | 839,814 |
| 1,000 | 214.81 | 196.56 | 59.79 | 59.93 | 26.67 | 0.117 | 5,613,734 | 5,742,726 |

Signer time covers only the fixed-size credential read/open. Git, roster metadata, journal, pin and commitment checks are additional. `scale.py` denies full provider opens during warm add, commit, push, same-epoch peer sync, verify and log. Cold enrollment, epoch changes and recovery may still load OpenMLS.

### Epoch depth

```sh
make bench-epochs ARGS="1 4 12 24"
make bench-epochs ARGS="1 --files 1024"
```

Optimized `history` binaries, two members, local remote, forced compaction, 1 KiB files. Each sample starts after both members fetch. Edit one file, push, fetch on the peer, then time its fast-forward separately and check the resulting HEAD and bytes. Rotate once and fetch that rotation on the peer. `epoch` is the server epoch **before** each operation. Setup rotations are untimed. One additional code commit per sampled depth, not per rotation.

Trace2 counts Git starts, reverse walks (`chains`), tree listings, listings of the target code tree (`destination_scans`) and separate `prev_key.enc` reads (`ladder`). These are not byte or CPU counts. Timing is one local sample, not a latency threshold.

The benchmark rejects historical reverse walks, destination tree listings, and more than one separate epoch-tree listing or ladder command per new epoch. Batched reads inside `cat-file` are not separate Git launches. On the indexed build at depths 1, 4, 12 and 24, Git starts were 7 for add, 18–23 for commit, 41 for push, 23 for fetch-edit, 46 for fast-forward, 39 for rotation and 30 for fetching a rotation. Warm fetch/sync used 13/30. Fast-forward also used 46 at 1,024 files (epoch 1). There were no historical walks or destination scans. Each rotation and its receipt read one new epoch tree and one ladder link. Trace2 does not count individual records read inside one process or Git directory width.

Separate local run (`ARGS="1 24"`, no concurrent test runs): add 89/90 ms, commit 253/278 ms, push 420/433 ms, fetch-edit 248/278 ms, fast-forward 994/732 ms, rotation 863/868 ms. The peer caught up from epoch 2 to 24 between samples. Use the work counts, not these individual timings, as the regression check.

Format 3 baseline `a39e6d9`, Git starts with one file:

| Operation | Epoch 1 | 4 | 12 | 24 |
|---|---:|---:|---:|---:|
| Warm fetch | 13 | 13 | 13 | 13 |
| Warm sync | 27 | 27 | 27 | 27 |
| Add | 25 | 34 | 58 | 94 |
| Push | 63 | 75 | 107 | 155 |
| Fetch one edit | 45 | 57 | 89 | 137 |
| Fast-forward after fetch | 175 | 229 | 373 | 589 |

Fast-forward ran 13 epoch walks and five ladder walks: `13 × (E + 1)` epoch tree listings and `5 × E` ladder reads. At epoch 24 these accounted for 445 of 589 starts. At epoch 1 with both 1 and 1,024 files, three additional listings targeted the exact destination tree (before merge, post-merge hook, final verify). Commit counts varied with Git invoking the filter again. Batching subprocesses alone would not eliminate historical work.

### No-change fetch

```
cargo build --locked --bins
python3 -B tests/trace/replay.py --files 128 --depth 16 --dirs 8 --batch 8 --repeat 3
```

One 4 KiB file per initial path, one changing path per commit, full replacements, one push per batch. Fetch once, GC, then measure unchanged fetches. `--baseline /path/to/old/target/debug` alternates helpers on the same packed repo. Compare Git launches and median wall/CPU time; timings are not CI thresholds.

### Large signed history

```
make bench-history FILES=1 DEPTH=2000
make bench-history FILES=1000 DEPTH=1000
make bench-history FILES=20000 DEPTH=1000  # 20 million logical content appearances
make bench-merkle
```

- Optimized `history` profile, isolated mock keychain, local SHA-1 repositories, one member at epoch zero. No WAN or interactive keychain cost.
- At depths 1, 10, 100, 1000 and the requested final depth, publish a signed batch, pack it and time real `git fetch --no-auto-maintenance origin` first extending the verified prefix (objects already local), then with unchanged pins. `REPEAT` (positive odd, default 1) sets final-depth samples. Report the median and raw `(seconds, Git launches, ls-tree calls)` tuples. Each fetch starts a fresh helper, not a cold OS cache.
- `appearances` sums content file counts over reachable commits. `fsck_s` and the median of three native Git fetches on a separate no-checkout clone are controls, not MLSGit verification.
- Setup bypasses ordinary commit hooks, push verification and checkout. It uses production encryption, message boxes, incremental trie updates and signatures. Git checks the reachable commit, merge and file-change counts. Timings measure replay, not the user action creating the commit.
- `bench-merkle` times 1,024 replacements, insertions and deletions separately and checks that deleting the inserts restores the original root. No Git I/O, path discovery or decryption.
- `roots_only` is an independent Python check on the edit, flat and merge fixtures, **not a fetch speedup**. It holds the reachable objects in memory, checks Git IDs, rebuilds the first Merkle tree, then requires the root Git tree to be byte-identical except for the last `hot` OID. It compares each updated root with the embedded seal. It does not verify signatures, membership, AEAD, freshness or publication order.

### Format 3: verified prefix and compressed trie

Local `mixed`, 20,000 files, 1,000 commits, 10 merges, 23,193 objects, concurrent test load. Objects were already local. Extending from 100 to 1,000 commits took 1.353 s. Unchanged fetch took 0.377/0.382/0.410 s (native median 0.128 s). All sampled depths used 12 Git starts and no `ls-tree` or MLSGit history walk on a hit. This measures neither many MLS epochs nor checkout.

In-memory mean per replacement/insertion/deletion: 9.1/8.3/7.9 µs at 20,000 paths and 11.3/11.4/11.7 µs at 100,000. Not end-to-end Git costs.

## Historical measurements (format 2, superseded)

### Before incremental replay

Local macOS, Git 2.54, optimized binaries with mock keychain. One timed fetch per cell; some runs overlapped with builds and other benchmarks. Illustrative, not CI thresholds. Baseline `e6d1744` rebuilt full roots in both setup and fetch.

| Files | 1 commit | 10 | 100 | 1,000 | 2,000 |
|---:|---:|---:|---:|---:|---:|
| 1 | 0.47 s | 0.56 s | 1.31 s | 7.20 s | 16.51 s |
| 1,000 | 1.02 s | 1.10 s | 12.55 s | 54.47 s | — |
| 20,000 | 1.12 s | 4.04 s | 31.56 s | 476.67 s | — |

- At 1,000 commits: 1,036 Git launches irrespective of width. The wide fixture has 20 million content appearances but only 23,213 reachable objects. Native no-change fetch took 0.25 s; the root-only experiment matched all 1,000 roots in 0.53 s (medians of three). Neither does MLSGit's full verification.
- For fixed positions, 999 edits cost 14,985 internal hashes after initialization.

### Incremental replay

A fixed-position edit now costs `ceil(log₂ n)` internal hashes after initialization. Replay still checks each historical commit and scans the directory entries along changed paths. A flat directory can be linear in its width. At this stage layout changes and merges rebuilt in full; see the later churn results below. A cold reader still authenticates distinct content. No across-command cache.

On the same 20,000-file workload, incremental fetch measured 1.295, 1.061, 1.045 and 1.316 seconds at depths 1, 10, 100 and 1,000 respectively. All four used 36 Git processes, including four `ls-tree` calls. At depth 1,000 the independent root check matched all 1,000 roots (14,985 internal hashes for 999 updates). Native Git took 0.054 s on that run. These are separate local runs, not a latency guarantee or a benchmark of layout churn.

### Churn cases

```bash
for c in edit flat add delete rename merge; do
  make bench-history CASE="$c" FILES=20000 DEPTH=100 REPEAT=3
done
make bench-history CASE=edit FILES=20000 DEPTH=1000 REPEAT=3
make bench-history CASE=mixed FILES=20000 DEPTH=1000 REPEAT=3
```

`FILES` is the minimum width. Static inputs are 128 bytes, grouped in directories of about 100 files except in `flat`. `DEPTH` counts all reachable code commits, not just first parents.

- `edit` (default): change one root file. `flat`: same edit, all content at the root.
- `add` / `delete`: add or remove one path per step before the fixed paths in sort order. Width goes from `FILES` to `FILES + DEPTH − 1` or the reverse.
- `rename`: move one unchanged plaintext between opposite ends of the sort order and re-encrypt at every step. Git sees a deletion and an addition.
- `merge`: from one base, repeatedly make two divergent edits to the same file and a two-parent resolution. `DEPTH = 3k + 1` gives `k` merges.
- `mixed`: per 100 commits, add and remove a transient file, move one file away and back, and merge one pair of divergent edits. Other changes are ordinary edits. Use a multiple of 100 commits.

### Before churn-aware replay (`90b476a`)

**No-change fetch, 100 commits.** Local macOS, Git 2.54, optimized mock-keychain build, three final samples per case, run sequentially. Time is a local observation, not a CI threshold. `add` and `delete` have 2,004,950 file appearances each; the others have 2,000,000.

| Case | Median | Range | Git starts | `ls-tree` |
|---|---:|---:|---:|---:|
| Grouped edit | 1.12 s | 1.00–1.20 s | 36 | 4 |
| Flat edit | 2.70 s | 2.61–2.79 s | 36 | 4 |
| 33 merges | 4.84 s | 4.17–6.59 s | 135 | 103 |
| 99 additions | 8.02 s | 7.77–8.51 s | 234 | 202 |
| 99 renames | 9.91 s | 8.51–12.69 s | 234 | 202 |
| 99 deletions | 15.87 s | 12.05–23.07 s | 234 | 202 |

The flat case scans wide Git directories without more launches. A single-parent layout change lists the current tree and its parent; a merge lists all three trees. Additions and deletions triggered the same work counts. The timing spread does not establish that deletion itself costs more.

**1,000 commits, same 20,000-file minimum.** The matched `edit` control took 2.66 s (1.57–2.95 s), 36 Git starts and four tree listings. `mixed` took 6.41 s (5.96–7.44 s), 166 starts and 134 listings. The latter is consistent with four baseline listings, 80 for 40 layout changes, 30 for ten merges and 20 for ten additional rebuilds when the previous traversal snapshot differs in layout from the current tree despite an unchanged parent layout. Do not compare timing ratios against the earlier single-sample run.


### Churn-aware replay

Stable layouts use point updates even with multiple parents. Layout changes rebuild Merkle levels from verified leaf hashes rather than loading every file again. The benchmark now rejects growth in `ls-tree` calls relative to the first publication in **every** case. This does not assert logarithmic layout changes: rebuilding still processes all leaf hashes, and a changed flat Git directory still requires a scan.

Local flat-directory profile: 100 decodes and drops of a sorted 20,000-entry synthetic SHA-1 tree fell from 1.08 s to 0.10 s. An isolated allocator probe counted 500,028 vs 40,014 allocation calls per decode (including vector growth). Formatting all OIDs alone took 0.94 s per 100 trees in the old code. Replay now keeps raw OIDs until a path needs inspection. These isolated measurements exclude Git, I/O and cryptography.

Same 20,000-file, 100-commit cases, median and range of three local no-change fetches. Every row used 35 Git processes and three `ls-tree` calls. These are separate runs under variable machine load, not paired latency guarantees.

| Case | Median | Range |
|---|---:|---:|
| Grouped edit | 1.14 s | 1.14–1.45 s |
| Flat edit | 1.88 s | 1.65–1.92 s |
| 33 merges | 1.20 s | 1.09–1.25 s |
| 99 additions | 2.24 s | 1.65–2.76 s |
| 99 renames | 1.82 s | 1.76–1.91 s |
| 99 deletions | 3.03 s | 3.01–3.89 s |

At 1,000 commits the matched `mixed` case took **1.58 s** (1.50–1.79 s), 35 Git starts and three listings, down from 6.41 s, 166 starts and 134 listings. Native Git took 0.05 s. This fixture exercises ten merges and forty layout changes; it is not a bound on arbitrary history or the time to create a commit.
