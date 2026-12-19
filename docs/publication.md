# Authenticated publication — repository format 5

`refs/mlsgit/publications` replaces `EpochMeta.checkpoints`. There is no fallback to earlier formats. The log starts at the pinned MLS genesis commit. The first code push atomically creates the publication, epoch and destination refs.

The log is a first-parent chain of canonical Git commits with an empty tree and fixed metadata. Each body is compact `Signed` JSON (`publication/src/lib.rs`). Ed25519 signs `mlsgit-publication-v1` followed by a NUL byte and canonical transition JSON. The first parent is the previous publication. A non-deletion has a second parent equal to the retained code or epoch commit. Never use all-parent reachability to test log extension.

## One rule for every code branch

- `CommitSeal` authenticates content and authorship. It does not authorize a branch update.
- `refs/mlsgit/publications` orders branch and MLS changes together. No special case for `main`, `master`, release or feature branches.
- Pin a publication genesis bound to the group and epoch genesis. Persist the last accepted publication OID locally; require extension, not just a higher sequence number.
- Sign a canonical, domain-separated transition binding group, exact previous publication OID, current epoch OID, signer and operation. Branch operations bind the full ref name and old/new OIDs (including absence). Epoch operations bind the exact successor epoch OID. Authorize against the **preceding** roster.
- Replay into a branch map and epoch tip. Accept advertised tips only for their exact destinations in that state. A server moving a signed topic commit to another branch lacks the required publication. An authorized publisher can deliberately promote it; this is not a review quorum.
- Walk code parents until reaching an OID already verified in this replay. Do not subtract the publication log with `git rev-list --not`: its fixed timestamps can make Git return old, already published ancestors after several epoch changes.
- First publication of new content must validate its seals, ancestry and outgoing freshness against the epoch floor (latest removal or rotation, or `0` across pure additions; extracted `next_freshness_floor`). Pure `welcome` transitions do not invalidate unpushed commits. Previously accepted history remains authenticated by its original publication, even after key retirement. Republishing existing content requires a new authorized destination change. No blanket endorsement of unseen retired-key ancestors.
- A missing physical code ref is **not** a signed deletion. Joined fetches warn and keep the signed destination via the retained log, including under `--prune`. Push still requires the physical expected-old ref; missing refs are not recreated implicitly. A present but different OID, or missing publication/epoch ref, still blocks verification.
- The log must retain Git reachability of historical objects even after branch deletion. OIDs in JSON alone do **not** keep objects alive through Git GC. Use the second parent for retention. Defer pruning, not reachability.

## Roster

- `mlsgit-epoch-meta-v13` signs a length-prefixed canonical JSON `roster` (`root`, `count`, `change`) in place of the full array and separate Welcome ID. All other signed fields retain their order. The predecessor metadata hash commits to the previous root.
- `change` contains either `Put` with a nonempty member array or `Remove` with a nonempty ID array. IDs must be strictly increasing. Genesis and signer rotation are singleton puts of the author; a rotation must change the key. Other puts add absent IDs only and share a single standard MLS Welcome. Removal requires present non-author IDs. No returning retired ID/key pairs. Verify against the preceding roster except at genesis.
- A single batch produces one epoch, one ladder link and one signed publication. Each recipient finds the shared Welcome by its own ID. The CLI pairs fingerprints before sorting. It never splits a rejected batch or silently drops a failed target.
- The existing binary Patricia trie routes by SHA-256 of the UTF-8 member ID; its value is SHA-256 of canonical member JSON. Replay recomputes root and count. Only changed paths and new member records need storing; no public page distribution, second checkpoint or history pruning.
- After a checked base, compare the OpenMLS sender, complete proposal set and optional committer path with the signed batch before merging. Preserve the committer's identity and signing key on Add/Remove. Continue checking epoch authenticators and exporter commitments. A join or unbound device image requires independent roster reconstruction from MLS.
- The public projection does not change MLS: tree growth, Welcome size, lookup of a removal target's MLS leaf, full database writes and listing all members can still scale with membership.

## Transaction

1. Read one verified publication head and derive the expected refs from replay.
2. Prepare the signed successor and durably stage any tentative MLS state.
3. Push the changed branch or epoch ref **and** the changed publication ref together with `--atomic` and exact expected-old values. Never fall back to sequential pushes. A lease alone permits rewrites: independently enforce publication ancestry. Require the server to support atomic updates.
4. On a stale parent, refresh and revalidate before rebuilding. Never silently rebase a user's work or re-sign a rejected operation. On ambiguous delivery, look for the exact proposal in the verified log, not just at its tip. Preserve recovery material while the outcome is unknown.

This serializes unrelated pushes too. A log advance is not an MLS rotation. Atomicity covers ref changes, not pack uploads: a rejected push may already have transmitted ciphertext. A malicious host can still withhold, fork or refuse publication. A local pin detects rollback relative to that device, not global freshness.

## Offboarding

**The host controls who can submit; MLS controls who can sign and decrypt.** No MLSGit admin or vote. A Git account can control multiple devices. The protocol does not discover this mapping.

1. Pause sensitive uploads. Revoke the person's repository access on the canonical host, including alternate credentials, automation and pending write paths. Resolve in-flight transactions against the signed log; revocation is not retroactive.
2. From a remaining authorized device with host write access, check `mlsgit ls` against the device inventory. Run `mlsgit remove <id1> <id2> ...` with every active device of that person. The batch advances one epoch; `update` alone does not remove anyone.
3. Confirm the final roster and publication. Bring writers through that removal with `mlsgit sync` before creating or uploading sensitive work. Re-encrypt stale unpublished changes first. Aborting a push cannot recall an uploaded pack.

Separate removal commands leave intermediate epochs accessible to devices not yet removed. One batch has no intermediate epoch. The cutoff protects newly encrypted content, not old history, unchanged inherited blocks, caches or metadata. Re-admission deliberately grants history again. If the disruptive writer already removed the only other usable writer, or left a rejected log link, revoking host access cannot repair it. Never rewind an accepted removal.

### Formal boundary

- [Governance.lean](../tcb/proofs/lean/MlsgitTcb/Verification/Governance.lean) separates the submitting principal from the signing key. After effective cutoff, deleting denied requests from any finite interleaving leaves the same log. An allowed relay is **not** a denied request. `isolation_iff` characterizes joint exclusion: all controlled principals must be denied and all their active MLS credentials must be in the removal set. This concerns write access and roster membership, not deletion of old keys.
- `offboard_and_resume` starts at an agreed, usable prefix after finite disruption. For any distinct list of active target credentials excluding the survivor, it constructs one removal per credential, then a rotation and a branch write. All targets are retired before the write, all later valid extensions exclude their signatures, and other branches are unchanged. Rotation witnesses continued operation, not an extra security prerequisite. `retained_after_cutoff` composes retention with the extracted journal merge for previously covered keys.
- `finish` assumes one consistent host, matching ref mirrors, atomic exact leases, eventual delivery if stuck and a quiet window for the planned writes. It allows denied submissions, drops and stale retries. It proves eventual publication, not that a CLI process retries automatically or receives an ACK. The availability of a willing writer with both permissions and admissible MLS/signing inputs is essential. `earlier_rejection` and `takeover_before_cutoff` exhibit the limits. This is a host contract, not a proof of GitHub policy or user-to-device mapping.
- [Offboarding.spthy](../formal/offboarding.spthy) gives the former member every ciphertext and the intermediate exporter through a second device. Under fresh independent post-exclusion exporters it proves new key and payload secrecy until explicit re-admission, with traces for the intermediate gap, stale uploads and regained history. A negative control leaves a device receiving the new exporter; both claims must fail. [The real-binary test](../cli/tests/e2e.rs) uses a local receive hook to simulate write denial while retaining read access.

## What the model establishes

- **Stateright** (`cargo test -p mlsgit-core --test publication -- --nocapture`): 269,219 reachable states with two interchangeable branches, two writers, one pending operation each and at most four accepted transactions. New preparations stop before the final slot. Covers append, two-parent merge, rewrite (including the ref effect of rebase), reuse of a published tip, deletion/recreation, rotation, removal, crashes and lost acknowledgements. Each new code root gets a symbolic ID; this is not a Git DAG parser.
- **Independent replay** reconstructs the expected refs and membership. Each reachable history is tested against stale and sibling views, swapped destinations and missing retained objects. A sibling is valid from a common ancestor, not from a competing pin. This does not guarantee global agreement. The model checks a surviving writer can retry an unchanged proposal or make a fresh append after contention ends, not arbitrary conflict resolution.
- **Negative controls:** the checker must find counterexamples to dropping the parent CAS, splitting the transaction, ignoring destinations, checking only the latest tip after a lost ACK, comparing pin heights rather than prefixes, and discarding uncertain proposals.
- **Lean** (`make lean`, `MlsgitTcb/Verification/Publication.lean`): unbounded abstract histories. Changed branch values require an exact signed transition by a then-active key; retired keys cannot authorize any later operation. Incremental replay from an authenticated prefix agrees with full replay. Every historical branch tip remains an initial root or an explicit retention root. Signatures and the exact parent prefix are assumptions, not extracted Rust code.
- **Tamarin** (`make publication-proof`): two keys, one reader, one accepted publication per key and one authenticated retirement. The host chooses signing inputs and learns the retired key. Checks exact tuple authorization, no acceptance by the retired key after retirement, and a reachable publication on each side of retirement. This is not an MLS implementation proof.
- **Git:** the bare-repository test rejects a stale lease even on a fast-forward, checks no partial ref movement, then retries. It publishes an unrelated code root as a second parent, deletes the branch and checks reachability and first-parent ordering after `git gc --prune=now`.

## Non-bricking: model only

[NonBricking.lean](../tcb/proofs/lean/MlsgitTcb/Verification/NonBricking.lean) studies a **candidate** recovery rule. Format 5 still rejects an invalid publication chain. No client replaces a suffix.

- Start at a common trusted pin. `raw` is the ordered suffix on one consistent server. Each validator has a fixed admission predicate over the exact prefix, epoch and entry, in addition to the shared roster, retirement and transition checks. Validity is not the result of one network or storage attempt.
- `append_only_stuck`: once a link fails admission, no ordinary append repairs that history under the same predicate.
- `safe_recovery_iff`: a log accepted by all that retains every prefix valid for **any** validator exists iff the validators agree on validity of every raw prefix. The longest valid prefix is a witness, not an algorithm for finding agreement. This is about one shared history, not independent forks.
- `public_rejection` and `certified_cut`: keep all valid entries **up to** the first objectively invalid one, not merely the last local pin. An inactive or retired signer or an impossible transition suffices. Other rejection reasons need independent proof that nobody could admit the link. Missing objects, keys or a local OpenMLS error alone do not give that proof.
- `no_resurrection`, `pins_survive_races` and `retry`: preserve every accepted prefix and its retirements, including lost acknowledgements. Arbitrary appends can race conditional repair; stale plans have no effect. The model assumes an atomic exact snapshot lease. It does not implement a Git ref transaction or preserve discarded raw evidence by itself.
- `rotate_then_write`: with an eligible survivor, a fresh replacement key, admissible signed inputs and an uncontested opportunity to publish, continuation can rotate and change a branch without changing other destinations or removing peers.

The checked examples cover a valid removal followed by a signed stale epoch and arbitrary junk, disagreement over a removal, a blind decision with missing evidence, and a stale overwrite race. They do not establish that concrete OpenMLS clients always agree. The classification below separates global evidence from device outcomes. Never turn unknown into authorization to rewind.

### Host restoration and unprocessable successors

An honest backup restore of the Git host produces the same rollback signal as a hostile host. No client rewinds `refs/mlsgit/*` automatically.

- `republish` and `restore_iff` ([NonBricking.lean](../tcb/proofs/lean/MlsgitTcb/Verification/NonBricking.lean)): a continuation serves every surviving device without anyone abandoning accepted state **iff** no two held logs diverge (no fork) and every reader admits every held log. When that holds, republishing the longest held log restores every accepted tip (including deleted branches) with zero new signatures or MLS epochs.
- **Restore before any write:** Pause writes. Compare `refs/mlsgit/publications` across surviving devices, verify the longest pin, and atomically push its exact signed objects and implied refs (`refs/mlsgit/{publications,epoch}` and code destinations) with `--force-with-lease` against the host's current refs. Every device then resumes `mlsgit sync`.
- **Restore followed by an offline write (fork):** MLS states cannot be merged, so `restore_iff` excludes a single common continuation. Pick one canonical history and republish it. Devices on the losing fork must move `~/.mlsgit/groups/<gid>/` aside (reusing forked local state on a fresh clone fails closed without overwriting it; keep the old directory under a separate `MLSGIT_HOME` to decrypt pre-fork and forked work), enroll a fresh device via `mlsgit join` / `welcome`, remove the old forked leaf, and re-publish salvaged plaintext.
- **Unprocessable MLS successor:** If a peer publishes an epoch no honest device accepts, honest pins all precede the bad link. By `certified_cut`, `no_resurrection` and `republish`, host administration can restore the verified cut before that link from an honest replica, then run `mlsgit remove`. Never rewind past an entry an honest peer could have accepted without comparing pins out of band, or you risk resurrecting a removed key or splitting the group. [Host-loss drill](../tests/trace/hostloss.py) exercises restore-without-writes and fork recovery against real binaries.

## What can justify rejecting a log link?

[Admission.lean](../tcb/proofs/lean/MlsgitTcb/Verification/Admission.lean) extends the non-bricking model. **No suffix replacement is implemented.** A reason to refuse a command is not necessarily evidence against a publication.

**Unit of evidence:** one candidate, its exact first parent and retention parent, a common trusted genesis, the authenticated state immediately before it, and the relevant immutable objects. Check the same protocol version and rules. Preserve all earlier admissions, not just this checkout's pin. A mismatch between local bytes and an object ID is evidence about the copy, not evidence that the named object is invalid. An aggregate replay error cannot identify the first bad link.

| Class | What is established | Consequence in the model |
|---|---|---|
| Public contradiction | A mandatory shared rule fails on authenticated inputs | Only candidate for a cut, at the first such link after an agreed valid prefix |
| Private failure | Correct device-specific evidence establishes a failure to process or open something | Refuse that use. No authority to discard a structural pin |
| Unknown | Incomplete, ambiguous, stale or operational evidence | Retain pins, keys and pending state; acquire evidence or retry |
| Valid revocation | An admitted transition ends this device's access | Keep the transition and retirement. Do not demand future decryption from that device |

### Decision map (format 5)

These are evidence requirements, **not** a mapping from error strings. The same Rust error can cover several rows. An unparseable object is only attributable to a link if its identity and the predecessor boundary can be independently established. Unsupported versions and local policy differences are unknown, not evidence of invalidity.

| Decision and source | Public contradiction with complete inputs | Private failure, unknown, or revocation |
|---|---|---|
| [`Signed::parse`, `View::apply`](../publication/src/lib.rs) | Invalid canonical framing, retention parent, group, signer, signature, predecessor roster, epoch, old/new destination or membership author/target | Absent object, untrusted local genesis or inability to establish the expected parent: unknown |
| [`verify_suffix`, `check_retirement`](../core/src/epoch_log.rs) | Invalid canonical epoch commit/tree/metadata, required blob absent from the complete tree, invalid link, epoch number, field length, signature, duplicate ID or returning retired pair | Wrong local cache, missing roster evidence, incomplete history or a competing genesis: unknown. A well-sized signed commitment is not proof that the secret matches |
| [`validate_commit_wire`, `process_commit`](../core/src/mls.rs) | Malformed outer TLS message, wrong protocol kind, group or predecessor epoch | Inner processing or resulting roster/authenticator/exporter mismatch with a verified predecessor: private. Generic OpenMLS error, stale sender state or missing pending DB: unknown. Authenticated self-removal in an admitted transition: revocation |
| [`verify_import`, `inspect_tree`, commit checks](../core/src/ops/integrity.rs) | Wrong config in the bound tree, disallowed entry, invalid seal/parents/message signature, incorrect root/count, stale first exposure, malformed public [block framing](../tcb/src/delta.rs) | Missing parent, uncertain pre-init boundary, uncertain first exposure, incomplete diff or failed index lookup: unknown. Do not rejudge published ancestors using today's roster |
| [Tree validation](../core/src/ops/integrity.rs), [filter](../core/src/filter.rs) | Only independently reproducible structural violations above | Bad AEAD or invalid decrypted edit script with the exact bytes, path and committed key: private. Missing key or changed bytes: unknown |
| [Welcome and join](../core/src/ops/group.rs), [backward ladder](../core/src/epoch_log.rs) | Missing mandatory Welcome/ladder entry from a complete signed tree, or publicly invalid framing where required by replay | Welcome sender or decrypted group mismatch and a proven bad rung: private. Missing KeyPackage, fingerprint mismatch or incomplete key coverage alone: unknown. A later honest repair can restore coverage without undoing membership |
| [Transport](../cli/src/remote_helper.rs), [pins](../core/src/ops/publication.rs) | Only an intrinsic contradiction in a bound transition, not a conflicting advertisement | Missing/moved mirror, fork relative to a pin, failed lease, interrupted send or lost ACK: unknown as to global invalidity. Never cut through a pin |
| [Index](../core/src/ops/index.rs), [journal](../core/src/epoch_log/journal.rs), [recovery](../core/src/recovery.rs) | None from a local failure alone | Device divergence, slot corruption, backup ownership, lock/write/flush errors and incomplete finalization: unknown. Reconstruct or reconcile rather than voting against a remote link |
| [Direct verify/audit](../core/src/ops/integrity.rs), [checkout](../core/src/ops/session.rs), standalone envelopes and [backup](../cli/src/bin/mlsgit-backup.rs) | A failed command is not itself a log check. Re-establish any applicable public contradiction at its original position | Target-name mismatch, local edits, stale checkout, retired envelope key, unavailable archive or restore failure: refuse locally; no cut |

### The pin/use boundary

`refresh_with` checks the epoch candidate and replays the publication log before `pin`. Joined readers validate the signed suffix and run OpenMLS in an isolated in-memory provider before changing either pin. Joining uses public replay; eviction can legitimately end private processing. `for_fetch` calls `History::promote` **after** `pin` to synchronize MLS and cache structural evidence. Neither a pin, an advertisement nor a cache hit is a claim that a file can be opened.

- `Gate.total` covers nine families of extracted checks on typed inputs. `gate_certificate_iff` requires a completed negative result when signer eligibility, the state transition and non-extracted checks pass. `stale_import` instantiates it for a stale newly introduced block. Correct input binding, Git enumeration, parsing, signature checks, and agreement on what gates apply are adapter obligations.
- `cut_iff_public_fault` protects a possible structural receipt as well as readers with extra requirements. `incomplete_evidence` requires the proposed cut to work in **every** compatible world. `robust_recovery_iff` covers arbitrary replacement plans: for a fixed observed log, if a prefix could be structurally pinned in even one compatible world, a common plan exists only if every required reader in every world admits that prefix. The condition for all prefixes is also sufficient. These are semantic conditions, not a means of discovering missing facts.
- `pinned_private_failure` and `bound_private_failure`: even if commitment binding proves no matching key can open the bytes, requiring every pinned publication to be usable by every reader can make a common continuation impossible. `eviction_is_not_rejection` preserves valid removals on every safe continuation. The model protects a possible structural receipt conservatively; it does not assert that a particular device actually recorded one, or that a malformed encrypted version is reachable with an honest writer.

## Isolation and successor readiness

**Signal comparison.** [Double Ratchet §3.5](https://signal.org/docs/specifications/doubleratchet/#decrypting-messages) discards tentative state on failed authentication and handles skipped message keys. In [libsignal's separate sender-key implementation](https://github.com/signalapp/libsignal/blob/ed4fb2a9f2d5b531db2bc16ecf047533aad185f1/rust/protocol/src/group_cipher.rs#L124-L194), `group_decrypt` loads a sender-specific record and stores the update after verification and decryption. [Sesame](https://signal.org/docs/specifications/sesame/) can retry via another session. The transferable idea is to isolate failures by dependency, not to transplant Signal's ratchet, deletion policy or mailbox into Git. A missing message, a delta base and an MLS predecessor are different dependencies.

### Unreadable content

[Isolation.lean](../tcb/proofs/lean/MlsgitTcb/Verification/Isolation.lean) models an **opaque** slot (path plus Git slot/stage). Its authenticated identity is known, but it cannot be opened. Missing public evidence still blocks public verification. The projection hiding opaque slots is a proof device, **never** a tree to write or an excuse to treat a file as missing.

- `independent_transaction` lifts any successful modeled Git batch on the readable projection to the real tree if none of its sources requires an opaque slot. It preserves untouched ciphertext and modes, including all unresolved slots. Aborting the index swap preserves the original index. `visible_bytes` ties readable outputs to actual reconstructed bytes.
- Full validated writes and explicit deletions can replace a blocked slot. Subsequent actions can use the replacement. Copies require the source; merges require their input slots. `cannot_load` rules out treating failed reads as empty merge inputs. `blocked_deltas` and `replacement` distinguish extending a broken chain from writing a new independent base. Replacement does not recover lost plaintext.
- Assumptions: exact dependency discovery, valid new representations, correct codec, key coverage for readable versions and Git's index transaction semantics. The model does not prove worktree atomicity, Git's merge algorithm, or automatic production of replacement bytes. All public authorization, freshness and seal checks remain mandatory.

**Rust boundary:**

- [Replay](../core/src/ops/publication.rs) checks every new transition, epoch, signature, seal, tree, public block chain and freshness decision without opening the entire history. Bad public evidence still fails closed. An unreadable version is not recorded as a successful decryption. The local index domain changed; old indexes rebuild from Git.
- [Signing](../core/src/ops/integrity.rs) may carry an unchanged opaque slot only at the same path, mode and object ID through first parents to a published version. A snapshot from another branch is not sufficient. Unpublished changes and reintroductions must authenticate on push. An explicitly republished existing tip gets full verification.
- [Sync](../core/src/ops/session.rs) checks changed versions before fast-forward. Full verification and attachment still need the entire requested tree. Join verifies ancestry structurally, not by decrypting every superseded version. A bad version at the target can block checkout; there is no partial worktree, placeholder or silent deletion. [Filters](../core/src/filter.rs) refuse failed reads and merge inputs, and reject re-encryption of unreadable index ciphertext as plaintext. An independent replacement starts a new base.
- A regression uses a swapped historical key slot, including after index deletion. It tests both refusal of dependent operations and progress of unrelated edits, pushes and rotation. It is not a proof that arbitrary MLS or journal damage is recoverable.

### Membership changes (model only)

[RFC 9420 §16.12](https://www.rfc-editor.org/rfc/rfc9420.html#section-16.12) explicitly permits the failure scenario in which only some recipients detect a malformed Commit, possibly after returning online. A valid signature and a successful local [confirmation check](https://www.rfc-editor.org/rfc/rfc9420.html#section-12.4.2) are not universal delivery evidence. [RFC 9750 §5](https://www.rfc-editor.org/rfc/rfc9750.html#section-5) warns against automatic external rejoin based on a service-provided group state.

[Successor.lean](../tcb/proofs/lean/MlsgitTcb/Verification/Successor.lean) fixes a publicly admissible candidate and considers all private readiness outcomes consistent with the evidence. Positive evidence means the **correct, usable successor state** for that credential, not a signature, vote or server ACK. Unknown outcomes may fail independently. This is an information model, not a claim that every assignment is realizable by a concrete MLS transcript.

- `universal_iff`, `offline_obstruction`: under those assumptions, guaranteeing readiness for everyone requires positive evidence for every required post-transition credential. If any is unobserved, even a rule accepting every healthy case cannot also exclude selective failure. Removed keys are not required. Stronger public evidence that constrains unseen outcomes would change the assumptions.
- `survivor_iff`, `survivor_progress`: one known-ready eligible writer suffices for a weaker goal. Given an uncontested publication opportunity, a fresh key and admissible signed operations, that writer can rotate and publish without rewinding the accepted prefix, removing peers or changing unrelated branches. This does not prove the peers can all process the rotation.
- `history_iff`, `surviving_path_iff`: for a finite sequence of transitions, propagate readiness through the exact predecessor credential, including key rotations. The least possible final readiness set is attainable. A guaranteed survivor requires a continuous supported path, not isolated conditional successes at each step. `Example.disconnected` checks that distinction. `no_skip` rules out skipping a required failed predecessor. `fresh_join` assumes an independently authenticated new Welcome with key coverage; it neither constructs that Welcome nor permits a retired key to return.

**Boundary:** these results do not provide a public proof of universal MLS processability, a receipt protocol or an automatic rejoin. A prepared participant may still go offline or refuse to publish. A willing survivor, valid inputs, durable keys, publication authority and eventual service availability remain necessary for the modeled continuation.

### Independent continuation (model only)

[Continuation.lean](../tcb/proofs/lean/MlsgitTcb/Verification/Continuation.lean) separates the ability to read a verified snapshot from authority to extend its group. If no usable predecessor survives, rotations alone cannot restore readiness. For a retained, readable signed tree, `snapshot` and `independent_publication` construct a new image and first publication under a fresh writer: same paths, modes and plaintext, one new epoch-zero base per file. No signing authority in the source group is required. An unreadable source cannot silently become a missing destination. The extracted group check rejects cross-group publication reuse.

[Continuation.spthy](../formal/continuation.spthy) discloses the original snapshot and credentials and allows compromise of sibling continuations. Under independent fresh keys, future fresh payloads remain secret and accepted writes originate in the target group unless that group is exposed. Reusing either source key breaks the corresponding claim. Imported bytes are already known to the source group.

Assumes a trusted source snapshot, correct codecs and key coverage, independently authenticated new genesis, and signatures binding the new tree. This is **not** an in-place MLS repair, automatic rejoin, full history migration or implemented fork command. Keep the original Git history, pins and matching keys separately.

## Code ancestry proof

[`Import.lean`](../tcb/proofs/lean/MlsgitTcb/Verification/Import.lean) checks the production `protocol::walk_import` loop extracted by hax. `Covered(p)` is full parent reachability from **all** code tips in publication prefix `p`, including superseded or deleted tips.

- `ImportWalk.walk_spec`: a stack walk from `t` succeeds iff every commit in `ancestors(t) − Covered(p)` passes validation. Success adds exactly that ancestry. The proof accounts for duplicate worklist entries and every merge parent. Each pop decreases pending work plus the number of edges out of unseen vertices.
- `Publication.incremental_iff_full`: from an exact prefix set, repeating the walk agrees with recomputing coverage at every log position. Membership changes and deletions introduce no code. No timestamp ordering, branch fast-forward or fixed history depth is assumed.
- `Publication.first_publication_authorization`: from an empty set, the extracted commit and outgoing freshness guards require a live signature, roster membership, the publication epoch on the seal, and no stale message or newly introduced block at first appearance. Historical signatures alone cannot admit unseen code.

The sequence driver is Lean, not an extraction of the Git transport. This is **code import**, not a proof of log admission. It assumes stable OID identity and code parents, correct bootstrap boundaries, exact set operations, correct evidence and other verifier checks at each prefix, and disposal of failed replay state. One plus the reachable parent-edge count must fit `usize`; allocation and OS failures are outside the model. Within one push the helper can reuse its own verified advertisement if the pin, log and epoch OIDs still match after refresh. It applies the proposal as a one-entry suffix, authenticating new and reintroduced versions before send.

`core/tests/import.rs` cross-checks the Rust walk against transitive closure over every five-vertex DAG in topological order, every prior root subset, tip and authorization mask. A real Git test compares published OIDs with full positive `rev-list` walks through a skew-dated merge, force rewrite, rotation, deletion, GC and re-publication.

## Production boundary

- `welcome/*` contains requests only. `git-remote-mlsgit` publishes one code branch or lightweight tag per atomic push. Multi-ref code pushes are rejected, never split. `welcome`, `remove` and `update` use the same log lease and do not change any code branch.
- The local log ref is the pin; `refs/mlsgit/observed-epoch` is updated with it in one local Git ref transaction. A fresh checkout needs independent trust pins to resist a replacement repository. Comparing publication heads out of band is necessary to detect isolated valid views.
- Interrupted sends retain signed proposals under `refs/mlsgit/pending/`. Never infer rejection from an unchanged parent. The CLI retains the sender database for delayed publication; it does not automatically resubmit an ambiguous membership intent. Inspect the remote state before retrying. Competing epochs can require re-encryption of unpublished work.
- Reading Git objects and parent edges, JSON, key resolution, storage durability and network behavior are not verified by Lean. `PublicationBridge.lean` connects the extracted CAS to both abstract transition types conditional on correct cryptographic and roster inputs and equality reflection for the compared OIDs. The bounded model is not an arbitrary DAG or unbounded liveness proof.
- Replay retains one verified layout. A leaf or subtree can be skipped only at the same path and mode in the previous snapshot, with the same OID in **at least one actual parent**. The snapshot need not be a parent. Every other content path is checked against all available same-path parent blobs. A lower epoch ceiling starts from scratch.
- Git directory scans can be linear in directory width. Traversal beyond 512 levels falls back to recursive enumeration. Each trie edit follows at most 256 forks, typically logarithmic in the number of paths under uniform routing hashes.

## Verified prefix

- `.git/mlsgit/verified.sqlite` is per checkout. An AES-GCM-SIV header keyed via HKDF from the storage key and genesis binds the publication tip, epoch and roster, destinations, membership root and last tree snapshot. SHA-256 authenticates each lazily loaded node. Records contain routing hashes and public signed epoch metadata, never private keys or file contents. Old nodes are not pruned.
- The Git pin remains authoritative. Walk signed first parents back to the indexed tip and require the pin on that path. If reuse fails, replay from genesis. A corrupt page can be reconstructed from the sealed prefix only under its original digest. Losing the database costs replay, not trust.
- The pin records structural acceptance, not successful decryption. Only promote the index after verifying public evidence and matching live MLS state. An interrupted promotion leaves a suffix to verify again. Cache writes are best effort.
- With matching pins, epoch and live OpenMLS state, unchanged fetch skips historical replay. Sync can also skip tree verification when HEAD already equals the published destination. Both still check the advertised refs. For a fast-forward between verified commits, check changed blobs against their Git IDs and decrypt changed content before merging the exact verified OID. Recheck the branch, HEAD and publication pin afterwards. Other cases retain full verification. Native Git connectivity, ref enumeration, membership size and storage I/O are separate costs.
- Previously verified but unused objects can disappear unnoticed. Direct verification checks the requested tree and decrypts its contents. Audit ignores the index, replaying all retained publications and checking ciphertext structure and seals, not private-key decryption. Use `git fsck --full` and a restore drill as well. No protection against withholding, isolated views or vandalism by active publishers.

### Epoch extension

- Follow the candidate epoch’s single parents to the sealed epoch OID. Check new absolute epochs, metadata and authenticator links, signatures and TLS messages. The extracted chain loop uses relative positions starting at the overlapping predecessor. The publication transitions must still authorize these exact epochs. OpenMLS processes each new commit; check live state against its roster, authenticator and secret commitment.
- Store every previously seen `(member_id, signing_key)` in the same authenticated fact trie. If a pair appears after an absence, reject it if seen in either the prefix or the suffix. No historical timeline scan per key.
- The sealed coverage bit refers to the **public ladder**, not the local journal. A commitment-checked predecessor link extends a fully covered prefix. When coverage is uncertain, recompute before skipping repairs. Cold start, missing evidence, pending sender recovery and damaged ladders can still require full history.
- The encrypted journal is durable group state, **not** part of this index. See [local storage](design.md#local-only-never-tracked). A private candidate retains every checked exporter before taking its next step. Under `sync.lock`, promotion rechecks the pinned publication, observed epoch, local predecessor, device identity and exact encrypted database generation. Commit the key batch before replacing the MLS image. No promotion on eviction, outstanding recovery or mismatched state; recovery may replay and persist steps individually. Backup and audit never depend on the disposable index.

## Stateless CI

Use a full clone. Fetch both refs into a disposable CI checkout before auditing a named destination. Check the group ID and epoch genesis against values from outside that checkout. An ephemeral job has no prior publication pin.

```sh
git fetch origin refs/mlsgit/epoch:refs/mlsgit/epoch refs/mlsgit/publications:refs/mlsgit/publications
mlsgit audit --expect-group-id "$GROUP_ID" --expect-genesis "$GENESIS" "origin/$BRANCH"
```
