# Authenticated publication — candidate, not shipped

The proposed publication layer **replaces** `EpochMeta.checkpoints`, not supplements it. Today's implementation still uses checkpoints. No dual authorization path or migration mode is planned.

## One rule for every code branch

- `CommitSeal` authenticates content and authorship. It does not authorize a branch update.
- `refs/mlsgit/publications` orders branch and MLS changes together. No special case for `main`, `master`, release or feature branches.
- Pin a publication genesis bound to the group and epoch genesis. Persist the last accepted publication OID locally; require extension, not just a higher sequence number.
- Sign a canonical, domain-separated transition binding group, exact previous publication OID, current epoch OID, signer and operation. Branch operations bind the full ref name and old/new OIDs (including absence). Epoch operations bind the exact successor epoch OID. Authorize against the **preceding** roster.
- Replay into a branch map and epoch tip. Accept advertised tips only for their exact destinations in that state. A server moving a signed topic commit to another branch lacks the required publication. An authorized publisher can deliberately promote it; this is not a review quorum.
- First publication of new content must validate its seals, ancestry and outgoing freshness. Previously accepted history remains authenticated by its original publication, even after key retirement. Republishing existing content requires a new authorized destination change. No blanket endorsement of unseen retired-key ancestors.
- The log must retain Git reachability of historical objects even after branch deletion. OIDs in JSON alone do **not** keep objects alive through Git GC. One candidate is a first-parent publication spine with additional commit parents retaining published tips. Defer pruning, not reachability.

## Transaction

1. Read one verified publication head and derive the expected refs from replay.
2. Prepare the signed successor and durably stage any tentative MLS state.
3. Push the changed branch or epoch ref **and** the changed publication ref together with `--atomic` and exact expected-old values. Never fall back to sequential pushes. A lease alone permits rewrites: independently enforce publication ancestry. Require the server to support atomic updates.
4. On a stale parent, refresh and revalidate before rebuilding. Never silently rebase a user's work or re-sign a rejected operation. On ambiguous delivery, look for the exact proposal in the verified log, not just at its tip. Preserve recovery material while the outcome is unknown.

This serializes unrelated pushes too. A log advance is not an MLS rotation. Atomicity covers ref changes, not pack uploads: a rejected push may already have transmitted ciphertext. A malicious host can still withhold, fork or refuse publication. A local pin detects rollback relative to that device, not global freshness.

## What the model establishes

- **Stateright** (`cargo test -p mlsgit-core --test publication -- --nocapture`): 269,219 reachable states with two interchangeable branches, two writers, one pending operation each and at most four accepted transactions. New preparations stop before the final slot. Covers append, two-parent merge, rewrite (including the ref effect of rebase), reuse of a published tip, deletion/recreation, rotation, removal, crashes and lost acknowledgements. Each new code root gets a symbolic ID; this is not a Git DAG parser.
- **Independent replay** reconstructs the expected refs and membership. Each reachable history is tested against stale and sibling views, swapped destinations and missing retained objects. A sibling is valid from a common ancestor, not from a competing pin. This does not guarantee global agreement. The model checks a surviving writer can retry an unchanged proposal or make a fresh append after contention ends, not arbitrary conflict resolution.
- **Negative controls:** the checker must find counterexamples to dropping the parent CAS, splitting the transaction, ignoring destinations, checking only the latest tip after a lost ACK, comparing pin heights rather than prefixes, and discarding uncertain proposals.
- **Lean** (`make lean`, `MlsgitTcb/Verification/Publication.lean`): unbounded abstract histories. Changed branch values require an exact signed transition by a then-active key; retired keys cannot authorize any later operation. Incremental replay from an authenticated prefix agrees with full replay. Every historical branch tip remains an initial root or an explicit retention root. Signatures and the exact parent prefix are assumptions, not extracted Rust code.
- **Tamarin** (`make publication-proof`): two keys, one reader, one accepted publication per key and one authenticated retirement. The host chooses signing inputs and learns the retired key. Checks exact tuple authorization, no acceptance by the retired key after retirement, and a reachable publication on each side of retirement. This is not an MLS implementation proof.
- **Git:** the bare-repository test rejects a stale lease even on a fast-forward, checks no partial ref movement, then retries. It publishes an unrelated code root as a second parent, deletes the branch and checks reachability and first-parent ordering after `git gc --prune=now`.

## Cutover criteria

- Every code branch follows the same rule. A pre-membership KeyPackage request cannot authorize code: keep it in a separately validated request namespace outside the code map. Reject mixed request/code pushes. A welcome is an authenticated membership transition, not a code push.
- One publication per transaction. Before supporting multi-ref pushes, define a canonical batch of distinct destinations and prove all-or-nothing replay. Otherwise reject the whole batch, never silently split it.
- An unchanged remote parent is **not** proof of rejection. Keep the durable proposal and retry identical bytes. A confirmed competing successor permits rebuilding only on a consistent history; preserve pending own-commit state for delayed delivery.
- Still needed: extract the Rust replay transition and connect it to the Lean specification; verify imported DAG ancestry, blob freshness and roster derivation; exercise helper bootstrapping and recovery with concurrent real clones, lost ACKs and interrupted durable writes. Test first-parent traversal separately from normal Git merge ancestry.
- Keep Git transactions above core and retry UX in the client. Replace checkpoint creation, retired-tip selection and legacy branch exceptions together. Do not ship two sources of authority.
