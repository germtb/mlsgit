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

## Model boundary

`cargo test -p mlsgit-core --test publication -- --nocapture`

- Stateright: two interchangeable branches, two writers, up to three accepted operations, one durable in-flight proposal racing another writer. Creation, append, explicit publication of an existing tip to an absent branch, deletion, recreation, rotation, removal, crashes and lost ACKs. A prefix length stands for an exact parent only within a single linear execution.
- Checks ordered receipts, independent replay, destination substitution, reconciliation and the availability of a fresh append for a surviving writer after contention stops. Negative controls must yield counterexamples without parent CAS, atomicity, destination binding or ancestor-aware reconciliation.
- Real Git: a local bare remote rejects a stale publication lease even when both proposed refs would fast-forward, leaves the competing branch unchanged, then accepts a refreshed transaction.
- Not proved: cryptography, arbitrary DAG imports, rewrites, simultaneous multi-branch pushes, joins, two pending writers, disk durability, arbitrary-length convergence, split views or actual helper integration. The model assumes authenticated proposals, valid content and an honest atomic store. It models deletion of a ref, not retention of its underlying bytes.

## Cutover criteria

Keep pure replay rules in the TCB, Git transactions in a publication layer above core, and retry UX in the client. Before cutover, model concurrent pending writers, divergent views, and retained-object reachability; test the real transport and recovery paths. Specify onboarding requests separately from authenticated code branches. Replace checkpoint creation, retired-tip selection and legacy branch exceptions together. Do not ship two sources of authority.
