# One credential and Git

**Deferred design, not a format-5 guarantee.** The [current recovery contract](guarantees.md#device-loss-one-healthy-survivor) uses an ordinary surviving member or enrolled reserve. The stronger goal considered here: A surviving Keychain secret and a complete, authentic Git history should suffice to read every authorized published file. No local MLS database, journal, checkout, archive refresh, server secret or online peer. Recover bytes, **not** a live sender. Use ordinary enrollment to write again.

For one enrollment at `J`, let `L` be the tip while active, or the epoch **before** removal. Recover content keys `0..L`, even if every local file disappeared at `J` and other members kept working. This includes the founder (`J = 0`). A removed reader with the entire later repository must not gain a key above `L`. Re-admission deliberately restores history. Revoke every credential controlled by a departing person.

- The cutoff is the **encryption epoch of each block**, not the timestamp or branch tip. Old bytes inherited after removal stay readable. Protect new information under fresh keys after [offboarding](publication.md#offboarding).
- Assume a surviving secret, valid MLS deliveries, honest encryption, no later key disclosure, and the right objects on one authenticated history. After losing all pins, a secret alone does not prove the host supplied the latest history. Bind the enrollment to a trusted group and genesis. The Keychain item must be discoverable without `identity.toml` (today it names a random account).
- Today the Keychain secret protects local state. **It is not a reconstruction seed.** Keep the [tested offline backup](../recovery/README.md) and an enrolled reserve. No change to the repository format or deletion of local protections follows from this design.

## Three contracts, not three new wire protocols

| Component | Provides | Does not decide |
|---|---|---|
| Membership: MLS, epoch binding, backward ladder | Verified roster at each epoch; authorized content key lookup for one group | Paths, Git refs, plaintext |
| Content: SGitChar and the existing message codec | Exact authenticated bytes for a well-written chain with its keys and context | Who gets keys, which branch is current |
| Publication: seals and signed ref history | Authorized historical versions, retention and a bound on block epochs; new blocks must be fresh | Private readability or recovery of keys |

Historical authorization is a query against the roster at the signed epoch, not a second ACL. A seal authenticates a revision; it cannot say when the revision was first published or which ref was changed. Keep that distinction. Local persistence implements crash safety, not an independent source of authority. Even with recoverable reads, live MLS sender state must not be rewound. MLSR1 is a separate offline consumer of content keys.

## What the proof requires

[Credential.lean](../tcb/proofs/lean/MlsgitTcb/Verification/Credential.lean) models recovery from **only** the credential and Git. A `seed` restores a receiver, a `receive` step advances one epoch, and a `rung` yields an earlier **content key**, never a receiver.

1. `frontier`: assuming a complete ladder and a cutoff, exact coverage through `L` is equivalent to a restorable receiver followed by an uninterrupted replay path to `L`. An own Commit can cut that path. More backward links cannot fix it.
2. `coverage`: a stronger operational rule needs the ladder only **through admission**. Restore at `J`, then at each transition either replay or restore a new receiver. Export at every step. Even if every later ladder link is unusable, earlier keys remain reconstructible. This requires replaying the relevant intervals, not just opening the latest snapshot.
3. `recover`: compose that rule with signed publication prefix retention, arbitrary merge ancestry and SGitChar preservation. One lookup reconstructs every selected well-written chain whose blocks are within the cutoff, including versions on subsequently deleted branches.

These are conditional design theorems. The adapter must bind the same authenticated history, enrollment, paths, ciphertexts and epoch indices across layers. Public verification does not imply a privately usable Welcome, Commit or file. The model assumes no later seed and no receiver step across removal; it proves exclusion **in that derivation system**, not cryptographic secrecy. [Offboarding](../formal/offboarding.spthy) separately assumes fresh post-exclusion secrets. A concrete design must account for every new recovery artifact in that argument.

## Candidate comparison

| Construction | Additional work | Main objection |
|---|---|---|
| Encrypt only the exported content key to each active recovery public key | `N` envelopes each epoch, none per code commit | Simple reference, but a second recipient distribution path with linear cost. No MLS receiver needed; not the replay model above. |
| Recover the ordinary leaf | Enrollment material plus a new sealed **post-Commit** receiver for every own MLS Commit, atomically bound to the accepted transition | A stale image cannot process its own Commit. A full SQLite image contains signing material and group-sized state. Do not publish it. |
| Separate, permanently passive MLS leaf | One additional leaf and enrollment bundle per device; no per-epoch per-reader envelopes | Changes roster semantics, increases tree and Welcome size, and requires inseparable removal. Long-lived private MLS state needs standards review. |

All options weaken recovery from compromise of the **permanent secret**: rotation of just the ordinary signing and HPKE keys cannot revoke a retained recovery route. Losing a locked device is not the same as disclosing this secret.

### OpenMLS experiment (isolated, no format changes)

Using OpenMLS 0.9.2 and the existing hybrid suite, Alice created a group and added Bob and a passive receiver in one Commit. Alice rotated, Bob rotated, then Bob removed Alice. Two independent runs varied the removal set.

- Alice's pre-rotation store processing her own Commit returned `OwnPrivateMessage` instead of a staged Commit. This is why the [existing sender crash path](../core/src/recovery.rs) saves the child state.
- A fresh store with **only** the receiver's private `KeyPackageBundle` and the public transcript joined from the original Welcome and reproduced the live exporters at epochs 1, 2 and 3. No stored signature key pair was needed. The test used a serialized bundle (~10 KiB JSON), not a 32-byte Keychain key or a deployed Git wrapper.
- Removing only Alice's active leaf **still gave the receiver epoch 4**. Removing both leaves in the same Commit produced `EvictedError(4)` instead. A passive leaf is a real MLS member. A CLI convention to remove both is insufficient.

### Decision

Do not adopt either replay design yet. Unmodified OpenMLS processing is not proof of RFC conformance for archived private material. [RFC 9420 §7.5](https://www.rfc-editor.org/rfc/rfc9420.html#section-7.5) and [§9.2](https://www.rfc-editor.org/rfc/rfc9420.html#section-9.2) require deleting outdated and consumed secrets. Repeated restoration of an original private bundle needs separate analysis; replaying the same authenticated admission is not permission to reuse a KeyPackage for new joins. Prefer recovery of application exports over archiving MLS internals.

Before selecting a design, require:

- One secret, independent discovery and a stable encoding. No archived signing key, new write authority, hidden recipient or replay into live state.
- Founder coverage before the first file, binding of the exact enrollment and every recovery recipient, and rejection of incomplete removals. No dependency on a deletable request branch.
- Recovery after own commits, lost acknowledgements, offline intervals and removal. A damaged recovery path must not erase access to earlier recoverable history.
- Separate costs for steady-state publication, growth with members and cold replay with epochs. The passive experiment avoids a second envelope loop; it does **not** establish logarithmic MLS processing. Cold replay is linear in missed epochs.
