module
public import MlsgitTcb.Verification.Governance
public import MlsgitTcb.Verification.Preservation
@[expose] public section
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM mlsgit_tcb MlsgitTcb.Verification
open Publication Publication.Governance Publication.Continuity

namespace DeviceLoss

-- One pinned epoch chain. Edges are usable, commitment-checked wraps, not just files.
structure History where
  epoch : Nat
  edge : Nat → Nat → Prop
  journal : Nat → Prop

inductive Opens (h : History) : Nat → Prop where
  | live : Opens h h.epoch
  | prior {i j} : Opens h i → h.edge i j → j < i → Opens h j

def Healthy (h : History) := ∀ i, i ≤ h.epoch → Opens h i ∨ h.journal i

-- The sender puts the predecessor and just the missing journal entries into
-- removal. The Welcome epoch only needs to wrap the removal epoch.
inductive Link (h : History) : Nat → Nat → Prop where
  | old {i j} : h.edge i j → j < i → i ≤ h.epoch → Link h i j
  | repair {j} : j < h.epoch → ¬ Opens h j → h.journal j → Link h (h.epoch+1) j
  | remove : Link h (h.epoch+1) h.epoch
  | welcome : Link h (h.epoch+2) (h.epoch+1)

-- No state of a lost device. The only initial secret is the new MLS exporter.
theorem restore {h : History} (healthy : Healthy h) (has : Nat → Prop)
    (joined : has (h.epoch+2)) (unwrap : ∀ i j, Link h i j → has i → has j) :
    ∀ i, i ≤ h.epoch+2 → has i := by
  have removed := unwrap _ _ .welcome joined
  have live := unwrap _ _ .remove removed
  have prior : ∀ i, Opens h i → i ≤ h.epoch ∧ has i := by
    intro i path
    induction path with
    | live => exact ⟨le_rfl,live⟩
    | prior _ edge lt ih => exact ⟨lt.le.trans ih.1,unwrap _ _ (.old edge lt ih.1) ih.2⟩
  intro i hi
  by_cases top : i = h.epoch+2
  · exact top.symm ▸ joined
  by_cases middle : i = h.epoch+1
  · exact middle.symm ▸ removed
  by_cases publicKey : Opens h i
  · exact (prior i publicKey).2
  have ne : i ≠ h.epoch := fun eq => publicKey (eq.symm ▸ Opens.live)
  exact unwrap _ _ (.repair (by omega) publicKey ((healthy i (by omega)).resolve_left publicKey)) removed

-- The extracted ladder scan must reach the live epoch, not merely a nonempty prefix.
def Admitted (rows : Slice protocol.LadderRungData) (tip : Std.U64) (pin : Preservation.Key) :=
  protocol.unwrap_ladder_decision rows ⦃ k => k.val = tip.val ∧
    (protocol.verify_join_decision tip tip true true pin pin (UScalar.cast .U64 k) ⦃ r => r = .Ok () ⦄) ⦄

private theorem full_scan {rows : Slice protocol.LadderRungData} {tip : Std.U64}
    (pin : Preservation.Key) (len : rows.length = tip.val)
    (valid : ∀ j (hj : j < rows.val.length), ValidLadderRung (rows.val[j]'hj)) :
    Admitted rows tip pin := by
  apply WP.spec_mono (unwrap_ladder_decision_verifiable_and_non_bricking rows)
  rintro k ⟨le,_,stop⟩
  have full : k.val = rows.length := le.antisymm (Nat.le_of_not_lt (fun lt => stop lt (valid _ _)))
  refine ⟨full.trans len, ?_⟩
  rw [UScalar.eq_of_val_eq ((usize_cast_u64_val k).trans (full.trans len))]
  unfold protocol.verify_join_decision
  simp only [bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
  apply WP.spec_bind (bytes_eq_32_spec pin pin)
  intro b eq
  simp [eq.mpr rfl]

-- A single successor header per batch. Keys denote device credentials, not people.
structure Batches (s : State) where
  writer : Key
  lost : List Key
  fresh : List Key
  removal : Oid
  welcome : Oid
  present : ∀ k ∈ lost, k ∈ s.active
  unused : ∀ k ∈ fresh, k ∉ s.active ∧ k ∉ s.retired
  survivor : writer ∈ s.active ∧ writer ∉ lost
  removals : lost ≠ [] ∧ lost.Nodup
  additions : fresh ≠ [] ∧ fresh.Nodup

variable {s : State} (b : Batches s)

def kept := s.active.filter (fun k => k ∉ b.lost)
def eject : Entry := ⟨b.writer,.membership b.removal (kept b)⟩
def add : Entry := ⟨b.writer,.membership b.welcome (kept b ++ b.fresh)⟩
def plan := [eject b, add b]

-- Only cryptographic evidence is supplied. Derive authorization and both roster effects.
private theorem publish {signed : Continuity.Evidence} {past : Log} {initial : State}
    (history : Run signed [] initial past s) (clean : Clean s)
    (next : b.removal ≠ s.epoch) (new : b.welcome ≠ b.removal)
    (removeSig : signed past s.epoch (eject b))
    (welcomeSig : signed (past ++ [eject b]) b.removal (add b)) :
    ∃ u, Run signed [] initial (past ++ plan b) u ∧ u.heads = s.heads ∧ u.epoch = b.welcome ∧
      u.active = kept b ++ b.fresh ∧ Clean u ∧ ∀ k ∈ b.lost, k ∈ u.retired := by
  have old : ∀ k ∈ kept b, k ∉ s.retired := fun k hk => clean k (List.mem_filter.mp hk).1
  let mid : State := ⟨b.removal,s.heads,kept b,s.retired ++ s.active.filter (fun k => k ∉ kept b)⟩
  have gone (k : Key) : k ∈ mid.retired ↔ k ∈ s.retired ∨ k ∈ b.lost := by
    simp [mid,kept]
    have := b.present k
    grind
  have allowed : ∀ k ∈ kept b ++ b.fresh, k ∉ mid.retired := by
    intro k hk bad
    rcases List.mem_append.mp hk with keep | extra
    · have notLost : k ∉ b.lost := by simpa using (List.mem_filter.mp keep).2
      exact ((gone k).mp bad).elim (old k keep) notLost
    · obtain ⟨absent,unused⟩ := b.unused k extra
      exact ((gone k).mp bad).elim unused (fun lost => absent (b.present k lost))
  have first : advance s (eject b).op = some mid := by
    simp only [eject,advance,ite_eq_left (And.intro next old)]; rfl
  have live : b.writer ∈ mid.active := by simpa [mid,kept] using b.survivor
  let final : State := ⟨b.welcome,s.heads,kept b ++ b.fresh,mid.retired⟩
  have second : advance mid (add b).op = some final := by
    have empty : mid.active.filter (fun k => k ∉ kept b ++ b.fresh) = [] := by
      apply List.filter_eq_nil_iff.mpr
      intro k hk
      simp [show k ∈ kept b from hk]
    have ne : b.welcome ≠ mid.epoch := new
    simp only [add,advance,ite_eq_left (And.intro ne allowed),empty,List.append_nil]; rfl
  refine ⟨final,join_run history ?_,rfl,rfl,rfl,allowed,fun k hk => (gone k).mpr (.inr hk)⟩
  simp only [List.nil_append,plan]
  exact .step removeSig b.survivor.1 (clean _ b.survivor.1) first
    (.step welcomeSig live (allowed _ (List.mem_append_left _ live)) second .stop)

open Preservation hiding Key

def Found (lookup : Std.U64 → RustM (Option Bytes)) (secret : Std.U64 → Bytes) (i : Nat) :=
  ∀ e : Std.U64, e.val = i → lookup e ⦃ k => k = some (secret e) ⦄

-- Per replacement, the adapter binds the Welcome and the scan of the two new
-- bundles to this exact chain. Only one-step opens, not full coverage, are assumed.
structure Delivery (h : History) (tip : Std.U64) (secret : Std.U64 → Bytes) where
  lookup : Std.U64 → RustM (Option Bytes)
  rows : Slice protocol.LadderRungData
  exporter : Found lookup secret tip.val
  unwrap : ∀ i j, Link h i j → Found lookup secret i → Found lookup secret j
  length : rows.length = tip.val
  checked : ∀ j (hj : j < rows.val.length), Found lookup secret (tip.val - 1 - j) →
    ValidLadderRung (rows.val[j]'hj)

-- Two accepted membership publications suffice for any nonempty batches. Host
-- delivery and decryption are separate: a signed log alone cannot imply a Welcome opens.
theorem replace {P : Type} {allow : P → Bool} {actor : P} (allowed : allow actor = true)
    {signed : Continuity.Evidence} {past : Log} {initial : State}
    (history : Run signed [] initial past s) (clean : Clean s)
    (removeSig : signed past s.epoch (eject b))
    (welcomeSig : signed (past ++ [eject b]) b.removal (add b))
    {h : History} (healthy : Healthy h) (number : Oid → Nat)
    (old : number s.epoch = h.epoch) (removed : number b.removal = h.epoch+1)
    (added : number b.welcome = h.epoch+2) (tip : Std.U64) (index : tip.val = number b.welcome)
    (pin : Preservation.Key) (secret : Std.U64 → Bytes)
    (delivery : ∀ k ∈ b.fresh, Delivery h tip secret) (parents : Oid → List Oid) :
    ∃ u, Run signed [] initial (past ++ plan b) u ∧ u.heads = s.heads ∧ u.epoch = b.welcome ∧
      u.active = kept b ++ b.fresh ∧ Clean u ∧
      (∀ request head, Window allow actor past (plan b) request head →
        ∃ n, head n = past ++ plan b ∧ ∀ t ≥ n, past ++ plan b <+: head t) ∧
      (∀ k ∈ b.lost, k ∈ u.retired ∧ ∀ suffix v, Run signed (past ++ plan b) u suffix v →
        k ∈ v.retired ∧ ∀ e ∈ suffix, e.signer ≠ k) ∧
      (∀ x, Covered parents (past ++ plan b) x ↔ Covered parents past x) ∧
      ∀ k (hk : k ∈ b.fresh), k ∈ u.active ∧ Admitted (delivery k hk).rows tip pin ∧
        (∀ i, i ≤ tip.val → Found (delivery k hk).lookup secret i) ∧
        ∀ {W : Type} (pack : Std.U64 → Payload → W) (unpack : Bytes → Std.U64 → W → Option Payload),
          (∀ e payload, unpack (secret e) e (pack e payload) = some payload) →
          ∀ {limit chain data}, Written pack limit chain data →
            (∀ e w, (e,w) ∈ chain → e.val ≤ tip.val) →
            read unpack (delivery k hk).lookup chain ⦃ r => ∃ out, r = some out ∧ out.val = data.val ⦄ := by
  obtain ⟨u,run,heads,epoch,active,ok,gone⟩ := publish b history clean
    (fun eq => by rw [eq] at removed; omega) (fun eq => by rw [eq] at added; omega) removeSig welcomeSig
  refine ⟨u,run,heads,epoch,active,ok,fun _ _ w => finish w allowed,?_,?_,?_⟩
  · exact fun k hx => ⟨gone k hx,fun _ _ later => retirement_persists later (gone k hx)⟩
  · intro x
    simp [Covered,roots,plan,eject,add]
  intro k hk
  let d := delivery k hk
  have keys : ∀ i, i ≤ tip.val → Found d.lookup secret i := by
    have start := d.exporter
    rw [index,added] at start ⊢
    exact restore healthy _ start d.unwrap
  refine ⟨by rw [active]; exact List.mem_append_right _ hk,full_scan pin d.length ?_,keys,?_⟩
  · exact fun j hj => d.checked j hj (keys _ (by omega))
  intro W pack unpack codec limit chain data written pastOnly
  exact (preservation pack unpack secret codec d.lookup
    (fun e w mem => keys _ (pastOnly e w mem) e rfl) written).2.2

end DeviceLoss
