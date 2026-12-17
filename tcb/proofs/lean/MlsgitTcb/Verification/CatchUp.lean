module
public import MlsgitTcb.Verification.Composition
@[expose] public section
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM mlsgit_tcb Preservation

namespace CatchUp
variable {S E : Type}
abbrev Result (S E : Type) := core.result.Result Unit E × S

def Keeps (slot : S → Nat → Prop) (a b : S) := ∀ k, slot a k → slot b k

def Ready (slot : S → Nat → Prop) (cursor : S → Nat) (s : S) (tip : Nat) :=
  cursor s ≤ tip ∧ ∀ k, k < cursor s → slot s k

-- A callback only promises one local effect. In particular, advance need not save any key.
-- `stable` means that storage, valid MLS input and membership allow both effects to complete.
structure Contract (api : protocol.EpochStore S E) (slot : S → Nat → Prop)
    (cursor : S → Nat) (tip : Nat) (stable : Prop) : Prop where
  preserve : ∀ s (i : Std.U64), cursor s = i.val → i.val ≤ tip →
    api.preserve s i ⦃ r => Keeps slot s r.2 ∧ cursor r.2 = i.val ∧
      match r.1 with | .Ok _ => slot r.2 i.val | .Err _ => ¬ stable ⦄
  advance : ∀ s (i : Std.U64), cursor s + 1 = i.val → i.val ≤ tip → slot s (cursor s) →
    api.advance s i ⦃ r => Keeps slot s r.2 ∧ cursor r.2 ≤ i.val ∧
      match r.1 with | .Ok _ => cursor r.2 = i.val | .Err _ => ¬ stable ⦄

variable {api : protocol.EpochStore S E} {slot : S → Nat → Prop} {cursor : S → Nat}
  {tip : Std.U64} {stable : Prop}

theorem driver (io : Contract api slot cursor tip.val stable) (s : S) (start : Std.U64)
    (atStart : cursor s = start.val) (ready : Ready slot cursor s tip.val) :
    protocol.catch_up api s start tip ⦃ r => Keeps slot s r.2 ∧ Ready slot cursor r.2 tip.val ∧
      match r.1 with
      | .Ok _ => cursor r.2 = tip.val ∧ slot r.2 tip.val
      | .Err _ => ¬ stable ⦄ := by
  unfold protocol.catch_up protocol.catch_up_loop
  apply loop.spec_decr_nat (measure := fun (_,i) => tip.val - i.val)
    (inv := fun (st,i) => cursor st = i.val ∧ Keeps slot s st ∧ Ready slot cursor st tip.val)
  · intro ⟨st,i⟩ inv
    obtain ⟨now,keep,bound,earlier⟩ := inv
    dsimp only at now keep bound earlier ⊢
    unfold protocol.catch_up_loop.body
    by_cases lt : i < tip
    · simp only [lt, ↓reduceIte]
      apply WP.spec_bind (io.preserve st i now (by omega))
      intro ⟨result,saved⟩ h
      obtain ⟨extends₁,same,status⟩ := h
      dsimp only at extends₁ same status ⊢
      cases result with
      | Err e =>
        apply (WP.spec_ok _).mpr
        dsimp only
        exact ⟨fun k hk => extends₁ k (keep k hk), ⟨by omega,fun k hk => extends₁ k (earlier k (by omega))⟩,status⟩
      | Ok u =>
        change slot saved i.val at status
        step as ⟨next,inc⟩
        have n : next.val = i.val + 1 := by scalar_tac
        apply WP.spec_bind (io.advance saved next (by omega) (by scalar_tac) (by rwa [same]))
        intro ⟨out,after⟩ h
        obtain ⟨extends₂,limit,done⟩ := h
        dsimp only at extends₂ limit done ⊢
        have retained : Keeps slot s after := fun k hk => extends₂ k (extends₁ k (keep k hk))
        have safe : Ready slot cursor after tip.val := by
          refine ⟨by scalar_tac, ?_⟩
          intro k hk
          apply extends₂
          by_cases eq : k = i.val
          · exact eq.symm ▸ status
          exact extends₁ k (earlier k (by omega))
        cases out with
        | Err e => exact (WP.spec_ok _).mpr ⟨retained,safe,done⟩
        | Ok _ =>
          apply (WP.spec_ok _).mpr
          exact ⟨done,retained,safe,by scalar_tac⟩
    · simp only [lt, ↓reduceIte]
      have last : i.val = tip.val := by scalar_tac
      apply WP.spec_bind (io.preserve st i now (by omega))
      intro ⟨result,saved⟩ h
      obtain ⟨extends₁,same,status⟩ := h
      dsimp only at extends₁ same status ⊢
      apply (WP.spec_ok _).mpr
      dsimp only
      refine ⟨fun k hk => extends₁ k (keep k hk), ⟨by omega,fun k hk => extends₁ k (earlier k (by omega))⟩, ?_⟩
      cases result with
      | Err _ => exact status
      | Ok _ => exact ⟨by omega,by rw [← last]; exact status⟩
  · exact ⟨atStart,fun _ h => h,ready⟩


-- A retry can see the partially advanced state, or an older DB restored from a backup.
-- Only durable slots survive. Another checkout can finish the operation before our retry.
inductive Attempts (api : protocol.EpochStore S E) (slot : S → Nat → Prop)
    (cursor : S → Nat) (tip : Std.U64) (first : S) : S → Prop where
  | start : Attempts api slot cursor tip first first
  | retry {s next : S} {fromEpoch : Std.U64} {out : Result S E} :
    Attempts api slot cursor tip first s → cursor s = fromEpoch.val →
    protocol.catch_up api s fromEpoch tip = ok out →
    cursor next ≤ cursor out.2 → Keeps slot out.2 next →
    Attempts api slot cursor tip first next

theorem restart {first s : S} (io : Contract api slot cursor tip.val False)
    (init : Ready slot cursor first tip.val) (runs : Attempts api slot cursor tip first s) :
    Keeps slot first s ∧ Ready slot cursor s tip.val := by
  induction runs with
  | start => exact ⟨fun _ h => h,init⟩
  | @retry old next epoch out _ live call back durable ih =>
    have h := driver io old epoch live ih.2
    rw [call, WP.spec_ok] at h
    exact ⟨fun k hk => durable k (h.1 k (ih.1 k hk)),
      back.trans h.2.1.1, fun k hk => durable k (h.2.1.2 k (hk.trans_le back))⟩

-- Availability relative to Git: if the retained file is supplied and storage works again,
-- the next fault-free run must finish, and the actual validated edits recover its bytes.
open Publication

def Has (lookup : S → Std.U64 → RustM (Option Bytes)) (secret : Std.U64 → Bytes)
    (s : S) (i : Nat) := ∀ e : Std.U64, e.val = i → lookup s e ⦃ k => k = some (secret e) ⦄

theorem recover_after_retries {first s : S} {live : Std.U64}
    (lookup : S → Std.U64 → RustM (Option Bytes)) (secret : Std.U64 → Bytes)
    (init : Ready (Has lookup secret) cursor first tip.val)
    (unreliable : Contract api (Has lookup secret) cursor tip.val False)
    (runs : Attempts api (Has lookup secret) cursor tip first s)
    {healthyApi : protocol.EpochStore S E}
    (healthy : Contract healthyApi (Has lookup secret) cursor tip.val True)
    (current : cursor s = live.val)
    {Wire : Type} (pack : Std.U64 → Payload → Wire)
    (unpack : Bytes → Std.U64 → Wire → Option Payload)
    (codec : ∀ e payload, unpack (secret e) e (pack e payload) = some payload)
    {chain : List (Std.U64 × Wire)} {limit : Nat} {data : Buffer}
    (written : Written pack limit chain data)
    (past : ∀ e w, (e,w) ∈ chain → e.val ≤ tip.val) :
    protocol.catch_up healthyApi s live tip ⦃ r =>
      r.1 = .Ok () ∧ cursor r.2 = tip.val ∧ Keeps (Has lookup secret) first r.2 ∧
      (read unpack (lookup r.2) chain ⦃ o => ∃ out, o = some out ∧ out.val = data.val ⦄) ⦄ := by
  obtain ⟨keep,safe⟩ := restart unreliable init runs
  apply WP.spec_mono (driver healthy s live current safe)
  intro ⟨result,final⟩ h
  obtain ⟨extends₁,ready,status⟩ := h
  cases result with
  | Err e => exact False.elim (status trivial)
  | Ok u =>
    change cursor final = tip.val ∧ Has lookup secret final tip.val at status
    refine ⟨rfl,status.1,fun k hk => extends₁ k (keep k hk),?_⟩
    refine (preservation pack unpack secret codec (lookup final) ?_ written).2.2
    intro e w mem
    have bound := past e w mem
    by_cases eq : e.val = tip.val
    · exact status.2 e eq
    exact ready.2 e.val (by rw [status.1]; omega) e rfl

end CatchUp

namespace CatchUp.Batch

-- A driver slot is volatile until the transaction commits. The durable cursor
-- identifies a device image, not just an epoch number (two forks can tie).
variable {S E : Type} {slot : S → Nat → Prop} {cursor : S → Nat} {tip : Std.U64}

inductive Step {E : Type} (slot : S → Nat → Prop) (cursor : S → Nat) (tip : Std.U64) : S → S → Prop where
  | abort {s} : Step (E := E) slot cursor tip s s
  | commit {s staged disk : S} {api : protocol.EpochStore S E} {base : Std.U64}
      (io : Contract api slot cursor tip.val False) (start : cursor s = base.val)
      (run : protocol.catch_up api s base tip = ok (.Ok (), staged))
      (durable : Keeps slot staged disk)
      (install : cursor disk = cursor s ∨ cursor disk = cursor staged) : Step (E := E) slot cursor tip s disk

-- Crashes before journal commit leave the original image. After commit, atomic
-- replacement or backup recovery may select either cursor, but not lose a slot.
theorem restart {first last : S} (init : Ready slot cursor first tip.val)
    (steps : Relation.ReflTransGen (Step (E := E) slot cursor tip) first last) :
    Keeps slot first last ∧ Ready slot cursor last tip.val ∧
    (cursor last = cursor first ∨ (cursor last = tip.val ∧ slot last tip.val)) := by
  induction steps with
  | refl => exact ⟨fun _ h => h, init, Or.inl rfl⟩
  | tail _ step ih =>
    cases step with
    | abort => exact ih
    | commit io start run durable install =>
      have good := driver io _ _ start ih.2.1
      rw [run, WP.spec_ok] at good
      obtain ⟨keeps, ready, done⟩ := good
      simp only at keeps ready done
      obtain ⟨atTip, key⟩ := done
      have keep := fun i h => durable i (keeps i (ih.1 i h))
      cases install with
      | inl old =>
        refine ⟨keep, ⟨by rw [old]; exact ih.2.1.1, fun i hi => ?_⟩, ?_⟩
        · exact durable i (keeps i (ih.2.1.2 i (by rwa [old] at hi)))
        · rw [old]; exact ih.2.2.imp_right fun h => ⟨h.1, durable _ key⟩
      | inr new =>
        exact ⟨keep, ⟨by rw [new]; exact ready.1, fun i hi => durable i (ready.2 i (by rwa [new] at hi))⟩,
          Or.inr ⟨new.trans atTip, durable _ key⟩⟩

end CatchUp.Batch
