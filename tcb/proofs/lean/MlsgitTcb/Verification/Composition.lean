module
public import MlsgitTcb.Verification.Export
public import MlsgitTcb.Verification.Freshness
public import MlsgitTcb.Verification.Integrity
public import MlsgitTcb.Verification.PublicationBridge
@[expose] public section
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM mlsgit_tcb

namespace Publication

-- Server events in atomic ref-transaction order. A slot denotes a signed parent prefix
-- on one consistent server. A lost reply is allowed for either outcome.
inductive Reply where
  | ack | rejected | unknown

structure Call where
  start : Nat
  finish : Nat
  slot : Nat
  entry : Entry
  reply : Reply

variable (signed : List Entry → Oid → Entry → Prop) (parents : Oid → List Oid)
  (check : List Entry → Entry → Oid → Prop)

-- Only the per-operation stack walk is extracted. The atomic server is an assumption.
def Imported (p : List Entry) (e : Entry) : Prop :=
  ∃ (G E : Type) (api : List Entry → Entry → protocol.ImportGraph G Oid E)
    (seen : G → Oid → Bool) (g out : G),
    (∀ q f, ImportWalk.Adapter (api q f) seen parents (check q f)) ∧
    (∀ t, ImportWalk.Fits parents t) ∧
    (∀ x, seen g x = true ↔ Covered parents p x) ∧
    incremental api p g [e] = ok (some out)

private theorem imported_full {p e} (accepted : Imported parents check p e) : Full parents check p [e] := by
  obtain ⟨G,E,api,seen,g,out,contract,finite,initial,result⟩ := accepted
  have spec := incremental_iff_full parents check api seen contract finite p [e] g initial
  rw [result, WP.spec_ok] at spec
  exact spec.1

inductive Transactions : Nat → List Entry → State → List Call → State → Prop where
  | idle {clock p s} : Transactions clock p s [] s
  | reject {clock p s c rest last} : c.reply ≠ Reply.ack →
      Transactions clock p s rest last → Transactions clock p s (c :: rest) last
  | commit {clock p s c next rest last tick} :
      clock ≤ tick → c.start ≤ tick → tick ≤ c.finish → c.reply ≠ Reply.rejected →
      c.slot = p.length → signed p s.epoch c.entry →
      c.entry.signer ∈ s.active → c.entry.signer ∉ s.retired →
      advance s c.entry.op = some next → Imported parents check p c.entry →
      Transactions tick (p ++ [c.entry]) next rest last → Transactions clock p s (c :: rest) last

-- Legal sequential explanation: every acknowledgement survives, every refusal is excluded,
-- accepted retries cannot share a slot and no non-overlapping calls are inverted.
theorem linearizable {clock p s calls last} (trace : Transactions signed parents check clock p s calls last) :
    ∃ order : List Call,
      order.Sublist calls ∧
      (∀ c ∈ calls, c.reply = Reply.ack → c ∈ order) ∧
      (∀ c ∈ order, c.reply ≠ Reply.rejected ∧ clock ≤ c.finish ∧ p.length ≤ c.slot) ∧
      order.Pairwise (fun a b => a.slot < b.slot ∧ a.start ≤ b.finish) ∧
      Run signed p s (order.map Call.entry) last ∧ Full parents check p (order.map Call.entry) ∧
      (∀ k ∈ s.retired, ∀ c ∈ order, c.entry.signer ≠ k) := by
  induction trace with
  | idle => exact ⟨[],.slnil,by simp,by simp,by simp,.stop,by simp [Full],by simp⟩
  | @reject clock p s c rest last denied _ ih =>
    obtain ⟨order,sub,ack,props⟩ := ih
    refine ⟨order,.cons _ sub,?_,props⟩
    intro x hx ok
    rcases List.mem_cons.mp hx with rfl | h
    · exact False.elim (denied ok)
    · exact ack x h ok
  | @commit clock p s c next rest last tick time start finish accepted slot sig live fresh state valid _ ih =>
    obtain ⟨order,sub,ack,legal,pairs,run,full,_⟩ := ih
    have joined : Run signed p s (c.entry :: order.map Call.entry) last :=
      .step sig live fresh state run
    refine ⟨c::order,.cons_cons _ sub,?_,?_,List.pairwise_cons.mpr ⟨?_,pairs⟩,joined,?_,?_⟩
    · intro x hx ok
      rcases List.mem_cons.mp hx with rfl | h
      · exact List.mem_cons_self
      · exact List.mem_cons_of_mem _ (ack x h ok)
    · intro x hx
      rcases List.mem_cons.mp hx with rfl | h
      · exact ⟨accepted,by omega,by omega⟩
      · obtain ⟨a,b,d⟩ := legal x h
        simp only [List.length_append,List.length_singleton] at d
        exact ⟨a,by omega,by omega⟩
    · intro x hx
      obtain ⟨_,b,d⟩ := legal x hx
      simp only [List.length_append,List.length_singleton] at d
      omega
    · exact (full_cons parents check p c.entry _).mpr ⟨((full_cons parents check p c.entry []).mp
      (imported_full parents check valid)).1,full⟩
    · intro k hk x hx
      exact (retirement_persists joined hk).2 x.entry (List.mem_map_of_mem hx)

end Publication

namespace Recovery

-- One exposed own rotation. Each bit is a durable post-rename observation. The backup
-- contains the parent, the sender contains the child. Never model a write as a multi-file swap.
structure Disk where
  child : Bool
  signer : Bool
  journal : Bool
  backup : Bool
  sender : Bool
  deriving DecidableEq

def ready (accepted : Bool) : Disk := ⟨accepted,accepted,accepted,false,!accepted⟩

def safe (accepted : Bool) (d : Disk) :=
  (accepted = false → d.sender = true ∧ d.journal = false ∧ (d.child = true → d.backup = true)) ∧
  (d.sender = false → d.child = true ∧ d.signer = true ∧ d.journal = true)

-- Commit/rollback here use the two settled online observations, not a stale ref.
def step (d : Disk) (decision : protocol.RecoveryDecision) : Disk :=
  match decision with
  | .KeepIndeterminate => d
  | .RollbackAndClear =>
    if d.child && d.backup then {d with child := false}
    else if d.signer then {d with signer := false}
    else {d with backup := false}
  | .CommitAndClear =>
    if !d.child && d.sender then {d with child := true}
    else if !d.signer then {d with signer := true}
    else if !d.journal then {d with journal := true}
    else if d.backup then {d with backup := false}
    else {d with sender := false}

def online (accepted : Bool) := protocol.decide_recovery_action false (!accepted) false (!accepted) false true

def next (accepted : Bool) (d : Disk) := step d (if accepted then .CommitAndClear else .RollbackAndClear)

theorem selected (accepted : Bool) (d : Disk) :
    online accepted ⦃ decision => step d decision = next accepted d ⦄ := by
  cases accepted <;> simp [online,protocol.decide_recovery_action,next]

-- Arbitrary interruptions (before or after an atomic operation), including a late acceptance.
inductive Prefix : Bool → Disk → Prop where
  | exposed : Prefix false ⟨true,false,false,true,true⟩
  | crash {a d} : Prefix a d → Prefix a d
  | write {a d} : Prefix a d → Prefix a (next a d)
  | delayed {d} : Prefix false d → Prefix true d

theorem survives {a d} (run : Prefix a d) : safe a d := by
  induction run with
  | exposed => simp [safe]
  | crash _ ih => exact ih
  | delayed _ ih => exact ⟨by simp,ih.2⟩
  | @write a d _ ih =>
    cases d; cases a <;> simp [safe,next,step] at * <;> split_ifs <;> simp_all; grind

def finish (a : Bool) (d : Disk) := (next a)^[5] d

-- Once availability resumes, five abstract progress steps suffice; all further retries agree.
theorem converges {a d} (run : Prefix a d) :
    safe a d ∧ finish a d = ready a ∧ finish a (finish a d) = finish a d := by
  have all : ∀ b disk, safe b disk → finish b disk = ready b := by
    intro b disk
    rcases disk with ⟨c,i,j,k,s⟩
    cases b <;> cases c <;> cases i <;> cases j <;> cases k <;> cases s <;>
      simp [safe,finish,Function.iterate_succ_apply,next,step,ready]
  have h := survives run
  refine ⟨h,all a d h,?_⟩
  rw [all a d h]; apply all; cases a <;> simp [safe,ready]

-- Each callback may report failure before or after its durable effect. Track a successful
-- directory barrier separately: its absence must preclude marker removal even on retry.
structure Store where
  disk : Disk
  synced : Bool

def Effect {E : Type} (op : Store → RustM ((core.result.Result Unit E) × Store))
    (s t : Store) := op s ⦃ r => r.2 = t ∨ (r.2 = s ∧ r.1 ≠ .Ok ()) ⦄

theorem finalization {E : Type} (io : protocol.Finalize Store E) (d : Disk)
    (run : Prefix true d) (installed : d.child = true)
    (identity : Effect io.identity ⟨d,false⟩ ⟨{d with signer := true},false⟩)
    (journal : Effect io.journal ⟨{d with signer := true},false⟩
      ⟨{d with signer := true, journal := true},false⟩)
    (sync : Effect io.sync ⟨{d with signer := true, journal := true},false⟩
      ⟨{d with signer := true, journal := true},true⟩)
    (clear : Effect io.clear ⟨{d with signer := true, journal := true},true⟩
      ⟨next true {d with signer := true, journal := true},true⟩) :
    protocol.finalize io ⟨d,false⟩ ⦃ r =>
      safe true r.2.disk ∧ finish true r.2.disk = ready true ∧
      (r.1 = .Ok () ∨ r.2.disk.backup ≠ d.backup ∨ r.2.disk.sender ≠ d.sender →
        r.2.synced = true ∧ r.2.disk.signer = true ∧ r.2.disk.journal = true) ⦄ := by
  have signed : Prefix true {d with signer := true} := by
    by_cases h : d.signer = true
    · rw [show {d with signer := true} = d by rw [← h]]; exact run
    · simpa [next,step,installed,h] using Prefix.write run
  have logged : Prefix true {d with signer := true, journal := true} := by
    by_cases h : d.journal = true
    · simpa [h] using signed
    · simpa [next,step,installed,h] using Prefix.write signed
  have a := converges run
  have b := converges signed
  have c := converges logged
  have z := converges (Prefix.write logged)
  unfold protocol.finalize
  apply WP.spec_bind identity
  rintro ⟨r,s⟩ hs
  cases r with
  | Err => apply (WP.spec_ok _).mpr; grind
  | Ok u =>
    cases u
    have eq : s = ⟨{d with signer := true},false⟩ := by grind
    subst s
    apply WP.spec_bind journal
    rintro ⟨r,s⟩ ht
    cases r with
    | Err => apply (WP.spec_ok _).mpr; grind
    | Ok u =>
      cases u
      have eq : s = ⟨{d with signer := true, journal := true},false⟩ := by grind
      subst s
      apply WP.spec_bind sync
      rintro ⟨r,s⟩ hu
      cases r with
      | Err => apply (WP.spec_ok _).mpr; grind
      | Ok u =>
        cases u
        have eq : s = ⟨{d with signer := true, journal := true},true⟩ := by grind
        subst s
        apply WP.spec_mono clear
        rintro ⟨r,s⟩ (h | ⟨h, _⟩) <;> simp only at h <;> subst s
        · refine ⟨z.1,z.2.1,?_⟩
          simp [next,step,installed]; split <;> simp
        · exact ⟨c.1,c.2.1,by simp⟩

end Recovery

namespace Preservation
open Publication

-- Link the historical root and journal theorems to byte reconstruction, not just key presence.
-- `chain` is the file at `id`, as supplied by the authenticated Git tree adapter.
theorem retained_recovery {Wire : Type} (pack : Std.U64 → Payload → Wire)
    (unpack : Bytes → Std.U64 → Wire → Option Payload) (secret : Std.U64 → Bytes)
    (codec : ∀ e payload, unpack (secret e) e (pack e payload) = some payload)
    {chain : List (Std.U64 × Wire)} {limit : Nat} {data : Buffer} {body : Body}
    (written : Written pack limit chain data)
    {signed : List Entry → Oid → Entry → Prop} {p a b : List Entry} {s t : State}
    {branch : Ref} {id : Oid} (initial : s.heads branch = none)
    (published : Run signed p s a t) (tip : t.heads branch = some id)
    {start last : List Bool} {steps : List (List Bool)} (journal : Journal start steps last)
    (supplied : ∀ e w, (e,w) ∈ chain → start.getD e.val false = true ∨
        ∃ m ∈ steps, m.getD e.val false = true)
    {commit : Nat → Bytes → Bytes} {expected : Nat → Bytes}
    (writes : Export commit expected body)
    (coverage : ∀ e : Std.U64, last.getD e.val false = true → e.val * 32 + 32 ≤ body.length)
    (binding : ∀ e : Std.U64, ∀ k : Preservation.Key,
      commit e.val k.val = expected e.val → k.val = secret e) :
    id ∈ roots (a ++ b) ∧
      read unpack (lookupSlot body) chain ⦃ r => ∃ out, r = some out ∧ out.val = data.val ⦄ := by
  refine ⟨(retains_historical_tip published tip).resolve_left (by simp [initial]), ?_⟩
  refine (preservation pack unpack secret codec (lookupSlot body) ?_ written).2.2
  intro e w mem
  exact exported_slot writes e (coverage e
    (multi_step_sync_decryption_monotonicity journal _ (supplied e w mem))) _ (binding e)

end Preservation
