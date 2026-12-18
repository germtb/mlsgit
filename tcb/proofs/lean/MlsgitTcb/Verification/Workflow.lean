module
public import MlsgitTcb.Verification.Git
@[expose] public section
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM mlsgit_tcb Checkout
open Preservation (Buffer Bytes Payload read preservation)

namespace Git.Workflow

-- Compare actual Git effects, not command exit codes. A failed checkout may
-- already have replaced some paths; a failed lockfile transaction replaces none.
abbrev Disk := String → Option (Nat × Bytes)
abbrev Lookup := Std.U64 → RustM (Option Bytes)
structure Plain where
  slots : Tree Bytes
  disk : Disk
structure Device (W : Type) where
  slots : Tree (Chain W)
  disk : Disk
  lookup : Lookup

inductive Event where
  | edit (path : String) (value : Option (Nat × Bytes))
  | restore (k : Key)
  | index (ops : List Change) (published : Bool)
  | rotate

variable {W : Type} (pack : String → Std.U64 → Payload → W)
  (unpack : String → Bytes → Std.U64 → W → Option Payload) (limit : Nat)
  (secret : Std.U64 → Bytes) (both : Bytes → Bytes → Bytes → Bytes)

def git (p : Plain) : Event → Plain
  | .edit path value => {p with disk := Function.update p.disk path value}
  | .restore k => {p with disk := Function.update p.disk k.1 (p.slots k)}
  | .index ops published => if published then {p with slots := ops.foldl (applyPlain both) p.slots} else p
  | .rotate => p

def Extends (old new : Lookup) := ∀ e, (old e ⦃ r => r = some (secret e) ⦄) →
    (new e ⦃ r => r = some (secret e) ⦄)

inductive Step : Device W → Event → Device W → Prop where
  | edit (s path value) : Step s (.edit path value) {s with disk := Function.update s.disk path value}
  | restore {s : Device W} {k m c b} (found : s.slots k = some (m,c))
      (opened : read (unpack k.1) s.lookup c = ok (some b)) :
      Step s (.restore k) {s with disk := Function.update s.disk k.1 (some (m,b.val))}
  | absent {s : Device W} {k} (missing : s.slots k = none) :
      Step s (.restore k) {s with disk := Function.update s.disk k.1 none}
  | index {s : Device W} {ops t} (prepared : Batch pack unpack limit secret s.lookup both s.slots ops t)
      (published : Bool) : Step s (.index ops published) {s with slots := if published then t else s.slots}
  | rotate (s : Device W) {new} (kept : Extends secret s.lookup new) :
      Step s .rotate {s with lookup := new}

inductive Run : Device W → List Event → Device W → Prop where
  | stop {s} : Run s [] s
  | more {s t u e es} : Step pack unpack limit secret both s e t → Run t es u → Run s (e::es) u

def Agrees (s : Device W) (p : Plain) := s.disk = p.disk ∧ Related pack limit secret s.lookup s.slots p.slots

variable {pack unpack limit secret both}
  (codec : ∀ path e payload, unpack path (secret e) e (pack path e payload) = some payload)
include codec

private theorem refine_step {s p t e} (agree : Agrees pack limit secret s p)
    (one : Step pack unpack limit secret both s e t) :
    Agrees pack limit secret t (git both p e) ∧ Extends secret s.lookup t.lookup := by
  obtain ⟨disk,slots⟩ := agree
  cases one with
  | edit => exact ⟨⟨by simp [git,disk], slots⟩,fun _ h => h⟩
  | @absent k missing =>
    have h := slots k
    rw [missing] at h
    cases eq : p.slots k <;> simp [eq] at h
    exact ⟨⟨by simp [git,disk,eq],slots⟩,fun _ h => h⟩
  | @restore k m c b found opened =>
    have h := slots k
    rw [found] at h
    cases eq : p.slots k with
    | none => simp [eq] at h
    | some v =>
      obtain ⟨n,data⟩ := v
      simp only [eq] at h
      obtain ⟨mode,keys,expected,written,bytes⟩ := h
      have result := (preservation _ _ _ (codec k.1) s.lookup keys written).2.2
      rw [opened,WP.spec_ok] at result
      obtain ⟨_,same,decoded⟩ := result
      cases same
      exact ⟨⟨by simp [git,disk,eq,mode,decoded,bytes],slots⟩,fun _ h => h⟩
  | index prepared published =>
    have h := (index_transaction codec slots prepared published).1
    cases published <;> exact ⟨⟨disk,h⟩,fun _ h => h⟩
  | rotate kept =>
    refine ⟨⟨disk,?_⟩,kept⟩
    intro k
    have h := slots k
    simp only [git]
    cases hs : s.slots k <;> cases hp : p.slots k <;> simp [hs,hp] at h ⊢
    obtain ⟨mode,keys,rest⟩ := h
    exact ⟨mode,fun e w mem => kept e (keys e w mem),rest⟩

-- Any prefix, including a crash cut, agrees on disk and on every logical slot.
-- If Git retains the corresponding object, even the last lookup can read it.
theorem no_extra_loss {s p t es} (agree : Agrees pack limit secret s p)
    (run : Run pack unpack limit secret both s es t) :
    ∀ before after, es = before ++ after → ∃ u,
      Run pack unpack limit secret both s before u ∧ Run pack unpack limit secret both u after t ∧
      let plain := before.foldl (git both) p
      Agrees pack limit secret u plain ∧ ∀ k m bytes, plain.slots k = some (m,bytes) →
        ∃ c, u.slots k = some (m,c) ∧
          (read (unpack k.1) t.lookup c ⦃ r => ∃ b, r = some b ∧ b.val = bytes ⦄) := by
  intro before
  induction before generalizing s p es with
  | nil =>
    intro after eq
    subst es
    refine ⟨s,.stop,run,agree,?_⟩
    have keep : Extends secret s.lookup t.lookup := by
      simp only [List.nil_append] at run
      induction run generalizing p with
      | stop => exact fun _ h => h
      | more one _ ih =>
        obtain ⟨next,kept⟩ := refine_step codec agree one
        exact fun e h => ih next e (kept e h)
    intro k m bytes visible
    have h := agree.2 k
    change p.slots k = _ at visible
    rw [visible] at h
    cases eq : s.slots k with
    | none => simp [eq] at h
    | some v =>
      obtain ⟨n,c⟩ := v
      simp only [eq] at h
      obtain ⟨mode,keys,data,written,rfl⟩ := h
      exact ⟨c,by simp [mode],(preservation _ _ _ (codec k.1) t.lookup
        (fun e w mem => keep e (keys e w mem)) written).2.2⟩
  | cons e rest ih =>
    intro after eq
    subst es
    cases run with
    | more step later =>
      obtain ⟨u,pre,post,h⟩ := ih (refine_step codec agree step).1 later after rfl
      exact ⟨u,.more step pre,post,h⟩

end Git.Workflow
