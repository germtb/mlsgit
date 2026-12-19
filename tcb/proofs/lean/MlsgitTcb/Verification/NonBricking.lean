module
public import MlsgitTcb.Verification.Transport
public import Mathlib.Data.List.Induction
@[expose] public section

/- Candidate recovery semantics, not implemented by the transport. A single consistent
   server stores a raw suffix after a trusted pin. Each reader's predicate includes
   all admission evidence, not just signature validity. Missing evidence is unknown. -/
namespace Publication.Continuity

abbrev Log := List Entry
abbrev Evidence := Log → Oid → Entry → Prop
variable {R : Type} {check : R → Evidence} {pin : Log} {s : State}

def Valid (check : R → Evidence) (pin : Log) (s : State) (r : R) (xs : Log) :=
  ∃ t, Run (check r) pin s xs t

-- Preserve even a publication that only one reader accepted and nobody acknowledged.
def Safe (check : R → Evidence) (pin : Log) (s : State) (raw next : Log) :=
  (∀ r, Valid check pin s r next) ∧
  ∀ r xs, xs <+: raw → Valid check pin s r xs → xs <+: next

def Agreement (check : R → Evidence) (pin : Log) (s : State) (raw : Log) :=
  ∀ xs, xs <+: raw → ∀ r q, Valid check pin s r xs → Valid check pin s q xs

variable {r q : R} {raw next xs ys : Log}

private theorem prefix_valid (h : Valid check pin s r ys) (pre : xs <+: ys) :
    Valid check pin s r xs := by
  obtain ⟨tail,rfl⟩ := pre
  obtain ⟨_,run⟩ := h
  obtain ⟨_,first,_⟩ := split_run run
  exact ⟨_,first⟩

-- Present transport: refresh must accept the entire advertised log, and a write
-- must extend it. No number of later appends can cure even a single rejected link.
theorem append_only_stuck (bad : ¬ Valid check pin s r raw) (tail : Log) :
    ¬ Valid check pin s r (raw ++ tail) :=
  fun ok => bad (prefix_valid ok (List.prefix_append raw tail))

private theorem before_bad {good : Log} {bad : Entry} (ok : Valid check pin s r xs)
    (invalid : ¬ Valid check pin s r (good ++ [bad])) (sub : xs <+: good ++ [bad]) : xs <+: good := by
  rcases List.prefix_or_prefix_of_prefix sub (List.prefix_append good [bad]) with h | h
  · exact h
  have le := sub.length_le
  simp only [List.length_append,List.length_singleton] at le
  by_cases short : xs.length ≤ good.length
  · rw [h.eq_of_length_le short]
  exact False.elim (invalid (by rwa [← sub.eq_of_length (by simp; omega)]))

private theorem longest (check : R → Evidence) (pin : Log) (s : State) (r : R) (raw : Log) :
    ∃ keep, keep <+: raw ∧ Valid check pin s r keep ∧
      ∀ xs, xs <+: raw → Valid check pin s r xs → xs <+: keep := by
  classical
  induction raw using List.reverseRecOn with
  | nil => exact ⟨[], List.prefix_refl _, ⟨_,.stop⟩, fun _ h _ => h⟩
  | append_singleton init e ih =>
    by_cases accepted : Valid check pin s r (init ++ [e])
    · exact ⟨_,List.prefix_refl _,accepted,fun _ h _ => h⟩
    obtain ⟨keep,pre,valid,maximal⟩ := ih
    refine ⟨keep,pre.trans (List.prefix_append _ _),valid,?_⟩
    intro xs sub ok
    exact maximal xs (before_bad ok accepted sub) ok

-- Characterization, not an oracle: agreement must be justified independently of
-- any one device's ability to read, decrypt or persist the candidate.
theorem safe_recovery_iff (reader : R) :
    (∃ repaired, Safe check pin s raw repaired) ↔ Agreement check pin s raw := by
  constructor
  · rintro ⟨next,accepted,kept⟩ xs sub r q ok
    exact prefix_valid (accepted q) (kept r xs sub ok)
  · intro agree
    obtain ⟨keep,pre,ok,maximal⟩ := longest check pin s reader raw
    exact ⟨keep,fun q => agree _ pre reader q ok,
      fun r xs sub valid => maximal _ sub (agree _ sub r reader valid)⟩

-- When the first rejected link is demonstrably invalid for all readers, no
-- later untrusted bytes matter. In particular keep need not be the local pin.
theorem certified_cut {good : Log} {bad : Entry} (accepted : ∀ v, Valid check pin s v good)
    (invalid : ∀ v, ¬ Valid check pin s v (good ++ [bad])) (garbage : Log) :
    Safe check pin s (good ++ bad :: garbage) good := by
  refine ⟨accepted,?_⟩
  intro v xs sub ok
  have first : good ++ [bad] <+: good ++ bad :: garbage := ⟨garbage,by simp⟩
  rcases List.prefix_or_prefix_of_prefix sub first with h | h
  · exact before_bad ok (invalid v) h
  · exact False.elim (invalid v (prefix_valid ok h))

-- Different evidence predicates cannot give different states for an identical accepted log.
theorem deterministic {u t : State} (h : Run (check r) pin s xs u)
    (other : Run (check q) pin s xs t) : u = t := by
  induction h generalizing t with
  | stop => cases other; rfl
  | step _ _ _ step _ ih =>
    cases other with
    | step _ _ _ step' tail =>
      cases Option.some.inj (step.symm.trans step')
      exact ih tail

-- Failures of public checks are sufficient for a cut. For a private validation
-- failure the last alternative requires a separate, universally sound argument.
theorem public_rejection {good : Log} {bad : Entry} {u : State}
    (pre : Run (check r) pin s good u)
    (reason : bad.signer ∉ u.active ∨ bad.signer ∈ u.retired ∨ advance u bad.op = none ∨
      ∀ v, ¬ check v (pin ++ good) u.epoch bad) :
    ∀ v, ¬ Valid check pin s v (good ++ [bad]) := by
  rintro v ⟨t,h⟩
  obtain ⟨m,accepted,last⟩ := split_run h
  cases deterministic pre accepted
  cases last with
  | step sig active eligible applied _ =>
    rcases reason with inactive | retired | invalid | denied
    · exact inactive active
    · exact eligible retired
    · rw [invalid] at applied; contradiction
    · exact denied v sig

-- Preserve every honest pin, including removals accepted during a lost reply.
theorem no_resurrection {u : State} (repair : Safe check pin s raw next)
    (sub : xs <+: raw) (prior : Run (check r) pin s xs u) :
    ∃ tail, next = xs ++ tail ∧ ∀ v, ∃ final,
      Run (check v) (pin ++ xs) u tail final ∧
      ∀ k ∈ u.retired, k ∈ final.retired ∧ ∀ e ∈ tail, e.signer ≠ k := by
  obtain ⟨tail,eq⟩ := repair.2 r xs sub ⟨u,prior⟩
  refine ⟨tail,eq.symm,?_⟩
  intro v
  obtain ⟨final,run⟩ := repair.1 v
  rw [← eq] at run
  obtain ⟨m,pre,post⟩ := split_run run
  cases deterministic prior pre
  exact ⟨final,post,fun _ => retirement_persists post⟩

def rotation (u : State) (writer replacement : Key) (epoch : Oid) : Entry :=
  ⟨writer, .membership epoch (replacement :: u.active.filter (· != writer))⟩

def publish (u : State) (writer : Key) (branch : Ref) (oid : Oid) : Entry :=
  ⟨writer, .write branch (u.heads branch) (some oid)⟩

-- Construct a fresh membership change and a real branch update, not just an idle state.
-- Signing, a well-formed MLS successor and valid code are inputs, not granted to a retired key.
theorem rotate_then_write {u : State} {k fresh : Key} {epoch oid : Oid} {branch : Ref}
    (cut : Safe check pin s raw xs) (pre : Run (check r) pin s xs u)
    (active : k ∈ u.active) (clean : ∀ a ∈ u.active, a ∉ u.retired)
    (unused : fresh ∉ u.active) (notRetired : fresh ∉ u.retired)
    (newEpoch : epoch ≠ u.epoch) (changed : u.heads branch ≠ some oid)
    (rotateOK : ∀ v, check v (pin ++ xs) u.epoch (rotation u k fresh epoch))
    (writeOK : ∀ v, check v (pin ++ xs ++ [rotation u k fresh epoch]) epoch (publish u fresh branch oid)) :
    let after := xs ++ [rotation u k fresh epoch, publish u fresh branch oid]
    Safe check pin s raw after ∧ ∃ final, (∀ v, Run (check v) pin s after final) ∧
      final.epoch = epoch ∧ final.heads branch = some oid ∧ fresh ∈ final.active ∧ k ∈ final.retired ∧
      (∀ a ∈ u.active, a ≠ k → a ∈ final.active) ∧
      ∀ b, b ≠ branch → final.heads b = u.heads b := by
  intro after
  let members := fresh :: u.active.filter (· != k)
  let mid : State := {u with epoch, active := members, retired := u.retired ++ u.active.filter (fun a => a ∉ members)}
  let final : State := {mid with heads := Function.update u.heads branch (some oid)}
  have eligible : ∀ a ∈ members, a ∉ u.retired := by
    intro a ha
    rcases List.mem_cons.mp ha with rfl | h
    · exact notRetired
    · exact clean a (List.mem_filter.mp h).1
  have first : advance u (rotation u k fresh epoch).op = some mid := by
    change advance u (.membership epoch members) = _
    simp [advance,newEpoch,mid]
    exact eligible
  have second : advance mid (publish u fresh branch oid).op = some final := by
    simp [advance,publish,mid,changed,final]
  have runs (v : R) : Run (check v) pin s after final := by
    obtain ⟨t,h⟩ := cut.1 v
    cases deterministic pre h
    apply join_run h
    exact .step (rotateOK v) active (clean k active) first
      (.step (writeOK v) (by simp [publish,mid,members]) (by simp [publish,mid,notRetired,unused]) second .stop)
  refine ⟨⟨fun v => ⟨final,runs v⟩,fun v a sub ok => (cut.2 v a sub ok).trans (List.prefix_append _ _)⟩,
    final,runs,rfl,?_,?_,?_,?_,?_⟩
  · simp [final]
  · simp [final,mid,members]
  · have ne : k ≠ fresh := by intro eq; exact unused (eq ▸ active)
    simp [final,mid,members,active,ne]
  · intro a ha ne; simp [final,mid,members,ha,ne]
  · intro b ne; simp [final,ne]

-- Abstract atomic compare-and-swap of the entire observed snapshot. Equality here
-- requires an exact lease, not agreement on the number of entries or on a local pin.
noncomputable def cas (observed current proposed : Log) : Log := by
  classical
  exact if observed = current then proposed else current

-- Physical appends may be arbitrary (including unusable bytes); only repairs may
-- replace a suffix. A refusal/crash before acceptance is the empty append.
inductive Trace (check : R → Evidence) (pin : Log) (s : State) (initial : Log) : Log → Prop where
  | start : Trace check pin s initial initial
  | append {current} (extra : Log) : Trace check pin s initial current →
      Trace check pin s initial (current ++ extra)
  | repair {current observed proposed} : Trace check pin s initial current →
      Safe check pin s observed proposed → Trace check pin s initial (cas observed current proposed)

theorem pins_survive_races (trace : Trace check pin s raw next)
    (sub : xs <+: raw) (ok : Valid check pin s r xs) : xs <+: next := by
  induction trace with
  | start => exact sub
  | append extra _ ih => exact ih.trans (List.prefix_append _ extra)
  | @repair current observed proposed _ safe ih =>
    unfold cas
    split
    · subst observed; exact safe.2 r xs ih ok
    · exact ih

-- A valid concurrent removal makes a stale proposal inapplicable. A lost ACK
-- followed by resending the same proposal cannot apply it twice.
theorem retry (observed current proposed : Log) :
    (observed ≠ current → cas observed current proposed = current) ∧
    cas observed observed proposed = proposed ∧
    cas observed (cas observed current proposed) proposed = cas observed current proposed := by
  classical
  by_cases h : observed = current <;> simp [cas,h]

-- Host restoration: each device keeps the log it accepted (its pin). A continuation
-- serves every device iff it extends each held log and every reader admits it.
def Serves (check : R → Evidence) (pin : Log) (s : State) (held : List Log) (next : Log) :=
  (∀ r, Valid check pin s r next) ∧ ∀ h ∈ held, h <+: next

-- The longest held log suffices: republish existing signed entries, never new history.
-- Every tip any device accepted, including a later-deleted branch, stays retained.
theorem republish {held : List Log} (nonempty : held ≠ [])
    (chain : ∀ a ∈ held, ∀ b ∈ held, a <+: b ∨ b <+: a)
    (admitted : ∀ h ∈ held, ∀ r, Valid check pin s r h) :
    ∃ top ∈ held, Serves check pin s held top ∧
      ∀ h ∈ held, ∀ r u branch id, Run (check r) pin s h u → u.heads branch = some id →
        s.heads branch = some id ∨ id ∈ roots top := by
  obtain ⟨top,hm⟩ : ∃ top, top ∈ held.argmax List.length := by
    cases eq : held.argmax List.length with
    | none => exact absurd (List.argmax_eq_none.mp eq) nonempty
    | some t => exact ⟨t,Option.mem_def.mpr rfl⟩
  have mem := List.argmax_mem hm
  have below : ∀ h ∈ held, h <+: top := by
    intro h hh
    rcases chain h hh top mem with p | p
    · exact p
    · have eq := p.eq_of_length (Nat.le_antisymm p.length_le (List.le_of_mem_argmax hh hm))
      subst eq
      exact List.prefix_refl _
  refine ⟨top,mem,⟨admitted top mem,below⟩,?_⟩
  intro h hh r u branch id run tip
  obtain ⟨tail,eq⟩ := below h hh
  rw [← eq]
  exact retains_historical_tip run tip

-- Exact condition for continuing without any device abandoning accepted state: no two
-- held logs diverge (a fork) and every reader admits every held entry (no device holds
-- an entry another cannot process). Otherwise some device must re-enroll.
theorem restore_iff {held : List Log} (nonempty : held ≠ []) :
    (∃ next, Serves check pin s held next) ↔
      (∀ a ∈ held, ∀ b ∈ held, a <+: b ∨ b <+: a) ∧ ∀ h ∈ held, ∀ r, Valid check pin s r h := by
  constructor
  · rintro ⟨next,ok,ext⟩
    exact ⟨fun a ha b hb => List.prefix_or_prefix_of_prefix (ext a ha) (ext b hb),
      fun h hh r => prefix_valid (ok r) (ext h hh)⟩
  · rintro ⟨chain,admitted⟩
    obtain ⟨top,_,serves,_⟩ := republish nonempty chain admitted
    exact ⟨top,serves⟩

namespace Example
-- One reader admits a removal of key 1, the other permanently rejects the link.
-- This models divergent admission, not proof that any concrete MLS message does this.
def initial : State := ⟨0,fun _ => none,[0,1],[]⟩
def remove : Entry := ⟨0,.membership 1 [0]⟩
def writes : Entry := ⟨1,.write "topic" none (some 7)⟩
def evidence (reader : Bool) : Evidence := fun _ _ e => e.signer = 0 → reader = true

-- Dropping the link lets the removed key write; keeping it cannot repair both views.
theorem conflicting_removal :
    Valid evidence [] initial true [remove] ∧
    (∀ tail, ¬ Valid evidence [] initial false (remove :: tail)) ∧
    (∀ v, Valid evidence [] initial v [writes]) ∧
    ¬ Valid evidence [] initial true [remove,writes] ∧
    ¬ ∃ next, Safe evidence [] initial [remove] next := by
  have yes : Valid evidence [] initial true [remove] := by
    refine ⟨⟨1,initial.heads,[0],[1]⟩,.step (fun _ => rfl) (by simp [remove,initial])
      (by simp [remove,initial]) ?_ .stop⟩
    simp [advance,remove,initial]
  have no : ¬ Valid evidence [] initial false [remove] := by
    rintro ⟨_,h⟩
    cases h with
    | step admitted _ _ _ _ => exact Bool.false_ne_true (admitted rfl)
  refine ⟨yes,fun tail => append_only_stuck no tail,?_,?_,?_⟩
  · intro v
    refine ⟨{initial with heads := Function.update initial.heads "topic" (some 7)},
      .step (by simp [evidence,writes]) (by simp [writes,initial]) (by simp [writes,initial]) ?_ .stop⟩
    simp [advance,writes,initial]
  · rintro ⟨_,h⟩
    cases h with
    | step _ _ _ applied rest =>
      simp [advance,remove,initial] at applied
      subst_vars
      cases rest with
      | step _ active _ _ _ => simp [writes] at active
  · intro repaired
    exact no ((safe_recovery_iff true).mp repaired _ (List.prefix_refl _) true false yes)

-- If the only observation is a failed read, the two readers can instead stand
-- for two possible worlds. Each world alone has a solution; no blind choice works.
theorem unavailable_is_not_invalid :
    (∀ world, ∃ next, Safe (fun _ : Unit => evidence world) [] initial [remove] next) ∧
    ¬ ∃ next, ∀ world, Safe (fun _ : Unit => evidence world) [] initial [remove] next := by
  constructor
  · intro world
    apply (safe_recovery_iff ()).mpr
    exact fun _ _ _ _ h => h
  · rintro ⟨next,works⟩
    apply conflicting_removal.2.2.2.2
    exact ⟨next,fun v => (works v).1 (),fun v => (works v).2 ()⟩

-- Negative control: a safe plan made before another publisher wins would lose
-- a valid removal under unconditional replacement, even if the plan is signed.
theorem stale_overwrite :
    let all := fun _ : Unit => evidence true
    Safe all [] initial [] [writes] ∧ ¬ Safe all [] initial [remove] [writes] ∧
    cas [] [remove] [writes] = [remove] := by
  intro all
  refine ⟨⟨fun _ => conflicting_removal.2.2.1 true,?_⟩,?_,(retry _ _ _).1 (by simp)⟩
  · intro v xs h _
    exact h.trans (by simp)
  · intro lost
    have pre := lost.2 () [remove] (List.prefix_refl _) conflicting_removal.1
    have eq := pre.eq_of_length rfl
    have key := congrArg (fun l => l.map Entry.signer) eq
    simp [remove,writes] at key

-- Positive control: even grant every signature, including the broken update.
-- The valid removal before it must survive. The surviving member must actually
-- rotate, publish under the new key, and leave both previous keys retired.
def signed : Unit → Evidence := fun _ _ _ _ => True
def remaining : State := ⟨1,initial.heads,[0],[1]⟩
def stale : Entry := ⟨0,.membership 1 [0]⟩

theorem signed_stall_and_recovery (garbage : Log) :
    let raw := remove :: stale :: garbage
    let keep := [remove]
    let after := keep ++ [rotation remaining 0 2 2, publish remaining 2 "topic" 7]
    (∀ tail, ¬ Valid signed [] initial () (raw ++ tail)) ∧
    Trace signed [] initial raw after ∧ Safe signed [] initial raw after ∧
    ∃ final, Run (signed ()) [] initial after final ∧ final.epoch = 2 ∧
      final.heads "topic" = some 7 ∧ 2 ∈ final.active ∧ 0 ∈ final.retired ∧ 1 ∈ final.retired := by
  intro raw keep after
  have pre : Run (signed ()) [] initial keep remaining := by
    refine .step trivial (by simp [remove,initial]) (by simp [remove,initial]) ?_ .stop
    simp [remove,initial,remaining,advance]
  have invalid := public_rejection (bad := stale) pre
    (Or.inr (Or.inr (Or.inl (by simp [remaining,advance,stale]))))
  have cut : Safe signed [] initial raw keep :=
    certified_cut (fun _ => ⟨_,pre⟩) invalid garbage
  obtain ⟨safe,final,run,epoch,head,live,retired,_,_⟩ :=
    rotate_then_write (k := 0) (fresh := 2) (epoch := 2) (branch := "topic") (oid := 7)
      cut pre (by simp [remaining]) (by simp [remaining]) (by simp [remaining])
      (by simp [remaining]) (by simp [remaining]) (by simp [remaining,initial])
      (fun _ => trivial) (fun _ => trivial)
  have installed : Trace signed [] initial raw keep := by
    rw [← (retry raw raw keep).2.1]
    exact .repair .start cut
  refine ⟨append_only_stuck (append_only_stuck (invalid ()) garbage), .append _ installed,
    safe,final,run (),epoch,head,live,retired,?_⟩
  have suffix := resume_from_pin pre (run ())
  exact (retirement_persists suffix (show 1 ∈ remaining.retired by simp [remaining])).1

end Example
end Publication.Continuity
