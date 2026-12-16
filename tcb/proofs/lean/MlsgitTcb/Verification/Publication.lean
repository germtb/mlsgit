module
public import Mathlib.Logic.Function.Basic
public section

/- Abstract publication specification, not an extraction of the Git transport. -/
namespace Publication

abbrev Key := Nat
abbrev Ref := String
abbrev Oid := Nat

inductive Op where
  | write (branch : Ref) (old new : Option Oid)
  | membership (next : Oid) (roster : List Key)

structure Entry where
  signer : Key
  op : Op

structure State where
  epoch : Oid
  heads : Ref → Option Oid
  active : List Key
  retired : List Key

-- Signed binds the entire ordered prefix (the abstract parent hash), epoch and operation.
variable (Signed : List Entry → Oid → Entry → Prop)

@[expose] def advance (s : State) (op : Op) : Option State :=
  match op with
  | .write b old new =>
      if s.heads b = old ∧ old ≠ new then
        some {s with heads := Function.update s.heads b new}
      else none
  | .membership next roster =>
      if next ≠ s.epoch ∧ ∀ k ∈ roster, k ∉ s.retired then
        some {s with epoch := next, active := roster, retired := s.retired ++ s.active.filter (fun k => k ∉ roster)}
      else none

inductive Run : List Entry → State → List Entry → State → Prop where
  | stop {p s} : Run p s [] s
  | step {p s e t rest final} :
      Signed p s.epoch e → e.signer ∈ s.active → e.signer ∉ s.retired →
      advance s e.op = some t → Run (p ++ [e]) t rest final →
      Run p s (e :: rest) final

variable {Signed} {p xs : List Entry} {s t : State}

-- Every accepted prefix can be replayed independently, retaining an authorized suffix.
theorem split_run {a b : List Entry} (h : Run Signed p s (a ++ b) t) :
    ∃ u, Run Signed p s a u ∧ Run Signed (p ++ a) u b t := by
  induction a generalizing p s with
  | nil => exact ⟨s, .stop, by simpa using h⟩
  | cons e rest ih =>
    cases h with
    | step sig live fresh accepted tail =>
      obtain ⟨u, ha, hb⟩ := ih tail
      exact ⟨u, .step sig live fresh accepted ha, by simpa using hb⟩

theorem retirement_persists (h : Run Signed p s xs t) {k : Key} (hk : k ∈ s.retired) :
    k ∈ t.retired ∧ ∀ e ∈ xs, e.signer ≠ k := by
  induction h with
  | stop => exact ⟨hk, by simp⟩
  | @step p s e u rest final sig live fresh accepted tail ih =>
    have kept : k ∈ u.retired := by
      cases he : e.op <;> rw [he] at accepted <;> simp only [advance] at accepted <;>
        split at accepted <;> simp at accepted <;> subst_vars <;> simp_all
    obtain ⟨last, later⟩ := ih kept
    refine ⟨last, ?_⟩
    intro x hx
    rcases List.mem_cons.mp hx with rfl | hm
    · intro eq; exact fresh (eq.symm ▸ hk)
    · exact later x hm

-- A removal/rotation excludes the old key from every later operation, on every branch.
theorem revocation {a b : List Entry} {e : Entry} {next : Oid} {members : List Key}
    (h : Run Signed p s (a ++ e :: b) t) (op : e.op = .membership next members) :
    ∃ u, Run Signed p s a u ∧ Signed (p ++ a) u.epoch e ∧
      ∀ k ∈ u.active, k ∉ members → k ∈ t.retired ∧ ∀ x ∈ b, x.signer ≠ k := by
  obtain ⟨u, first, suffix⟩ := split_run h
  cases suffix with
  | step sig live fresh accepted tail =>
    refine ⟨u, first, sig, ?_⟩
    intro k hk gone
    apply retirement_persists tail
    rw [op] at accepted
    simp only [advance] at accepted
    split at accepted <;> simp at accepted; subst_vars; simp_all

-- No branch may change through membership changes or publications on other branches.
theorem branch_authorization (h : Run Signed p s xs t) (b : Ref) (changed : s.heads b ≠ t.heads b) :
    ∃ a e rest u new, xs = a ++ e :: rest ∧ Run Signed p s a u ∧
      Signed (p ++ a) u.epoch e ∧ e.signer ∈ u.active ∧ e.signer ∉ u.retired ∧
      e.op = Op.write b (u.heads b) new ∧ new = t.heads b := by
  induction h with
  | stop => exact False.elim (changed rfl)
  | @step p s e u rest final sig live fresh accepted tail ih =>
    by_cases he : u.heads b = final.heads b
    · refine ⟨[], e, rest, s, final.heads b, rfl, .stop, by simpa, live, fresh, ?_, rfl⟩
      cases hop : e.op with
      | membership => rw [hop] at accepted; simp only [advance] at accepted; split at accepted <;> simp at accepted; subst_vars; simp_all
      | write name old new =>
        rw [hop] at accepted
        simp only [advance] at accepted
        split at accepted <;> simp at accepted; subst_vars; simp_all
        by_cases eq : b = name <;> simp_all
    · obtain ⟨a, x, r, v, n, eq, pre, signed, active, valid, op, last⟩ := ih he
      exact ⟨e :: a, x, r, v, n, by simp [eq], .step sig live fresh accepted pre,
        by simpa using signed, active, valid, op, last⟩

-- Full replay and incremental replay from an authenticated prefix yield the same state.
theorem unique_replay {u : State} (h : Run Signed p s xs t) (other : Run Signed p s xs u) : t = u := by
  induction h generalizing u with
  | stop => cases other; rfl
  | step _ _ _ accepted _ ih =>
    cases other with
    | step _ _ _ accepted' tail =>
      cases Option.some.inj (accepted.symm.trans accepted')
      exact ih tail

theorem resume_from_pin {a b : List Entry} {u : State}
    (pinned : Run Signed p s a u) (full : Run Signed p s (a ++ b) t) :
    Run Signed (p ++ a) u b t := by
  obtain ⟨v, prefixRun, rest⟩ := split_run full
  exact unique_replay prefixRun pinned ▸ rest

-- Retention roots are the additional Git parents required for each successful write.
@[expose] def roots (xs : List Entry) : List Oid :=
  xs.filterMap fun e => match e.op with
    | .write _ _ dst => dst
    | .membership _ _ => none

-- Any tip visible at any prefix survives later deletions, replacements and key changes.
theorem retains_historical_tip {a b : List Entry} {u : State} {branch : Ref} {id : Oid}
    (prefixRun : Run Signed p s a u) (tip : u.heads branch = some id) :
    s.heads branch = some id ∨ id ∈ roots (a ++ b) := by
  by_cases initial : s.heads branch = some id
  · exact Or.inl initial
  obtain ⟨l, e, r, v, new, eq, _, _, _, _, op, last⟩ :=
    branch_authorization prefixRun branch (by rw [tip]; exact initial)
  right
  rw [eq]
  apply List.mem_filterMap.mpr
  exact ⟨e, by simp, by rw [op, last, tip]⟩

end Publication
