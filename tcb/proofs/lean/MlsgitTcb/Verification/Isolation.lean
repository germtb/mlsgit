module
public import MlsgitTcb.Verification.Git
@[expose] public section
open Aeneas Aeneas.Std RustM mlsgit_tcb Checkout
open Preservation (Bytes Buffer Payload Written read preservation)

namespace Git.Isolation

-- A private projection for reasoning only. Never save it as a tree or interpret
-- an opaque file as absent. The real slot retains its exact mode and ciphertext.
abbrev Blocked := Key → Prop
variable {W : Type} {bad : Blocked} {s view : Tree (Chain W)}
  {pack : String → Std.U64 → Payload → W}
  {unpack : String → Bytes → Std.U64 → W → Option Payload}
  {limit : Nat} {secret : Std.U64 → Bytes} {lookup : Std.U64 → RustM (Option Bytes)}
  {both : Bytes → Bytes → Bytes → Bytes}

def Projects (bad : Blocked) (s view : Tree (Chain W)) := ∀ k,
  (bad k → view k = none) ∧ (¬ bad k → s k = view k)

-- A write must supply a validated representation. The reuse shortcut cannot
-- fire for an opaque slot in the projection. Copy and merge consume old slots.
def Allowed (bad : Blocked) (k : Key) : Action → Prop
  | .write .. | .erase => True
  | .copy i => ¬ bad (k.1,i)
  | .merge _ b o t _ => ¬ bad (k.1,b) ∧ ¬ bad (k.1,o) ∧ ¬ bad (k.1,t)

def remaining (bad : Blocked) (ops : List Change) : Blocked :=
  fun j => bad j ∧ j ∉ ops.map Prod.fst

def Independent (bad : Blocked) : List Change → Prop
  | [] => True
  | (k,a) :: rest => Allowed bad k a ∧ Independent (fun j => bad j ∧ j ≠ k) rest

private theorem load {p i b} (proj : Projects bad s view) (free : ¬ bad (p,i))
    (h : Load unpack lookup view p i b) : Load unpack lookup s p i b := by
  cases h with
  | missing absent empty => exact .missing ((proj _).2 free |>.trans absent) empty
  | found found decoded => exact .found ((proj _).2 free |>.trans found) decoded

private theorem prepare {k a out} (proj : Projects bad s view) (allowed : Allowed bad k a)
    (h : Prepare pack unpack limit secret lookup both view k a out) :
    Prepare pack unpack limit secret lookup both s k a out := by
  cases h with
  | write rep => exact .write rep
  | erase => exact .erase
  | reuse actual decoded action =>
    have free : ¬ bad k := by
      intro blocked
      rw [(proj k).1 blocked] at actual
      contradiction
    exact .reuse (((proj k).2 free).trans actual) decoded action
  | @copy i =>
    rw [← (proj (k.1,i)).2 allowed]
    exact .copy
  | merge hb ho ht hc rep =>
    obtain ⟨b,o,t⟩ := allowed
    exact .merge (load proj b hb) (load proj o ho) (load proj t ht) hc rep

-- Lifting is constructive in the outputs: every prepared version on the
-- unaffected projection works unchanged, even for arbitrarily many bad slots.
theorem lift_batch {ops final} (proj : Projects bad s view) (free : Independent bad ops)
    (steps : Batch pack unpack limit secret lookup both view ops final) :
    ∃ real, Batch pack unpack limit secret lookup both s ops real ∧
      Projects (remaining bad ops) real final ∧ ∀ k, k ∉ ops.map Prod.fst → real k = s k := by
  induction steps generalizing bad s with
  | stop => exact ⟨s,.stop,by simpa [Projects,remaining] using proj,fun _ _ => rfl⟩
  | @more v k a out rest t step _ ih =>
    obtain ⟨permitted,indep⟩ := free
    have update : Projects (fun j => bad j ∧ j ≠ k)
        (Function.update s k out) (Function.update v k out) := by
      intro j
      by_cases eq : j = k
      · subst j; simp
      · simpa [eq] using proj j
    obtain ⟨real,run,project,frame⟩ := ih update indep
    refine ⟨real,.more (prepare proj permitted step) run,?_,?_⟩
    · simpa [Projects,remaining,not_or,and_assoc] using project
    · intro j hj
      simp only [List.map_cons,List.mem_cons,not_or] at hj
      rw [frame j hj.2,Function.update_of_ne hj.1]

-- Combined progress and byte preservation, relative to exactly the same
-- successful batch on a healthy Git projection, with the same atomic index swap.
theorem independent_transaction {ops final p}
    (codec : ∀ path e payload, unpack path (secret e) e (pack path e payload) = some payload)
    (proj : Projects bad s view) (free : Independent bad ops)
    (plain : Related pack limit secret lookup view p)
    (steps : Batch pack unpack limit secret lookup both view ops final) (committed : Bool) :
    ∃ real, Batch pack unpack limit secret lookup both s ops real ∧
      let result := if committed then real else s
      let visible := if committed then final else view
      Projects (if committed then remaining bad ops else bad) result visible ∧
      Related pack limit secret lookup visible (if committed then ops.foldl (applyPlain both) p else p) ∧
      ∀ k, committed = false ∨ k ∉ ops.map Prod.fst → result k = s k := by
  obtain ⟨real,run,project,frame⟩ := lift_batch proj free steps
  refine ⟨real,run,?_,(index_transaction codec plain steps committed).1,?_⟩
  · cases committed <;> assumption
  · intro k hk
    cases committed with
    | false => rfl
    | true => exact frame k (hk.resolve_left (by decide))

-- Apply to the two postconditions of independent_transaction: every visible
-- plaintext output is backed by an actual slot which decodes to exactly those bytes.
theorem visible_bytes {p k mode data}
    (codec : ∀ path e payload, unpack path (secret e) e (pack path e payload) = some payload)
    (proj : Projects bad s view) (rel : Related pack limit secret lookup view p)
    (visible : p k = some (mode,data)) :
    ¬ bad k ∧ ∃ c, s k = some (mode,c) ∧
      (read (unpack k.1) lookup c ⦃ r => ∃ b, r = some b ∧ b.val = data ⦄) := by
  have agree := rel k
  rw [visible] at agree
  cases h : view k with
  | none => simp [h] at agree
  | some v =>
    obtain ⟨m,c⟩ := v
    have free : ¬ bad k := by
      intro blocked
      rw [(proj k).1 blocked] at h
      contradiction
    rw [h] at agree
    obtain ⟨rfl,covered,b,written,rfl⟩ := agree
    exact ⟨free,c,((proj k).2 free).trans h,
      (preservation _ _ _ (codec k.1) lookup covered written).2.2⟩

-- Failure is not a zero-byte file, even when a merge wants a missing base.
theorem cannot_load {p i m c} (existsOnDisk : s (p,i) = some (m,c))
    (unreadable : read (unpack p) lookup c = ok none) :
    ¬ ∃ b, Load unpack lookup s p i b := by
  rintro ⟨b,h⟩
  cases h with
  | missing absent _ => rw [absent] at existsOnDisk; contradiction
  | found actual decoded =>
    cases Option.some.inj (existsOnDisk.symm.trans actual)
    have spec : read (unpack p) lookup c ⦃ r => r = none ⦄ := by rw [unreadable,WP.spec_ok]
    rw [decoded, WP.spec_ok] at spec
    contradiction

-- More authenticated edits cannot make an unreadable SGitChar base readable.
-- Chains are newest first. Only a new base cuts the dependency.
theorem blocked_deltas {decode : Bytes → Std.U64 → W → Option Payload} {base : Chain W}
    (failed : read decode lookup base = ok none) (edits : Chain W)
    (valid : ∀ e w, (e,w) ∈ edits → ∃ k ops, lookup e = ok (some k) ∧ decode k e w = some (.edit ops)) :
    read decode lookup (edits ++ base) = ok none := by
  induction edits with
  | nil => exact failed
  | cons x rest ih =>
    obtain ⟨e,w⟩ := x
    obtain ⟨k,ops,key,opened⟩ := valid e w (by simp)
    have prior := ih (fun i b h => valid i b (List.mem_cons_of_mem _ h))
    simp only [List.cons_append,Preservation.read,key,bind_ok,Option.bind_some,opened,prior]

-- Replacement needs a verified source for the new bytes, never the old slot.
theorem replacement (s : Tree (Chain W)) (k : Key) (mode : Nat) (e : Std.U64) (data : Buffer)
    (cap : data.length ≤ 64 * 1024 * 1024)
    (codec : ∀ i payload, unpack k.1 (secret i) i (pack k.1 i payload) = some payload)
    (key : lookup e ⦃ x => x = some (secret e) ⦄) :
    let c := [(e,pack k.1 e (.base data))]
    Batch pack unpack limit secret lookup both s [(k,.write mode data.val)]
      (Function.update s k (some (mode,c))) ∧
    (read (unpack k.1) lookup c ⦃ r => ∃ b, r = some b ∧ b.val = data.val ⦄) := by
  intro c
  have covered : ∀ i w, (i,w) ∈ c → lookup i ⦃ x => x = some (secret i) ⦄ := by
    intro i w mem
    obtain ⟨rfl,rfl⟩ := (by simpa [c] using mem : i = e ∧ w = pack k.1 e (.base data))
    exact key
  have written : Written (pack k.1) limit c data := .full e data cap
  exact ⟨.more (.write ⟨covered,data,written,rfl⟩) .stop,
    (preservation _ _ _ codec lookup covered written).2.2⟩

end Git.Isolation
