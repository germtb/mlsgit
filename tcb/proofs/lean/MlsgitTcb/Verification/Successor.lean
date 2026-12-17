module
public import MlsgitTcb.Verification.NonBricking
@[expose] public section

namespace Publication.Continuity.Successor

-- One exact, publicly admissible candidate. Index by POST-transition credentials:
-- a continuing member needs the MLS successor, a new member a usable Welcome,
-- and the sender its own post-commit state. Removed credentials have no veto.
-- A true bit means the correct state is usable, not that someone signed a claim.
abbrev World := Key → Bool
abbrev Observation := Key → Option Bool

def Eligible (s : State) (k : Key) := k ∈ s.active ∧ k ∉ s.retired

def Everyone (s : State) (w : World) := ∀ k, Eligible s k → w k = true
def Survivor (s : State) (w : World) := ∃ k, Eligible s k ∧ w k = true

-- Information model: retain verified outcomes; do not infer the private outcome
-- of an unseen recipient from those of its peers. Not a protocol for collecting votes.
def Compatible (o : Observation) (w : World) := ∀ k b, o k = some b → w k = b
def Guaranteed (o : Observation) (goal : World → Prop) := ∀ w, Compatible o w → goal w

def least (o : Observation) : World := fun k => (o k).getD false

theorem compatible_least (o : Observation) : Compatible o (least o) := by
  intro k b known
  simp [least,known]

-- Exact epistemic lower bound for ANY monotone readiness requirement. If other
-- reliable evidence rules out this completion, the information model must change.
theorem optimal (o : Observation) (goal : World → Prop)
    (mono : ∀ x y : World, (∀ k, x k = true → y k = true) → goal x → goal y) :
    Guaranteed o goal ↔ goal (least o) := by
  refine ⟨fun h => h _ (compatible_least o), ?_⟩
  intro ok w evidence
  apply mono _ _ _ ok
  intro k prepared
  apply evidence k true
  cases h : o k <;> simp_all [least]

theorem universal_iff (s : State) (o : Observation) :
    Guaranteed o (Everyone s) ↔ ∀ k, Eligible s k → o k = some true := by
  rw [optimal o _ (fun x y le ok k live => le k (ok k live))]
  unfold Everyone
  apply forall_congr'
  intro k
  cases h : o k <;> simp [least,h]

theorem survivor_iff (s : State) (o : Observation) :
    Guaranteed o (Survivor s) ↔ ∃ k, Eligible s k ∧ o k = some true := by
  have mono : ∀ x y : World, (∀ k, x k = true → y k = true) → Survivor s x → Survivor s y := by
    rintro x y le ⟨k,live,ok⟩
    exact ⟨k,live,le k ok⟩
  rw [optimal o _ mono]
  unfold Survivor
  apply exists_congr
  intro k
  cases h : o k <;> simp [least,h]

def observe (online : Key → Bool) (w : World) : Observation :=
  fun k => if online k then some (w k) else none

-- Even if EVERY visible outcome is good, a rule based only on these observations
-- cannot both accept all healthy candidates and exclude selective failure.
theorem offline_obstruction (s : State) (online : Key → Bool) (k : Key)
    (member : Eligible s k) (offline : online k = false) :
    ∃ good split : World, Everyone s good ∧ ¬ Everyone s split ∧
      observe online good = observe online split ∧
      ∀ bind : Observation → Prop,
        (∀ w, bind (observe online w) → Everyone s w) → ¬ bind (observe online good) := by
  let good : World := fun _ => true
  let split := Function.update good k false
  have bad : ¬ Everyone s split := by
    intro ok
    have wrong := ok k member
    simp [split] at wrong
  have same : observe online good = observe online split := by
    funext j
    by_cases eq : j = k
    · simp [observe,eq,offline]
    · simp [observe,split,eq]
  exact ⟨good,split,fun _ _ => rfl,bad,same,fun bind sound yes => bad (sound split (same ▸ yes))⟩

-- Separate group progress from universal readiness. Given a stable server and
-- admissible fresh operations for a prepared survivor, the SAME key works in
-- every compatible world. No reset, removal of an offline peer or log truncation.
theorem survivor_progress {R : Type} {check : R → Evidence} (reader : R)
    {pin xs : Log} {s u : State} (history : ∀ v, Run (check v) pin s xs u)
    (o : Observation) (progress : Guaranteed o (Survivor u))
    (clean : ∀ a ∈ u.active, a ∉ u.retired)
    (fresh : Key) (unused : fresh ∉ u.active) (notRetired : fresh ∉ u.retired)
    (epoch oid : Oid) (branch : Ref) (newEpoch : epoch ≠ u.epoch)
    (changed : u.heads branch ≠ some oid)
    (canSign : ∀ k, Eligible u k → o k = some true → ∀ v,
      check v (pin ++ xs) u.epoch (rotation u k fresh epoch) ∧
      check v (pin ++ xs ++ [rotation u k fresh epoch]) epoch (publish u fresh branch oid)) :
    ∃ k, Eligible u k ∧ (∀ w, Compatible o w → w k = true) ∧
      let next := xs ++ [rotation u k fresh epoch, publish u fresh branch oid]
      Safe check pin s xs next ∧ ∃ final, (∀ v, Run (check v) pin s next final) ∧
        final.epoch = epoch ∧ final.heads branch = some oid ∧ fresh ∈ final.active ∧
        k ∈ final.retired ∧ (∀ a ∈ u.active, a ≠ k → a ∈ final.active) ∧
        ∀ b, b ≠ branch → final.heads b = u.heads b := by
  obtain ⟨k,live,ready⟩ := (survivor_iff u o).mp progress
  have keep : Safe check pin s xs xs := ⟨fun v => ⟨u,history v⟩,fun _ _ pre _ => pre⟩
  exact ⟨k,live,fun _ agree => agree k true ready,
    rotate_then_write keep (history reader) live.1 clean unused notRetired newEpoch changed
      (fun v => (canSign k live ready v).1) (fun v => (canSign k live ready v).2)⟩

-- For several transitions an outcome is conditional on having the correct input.
-- Credential rotation can change the predecessor key. Only an independently
-- authenticated join (including history coverage) can start a new path.
inductive Source where
  | prior (k : Key)
  | welcome
  | absent

structure Frame where
  state : State
  source : Key → Source
  evidence : Observation

def advanceDevice (f : Frame) (before outcome : World) : World := fun k =>
  if k ∈ f.state.active ∧ k ∉ f.state.retired then
    outcome k && match f.source k with
      | .prior old => before old
      | .welcome => true
      | .absent => false
  else false

inductive Reach : World → List Frame → World → Prop where
  | start {w} : Reach w [] w
  | step {w f tail result actual} : Compatible f.evidence actual →
      Reach (advanceDevice f w actual) tail result → Reach w (f :: tail) result

def floorState (w : World) : List Frame → World
  | [] => w
  | f :: tail => floorState (advanceDevice f w (least f.evidence)) tail

theorem floor_reachable (w : World) (fs : List Frame) : Reach w fs (floorState w fs) := by
  induction fs generalizing w with
  | nil => exact .start
  | cons f fs ih => exact .step (compatible_least _) (ih _)

private theorem lower {w fs result} (run : Reach w fs result) {base : World}
    (less : ∀ k, base k = true → w k = true) :
    ∀ k, floorState base fs k = true → result k = true := by
  induction run generalizing base with
  | start => exact less
  | @step w f tail result actual evidence _ ih =>
    apply ih
    intro k prepared
    unfold advanceDevice at prepared ⊢
    by_cases member : k ∈ f.state.active ∧ k ∉ f.state.retired
    · rw [ite_eq_left member, Bool.and_eq_true] at prepared ⊢
      constructor
      · apply evidence k true
        have yes := prepared.1
        cases h : f.evidence k <;> simp_all [least]
      · have dep := prepared.2
        cases h : f.source k <;> rw [h] at dep
        · exact less _ dep
        · exact dep
    · simp [member] at prepared

-- Arbitrary finite histories, including removals, fresh joins and key rotations.
-- The pessimistic state is both attainable and a lower bound, so it is exact for
-- any monotone goal (including universal continuity or at least one survivor).
theorem history_iff (w : World) (fs : List Frame) (goal : World → Prop)
    (mono : ∀ x y : World, (∀ k, x k = true → y k = true) → goal x → goal y) :
    (∀ result, Reach w fs result → goal result) ↔ goal (floorState w fs) := by
  refine ⟨fun h => h _ (floor_reachable w fs),?_⟩
  intro ok result run
  exact mono _ _ (lower run (fun _ h => h)) ok

-- A single surviving path is necessary as well as sufficient. This quantifier
-- exchange uses the attainable worst case and need not hold for correlated worlds.
theorem surviving_path_iff (s : State) (w : World) (fs : List Frame) :
    (∀ result, Reach w fs result → Survivor s result) ↔
    ∃ k, Eligible s k ∧ ∀ result, Reach w fs result → result k = true := by
  constructor
  · intro all
    obtain ⟨k,live,ready⟩ := all _ (floor_reachable w fs)
    exact ⟨k,live,fun _ run => lower run (fun _ h => h) k ready⟩
  · rintro ⟨k,live,ready⟩ result run
    exact ⟨k,live,ready _ run⟩

-- A failed predecessor is not fixed by an arbitrary number of later good
-- updates that still depend on it. In particular, no silent skipping of epochs.
theorem no_skip {k w fs result} (failed : w k = false)
    (dependent : ∀ f ∈ fs, f.source k = .prior k)
    (run : Reach w fs result) : result k = false := by
  induction run with
  | start => exact failed
  | @step w f tail result actual _ _ ih =>
    apply ih
    · simp [advanceDevice,dependent f (by simp),failed]
    · exact fun g mem => dependent g (List.mem_cons_of_mem _ mem)


-- An explicit authenticated Welcome can start an independent path. The same
-- operation cannot bring back any retired signing key, even with a positive report.
theorem fresh_join {w : World} {fs : List Frame} {f : Frame} {new old : Key}
    (live : Eligible f.state new) (joined : f.source new = .welcome)
    (ready : f.evidence new = some true) (retired : old ∈ f.state.retired) :
    ∀ result, Reach w (fs ++ [f]) result → result new = true ∧ result old = false := by
  induction fs generalizing w with
  | nil =>
    intro result run
    cases run with
    | @step _ _ _ _ actual evidence tail =>
      cases tail
      have applied := evidence new true ready
      simp [advanceDevice,live.1,live.2,joined,applied,retired]
  | cons head rest ih =>
    intro result run
    cases run with
    | step _ tail => exact ih _ tail

namespace Example

-- A conditional success in each step is insufficient: the second step works
-- for a different device which did not obtain the first successor.
def pair : State := ⟨1,fun _ => none,[0,1],[]⟩
def readyOnly (epoch k : Nat) : Frame :=
  ⟨{pair with epoch}, Source.prior, fun j => some (j == k)⟩

theorem disconnected :
    Survivor pair (least (readyOnly 1 0).evidence) ∧ Survivor pair (least (readyOnly 2 1).evidence) ∧
    ¬ (∀ result, Reach (fun _ => true) [readyOnly 1 0,readyOnly 2 1] result → Survivor pair result) := by
  refine ⟨⟨0,by simp [Eligible,pair],rfl⟩,⟨1,by simp [Eligible,pair],rfl⟩,?_⟩
  intro all
  obtain ⟨k,live,ok⟩ := all _ (floor_reachable _ _)
  have alternatives : k = 0 ∨ k = 1 := by simpa [pair] using live.1
  rcases alternatives with rfl | rfl <;> simp [floorState,readyOnly,least,advanceDevice,pair] at ok

end Example
end Publication.Continuity.Successor
