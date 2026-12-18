module
public import MlsgitTcb.Verification.Publication
public import MlsgitTcb.Verification.ProofObligations
@[expose] public section

open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow mlsgit_tcb
open MlsgitTcb.Verification

namespace ImportWalk
variable {ι G E : Type}

private theorem pop_spec (v : alloc.vec.Vec ι) :
    alloc.vec.Vec.pop v ⦃ r => match r.1 with
      | .None => v.val = []
      | .Some x => v.val = r.2.val ++ [x] ⦄ := by
  unfold alloc.vec.Vec.pop rust_primitives.sequence.seq_len
  simp only [bind_ok]
  split
  · step as ⟨i, hi⟩
    have len : i.val + 1 = v.val.length := by scalar_tac
    have lt : i.val < v.val.length := by omega
    unfold rust_primitives.sequence.seq_remove
    simp only [lt, ↓reduceDIte, bind_ok]
    apply (WP.spec_ok _).mpr
    change v.val = (Slice.from _ _).val ++ [_]
    rw [Slice.from_val]
    rw [len, List.drop_length, List.append_nil]
    exact (List.take_append_getElem lt).trans (by rw [len, List.take_length]) |>.symm
  · apply (WP.spec_ok _).mpr
    apply List.eq_nil_of_length_eq_zero
    scalar_tac

private theorem append_spec (v w : alloc.vec.Vec ι)
    (cap : v.val.length + w.val.length ≤ Std.Usize.max) :
    alloc.vec.Vec.append v w ⦃ r => r.1.val = v.val ++ w.val ⦄ := by
  have h : (v.val ++ w.val).length ≤ Std.Usize.max := by simpa using cap
  unfold alloc.vec.Vec.append rust_primitives.sequence.seq_concat rust_primitives.sequence.seq_empty
  simp only [h, ↓reduceDIte, bind_ok]
  change (Std.bind (ok (Slice.new ι)) fun s => ok (Slice.from (v.val ++ w.val) h, s)) ⦃ r => r.1.val = v.val ++ w.val ⦄
  rw [bind_ok, WP.spec_ok]
  exact Slice.from_val _ _

-- Reference semantics: ordinary reflexive transitive parent reachability, no worklist.
inductive Reach (parents : ι → List ι) (tip : ι) : ι → Prop where
  | root : Reach parents tip tip
  | edge {x y} : Reach parents tip x → y ∈ parents x → Reach parents tip y

-- Each unseen vertex pays once for all its outgoing edges, including duplicate parents.
def credit (parents : ι → List ι) (seen : ι → Bool) : List ι → Nat
  | [] => 0
  | x :: xs => (if seen x then 0 else (parents x).length) + credit parents seen xs

private theorem spend {parents : ι → List ι} {s t : ι → Bool} {x : ι}
    (fresh : s x = false) (mark : ∀ y, t y = true ↔ s y = true ∨ y = x)
    (xs : List ι) : credit parents t xs ≤ credit parents s xs ∧
      (x ∈ xs → credit parents t xs + (parents x).length ≤ credit parents s xs) := by
  induction xs with
  | nil => simp [credit]
  | cons y ys ih =>
    simp only [credit, List.mem_cons]
    by_cases eq : x = y
    · subst y
      have ht := (mark x).mpr (Or.inr rfl)
      simp only [fresh, ht, Bool.false_eq_true, ↓reduceIte]
      omega
    · have same : t y = s y := Bool.eq_iff_iff.mpr (by simp [mark, Ne.symm eq])
      rw [same]
      simp only [eq, false_or]
      constructor
      · omega
      · intro mem; have := ih.2 mem; omega


-- Adapter contract at one log position. A failed verification can be any policy or evidence error.
structure Adapter (api : protocol.ImportGraph G ι E) (seen : G → ι → Bool)
    (parents : ι → List ι) (permit : ι → Prop) : Prop where
  known : ∀ g x, api.known g x = ok (seen g x)
  verify : ∀ g x, seen g x = false → api.verify g x ⦃ r => match r with
    | .Ok ps => permit x ∧ ps.val = parents x
    | .Err _ => ¬ permit x ⦄
  mark : ∀ g x, api.mark g x ⦃ h => ∀ y, seen h y = true ↔ seen g y = true ∨ y = x ⦄

variable {parents : ι → List ι} {permit : ι → Prop} {seen : G → ι → Bool}
  {api : protocol.ImportGraph G ι E} {tip : ι} {old : ι → Prop}

-- The frontier is allowed to contain duplicates. A marked vertex can have pending parents.
private structure Inv (parents : ι → List ι) (permit old : ι → Prop) (tip : ι)
    (s : ι → Bool) (todo : List ι) : Prop where
  keep : ∀ x, old x → s x = true
  valid : ∀ x, s x = true → old x ∨ Reach parents tip x ∧ permit x
  pending : ∀ x ∈ todo, Reach parents tip x
  root : s tip = true ∨ tip ∈ todo
  edges : ∀ x, s x = true → ∀ y ∈ parents x, s y = true ∨ y ∈ todo

private theorem skip {s : ι → Bool} {xs : List ι} {x : ι}
    (inv : Inv parents permit old tip s (xs ++ [x])) (known : s x = true) :
    Inv parents permit old tip s xs := by
  have drop (y : ι) (h : s y = true ∨ y ∈ xs ++ [x]) : s y = true ∨ y ∈ xs := by
    simp only [List.mem_append, List.mem_singleton] at h
    rcases h with h | h | rfl
    · exact .inl h
    · exact .inr h
    · exact .inl known
  exact ⟨inv.keep, inv.valid, fun y h => inv.pending y (List.mem_append_left _ h),
    drop tip inv.root, fun z hz y hy => drop y (inv.edges z hz y hy)⟩

private theorem expand {s t : ι → Bool} {xs : List ι} {x : ι}
    (inv : Inv parents permit old tip s (xs ++ [x])) (good : permit x)
    (marked : ∀ y, t y = true ↔ s y = true ∨ y = x) :
    Inv parents permit old tip t (xs ++ parents x) := by
  have reach := inv.pending x (by simp)
  have move (y : ι) (h : s y = true ∨ y ∈ xs ++ [x]) : t y = true ∨ y ∈ xs ++ parents x := by
    simp only [List.mem_append, List.mem_singleton] at h
    simp only [marked, List.mem_append]; tauto
  refine ⟨fun y h => (marked y).mpr (.inl (inv.keep y h)), ?_, ?_, move tip inv.root, ?_⟩
  · intro y hy
    rcases (marked y).mp hy with h | rfl
    · exact inv.valid y h
    · exact .inr ⟨reach, good⟩
  · intro y hy
    rcases List.mem_append.mp hy with h | h
    · exact inv.pending y (List.mem_append_left _ h)
    · exact .edge reach h
  · intro z hz y hy
    rcases (marked z).mp hz with h | rfl
    · exact move y (inv.edges z h y hy)
    · exact .inr (List.mem_append_right _ hy)

-- Reference decision at an import: all and only the previously unseen ancestry needs permission.
def Allowed (parents : ι → List ι) (permit old : ι → Prop) (tip : ι) :=
  ∀ x, Reach parents tip x → ¬old x → permit x

private theorem finish {s : ι → Bool} (inv : Inv parents permit old tip s []) :
    Allowed parents permit old tip ∧ ∀ x, s x = true ↔ old x ∨ Reach parents tip x := by
  have all (x) (h : Reach parents tip x) : s x = true := by
    induction h with
    | root => simpa using inv.root
    | edge _ mem ih => simpa using inv.edges _ ih _ mem
  constructor
  · intro x hx fresh
    exact ((inv.valid x (all x hx)).resolve_left fresh).2
  · intro x
    exact ⟨fun hx => (inv.valid x hx).imp_right And.left, fun h => h.elim (inv.keep x) (all x)⟩

-- Sufficient machine-size bound: one stack slot plus all parent edges of reachable nodes.
def Fits (parents : ι → List ι) (tip : ι) : Prop :=
  ∃ nodes : List ι, (∀ x, Reach parents tip x → x ∈ nodes) ∧
    1 + credit parents (fun _ => false) nodes ≤ Std.Usize.max

private theorem credit_le (parents : ι → List ι) (s : ι → Bool) (nodes : List ι) :
    credit parents s nodes ≤ credit parents (fun _ => false) nodes := by
  induction nodes with
  | nil => exact le_rfl
  | cons x xs ih => simp only [credit, Bool.false_eq_true, ↓reduceIte]; split <;> omega

private theorem iteration (contract : Adapter api seen parents permit)
    (nodes : List ι) (covers : ∀ x, Reach parents tip x → x ∈ nodes)
    (v : alloc.vec.Vec ι) (st : G) (inv : Inv parents permit old tip (seen st) v.val)
    (bound : v.val.length + credit parents (seen st) nodes ≤ Std.Usize.max) :
    protocol.walk_import_loop.body api v st ⦃ r => match r with
      | .done y => match y.1 with
        | .Ok _ => Allowed parents permit old tip ∧
            ∀ x, seen y.2 x = true ↔ old x ∨ Reach parents tip x
        | .Err _ => ¬Allowed parents permit old tip
      | .cont (w,h) =>
        (Inv parents permit old tip (seen h) w.val ∧
          w.val.length + credit parents (seen h) nodes ≤ Std.Usize.max) ∧
          w.val.length + credit parents (seen h) nodes < v.val.length + credit parents (seen st) nodes ⦄ := by
  unfold protocol.walk_import_loop.body
  apply WP.spec_bind (pop_spec v)
  intro ⟨o,rest⟩ popped
  cases o with
  | none =>
    change v.val = [] at popped
    rw [popped] at inv
    apply (WP.spec_ok _).mpr
    exact finish inv
  | some x =>
    change v.val = rest.val ++ [x] at popped
    rw [popped] at inv bound
    simp only [List.length_append, List.length_singleton] at bound
    have hk : api.known st x ⦃ b => seen st x = b ⦄ := by rw [contract.known, WP.spec_ok]
    apply WP.spec_bind hk
    intro b hx
    cases b with
    | true =>
      apply (WP.spec_ok _).mpr
      exact ⟨⟨skip inv hx, by omega⟩, by simp [popped]⟩
    | false =>
      apply WP.spec_bind (contract.verify st x hx)
      intro r hr
      cases r with
      | Err e =>
        apply (WP.spec_ok _).mpr
        intro good
        exact hr (good x (inv.pending x (by simp)) (fun h => by have := inv.keep x h; simp [hx] at this))
      | Ok ps =>
        obtain ⟨good, hp⟩ := hr
        have mem := covers x (inv.pending x (by simp))
        have room : rest.val.length + ps.val.length ≤ Std.Usize.max := by
          obtain ⟨t, marks⟩ := WP.spec_exists (contract.mark st x)
          have := (spend (parents := parents) hx marks nodes).2 mem
          rw [hp]; omega
        apply WP.spec_bind (append_spec rest ps room)
        intro ⟨next,_⟩ hn
        apply WP.spec_bind (contract.mark st x)
        intro st' marked
        apply (WP.spec_ok _).mpr
        change next.val = rest.val ++ ps.val at hn
        rw [hp] at hn
        have cost := (spend (parents := parents) hx marked nodes).2 mem
        have decrease : next.val.length + credit parents (seen st') nodes <
            v.val.length + credit parents (seen st) nodes := by
          simp only [hn, popped, List.length_append, List.length_singleton]; omega
        refine ⟨⟨?_, Nat.le_of_lt (Nat.lt_of_lt_of_le decrease ?_)⟩, decrease⟩
        · rw [hn]; exact expand inv good marked
        · simpa [popped] using bound

-- Count actual continuing iterations (successful pops) before the final empty pop or Err.
inductive Steps (api : protocol.ImportGraph G ι E) : alloc.vec.Vec ι → G → Nat → G → Prop where
  | stop {v g} : Steps api v g 0 g
  | more {v g n w h last} : protocol.walk_import_loop.body api v g = ok (.cont (w,h)) →
      Steps api w h n last → Steps api v g (n+1) last

theorem linear_work (contract : Adapter api seen parents permit)
    (nodes : List ι) (covers : ∀ x, Reach parents tip x → x ∈ nodes)
    (cap : 1 + credit parents (fun _ => false) nodes ≤ Std.Usize.max)
    (v : alloc.vec.Vec ι) (g : G) (n : Nat) (start : v.val = [tip])
    (closed : ∀ x, seen g x = true → ∀ y ∈ parents x, seen g y = true)
    {last : G} (steps : Steps api v g n last) :
    n + credit parents (seen last) nodes ≤ 1 + credit parents (seen g) nodes := by
  have go {s t k last} (run : Steps api s t k last)
      (inv : Inv parents permit (fun x => seen g x = true) tip (seen t) s.val)
      (bound : s.val.length + credit parents (seen t) nodes ≤ Std.Usize.max) :
      k + credit parents (seen last) nodes ≤ s.val.length + credit parents (seen t) nodes := by
    induction run with
    | stop => omega
    | more head tail ih =>
      have spec := iteration contract nodes covers _ _ inv bound
      rw [head, WP.spec_ok] at spec
      obtain ⟨⟨a,b⟩,decr⟩ := spec
      have := ih a b
      omega
  have init : Inv parents permit (fun x => seen g x = true) tip (seen g) v.val := by
    rw [start]
    refine ⟨fun _ h => h, fun _ h => .inl h, by simp [Reach.root], .inr (by simp), ?_⟩
    exact fun x hx y hy => .inl (closed x hx y hy)
  have size : v.val.length = 1 := by simp [start]
  rw [← size]
  exact go steps init (by have := credit_le parents (seen g) nodes; omega)

-- One shared seen set across first publications; each call can have its own roster and policy.
inductive Walks (parents : ι → List ι) (seen : G → ι → Bool) (nodes : List ι) :
    G → Nat → Nat → Prop where
  | stop {g} : Walks parents seen nodes g 0 0
  | next {g h n calls work tip permit} {v : alloc.vec.Vec ι} {E : Type} {api : protocol.ImportGraph G ι E} :
      Adapter api seen parents permit → (∀ x, Reach parents tip x → x ∈ nodes) →
      (∀ x, seen g x = true → ∀ y ∈ parents x, seen g y = true) →
      v.val = [tip] → Steps api v g n h → Walks parents seen nodes h calls work →
      Walks parents seen nodes g (calls+1) (work+n)

theorem replay_budget {g calls work nodes}
    (cap : 1 + credit parents (fun _ => false) nodes ≤ Std.Usize.max)
    (runs : Walks parents seen nodes g calls work) : work ≤ calls + credit parents (seen g) nodes := by
  induction runs with
  | stop => omega
  | next contract covers closed start steps _ ih =>
    have := linear_work contract nodes covers cap _ _ _ start closed steps
    omega

-- Total correctness of the extracted Vec::pop / Vec::append Rust loop.
theorem walk_spec (contract : Adapter api seen parents permit) (fits : Fits parents tip)
    (g : G) (prior : ∀ x, seen g x = true ↔ old x)
    (closed : ∀ x, old x → ∀ y ∈ parents x, old y) :
    protocol.walk_import api g tip ⦃ r => match r.1 with
      | .Ok _ => Allowed parents permit old tip ∧
          ∀ x, seen r.2 x = true ↔ old x ∨ Reach parents tip x
      | .Err _ => ¬Allowed parents permit old tip ⦄ := by
  obtain ⟨nodes, covers, cap⟩ := fits
  unfold protocol.walk_import
  have empty_spec : alloc.vec.Vec.new ι ⦃ v => v.val = [] ⦄ := by
    unfold alloc.vec.Vec.new rust_primitives.sequence.seq_empty
    change (Std.bind (ok (Slice.new ι)) fun s => ok s) ⦃ v => v.val = [] ⦄
    rw [bind_ok, WP.spec_ok]; rfl
  apply WP.spec_bind empty_spec
  intro empty hempty
  apply WP.spec_bind (vec_push_spec empty tip (by
    have eq : empty.length = empty.val.length := rfl
    rw [eq, hempty]; simp; omega))
  intro init hi
  have he : init.val = [tip] := by simpa [hempty] using hi.2
  unfold protocol.walk_import_loop
  apply loop.spec_decr_nat
    (measure := fun (v, st) => v.val.length + credit parents (seen st) nodes)
    (inv := fun (v, st) => Inv parents permit old tip (seen st) v.val ∧
      v.val.length + credit parents (seen st) nodes ≤ Std.Usize.max)
  · intro ⟨v,st⟩ ⟨inv, bound⟩
    apply WP.spec_mono (iteration contract nodes covers v st inv bound)
    rintro (out | ⟨w,h⟩) hs <;> exact hs
  · dsimp only
    rw [he]
    refine ⟨⟨fun x => (prior x).mpr, fun x h => .inl ((prior x).mp h), ?_,
      .inr (by simp), ?_⟩, ?_⟩
    · simp [Reach.root]
    · exact fun x hx y hy => .inl ((prior y).mpr (closed x ((prior x).mp hx) y hy))
    · exact Nat.le_trans (Nat.add_le_add_left (credit_le parents (seen g) nodes) 1) cap

end ImportWalk

namespace Publication
open ImportWalk
variable {G E : Type} (parents : Oid → List Oid)
  (permit : List Entry → Entry → Oid → Prop)
  (api : List Entry → Entry → protocol.ImportGraph G Oid E)

-- Full replay recomputes reachability from every historical code root, even deleted ones.
def Covered (p : List Entry) (x : Oid) : Prop :=
  ∃ t ∈ roots p, Reach parents t x

def Full (p xs : List Entry) : Prop :=
  ∀ a e b, xs = a ++ e :: b → ∀ x, Covered parents (p ++ a ++ [e]) x →
    ¬Covered parents (p ++ a) x → permit (p ++ a) e x

theorem full_cons (p : List Entry) (e : Entry) (xs : List Entry) :
    Full parents permit p (e :: xs) ↔
    (∀ x, Covered parents (p ++ [e]) x → ¬Covered parents p x → permit p e x) ∧
    Full parents permit (p ++ [e]) xs := by
  constructor
  · intro h; constructor
    · simpa using h [] e xs rfl
    · intro a y b eq
      simpa using h (e :: a) y b (by simp [eq])
  · rintro ⟨first, rest⟩ a y b eq
    cases a with
    | nil => simp at eq; obtain ⟨rfl,rfl⟩ := eq; simpa using first
    | cons head tail =>
      simp at eq
      obtain ⟨rfl,eq⟩ := eq
      simpa using rest tail y b eq

def target (e : Entry) : Option Oid :=
  match e.op with
  | .write _ _ dst => dst
  | .membership _ _ => none

private theorem covered_step (p : List Entry) (e : Entry) (x : Oid) :
    Covered parents (p ++ [e]) x ↔ Covered parents p x ∨ ∃ t, target e = some t ∧ Reach parents t x := by
  simp only [Covered, roots, List.filterMap_append, List.mem_append, List.mem_filterMap,
    List.mem_singleton, target]
  grind

-- The adapter is selected at the original log position (in particular, the then-current roster).
-- An Err discards the tentative replay, as in ops/publication.rs::replay.
def incremental (p : List Entry) (g : G) : List Entry → RustM (Option G)
  | [] => ok (some g)
  | e :: xs => do
    match target e with
    | none => incremental (p ++ [e]) g xs
    | some tip =>
      let (result, next) ← protocol.walk_import (api p e) g tip
      match result with
      | .Ok _ => incremental (p ++ [e]) next xs
      | .Err _ => ok none

-- Arbitrary suffixes, with no assumption of branch fast-forwards, timestamp order or bounded depth.
theorem incremental_iff_full (seen : G → Oid → Bool)
    (contract : ∀ p e, Adapter (api p e) seen parents (permit p e))
    (finite : ∀ t, Fits parents t)
    (p xs : List Entry) (g : G) (initial : ∀ x, seen g x = true ↔ Covered parents p x) :
    incremental api p g xs ⦃ result => match result with
      | none => ¬ Full parents permit p xs
      | some out => Full parents permit p xs ∧
          ∀ x, seen out x = true ↔ Covered parents (p ++ xs) x ⦄ := by
  induction xs generalizing p g with
  | nil =>
    rw [incremental, WP.spec_ok]
    exact ⟨by simp [Full], by simpa using initial⟩
  | cons e xs ih =>
    rw [incremental]
    have closed : ∀ x, Covered parents p x → ∀ y ∈ parents x, Covered parents p y := by
      rintro x ⟨root,mem,h⟩ y edge
      exact ⟨root,mem,.edge h edge⟩
    cases h : target e with
    | none =>
      have same (x) : Covered parents (p ++ [e]) x ↔ Covered parents p x := by
        simp [covered_step, h]
      apply WP.spec_mono (ih (p ++ [e]) g (fun x => (initial x).trans (same x).symm))
      intro r hr
      cases r with
      | none => exact fun full => hr ((full_cons parents permit p e xs).mp full).2
      | some out =>
        refine ⟨(full_cons parents permit p e xs).mpr ⟨?_,hr.1⟩, by simpa using hr.2⟩
        exact fun x hx old => False.elim (old ((same x).mp hx))
    | some t =>
      have add (x) : Covered parents (p ++ [e]) x ↔ Covered parents p x ∨ Reach parents t x := by
        simp [covered_step, h]
      have first : (∀ x, Covered parents (p ++ [e]) x → ¬Covered parents p x → permit p e x) ↔
          Allowed parents (permit p e) (Covered parents p) t := by
        exact ⟨fun f x hx => f x ((add x).mpr (.inr hx)),
          fun f x hx old => f x (((add x).mp hx).resolve_left old) old⟩
      apply WP.spec_bind (walk_spec (contract p e) (finite t) g initial closed)
      rintro ⟨r,next⟩ hr
      cases r with
      | Err _ =>
        apply (WP.spec_ok _).mpr
        exact fun full => hr (first.mp ((full_cons parents permit p e xs).mp full).1)
      | Ok _ =>
        obtain ⟨good, exactSet⟩ := hr
        apply WP.spec_mono (ih (p ++ [e]) next (fun x => (exactSet x).trans (add x).symm))
        intro r result
        cases r with
        | none => exact fun full => result ((full_cons parents permit p e xs).mp full).2
        | some out =>
          exact ⟨(full_cons parents permit p e xs).mpr ⟨first.mpr good,result.1⟩, by simpa using result.2⟩

end Publication

namespace Publication
open ImportWalk

-- Facts supplied by the Git/MLS adapter at a specific publication prefix. Other checks
-- include the authenticated tree, parents, message and migration boundary.
structure Evidence where
  otherChecks : Prop
  epoch : Std.U64
  sealEpoch : Std.U64
  member : Bool
  liveSig : Bool
  historicalSig : Bool
  msgMember : Bool
  msgSig : Bool
  msg : Std.U64
  blocks : Slice Std.U64

def Evidence.guards (d : Evidence) : Prop :=
  d.otherChecks ∧ (d.msgMember = true ∧ d.msgSig = true ∧ d.msg.val ≤ d.sealEpoch.val) ∧
  (protocol.verify_commit_decision d.sealEpoch d.epoch d.member d.liveSig d.historicalSig false
    ⦃ r => ∃ a, r = core.result.Result.Ok a ⦄) ∧
  (protocol.verify_outgoing_epochs_decision d.epoch d.sealEpoch true d.msg d.blocks
    ⦃ r => r = core.result.Result.Ok () ⦄)

-- Independent first-publication rule: a historical signature alone is never sufficient.
def Evidence.authorized (d : Evidence) : Prop :=
  d.otherChecks ∧ d.sealEpoch.val = d.epoch.val ∧ d.member = true ∧ d.liveSig = true ∧
    (d.msgMember = true ∧ d.msgSig = true ∧ d.msg.val = d.epoch.val) ∧
    ∀ k (hk : k < d.blocks.val.length), d.epoch.val ≤ (d.blocks.val[k]'hk).val

theorem guards_iff_authorized (d : Evidence) : d.guards ↔ d.authorized := by
  have sig := verify_commit_decision_post_removal_and_pcs_unforgeability
    d.sealEpoch d.epoch d.member d.liveSig d.historicalSig false
  have fresh := verify_outgoing_epochs_decision_soundness d.epoch d.sealEpoch true d.msg d.blocks
  constructor
  · rintro ⟨other, ⟨sender, verified, ceiling⟩, signed, epochs⟩
    obtain ⟨_, ⟨auth,_⟩, a, ha⟩ := WP.spec_exists (WP.spec_and sig signed)
    obtain ⟨le, member, key⟩ := auth a ha
    obtain ⟨_, iff, eq⟩ := WP.spec_exists (WP.spec_and fresh epochs)
    obtain ⟨ge, msg, blocks⟩ := iff.mp eq
    exact ⟨other, Nat.le_antisymm le ge, member, by simp at key; tauto,
      ⟨sender, verified, Nat.le_antisymm (ceiling.trans le) (msg rfl)⟩, blocks⟩
  · rintro ⟨other, eq, member, live, ⟨sender, verified, msg⟩, blocks⟩
    refine ⟨other, ⟨sender, verified, msg.le.trans eq.ge⟩, ?_,
      WP.spec_mono fresh (fun _ h => h.mpr ⟨eq.ge, fun _ => msg.ge, blocks⟩)⟩
    have h : ¬ d.sealEpoch > d.epoch := by scalar_tac
    simp [protocol.verify_commit_decision, h, member, live]

-- No trusted prefix: from the empty set the actual extracted walk accepts iff every
-- commit passes the independent rule at its first appearance anywhere in history.
theorem first_publication_authorization {G E : Type} (parents : Oid → List Oid)
    (facts : List Entry → Entry → Oid → Evidence)
    (api : List Entry → Entry → protocol.ImportGraph G Oid E) (seen : G → Oid → Bool)
    (contract : ∀ p e, Adapter (api p e) seen parents (fun x => (facts p e x).guards))
    (finite : ∀ t, Fits parents t) (xs : List Entry) (g : G) (empty : ∀ x, seen g x = false) :
    incremental api [] g xs ⦃ result =>
      (result.isSome = true ↔ Full parents (fun p e x => (facts p e x).authorized) [] xs) ∧
      ∀ out, result = some out → ∀ x, seen out x = true ↔ Covered parents xs x ⦄ := by
  have heq : (fun p e x => (facts p e x).guards) = (fun p e x => (facts p e x).authorized) := by
    funext p e x; exact propext (guards_iff_authorized _)
  rw [← heq]
  apply WP.spec_mono (incremental_iff_full parents _ api seen contract finite [] xs g
    (by simp [Covered, roots, empty]))
  intro result h
  cases result with
  | none => simp_all
  | some out => obtain ⟨good, state⟩ := h; simp [good, state]

end Publication
