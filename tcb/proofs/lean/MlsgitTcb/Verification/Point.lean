module
public import Mathlib.Data.Nat.Log
public import Mathlib.Logic.Function.Basic
@[expose] public section

namespace MerklePoint

-- A layer is an indexed table; only the first n positions are live. The last unpaired
-- element is duplicated, not padded with a constant. The order and modes are fixed.
variable {H : Type} (node : H → H → H)
abbrev Layer (H : Type) := Nat → H

def inputs (n : Nat) (xs : Layer H) (j : Nat) :=
  (xs (2*j), xs (if 2*j+1 < n then 2*j+1 else 2*j))

def parent (n : Nat) (xs : Layer H) (j : Nat) :=
  node (inputs n xs j).1 (inputs n xs j).2

def build (n : Nat) (xs : Layer H) : List (Layer H) :=
  if n ≤ 1 then [xs] else xs :: build ((n+1)/2) (parent node n xs)
termination_by n
decreasing_by omega

-- Returns the updated tables and the number of internal hashes evaluated.
def replace (n i : Nat) (v : H) : List (Layer H) → List (Layer H) × Nat
  | [] => ([],0)
  | xs :: rest =>
    let ys := Function.update xs i v
    if n ≤ 1 then ([ys],0) else
      let r := replace ((n+1)/2) (i/2) (parent node n ys (i/2)) rest
      (ys :: r.1, r.2+1)

private theorem one_parent (n i : Nat) (xs : Layer H) (v : H) :
    Function.update (parent node n xs) (i/2) (parent node n (Function.update xs i v) (i/2)) =
      parent node n (Function.update xs i v) := by
  funext j
  by_cases h : j = i/2
  · subst j; simp
  · rw [Function.update_of_ne h]
    unfold parent inputs
    split <;> simp [Function.update_of_ne (show 2*j ≠ i by omega),
      Function.update_of_ne (show 2*j+1 ≠ i by omega)]

theorem point (n i : Nat) (xs : Layer H) (v : H) (live : i < n) :
    replace node n i v (build node n xs) =
      (build node n (Function.update xs i v), Nat.clog 2 n) := by
  induction n using Nat.strong_induction_on generalizing i xs v with
  | h n ih =>
    rw [build.eq_def node n xs,build.eq_def node n (Function.update xs i v)]
    by_cases small : n ≤ 1
    · simp [small,replace,Nat.clog_of_right_le_one small]
    · have height := Nat.clog_of_one_lt (b := 2) (by decide) (show 1 < n by omega)
      rw [show n+2-1 = n+1 by omega] at height
      simp only [small, ↓reduceIte, replace]
      rw [ih ((n+1)/2) (by omega) (i/2) _ _ (by omega), one_parent, height]

-- The invariant covers every stored level, so it can be reused after arbitrary prior edits.
def replay (n : Nat) (t : List (Layer H)) : List (Nat × H) → List (Layer H) × Nat
  | [] => (t,0)
  | (i,v) :: rest =>
    let r := replace node n i v t
    let s := replay n r.1 rest
    (s.1,r.2+s.2)

theorem updates (n : Nat) (xs : Layer H) (edits : List (Nat × H))
    (valid : ∀ e ∈ edits, e.1 < n) :
    replay node n (build node n xs) edits =
      (build node n (edits.foldl (fun s e => Function.update s e.1 e.2) xs),
       edits.length * Nat.clog 2 n) := by
  induction edits generalizing xs with
  | nil => simp [replay]
  | cons e es ih =>
    obtain ⟨i,v⟩ := e
    rw [replay,point node n i xs v (valid _ List.mem_cons_self)]
    simp only [List.foldl_cons,List.length_cons,Nat.succ_mul]
    rw [ih _ (fun x hx => valid x (List.mem_cons_of_mem _ hx)), Nat.add_comm]

-- Prepending one new smallest leaf to 2k distinct sorted hashes changes all k+1
-- first-level hash inputs, including the duplicated last leaf. This is about reuse
-- of the old pairs, not a lower bound against arbitrary extra precomputation.
theorem prepend_shift (k : Nat) (xs : Layer H)
    (distinct : ∀ i j, i ≤ 2*k → j ≤ 2*k → xs i = xs j → i = j) :
    let old := inputs (2*k) (fun i => xs (i+1))
    let fresh := inputs (2*k+1) xs
    (∀ i ≤ k, ∀ j ≤ k, fresh i = fresh j → i = j) ∧
    (∀ i ≤ k, ∀ j < k, fresh i ≠ old j) := by
  constructor
  · intro i hi j hj eq
    have := distinct (2*i) (2*j) (by omega) (by omega) (congrArg Prod.fst eq)
    omega
  · intro i hi j hj eq
    have := distinct (2*i) (2*j+1) (by omega) (by omega) (congrArg Prod.fst eq)
    omega

end MerklePoint
