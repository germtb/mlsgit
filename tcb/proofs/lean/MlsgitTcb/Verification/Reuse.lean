module
public import MlsgitTcb.Verification.Freshness
public import Mathlib.Data.List.Nodup
@[expose] public section
namespace ReplayCost
variable {K V A : Type}
-- Fixed input includes all prior local state (even an authenticated cache), pins,
-- remote observations and any random coins. A query reads one unit of storage.
inductive Probe (K V A : Type) where
  | done (answer : A)
  | ask (key : K) (next : V → Probe K V A)

def run (disk : K → V) : Probe K V A → A
  | .done a => a
  | .ask k next => run disk (next (disk k))

def reads (disk : K → V) : Probe K V A → List K
  | .done _ => []
  | .ask k next => k :: reads disk (next (disk k))

theorem indistinguishable (p : Probe K V A) (d e : K → V)
    (agree : ∀ k ∈ reads d p, d k = e k) : run d p = run e p := by
  induction p with
  | done => rfl
  | ask k next ih =>
    have h := agree k (by simp [reads])
    rw [run,run,← h]
    exact ih (d k) (fun j hj => agree j (by simp [reads,hj]))

-- A verifier that accepts a good store and detects every permitted single-unit
-- loss must inspect each such unit even on the healthy, no-change path.
theorem strict_lower_bound (p : Probe K V Bool) (good : K → V)
    (healthy : run good p = true) (needed : List K) (unique : needed.Nodup)
    (strict : ∀ k ∈ needed, ∃ bad : K → V, (∀ j, j ≠ k → good j = bad j) ∧ run bad p = false) :
    needed.length ≤ (reads good p).length := by
  have subset : needed ⊆ reads good p := by
    intro k mem
    apply Classical.byContradiction; intro missing
    obtain ⟨bad,unchanged,fail⟩ := strict k mem
    have same := indistinguishable p good bad (fun j hj => unchanged j (by intro eq; exact missing (eq ▸ hj)))
    simp [healthy,fail] at same
  exact List.Nodup.length_le_of_subset unique subset

end ReplayCost

open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM mlsgit_tcb Preservation MlsgitTcb.Verification

namespace Reuse

-- The loader and decryption context are fixed for one command; no persistent evidence.
structure Version where
  path : Buffer
  bytes : Bytes

structure Row where
  source : Version
  highest : Std.U64

structure Use where
  file : Version
  ceiling : Std.U64
  row : Row

variable (hash : Bytes → Key)

def guarded (u : Use) := protocol.reuse_content u.file.path u.row.source.path
  (hash u.file.bytes) (hash u.row.source.bytes) u.row.highest u.ceiling

theorem guard (u : Use) : guarded hash u ⦃ accepted => accepted = true ↔
    u.file.path.val = u.row.source.path.val ∧
    (hash u.file.bytes).val = (hash u.row.source.bytes).val ∧ u.row.highest ≤ u.ceiling ⦄ := by
  unfold guarded protocol.reuse_content
  apply WP.spec_bind (same _ _)
  intro p hp
  apply WP.spec_bind (bytes_eq_32_spec _ _)
  intro d hd
  cases p <;> cases d <;> simp_all

-- A failed guard rejects the replay, not a cache miss. No assumption of Git OID injectivity.
theorem hit (u : Use) (accepted : guarded hash u ⦃ r => r = true ⦄)
    (binding : (hash u.file.bytes).val = (hash u.row.source.bytes).val →
      u.file.bytes = u.row.source.bytes) :
    u.file.path.val = u.row.source.path.val ∧ u.file.bytes = u.row.source.bytes ∧
    u.row.highest ≤ u.ceiling := by
  obtain ⟨_, h, eq⟩ := WP.spec_exists (WP.spec_and (guard hash u) accepted)
  obtain ⟨p,d,n⟩ := h.mp eq
  exact ⟨p,binding d,n⟩

-- Reverse encounter order. On a miss Rust records a structurally checked version;
-- on a hit it must find that row and pass the extracted guard for the current seal.
inductive Collect (probe : Bytes → Bytes → Option Std.U64) : List Use → List Row → Prop where
  | empty : Collect probe [] []
  | add {uses rows} (v : Version) (m n : Std.U64) : Collect probe uses rows →
      probe v.path.val v.bytes = some m → m ≤ n →
      Collect probe (⟨v,n,⟨v,m⟩⟩ :: uses) (⟨v,m⟩ :: rows)
  | reuse {uses rows} (u : Use) : Collect probe uses rows → u.row ∈ rows →
      guarded hash u ⦃ r => r = true ⦄ → Collect probe (u :: uses) rows

private theorem coverage {uses rows probe} (run : Collect hash probe uses rows) :
    (∀ r, r ∈ rows ↔ ∃ u ∈ uses, u.row = r) ∧
    (∀ r ∈ rows, probe r.source.path.val r.source.bytes = some r.highest) ∧
    (∀ u ∈ uses, guarded hash u ⦃ r => r = true ⦄) := by
  induction run with
  | empty => simp
  | add v m n _ parsed bound ih =>
    obtain ⟨exactRows,valid,checks⟩ := ih
    refine ⟨?_,?_,?_⟩
    · intro r
      simp [exactRows,eq_comm]
    · intro r mem
      rcases List.mem_cons.mp mem with rfl | rest
      · exact parsed
      · exact valid r rest
    · intro u mem
      rcases List.mem_cons.mp mem with rfl | rest
      · apply WP.spec_mono (guard hash _)
        exact fun _ h => h.mpr ⟨rfl,rfl,bound⟩
      · exact checks u rest
  | reuse u _ present accepted ih =>
    obtain ⟨exactRows,valid,checks⟩ := ih
    refine ⟨?_,valid,?_⟩
    · intro r
      constructor
      · intro mem
        obtain ⟨v,h,eq⟩ := (exactRows r).mp mem
        exact ⟨v,List.mem_cons_of_mem _ h,eq⟩
      · rintro ⟨v,mem,rfl⟩
        rcases List.mem_cons.mp mem with rfl | rest
        · exact present
        · exact (exactRows _).mpr ⟨v,rest,rfl⟩
    · intro v mem
      rcases List.mem_cons.mp mem with rfl | rest
      · exact accepted
      · exact checks v rest

-- One call per row after structural replay vs one authenticated read per appearance.
-- `probe` models canonical structural decoding. Successful AEAD validation agrees with it.
theorem grouped_iff (uses : List Use) (rows : List Row)
    (probe decrypt : Bytes → Bytes → Option Std.U64)
    (agrees : ∀ path blob m, decrypt path blob = some m → probe path blob = some m)
    (run : Collect hash probe uses rows)
    (binding : ∀ u ∈ uses, (hash u.file.bytes).val = (hash u.row.source.bytes).val →
      u.file.bytes = u.row.source.bytes) :
    (∀ r ∈ rows, decrypt r.source.path.val r.source.bytes = some r.highest) ↔
    ∀ u ∈ uses, ∃ m, decrypt u.file.path.val u.file.bytes = some m ∧ m ≤ u.ceiling := by
  obtain ⟨exactRows,parsed,accepted⟩ := coverage hash run
  constructor
  · intro each u hu
    obtain ⟨p,b,le⟩ := hit hash u (accepted u hu) (binding u hu)
    refine ⟨u.row.highest,?_,le⟩
    rw [p,b]; exact each _ ((exactRows _).mpr ⟨u,hu,rfl⟩)
  · intro each r hr
    obtain ⟨u,hu,rfl⟩ := (exactRows r).mp hr
    obtain ⟨p,b,_⟩ := hit hash u (accepted u hu) (binding u hu)
    obtain ⟨m,h,_⟩ := each u hu
    rw [p,b] at h
    exact (h.trans (agrees _ _ _ h).symm).trans (parsed _ hr)

end Reuse
