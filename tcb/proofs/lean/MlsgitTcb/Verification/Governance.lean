module
public import MlsgitTcb.Verification.Successor
public import MlsgitTcb.Verification.PublicationBridge
@[expose] public section

namespace Publication.Governance
open Continuity Successor

-- The principal submitting a Git transaction is NOT the key signing the entry.
-- A host enforces its ACL at the atomic write, not when the proposal is prepared.
variable {P : Type}
structure Request (P : Type) where
  actor : P
  expected : Log
  entry : Entry
  delivered : Bool

noncomputable def submit (allow : P → Bool) (head : Log) (req : Request P) : Log :=
  if req.delivered && allow req.actor then cas req.expected head (head ++ [req.entry]) else head

-- Applies to stale and in-flight requests, even with an otherwise valid signature.
theorem cutoff (allow : P → Bool) (head : Log) (req : Request P) (closed : allow req.actor = false) :
    submit allow head req = head := by simp [submit,closed]

-- No scheduling or signature assumptions: erasing all denied submissions
-- from any finite interleaving leaves exactly the same head.
theorem denied_traffic_irrelevant (allow : P → Bool) (base : Log) (traffic : List (Request P)) :
    traffic.foldl (submit allow) base =
      (traffic.filter (fun r => allow r.actor)).foldl (submit allow) base := by
  induction traffic generalizing base with
  | nil => rfl
  | cons req rest ih =>
    cases h : allow req.actor with
    | false => simp [h,cutoff allow base req h,ih]
    | true => simp [h,ih]

-- Start time zero AFTER arbitrary finite interference. One consistent host, matching
-- mirrors and exact leases. During recovery only plan entries can win. Revoked
-- traffic, stale leases, duplicate sends and dropped requests can still interleave.
structure Window (allow : P → Bool) (actor : P) (base plan : Log)
    (request : Nat → Request P) (head : Nat → Log) : Prop where
  start : head 0 = base
  step : ∀ n, head (n+1) = submit allow (head n) (request n)
  quiet : ∀ n, (head n).length < (base ++ plan).length → (request n).delivered = true → allow (request n).actor = true →
    (request n).expected = head n → ∃ before rest,
      head n = base ++ before ∧ plan = before ++ (request n).entry :: rest
  -- If a prefix stays current forever, its next request eventually reaches the ACL.
  fair : ∀ before e rest, plan = before ++ e :: rest → ∀ n,
    (∀ t ≥ n, head t = base ++ before) → ∃ t ≥ n,
      (request t).delivered = true ∧ (request t).actor = actor ∧
      (request t).expected = base ++ before ∧ (request t).entry = e

variable {allow : P → Bool} {actor : P} {base plan : Log}
  {request : Nat → Request P} {head : Nat → Log}

private theorem next_or_wait (w : Window allow actor base plan request head) (n : Nat)
    (pending : (head n).length < (base ++ plan).length) :
    head (n+1) = head n ∨ ∃ before rest, head n = base ++ before ∧
      plan = before ++ (request n).entry :: rest ∧ head (n+1) = head n ++ [(request n).entry] := by
  rw [w.step,submit]
  split
  · next h =>
      rw [Bool.and_eq_true] at h
      obtain ⟨sent,allowed⟩ := h
      by_cases eq : (request n).expected = head n
      · obtain ⟨before,rest,now,more⟩ := w.quiet n pending sent allowed eq
        exact .inr ⟨before,rest,now,more,by rw [eq]; exact (retry _ (head n) _).2.1⟩
      · exact .inl ((retry _ _ _).1 eq)
  · exact .inl rfl

-- No upper bound on failed attempts. Permission plus eventual delivery implies
-- actual progress at every position, not merely preservation on successful writes.
theorem finish (w : Window allow actor base plan request head) (allowed : allow actor = true) :
    ∃ n, head n = base ++ plan ∧ ∀ t ≥ n, base ++ plan <+: head t := by
  suffices done : ∀ rest before : Log, plan = before ++ rest → ∀ n, head n = base ++ before →
      ∃ m, head m = base ++ plan ∧ ∀ t ≥ m, base ++ plan <+: head t from
    done plan [] (by simp) 0 (by simpa using w.start)
  intro rest
  induction rest with
  | nil =>
    intro before eq n now
    rw [List.append_nil] at eq
    subst before
    refine ⟨n,now,?_⟩
    intro t ht
    induction t, ht using Nat.le_induction with
    | base => rw [now]
    | succ t _ ih =>
      rw [w.step,submit]
      split
      · unfold cas; split
        · exact ih.trans (List.prefix_append _ _)
        · exact ih
      · exact ih
  | cons e rest ih =>
    intro before eq n now
    suffices moved : ∃ t, head t = base ++ (before ++ [e]) by
      obtain ⟨t,atNext⟩ := moved
      exact ih (before ++ [e]) (by simpa using eq) t atNext
    by_contra blocked
    have stuck : ∀ t ≥ n, head t = base ++ before := by
      intro t ht
      induction t, ht using Nat.le_induction with
      | base => exact now
      | succ t _ prior =>
        have pending : (head t).length < (base ++ plan).length := by
          rw [prior,eq]; simp
        rcases next_or_wait w t pending with wait | ⟨p,q,current,more,changed⟩
        · exact wait.trans prior
        have same := List.append_cancel_left (prior.symm.trans current)
        subst p
        have first := (List.cons.inj (List.append_cancel_left (eq.symm.trans more))).1
        exact False.elim (blocked ⟨t+1,by rw [changed,prior,← first,List.append_assoc]⟩)
    obtain ⟨t,ht,sent,owner,lease,_⟩ := w.fair before e rest eq n stuck
    have h := w.step t
    rw [stuck (t+1) (by omega),submit,stuck t ht,lease,owner,sent,allowed] at h
    simp [cas] at h

-- Non-vacuity: any finite plan has a fair execution on a writable host.
theorem schedulable (base plan : Log) (allowed : allow actor = true) :
    ∃ request head, Window allow actor base plan request head := by
  let h := fun n => base ++ plan.take n
  let offer := fun n => if lt : n < plan.length then
    Request.mk actor (h n) plan[n] true else
    Request.mk actor (h n) ⟨0,.write "" none none⟩ false
  refine ⟨offer,h,by simp [h],?_,?_,?_⟩
  · intro n
    by_cases lt : n < plan.length
    · simp only [offer,lt,↓reduceDIte,submit,allowed,Bool.and_self,↓reduceIte]
      rw [(retry (h n) (h n) _).2.1]
      unfold h
      rw [List.take_succ_eq_append_getElem lt,List.append_assoc]
    · have le : plan.length ≤ n := by omega
      simp [offer,lt,submit,h,List.take_of_length_le le,List.take_of_length_le (show plan.length ≤ n+1 by omega)]
  · intro n _ delivered _ _
    by_cases lt : n < plan.length
    · refine ⟨plan.take n,plan.drop (n+1),rfl,?_⟩
      have eq := (List.take_append_drop n plan).symm
      rw [List.drop_eq_getElem_cons lt] at eq
      simpa only [offer,lt,↓reduceDIte] using eq
    · simp [offer,lt] at delivered
  · intro before e rest eq n stuck
    have full := stuck (n+plan.length) (by omega)
    unfold h at full
    rw [List.take_of_length_le (by omega)] at full
    have impossible := congrArg List.length (List.append_cancel_left full)
    rw [eq] at impossible
    simp at impossible

variable {R : Type} {check : R → Continuity.Evidence} {pin past : Log} {initial s : State}
  {writer : Key} {devices : List Key}

-- Keys denote MLS credentials, not Git accounts. The caller supplies the complete
-- device inventory. One remove per target, as in ops/group.rs, not a bulk vote.
def eject (s : State) (writer victim : Key) (epoch : Oid) : Entry :=
  ⟨writer, .membership epoch (s.active.filter (· != victim))⟩

def Clean (s : State) := ∀ k ∈ s.active, k ∉ s.retired

def without (s : State) (victim : Key) (epoch : Oid) : State :=
  let members := s.active.filter (· != victim)
  {s with epoch, active := members, retired := s.retired ++ s.active.filter (fun k => k ∉ members)}

-- Only require cryptographic evidence along this particular sequence. Do not
-- assume the transactions are authorized, win their leases or receive replies.
def Supplied (check : R → Continuity.Evidence) (writer : Key) (done : Log → State → Prop) :
    Log → State → List Key → Prop
  | log, s, [] => done log s
  | log, s, victim :: rest => ∃ epoch, epoch ≠ s.epoch ∧
      (∀ v, check v log s.epoch (eject s writer victim epoch)) ∧
      Supplied check writer done (log ++ [eject s writer victim epoch]) (without s victim epoch) rest

def CanContinue (check : R → Continuity.Evidence) (writer fresh : Key) (branch : Ref) (oid : Oid)
    (log : Log) (u : State) := ∃ epoch, epoch ≠ u.epoch ∧ ∀ v,
      check v log u.epoch (rotation u writer fresh epoch) ∧
      check v (log ++ [rotation u writer fresh epoch]) epoch (publish u fresh branch oid)

theorem remove_all (history : ∀ v, Run (check v) pin initial past s)
    (clean : Clean s) (live : writer ∈ s.active) (other : writer ∉ devices)
    (unique : devices.Nodup) (present : ∀ k ∈ devices, k ∈ s.active)
    {done : Log → State → Prop} (supply : Supplied check writer done (pin ++ past) s devices) :
    ∃ steps : Log, ∃ u : State, steps.length = devices.length ∧
      (∀ e ∈ steps, e.signer = writer ∧ ∃ epoch members, e.op = .membership epoch members) ∧
      (∀ v, Run (check v) pin initial (past ++ steps) u) ∧
      done (pin ++ (past ++ steps)) u ∧ u.heads = s.heads ∧ Clean u ∧
      (∀ k, k ∈ u.active ↔ k ∈ s.active ∧ k ∉ devices) ∧
      (∀ k, k ∈ u.retired ↔ k ∈ s.retired ∨ k ∈ devices) := by
  induction devices generalizing past s with
  | nil => exact ⟨[],s,rfl,by simp,by simpa using history,by simpa [Supplied] using supply,rfl,clean,by simp,by simp⟩
  | cons victim rest ih =>
    simp only [List.mem_cons,not_or] at other
    obtain ⟨ne,skip⟩ := other
    obtain ⟨once,nodup⟩ := List.nodup_cons.mp unique
    have found := present victim (by simp)
    obtain ⟨epoch,new,signed,later⟩ := supply
    let entry := eject s writer victim epoch
    let members := s.active.filter (· != victim)
    let updated := without s victim epoch
    have active (k : Key) : k ∈ updated.active ↔ k ∈ s.active ∧ k ≠ victim := by
      simp [updated,without]
    have retired (k : Key) : k ∈ updated.retired ↔ k ∈ s.retired ∨ k = victim := by
      simp [updated,without]; grind
    have good : Clean updated := by
      intro k hk
      obtain ⟨mem,diff⟩ := (active k).mp hk
      exact fun h => ((retired k).mp h).elim (clean k mem) diff
    have applied : advance s entry.op = some updated := by
      have legal : ∀ a ∈ members, a ∉ s.retired := fun a h => clean a ((active a).mp h).1
      change advance s (.membership epoch members) = _
      simp only [advance, ite_eq_left (And.intro new legal)]
      rfl
    have first (v : R) : Run (check v) pin initial (past ++ [entry]) updated :=
      join_run (history v) (.step (signed v) live (clean _ live) applied .stop)
    have remain : ∀ k ∈ rest, k ∈ updated.active := by
      intro k hk
      exact (active k).mpr ⟨present _ (by simp [hk]),fun eq => once (eq ▸ hk)⟩
    have more : Supplied check writer done (pin ++ (past ++ [entry])) updated rest := by
      rw [← List.append_assoc]; exact later
    obtain ⟨steps,u,len,form,runs,ready,heads,ok,kept,gone⟩ :=
      ih first good ((active writer).mpr ⟨live,ne⟩) skip nodup remain more
    refine ⟨entry::steps,u,by simp [len],?_,?_,?_,heads,ok,?_,?_⟩
    · intro e he
      rcases List.mem_cons.mp he with rfl | mem
      · exact ⟨rfl,epoch,members,rfl⟩
      exact form e mem
    · intro v; simpa using runs v
    · simpa using ready
    · intro k; simp [kept,active,not_or,and_assoc]
    · intro k; simp [gone,retired,or_assoc]

-- Many-to-many inventory: the departing person may control multiple host
-- principals and multiple MLS credentials. Neither list is learned from the other.
theorem isolation_iff (controlled : P → Prop) (owns : P → Key → Prop) (head : Log)
    {u : State} (roster : ∀ k, k ∈ u.active ↔ k ∈ s.active ∧ k ∉ devices) :
    ((∀ req : Request P, controlled req.actor → submit allow head req = head) ∧
      ∀ p, controlled p → ∀ k, owns p k → k ∉ u.active) ↔
    ((∀ p, controlled p → allow p = false) ∧
      ∀ p, controlled p → ∀ k ∈ s.active, owns p k → k ∈ devices) := by
  constructor
  · rintro ⟨blocked,excluded⟩
    constructor
    · intro p bad
      have h := blocked ⟨p,head,⟨0,.write "topic" none (some 1)⟩,true⟩ bad
      cases hp : allow p with
      | false => rfl
      | true =>
        simp [submit,hp,cas] at h
    · intro p bad k live held
      by_contra missing
      exact excluded p bad k held ((roster k).mpr ⟨live,missing⟩)
  · rintro ⟨blocked,complete⟩
    refine ⟨fun r bad => cutoff allow head r (blocked r.actor bad),?_⟩
    intro p bad k held present
    obtain ⟨live,missed⟩ := (roster k).mp present
    exact missed (complete p bad k live held)

-- Once the host isolates the disruptive principal, a live peer can remove all
-- listed devices, rotate its own credential and publish. The extra rotation is
-- a progress witness, NOT a requirement to make a removal effective.
theorem offboard_and_resume (reader : R) (allowed : allow actor = true)
    (history : ∀ v, Run (check v) pin initial past s)
    (clean : Clean s) (live : writer ∈ s.active) (other : writer ∉ devices)
    (unique : devices.Nodup) (present : ∀ k ∈ devices, k ∈ s.active)
    (branch : Ref) (oid : Oid) (changed : s.heads branch ≠ some oid)
    (fresh : Key) (unused : fresh ∉ s.active) (newKey : fresh ∉ s.retired)
    (supply : Supplied check writer (CanContinue check writer fresh branch oid) (pin ++ past) s devices) :
    ∃ work : Log, ∃ final : State,
      work.length = devices.length + 2 ∧ Safe check pin initial past (past ++ work) ∧
      (∀ v, Run (check v) pin initial (past ++ work) final) ∧
      (∃ removals rest u, work = removals ++ rest ∧ removals.length = devices.length ∧
        (∀ e ∈ removals, e.signer = writer ∧ ∃ epoch members, e.op = .membership epoch members) ∧
        (∀ v, Run (check v) pin initial (past ++ removals) u) ∧ u.heads = s.heads ∧
        (∀ k, k ∈ u.active ↔ k ∈ s.active ∧ k ∉ devices) ∧ ∀ k ∈ devices, k ∈ u.retired) ∧
      final.heads branch = some oid ∧ fresh ∈ final.active ∧ writer ∈ final.retired ∧
      (∀ b, b ≠ branch → final.heads b = s.heads b) ∧
      (∀ k ∈ s.active, k ≠ writer → k ∉ devices → k ∈ final.active) ∧
      (∀ k ∈ devices, k ∈ final.retired ∧ ∀ v suffix t,
        Run (check v) (pin ++ (past ++ work)) final suffix t →
          k ∈ t.retired ∧ ∀ e ∈ suffix, e.signer ≠ k) ∧
      (∀ request head, Window allow actor (pin ++ past) work request head →
        ∃ n, head n = pin ++ (past ++ work) ∧ ∀ t ≥ n, pin ++ (past ++ work) <+: head t) := by
  obtain ⟨steps,u,len,form,runs,ready,heads,ok,kept,gone⟩ :=
    remove_all history clean live other unique present supply
  have author := (kept writer).mpr ⟨live,other⟩
  have removed : ∀ k ∈ devices, k ∈ u.retired := fun k h => (gone k).mpr (.inr h)
  obtain ⟨epoch,new,sign⟩ := ready
  have safe : Safe check pin initial past (past ++ steps) :=
    ⟨fun v => ⟨u,runs v⟩,fun _ _ pre _ => pre.trans (List.prefix_append _ _)⟩
  have absent : fresh ∉ u.active := fun h => unused ((kept fresh).mp h).1
  have eligible : fresh ∉ u.retired := fun h =>
    ((gone fresh).mp h).elim newKey (fun h => unused (present fresh h))
  have result := rotate_then_write (k := writer) (fresh := fresh) (epoch := epoch)
    (branch := branch) (oid := oid) safe (runs reader) author ok absent eligible new
    (by rwa [heads]) (fun v => (sign v).1) (fun v => (sign v).2)
  let last := [rotation u writer fresh epoch, publish u fresh branch oid]
  obtain ⟨preserved,final,allRuns,_,published,active,retired,peers,others⟩ := result
  refine ⟨steps ++ last,final,by simp [len,last],by simpa [last] using preserved,
    by simpa [last] using allRuns,⟨steps,last,u,rfl,len,form,runs,heads,kept,removed⟩,
    published,active,retired,?_,?_,?_,?_⟩
  · intro b ne; rw [others b ne,heads]
  · intro k hk ne outside; exact peers k ((kept k).mpr ⟨hk,outside⟩) ne
  · intro k hk
    have tail : Run (check reader) (pin ++ (past ++ steps)) u last final :=
      resume_from_pin (runs reader) (allRuns reader)
    have permanent := (retirement_persists tail (removed k hk)).1
    exact ⟨permanent, fun _ _ _ later => retirement_persists later permanent⟩
  · intro request head w; simpa using finish w allowed

-- Even during contention every submit is either an append or a no-op. The ACL
-- cannot turn an already rejected prefix into an admissible one.
theorem earlier_rejection {v : R} (bad : ¬ Valid check pin initial v past)
    (start : head 0 = past)
    (step : ∀ n, head (n+1) = submit allow (head n) (request n)) (n : Nat) :
    ¬ Valid check pin initial v (head n) := by
  induction n with
  | zero => rwa [start]
  | succ n ih =>
    rw [step,submit]
    split
    · unfold cas; split
      · exact append_only_stuck ih _
      · exact ih
    · exact ih

-- Git is the storage baseline. Combine the eventual ref with retention and the
-- extracted journal merge, for any historical branch tip, even a deleted one.
theorem retained_after_cutoff {v : R} {later : Log} {branch : Ref} {oid : Oid}
    (history : Run (check v) [] initial past s) (absent : initial.heads branch = none)
    (was : s.heads branch = some oid)
    (w : Window allow actor (past ++ later) plan request head) (allowed : allow actor = true)
    {before after : List Bool} {updates : List (List Bool)} (journal : Journal before updates after)
    (needed : List Nat) (known : ∀ i ∈ needed, before.getD i false = true) :
    ∃ n, ∀ t ≥ n, oid ∈ roots (head t) ∧ ∀ i ∈ needed, after.getD i false = true := by
  obtain ⟨n,_,last⟩ := finish w allowed
  refine ⟨n,?_⟩
  intro t ht
  obtain ⟨tail,extendsLog⟩ := last t ht
  rw [← extendsLog,List.append_assoc,List.append_assoc]
  exact historical_coverage needed absent history was journal (fun i hi => Or.inl (known i hi))

namespace Boundary
open Continuity.Example

-- false = Bob, true = Alice. Both were peers. A transport identity need not
-- coincide with the signer of the submitted object.
def permit : Bool → Bool := id

theorem host_not_membership :
    submit permit [] ⟨false,[],remove,true⟩ = [] ∧
    submit permit [] ⟨true,[],remove,true⟩ = [remove] ∧
    Run (signed ()) [] Example.initial [remove] remaining := by
  refine ⟨cutoff _ _ _ rfl,?_, .step trivial (by simp [remove,Example.initial])
    (by simp [remove,Example.initial]) ?_ .stop⟩
  · simp [submit,permit,cas]
  · simp [advance,remove,Example.initial,remaining]

-- If Bob committed Alice's removal BEFORE the cutoff, Bob has a key but no
-- transport; Alice has transport but no key. No single actor holds both.
theorem takeover_before_cutoff :
    Run (signed ()) [] Example.initial [remove] remaining ∧
    ¬ ∃ account : Bool, permit account = true ∧ Eligible remaining (if account then 1 else 0) := by
  refine ⟨host_not_membership.2.2,?_⟩
  rintro ⟨account,allowed,eligible⟩
  cases account <;> simp [permit,Eligible,remaining] at *

end Boundary
end Publication.Governance
