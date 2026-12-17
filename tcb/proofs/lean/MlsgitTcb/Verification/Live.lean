module
public import MlsgitTcb.Verification.Integrity
@[expose] public section

namespace Live

-- Abstract immutable epoch objects (not epoch numbers) and atomic device images.
structure Device where
  generation : Nat
  oid : Nat
  signer : Nat
  exporter : Nat

structure Request where
  device : Device
  pin : Nat
  member : Nat
  identityKey : Nat
  cachedKey : Nat
  slot : Nat
  ready : Prop

structure Model where
  roster : Nat → Nat → Option Nat
  commitment : Nat → Nat
  derive : Nat → Nat → Nat
  opened : Nat → Nat → Nat → Prop
  issued : Device → Prop
  -- The sealed prefix authenticates the issuing generation, exact epoch OID and signer.
  origin : ∀ gen oid key, opened gen oid key →
    ∃ d, issued d ∧ d.generation = gen ∧ d.oid = oid ∧ d.signer = key
  unique : ∀ a b, issued a → issued b → a.generation = b.generation → a = b
  checked : ∀ d, issued d → derive d.oid d.exporter = commitment d.oid
  binding : ∀ oid x y, derive oid x = derive oid y → x = y

variable (m : Model)

def Hit (r : Request) := r.ready ∧ m.issued r.device ∧
  m.opened r.device.generation r.pin r.cachedKey ∧ m.derive r.pin r.slot = m.commitment r.pin ∧
  m.roster r.pin r.member = some r.cachedKey ∧ r.identityKey = r.cachedKey

def Authorized (r : Request) := r.ready ∧ r.pin = r.device.oid ∧
  m.roster r.device.oid r.member = some r.device.signer ∧ r.identityKey = r.device.signer

theorem exact_hit (r : Request) (h : Hit m r) :
    Authorized m r ∧ r.slot = r.device.exporter ∧ r.cachedKey = r.device.signer := by
  obtain ⟨ready, valid, opened, slot, active, identity⟩ := h
  obtain ⟨d, issued, gen, oid, key⟩ := m.origin _ _ _ opened
  have eq := m.unique d r.device issued valid gen
  subst d
  rw [← oid] at slot active
  rw [← key] at active identity
  exact ⟨⟨ready, oid.symm, active, identity⟩, m.binding _ _ _ (slot.trans (m.checked _ valid).symm), key.symm⟩

-- Arbitrary interleavings, including stale checkouts. A miss runs the original loader.
noncomputable def cached (fallback : Request → Option (Nat × Nat)) (r : Request) : Option (Nat × Nat) := by
  classical
  exact if Hit m r then some (r.slot, r.cachedKey) else fallback r

theorem transparent (fallback : Request → Option (Nat × Nat))
    (healthy : ∀ r, m.issued r.device → Authorized m r →
      fallback r = some (r.device.exporter, r.device.signer)) (requests : List Request) :
    requests.map (cached m fallback) = requests.map fallback := by
  apply List.map_congr_left
  intro r _
  unfold cached
  split
  · rename_i hit
    obtain ⟨ok, secret, key⟩ := exact_hit m r hit
    rw [healthy r hit.2.1 ok, secret, key]
  · rfl

end Live
