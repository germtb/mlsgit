import MlsgitTcb
import Lean

-- Run after make lean. Dependency is not semantic coverage: hypotheses count too.
open Lean

private def reachable (env : Environment) (todo : List Name) : NameSet := Id.run do
  let mut seen : NameSet := {}
  let mut stack := todo
  while !stack.isEmpty do
    let n :: rest := stack | break
    stack := rest
    if seen.contains n then continue
    let some i := env.getModuleIdxFor? n | continue
    unless (`MlsgitTcb).isPrefixOf env.header.moduleNames[i.toNat]! do continue
    let some c := env.find? n | continue
    seen := seen.insert n
    stack := c.getUsedConstantsAsSet.toList ++ stack
  return seen

set_option maxHeartbeats 0 in
run_cmd do
  let env ← getEnv
  let makefile ← IO.FS.readFile "../../../Makefile"
  let roots := ((makefile.splitOn "--start-from ").drop 1).map fun part =>
    ((part.takeWhile (fun c => c.isAlphanum || c == '_' || c == ':')).toString.replace "::" ".").toName
  if roots.isEmpty then throwError "no extraction roots"
  for root in roots do
    unless env.contains root do throwError "missing extracted declaration {root}"
  let mut thms := []
  let mut axs : NameSet := {}
  for m in env.header.moduleData, mn in env.header.moduleNames do
    unless (`MlsgitTcb.Verification).isPrefixOf mn do continue
    for n in m.constNames do
      let some (.thmInfo _) := env.find? n | continue
      thms := n :: thms
      for ax in ← collectAxioms n do
        unless [``propext, ``Classical.choice, ``Quot.sound].contains ax do
          throwError "unexpected axiom {ax} in {n}"
        axs := axs.insert ax
  let all := reachable env thms
  IO.println s!"Axioms (including generated theorems): {axs.toList}"
  IO.println s!"Roots: {roots.length}; not referenced: {roots.filter (!all.contains ·)}"
  for n in [``Wire.confidentiality, ``Floor.wire_confidentiality, ``Fidelity.single_layer_preserved,
            ``Fidelity.review_equals_checkout, ``Fidelity.first_line_span_invariant, ``Floor.extracted_floor_step,
            ``MlsgitTcb.Verification.verify_box_chain_retired_anchored_to_live_tip,
            ``Primitives.is_valid_member_id_bytes_iff, ``Primitives.valid_member_name_no_terminal_spoof,
            ``Primitives.sanitize_terminal_line_sound,
            ``Git.Workflow.no_extra_loss, ``DeviceLoss.replace,
            ``Publication.linearizable, ``Transport.transaction, ``CatchUp.Batch.restart,
            ``Recovery.converges, ``Live.transparent, ``Roster.all_epochs, ``Disaster.git_equivalence] do
    let deps := reachable env [n]
    IO.println s!"{n}: {(roots.filter (deps.contains ·)).map Name.getString!}"
