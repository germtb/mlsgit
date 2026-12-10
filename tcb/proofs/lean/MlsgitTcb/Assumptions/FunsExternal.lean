-- [mlsgit_tcb]: external functions.
-- Seeded by hax from Extraction/FunsExternal_Template.lean: fill the holes.
-- hax never modifies this file; after re-extraction, compare it against the
-- regenerated template to see what changed.
module
public import Aeneas
public import CoreModels
public import MlsgitTcb.Extraction.Types
@[expose] public section
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error
open Std.Do
set_option linter.dupNamespace false
set_option linter.hashCommand false
set_option linter.unusedVariables false
set_option linter.style.whitespace false
set_option linter.style.setOption false
set_option linter.style.longLine false
set_option linter.internalConstructors false

/- You can set the `maxHeartbeats` value with the `-max-heartbeats` CLI option -/
set_option maxHeartbeats 1000000

/- You can set the `maxRecDepth` value with the `-max-recdepth` CLI option -/
set_option maxRecDepth 2048
open mlsgit_tcb

def listToListN {α : Type} : (l : List α) → Aeneas.Data.ListN.ListN α l.length
  | [] => .nil
  | x :: xs => .cons x (listToListN xs)

/-- Model of Rust's `String::as_bytes` (UTF-8 byte slice of a `String`). -/
def alloc.string.String.as_bytes (s : alloc.string.String) : RustM (Slice Std.U8) :=
  let bytes : List Std.U8 := (_root_.String.toUTF8 s).toList.map (fun b =>
    ⟨BitVec.ofNat 8 b.toNat⟩)
  if h : bytes.length ≤ Std.Usize.max then
    ok { leng := bytes.length, list := listToListN bytes, bound := h }
  else
    fail .panic

