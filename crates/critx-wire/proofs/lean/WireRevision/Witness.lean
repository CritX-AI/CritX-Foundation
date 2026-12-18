/- Examples of admission and refusal for the retained wire model. -/
import WireRevision.Outcome
import WireRevision.Extension
import WireRevision.Closure
import WireRevision.Citation
import WireRevision.Custody
import WireRevision.Incremental

namespace WireRevision.Witness

open Closure in
/-- A manifest occurrence (0) whose reader names a record (1) and an opaque
auxiliary file (2). -/
def table : List Closure.Occ :=
  [{ id := 0, role := 1, digest := 10, interpreted := true, verified := true },
   { id := 1, role := 2, digest := 11, interpreted := true, verified := true },
   { id := 2, role := 3, digest := 12, interpreted := false, verified := true }]

def deps : Nat → List Closure.Ref
  | 0 => [{ id := 1, role := 2, digest := 11, interpreted := true },
          { id := 2, role := 3, digest := 12, interpreted := false }]
  | _ => []

def roots : List Closure.Ref := [{ id := 0, role := 1, digest := 10, interpreted := true }]

def limits : Closure.Limits := { maxNodes := 8, maxEdges := 8, maxDepth := 4 }

/-- The closure is admitted and holds all three occurrences. -/
example : (Closure.admit table deps limits roots).toOption.map (·.map (·.id)) =
    some [2, 1, 0] := by decide

/-- Removing the opaque auxiliary file refuses the same selection. -/
example : (Closure.admit (Closure.remove table 2) deps limits roots).toOption = none := by
  decide

/-- The same bytes under another role do not satisfy the reference. -/
example : Closure.resolve table { id := 1, role := 9, digest := 11, interpreted := true } =
    none := by decide

/-- An occurrence with the reference's digest and another identity is not
used in place of a missing one. -/
example : Closure.resolve table { id := 7, role := 2, digest := 11, interpreted := true } =
    none := by decide

/-- The opaque file does not satisfy a reference that needs interpretation. -/
example : Closure.resolve table { id := 2, role := 3, digest := 12, interpreted := true } =
    none := by decide

/-- Each budget refuses. -/
example : (Closure.admit table deps { limits with maxNodes := 2 } roots).toOption = none := by
  decide
example : (Closure.admit table deps { limits with maxEdges := 2 } roots).toOption = none := by
  decide
example : (Closure.admit table deps { limits with maxDepth := 0 } roots).toOption = none := by
  decide

open Extension in
/-- A policy that reads `/0/1` and `/2/*` is admitted beside an unadmitted
extension at `/0/3`; a read of `/0` or of `/0/3/4`, or a dynamic read, is not. -/
example : admitPolicy [.pattern [.key 0, .key 1], .pattern [.key 2, .any]] [[0, 3]] = true := by
  decide
example : Extension.admitPolicy [.pattern [.key 0]] [[0, 3]] = false := by decide
example : Extension.admitPolicy [.pattern [.key 0, .key 3, .key 4]] [[0, 3]] = false := by
  decide
example : Extension.admitPolicy [.pattern [.key 0, .any]] [[0, 3]] = false := by decide
example : Extension.admitPolicy [.dynamic] [[0, 3]] = false := by decide
example : Extension.admitPolicy [.dynamic] [] = true := by decide

/-- A citation attaches to the result it names and not to one whose input
declares a media type the citation's input does not. -/
def citedInput : Citation.Binding := { id := 1, role := 2, bytes := 10, sha256 := 77 }

def citation : Citation.Citation :=
  { record := { format := 1, bytes := 500, sha256 := 9 }, inputs := [citedInput],
    parameters := { format := 2, bytes := 40, sha256 := 8 },
    reader := { catalog := { id := 3, bytes := 900, sha256 := 7 }, reader := 4, level := 3 } }

def sameResult : Citation.ResultIdentity :=
  { record := citation.record, inputs := citation.inputs, parameters := citation.parameters,
    reader := citation.reader }

example : Citation.cites citation sameResult = true := by decide
example : Citation.cites citation
    { sameResult with inputs := [{ citedInput with mediaType := some 5 }] } = false := by decide
example : Citation.cites citation
    { sameResult with inputs := [{ citedInput with id := 6 }] } = false := by decide

/-- An admitted set of extension declarations, and the same set refused when
the catalog holds two contracts for one extension. -/
def declaration : Extension.Declaration :=
  { extension := 7, classification := .required, region := [0, 3], readerAdmitted := true }

example : Extension.admitDeclarations [[0]] [{ extension := 7, classification := .required }]
    [7] [declaration] = true := by decide
example : Extension.admitDeclarations [[0]]
    [{ extension := 7, classification := .required },
     { extension := 7, classification := .annotationOnly }] [7] [declaration] = false := by decide

/-- A rank that decreases along every reference of the witness closure, and
one that does not. -/
example : Closure.rankedCheck table deps table (fun id => 2 - id) = true := by decide
example : Closure.rankedCheck table deps table (fun id => id) = false := by decide

/-- The default per-artifact limit is inclusive: 256 MiB fits, one byte more does not. -/
example : Custody.admit Custody.baseline 4096 [268435456] = true := by decide
example : Custody.admit Custody.baseline 4096 [268435457] = false := by decide

/-- A satisfied list, a covered and unsatisfied list, an uncovered list. -/
example : Outcome.satisfied [{ id := 1, required := true, outcome := .pass },
    { id := 2, required := false, outcome := .fail }] = true := by decide
example : Outcome.covered [{ id := 1, required := true, outcome := .fail }] = true ∧
    Outcome.satisfied [{ id := 1, required := true, outcome := .fail }] = false := by decide
example : Outcome.covered [{ id := 1, required := true, outcome := .notChecked }] = false := by
  decide

/-- The witness table as complete declarations: a manifest record whose
reader names its two dependencies, and one further occurrence outside the
closure. -/
def entry (o : Closure.Occ) (names : List (Nat × Nat)) : Incremental.Entry :=
  { occ := o, bytes := 10, path := [o.id], format := none, mediaType := none,
    reader := if o.interpreted then some (1, 3) else none, names }

def outside : Closure.Occ :=
  { id := 5, role := 4, digest := 15, interpreted := false, verified := true }

def declared : List Incremental.Entry :=
  (table.map fun o => entry o (if o.id = 0 then [(1, 1), (2, 2)] else [])) ++ [entry outside []]

def enumerate (e : Incremental.Entry) : List Closure.Ref := if e.occ.id = 0 then deps 0 else []

def checkedSet : List Closure.Occ := table.reverse

example : (Closure.admit (Incremental.occsOf declared) (Incremental.depsOf enumerate declared)
    limits roots).toOption = some checkedSet := by decide

/-- Changing the occurrence outside the closure keeps the carry test true,
and the changed table is admitted with the same checked set. -/
def outsideChanged : List Incremental.Entry :=
  (declared.take 3) ++ [entry { outside with digest := 99 } []]

example : Incremental.mayCarryEntries declared outsideChanged checkedSet = true := by decide
example : (Closure.admit (Incremental.occsOf outsideChanged)
    (Incremental.depsOf enumerate outsideChanged) limits roots).toOption = some checkedSet := by
  decide

/-- A member whose bytes no longer verify, and a member whose names table
changed, each make the carry test false although the rest is the same. -/
def memberUnverified : List Incremental.Entry :=
  declared.map fun e => if e.occ.id = 1 then { e with occ := { e.occ with verified := false } } else e

def memberRenamed : List Incremental.Entry :=
  declared.map fun e => if e.occ.id = 0 then { e with names := [(1, 1), (2, 5)] } else e

example : Incremental.mayCarryEntries declared memberUnverified checkedSet = false := by decide
example : Incremental.mayCarryEntries declared memberRenamed checkedSet = false := by decide

end WireRevision.Witness
