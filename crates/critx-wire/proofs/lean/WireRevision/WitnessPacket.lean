/- Examples for packet relations, disclosure and vocabulary. -/
import WireRevision.Relation
import WireRevision.Disclosure
import WireRevision.Vocabulary
import WireRevision.Witness

namespace WireRevision.WitnessPacket

/-! ### Relation admission and impact -/

/-- Kinds: 0 contract, 1 verdict, 2 source, 3 evidence. -/
def kinds : List (Nat × Nat) := [(0, 0), (1, 1), (2, 2), (3, 3), (4, 2)]

/-- Relations: 0 reviews (verdict on contract), 1 verifies (evidence on
source), 2 derives from (source on source), 3 supersedes. -/
def sig : Nat → Nat → Nat → Bool
  | 0, 1, 0 => true
  | 1, 3, 2 => true
  | 2, 2, 2 => true
  | 3, 2, 2 => true
  | _, _, _ => false

/-- The verdict reviews the contract; the evidence verifies source 2; source
4 derives from source 2. Each row is carried by its source. -/
def edges : List Relation.Edge :=
  [{ carrier := 1, src := 1, rel := 0, dst := 0 },
   { carrier := 3, src := 3, rel := 1, dst := 2 },
   { carrier := 4, src := 4, rel := 2, dst := 2 }]

example : Relation.admitEdges kinds sig edges = true := by decide

/-- A relation that points outside the packet refuses the table. -/
example : Relation.admitEdges kinds sig
    (edges ++ [{ carrier := 1, src := 1, rel := 0, dst := 9 }]) = false := by decide

/-- A verdict does not `verify` a contract: the kind pair is not permitted. -/
example : Relation.admitEdges kinds sig [{ carrier := 1, src := 1, rel := 1, dst := 0 }] =
    false := by decide

/-- Two predecessors of one revision. -/
example : Relation.functionalEdges (fun r => r == 3)
    [{ carrier := 4, src := 4, rel := 3, dst := 2 },
     { carrier := 4, src := 4, rel := 3, dst := 0 }] = false := by decide

/-- A derivation that returns to its start has no falling rank. -/
example : Relation.rankedEdges (fun r => r == 2) (fun i => i)
    [{ carrier := 4, src := 4, rel := 2, dst := 2 }] = true := by decide
example : Relation.rankedEdges (fun r => r == 2) (fun i => i)
    [{ carrier := 4, src := 4, rel := 2, dst := 2 },
     { carrier := 2, src := 2, rel := 2, dst := 4 }] = false := by decide

/-- Every relation but `supersedes` lets a change of the target reach the source. -/
def dir : Nat → Relation.Direction :=
  fun r => if r = 3 then { forward := false, backward := false }
    else { forward := false, backward := true }

def pairs : List (Nat × Nat) := Relation.influence dir edges

/-- A change of source 2 reaches the evidence that verifies it and the source
derived from it, and nothing else. -/
example : Relation.impact pairs 8 [2] = some [4, 3, 2] := by decide

/-- A change of the contract reaches the verdict. -/
example : Relation.impact pairs 8 [0] = some [1, 0] := by decide

/-- A change of the evidence reaches nothing else: nothing rests on it here. -/
example : Relation.impact pairs 8 [3] = some [3] := by decide

/-- A budget that ends before the set is closed gives no set. -/
example : Relation.impact pairs 0 [2] = none := by decide

/-- The contract is outside the impact of a change of source 2. -/
example : (Relation.impact pairs 8 [2]).map (·.contains 0) = some false := by decide

/-! ### Public projection and withheld regions -/

example : Disclosure.publish (fun i => i + 1000) { id := 1, digest := 50, cls := .pub } =
    { id := 1, present := true, digest := some 50, commitment := none } := by decide
example : Disclosure.publish (fun i => i + 1000) { id := 2, digest := 51, cls := .restricted } =
    { id := 2, present := false, digest := some 51, commitment := none } := by decide
example : Disclosure.publish (fun i => i + 1000) { id := 3, digest := 52, cls := .internal } =
    { id := 3, present := false, digest := none, commitment := some 1003 } := by decide

/-- The public entry of an internal occurrence is the same whatever its bytes. -/
example : Disclosure.publish (fun i => i + 1000) { id := 3, digest := 52, cls := .internal } =
    Disclosure.publish (fun i => i + 1000) { id := 3, digest := 99, cls := .internal } := by
  decide

/-- Inside a withheld region the projection shows the commitment; outside it
shows the original. -/
example : Disclosure.project [[1]] (fun _ _ => 0) (fun p => p.length + 7) [1, 2] = 0 := by
  decide
example : Disclosure.project [[1]] (fun _ _ => 0) (fun p => p.length + 7) [2] = 8 := by decide

/-- A criterion whose read can meet the withheld region does not pass on the
projection; one that cannot keeps its outcome. -/
example : Disclosure.publicOutcome [.pattern [.key 1, .any]] [[1, 5]] .pass = .unknown := by
  decide
example : Disclosure.publicOutcome [.pattern [.key 2]] [[1, 5]] .pass = .pass := by decide
example : Disclosure.publicOutcome [.dynamic] [[1, 5]] .pass = .unknown := by decide

/-- The witness closure of three occurrences: with occurrence 1 withheld the
public closure obligation is unknown; with nothing withheld it passes. -/
example : Disclosure.publicClosureOutcome (fun i => i == 1)
    (Closure.admit Witness.table (Disclosure.publicDeps (fun i => i == 1) Witness.deps)
      Witness.limits Witness.roots) = some .unknown := by decide
example : Disclosure.publicClosureOutcome (fun _ => false)
    (Closure.admit Witness.table (Disclosure.publicDeps (fun _ => false) Witness.deps)
      Witness.limits Witness.roots) = some .pass := by decide

/-- An opening matches its commitment and another digest does not. -/
example : Disclosure.opens (fun s d => s * 1000 + d) 5007 5 7 = true := by decide
example : Disclosure.opens (fun s d => s * 1000 + d) 5007 5 8 = false := by decide

/-! ### Narrowing a vocabulary -/

/-- A profile adds the kind 12, a formal model, on the core kind 2, and the
relation 10, mirrors, on the core relation 2, derives from. -/
def kbase : Nat → Nat := fun k => if k = 12 then 2 else k

def rbase : Nat → Nat := fun r => if r = 10 then 2 else r

/-- A source may mirror a formal model; everything else is the core's. -/
def sigX : Nat → Nat → Nat → Bool
  | 10, 2, 12 => true
  | 10, _, _ => false
  | r, a, b => sig r a b

/-- Occurrence 2 is a formal model; source 4 mirrors it. -/
def kindsX : List (Nat × Nat) := [(0, 0), (1, 1), (2, 12), (3, 3), (4, 2)]

def edgesX : List Relation.Edge := [{ carrier := 4, src := 4, rel := 10, dst := 2 }]

/-- The profile only narrows, the tailored table is admitted, and so is its
image in the core vocabulary. -/
example : Vocabulary.narrowerCheck [0, 1, 2, 3, 10] [0, 1, 2, 3, 12] sigX sig rbase kbase =
    true := by decide
example : Relation.admitEdges kindsX sigX edgesX = true := by decide
example : Relation.admitEdges (Vocabulary.kindsToBase kbase kindsX) sig
    (Vocabulary.toBase rbase edgesX) = true := by decide

/-- A profile that lets a verdict mirror a formal model widens: the core does
not let a verdict derive from a source. The check refuses it. -/
def sigWide : Nat → Nat → Nat → Bool
  | 10, 1, 12 => true
  | 10, _, _ => false
  | r, a, b => sig r a b

example : Vocabulary.narrowerCheck [0, 1, 2, 3, 10] [0, 1, 2, 3, 12] sigWide sig rbase kbase =
    false := by decide

/-- A change of the formal model reaches the source that mirrors it, in the
tailored table and in its image alike. -/
example : Relation.impact (Relation.influence dir (Vocabulary.toBase rbase edgesX)) 8 [2] =
    some [4, 2] := by decide
example : Relation.impact (Relation.influence (fun r => dir (rbase r)) edgesX) 8 [2] =
    some [4, 2] := by decide

/-- A document whose content at a pointer is ten times its depth plus its
first token, with the elements `/1` and `/2`. -/
def document : Extension.Doc Nat := fun p => p.length * 10 + p.headD 0

def changedDocument : Extension.Doc Nat := Extension.overwrite document [1] (fun _ => 99)

/-- The change is inside element `/1`: the element shows it. -/
example : Extension.sub changedDocument [1] [] = 99 := by decide

/-- The frame is as it was: at the root, beside the elements and inside them. -/
example : Vocabulary.frame [[1], [2]] 0 changedDocument [] =
    Vocabulary.frame [[1], [2]] 0 document [] := by decide
example : Vocabulary.frame [[1], [2]] 0 changedDocument [3, 4] =
    Vocabulary.frame [[1], [2]] 0 document [3, 4] := by decide
example : Vocabulary.frame [[1], [2]] 0 changedDocument [1, 7] =
    Vocabulary.frame [[1], [2]] 0 document [1, 7] := by decide

/-- The other element is as it was. -/
example : Extension.sub changedDocument [2] [] = Extension.sub document [2] [] := by decide
example : Extension.sub changedDocument [2] [5] = Extension.sub document [2] [5] := by decide

end WireRevision.WitnessPacket
