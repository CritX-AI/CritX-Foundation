/-
Decision tables of the Lean model over exhaustive small universes.

Each line is `kind<TAB>input<TAB>expected`. The Rust reference kernels read
the same lines and must return the same answer
(`../agreement/src/main.rs`). This links the model the theorems are about
to the kernels Kani checks. It is an agreement test on the listed universes,
not a proof that the two agree everywhere.
-/
import WireRevision

open WireRevision

namespace Conformance

def bit (b : Bool) : String := if b then "1" else "0"

def join (separator : String) (parts : List String) : String :=
  separator.intercalate parts

/-- Every list over `xs` of length at most `n`. -/
def listsUpTo {α : Type} (xs : List α) : Nat → List (List α)
  | 0 => [[]]
  | n + 1 => [] :: (xs.flatMap fun x => (listsUpTo xs n).map fun l => x :: l)

def emit (out : IO.FS.Stream) (kind input expected : String) : IO Unit :=
  out.putStr s!"{kind}\t{input}\t{expected}\n"

/-! Outcome -/

open Outcome in
def outcomeCode : CheckOutcome → String
  | .pass => "P" | .fail => "F" | .unknown => "U" | .notChecked => "N" | .unsupported => "S"

def obligationCode (o : Outcome.Obligation) : String :=
  (if o.required then "r" else "o") ++ outcomeCode o.outcome

def allObligations : List Outcome.Obligation :=
  [true, false].flatMap fun required =>
    [Outcome.CheckOutcome.pass, .fail, .unknown, .notChecked, .unsupported].map fun outcome =>
      { id := 0, required, outcome }

/-- A stated result: `-` for none, else the satisfied and the covered bit. -/
def verdictCode : Option Outcome.Verdict → String
  | none => "-"
  | some v => bit v.satisfied ++ bit v.covered

def outcomeTables (out : IO.FS.Stream) : IO Unit := do
  -- Every result a receipt can state: none, or one of the four verdicts.
  let results : List (Option Outcome.Verdict) :=
    none :: ([false, true].flatMap fun satisfied => [false, true].map fun covered =>
      some { satisfied, covered })
  for obligations in listsUpTo allObligations 3 do
    let code := join "" (obligations.map obligationCode)
    emit out "sat" code (bit (Outcome.satisfied obligations) ++ bit (Outcome.covered obligations))
    for (name, disposition) in [("C", Outcome.Disposition.completed), ("R", .refused)] do
      for result in results do
        let receipt : Outcome.Receipt := { disposition, obligations, result }
        emit out "rcp" s!"{name}:{code}:{verdictCode result}"
          (bit receipt.wellFormed ++ toString receipt.exitCode ++ bit receipt.isError)

/-! Extension -/

def pointerCode (p : Extension.Pointer) : String := join "" (p.map toString)

def patternCode (pattern : List Extension.PTok) : String :=
  join "" (pattern.map fun | .key t => toString t | .any => "*")

def readCode : Extension.ReadSpec → String
  | .dynamic => "D"
  | .pattern tokens => "P" ++ patternCode tokens

def regionsCode (regions : List Extension.Pointer) : String :=
  join ";" (regions.map fun p => "/" ++ pointerCode p)

def extensionTables (out : IO.FS.Stream) : IO Unit := do
  let pointers := listsUpTo [0, 1] 3
  let patterns := listsUpTo [Extension.PTok.key 0, .key 1, .any] 3
  for p in pointers do
    for q in pointers do
      emit out "int" s!"{pointerCode p}|{pointerCode q}" (bit (Extension.intersects p q))
  for pattern in patterns do
    for p in pointers do
      emit out "may" s!"{patternCode pattern}|{pointerCode p}"
        (bit (Extension.mayIntersect pattern p))
      emit out "ins" s!"{patternCode pattern}|{pointerCode p}"
        (bit (Extension.instanceOf pattern p))
  let regionChoices : List Extension.Pointer := [[], [0], [1], [0, 0], [0, 1]]
  let readChoices : List Extension.ReadSpec :=
    [.dynamic, .pattern [], .pattern [.key 0], .pattern [.key 1], .pattern [.any],
      .pattern [.key 0, .key 0], .pattern [.key 0, .any], .pattern [.key 0, .key 1]]
  for reads in listsUpTo readChoices 2 do
    for regions in listsUpTo regionChoices 2 do
      emit out "pol" s!"{join ";" (reads.map readCode)}|{regionsCode regions}"
        (bit (Extension.admitPolicy reads regions))
  for regions in listsUpTo regionChoices 3 do
    emit out "dis" (regionsCode regions) (bit (Extension.disjointRegions regions))
  for permitted in listsUpTo regionChoices 2 do
    for region in pointers do
      emit out "wip" s!"{regionsCode permitted}|{pointerCode region}"
        (bit (Extension.withinPermitted permitted region))

/-! Closure -/

def occCode (o : Closure.Occ) : String :=
  s!"{o.id},{o.role},{o.digest},{bit o.interpreted},{bit o.verified}"

def refCode (r : Closure.Ref) : String :=
  s!"{r.id},{r.role},{r.digest},{bit r.interpreted}"

def refusalCode : Closure.Refusal → String
  | .missing _ => "missing"
  | .unverified _ => "unverified"
  | .depth => "depth"
  | .nodeBudget => "nodes"
  | .edgeBudget => "edges"

-- Resolution selects the first occurrence. Look up the full row so a shadowed
-- duplicate never acquires the first row's membership, even for identical rows.
def closureResult (table : List Closure.Occ)
    (result : Except Closure.Refusal (List Closure.Occ)) : String :=
  match result with
  | .ok checked =>
      let members := checked.map fun o => (table.idxOf o, o.id)
      let ordered := members.mergeSort fun a b => a.1 <= b.1
      s!"ok:{checked.length}:" ++ join "," (ordered.map fun (i, id) => s!"{i}={id}")
  | .error refusal => "err:" ++ refusalCode refusal

def closureTables (out : IO.FS.Stream) : IO Unit := do
  let flags := [true, false]
  let occs : List Closure.Occ :=
    [0, 1].flatMap fun id => [0, 1].flatMap fun role => flags.flatMap fun interpreted =>
      flags.map fun verified => { id, role, digest := 0, interpreted, verified }
  let edges : List (Nat × Closure.Ref) :=
    [0, 1].flatMap fun source => [0, 1, 2].flatMap fun id => flags.map fun interpreted =>
      (source, { id, role := 0, digest := 0, interpreted })
  let root (id : Nat) (interpreted : Bool) : Closure.Ref :=
    { id, role := 0, digest := 0, interpreted }
  let rootSets : List (List Closure.Ref) :=
    [[root 0 false], [root 0 true], [root 1 false], [root 1 true], [root 2 false],
      [root 0 false, root 1 false], [root 1 false, root 0 false], [root 0 true, root 1 true]]
  let limits : List Closure.Limits :=
    [⟨8, 8, 8⟩, ⟨1, 8, 8⟩, ⟨8, 2, 8⟩, ⟨8, 8, 0⟩]
  let tables := listsUpTo occs 2
  let edgeSets := listsUpTo edges 2
  for table in tables do
    let tableCode := join ";" (table.map occCode)
    for edgeSet in edgeSets do
      let edgeCode := join ";" (edgeSet.map fun e => s!"{e.1}>{refCode e.2}")
      let deps : Nat → List Closure.Ref := fun id =>
        (edgeSet.filter fun e => e.1 == id).map (·.2)
      for roots in rootSets do
        let rootCode := join ";" (roots.map refCode)
        for limit in limits do
          emit out "clo"
            s!"{tableCode}|{edgeCode}|{rootCode}|{limit.maxNodes},{limit.maxEdges},{limit.maxDepth}"
            (closureResult table (Closure.admit table deps limit roots))
  for table in listsUpTo occs 3 do
    emit out "ids" (join ";" (table.map occCode)) (bit (Closure.distinctIds table))

/-! Incremental examination -/

def changeCode : Incremental.Change → String
  | .unchanged => "unchanged" | .added => "added" | .removed => "removed" | .modified => "modified"

def incrementalTables (out : IO.FS.Stream) : IO Unit := do
  let flags := [true, false]
  let occs : List Closure.Occ :=
    [0, 1].flatMap fun id => flags.map fun verified =>
      { id, role := 0, digest := 0, interpreted := true, verified }
  let tables := listsUpTo occs 2
  let ref (id : Nat) : Closure.Ref := { id, role := 0, digest := 0, interpreted := false }
  let edgeChoices : List (Nat × Closure.Ref) := [(0, ref 1), (1, ref 0), (0, ref 2)]
  let limit : Closure.Limits := ⟨8, 8, 8⟩
  for base in tables do
    let baseCode := join ";" (base.map occCode)
    for new in tables do
      let newCode := join ";" (new.map occCode)
      for id in [0, 1, 2] do
        emit out "chg" s!"{baseCode}|{newCode}|{id}" (changeCode (Incremental.classify base new id))
      for edgeSet in listsUpTo edgeChoices 2 do
        let deps : Nat → List Closure.Ref := fun id =>
          (edgeSet.filter fun e => e.1 == id).map (·.2)
        for root in [0, 1] do
          let before := Closure.admit base deps limit [ref root]
          let carry :=
            match before with
            | .ok checked => bit (Incremental.mayCarry base new checked)
            | .error _ => "-"
          emit out "inc"
            (s!"{baseCode}|{newCode}|{join ";" (edgeSet.map fun e => s!"{e.1}>{refCode e.2}")}|" ++
              s!"{refCode (ref root)}")
            s!"{closureResult base before};{carry};{closureResult new (Closure.admit new deps limit [ref root])}"

def ofMask {α : Type} : List α → Nat → List α
  | [], _ => []
  | x :: xs, mask => (if mask % 2 == 1 then [x] else []) ++ ofMask xs (mask / 2)
/-! Citation -/

def optionCode : Option Nat → String
  | none => "-"
  | some v => toString v

def bindingCode (b : Citation.Binding) : String :=
  s!"{b.id},{b.role},{b.bytes},{b.sha256},{optionCode b.format},{optionCode b.mediaType}," ++
    (match b.profile with | none => "-" | some p => toString p.sha256)

def recordCode (r : Citation.RecordBinding) : String := s!"{r.format},{r.bytes},{r.sha256}"

def citationTables (out : IO.FS.Stream) : IO Unit := do
  let fixed : Citation.RecordBinding := { format := 9, bytes := 9, sha256 := 9 }
  let catalog : Citation.ContractBinding := { id := 9, bytes := 9, sha256 := 9 }
  -- One binding; the same digest under another identity and under another
  -- role; another digest; and the same binding with a declared media type,
  -- format or profile.
  let base : Citation.Binding := { id := 0, role := 0, bytes := 1, sha256 := 0 }
  let bindings : List Citation.Binding :=
    [base, { base with id := 1 }, { base with role := 1 }, { base with sha256 := 1 },
      { base with mediaType := some 7 }, { base with format := some 3 },
      { base with profile := some { id := 4, bytes := 2, sha256 := 6 } }]
  let inputLists := listsUpTo bindings 2
  let parameters : List Citation.RecordBinding :=
    [{ format := 5, bytes := 2, sha256 := 0 }, { format := 5, bytes := 3, sha256 := 0 }]
  for ci in inputLists do
    for cp in parameters do
      for cl in [0, 1] do
        for ri in inputLists do
          for rp in parameters do
            for rl in [0, 1] do
              let citation : Citation.Citation :=
                { record := fixed, inputs := ci, parameters := cp,
                  reader := { catalog, reader := 1, level := cl } }
              let result : Citation.ResultIdentity :=
                { record := fixed, inputs := ri, parameters := rp,
                  reader := { catalog, reader := 1, level := rl } }
              emit out "cit"
                (s!"{join "+" (ci.map bindingCode)};{recordCode cp};{cl}|" ++
                  s!"{join "+" (ri.map bindingCode)};{recordCode rp};{rl}")
                (bit (Citation.cites citation result))

/-! Keys and integer spelling -/

def bytesText (bytes : List Nat) : String := String.ofList (bytes.map Char.ofNat)

def keyTables (out : IO.FS.Stream) : IO Unit := do
  let keys := listsUpTo [97, 65, 46, 47] 4
  for key in keys do
    emit out "key" (bytesText key) (bit (Keys.validKey 8 3 key))
  for a in keys do
    for b in keys do
      emit out "kcf" s!"{bytesText a}|{bytesText b}" (bit (Keys.conflicts a b))
  let chosen : List (List Nat) :=
    [[97], [65], [97, 47, 97], [97, 46, 97], [97, 97], [97, 47, 97, 47, 97]]
  for set in listsUpTo chosen 3 do
    emit out "kad" (join "," (set.map bytesText)) (bit (Keys.admitKeys 8 3 set))
  let texts := listsUpTo [48, 49, 57, 46, 101] 4
  let long : List (List Nat) :=
    ["18446744073709551615", "18446744073709551616", "18446744073709551617",
      "99999999999999999999999"].map fun t => t.toList.map Char.toNat
  for maximum in [100, 18446744073709551615] do
    for text in texts ++ long do
      emit out "dec" s!"{maximum}|{bytesText text}"
        (match Keys.parseDecimal maximum text with
          | none => "none"
          | some v => toString v)

/-! Custody -/

def custodyTables (out : IO.FS.Stream) : IO Unit := do
  let profiles : List Custody.Profile := [⟨2, 2, 4, 3⟩, ⟨3, 1, 3, 2⟩, ⟨0, 3, 9, 4⟩]
  for profile in profiles do
    for manifest in [0, 1, 2, 3] do
      for artifacts in listsUpTo [0, 1, 2, 3] 3 do
        emit out "cus"
          (s!"{profile.maxManifest},{profile.maxArtifact},{profile.maxTotal}," ++
            s!"{profile.maxSources}|{manifest}|{join "," (artifacts.map toString)}")
          (bit (Custody.admit profile manifest artifacts))
    for requested in profiles do
      let narrowed := Custody.narrow profile requested
      emit out "nar"
        (s!"{profile.maxManifest},{profile.maxArtifact},{profile.maxTotal}," ++
          s!"{profile.maxSources}|{requested.maxManifest},{requested.maxArtifact}," ++
          s!"{requested.maxTotal},{requested.maxSources}")
        s!"{narrowed.maxManifest},{narrowed.maxArtifact},{narrowed.maxTotal},{narrowed.maxSources}"

/-! Relations, review, attestation and disclosure -/

def idsCode (ids : List Nat) : String := join "," (ids.map toString)

def maskBit (mask i : Nat) : Bool := (mask >>> i) % 2 == 1

/-- A signature over relations and kinds below 2: bit `rel * 4 + a * 2 + b` of the mask. -/
def sigOf (mask rel a b : Nat) : Bool :=
  decide (rel < 2) && decide (a < 2) && decide (b < 2) && maskBit mask (rel * 4 + a * 2 + b)

def edgeCode (e : Relation.Edge) : String := s!"{e.carrier},{e.src},{e.rel},{e.dst}"

def pairsCode (separator : String) (rows : List (Nat × Nat)) : String :=
  join ";" (rows.map fun r => s!"{r.1}{separator}{r.2}")

def relationTables (out : IO.FS.Stream) : IO Unit := do
  -- Edge admission: declared occurrences 0 and 1 of two kinds, and 2 of one;
  -- carriers and ends that may be undeclared; three signatures.
  let kindChoices : List (Nat × Nat) := [(0, 0), (0, 1), (1, 0), (1, 1), (2, 0)]
  let edgeChoices : List Relation.Edge :=
    [0, 2].flatMap fun carrier => [0, 1, 2].flatMap fun src => [0, 1].flatMap fun rel =>
      [0, 1, 2].map fun dst => { carrier, src, rel, dst }
  for kinds in listsUpTo kindChoices 2 do
    let kindsCode := pairsCode ":" kinds
    for edges in listsUpTo edgeChoices 2 do
      let edgesCode := join ";" (edges.map edgeCode)
      for mask in [0, 255, 150] do
        emit out "edg" s!"{kindsCode}|{edgesCode}|{mask}"
          (bit (Relation.admitEdges kinds (sigOf mask) edges))
  let small : List Relation.Edge :=
    [0, 1].flatMap fun src => [0, 1].flatMap fun rel => [0, 1].map fun dst =>
      { carrier := 0, src, rel, dst }
  for edges in listsUpTo small 3 do
    for mask in [0, 1, 2, 3] do
      emit out "fnc" s!"{join ";" (edges.map edgeCode)}|{mask}"
        (bit (Relation.functionalEdges (maskBit mask) edges))
  let ranked : List Relation.Edge :=
    [0, 1, 2].flatMap fun src => [0, 1].flatMap fun rel => [0, 1, 2].map fun dst =>
      { carrier := 0, src, rel, dst }
  for edges in listsUpTo ranked 2 do
    let edgesCode := join ";" (edges.map edgeCode)
    for strict in [0, 1, 2, 3] do
      for r0 in [0, 1, 2] do
        for r1 in [0, 1, 2] do
          for r2 in [0, 1, 2] do
            emit out "rnk" s!"{edgesCode}|{strict}|{r0},{r1},{r2}"
              (bit (Relation.rankedEdges (maskBit strict) (fun i => [r0, r1, r2].getD i 0) edges))
  -- Influence: a direction is forward (1), backward (2), both (3) or neither (0).
  let directions : List Relation.Direction :=
    [⟨false, false⟩, ⟨true, false⟩, ⟨false, true⟩, ⟨true, true⟩]
  let carried : List Relation.Edge :=
    [0, 2].flatMap fun carrier => [0, 1].flatMap fun src => [0, 1].flatMap fun rel =>
      [0, 1].map fun dst => { carrier, src, rel, dst }
  for edges in listsUpTo carried 2 do
    let edgesCode := join ";" (edges.map edgeCode)
    for d0 in [0, 1, 2, 3] do
      for d1 in [0, 1, 2, 3] do
        let dir : Nat → Relation.Direction := fun rel =>
          directions.getD (if rel == 0 then d0 else d1) ⟨false, false⟩
        emit out "inf" s!"{edgesCode}|{d0},{d1}" (pairsCode ">" (Relation.influence dir edges))
  -- Impact: every influence table of up to three pairs over three
  -- identifiers, every changed subset and two lists with a repeated
  -- identifier, no round, one round, and as many rounds as there are pairs.
  let pairChoices : List (Nat × Nat) := [0, 1, 2].flatMap fun a => [0, 1, 2].map fun b => (a, b)
  let changedLists : List (List Nat) :=
    ((List.range 8).map fun mask => ofMask [0, 1, 2] mask) ++ [[0, 0], [2, 1, 2]]
  for pairs in listsUpTo pairChoices 3 do
    let code := pairsCode ">" pairs
    for changed in changedLists do
      if pairs.length ≤ 2 then
        emit out "clu" s!"{code}|{idsCode changed}" (bit (Relation.closedUnder pairs changed))
      for fuel in [0, 1, 3] do
        emit out "ipt" s!"{code}|{idsCode changed}|{fuel}"
          (match Relation.impact pairs fuel changed with
            | none => "none"
            | some set => "ok:" ++ idsCode ([0, 1, 2].filter fun id => set.contains id))

def classCode : Disclosure.Class → String
  | .pub => "public"
  | .restricted => "restricted"
  | .internal => "internal"

def optionalOutcome : Option Outcome.CheckOutcome → String
  | none => "-"
  | some o => outcomeCode o

def disclosureTables (out : IO.FS.Stream) : IO Unit := do
  for id in [0, 1] do
    for digest in [0, 1] do
      for cls in [Disclosure.Class.pub, .restricted, .internal] do
        for base in [100, 200] do
          let p := Disclosure.publish (fun i => base + i) { id, digest, cls }
          emit out "pub" s!"{id},{digest},{classCode cls}|{base}"
            s!"{p.id},{bit p.present},{optionCode p.digest},{optionCode p.commitment}"
  -- Two commitment functions: one that does not collide on this universe
  -- (mode 0) and one that does (mode 1).
  for mode in [0, 1] do
    for c in List.range 6 do
      for s in [0, 1, 2] do
        for d in [0, 1, 2] do
          emit out "opn" s!"{mode}|{c},{s},{d}"
            (bit (Disclosure.opens (fun s d => if mode == 0 then s * 3 + d else s + d) c s d))
  -- The policy universe of `pol` with every evaluated outcome.
  let regionChoices : List Extension.Pointer := [[], [0], [1], [0, 0], [0, 1]]
  let readChoices : List Extension.ReadSpec :=
    [.dynamic, .pattern [], .pattern [.key 0], .pattern [.key 1], .pattern [.any],
      .pattern [.key 0, .key 0], .pattern [.key 0, .any], .pattern [.key 0, .key 1]]
  for reads in listsUpTo readChoices 2 do
    for regions in listsUpTo regionChoices 2 do
      for evaluated in [Outcome.CheckOutcome.pass, .fail, .unknown, .notChecked, .unsupported] do
        emit out "pbo"
          s!"{join ";" (reads.map readCode)}|{regionsCode regions}|{outcomeCode evaluated}"
          (outcomeCode (Disclosure.publicOutcome reads regions evaluated))
  -- The closure universe reduced to one role and digest and references that
  -- need no interpretation, with every withheld set over the two identifiers.
  let flags := [true, false]
  let occs : List Closure.Occ :=
    [0, 1].flatMap fun id => flags.flatMap fun interpreted => flags.map fun verified =>
      { id, role := 0, digest := 0, interpreted, verified }
  let ref (id : Nat) : Closure.Ref := { id, role := 0, digest := 0, interpreted := false }
  let edges : List (Nat × Closure.Ref) :=
    [0, 1].flatMap fun source => [0, 1, 2].map fun id => (source, ref id)
  let rootSets : List (List Closure.Ref) := [[ref 0], [ref 1], [ref 0, ref 1]]
  let limits : List Closure.Limits := [⟨8, 8, 8⟩, ⟨1, 8, 8⟩, ⟨8, 2, 8⟩]
  for table in listsUpTo occs 2 do
    let tableCode := join ";" (table.map occCode)
    for edgeSet in listsUpTo edges 2 do
      let edgeCode := join ";" (edgeSet.map fun e => s!"{e.1}>{refCode e.2}")
      let deps : Nat → List Closure.Ref := fun id =>
        (edgeSet.filter fun e => e.1 == id).map (·.2)
      for roots in rootSets do
        let rootCode := join ";" (roots.map refCode)
        for limit in limits do
          for hidden in [[], [0], [1], [0, 1]] do
            let withheld : Nat → Bool := fun id => hidden.contains id
            let shown := Closure.admit table (Disclosure.publicDeps withheld deps) limit roots
            emit out "pcl"
              (s!"{tableCode}|{edgeCode}|{rootCode}|" ++
                s!"{limit.maxNodes},{limit.maxEdges},{limit.maxDepth}|{idsCode hidden}")
              (s!"{optionalOutcome (Disclosure.publicClosureOutcome withheld shown)};" ++
                s!"{closureResult table shown};{closureResult table (Closure.admit table deps limit roots)}")

/-! Tailoring without widening -/

def vocabularyTables (out : IO.FS.Stream) : IO Unit := do
  -- Two extended relations onto two base relations and two extended kinds
  -- onto two base kinds, with every mapping; eight signatures on each side;
  -- two declaration tables and edge tables of up to two edges from six. The
  -- answer is: the narrower check over every name, the same over relation 0
  -- and kind 1 only, admission under the extended signature, admission of
  -- the image under the core signature; then the image of the edges, the
  -- image of the kinds, and the influence of the image where base relation 0
  -- runs forward and every other backward.
  let masks := [0, 255, 150, 105, 1, 128, 15, 240]
  let maps : List (Nat × Nat) := [(0, 0), (0, 1), (1, 0), (1, 1)]
  let kindTables : List (List (Nat × Nat)) := [[(0, 0), (1, 1)], [(0, 1), (1, 1), (2, 0)]]
  let choices : List Relation.Edge :=
    [⟨0, 0, 0, 1⟩, ⟨0, 1, 0, 0⟩, ⟨0, 0, 1, 1⟩, ⟨0, 1, 1, 0⟩, ⟨0, 0, 1, 0⟩, ⟨0, 2, 0, 1⟩]
  let dir : Nat → Relation.Direction := fun r => if r == 0 then ⟨true, false⟩ else ⟨false, true⟩
  for maskX in masks do
    for mask in masks do
      for b in maps do
        for kb in maps do
          let base : Nat → Nat := fun r => if r == 0 then b.1 else b.2
          let kbase : Nat → Nat := fun k => if k == 0 then kb.1 else kb.2
          let full := Vocabulary.narrowerCheck [0, 1] [0, 1] (sigOf maskX) (sigOf mask) base kbase
          let part := Vocabulary.narrowerCheck [0] [1] (sigOf maskX) (sigOf mask) base kbase
          for kinds in kindTables do
            for edges in listsUpTo choices 2 do
              let image := Vocabulary.toBase base edges
              let core := Vocabulary.kindsToBase kbase kinds
              emit out "ext"
                (s!"{maskX},{mask}|{b.1},{b.2}|{kb.1},{kb.2}|{pairsCode ":" kinds}|" ++
                  join ";" (edges.map edgeCode))
                (bit full ++ bit part ++ bit (Relation.admitEdges kinds (sigOf maskX) edges) ++
                  bit (Relation.admitEdges core (sigOf mask) image) ++ "|" ++
                  join ";" (image.map edgeCode) ++ "|" ++ pairsCode ":" core ++ "|" ++
                  pairsCode ">" (Relation.influence dir image))

end Conformance

def main : IO Unit := do
  let out ← IO.getStdout
  Conformance.outcomeTables out
  Conformance.extensionTables out
  Conformance.closureTables out
  Conformance.incrementalTables out
  Conformance.citationTables out
  Conformance.keyTables out
  Conformance.custodyTables out
  Conformance.relationTables out
  Conformance.disclosureTables out
  Conformance.vocabularyTables out
  out.flush
