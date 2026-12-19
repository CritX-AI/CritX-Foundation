/-
Stored keys and integer spelling.

Modelled: a key as a byte list; the key grammar (non-empty segments of
`A-Z a-z 0-9 . _ -` separated by one `/`, never `.` or `..`); the conflict
rule (after ASCII case folding, two keys are equal or one names a directory
that contains the other); the decimal spelling of sizes, counts and offsets
(`0`, or a non-zero digit followed by digits, at most a stated maximum).

Not modelled: a file system, Unicode, and any platform rule beyond ASCII
case folding. That each value has one canonical spelling is checked for
short texts by the kernel proofs, not proved here.
-/
namespace WireRevision.Keys

abbrev Key := List Nat

/-- Split on `/` (47). Always at least one segment; empty segments are kept
so that the grammar can refuse them. -/
def segments : Key → List (List Nat)
  | [] => [[]]
  | b :: rest =>
      if b == 47 then [] :: segments rest
      else
        match segments rest with
        | [] => [[b]]
        | s :: ss => (b :: s) :: ss

def foldByte (b : Nat) : Nat := if 65 ≤ b ∧ b ≤ 90 then b + 32 else b

def foldKey (k : Key) : Key := k.map foldByte

def segmentByte (b : Nat) : Bool :=
  (48 ≤ b && b ≤ 57) || (65 ≤ b && b ≤ 90) || (97 ≤ b && b ≤ 122) ||
    b == 45 || b == 46 || b == 95

def validSegment (maxSegment : Nat) (s : List Nat) : Bool :=
  !s.isEmpty && s.length ≤ maxSegment && s.all segmentByte && s != [46] && s != [46, 46]

def validKey (maxKey maxSegment : Nat) (k : Key) : Bool :=
  !k.isEmpty && k.length ≤ maxKey && (segments k).all (validSegment maxSegment)

/-- After ASCII case folding the keys are equal, or one is a directory that
contains the other. -/
def conflicts (a b : Key) : Bool :=
  (segments (foldKey a)).isPrefixOf (segments (foldKey b)) ||
    (segments (foldKey b)).isPrefixOf (segments (foldKey a))

def pairwiseClear : List Key → Bool
  | [] => true
  | k :: rest => (rest.all fun other => !conflicts k other) && pairwiseClear rest

/-- Admission of the key set of a closure. The manifest's own key is a
member of the set. -/
def admitKeys (maxKey maxSegment : Nat) (keys : List Key) : Bool :=
  keys.all (validKey maxKey maxSegment) && pairwiseClear keys

theorem conflicts_comm (a b : Key) : conflicts a b = conflicts b a := by
  simp [conflicts, Bool.or_comm]

theorem conflicts_self (a : Key) : conflicts a a = true := by
  simp [conflicts]

theorem pairwiseClear_pairwise :
    ∀ (keys : List Key), pairwiseClear keys = true →
      keys.Pairwise fun a b => conflicts a b = false
  | [], _ => List.Pairwise.nil
  | k :: rest, h => by
      simp only [pairwiseClear, Bool.and_eq_true, List.all_eq_true, Bool.not_eq_true'] at h
      exact List.Pairwise.cons h.1 (pairwiseClear_pairwise rest h.2)

/-- No two admitted keys conflict, whatever their order in the manifest. -/
theorem admitKeys_clear (maxKey maxSegment : Nat) (keys : List Key)
    (h : admitKeys maxKey maxSegment keys = true) :
    keys.Pairwise fun a b => conflicts a b = false := by
  simp only [admitKeys, Bool.and_eq_true] at h
  exact pairwiseClear_pairwise keys h.2

/-- A conflicting pair anywhere in the set refuses it. -/
theorem conflict_refuses (maxKey maxSegment : Nat) (before middle after : List Key)
    (a b : Key) (hc : conflicts a b = true) :
    admitKeys maxKey maxSegment (before ++ a :: middle ++ b :: after) = false := by
  cases h : admitKeys maxKey maxSegment (before ++ a :: middle ++ b :: after) with
  | false => rfl
  | true =>
      have hp := admitKeys_clear _ _ _ h
      rw [List.append_assoc] at hp
      have hsub := (List.pairwise_append.mp hp).2.1
      have hab := (List.pairwise_cons.mp hsub).1 b (by simp)
      rw [hc] at hab
      exact absurd hab (by decide)

/-- `report`, `report.json`, `report/units.json`: the first is both a file
and a directory. A check that compares only neighbours in byte order misses
it; this rule does not. -/
example : admitKeys 1024 128 [[114, 101, 112, 111, 114, 116], [114, 101, 112, 111, 114, 116, 46, 106, 115, 111, 110], [114, 101, 112, 111, 114, 116, 47, 117, 110, 105, 116, 115, 46, 106, 115, 111, 110]] = false := by decide

example : conflicts [114, 101, 112, 111, 114, 116] [114, 101, 112, 111, 114, 116, 47, 117, 110, 105, 116, 115, 46, 106, 115, 111, 110] = true := by decide
example : conflicts [114, 101, 112, 111, 114, 116] [114, 101, 112, 111, 114, 116, 46, 106, 115, 111, 110] = false := by decide
/-- `Plan.json` and `plan.json` are one file on a case-insensitive volume. -/
example : conflicts [80, 108, 97, 110, 46, 106, 115, 111, 110] [112, 108, 97, 110, 46, 106, 115, 111, 110] = true := by decide
/-- Traversal, an empty segment and a leading slash are outside the grammar. -/
example : validKey 1024 128 [97, 47, 46, 46, 47, 98] = false := by decide
example : validKey 1024 128 [97, 47, 47, 98] = false := by decide
example : validKey 1024 128 [47, 97] = false := by decide
example : validKey 1024 128 [114, 101, 112, 111, 114, 116, 47, 117, 110, 105, 116, 115, 46, 106, 115, 111, 110] = true := by decide

def isDigit (b : Nat) : Bool := 48 ≤ b && b ≤ 57

def digitsValue (text : List Nat) : Nat := text.foldl (fun acc b => acc * 10 + (b - 48)) 0

/-- `0`, or a non-zero digit followed by digits. -/
def canonicalDecimal (text : List Nat) : Bool :=
  !text.isEmpty && text.all isDigit && (text.length == 1 || text.head? != some 48)

def parseDecimal (maximum : Nat) (text : List Nat) : Option Nat :=
  if canonicalDecimal text && digitsValue text ≤ maximum then some (digitsValue text) else none

theorem parseDecimal_some (maximum : Nat) (text : List Nat) (v : Nat)
    (h : parseDecimal maximum text = some v) :
    canonicalDecimal text = true ∧ v = digitsValue text ∧ v ≤ maximum := by
  unfold parseDecimal at h
  split at h
  · rename_i hc
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
    simp only [Option.some.injEq] at h
    exact ⟨hc.1, h.symm, h ▸ hc.2⟩
  · cases h

/-- `7` is a size; `7.0`, `1e0`, `07`, the empty text and a value above the
maximum are not. -/
example : parseDecimal 18446744073709551615 [55] = some 7 := by decide
example : parseDecimal 18446744073709551615 [55, 46, 48] = none := by decide
example : parseDecimal 18446744073709551615 [49, 101, 48] = none := by decide
example : parseDecimal 18446744073709551615 [48, 55] = none := by decide
example : parseDecimal 18446744073709551615 [] = none := by decide
example : parseDecimal 18446744073709551615 [49, 56, 52, 52, 54, 55, 52, 52, 48, 55, 51, 55, 48, 57, 53, 53, 49, 54, 49, 55] = none := by decide
example : parseDecimal 18446744073709551615 [49, 56, 52, 52, 54, 55, 52, 52, 48, 55, 51, 55, 48, 57, 53, 53, 49, 54, 49, 53] = some 18446744073709551615 := by decide

end WireRevision.Keys
