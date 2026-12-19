/-
Incremental examination and targeted edits.

A change to a closure or to a document is small more often than not. These
theorems say which results of an earlier examination stay true after a
change, so that a tool may carry them forward instead of computing them
again, and so that a carried result is as good as a recomputed one.

Modelled: the difference of two occurrence tables by identifier, first over
the occurrence the traversal sees and then over the complete declared entry
(with its length, key, optional members, reader and names table, and with
the current verification result); the frame of closed-graph admission (a
change outside the checked set does not change the result); the frame of a
read under replacement of a subtree at a fixed pointer; a result assembled
from carried and recomputed obligations.

Not modelled: git, files, and how a tool learns the current verification
result of an occurrence. A reader's enumeration is modelled as a function of
the declared entry. An insertion into or removal from an array is not a
replacement at the element's pointer: it is a replacement of the array.
-/
import WireRevision.Closure
import WireRevision.Extension
import WireRevision.Outcome

namespace WireRevision.Incremental

open Closure

/-- The occurrence an identifier names in a table. -/
def named (T : List Occ) (i : Nat) : Option Occ := T.find? (fun o => o.id == i)

/-- The identifier names different occurrences in the two tables: added,
removed, or different in any member. -/
def changed (base new : List Occ) (i : Nat) : Bool := decide (named base i ≠ named new i)

inductive Change where
  | unchanged
  | added
  | removed
  | modified
  deriving DecidableEq, Repr

def classify (base new : List Occ) (i : Nat) : Change :=
  match named base i, named new i with
  | none, none => .unchanged
  | none, some _ => .added
  | some _, none => .removed
  | some a, some b => if a = b then .unchanged else .modified

theorem classify_unchanged_iff (base new : List Occ) (i : Nat) :
    classify base new i = .unchanged ↔ changed base new i = false := by
  unfold classify changed
  cases hb : named base i <;> cases hn : named new i <;> simp

/-- A reference to an unchanged identifier resolves alike in both tables. -/
theorem resolve_unchanged (base new : List Occ) (r : Ref)
    (h : changed base new r.id = false) : resolve new r = resolve base r := by
  have hn : named base r.id = named new r.id := by simpa [changed] using h
  unfold named at hn
  simp only [resolve, hn]

theorem close_seen_subset (T : List Occ) (deps : Nat → List Ref) (lim : Limits) :
    ∀ (fuel : Nat) (pending : List (Ref × Nat)) (seen S : List Occ),
      close T deps lim fuel pending seen = .ok S → ∀ o ∈ seen, o ∈ S := by
  intro fuel
  induction fuel with
  | zero =>
      intro pending seen S h o ho
      cases pending with
      | nil => rw [close_nil] at h; cases h; exact ho
      | cons p rest => simp [close] at h
  | succ fuel ih =>
      intro pending seen S h o ho
      cases pending with
      | nil => rw [close_nil] at h; cases h; exact ho
      | cons p rest =>
          obtain ⟨r, depth⟩ := p
          simp only [close] at h
          cases hres : resolve T r with
          | none => simp [hres] at h
          | some t =>
              simp only [hres] at h
              cases hany : seen.any (fun s => s.id == t.id) with
              | true =>
                  simp only [hany, if_true] at h
                  exact ih rest seen S h o ho
              | false =>
                  simp only [hany, Bool.false_eq_true, if_false] at h
                  cases hver : t.verified with
                  | false => simp [hver] at h
                  | true =>
                      simp only [hver, Bool.not_true, Bool.false_eq_true, if_false] at h
                      by_cases hdepth : lim.maxDepth < depth
                      · simp [hdepth] at h
                      · simp only [hdepth, if_false] at h
                        by_cases hnodes : lim.maxNodes ≤ seen.length
                        · simp [hnodes] at h
                        · simp only [hnodes, if_false] at h
                          exact ih _ (t :: seen) S h o (List.mem_cons_of_mem _ ho)

/-- The target of the reference at the head of the queue is in the result,
under its identifier. -/
theorem close_head_member (T : List Occ) (deps : Nat → List Ref) (lim : Limits) (fuel : Nat)
    (r : Ref) (depth : Nat) (rest : List (Ref × Nat)) (seen S : List Occ) (t : Occ)
    (h : close T deps lim (fuel + 1) ((r, depth) :: rest) seen = .ok S)
    (hres : resolve T r = some t) : ∃ s ∈ S, s.id = t.id := by
  simp only [close, hres] at h
  cases hany : seen.any (fun s => s.id == t.id) with
  | true =>
      simp only [hany, if_true] at h
      simp only [List.any_eq_true, beq_iff_eq] at hany
      obtain ⟨s, hs, hid⟩ := hany
      exact ⟨s, close_seen_subset T deps lim fuel rest seen S h s hs, hid⟩
  | false =>
      simp only [hany, Bool.false_eq_true, if_false] at h
      cases hver : t.verified with
      | false => simp [hver] at h
      | true =>
          simp only [hver, Bool.not_true, Bool.false_eq_true, if_false] at h
          by_cases hdepth : lim.maxDepth < depth
          · simp [hdepth] at h
          · simp only [hdepth, if_false] at h
            by_cases hnodes : lim.maxNodes ≤ seen.length
            · simp [hnodes] at h
            · simp only [hnodes, if_false] at h
              exact ⟨t, close_seen_subset T deps lim fuel _ (t :: seen) S h t
                List.mem_cons_self, rfl⟩

/-- Frame of the traversal. If two tables resolve every reference to an
untouched identifier alike, the readers enumerate alike for untouched
identifiers, and no member of the result is touched, the traversal over the
second table returns the same result. -/
theorem close_frame (T T' : List Occ) (deps deps' : Nat → List Ref) (lim : Limits)
    (touched : Nat → Bool)
    (hres : ∀ r : Ref, touched r.id = false → resolve T' r = resolve T r)
    (hdeps : ∀ i, touched i = false → deps' i = deps i) :
    ∀ (fuel : Nat) (pending : List (Ref × Nat)) (seen S : List Occ),
      close T deps lim fuel pending seen = .ok S → (∀ o ∈ S, touched o.id = false) →
      close T' deps' lim fuel pending seen = .ok S := by
  intro fuel
  induction fuel with
  | zero =>
      intro pending seen S h _
      cases pending with
      | nil => rw [close_nil] at h ⊢; exact h
      | cons p rest => simp [close] at h
  | succ fuel ih =>
      intro pending seen S h hS
      cases pending with
      | nil => rw [close_nil] at h ⊢; exact h
      | cons p rest =>
          obtain ⟨r, depth⟩ := p
          cases hr : resolve T r with
          | none => simp [close, hr] at h
          | some t =>
              obtain ⟨s, hs, hid⟩ :=
                close_head_member T deps lim fuel r depth rest seen S t h hr
              have ht : touched t.id = false := by rw [← hid]; exact hS s hs
              have htouch : touched r.id = false := by
                rw [← (resolve_sound hr).2.1]; exact ht
              have hr' : resolve T' r = some t := by rw [hres r htouch]; exact hr
              have hexp : expand deps' t depth = expand deps t depth := by
                simp only [expand, hdeps t.id ht]
              simp only [close, hr] at h
              simp only [close, hr', hexp]
              cases hany : seen.any (fun s => s.id == t.id) with
              | true =>
                  simp only [hany, if_true] at h ⊢
                  exact ih rest seen S h hS
              | false =>
                  simp only [hany, Bool.false_eq_true, if_false] at h ⊢
                  cases hver : t.verified with
                  | false => simp [hver] at h
                  | true =>
                      simp only [hver, Bool.not_true, Bool.false_eq_true, if_false] at h ⊢
                      by_cases hdepth : lim.maxDepth < depth
                      · simp [hdepth] at h
                      · simp only [hdepth, if_false] at h ⊢
                        by_cases hnodes : lim.maxNodes ≤ seen.length
                        · simp [hnodes] at h
                        · simp only [hnodes, if_false] at h ⊢
                          exact ih _ (t :: seen) S h hS

/-- No member of an earlier checked set is changed. -/
def mayCarry (base new : List Occ) (S : List Occ) : Bool :=
  S.all fun o => !changed base new o.id

/-- Carrying a closure result is sound. If a closure was admitted with the
checked set `S`, and no member of `S` is changed in the new table, and each
reader enumerates the same references for an unchanged occurrence, then
examining the new table from the same roots under the same budgets admits it
with the same checked set. Whatever else was added, removed or modified in
the table does not matter. -/
theorem carried_closure (base new : List Occ) (deps deps' : Nat → List Ref) (lim : Limits)
    (roots : List Ref) (S : List Occ)
    (h : admit base deps lim roots = .ok S)
    (hcarry : mayCarry base new S = true)
    (hdeps : ∀ i, changed base new i = false → deps' i = deps i) :
    admit new deps' lim roots = .ok S := by
  apply close_frame base new deps deps' lim (changed base new)
    (fun r hr => resolve_unchanged base new r hr) hdeps lim.maxEdges _ [] S h
  intro o ho
  simp only [mayCarry, List.all_eq_true, Bool.not_eq_true'] at hcarry
  exact hcarry o ho

/-- The carry test refuses as soon as one member of the checked set changed:
that closure has to be examined again. -/
theorem changed_member_blocks_carry (base new : List Occ) (S : List Occ) (o : Occ)
    (ho : o ∈ S) (hc : changed base new o.id = true) : mayCarry base new S = false := by
  cases h : mayCarry base new S with
  | false => rfl
  | true =>
      simp only [mayCarry, List.all_eq_true, Bool.not_eq_true'] at h
      rw [h o ho] at hc
      exact absurd hc (by decide)

open Extension in
/-- Apply a list of targeted edits: each replaces the subtree at one pointer. -/
def applyEdits {α : Type} (d : Extension.Doc α) :
    List (Extension.Pointer × Extension.Doc α) → Extension.Doc α
  | [] => d
  | (e, s) :: rest => applyEdits (Extension.overwrite d e s) rest

/-- Frame of a read: edits that do not meet a read leave what it observes. -/
theorem edits_unaffected {α : Type} :
    ∀ (edits : List (Extension.Pointer × Extension.Doc α)) (d : Extension.Doc α)
      (r : Extension.Pointer),
      (∀ p ∈ edits, Extension.intersects r p.1 = false) →
        Extension.sub (applyEdits d edits) r = Extension.sub d r
  | [], _, _, _ => rfl
  | (e, s) :: rest, d, r, h => by
      simp only [applyEdits]
      rw [edits_unaffected rest (Extension.overwrite d e s) r
        (fun p hp => h p (List.mem_cons_of_mem _ hp))]
      exact Extension.read_unaffected d s r e (h (e, s) List.mem_cons_self)

/-- A criterion whose read pattern cannot meet any edited pointer. -/
def criterionUnaffected (pattern : List Extension.PTok) (edited : List Extension.Pointer) :
    Bool :=
  edited.all fun e => !Extension.mayIntersect pattern e

/-- A criterion that the test calls unaffected observes the same content
before and after the edits, so its earlier result may be carried. -/
theorem unaffected_criterion {α : Type} (pattern : List Extension.PTok)
    (edits : List (Extension.Pointer × Extension.Doc α)) (d : Extension.Doc α)
    (r : Extension.Pointer)
    (h : criterionUnaffected pattern (edits.map (·.1)) = true)
    (hinst : Extension.instanceOf pattern r = true) :
    Extension.sub (applyEdits d edits) r = Extension.sub d r := by
  apply edits_unaffected
  intro p hp
  simp only [criterionUnaffected, List.all_eq_true, Bool.not_eq_true'] at h
  exact Extension.mayIntersect_sound pattern r p.1 hinst
    (h p.1 (List.mem_map.mpr ⟨p, hp, rfl⟩))

/-- A declared occurrence as an examination holds it: the occurrence the
traversal sees, which includes the current verification result, and every
other member of its declaration. -/
structure Entry where
  occ : Occ
  bytes : Nat
  path : List Nat
  format : Option Nat
  mediaType : Option Nat
  /-- Reader identifier and level; `none` for an opaque occurrence. -/
  reader : Option (Nat × Nat)
  /-- Native name and the occurrence identifier it stands for. -/
  names : List (Nat × Nat)
  deriving DecidableEq, Repr

def occsOf (E : List Entry) : List Occ := E.map (·.occ)

def namedEntry (E : List Entry) (i : Nat) : Option Entry := E.find? (fun e => e.occ.id == i)

/-- The identifier names different entries: any member of the declaration
differs, or the verification result does. -/
def changedEntry (base new : List Entry) (i : Nat) : Bool :=
  decide (namedEntry base i ≠ namedEntry new i)

/-- What a reader enumerates for an occurrence is a function of its entry. -/
def depsOf (enumerate : Entry → List Ref) (E : List Entry) : Nat → List Ref :=
  fun i => match namedEntry E i with
    | some e => enumerate e
    | none => []

theorem named_of_entries (E : List Entry) (i : Nat) :
    named (occsOf E) i = (namedEntry E i).map (·.occ) := by
  simp [named, occsOf, namedEntry, List.find?_map, Function.comp_def]

theorem changedEntry_projects (base new : List Entry) (i : Nat)
    (h : changedEntry base new i = false) : changed (occsOf base) (occsOf new) i = false := by
  have hn : namedEntry base i = namedEntry new i := by simpa [changedEntry] using h
  simp [changed, named_of_entries, hn]

theorem depsOf_unchanged (enumerate : Entry → List Ref) (base new : List Entry) (i : Nat)
    (h : changedEntry base new i = false) : depsOf enumerate new i = depsOf enumerate base i := by
  have hn : namedEntry base i = namedEntry new i := by simpa [changedEntry] using h
  simp [depsOf, hn]

/-- An occurrence whose bytes verified earlier and do not verify now is
changed, even when its declaration is the same. -/
theorem lost_verification_is_a_change (base new : List Entry) (i : Nat) (e e' : Entry)
    (hb : namedEntry base i = some e) (hn : namedEntry new i = some e')
    (hv : e.occ.verified ≠ e'.occ.verified) : changedEntry base new i = true := by
  simp only [changedEntry, hb, hn, decide_eq_true_eq]
  intro h
  exact hv (by cases h; rfl)

/-- A change of the names table alone is a change. -/
theorem renamed_dependency_is_a_change (base new : List Entry) (i : Nat) (e e' : Entry)
    (hb : namedEntry base i = some e) (hn : namedEntry new i = some e')
    (hnames : e.names ≠ e'.names) : changedEntry base new i = true := by
  simp only [changedEntry, hb, hn, decide_eq_true_eq]
  intro h
  exact hnames (by cases h; rfl)

def mayCarryEntries (base new : List Entry) (S : List Occ) : Bool :=
  S.all fun o => !changedEntry base new o.id

/-- Carrying over complete declarations. If the earlier examination admitted
the closure with checked set `S`, and for every member of `S` the declared
entry and its verification result are the same now, then examining the new
table admits it with the same checked set. No premise about the readers is
left: what a reader enumerates is a function of the entry, and the entry is
unchanged. -/
theorem carried_closure_declared (enumerate : Entry → List Ref) (base new : List Entry)
    (lim : Limits) (roots : List Ref) (S : List Occ)
    (h : admit (occsOf base) (depsOf enumerate base) lim roots = .ok S)
    (hcarry : mayCarryEntries base new S = true) :
    admit (occsOf new) (depsOf enumerate new) lim roots = .ok S := by
  refine close_frame (occsOf base) (occsOf new) (depsOf enumerate base) (depsOf enumerate new)
    lim (changedEntry base new)
    (fun r hr => resolve_unchanged _ _ r (changedEntry_projects base new r.id hr))
    (fun i hi => depsOf_unchanged enumerate base new i hi) lim.maxEdges _ [] S h ?_
  intro o ho
  simp only [mayCarryEntries, List.all_eq_true, Bool.not_eq_true'] at hcarry
  exact hcarry o ho

/-- The aggregation identity: a result assembled from two lists is satisfied
and covered exactly when both lists are. It says nothing about whether the
two lists are the obligations of the examination; `assembled_equals_full`
adds that. -/
theorem assembled_result (carried recomputed : List Outcome.Obligation) :
    Outcome.satisfied (carried ++ recomputed) =
        (Outcome.satisfied carried && Outcome.satisfied recomputed) ∧
      Outcome.covered (carried ++ recomputed) =
        (Outcome.covered carried && Outcome.covered recomputed) :=
  ⟨Outcome.satisfied_append _ _, Outcome.covered_append _ _⟩

/-- When the carried and the recomputed obligations together are exactly the
obligations of the full examination, in any order, the assembled result is
the full result. -/
theorem assembled_equals_full (carried recomputed full : List Outcome.Obligation)
    (h : (carried ++ recomputed).Perm full) :
    Outcome.satisfied full = (Outcome.satisfied carried && Outcome.satisfied recomputed) ∧
      Outcome.covered full = (Outcome.covered carried && Outcome.covered recomputed) := by
  constructor
  · rw [← Outcome.satisfied_append]
    exact (h.all_eq).symm
  · rw [← Outcome.covered_append]
    exact (h.all_eq).symm

end WireRevision.Incremental
