/-
Tailoring without widening.

A packet has a closed vocabulary of kinds and relations. A profile lets a
user add names of their own, each as a specialization of one name of the
core, and lets every shape carry annotations in `extensions` members. A
JSON occurrence can also name elements inside itself, so that a change is
located more finely than a file. These theorems say that none of this can
widen what the core admits, change how far a change reaches, or let one
part of a document speak for another.

Modelled: a table of relations in an extended vocabulary and its image in
the core; a signature for the extended names that is narrower than the
core's; annotations as regions that no rule reads; elements as pairwise
disjoint regions of a document, and its frame, the document with every
element blanked.

Not modelled: the profile's own shape, declarative readers (their reads are
the patterns of `Extension`), and what an annotation means to whoever wrote
it.
-/
import WireRevision.Relation
import WireRevision.Extension
import WireRevision.Disclosure

open WireRevision.Relation WireRevision.Extension

namespace WireRevision.Vocabulary

/-- The table with every relation replaced by the core relation it specializes. -/
def toBase (base : Nat → Nat) (E : List Edge) : List Edge :=
  E.map fun e => { e with rel := base e.rel }

/-- The kinds with every kind replaced by the core kind it specializes. -/
def kindsToBase (kbase : Nat → Nat) (K : List (Nat × Nat)) : List (Nat × Nat) :=
  K.map fun p => (p.1, kbase p.2)

theorem kindOf_toBase (kbase : Nat → Nat) (K : List (Nat × Nat)) (i : Nat) :
    kindOf (kindsToBase kbase K) i = (kindOf K i).map kbase := by
  simp [kindOf, kindsToBase, List.find?_map, Function.comp_def, Option.map_map]

/-- The extended signature is narrower than the core's: whatever it permits
between two kinds, the core permits for the base relation between their
base kinds. -/
def Narrower (sigX sig : Nat → Nat → Nat → Bool) (base kbase : Nat → Nat) : Prop :=
  ∀ r a b, sigX r a b = true → sig (base r) (kbase a) (kbase b) = true

/-- The same, checked over the names a profile lists. -/
def narrowerCheck (rels kinds : List Nat) (sigX sig : Nat → Nat → Nat → Bool)
    (base kbase : Nat → Nat) : Bool :=
  rels.all fun r => kinds.all fun a => kinds.all fun b =>
    !sigX r a b || sig (base r) (kbase a) (kbase b)

theorem narrowerCheck_sound (rels kinds : List Nat) (sigX sig : Nat → Nat → Nat → Bool)
    (base kbase : Nat → Nat) (h : narrowerCheck rels kinds sigX sig base kbase = true)
    (r a b : Nat) (hr : r ∈ rels) (ha : a ∈ kinds) (hb : b ∈ kinds)
    (hx : sigX r a b = true) : sig (base r) (kbase a) (kbase b) = true := by
  have := List.all_eq_true.mp (List.all_eq_true.mp (List.all_eq_true.mp h r hr) a ha) b hb
  simpa [hx] using this

/-- A profile whose extended signature permits what the core does not is
refused by the check. -/
theorem widening_is_refused (rels kinds : List Nat) (sigX sig : Nat → Nat → Nat → Bool)
    (base kbase : Nat → Nat) (r a b : Nat) (hr : r ∈ rels) (ha : a ∈ kinds) (hb : b ∈ kinds)
    (hx : sigX r a b = true) (hcore : sig (base r) (kbase a) (kbase b) = false) :
    narrowerCheck rels kinds sigX sig base kbase = false := by
  cases h : narrowerCheck rels kinds sigX sig base kbase with
  | false => rfl
  | true =>
      have := narrowerCheck_sound rels kinds sigX sig base kbase h r a b hr ha hb hx
      rw [hcore] at this; cases this

/-- An extension never widens. A table admitted in an extended vocabulary
whose signature is narrower than the core's is admitted by the core once
every name is replaced by its base. The kernels examine that image, so
every rule proved for the core holds of a tailored packet. -/
theorem extension_admits_only_what_the_core_admits (K : List (Nat × Nat))
    (sigX sig : Nat → Nat → Nat → Bool) (base kbase : Nat → Nat) (E : List Edge)
    (hn : Narrower sigX sig base kbase) (h : admitEdges K sigX E = true) :
    admitEdges (kindsToBase kbase K) sig (toBase base E) = true := by
  simp only [admitEdges, toBase, List.all_map, List.all_eq_true, Function.comp_def]
  intro e he
  obtain ⟨c, a, b, hc, ha, hb, hs⟩ := admitted_edge_typed K sigX E h e he
  simp only [admitEdge, kindOf_toBase, hc, ha, hb, Option.map_some]
  exact hn _ _ _ hs

/-- An extended relation travels as its base does: the influence of the
image is the influence of the table under the base's direction. -/
theorem influence_toBase (dir : Nat → Direction) (base : Nat → Nat) (E : List Edge) :
    influence dir (toBase base E) = influence (fun r => dir (base r)) E := by
  simp only [influence, toBase, List.flatMap_map]
  rfl

/-- So the reach of a change in a tailored packet is the reach in its image. -/
theorem extension_has_the_core_impact (dir : Nat → Direction) (base : Nat → Nat)
    (E : List Edge) (fuel : Nat) (changed : List Nat) :
    impact (influence dir (toBase base E)) fuel changed =
      impact (influence (fun r => dir (base r)) E) fuel changed := by
  rw [influence_toBase]

/-- Annotations are not read. Two documents that differ only inside their
`extensions` members have the same core view, which is all a rule reads. -/
theorem extensions_are_not_read {α : Type} (extensions : List Pointer) (blank : α)
    (d d' : Doc α) (h : AgreeOutside extensions d d') :
    coreView extensions blank d = coreView extensions blank d' :=
  coreView_invariant extensions blank d d' h

/-- The frame of a document with elements: the document with every element
blanked. It is what remains for a reviewer once each element is read on its
own. -/
def frame {α : Type} (elements : List Pointer) (blank : α) (d : Doc α) : Doc α :=
  coreView elements blank d

/-- A change inside one element leaves the frame as it was. -/
theorem element_change_keeps_the_frame {α : Type} (elements : List Pointer) (blank : α)
    (d s : Doc α) (e : Pointer) (he : e ∈ elements) :
    frame elements blank (overwrite d e s) = frame elements blank d :=
  (coreView_invariant elements blank d (overwrite d e s)
    (agreeOutside_overwrite elements d s e he)).symm

/-- A change inside one element leaves every other element as it was, when
the elements are pairwise disjoint. -/
theorem element_change_keeps_the_others {α : Type} (elements : List Pointer) (d s : Doc α)
    (e f : Pointer) (he : e ∈ elements) (hf : f ∈ elements) (hne : f ≠ e)
    (hdis : disjointRegions elements = true) : sub (overwrite d e s) f = sub d f := by
  apply read_unaffected
  cases hm : intersects f e with
  | false => rfl
  | true => exact absurd (Disclosure.disjoint_meet_eq elements hdis f hf e he hm) hne

/-- A change of the frame, outside every element, leaves each element as it was. -/
theorem frame_change_keeps_the_elements {α : Type} (elements : List Pointer) (d s : Doc α)
    (p f : Pointer) (hf : f ∈ elements) (hclear : intersects f p = false) :
    sub (overwrite d p s) f = sub d f := by
  have _ := hf
  exact read_unaffected d s f p hclear

end WireRevision.Vocabulary
