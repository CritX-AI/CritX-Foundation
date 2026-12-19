/-
Disclosure classes and the public projection.

A packet is made for its owner and for those the owner shows it to. Some of
it may be shown to anyone, some may not, and some is internal: neither its
bytes nor its digest may be shown. Each occurrence, and each declared region of
a structured occurrence, has a class.
The public projection keeps what is public and replaces everything else by a
commitment. These theorems say that the projection holds nothing of what was
withheld, that what it still shows is exactly what the original shows there,
and that an examination of the projection never passes on something it could
not see.

Modelled: a document as content at every pointer; the projection that
replaces every withheld region by what its commitment determines; a
criterion with its reads; the classes of an occurrence and what the public
manifest states for each; a commitment with its opening; the traversal of a
public packet, which does not look inside a withheld occurrence.

Not modelled: the hash behind a commitment (binding is a hypothesis where it
is used, hiding is an assumption of use), which occurrences are internal
(the class is the producer's statement), and text inside a public region.
-/
import WireRevision.Extension
import WireRevision.Closure
import WireRevision.Incremental

namespace WireRevision.Disclosure

open Extension

/-- The public projection of a document. Inside a withheld region the content
is what the commitment of that region determines, and nothing else. -/
def project {α : Type} (regions : List Pointer) (commit : Pointer → Doc α) (d : Doc α) :
    Doc α :=
  fun p =>
    match regions.find? (fun e => e.isPrefixOf p) with
    | some e => commit e (p.drop e.length)
    | none => d p

/-- Outside the withheld regions the projection is the original. -/
theorem project_outside {α : Type} (regions : List Pointer) (commit : Pointer → Doc α)
    (d : Doc α) : AgreeOutside regions d (project regions commit d) := by
  intro p hp
  have hnone : regions.find? (fun e => e.isPrefixOf p) = none := by
    apply List.find?_eq_none.mpr
    intro e he
    simp [hp e he]
  simp [project, hnone]

/-- The projection holds nothing of what was withheld. Two originals that
differ only inside the withheld regions have the same projection: with the
commitments given, the projection is a function of the public content alone. -/
theorem project_hides {α : Type} (regions : List Pointer) (commit : Pointer → Doc α)
    (d d' : Doc α) (h : AgreeOutside regions d d') :
    project regions commit d = project regions commit d' := by
  funext p
  simp only [project]
  cases hf : regions.find? (fun e => e.isPrefixOf p) with
  | some e => rfl
  | none =>
      apply h
      intro e he
      cases hp : e.isPrefixOf p with
      | false => rfl
      | true => exact absurd hp (List.find?_eq_none.mp hf e he)

/-- Projecting a projection changes nothing. -/
theorem project_idempotent {α : Type} (regions : List Pointer) (commit : Pointer → Doc α)
    (d : Doc α) :
    project regions commit (project regions commit d) = project regions commit d := by
  funext p
  simp only [project]
  cases hf : regions.find? (fun e => e.isPrefixOf p) with
  | some e => rfl
  | none => rfl

/-- A read that meets no withheld region observes in the projection exactly
what it observes in the original. -/
theorem public_read_same {α : Type} (regions : List Pointer) (commit : Pointer → Doc α)
    (d : Doc α) (r : Pointer) (h : ∀ e ∈ regions, intersects r e = false) :
    sub (project regions commit d) r = sub d r := by
  funext q
  simp only [sub]
  refine ((project_outside regions commit d) (r ++ q) ?_).symm
  intro e he
  cases hp : e.isPrefixOf (r ++ q) with
  | false => rfl
  | true =>
      have := below_meets (List.isPrefixOf_iff_prefix.mp hp)
      rw [h e he] at this
      exact absurd this (by decide)

/-- A criterion admitted against the withheld regions reads the same in the
projection and in the original, so it has the same result on both: that
result can be reproduced by anyone who holds the public packet. -/
theorem admitted_criterion_public {α : Type} (reads : List ReadSpec) (regions : List Pointer)
    (commit : Pointer → Doc α) (d : Doc α) (hadm : admitPolicy reads regions = true) :
    ∀ spec ∈ reads, ∀ r, spec.selects r → sub (project regions commit d) r = sub d r := by
  intro spec hs r hr
  exact (admitted_policy_noninterference reads regions d (project regions commit d) hadm
    (project_outside regions commit d) spec hs r hr).symm

theorem disjoint_meet_eq :
    ∀ (regions : List Pointer), disjointRegions regions = true → ∀ a ∈ regions, ∀ b ∈ regions,
      intersects a b = true → a = b
  | [], _, a, ha, _, _, _ => by simp at ha
  | e :: rest, h, a, ha, b, hb, hm => by
      simp only [disjointRegions, Bool.and_eq_true, List.all_eq_true, Bool.not_eq_true'] at h
      cases List.mem_cons.mp ha with
      | inl hae =>
          cases List.mem_cons.mp hb with
          | inl hbe => rw [hae, hbe]
          | inr hbr =>
              subst hae
              rw [h.1 b hbr] at hm
              cases hm
      | inr har =>
          cases List.mem_cons.mp hb with
          | inl hbe =>
              subst hbe
              rw [intersects_comm, h.1 a har] at hm
              cases hm
          | inr hbr => exact disjoint_meet_eq rest h.2 a har b hbr hm

/-- A read at a withheld region observes the commitment and nothing of the
original. -/
theorem withheld_shows_commitment {α : Type} (regions : List Pointer)
    (commit : Pointer → Doc α) (d : Doc α) (e : Pointer) (he : e ∈ regions)
    (hdis : disjointRegions regions = true) : sub (project regions commit d) e = commit e := by
  funext q
  simp only [sub, project]
  cases hf : regions.find? (fun x => x.isPrefixOf (e ++ q)) with
  | none =>
      have := List.find?_eq_none.mp hf e he
      simp at this
  | some e' =>
      have hmem := List.mem_of_find?_eq_some hf
      have hpre : e'.isPrefixOf (e ++ q) = true := by simpa using List.find?_some hf
      have hmeet := below_meets (List.isPrefixOf_iff_prefix.mp hpre)
      have heq := disjoint_meet_eq regions hdis e he e' hmem hmeet
      subst heq
      simp

/-- The outcome a criterion has on the public projection. It is evaluated
only when no read of it can meet a withheld region. -/
def publicOutcome (reads : List ReadSpec) (regions : List Pointer)
    (evaluated : Outcome.CheckOutcome) : Outcome.CheckOutcome :=
  if admitPolicy reads regions then evaluated else .unknown

/-- A criterion that could read withheld content never passes on the
projection: a blanked field is not a satisfied one. -/
theorem withheld_read_never_passes (reads : List ReadSpec) (regions : List Pointer)
    (evaluated : Outcome.CheckOutcome) (h : admitPolicy reads regions = false) :
    publicOutcome reads regions evaluated ≠ .pass := by
  simp [publicOutcome, h]

theorem clear_read_keeps_outcome (reads : List ReadSpec) (regions : List Pointer)
    (evaluated : Outcome.CheckOutcome) (h : admitPolicy reads regions = true) :
    publicOutcome reads regions evaluated = evaluated := by
  simp [publicOutcome, h]

/-- The disclosure class of an occurrence. -/
inductive Class where
  /-- Its bytes are in the public packet. -/
  | pub
  /-- Its bytes are withheld; its digest may be shown. -/
  | restricted
  /-- Its bytes and its digest are withheld. -/
  | internal
  deriving DecidableEq, Repr

structure Entry where
  id : Nat
  digest : Nat
  cls : Class
  deriving DecidableEq, Repr

/-- What the public manifest states for an occurrence. -/
structure PublicEntry where
  id : Nat
  present : Bool
  digest : Option Nat
  commitment : Option Nat
  deriving DecidableEq, Repr

/-- The public entry of an occurrence. `commit` gives the commitment of an
occurrence by its identifier. -/
def publish (commit : Nat → Nat) (e : Entry) : PublicEntry :=
  match e.cls with
  | .pub => { id := e.id, present := true, digest := some e.digest, commitment := none }
  | .restricted => { id := e.id, present := false, digest := some e.digest, commitment := none }
  | .internal =>
      { id := e.id, present := false, digest := none, commitment := some (commit e.id) }

/-- Bytes are in the public packet exactly for a public occurrence. -/
theorem present_iff_public (commit : Nat → Nat) (e : Entry) :
    (publish commit e).present = true ↔ e.cls = .pub := by
  cases h : e.cls <;> simp [publish, h]

/-- The public manifest states no digest of an internal occurrence. -/
theorem internal_has_no_digest (commit : Nat → Nat) (e : Entry) (h : e.cls = .internal) :
    (publish commit e).digest = none := by
  simp [publish, h]

/-- The public entry of an internal occurrence does not depend on its bytes:
two occurrences under one identifier have the same public entry. -/
theorem internal_hides_digest (commit : Nat → Nat) (e e' : Entry) (hid : e.id = e'.id)
    (h : e.cls = .internal) (h' : e'.cls = .internal) : publish commit e = publish commit e' := by
  simp [publish, h, h', hid]

/-- A withheld occurrence always carries a digest or a commitment: nothing
is dropped without a trace. -/
theorem withheld_is_accounted (commit : Nat → Nat) (e : Entry) :
    (publish commit e).digest.isSome = true ∨ (publish commit e).commitment.isSome = true := by
  cases h : e.cls <;> simp [publish, h]

/-- An opening matches a commitment. -/
def opens (H : Nat → Nat → Nat) (commitment salt digest : Nat) : Bool :=
  H salt digest == commitment

/-- Two openings of one commitment name the same digest, provided the
commitment function does not collide on them. -/
theorem opening_identifies (H : Nat → Nat → Nat) (c s d s' d' : Nat)
    (hbind : H s d = H s' d' → d = d') (h1 : opens H c s d = true)
    (h2 : opens H c s' d' = true) : d = d' := by
  simp only [opens, beq_iff_eq] at h1 h2
  exact hbind (h1.trans h2.symm)

open Closure in
/-- In the examination of a public packet a withheld occurrence is not
looked into: its references are not enumerated. -/
def publicDeps (withheld : Nat → Bool) (deps : Nat → List Ref) : Nat → List Ref :=
  fun i => if withheld i then [] else deps i

open Closure in
/-- Whatever the public examination reaches, the private one reaches. -/
theorem public_reach_subset (T : List Occ) (deps : Nat → List Ref) (roots : List Ref)
    (withheld : Nat → Bool) (o : Occ) (h : Reach T (publicDeps withheld deps) roots o) :
    Reach T deps roots o := by
  induction h with
  | root hr hres => exact Reach.root hr hres
  | step _ hi hdep hres ih =>
      refine Reach.step ih hi ?_ hres
      simp only [publicDeps] at hdep
      split at hdep
      · simp at hdep
      · exact hdep

open Closure in
/-- A public closure that reaches no withheld occurrence is the private
closure: the same roots under the same budgets give the same checked set
when everything is supplied. -/
theorem clear_public_closure_is_private (T : List Occ) (deps : Nat → List Ref) (lim : Limits)
    (roots : List Ref) (withheld : Nat → Bool) (S : List Occ)
    (h : admit T (publicDeps withheld deps) lim roots = .ok S)
    (hclear : ∀ o ∈ S, withheld o.id = false) : admit T deps lim roots = .ok S := by
  apply Incremental.close_frame T T (publicDeps withheld deps) deps lim withheld
    (fun _ _ => rfl) (fun i hi => by simp [publicDeps, hi]) lim.maxEdges _ [] S h hclear

open Closure in
/-- And the other way: a private closure without a withheld member is
examined publicly with the same result. -/
theorem clear_private_closure_is_public (T : List Occ) (deps : Nat → List Ref) (lim : Limits)
    (roots : List Ref) (withheld : Nat → Bool) (S : List Occ)
    (h : admit T deps lim roots = .ok S)
    (hclear : ∀ o ∈ S, withheld o.id = false) :
    admit T (publicDeps withheld deps) lim roots = .ok S := by
  apply Incremental.close_frame T T deps (publicDeps withheld deps) lim withheld
    (fun _ _ => rfl) (fun i hi => by simp [publicDeps, hi]) lim.maxEdges _ [] S h hclear

open Closure in
/-- The closure obligation of a public packet: it passes only when the
checked set holds no withheld occurrence. -/
def publicClosureOutcome (withheld : Nat → Bool) :
    Except Refusal (List Occ) → Option Outcome.CheckOutcome
  | .ok S => if S.any (fun o => withheld o.id) then some .unknown else some .pass
  | .error r => if r.preventsExamination then none else some .fail

open Closure in
/-- A closure obligation that passes on the public packet passes on the
private one, with the same checked set. A reader of the public packet who
sees `pass` knows what the owner's examination shows for that root. -/
theorem public_pass_is_private_pass (T : List Occ) (deps : Nat → List Ref) (lim : Limits)
    (roots : List Ref) (withheld : Nat → Bool)
    (h : publicClosureOutcome withheld (admit T (publicDeps withheld deps) lim roots) =
      some .pass) :
    ∃ S, admit T (publicDeps withheld deps) lim roots = .ok S ∧ admit T deps lim roots = .ok S := by
  cases hadm : admit T (publicDeps withheld deps) lim roots with
  | error r =>
      rw [hadm] at h
      simp only [publicClosureOutcome] at h
      split at h <;> simp at h
  | ok S =>
      rw [hadm] at h
      simp only [publicClosureOutcome] at h
      by_cases hany : S.any (fun o => withheld o.id) = true
      · simp [hany] at h
      · refine ⟨S, rfl, clear_public_closure_is_private T deps lim roots withheld S hadm ?_⟩
        intro o ho
        cases hw : withheld o.id with
        | false => rfl
        | true => exact absurd (List.any_eq_true.mpr ⟨o, ho, hw⟩) hany

open Closure in
/-- A closure that reaches a withheld occurrence does not pass publicly. -/
theorem withheld_member_not_pass (withheld : Nat → Bool) (S : List Occ) (o : Occ) (ho : o ∈ S)
    (hw : withheld o.id = true) : publicClosureOutcome withheld (.ok S) = some .unknown := by
  have : S.any (fun o => withheld o.id) = true := List.any_eq_true.mpr ⟨o, ho, hw⟩
  simp [publicClosureOutcome, this]

end WireRevision.Disclosure
