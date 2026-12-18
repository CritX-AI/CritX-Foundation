/-
Bindings, view citations and availability.

Modelled: a binding with every member of the wire shape (identity, role,
length, digest and the optional format, media type and profile, where an
undeclared member differs from a declared one); a generated record as format,
length and digest; a citation as the record, a non-empty list of inputs (one manifest binding
when a closure exists, otherwise every input of the operation in its
declared order), the effective parameters and the reader; the rule that a
citation attaches to a result only when all of them agree; the three
availability states.

Not modelled: `selection` and `coverage` (owned by each operation), and
whether the cited bytes exist. The theorems here follow directly from the
shape of the comparison. Their use is as the fixed specification that the
executable comparator is checked against.
-/
namespace WireRevision.Citation

structure ContractBinding where
  id : Nat
  bytes : Nat
  sha256 : Nat
  deriving DecidableEq, Repr

/-- One occurrence, with every member the wire shape has. An optional member
is `none` when it is not declared. -/
structure Binding where
  id : Nat
  role : Nat
  bytes : Nat
  sha256 : Nat
  format : Option Nat := none
  mediaType : Option Nat := none
  profile : Option ContractBinding := none
  deriving DecidableEq, Repr

/-- A generated record that is not an occurrence of a closure. -/
structure RecordBinding where
  format : Nat
  bytes : Nat
  sha256 : Nat
  deriving DecidableEq, Repr

structure ReaderSelection where
  catalog : ContractBinding
  reader : Nat
  level : Nat
  deriving DecidableEq, Repr

structure Citation where
  record : RecordBinding
  inputs : List Binding
  parameters : RecordBinding
  reader : ReaderSelection
  deriving DecidableEq, Repr

/-- The identity of one produced result. -/
structure ResultIdentity where
  record : RecordBinding
  inputs : List Binding
  parameters : RecordBinding
  reader : ReaderSelection
  deriving DecidableEq, Repr

def cites (c : Citation) (r : ResultIdentity) : Bool :=
  !c.inputs.isEmpty && c.record == r.record && c.inputs == r.inputs &&
    c.parameters == r.parameters && c.reader == r.reader

theorem cites_iff (c : Citation) (r : ResultIdentity) :
    cites c r = true ↔
      c.inputs ≠ [] ∧ c.record = r.record ∧ c.inputs = r.inputs ∧
        c.parameters = r.parameters ∧ c.reader = r.reader := by
  simp [cites, and_assoc]

/-- A citation without an input attaches to nothing. -/
theorem empty_citation_cites_nothing (c : Citation) (r : ResultIdentity)
    (h : c.inputs = []) : cites c r = false := by
  simp [cites, h]

/-- A citation of one closure cannot be attached to a result over another:
a derivative's result does not transfer to the original, nor back. -/
theorem no_transfer (c : Citation) (original derivative : ResultIdentity)
    (hdiff : original.inputs ≠ derivative.inputs) (h : cites c original = true) :
    cites c derivative = false := by
  cases hc : cites c derivative with
  | false => rfl
  | true =>
      have h1 := ((cites_iff c original).mp h).2.2.1
      have h2 := ((cites_iff c derivative).mp hc).2.2.1
      exact absurd (h1.symm.trans h2) hdiff

/-- Equal digests do not make two occurrences one binding. -/
theorem equal_digest_distinct_occurrence (a b : Binding) (_hsha : a.sha256 = b.sha256)
    (hid : a.id ≠ b.id) : a ≠ b :=
  fun h => hid (congrArg Binding.id h)

theorem equal_digest_distinct_role (a b : Binding) (_hsha : a.sha256 = b.sha256)
    (hrole : a.role ≠ b.role) : a ≠ b :=
  fun h => hrole (congrArg Binding.role h)

/-- An optional member that one binding declares and the other does not
makes them different bindings: absent is not equal to present. -/
theorem absent_member_differs (a b : Binding) (ha : a.mediaType = none)
    (hb : b.mediaType ≠ none) : a ≠ b :=
  fun h => hb (h ▸ ha)

theorem declared_format_differs (a b : Binding) (h : a.format ≠ b.format) : a ≠ b :=
  fun e => h (congrArg Binding.format e)

theorem declared_profile_differs (a b : Binding) (h : a.profile ≠ b.profile) : a ≠ b :=
  fun e => h (congrArg Binding.profile e)

/-- Changed effective parameters make a different result identity. -/
theorem parameters_bind (c : Citation) (a b : ResultIdentity)
    (hdiff : a.parameters ≠ b.parameters) (h : cites c a = true) : cites c b = false := by
  cases hc : cites c b with
  | false => rfl
  | true =>
      have h1 := ((cites_iff c a).mp h).2.2.2.1
      have h2 := ((cites_iff c b).mp hc).2.2.2.1
      exact absurd (h1.symm.trans h2) hdiff

inductive Availability where
  | inline
  | retained (locator : List Nat)
  | notRetained
  deriving DecidableEq, Repr

/-- Only a retained locator promises later retrieval. -/
def Availability.promisesRetrieval : Availability → Bool
  | .retained _ => true
  | _ => false

theorem promises_iff_retained (a : Availability) :
    a.promisesRetrieval = true ↔ ∃ locator, a = .retained locator := by
  cases a <;> simp [Availability.promisesRetrieval]

theorem not_retained_promises_nothing :
    Availability.notRetained.promisesRetrieval = false := rfl

end WireRevision.Citation
