/-
Custody ceilings.

Modelled: the four ceilings of a custody profile, admission of a manifest
and its artifacts by size, and the `narrow` function. The narrowing theorems
describe that function only: the packet reader uses the caller's budget
directly and does not call `narrow`.

Not modelled: streaming, hashing cost, and transport limits of a route.
-/
namespace WireRevision.Custody

structure Profile where
  maxManifest : Nat
  maxArtifact : Nat
  maxTotal : Nat
  maxSources : Nat
  deriving DecidableEq, Repr

/-- Default Wire custody budgets. The packet shape separately bounds occurrences. -/
def baseline : Profile :=
  { maxManifest := 1048576, maxArtifact := 268435456, maxTotal := 4294967296, maxSources := 65536 }

/-- The manifest counts toward the total and toward the source count. -/
def admit (p : Profile) (manifest : Nat) (artifacts : List Nat) : Bool :=
  manifest ≤ p.maxManifest && artifacts.all (fun a => a ≤ p.maxArtifact) &&
    manifest + artifacts.sum ≤ p.maxTotal && artifacts.length + 1 ≤ p.maxSources

theorem admit_bounds (p : Profile) (manifest : Nat) (artifacts : List Nat)
    (h : admit p manifest artifacts = true) :
    manifest ≤ p.maxManifest ∧ (∀ a ∈ artifacts, a ≤ p.maxArtifact) ∧
      manifest + artifacts.sum ≤ p.maxTotal ∧ artifacts.length + 1 ≤ p.maxSources := by
  simp only [admit, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true] at h
  exact ⟨h.1.1.1, h.1.1.2, h.1.2, h.2⟩

/-- `narrow` takes the lower ceiling in each field. -/
def narrow (operator requested : Profile) : Profile :=
  { maxManifest := min operator.maxManifest requested.maxManifest
    maxArtifact := min operator.maxArtifact requested.maxArtifact
    maxTotal := min operator.maxTotal requested.maxTotal
    maxSources := min operator.maxSources requested.maxSources }

theorem narrow_le_operator (operator requested : Profile) :
    (narrow operator requested).maxManifest ≤ operator.maxManifest ∧
    (narrow operator requested).maxArtifact ≤ operator.maxArtifact ∧
    (narrow operator requested).maxTotal ≤ operator.maxTotal ∧
    (narrow operator requested).maxSources ≤ operator.maxSources := by
  simp only [narrow]
  exact ⟨Nat.min_le_left _ _, Nat.min_le_left _ _, Nat.min_le_left _ _, Nat.min_le_left _ _⟩

/-- Admission under `narrow` implies admission under its operator argument. -/
theorem narrowed_admission_within_operator (operator requested : Profile) (manifest : Nat)
    (artifacts : List Nat) (h : admit (narrow operator requested) manifest artifacts = true) :
    admit operator manifest artifacts = true := by
  have hb := admit_bounds _ _ _ h
  have hn := narrow_le_operator operator requested
  simp only [admit, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true]
  exact ⟨⟨⟨Nat.le_trans hb.1 hn.1, fun a ha => Nat.le_trans (hb.2.1 a ha) hn.2.1⟩,
    Nat.le_trans hb.2.2.1 hn.2.2.1⟩, Nat.le_trans hb.2.2.2 hn.2.2.2⟩

/-- Higher requested ceilings leave the result of `narrow` equal to its operator argument. -/
theorem request_cannot_widen (operator requested : Profile)
    (h1 : operator.maxManifest ≤ requested.maxManifest)
    (h2 : operator.maxArtifact ≤ requested.maxArtifact)
    (h3 : operator.maxTotal ≤ requested.maxTotal)
    (h4 : operator.maxSources ≤ requested.maxSources) :
    narrow operator requested = operator := by
  cases operator
  simp only [narrow, Profile.mk.injEq] at *
  exact ⟨Nat.min_eq_left h1, Nat.min_eq_left h2, Nat.min_eq_left h3, Nat.min_eq_left h4⟩

/-- Under the baseline profile an admitted closure holds at most 65,535
artifacts and at most 4 GiB including its manifest. -/
theorem baseline_bounds (manifest : Nat) (artifacts : List Nat)
    (h : admit baseline manifest artifacts = true) :
    artifacts.length ≤ 65535 ∧ manifest + artifacts.sum ≤ 4294967296 := by
  have hb := admit_bounds _ _ _ h
  simp only [baseline] at hb
  exact ⟨by omega, hb.2.2.1⟩

end WireRevision.Custody
