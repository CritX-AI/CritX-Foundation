import WireRevision.Relation

/- Exact ownership of the supplied population and interference between groups.
   The caller derives the population and support graph from the originals. -/
namespace WireRevision.Partition

structure Segment where
  lo : Nat
  hi : Nat
  unit : Nat
  deriving DecidableEq, Repr

def scanFrom (n : Nat) : Nat → List Segment → Bool
  | start, [] => start == n
  | start, s :: rest =>
    s.lo == start && s.lo < s.hi && s.hi ≤ n && scanFrom n s.hi rest

def scanExactCover (n : Nat) (rows : List Segment) := scanFrom n 0 rows

def covers (p : Nat) (s : Segment) : Bool := s.lo ≤ p && p < s.hi

/-- A singleton filtered list counts occurrences, including repeated identical rows. -/
theorem accepted_scan_exact (n : Nat) (rows : List Segment)
    (h : scanExactCover n rows = true) :
    (∀ s ∈ rows, s.lo < s.hi ∧ s.hi ≤ n) ∧
    ∀ p < n, ∃ s, rows.filter (covers p) = [s] := by
  suffices exactFrom : ∀ (start : Nat) (xs : List Segment), scanFrom n start xs = true →
      (∀ s ∈ xs, start ≤ s.lo ∧ s.lo < s.hi ∧ s.hi ≤ n) ∧
      ∀ p, start ≤ p → p < n → ∃ s, xs.filter (covers p) = [s] by
    obtain ⟨bounds, unique⟩ := exactFrom 0 rows h
    exact ⟨fun s hs => (bounds s hs).2, fun p hp => unique p (Nat.zero_le p) hp⟩
  intro start xs
  induction xs generalizing start with
  | nil =>
    simp [scanFrom]
    omega
  | cons s rest ih =>
    intro ok
    simp only [scanFrom, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at ok
    obtain ⟨⟨⟨rfl, pos⟩, bound⟩, tail⟩ := ok
    obtain ⟨bounds, unique⟩ := ih _ tail
    constructor
    · intro t ht
      rcases List.mem_cons.mp ht with eq | mem
      · subst t
        exact ⟨Nat.le_refl _, pos, bound⟩
      · obtain ⟨lower, valid⟩ := bounds t mem
        exact ⟨Nat.le_trans (Nat.le_of_lt pos) lower, valid⟩
    · intro p lo hi
      by_cases inside : p < s.hi
      · have none : rest.filter (covers p) = [] := by
          apply List.filter_eq_nil_iff.mpr
          intro t ht
          have lower := (bounds t ht).1
          simp [covers, Nat.not_le.mpr (Nat.lt_of_lt_of_le inside lower)]
        exact ⟨s, by simp [covers, lo, inside, none]⟩
      · obtain ⟨t, ht⟩ := unique p (Nat.le_of_not_lt inside) hi
        exact ⟨t, by simp [covers, inside] at ht ⊢; exact ht⟩

abbrev Pair := Nat × Nat

def owners (rows : List Pair) (a : Nat) :=
  (rows.filter fun r => r.2 == a).map Prod.fst

def admitAtomPartition (expected valid : List Nat) (rows : List Pair) : Bool :=
  rows.all (fun r => valid.contains r.1 && expected.contains r.2) &&
  expected.all (fun a => (owners rows a).length == 1)

theorem no_unaccounted_change (expected valid : List Nat) (rows : List Pair)
    (h : admitAtomPartition expected valid rows = true) (atom : Nat) (ha : atom ∈ expected) :
    ∃ unit ∈ valid, owners rows atom = [unit] := by
  simp only [admitAtomPartition, Bool.and_eq_true, List.all_eq_true, List.contains_iff_mem,
    beq_iff_eq] at h
  obtain ⟨unit, one⟩ := List.length_eq_one_iff.mp (h.2 atom ha)
  have mem : unit ∈ owners rows atom := by simp [one]
  obtain ⟨row, hr, rfl⟩ := List.mem_map.mp mem
  exact ⟨_, (h.1 row (List.mem_filter.mp hr).1).1, one⟩

abbrev Interaction := Nat × Nat × Nat

def admitGroupedUnits (groups touches : List Pair) (covered : List Interaction) : Bool :=
  groups.all (fun a => groups.all fun b => a.1 != b.1 || a.2 == b.2) &&
  touches.all (fun t => groups.any fun g => g.1 == t.1) &&
  groups.all (fun a => groups.all fun b => touches.all fun t =>
    a.1 != t.1 || !(touches.contains (b.1, t.2)) || a.2 == b.2 ||
    covered.contains (a.2, b.2, t.2) || covered.contains (b.2, a.2, t.2))

theorem grouped_units_disjoint_without_interactions (groups touches : List Pair)
    (h : admitGroupedUnits groups touches [] = true)
    {u v g k s : Nat} (hu : (u, g) ∈ groups) (hv : (v, k) ∈ groups)
    (diff : g ≠ k) (hs : (u, s) ∈ touches) : (v, s) ∉ touches := by
  intro shared
  simp only [admitGroupedUnits, Bool.and_eq_true, List.all_eq_true] at h
  have pair := h.2 _ hu _ hv _ hs
  simp [shared, diff] at pair

open WireRevision.Relation

def invalidationSeeds (base candidate : List Pair) (seeds : List Nat) : List Nat :=
  seeds ++ (base.filter fun e => !candidate.contains e).map Prod.snd

/-- Model the successful bounded worklist by closed impact over the union. -/
def invalidateUnion (base candidate : List Pair) (seeds : List Nat) (budget : Nat) :=
  let initial := invalidationSeeds base candidate seeds
  (impact (base ++ candidate) budget initial).bind fun reached =>
    if reached.eraseDups.length ≤ budget then some reached else none

theorem removed_dependency_invalidates (base candidate : List Pair) (seeds result : List Nat)
    (budget : Nat) (h : invalidateUnion base candidate seeds budget = some result)
    {u v w : Nat} (old : (u, v) ∈ base) (removed : (u, v) ∉ candidate)
    (path : Affects (base ++ candidate) v w) : w ∈ result := by
  unfold invalidateUnion at h
  simp only [Option.bind_eq_some_iff] at h
  obtain ⟨reached, ok, bounded⟩ := h
  split at bounded
  · cases bounded
    apply (impact_exact _ _ _ _ ok w).mpr
    exact ⟨v, List.mem_append_right _ (List.mem_map.mpr
      ⟨(u, v), List.mem_filter.mpr ⟨old, by simp [removed]⟩, rfl⟩), path⟩
  · contradiction

def mayCarryQuestion (id : Nat) (prior current : List UInt8)
    (fresh : Bool) (invalidated : List Nat) : Bool :=
  fresh && prior == current && !invalidated.contains id

theorem carried_question_sound (id : Nat) (prior current : List UInt8)
    (fresh : Bool) (invalidated : List Nat)
    (h : mayCarryQuestion id prior current fresh invalidated = true) :
    fresh = true ∧ prior = current ∧ id ∉ invalidated := by
  simpa [mayCarryQuestion, and_assoc] using h

end WireRevision.Partition
