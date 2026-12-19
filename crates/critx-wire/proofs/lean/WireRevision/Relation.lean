/-
Typed relations among the occurrences of a packet, and the reach of a change.

A packet states how its occurrences relate: a verdict reviews a contract, a
derivative derives from an original, a result verifies a claim, a signature
signs a record. Each relation is one typed edge, asserted by a carrier
occurrence. These theorems say what an admitted relation table guarantees and
which occurrences a change can reach.

Modelled: admission of an edge table against the kinds of the declared
occurrences and a signature of permitted kind pairs; relations that admit one
target per source; relations that may not form a cycle; the direction in
which a change travels along each relation; the set of occurrences a change
can affect, computed with a budget and returned only when it is closed.

Not modelled: that a carrier's bytes assert the edges listed for it (the
carrier's reader checks that), and the vocabulary itself (kinds, relations,
the signature and the directions are parameters of the model).
-/
import WireRevision.Closure

namespace WireRevision.Relation

/-- One typed relation. `carrier` is the occurrence whose content asserts it. -/
structure Edge where
  carrier : Nat
  src : Nat
  rel : Nat
  dst : Nat
  deriving DecidableEq, Repr

/-- The kind of a declared occurrence, by identifier. -/
def kindOf (K : List (Nat × Nat)) (i : Nat) : Option Nat :=
  (K.find? (fun p => p.1 == i)).map (·.2)

/-- An edge is admitted when its carrier and both ends are declared and the
signature permits the relation between the kinds of its ends. -/
def admitEdge (K : List (Nat × Nat)) (sig : Nat → Nat → Nat → Bool) (e : Edge) : Bool :=
  match kindOf K e.carrier, kindOf K e.src, kindOf K e.dst with
  | some _, some a, some b => sig e.rel a b
  | _, _, _ => false

def admitEdges (K : List (Nat × Nat)) (sig : Nat → Nat → Nat → Bool) (E : List Edge) : Bool :=
  E.all (admitEdge K sig)

/-- Every edge of an admitted table joins declared occurrences of permitted kinds. -/
theorem admitted_edge_typed (K : List (Nat × Nat)) (sig : Nat → Nat → Nat → Bool)
    (E : List Edge) (h : admitEdges K sig E = true) (e : Edge) (he : e ∈ E) :
    ∃ c a b, kindOf K e.carrier = some c ∧ kindOf K e.src = some a ∧
      kindOf K e.dst = some b ∧ sig e.rel a b = true := by
  have h1 : admitEdge K sig e = true := List.all_eq_true.mp h e he
  unfold admitEdge at h1
  cases hc : kindOf K e.carrier with
  | none => simp [hc] at h1
  | some c =>
      cases ha : kindOf K e.src with
      | none => simp [hc, ha] at h1
      | some a =>
          cases hb : kindOf K e.dst with
          | none => simp [hc, ha, hb] at h1
          | some b =>
              simp only [hc, ha, hb] at h1
              exact ⟨c, a, b, rfl, rfl, rfl, h1⟩

/-- An edge with an undeclared end refuses the table: a relation never points
outside the packet. -/
theorem dangling_edge_refuses (K : List (Nat × Nat)) (sig : Nat → Nat → Nat → Bool)
    (E : List Edge) (e : Edge) (he : e ∈ E)
    (h : kindOf K e.carrier = none ∨ kindOf K e.src = none ∨ kindOf K e.dst = none) :
    admitEdges K sig E = false := by
  cases hadm : admitEdges K sig E with
  | false => rfl
  | true =>
      obtain ⟨c, a, b, hc, ha, hb, _⟩ := admitted_edge_typed K sig E hadm e he
      rcases h with h | h | h
      · rw [hc] at h; cases h
      · rw [ha] at h; cases h
      · rw [hb] at h; cases h

/-- A relation the signature does not permit between two kinds refuses the table. -/
theorem untyped_edge_refuses (K : List (Nat × Nat)) (sig : Nat → Nat → Nat → Bool)
    (E : List Edge) (e : Edge) (he : e ∈ E) (a b : Nat)
    (ha : kindOf K e.src = some a) (hb : kindOf K e.dst = some b)
    (hsig : sig e.rel a b = false) : admitEdges K sig E = false := by
  cases hadm : admitEdges K sig E with
  | false => rfl
  | true =>
      obtain ⟨_, a', b', _, ha', hb', hs⟩ := admitted_edge_typed K sig E hadm e he
      rw [ha] at ha'; rw [hb] at hb'
      cases ha'; cases hb'
      rw [hsig] at hs; cases hs

/-- For a functional relation, one source has one target. -/
def functionalEdges (functional : Nat → Bool) : List Edge → Bool
  | [] => true
  | e :: rest =>
      (rest.all fun f =>
        !(functional e.rel && f.rel == e.rel && f.src == e.src) || f.dst == e.dst) &&
      functionalEdges functional rest

/-- In an admitted table a functional relation names one target per source:
a revision has one predecessor, a derivative one original. -/
theorem functional_unique (functional : Nat → Bool) :
    ∀ (E : List Edge), functionalEdges functional E = true →
      ∀ e ∈ E, ∀ f ∈ E, functional e.rel = true → f.rel = e.rel → f.src = e.src →
        f.dst = e.dst
  | [], _, e, he, _, _, _, _, _ => by simp at he
  | a :: rest, h, e, he, f, hf, hfun, hrel, hsrc => by
      simp only [functionalEdges, Bool.and_eq_true, List.all_eq_true] at h
      cases List.mem_cons.mp he with
      | inl hea =>
          cases List.mem_cons.mp hf with
          | inl hfa => rw [hea, hfa]
          | inr hfr =>
              subst hea
              have := h.1 f hfr
              simpa [hfun, hrel, hsrc] using this
      | inr her =>
          cases List.mem_cons.mp hf with
          | inl hfa =>
              subst hfa
              have hfun' : functional f.rel = true := by rw [hrel]; exact hfun
              have := h.1 e her
              have hd : e.dst = f.dst := by simpa [hfun, hfun', hrel, hsrc] using this
              exact hd.symm
          | inr hfr => exact functional_unique functional rest h.2 e her f hfr hfun hrel hsrc

/-- For a strict relation the rank falls along every edge. -/
def rankedEdges (strict : Nat → Bool) (rank : Nat → Nat) (E : List Edge) : Bool :=
  E.all fun e => !strict e.rel || decide (rank e.dst < rank e.src)

/-- A chain of strict relations. -/
inductive StrictPath (strict : Nat → Bool) (E : List Edge) : Nat → Nat → Prop where
  | single {e : Edge} : e ∈ E → strict e.rel = true → StrictPath strict E e.src e.dst
  | cons {e : Edge} {z : Nat} : e ∈ E → strict e.rel = true →
      StrictPath strict E e.dst z → StrictPath strict E e.src z

theorem strict_path_rank {strict : Nat → Bool} {rank : Nat → Nat} {E : List Edge}
    (h : rankedEdges strict rank E = true) {x y : Nat} (p : StrictPath strict E x y) :
    rank y < rank x := by
  induction p with
  | single he hs =>
      have := List.all_eq_true.mp h _ he
      simpa [hs] using this
  | @cons e z he hs _ ih =>
      have := List.all_eq_true.mp h _ he
      have h1 : rank e.dst < rank e.src := by simpa [hs] using this
      exact Nat.lt_trans ih h1

/-- Strict relations form no cycle in a ranked table: no revision supersedes
itself through any chain, and no derivative is its own original. -/
theorem strict_acyclic {strict : Nat → Bool} {rank : Nat → Nat} {E : List Edge}
    (h : rankedEdges strict rank E = true) (x : Nat) : ¬ StrictPath strict E x x := by
  intro p
  exact Nat.lt_irrefl _ (strict_path_rank h p)

/-- The way a change travels along a relation: from source to target, from
target to source, both, or neither. -/
structure Direction where
  forward : Bool
  backward : Bool
  deriving DecidableEq, Repr

/-- The pairs `(x, y)` for which a change of `x` can change what holds for
`y`. The carrier of a relation always affects its source, and affects its
target when the relation runs forward. -/
def influenceOf (dir : Nat → Direction) (e : Edge) : List (Nat × Nat) :=
  [(e.carrier, e.src)] ++
  (if (dir e.rel).forward then [(e.src, e.dst), (e.carrier, e.dst)] else []) ++
  (if (dir e.rel).backward then [(e.dst, e.src)] else [])

def influence (dir : Nat → Direction) (E : List Edge) : List (Nat × Nat) :=
  E.flatMap (influenceOf dir)

/-- `x` can affect `y`: there is a chain of influence from `x` to `y`. -/
inductive Affects (I : List (Nat × Nat)) : Nat → Nat → Prop where
  | refl (x : Nat) : Affects I x x
  | step {x y z : Nat} : Affects I x y → (y, z) ∈ I → Affects I x z

theorem Affects.trans {I : List (Nat × Nat)} {x y z : Nat} (h1 : Affects I x y)
    (h2 : Affects I y z) : Affects I x z := by
  induction h2 with
  | refl => exact h1
  | step _ hmem ih => exact Affects.step ih hmem

theorem Affects.head {I : List (Nat × Nat)} {x y z : Nat} (hmem : (x, y) ∈ I)
    (h : Affects I y z) : Affects I x z :=
  Affects.trans (Affects.step (Affects.refl x) hmem) h

/-- Every pair of influence keeps a member of the set inside the set. -/
def closedUnder (I : List (Nat × Nat)) (S : List Nat) : Bool :=
  I.all fun p => !S.contains p.1 || S.contains p.2

/-- A closed set holds everything its members can affect. This is the check
a consumer can repeat: it needs the set and the table, not the computation. -/
theorem closed_holds_affected (I : List (Nat × Nat)) (S : List Nat)
    (h : closedUnder I S = true) {x y : Nat} (ha : Affects I x y) (hx : x ∈ S) : y ∈ S := by
  induction ha with
  | refl => exact hx
  | @step y z _ hmem ih =>
      have hy : S.contains y = true := by simpa using ih
      have hall : (!S.contains y || S.contains z) = true := List.all_eq_true.mp h (y, z) hmem
      rw [hy] at hall
      simpa using hall

/-- One round: add the target of every pair whose source is in the set. -/
def grow (I : List (Nat × Nat)) (S : List Nat) : List Nat :=
  I.foldl (fun acc p => if acc.contains p.1 && !acc.contains p.2 then p.2 :: acc else acc) S

/-- The occurrences a change of the listed ones can affect. The answer is
given only when it is closed; a budget that ends first gives none. -/
def impact (I : List (Nat × Nat)) : Nat → List Nat → Option (List Nat)
  | 0, S => if closedUnder I S then some S else none
  | fuel + 1, S => if closedUnder I S then some S else impact I fuel (grow I S)

theorem grow_fold_inv (I : List (Nat × Nat)) (P : Nat → Prop)
    (hstep : ∀ p ∈ I, P p.1 → P p.2) :
    ∀ (L : List (Nat × Nat)), (∀ p ∈ L, p ∈ I) → ∀ (acc : List Nat), (∀ y ∈ acc, P y) →
      ∀ y ∈ L.foldl
        (fun acc p => if acc.contains p.1 && !acc.contains p.2 then p.2 :: acc else acc) acc,
        P y
  | [], _, acc, hacc => by simpa using hacc
  | p :: rest, hL, acc, hacc => by
      simp only [List.foldl]
      apply grow_fold_inv I P hstep rest (fun q hq => hL q (List.mem_cons_of_mem _ hq))
      intro y hy
      by_cases hc : (acc.contains p.1 && !acc.contains p.2) = true
      · simp only [hc, if_true] at hy
        cases List.mem_cons.mp hy with
        | inl heq =>
            subst heq
            have hin : p.1 ∈ acc := by
              simp only [Bool.and_eq_true, List.contains_iff_mem] at hc
              exact hc.1
            exact hstep p (hL p List.mem_cons_self) (hacc _ hin)
        | inr hin => exact hacc y hin
      · simp only [hc] at hy
        exact hacc y hy

theorem grow_fold_superset :
    ∀ (L : List (Nat × Nat)) (acc : List Nat), ∀ y ∈ acc,
      y ∈ L.foldl
        (fun acc p => if acc.contains p.1 && !acc.contains p.2 then p.2 :: acc else acc) acc
  | [], _, y, hy => by simpa using hy
  | p :: rest, acc, y, hy => by
      simp only [List.foldl]
      apply grow_fold_superset rest
      by_cases hc : (acc.contains p.1 && !acc.contains p.2) = true
      · simp only [hc, if_true]; exact List.mem_cons_of_mem _ hy
      · simp only [hc]; exact hy

/-- A round adds only occurrences that a member of the set can affect. -/
theorem grow_affected (I : List (Nat × Nat)) (C S : List Nat)
    (hS : ∀ y ∈ S, ∃ x ∈ C, Affects I x y) : ∀ y ∈ grow I S, ∃ x ∈ C, Affects I x y := by
  apply grow_fold_inv I (fun y => ∃ x ∈ C, Affects I x y) _ I (fun p hp => hp) S hS
  intro p hp ⟨x, hx, ha⟩
  exact ⟨x, hx, Affects.step ha hp⟩

theorem impact_inv (I : List (Nat × Nat)) (C : List Nat) :
    ∀ (fuel : Nat) (S R : List Nat), (∀ y ∈ C, y ∈ S) → (∀ y ∈ S, ∃ x ∈ C, Affects I x y) →
      impact I fuel S = some R →
        closedUnder I R = true ∧ (∀ y ∈ C, y ∈ R) ∧ (∀ y ∈ R, ∃ x ∈ C, Affects I x y)
  | 0, S, R, hsup, hsound, h => by
      simp only [impact] at h
      by_cases hc : closedUnder I S = true
      · simp only [hc, if_true, Option.some.injEq] at h
        subst h
        exact ⟨hc, hsup, hsound⟩
      · simp [hc] at h
  | fuel + 1, S, R, hsup, hsound, h => by
      simp only [impact] at h
      by_cases hc : closedUnder I S = true
      · simp only [hc, if_true, Option.some.injEq] at h
        subst h
        exact ⟨hc, hsup, hsound⟩
      · simp only [hc, Bool.false_eq_true, if_false] at h
        exact impact_inv I C fuel (grow I S) R
          (fun y hy => grow_fold_superset I S y (hsup y hy))
          (grow_affected I C S hsound) h

/-- The impact set is exact: it holds an occurrence exactly when some changed
occurrence can affect it. Nothing affected is left out, and nothing is listed
that no change can reach. -/
theorem impact_exact (I : List (Nat × Nat)) (fuel : Nat) (C R : List Nat)
    (h : impact I fuel C = some R) (y : Nat) : y ∈ R ↔ ∃ x ∈ C, Affects I x y := by
  obtain ⟨hclosed, hsup, hsound⟩ :=
    impact_inv I C fuel C R (fun _ hy => hy) (fun y hy => ⟨y, hy, Affects.refl y⟩) h
  constructor
  · exact hsound y
  · intro ⟨x, hx, ha⟩
    exact closed_holds_affected I R hclosed ha (hsup x hx)

/-- An occurrence outside the impact set has no changed occurrence anywhere
in what can affect it: its whole support is as it was. -/
theorem clear_has_unchanged_support (I : List (Nat × Nat)) (fuel : Nat) (C R : List Nat)
    (h : impact I fuel C = some R) (y : Nat) (hy : y ∉ R) (x : Nat) (ha : Affects I x y) :
    x ∉ C := by
  intro hx
  exact hy ((impact_exact I fuel C R h y).mpr ⟨x, hx, ha⟩)

/-- A changed occurrence is always in the impact set. -/
theorem changed_is_affected (I : List (Nat × Nat)) (fuel : Nat) (C R : List Nat)
    (h : impact I fuel C = some R) (x : Nat) (hx : x ∈ C) : x ∈ R :=
  (impact_exact I fuel C R h x).mpr ⟨x, hx, Affects.refl x⟩

/-- A larger change never has a smaller impact. -/
theorem impact_monotone (I : List (Nat × Nat)) (f1 f2 : Nat) (C1 C2 R1 R2 : List Nat)
    (h1 : impact I f1 C1 = some R1) (h2 : impact I f2 C2 = some R2)
    (hsub : ∀ x ∈ C1, x ∈ C2) : ∀ y ∈ R1, y ∈ R2 := by
  intro y hy
  obtain ⟨x, hx, ha⟩ := (impact_exact I f1 C1 R1 h1 y).mp hy
  exact (impact_exact I f2 C2 R2 h2 y).mpr ⟨x, hsub x hx, ha⟩

/-- The reversed table: what `y` rests on is what can affect it. -/
def reversed (I : List (Nat × Nat)) : List (Nat × Nat) := I.map fun p => (p.2, p.1)

theorem affects_reversed (I : List (Nat × Nat)) {x y : Nat} (h : Affects I x y) :
    Affects (reversed I) y x := by
  induction h with
  | refl => exact Affects.refl _
  | step _ hmem ih =>
      have hr : (_, _) ∈ reversed I := List.mem_map.mpr ⟨_, hmem, rfl⟩
      exact Affects.head hr ih

/-- The support of an occurrence, computed as the impact of the reversed
table, is exactly the set of occurrences that can affect it. -/
theorem support_exact (I : List (Nat × Nat)) (fuel : Nat) (y : Nat) (R : List Nat)
    (h : impact (reversed I) fuel [y] = some R) (x : Nat) : x ∈ R ↔ Affects I x y := by
  rw [impact_exact (reversed I) fuel [y] R h x]
  constructor
  · intro ⟨y', hy', ha⟩
    have hy : y' = y := by simpa using hy'
    subst hy
    have := affects_reversed (reversed I) ha
    have hrr : reversed (reversed I) = I := by
      simp [reversed, List.map_map, Function.comp_def]
    rw [hrr] at this
    exact this
  · intro ha
    exact ⟨y, by simp, affects_reversed I ha⟩

end WireRevision.Relation
