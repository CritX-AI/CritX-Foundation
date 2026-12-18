/-
Check outcomes, obligations and the typed validation receipt.

Modelled: the five check outcomes, the two independent readings of an
obligation list (satisfied, covered), the result a completed receipt states
over its obligations, and the rule that a refused receipt carries no verdict:
it lists no obligation and states no result. Not modelled: how an obligation
is evaluated, what its method examines, the counts of each outcome that the
result also states, and every field of the receipt that is a byte binding.
-/
namespace WireRevision.Outcome

inductive CheckOutcome where
  | pass
  | fail
  | unknown
  | notChecked
  | unsupported
  deriving DecidableEq, Repr

structure Obligation where
  id : Nat
  required : Bool
  outcome : CheckOutcome
  deriving DecidableEq, Repr

/-- An obligation was evaluated to a verdict. -/
def CheckOutcome.decided : CheckOutcome → Bool
  | .pass => true
  | .fail => true
  | _ => false

/-- Every required obligation passed. -/
def satisfied (obligations : List Obligation) : Bool :=
  obligations.all fun o => !o.required || o.outcome == .pass

/-- Every required obligation reached a verdict, pass or fail. -/
def covered (obligations : List Obligation) : Bool :=
  obligations.all fun o => !o.required || o.outcome.decided

theorem satisfied_iff (obligations : List Obligation) :
    satisfied obligations = true ↔
      ∀ o ∈ obligations, o.required = true → o.outcome = .pass := by
  simp [satisfied, List.all_eq_true]
  constructor
  · intro h o ho hr
    cases h o ho with
    | inl hn => simp [hr] at hn
    | inr hp => exact hp
  · intro h o ho
    cases hr : o.required with
    | false => exact Or.inl rfl
    | true => exact Or.inr (h o ho hr)

theorem covered_iff (obligations : List Obligation) :
    covered obligations = true ↔
      ∀ o ∈ obligations, o.required = true →
        o.outcome = .pass ∨ o.outcome = .fail := by
  simp [covered, List.all_eq_true]
  constructor
  · intro h o ho hr
    cases h o ho with
    | inl hn => simp [hr] at hn
    | inr hd =>
        cases ho' : o.outcome <;> simp [ho', CheckOutcome.decided] at hd ⊢
  · intro h o ho
    cases hr : o.required with
    | false => exact Or.inl rfl
    | true =>
        refine Or.inr ?_
        cases h o ho hr with
        | inl hp => simp [hp, CheckOutcome.decided]
        | inr hf => simp [hf, CheckOutcome.decided]

/-- No outcome other than `pass` counts as passing: one required obligation
that is failed, unknown, not checked or unsupported leaves the list
unsatisfied, whatever the other obligations say. -/
theorem nonpass_blocks (obligations : List Obligation) (o : Obligation)
    (hmem : o ∈ obligations) (hreq : o.required = true)
    (hnot : o.outcome ≠ .pass) : satisfied obligations = false := by
  cases h : satisfied obligations with
  | false => rfl
  | true => exact absurd ((satisfied_iff obligations).mp h o hmem hreq) hnot

/-- A satisfied list is a covered list; the converse fails (a decided
failure is covered and not satisfied). -/
theorem satisfied_covered (obligations : List Obligation)
    (h : satisfied obligations = true) : covered obligations = true := by
  rw [covered_iff]
  intro o ho hr
  exact Or.inl ((satisfied_iff obligations).mp h o ho hr)

theorem covered_not_satisfied_exists :
    ∃ obligations, covered obligations = true ∧ satisfied obligations = false :=
  ⟨[{ id := 0, required := true, outcome := .fail }], by decide, by decide⟩

theorem satisfied_append (left right : List Obligation) :
    satisfied (left ++ right) = (satisfied left && satisfied right) := by
  simp [satisfied, List.all_append]

/-- The reading does not depend on the order in which obligations are listed. -/
theorem satisfied_comm (left right : List Obligation) :
    satisfied (left ++ right) = satisfied (right ++ left) := by
  rw [satisfied_append, satisfied_append, Bool.and_comm]

theorem covered_append (left right : List Obligation) :
    covered (left ++ right) = (covered left && covered right) := by
  simp [covered, List.all_append]

/-- An obligation that is not required never changes either reading. -/
theorem optional_is_inert (obligations : List Obligation) (o : Obligation)
    (h : o.required = false) :
    satisfied (o :: obligations) = satisfied obligations ∧
      covered (o :: obligations) = covered obligations := by
  simp [satisfied, covered, h]

inductive Disposition where
  | completed
  | refused
  deriving DecidableEq, Repr

/-- What a receipt's `result` states over its required obligations: whether
they are satisfied and whether they are covered. -/
structure Verdict where
  satisfied : Bool
  covered : Bool
  deriving DecidableEq, Repr

/-- The verdict an obligation list supports. -/
def verdictOf (obligations : List Obligation) : Verdict :=
  { satisfied := satisfied obligations, covered := covered obligations }

structure Receipt where
  disposition : Disposition
  obligations : List Obligation
  /-- The receipt's `result`. -/
  result : Option Verdict
  deriving Repr

/-- A completed receipt lists at least one required obligation, no required
obligation is `unsupported`, and its result is the verdict its obligations
support: an operation that cannot evaluate a required obligation refuses. A
refused receipt lists no obligation and states no result: a refusal reports
no verdict. Work that stopped part-way is a completed receipt with incomplete
coverage, never a refusal with some passes. -/
def Receipt.wellFormed (r : Receipt) : Bool :=
  match r.disposition with
  | .completed =>
      (r.obligations.any fun o => o.required) &&
        (r.obligations.all fun o => !(o.required && o.outcome == .unsupported)) &&
        r.result == some (verdictOf r.obligations)
  | .refused => r.obligations.isEmpty && r.result.isNone

/-- The receipt states that its required obligations are satisfied. -/
def Receipt.statesSatisfied (r : Receipt) : Bool :=
  match r.result with
  | some v => v.satisfied
  | none => false

/-- The receipt states that its required obligations are covered. -/
def Receipt.statesCovered (r : Receipt) : Bool :=
  match r.result with
  | some v => v.covered
  | none => false

/-- Refusal is a transport error; a completed check can report a nonpassing result. -/
def Receipt.isError (r : Receipt) : Bool := r.disposition == .refused

/-- 0 complete and satisfied, 1 completed with a nonpassing or uncovered
required obligation, 2 refused. -/
def Receipt.exitCode (r : Receipt) : Nat :=
  match r.disposition with
  | .refused => 2
  | .completed => if satisfied r.obligations then 0 else 1

/-- A well-formed refused receipt lists no obligation and states no result,
so it states neither satisfied nor covered. Both list readings of its empty
list are true; the receipt's own readings are not: a refusal reports no
verdict. -/
theorem refused_receipt_is_neither_satisfied_nor_covered (r : Receipt)
    (hwf : r.wellFormed = true) (href : r.disposition = .refused) :
    r.obligations = [] ∧ r.result = none ∧ r.statesSatisfied = false ∧
      r.statesCovered = false := by
  simp only [Receipt.wellFormed, href, Bool.and_eq_true, List.isEmpty_iff,
    Option.isNone_iff_eq_none] at hwf
  obtain ⟨hobl, hres⟩ := hwf
  exact ⟨hobl, hres, by simp [Receipt.statesSatisfied, hres], by simp [Receipt.statesCovered, hres]⟩

/-- A well-formed completed receipt states the verdict of its obligations:
its own readings are the list readings. -/
theorem completed_receipt_states_its_obligations (r : Receipt) (hwf : r.wellFormed = true)
    (hc : r.disposition = .completed) :
    r.statesSatisfied = satisfied r.obligations ∧ r.statesCovered = covered r.obligations := by
  simp only [Receipt.wellFormed, hc, Bool.and_eq_true, beq_iff_eq] at hwf
  simp [Receipt.statesSatisfied, Receipt.statesCovered, hwf.2, verdictOf]

/-- A satisfied completed receipt is never satisfied vacuously: some
required obligation passed. -/
theorem satisfied_is_not_vacuous (r : Receipt) (hwf : r.wellFormed = true)
    (hc : r.disposition = .completed) (hs : satisfied r.obligations = true) :
    ∃ o ∈ r.obligations, o.required = true ∧ o.outcome = .pass := by
  simp only [Receipt.wellFormed, hc, Bool.and_eq_true, List.any_eq_true] at hwf
  obtain ⟨o, ho, hr⟩ := hwf.1.1
  exact ⟨o, ho, hr, (satisfied_iff r.obligations).mp hs o ho hr⟩

/-- In a completed receipt a required obligation is never `unsupported`. -/
theorem completed_required_is_supported (r : Receipt) (hwf : r.wellFormed = true)
    (hc : r.disposition = .completed) :
    ∀ o ∈ r.obligations, o.required = true → o.outcome ≠ .unsupported := by
  intro o ho hr hu
  simp only [Receipt.wellFormed, hc, Bool.and_eq_true, List.all_eq_true] at hwf
  have := hwf.1.2 o ho
  simp [hr, hu] at this

/-- A completed examination that is unsatisfied is a result, not an error. -/
theorem unsatisfied_is_not_error (r : Receipt) (h : r.disposition = .completed) :
    r.isError = false := by
  simp [Receipt.isError, h]

theorem exit_zero_iff (r : Receipt) :
    r.exitCode = 0 ↔ r.disposition = .completed ∧ satisfied r.obligations = true := by
  cases hd : r.disposition <;> cases hs : satisfied r.obligations <;>
    simp [Receipt.exitCode, hd, hs]

theorem exit_two_iff (r : Receipt) : r.exitCode = 2 ↔ r.isError = true := by
  cases hd : r.disposition <;> cases hs : satisfied r.obligations <;>
    simp [Receipt.exitCode, Receipt.isError, hd, hs]

end WireRevision.Outcome
