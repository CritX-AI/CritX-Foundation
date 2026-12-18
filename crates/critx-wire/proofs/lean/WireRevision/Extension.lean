/-
Extension regions and policy-read admission.

A document is modelled as its content at every pointer. A read at pointer `r`
observes the whole subtree below `r`. An extension region is the subtree
below its pointer. The theorems say when a read is independent of what an
extension holds.

Modelled: pointers as token lists, the intersection rule (at, below or
above), wildcard and dynamic read patterns, pairwise-disjoint region
ownership, regions confined to permitted locations. Not modelled: JSON
syntax, RFC 6901 escaping, array indices versus member names, how a policy's
read set is extracted from its text, and what a reader does with a value.
-/
namespace WireRevision.Extension

abbrev Token := Nat
abbrev Pointer := List Token

/-- Two pointers meet when one is at, below or above the other. -/
def intersects (p q : Pointer) : Bool := p.isPrefixOf q || q.isPrefixOf p

theorem intersects_iff (p q : Pointer) :
    intersects p q = true ↔ p <+: q ∨ q <+: p := by
  simp [intersects, List.isPrefixOf_iff_prefix]

theorem intersects_comm (p q : Pointer) : intersects p q = intersects q p := by
  simp [intersects, Bool.or_comm]

theorem intersects_self (p : Pointer) : intersects p p = true := by
  simp [intersects]

/-- Content at every pointer. `α` is whatever a node carries. -/
def Doc (α : Type) := Pointer → α

/-- What a read at `r` observes: everything at and below `r`. -/
def sub {α : Type} (d : Doc α) (r : Pointer) : Doc α := fun q => d (r ++ q)

/-- Replace the subtree at `e` by `s`. -/
def overwrite {α : Type} (d : Doc α) (e : Pointer) (s : Doc α) : Doc α :=
  fun p => if e.isPrefixOf p then s (p.drop e.length) else d p

/-- A pointer below `r` lies inside region `e` only if `r` and `e` meet. -/
theorem below_meets {r e q : Pointer} (h : e <+: r ++ q) : intersects r e = true := by
  rw [intersects_iff]
  have hr : r <+: r ++ q := List.prefix_append r q
  cases List.prefix_or_prefix_of_prefix h hr with
  | inl h1 => exact Or.inr h1
  | inr h2 => exact Or.inl h2

/-- Lens law for disjoint pointers: writing an extension does not change
what a read that does not meet it observes. -/
theorem read_unaffected {α : Type} (d s : Doc α) (r e : Pointer)
    (h : intersects r e = false) : sub (overwrite d e s) r = sub d r := by
  funext q
  simp only [sub, overwrite]
  have hnot : e.isPrefixOf (r ++ q) = false := by
    cases hp : e.isPrefixOf (r ++ q) with
    | false => rfl
    | true =>
        have := below_meets (List.isPrefixOf_iff_prefix.mp hp)
        rw [h] at this
        exact absurd this (by decide)
  simp [hnot]

/-- The converse boundary: a read that meets the region can observe the
write. Stated for the read at the region itself. -/
theorem read_at_region_observes {α : Type} (d s : Doc α) (e : Pointer) :
    sub (overwrite d e s) e = s := by
  funext q
  simp [sub, overwrite]

/-- Two documents agree everywhere outside the listed regions. -/
def AgreeOutside {α : Type} (regions : List Pointer) (d d' : Doc α) : Prop :=
  ∀ p, (∀ e ∈ regions, e.isPrefixOf p = false) → d p = d' p

theorem agreeOutside_overwrite {α : Type} (regions : List Pointer) (d s : Doc α)
    (e : Pointer) (he : e ∈ regions) : AgreeOutside regions d (overwrite d e s) := by
  intro p hp
  simp [overwrite, hp e he]

theorem agreeOutside_trans {α : Type} (regions : List Pointer) (a b c : Doc α)
    (hab : AgreeOutside regions a b) (hbc : AgreeOutside regions b c) :
    AgreeOutside regions a c := fun p hp => (hab p hp).trans (hbc p hp)

/-- What a core reader observes when it validates a whole artifact: the
document with every listed region blanked. This is the read set of a
whole-artifact criterion such as `artifact_valid`. -/
def coreView {α : Type} (regions : List Pointer) (blank : α) (d : Doc α) : Doc α :=
  fun p => if regions.any (fun e => e.isPrefixOf p) then blank else d p

/-- A whole-artifact criterion evaluated on the core view returns the same
result for any two documents that differ only inside the listed regions. -/
theorem coreView_invariant {α : Type} (regions : List Pointer) (blank : α) (d d' : Doc α)
    (hagree : AgreeOutside regions d d') :
    coreView regions blank d = coreView regions blank d' := by
  funext p
  simp only [coreView]
  cases h : regions.any (fun e => e.isPrefixOf p) with
  | true => rfl
  | false =>
      simp only [Bool.false_eq_true, if_false]
      apply hagree
      intro e he
      cases hp : e.isPrefixOf p with
      | false => rfl
      | true =>
          have : regions.any (fun e => e.isPrefixOf p) = true :=
            List.any_eq_true.mpr ⟨e, he, hp⟩
          rw [h] at this
          exact absurd this (by decide)

/-- One token of a read pattern: a fixed member, or any member. -/
inductive PTok where
  | key (t : Token)
  | any
  deriving DecidableEq, Repr

/-- A policy read: a pattern of fixed length, or a path the admission step
cannot resolve before evaluation. -/
inductive ReadSpec where
  | pattern (tokens : List PTok)
  | dynamic
  deriving Repr

def PTok.accepts : PTok → Token → Bool
  | .key t, u => t == u
  | .any, _ => true

/-- `r` is one concrete pointer the pattern can read. -/
def instanceOf : List PTok → Pointer → Bool
  | [], [] => true
  | t :: ts, u :: us => t.accepts u && instanceOf ts us
  | _, _ => false

/-- Conservative test: some instance of the pattern could meet `e`. The two
are compared token by token up to the shorter length. -/
def mayIntersect : List PTok → Pointer → Bool
  | [], _ => true
  | _, [] => true
  | t :: ts, u :: us => t.accepts u && mayIntersect ts us

theorem mayIntersect_of_prefix_right :
    ∀ (pat : List PTok) (r e : Pointer), instanceOf pat r = true → r <+: e →
      mayIntersect pat e = true
  | [], _, _, _, _ => by simp [mayIntersect]
  | _ :: _, [], _, h, _ => by simp [instanceOf] at h
  | t :: ts, u :: us, e, h, hpre => by
      obtain ⟨rest, rfl⟩ := hpre
      simp only [instanceOf, Bool.and_eq_true] at h
      simp only [List.cons_append, mayIntersect, Bool.and_eq_true]
      exact ⟨h.1, mayIntersect_of_prefix_right ts us (us ++ rest) h.2
        (List.prefix_append us rest)⟩

theorem mayIntersect_of_prefix_left :
    ∀ (pat : List PTok) (r e : Pointer), instanceOf pat r = true → e <+: r →
      mayIntersect pat e = true
  | [], _, _, _, _ => by simp [mayIntersect]
  | _ :: _, _, [], _, _ => by simp [mayIntersect]
  | _ :: _, [], _ :: _, h, _ => by simp [instanceOf] at h
  | t :: ts, u :: us, v :: vs, h, hpre => by
      obtain ⟨rest, hrest⟩ := hpre
      simp only [List.cons_append, List.cons.injEq] at hrest
      obtain ⟨rfl, rfl⟩ := hrest
      simp only [instanceOf, Bool.and_eq_true] at h
      simp only [mayIntersect, Bool.and_eq_true]
      exact ⟨h.1, mayIntersect_of_prefix_left ts (vs ++ rest) vs h.2
        (List.prefix_append vs rest)⟩

/-- The conservative test is sound: when it says no, no instance of the
pattern meets the region. -/
theorem mayIntersect_sound (pat : List PTok) (r e : Pointer)
    (hinst : instanceOf pat r = true) (hno : mayIntersect pat e = false) :
    intersects r e = false := by
  cases hi : intersects r e with
  | false => rfl
  | true =>
      rw [intersects_iff] at hi
      have : mayIntersect pat e = true := by
        cases hi with
        | inl h => exact mayIntersect_of_prefix_right pat r e hinst h
        | inr h => exact mayIntersect_of_prefix_left pat r e hinst h
      rw [hno] at this
      exact absurd this (by decide)

/-- A pointer the read specification may select. A dynamic read may select
any pointer. -/
def ReadSpec.selects : ReadSpec → Pointer → Prop
  | .pattern tokens, r => instanceOf tokens r = true
  | .dynamic, _ => True

/-- Admission of one read against the regions whose reader is not admitted.
A dynamic read is admitted only when there is no such region. -/
def admitRead (unadmitted : List Pointer) : ReadSpec → Bool
  | .pattern tokens => unadmitted.all fun e => !mayIntersect tokens e
  | .dynamic => unadmitted.isEmpty

def admitPolicy (reads : List ReadSpec) (unadmitted : List Pointer) : Bool :=
  reads.all (admitRead unadmitted)

/-- An admitted read never meets an unadmitted region. -/
theorem admitted_read_disjoint (unadmitted : List Pointer) (spec : ReadSpec)
    (hadm : admitRead unadmitted spec = true) (r : Pointer) (hsel : spec.selects r) :
    ∀ e ∈ unadmitted, intersects r e = false := by
  intro e he
  cases spec with
  | pattern tokens =>
      simp only [admitRead, List.all_eq_true, Bool.not_eq_true'] at hadm
      exact mayIntersect_sound tokens r e hsel (hadm e he)
  | dynamic =>
      simp only [admitRead, List.isEmpty_iff] at hadm
      subst hadm
      simp at he

/-- Non-interference. Under an admitted policy, every read observes the same
content in any two documents that differ only inside unadmitted extension
regions. An evaluation that is a function of its reads therefore returns the
same result for both. -/
theorem admitted_policy_noninterference {α : Type} (reads : List ReadSpec)
    (unadmitted : List Pointer) (d d' : Doc α)
    (hadm : admitPolicy reads unadmitted = true)
    (hagree : AgreeOutside unadmitted d d') :
    ∀ spec ∈ reads, ∀ r, spec.selects r → sub d r = sub d' r := by
  intro spec hspec r hsel
  have hread : admitRead unadmitted spec = true := by
    simp only [admitPolicy, List.all_eq_true] at hadm
    exact hadm spec hspec
  have hdis := admitted_read_disjoint unadmitted spec hread r hsel
  funext q
  simp only [sub]
  apply hagree
  intro e he
  cases hp : e.isPrefixOf (r ++ q) with
  | false => rfl
  | true =>
      have := below_meets (List.isPrefixOf_iff_prefix.mp hp)
      rw [hdis e he] at this
      exact absurd this (by decide)

/-- The refusal direction: a policy with a read whose pattern may meet an
unadmitted region is not admitted. -/
theorem meeting_read_refuses (reads : List ReadSpec) (unadmitted : List Pointer)
    (tokens : List PTok) (e : Pointer) (hspec : ReadSpec.pattern tokens ∈ reads)
    (he : e ∈ unadmitted) (hmeet : mayIntersect tokens e = true) :
    admitPolicy reads unadmitted = false := by
  cases h : admitPolicy reads unadmitted with
  | false => rfl
  | true =>
      simp only [admitPolicy, List.all_eq_true] at h
      have := h _ hspec
      simp only [admitRead, List.all_eq_true, Bool.not_eq_true'] at this
      rw [this e he] at hmeet
      exact absurd hmeet (by decide)

theorem dynamic_read_refuses (reads : List ReadSpec) (unadmitted : List Pointer)
    (e : Pointer) (hspec : ReadSpec.dynamic ∈ reads) (he : e ∈ unadmitted) :
    admitPolicy reads unadmitted = false := by
  cases h : admitPolicy reads unadmitted with
  | false => rfl
  | true =>
      simp only [admitPolicy, List.all_eq_true] at h
      have := h _ hspec
      simp only [admitRead, List.isEmpty_iff] at this
      subst this
      simp at he

/-- Declared regions own disjoint parts of the document. -/
def disjointRegions : List Pointer → Bool
  | [] => true
  | e :: rest => (rest.all fun f => !intersects e f) && disjointRegions rest

theorem disjointRegions_pairwise :
    ∀ (regions : List Pointer), disjointRegions regions = true →
      regions.Pairwise fun a b => intersects a b = false
  | [], _ => List.Pairwise.nil
  | e :: rest, h => by
      simp only [disjointRegions, Bool.and_eq_true, List.all_eq_true,
        Bool.not_eq_true'] at h
      exact List.Pairwise.cons h.1 (disjointRegions_pairwise rest h.2)

/-- A declared region lies inside a location the core schema permits. -/
def withinPermitted (permitted : List Pointer) (e : Pointer) : Bool :=
  permitted.any fun p => p.isPrefixOf e

/-- A region inside a permitted location meets no core field that the
permitted locations stay clear of. -/
theorem region_clear_of_core (permitted core : List Pointer) (e : Pointer)
    (hwithin : withinPermitted permitted e = true)
    (hclear : ∀ p ∈ permitted, ∀ c ∈ core, intersects p c = false) :
    ∀ c ∈ core, intersects e c = false := by
  intro c hc
  simp only [withinPermitted, List.any_eq_true] at hwithin
  obtain ⟨p, hp, hpe⟩ := hwithin
  have hpe' : p <+: e := List.isPrefixOf_iff_prefix.mp hpe
  cases hi : intersects e c with
  | false => rfl
  | true =>
      rw [intersects_iff] at hi
      have hmeet : intersects p c = true := by
        rw [intersects_iff]
        cases hi with
        | inl hec => exact Or.inl (List.IsPrefix.trans hpe' hec)
        | inr hce =>
            cases List.prefix_or_prefix_of_prefix hpe' hce with
            | inl h => exact Or.inl h
            | inr h => exact Or.inr h
      rw [hclear p hp c hc] at hmeet
      exact absurd hmeet (by decide)

/-- An extension written inside a permitted location leaves every protected
core field as it was. -/
theorem extension_preserves_core {α : Type} (permitted core : List Pointer)
    (d s : Doc α) (e : Pointer) (hwithin : withinPermitted permitted e = true)
    (hclear : ∀ p ∈ permitted, ∀ c ∈ core, intersects p c = false) :
    ∀ c ∈ core, sub (overwrite d e s) c = sub d c := by
  intro c hc
  apply read_unaffected
  rw [intersects_comm]
  exact region_clear_of_core permitted core e hwithin hclear c hc

inductive Classification where
  | annotationOnly
  | required
  deriving DecidableEq, Repr

structure Declaration where
  extension : Nat
  classification : Classification
  region : Pointer
  readerAdmitted : Bool
  deriving Repr

/-- What the admitted catalog and the owning root say about one extension. -/
structure Contract where
  extension : Nat
  classification : Classification
  deriving Repr

/-- A declaration agrees with its contract, lies in a permitted location,
and a required extension has an admitted reader. -/
def admitDeclaration (permitted : List Pointer) (contracts : List Contract)
    (decl : Declaration) : Bool :=
  withinPermitted permitted decl.region &&
    (contracts.any fun c =>
      c.extension == decl.extension && c.classification == decl.classification) &&
    (decl.classification != .required || decl.readerAdmitted)

/-- Every extension the owning root requires has a declaration. -/
def requiredPresent (requiredIds : List Nat) (decls : List Declaration) : Bool :=
  requiredIds.all fun id => decls.any fun d =>
    d.extension == id && d.classification == .required

/-- The admitted catalog holds one contract per extension identifier. -/
def distinctContracts : List Contract → Bool
  | [] => true
  | c :: rest => (rest.all fun other => other.extension != c.extension) && distinctContracts rest

theorem distinctContracts_unique :
    ∀ (contracts : List Contract), distinctContracts contracts = true →
      ∀ a ∈ contracts, ∀ b ∈ contracts, a.extension = b.extension →
        a.classification = b.classification
  | [], _, a, ha, _, _, _ => by simp at ha
  | c :: rest, h, a, ha, b, hb, hext => by
      simp only [distinctContracts, Bool.and_eq_true, List.all_eq_true, bne_iff_ne] at h
      cases List.mem_cons.mp ha with
      | inl hac =>
          cases List.mem_cons.mp hb with
          | inl hbc => rw [hac, hbc]
          | inr hbr => subst hac; exact absurd hext.symm (h.1 b hbr)
      | inr har =>
          cases List.mem_cons.mp hb with
          | inl hbc => subst hbc; exact absurd hext (h.1 a har)
          | inr hbr => exact distinctContracts_unique rest h.2 a har b hbr hext

def admitDeclarations (permitted : List Pointer) (contracts : List Contract)
    (requiredIds : List Nat) (decls : List Declaration) : Bool :=
  distinctContracts contracts && decls.all (admitDeclaration permitted contracts) &&
    disjointRegions (decls.map (·.region)) && requiredPresent requiredIds decls

/-- No downgrade: an admitted declaration carries the classification of the
one contract its extension has. Admission itself refuses a catalog with two
contracts for one extension. -/
theorem no_downgrade (permitted : List Pointer) (contracts : List Contract)
    (requiredIds : List Nat) (decls : List Declaration)
    (hadm : admitDeclarations permitted contracts requiredIds decls = true) :
    ∀ d ∈ decls, ∀ c ∈ contracts, c.extension = d.extension →
      d.classification = c.classification := by
  intro d hd c hc hext
  simp only [admitDeclarations, Bool.and_eq_true, List.all_eq_true] at hadm
  have hunique := distinctContracts_unique contracts hadm.1.1.1
  have hdecl := hadm.1.1.2 d hd
  simp only [admitDeclaration, Bool.and_eq_true, List.any_eq_true, beq_iff_eq] at hdecl
  obtain ⟨c', hc', hext', hclass'⟩ := hdecl.1.2
  rw [← hclass']
  exact hunique c' hc' c hc (hext'.trans hext.symm)

/-- Two contracts for one extension refuse admission, whatever is declared. -/
theorem ambiguous_contract_refuses (permitted : List Pointer) (contracts : List Contract)
    (requiredIds : List Nat) (decls : List Declaration) (a b : Contract)
    (ha : a ∈ contracts) (hb : b ∈ contracts) (hext : a.extension = b.extension)
    (hdiff : a.classification ≠ b.classification) :
    admitDeclarations permitted contracts requiredIds decls = false := by
  cases h : admitDeclarations permitted contracts requiredIds decls with
  | false => rfl
  | true =>
      simp only [admitDeclarations, Bool.and_eq_true] at h
      exact absurd (distinctContracts_unique contracts h.1.1.1 a ha b hb hext) hdiff

/-- Removing the declaration of a required extension refuses admission. -/
theorem missing_required_refuses (permitted : List Pointer) (contracts : List Contract)
    (requiredIds : List Nat) (decls : List Declaration) (id : Nat)
    (hreq : id ∈ requiredIds) (hmissing : ∀ d ∈ decls, d.extension ≠ id) :
    admitDeclarations permitted contracts requiredIds decls = false := by
  cases h : admitDeclarations permitted contracts requiredIds decls with
  | false => rfl
  | true =>
      simp only [admitDeclarations, Bool.and_eq_true] at h
      have hp := h.2
      simp only [requiredPresent, List.all_eq_true, List.any_eq_true,
        Bool.and_eq_true, beq_iff_eq] at hp
      obtain ⟨d, hd, hext, _⟩ := hp id hreq
      exact absurd hext (hmissing d hd)

/-- An admitted required declaration has an admitted reader. -/
theorem required_has_reader (permitted : List Pointer) (contracts : List Contract)
    (requiredIds : List Nat) (decls : List Declaration)
    (hadm : admitDeclarations permitted contracts requiredIds decls = true) :
    ∀ d ∈ decls, d.classification = .required → d.readerAdmitted = true := by
  intro d hd hclass
  simp only [admitDeclarations, Bool.and_eq_true, List.all_eq_true] at hadm
  have hdecl := hadm.1.1.2 d hd
  simp only [admitDeclaration, Bool.and_eq_true] at hdecl
  have := hdecl.2
  simpa [hclass] using this

end WireRevision.Extension
