/-
Occurrence tables, reference resolution and closed-graph admission.

Modelled: a declared occurrence table; resolution of a typed reference by
occurrence identity, then role, digest and interpretation; a budgeted
traversal from the selected roots over the references each owning reader
enumerates. The theorems characterise exactly which occurrences an admitted
closure contains and show that nothing reachable can be missing, unverified
or removed.

Not modelled: hashing (an occurrence carries `verified`, the result of
comparing supplied bytes with the declared length and SHA-256), the readers
that enumerate references (`deps` is a parameter), paths on a file system,
and the per-family rule on cycles (the traversal expands each occurrence
once, so it terminates on any graph). That the depth at which an occurrence
is first reached is its shortest distance is stated, not proved here.
-/
import WireRevision.Extension
import WireRevision.Outcome

namespace WireRevision.Closure

structure Occ where
  id : Nat
  role : Nat
  digest : Nat
  /-- An admitted owning reader interprets it. `false`: byte custody only. -/
  interpreted : Bool
  /-- Bytes were supplied and equal the declared length and SHA-256. -/
  verified : Bool
  deriving DecidableEq, Repr

structure Ref where
  id : Nat
  role : Nat
  digest : Nat
  /-- The reference needs a target that a reader interprets. -/
  interpreted : Bool
  deriving DecidableEq, Repr

def Ref.accepts (r : Ref) (o : Occ) : Bool :=
  o.role == r.role && o.digest == r.digest && (!r.interpreted || o.interpreted)

/-- Resolution looks the occurrence up by identity and then compares. It
never falls back to another occurrence with the same digest. -/
def resolve (T : List Occ) (r : Ref) : Option Occ :=
  match T.find? (fun o => o.id == r.id) with
  | some o => if r.accepts o then some o else none
  | none => none

theorem resolve_find {T : List Occ} {r : Ref} {o : Occ} (h : resolve T r = some o) :
    T.find? (fun x => x.id == r.id) = some o ∧ r.accepts o = true := by
  unfold resolve at h
  cases hf : T.find? (fun x => x.id == r.id) with
  | none => simp [hf] at h
  | some o' =>
      simp only [hf] at h
      cases ha : r.accepts o' with
      | false => simp [ha] at h
      | true =>
          simp only [ha, if_true, Option.some.injEq] at h
          subst h
          exact ⟨rfl, ha⟩

theorem resolve_sound {T : List Occ} {r : Ref} {o : Occ} (h : resolve T r = some o) :
    o ∈ T ∧ o.id = r.id ∧ o.role = r.role ∧ o.digest = r.digest ∧
      (r.interpreted = true → o.interpreted = true) := by
  obtain ⟨hf, ha⟩ := resolve_find h
  have hmem := List.mem_of_find?_eq_some hf
  have hid := List.find?_some hf
  simp only [Ref.accepts, Bool.and_eq_true, beq_iff_eq, Bool.or_eq_true,
    Bool.not_eq_true'] at ha
  refine ⟨hmem, by simpa using hid, ha.1.1, ha.1.2, ?_⟩
  intro hi
  cases ha.2 with
  | inl h => rw [hi] at h; exact absurd h (by decide)
  | inr h => exact h

/-- An occurrence with another identity is never the result, even when its
role and digest equal the reference's. -/
theorem resolve_not_by_digest {T : List Occ} {r : Ref} {o : Occ}
    (hne : o.id ≠ r.id) : resolve T r ≠ some o := by
  intro h
  exact hne (resolve_sound h).2.1

/-- An opaque occurrence never satisfies a reference that needs interpretation. -/
theorem opaque_never_interprets {T : List Occ} {r : Ref} {o : Occ}
    (hr : r.interpreted = true) (ho : o.interpreted = false) :
    resolve T r ≠ some o := by
  intro h
  have := (resolve_sound h).2.2.2.2 hr
  rw [ho] at this
  exact absurd this (by decide)

/-- Table admission: no two declared occurrences share an identity. -/
def distinctIds : List Occ → Bool
  | [] => true
  | o :: rest => (rest.all fun p => p.id != o.id) && distinctIds rest

/-- In an admitted table every declared occurrence is the one its identity
names: none is shadowed by an earlier declaration. -/
theorem distinctIds_find :
    ∀ (T : List Occ), distinctIds T = true → ∀ o ∈ T,
      T.find? (fun x => x.id == o.id) = some o
  | [], _, o, ho => by simp at ho
  | a :: rest, h, o, ho => by
      simp only [distinctIds, Bool.and_eq_true, List.all_eq_true, bne_iff_ne] at h
      cases List.mem_cons.mp ho with
      | inl heq => subst heq; simp [List.find?]
      | inr hin =>
          have hne : a.id ≠ o.id := fun e => h.1 o hin e.symm
          have hb : (a.id == o.id) = false := by simpa using hne
          simp only [List.find?, hb]
          exact distinctIds_find rest h.2 o hin

theorem distinctIds_injective (T : List Occ) (h : distinctIds T = true)
    (a b : Occ) (ha : a ∈ T) (hb : b ∈ T) (hid : a.id = b.id) : a = b := by
  have h1 := distinctIds_find T h a ha
  have h2 := distinctIds_find T h b hb
  rw [hid] at h1
  rw [h1] at h2
  exact Option.some.inj h2

structure Limits where
  maxNodes : Nat
  maxEdges : Nat
  maxDepth : Nat
  deriving Repr

inductive Refusal where
  | missing (r : Ref)
  | unverified (id : Nat)
  | depth
  | nodeBudget
  | edgeBudget
  deriving DecidableEq, Repr

/-- The references an interpreted occurrence's reader enumerates, one level
deeper. An opaque occurrence has none. -/
def expand (deps : Nat → List Ref) (o : Occ) (depth : Nat) : List (Ref × Nat) :=
  if o.interpreted then (deps o.id).map (fun r => (r, depth + 1)) else []

/-- Budgeted breadth-first traversal. Each processed reference costs one
unit of fuel. The pending references are a queue, so an occurrence is first
reached at its shortest distance from a root and the depth test does not
depend on the order in which references are listed. -/
def close (T : List Occ) (deps : Nat → List Ref) (lim : Limits) :
    Nat → List (Ref × Nat) → List Occ → Except Refusal (List Occ)
  | _, [], seen => .ok seen
  | 0, _ :: _, _ => .error .edgeBudget
  | fuel + 1, (r, depth) :: rest, seen =>
      match resolve T r with
      | none => .error (.missing r)
      | some o =>
          if seen.any (fun s => s.id == o.id) then close T deps lim fuel rest seen
          else if !o.verified then .error (.unverified o.id)
          else if lim.maxDepth < depth then .error .depth
          else if lim.maxNodes ≤ seen.length then .error .nodeBudget
          else close T deps lim fuel (rest ++ expand deps o depth) (o :: seen)

/-- Admit the closure of the selected roots. -/
def admit (T : List Occ) (deps : Nat → List Ref) (lim : Limits) (roots : List Ref) :
    Except Refusal (List Occ) :=
  close T deps lim lim.maxEdges (roots.map (fun r => (r, 0))) []

/-- A budget or capacity was exhausted: the examination could not be carried
out, as opposed to a closure that was examined and found incomplete. -/
def Refusal.preventsExamination : Refusal → Bool
  | .depth => true
  | .nodeBudget => true
  | .edgeBudget => true
  | .missing _ => false
  | .unverified _ => false

/-- The outcome of the `relationship_closure` obligation, or `none` when the
operation is refused. A missing or unverified member is a failed obligation
of a completed examination; an exhausted budget refuses the operation. -/
def closureOutcome : Except Refusal (List Occ) → Option Outcome.CheckOutcome
  | .ok _ => some .pass
  | .error r => if r.preventsExamination then none else some .fail

theorem closureOutcome_pass (result : Except Refusal (List Occ)) :
    closureOutcome result = some .pass ↔ ∃ S, result = .ok S := by
  cases result with
  | ok S => simp [closureOutcome]
  | error r =>
      cases hp : r.preventsExamination <;> simp [closureOutcome, hp]

/-- Reachable from the selected roots through references that resolve. -/
inductive Reach (T : List Occ) (deps : Nat → List Ref) (roots : List Ref) : Occ → Prop where
  | root {r : Ref} {o : Occ} : r ∈ roots → resolve T r = some o → Reach T deps roots o
  | step {o o' : Occ} {r : Ref} : Reach T deps roots o → o.interpreted = true →
      r ∈ deps o.id → resolve T r = some o' → Reach T deps roots o'

def Resolved (T : List Occ) (S : List Occ) (r : Ref) : Prop :=
  ∃ o ∈ S, resolve T r = some o

structure Inv (T : List Occ) (deps : Nat → List Ref) (lim : Limits) (roots : List Ref)
    (pending : List (Ref × Nat)) (seen : List Occ) : Prop where
  rootsDone : ∀ r ∈ roots, (∃ d, (r, d) ∈ pending) ∨ Resolved T seen r
  depsDone : ∀ o ∈ seen, o.interpreted = true → ∀ r ∈ deps o.id,
    (∃ d, (r, d) ∈ pending) ∨ Resolved T seen r
  canonical : ∀ o ∈ seen, T.find? (fun x => x.id == o.id) = some o
  verified : ∀ o ∈ seen, o.verified = true
  count : seen.length ≤ lim.maxNodes
  nodup : seen.Nodup
  seenReach : ∀ o ∈ seen, Reach T deps roots o
  pendingReach : ∀ p ∈ pending, p.1 ∈ roots ∨
    ∃ o, Reach T deps roots o ∧ o.interpreted = true ∧ p.1 ∈ deps o.id

theorem close_nil (T : List Occ) (deps : Nat → List Ref) (lim : Limits) (fuel : Nat)
    (seen : List Occ) : close T deps lim fuel [] seen = .ok seen := by
  cases fuel <;> rfl

theorem any_id_mem {T : List Occ} {seen : List Occ} {o : Occ}
    (hcanon : ∀ s ∈ seen, T.find? (fun x => x.id == s.id) = some s)
    (ho : T.find? (fun x => x.id == o.id) = some o)
    (hany : seen.any (fun s => s.id == o.id) = true) : o ∈ seen := by
  simp only [List.any_eq_true, beq_iff_eq] at hany
  obtain ⟨s, hs, hid⟩ := hany
  have h1 := hcanon s hs
  rw [hid, ho] at h1
  have : o = s := Option.some.inj h1
  rw [this]
  exact hs

theorem close_inv (T : List Occ) (deps : Nat → List Ref) (lim : Limits) (roots : List Ref) :
    ∀ (fuel : Nat) (pending : List (Ref × Nat)) (seen S : List Occ),
      Inv T deps lim roots pending seen →
      close T deps lim fuel pending seen = .ok S → Inv T deps lim roots [] S := by
  intro fuel
  induction fuel with
  | zero =>
      intro pending seen S hinv h
      cases pending with
      | nil =>
          rw [close_nil] at h
          cases h
          exact hinv
      | cons p rest => simp [close] at h
  | succ fuel ih =>
      intro pending seen S hinv h
      cases pending with
      | nil =>
          rw [close_nil] at h
          cases h
          exact hinv
      | cons p rest =>
          obtain ⟨r, depth⟩ := p
          simp only [close] at h
          cases hres : resolve T r with
          | none => simp [hres] at h
          | some o =>
              simp only [hres] at h
              have hfind := (resolve_find hres).1
              have hsound := resolve_sound hres
              have hcanon_o : T.find? (fun x => x.id == o.id) = some o := by
                rw [hsound.2.1]; exact hfind
              have hreach_o : Reach T deps roots o := by
                cases hinv.pendingReach (r, depth) (List.mem_cons_self) with
                | inl hroot => exact Reach.root hroot hres
                | inr hdep =>
                    obtain ⟨o0, hr0, hi0, hd0⟩ := hdep
                    exact Reach.step hr0 hi0 hd0 hres
              cases hany : seen.any (fun s => s.id == o.id) with
              | true =>
                  simp only [hany, if_true] at h
                  have homem : o ∈ seen := any_id_mem hinv.canonical hcanon_o hany
                  apply ih rest seen S _ h
                  refine { hinv with rootsDone := ?_, depsDone := ?_, pendingReach := ?_ }
                  · intro r' hr'
                    cases hinv.rootsDone r' hr' with
                    | inl hp =>
                        obtain ⟨d, hd⟩ := hp
                        cases List.mem_cons.mp hd with
                        | inl heq =>
                            cases heq
                            exact Or.inr ⟨o, homem, hres⟩
                        | inr hin => exact Or.inl ⟨d, hin⟩
                    | inr hdone => exact Or.inr hdone
                  · intro o' ho' hi' r' hr'
                    cases hinv.depsDone o' ho' hi' r' hr' with
                    | inl hp =>
                        obtain ⟨d, hd⟩ := hp
                        cases List.mem_cons.mp hd with
                        | inl heq =>
                            cases heq
                            exact Or.inr ⟨o, homem, hres⟩
                        | inr hin => exact Or.inl ⟨d, hin⟩
                    | inr hdone => exact Or.inr hdone
                  · intro p hp
                    exact hinv.pendingReach p (List.mem_cons_of_mem _ hp)
              | false =>
                  simp only [hany, Bool.false_eq_true, if_false] at h
                  cases hver : o.verified with
                  | false => simp [hver] at h
                  | true =>
                      simp only [hver, Bool.not_true, Bool.false_eq_true, if_false] at h
                      by_cases hdepth : lim.maxDepth < depth
                      · simp [hdepth] at h
                      · simp only [hdepth, if_false] at h
                        by_cases hnodes : lim.maxNodes ≤ seen.length
                        · simp [hnodes] at h
                        · simp only [hnodes, if_false] at h
                          have honot : o ∉ seen := by
                            intro hmem
                            have : seen.any (fun s => s.id == o.id) = true :=
                              List.any_eq_true.mpr ⟨o, hmem, by simp⟩
                            rw [hany] at this
                            exact absurd this (by decide)
                          apply ih (rest ++ expand deps o depth) (o :: seen) S _ h
                          refine
                            { rootsDone := ?_, depsDone := ?_, canonical := ?_,
                              verified := ?_, count := ?_, nodup := ?_,
                              seenReach := ?_, pendingReach := ?_ }
                          · intro r' hr'
                            cases hinv.rootsDone r' hr' with
                            | inl hp =>
                                obtain ⟨d, hd⟩ := hp
                                cases List.mem_cons.mp hd with
                                | inl heq =>
                                    cases heq
                                    exact Or.inr ⟨o, List.mem_cons_self, hres⟩
                                | inr hin =>
                                    exact Or.inl ⟨d, List.mem_append_left _ hin⟩
                            | inr hdone =>
                                obtain ⟨o1, ho1, hr1⟩ := hdone
                                exact Or.inr ⟨o1, List.mem_cons_of_mem _ ho1, hr1⟩
                          · intro o' ho' hi' r' hr'
                            cases List.mem_cons.mp ho' with
                            | inl heq =>
                                subst heq
                                refine Or.inl ⟨depth + 1, List.mem_append_right _ ?_⟩
                                simp only [expand, hi', if_true, List.mem_map]
                                exact ⟨r', hr', rfl⟩
                            | inr hin =>
                                cases hinv.depsDone o' hin hi' r' hr' with
                                | inl hp =>
                                    obtain ⟨d, hd⟩ := hp
                                    cases List.mem_cons.mp hd with
                                    | inl heq =>
                                        cases heq
                                        exact Or.inr ⟨o, List.mem_cons_self, hres⟩
                                    | inr hin2 =>
                                        exact Or.inl ⟨d, List.mem_append_left _ hin2⟩
                                | inr hdone =>
                                    obtain ⟨o1, ho1, hr1⟩ := hdone
                                    exact Or.inr ⟨o1, List.mem_cons_of_mem _ ho1, hr1⟩
                          · intro o' ho'
                            cases List.mem_cons.mp ho' with
                            | inl heq => subst heq; exact hcanon_o
                            | inr hin => exact hinv.canonical o' hin
                          · intro o' ho'
                            cases List.mem_cons.mp ho' with
                            | inl heq => subst heq; exact hver
                            | inr hin => exact hinv.verified o' hin
                          · simp only [List.length_cons]
                            omega
                          · exact List.nodup_cons.mpr ⟨honot, hinv.nodup⟩
                          · intro o' ho'
                            cases List.mem_cons.mp ho' with
                            | inl heq => subst heq; exact hreach_o
                            | inr hin => exact hinv.seenReach o' hin
                          · intro p hp
                            cases List.mem_append.mp hp with
                            | inr hexp =>
                                by_cases hi : o.interpreted = true
                                · simp only [expand, hi, if_true, List.mem_map] at hexp
                                  obtain ⟨r', hr', rfl⟩ := hexp
                                  exact Or.inr ⟨o, hreach_o, hi, hr'⟩
                                · simp [expand, hi] at hexp
                            | inl hrest =>
                                exact hinv.pendingReach p (List.mem_cons_of_mem _ hrest)

theorem inv_initial (T : List Occ) (deps : Nat → List Ref) (lim : Limits) (roots : List Ref) :
    Inv T deps lim roots (roots.map (fun r => (r, 0))) [] where
  rootsDone := fun r hr => Or.inl ⟨0, List.mem_map.mpr ⟨r, hr, rfl⟩⟩
  depsDone := fun o ho => by simp at ho
  canonical := fun o ho => by simp at ho
  verified := fun o ho => by simp at ho
  count := Nat.zero_le _
  nodup := List.nodup_nil
  seenReach := fun o ho => by simp at ho
  pendingReach := fun p hp => by
    obtain ⟨r, hr, rfl⟩ := List.mem_map.mp hp
    exact Or.inl hr

theorem admit_inv {T : List Occ} {deps : Nat → List Ref} {lim : Limits} {roots : List Ref}
    {S : List Occ} (h : admit T deps lim roots = .ok S) : Inv T deps lim roots [] S :=
  close_inv T deps lim roots lim.maxEdges _ [] S (inv_initial T deps lim roots) h

/-- Soundness. An admitted closure contains a resolved, declared, verified
occurrence for every selected root and for every reference that an
interpreted member's reader enumerates; it stays within the node budget and
lists no occurrence twice. -/
theorem admit_sound {T : List Occ} {deps : Nat → List Ref} {lim : Limits} {roots : List Ref}
    {S : List Occ} (h : admit T deps lim roots = .ok S) :
    (∀ r ∈ roots, ∃ o ∈ S, resolve T r = some o) ∧
    (∀ o ∈ S, o.interpreted = true → ∀ r ∈ deps o.id, ∃ o' ∈ S, resolve T r = some o') ∧
    (∀ o ∈ S, o ∈ T ∧ o.verified = true) ∧
    S.length ≤ lim.maxNodes ∧ S.Nodup := by
  have hinv := admit_inv h
  refine ⟨?_, ?_, ?_, hinv.count, hinv.nodup⟩
  · intro r hr
    cases hinv.rootsDone r hr with
    | inl hp => obtain ⟨d, hd⟩ := hp; simp at hd
    | inr hdone => exact hdone
  · intro o ho hi r hr
    cases hinv.depsDone o ho hi r hr with
    | inl hp => obtain ⟨d, hd⟩ := hp; simp at hd
    | inr hdone => exact hdone
  · intro o ho
    exact ⟨List.mem_of_find?_eq_some (hinv.canonical o ho), hinv.verified o ho⟩

/-- The checked set is exactly the set reachable from the selected roots:
nothing reachable is left out and nothing unreachable is reported as checked. -/
theorem admit_exactly_reachable {T : List Occ} {deps : Nat → List Ref} {lim : Limits}
    {roots : List Ref} {S : List Occ} (h : admit T deps lim roots = .ok S) (o : Occ) :
    o ∈ S ↔ Reach T deps roots o := by
  have hsound := admit_sound h
  constructor
  · exact (admit_inv h).seenReach o
  · intro hreach
    induction hreach with
    | root hr hres =>
        obtain ⟨o1, ho1, hr1⟩ := hsound.1 _ hr
        rw [hres] at hr1
        cases hr1
        exact ho1
    | step _ hi hdep hres ihmem =>
        obtain ⟨o1, ho1, hr1⟩ := hsound.2.1 _ ihmem hi _ hdep
        rw [hres] at hr1
        cases hr1
        exact ho1

/-- No two members of an admitted closure share an identity. -/
theorem admit_ids_injective {T : List Occ} {deps : Nat → List Ref} {lim : Limits}
    {roots : List Ref} {S : List Occ} (h : admit T deps lim roots = .ok S)
    (a b : Occ) (ha : a ∈ S) (hb : b ∈ S) (hid : a.id = b.id) : a = b := by
  have hinv := admit_inv h
  have h1 := hinv.canonical a ha
  have h2 := hinv.canonical b hb
  rw [hid] at h1
  rw [h1] at h2
  exact Option.some.inj h2

/-- A selected root that does not resolve refuses the closure. -/
theorem missing_root_refuses {T : List Occ} {deps : Nat → List Ref} {lim : Limits}
    {roots : List Ref} {r : Ref} (hr : r ∈ roots) (hnone : resolve T r = none)
    (S : List Occ) : admit T deps lim roots ≠ .ok S := by
  intro h
  obtain ⟨o, _, hres⟩ := (admit_sound h).1 r hr
  rw [hnone] at hres
  cases hres

/-- An unlisted reference is missing, not a leaf: a reference of a reachable
interpreted occurrence that does not resolve refuses the closure. -/
theorem missing_dependency_refuses {T : List Occ} {deps : Nat → List Ref} {lim : Limits}
    {roots : List Ref} {o : Occ} {r : Ref} (hreach : Reach T deps roots o)
    (hi : o.interpreted = true) (hdep : r ∈ deps o.id) (hnone : resolve T r = none)
    (S : List Occ) : admit T deps lim roots ≠ .ok S := by
  intro h
  have hmem := (admit_exactly_reachable h o).mpr hreach
  obtain ⟨o', _, hres⟩ := (admit_sound h).2.1 o hmem hi r hdep
  rw [hnone] at hres
  cases hres

/-- A reachable occurrence whose bytes were not verified refuses the closure. -/
theorem unverified_refuses {T : List Occ} {deps : Nat → List Ref} {lim : Limits}
    {roots : List Ref} {o : Occ} (hreach : Reach T deps roots o)
    (hver : o.verified = false) (S : List Occ) : admit T deps lim roots ≠ .ok S := by
  intro h
  have hmem := (admit_exactly_reachable h o).mpr hreach
  have := ((admit_sound h).2.2.1 o hmem).2
  rw [hver] at this
  exact absurd this (by decide)

/-- Drop every declaration of one identity from the table. -/
def remove (T : List Occ) (i : Nat) : List Occ := T.filter (fun o => o.id != i)

theorem resolve_remove_ne (T : List Occ) (i : Nat) (r : Ref) (hne : r.id ≠ i) :
    resolve (remove T i) r = resolve T r := by
  have hfind : (remove T i).find? (fun o => o.id == r.id) =
      T.find? (fun o => o.id == r.id) := by
    unfold remove
    rw [List.find?_filter]
    congr 1
    funext a
    by_cases ha : a.id = r.id
    · have : a.id ≠ i := fun e => hne (ha ▸ e)
      simp [ha, hne]
    · simp [ha]
  simp only [resolve, hfind]

theorem resolve_remove_eq (T : List Occ) (i : Nat) (r : Ref) (he : r.id = i) :
    resolve (remove T i) r = none := by
  have hfind : (remove T i).find? (fun o => o.id == r.id) = none := by
    unfold remove
    rw [List.find?_filter, List.find?_eq_none]
    intro a _
    simp [he]
  simp only [resolve, hfind]

/-- A reference that fails to resolve at a root or below a reachable
interpreted occurrence. -/
def Broken (T : List Occ) (deps : Nat → List Ref) (roots : List Ref) : Prop :=
  (∃ r ∈ roots, resolve T r = none) ∨
    ∃ o r, Reach T deps roots o ∧ o.interpreted = true ∧ r ∈ deps o.id ∧ resolve T r = none

theorem broken_refuses {T : List Occ} {deps : Nat → List Ref} {lim : Limits}
    {roots : List Ref} (hb : Broken T deps roots) (S : List Occ) :
    admit T deps lim roots ≠ .ok S := by
  cases hb with
  | inl h =>
      obtain ⟨r, hr, hnone⟩ := h
      exact missing_root_refuses hr hnone S
  | inr h =>
      obtain ⟨o, r, hreach, hi, hdep, hnone⟩ := h
      exact missing_dependency_refuses hreach hi hdep hnone S

theorem reach_after_remove (T : List Occ) (deps : Nat → List Ref) (roots : List Ref)
    (i : Nat) (o : Occ) (hreach : Reach T deps roots o) :
    Broken (remove T i) deps roots ∨ (Reach (remove T i) deps roots o ∧ o.id ≠ i) := by
  induction hreach with
  | @root r o hr hres =>
      by_cases hid : r.id = i
      · exact Or.inl (Or.inl ⟨r, hr, resolve_remove_eq T i r hid⟩)
      · have hres' : resolve (remove T i) r = some o := by
          rw [resolve_remove_ne T i r hid]; exact hres
        refine Or.inr ⟨Reach.root hr hres', ?_⟩
        rw [(resolve_sound hres).2.1]
        exact hid
  | @step o o' r _ hi hdep hres ih =>
      cases ih with
      | inl hb => exact Or.inl hb
      | inr hprev =>
          by_cases hid : r.id = i
          · exact Or.inl (Or.inr ⟨o, r, hprev.1, hi, hdep, resolve_remove_eq T i r hid⟩)
          · have hres' : resolve (remove T i) r = some o' := by
              rw [resolve_remove_ne T i r hid]; exact hres
            refine Or.inr ⟨Reach.step hprev.1 hi hdep hres', ?_⟩
            rw [(resolve_sound hres).2.1]
            exact hid

/-- Scope filtering cannot manufacture completeness. Removing any member of
an admitted closure from the table refuses the same selection, under any
budget: a selected root's dependencies cannot be dropped. -/
theorem removal_refuses {T : List Occ} {deps : Nat → List Ref} {lim lim' : Limits}
    {roots : List Ref} {S : List Occ} (h : admit T deps lim roots = .ok S)
    (o : Occ) (ho : o ∈ S) (S' : List Occ) :
    admit (remove T o.id) deps lim' roots ≠ .ok S' := by
  have hreach := (admit_exactly_reachable h o).mp ho
  cases reach_after_remove T deps roots o.id o hreach with
  | inl hb => exact broken_refuses hb S'
  | inr hkeep => exact absurd rfl hkeep.2

/-- Certificate for families that forbid cycles: a rank that strictly
decreases along every enumerated reference of the closure. -/
def Ranked (T : List Occ) (deps : Nat → List Ref) (S : List Occ) (rank : Nat → Nat) : Prop :=
  ∀ o ∈ S, o.interpreted = true → ∀ r ∈ deps o.id, ∀ o', resolve T r = some o' →
    rank o'.id < rank o.id

/-- The examiner's check of a supplied rank. -/
def rankedCheck (T : List Occ) (deps : Nat → List Ref) (S : List Occ) (rank : Nat → Nat) : Bool :=
  S.all fun o => !o.interpreted || (deps o.id).all fun r =>
    match resolve T r with
    | some o' => decide (rank o'.id < rank o.id)
    | none => true

theorem rankedCheck_sound {T : List Occ} {deps : Nat → List Ref} {S : List Occ}
    {rank : Nat → Nat} (h : rankedCheck T deps S rank = true) : Ranked T deps S rank := by
  intro o ho hi r hr o' hres
  simp only [rankedCheck, List.all_eq_true, Bool.or_eq_true, Bool.not_eq_true'] at h
  cases h o ho with
  | inl hn => rw [hi] at hn; exact absurd hn (by decide)
  | inr hall =>
      have := hall r hr
      simp only [hres, decide_eq_true_eq] at this
      exact this

/-- One or more reference steps inside the closure. -/
inductive Path (T : List Occ) (deps : Nat → List Ref) (S : List Occ) : Occ → Occ → Prop where
  | one {o o' : Occ} {r : Ref} : o ∈ S → o.interpreted = true → r ∈ deps o.id →
      resolve T r = some o' → Path T deps S o o'
  | cons {o o' o'' : Occ} {r : Ref} : o ∈ S → o.interpreted = true → r ∈ deps o.id →
      resolve T r = some o' → Path T deps S o' o'' → Path T deps S o o''

theorem path_rank {T : List Occ} {deps : Nat → List Ref} {S : List Occ} {rank : Nat → Nat}
    (hr : Ranked T deps S rank) {a b : Occ} (hp : Path T deps S a b) :
    rank b.id < rank a.id := by
  induction hp with
  | one ho hi hdep hres => exact hr _ ho hi _ hdep _ hres
  | cons ho hi hdep hres _ ih => exact Nat.lt_trans ih (hr _ ho hi _ hdep _ hres)

/-- A ranked closure has no cycle. -/
theorem ranked_acyclic {T : List Occ} {deps : Nat → List Ref} {S : List Occ}
    {rank : Nat → Nat} (hr : Ranked T deps S rank) (o : Occ) : ¬ Path T deps S o o := by
  intro hp
  exact Nat.lt_irrefl _ (path_rank hr hp)

end WireRevision.Closure
