/- Range inclusion and integer endpoint conversion for imported contracts. -/
namespace WireRevision.Morphism

structure Range where
  minInput : Int
  maxInput : Int
  minOutput : Int
  maxOutput : Int

def calls (r : Range) (x : Int) := r.minInput ≤ x ∧ x ≤ r.maxInput
def provides (r : Range) (x y : Int) :=
  calls r x → r.minOutput ≤ y ∧ y ≤ r.maxOutput
def requires (r : Range) (x y : Int) :=
  calls r x ∧ r.minOutput ≤ y ∧ y ≤ r.maxOutput

def compatible (consumer provider : Range) : Bool :=
  provider.minInput ≤ consumer.minInput && consumer.maxInput ≤ provider.maxInput &&
  consumer.minOutput ≤ provider.minOutput && provider.maxOutput ≤ consumer.maxOutput

theorem range_morphism_sound (consumer provider : Range)
    (h : compatible consumer provider = true) :
    ∀ x y, calls consumer x → provides provider x y → requires consumer x y := by
  simp only [compatible, Bool.and_eq_true, decide_eq_true_eq] at h
  intro x y call offer
  have domain : calls provider x := by unfold calls at *; omega
  have output := offer domain
  exact ⟨call, by omega⟩

def floorMicros (ns : Nat) := ns / 1000
def nearestMicros (ns : Nat) := (ns + 500) / 1000
def age (convert : Nat → Nat) (capture current : Nat) :=
  convert current - convert capture

theorem nearest_breaks_floor_age_gate :
    age nearestMicros 1_000_999 3_001_000 ≤ 2_000 ∧
    age floorMicros 1_000_999 3_001_000 > 2_000 := by decide

end WireRevision.Morphism
