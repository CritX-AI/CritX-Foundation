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

inductive Quantization where
  | floor | nearest | ceil

def bias (scale : Nat) : Quantization → Nat
  | .floor => 0
  | .nearest => scale / 2
  | .ceil => scale - 1

/-- Natural-number value on the domain where the checked Rust conversion
    succeeds. The Rust gate checks the addition at its maximum timestamp. -/
def convertTimestamp (ns scale : Nat) (q : Quantization) :=
  (ns + bias scale q) / scale

def age (convert : Nat → Nat) (capture current : Nat) :=
  convert current - convert capture

private theorem ordered_ticks {scale : Nat} (pos : 0 < scale) (n : Nat)
    {a b : Quantization} (h : bias scale a ≤ bias scale b) :
    convertTimestamp n scale a ≤ convertTimestamp n scale b ∧
    convertTimestamp n scale b ≤ convertTimestamp n scale a + 1 := by
  have small : bias scale b < scale := by cases b <;> simp [bias] <;> omega
  unfold convertTimestamp
  constructor
  · exact Nat.div_le_div_right (by omega)
  · rw [← Nat.add_div_right _ pos]
    exact Nat.div_le_div_right (by omega)

/-- A fixed bias orders both endpoints in the same direction. Changing
    rounding can therefore increase elapsed age by at most one tick. -/
theorem quantized_age_morphism_sound {scale max_ns horizon ceiling limit : Nat}
    {required supplied : Quantization} (pos : 0 < scale) (domain : max_ns ≤ horizon)
    (limits : limit ≤ ceiling)
    (compatible : limit < ceiling ∨ bias scale supplied = bias scale required ∨
      convertTimestamp max_ns scale required ≤ ceiling) :
    ∀ cap cur, cap ≤ cur → cur ≤ max_ns →
      (cap ≤ horizon ∧ cur ≤ horizon) ∧
      (age (fun n => convertTimestamp n scale supplied) cap cur ≤ limit →
       age (fun n => convertTimestamp n scale required) cap cur ≤ ceiling) := by
  intro cap cur ordered inside
  refine ⟨by omega, ?_⟩
  simp only [age]
  intro elapsed
  rcases compatible with strict | same | bounded
  · rcases Nat.le_total (bias scale supplied) (bias scale required) with h | h <;>
      have lo := ordered_ticks pos cap h <;>
      have hi := ordered_ticks pos cur h <;> omega
  · simp only [convertTimestamp, same] at elapsed ⊢
    exact Nat.le_trans elapsed limits
  · have bound : convertTimestamp cur scale required ≤ convertTimestamp max_ns scale required :=
      Nat.div_le_div_right (Nat.add_le_add_right inside _)
    omega

def floorMicros (ns : Nat) := convertTimestamp ns 1000 .floor
def nearestMicros (ns : Nat) := convertTimestamp ns 1000 .nearest

theorem nearest_breaks_floor_age_gate :
    age nearestMicros 1_000_999 3_001_000 ≤ 2_000 ∧
    age floorMicros 1_000_999 3_001_000 > 2_000 := by decide

end WireRevision.Morphism
