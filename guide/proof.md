# Examine verification and target evidence

To assess a reported result offline, match the supplied originals to an independently selected inventory. A recipe identifies the expected work. A measurement campaign ties observations to the environment in which the software ran. Paired traces let you check whether probes changed the recorded behavior.

```regen-diagram
{
  "format": "regen.diagram/1",
  "id": "offline-evidence",
  "title": "Offline examination",
  "description": "Examine recorded evidence without executing a supplied binary.",
  "root": "evidence",
  "interactive": false,
  "views": [{
    "id": "evidence",
    "title": "Evidence for one revision",
    "description": "The examiner chooses the inventory, readers, and obligations independently of the records.",
    "layout": {"kind": "architecture", "direction": "right"},
    "size": "fit",
    "nodes": [
      {"id": "recipe", "label": "Verification recipe"},
      {"id": "campaign", "label": "Measurement campaign"},
      {"id": "pair", "label": "Paired builds"},
      {"id": "reports", "label": "Reports & proof receipts"},
      {"id": "samples", "label": "Sample counts & channel limits"},
      {"id": "traces", "label": "Paired trace comparison"},
      {"id": "inventory", "label": "Selected inventory & policy"},
      {"id": "bindings", "label": "Match original bindings"},
      {"id": "examine", "label": "Offline examination", "focal": true}
    ],
    "edges": [
      {"id": "outputs", "from": "recipe", "to": "reports"},
      {"id": "stream", "from": "campaign", "to": "samples"},
      {"id": "stimuli", "from": "pair", "to": "traces"},
      {"id": "result", "from": "reports", "to": "examine"},
      {"id": "observations", "from": "samples", "to": "examine"},
      {"id": "equivalence", "from": "traces", "to": "examine"},
      {"id": "requirements", "from": "inventory", "to": "bindings"},
      {"id": "matched", "from": "bindings", "to": "examine"}
    ]
  }]
}
```

## Declare the work

The `critx.verification-recipe/1` reader (FND-07) supports three onboarding modes. In a greenfield project, define the steps alongside the requirements. For a migrated project, map existing commands and report formats to steps. For a zero-footprint external overlay, keep the recipe and inventory outside the project and direct all replay writes to an isolated workspace. The source checkout stays unchanged.

Link each step to requirement or goal IDs. Specify the language, verification method, requested strength and expected outputs. Preserve the argument order and keep each argument in its own string. The environment list contains names only. Choose the executable, permitted arguments, environment values and readers from trusted configuration independently of the recipe.

| Method | Driver identifiers | Evidence to examine |
| --- | --- | --- |
| Tests | `cargo-nextest`, `cargo-test`, `ctest`, `gtest` | Compare the expected test population with discovered and completed tests. Check reports for failures and skips. |
| Static analysis | `clippy`, `clang-tidy`, `cppcheck` | Check the selected files, enabled rules and reported findings. |
| Model checking | `kani`, `cbmc` | Require formal obligations at V4 or V5. Check the bound, unwinding assertions and reachability results. |
| Theorem proving | `frama-c-wp`, `lean`, `z3` | Require formal obligations at V5. Check assumptions and axioms, then verify the mechanical tie to the implementation over the claimed domain. |

The [schema](file-verification-recipe-schema.md) also names `miri` for interpreter checks and `custom-pinned` for a custom adapter. The latter requires an executable SHA-256. A digest supplied in a recipe still needs comparison with a trusted pin.

## Examine the originals offline

Select `critx_protocol::verification::VerificationRecipe::decode` explicitly. It checks the [reader limits](limits.md), closed objects, tool declarations and step relationships. The fields `executed`, `certified` and `authorized` must all be false. The requested strength carries no proof credit.

For an offline CERT examination, bind the recipe and its `critx.inventory/1` reference to independently selected originals. Use `all_bindings()` to match each input and each optional `recorded` output by logical key, length and SHA-256. A repeated original appears once, even when several steps use it. Read the matched reports under the expected contracts. This examination requires no producer execution.

## Check a measurement campaign

Use [`TargetMeasurement::decode`](file-measurement-rs.md) for [`critx.target-measurement/1`](file-target-measurement-schema.md) (FND-08). Compare the artifact, stimulus and sample stream from `all_bindings()` against the selected inventory. Confirm that the target ID and clock domain describe the run under examination.

Both measurement and trace comparison use `critx_protocol::MeasurementEnvironment` to order three tiers by execution fidelity (FM-PROT-02). The wire names come from cyber-physical qualification (`SIL < HIL < target`). The same order applies to systems software, cloud services, compiler runners and desktop applications.

| Execution tier, lowest first | Rust variant and wire token | Examples |
| --- | --- | --- |
| Synthetic or emulated environment | `SilSimulation` / `"sil_simulation"` | Host simulation, mock harness, container sandbox or instruction-set emulator |
| Representative integration bench or staging environment | `HilBench` / `"hil_bench"` | Hardware-in-the-loop rig, dedicated staging service or reference runner on a virtual machine |
| Qualified deployment target | `EmbeddedTarget` / `"embedded_target"` | Production embedded controller, host with the target silicon and operating system or qualified production node |

Establish which tier the run represents under the selected policy. Each tier satisfies its own minimum and every lower minimum. Check `environment_satisfied()` against the declared minimum before crediting a result. A weaker campaign still decodes so the examiner can report the gap. If the declaration omits a minimum, apply the independently selected policy.

Read the raw CSV or JSONL using the declared sequence, timestamp and channel columns. Check sample order, clock continuity and the minimum sample count for each channel. Convert each decimal with `parse_scaled_i64`. Pass the scaled integer, observed environment and selected minimum to `ChannelBudget::sample_outcome` for the inclusive range check. The helper rejects overflow and excess precision. Keep a conversion refusal distinct from an observed value outside the budget.

### Example of a response-time limit

The [bench campaign](file-target-measurement.md) specifies at least two samples and an upper limit of 1,250 at scale 100. The second value in the [sample stream](file-measurement-logs-samples.md), `12.50` microseconds, meets the limit. A value of `12.51` would exceed it. The [conversion tests](file-target-measurement-rs.md) also cover both signed 64-bit endpoints.

## Compare two builds with the same stimuli

Use [`InstrumentationEquivalence::decode`](file-equivalence-rs.md) for [`critx.instrumentation-equivalence/1`](file-instrumentation-equivalence-schema.md) (FND-09). The builds need distinct keys and digests. The two traces need distinct keys even when their bytes agree. Check the declared probe sink and confirm that the implementation avoids mutable control state shared with probes and allocation in the control loop.

1. Match the builds, stimulus corpus and traces from `all_bindings()` against the inventory. Check the required environment.
2. Read the corpus with `decode_stimulus_jsonl` and each trace with `decode_trace_jsonl`. Require the same stimulus IDs in both traces and the corpus. Each reader rejects duplicates within its own stream.
3. Pair rows by stimulus ID. `functionally_equivalent` compares the ID, decision, outputs, final state, latched fault and exit code. A missing row leaves that comparison open.
4. Call `InstrumentationEquivalence::compare_rows` with the baseline row first. The baseline must meet the deadline. The instrumented run must also meet it when `require_instrumented_within_deadline` is true. Charge only positive overhead. A faster instrumented run costs zero. Equality with either limit passes that check.

Equal build digests refuse comparison. With a timing budget, a missing elapsed time leaves the timing obligation open unless an observed breach already establishes failure. Without a budget the comparison evaluates behavior and environment alone. Apply any stricter policy requirements before crediting a result.

The [paired declaration](file-instrumentation-equivalence.md) binds two build images and their synthetic traces. For the same load step, the [baseline trace](file-equivalence-logs-base.md) records 10 microseconds and the [instrumented trace](file-equivalence-logs-traced.md) records 12. The two-microsecond overhead meets the declared limit.

The [comparison tests](file-instrumentation-equivalence-rs.md) vary the observations independently. Agreement covers the recorded stimuli. It establishes neither worst-case execution time nor target qualification.

## Interpret the decision

For each obligation, `OutcomeClass::combine` takes the maximum under `Pass < Unknown < Fail`. When the policy requires deployment evidence, a passing channel or timing check in simulation or staging yields `Unknown`. An observed functional mismatch or budget violation yields `Fail` at every tier, even if another observation is missing.

| Result | Decisive observation |
| --- | --- |
| `Fail` | An observed sample exceeds an inclusive bound, behavior diverges or a timing limit is breached. A weaker environment cannot hide the failure. |
| `Unknown` | No observed check failed, but the environment is too weak or a required observation is missing. |
| `Pass` | All selected observations agree, stay within budget and satisfy the required environment. |

A single sample or row covers only that observation. Check the population and add any missing obligations before combining results. The [shared decoder](file-evidence-rs.md) requires every authority flag to be present and false. A passing gate, successful replay or passing observation cannot qualify a target, certify a result or authorize release.

### Scope of the mechanical checks

The [verification strategy and formalizations](verification-strategy.md) relate each decision to its harnesses, finite tables and assurance goals.

Kani 0.68.0 verified 12/12 Protocol harnesses and satisfied 40/40 covers. The [Protocol receipt](file-protocol-kani-results.md) records the source digests, unwind bounds, verification times and cover counts. The 10 decision harnesses in [`formal.rs`](file-formal-rs.md) account for 35 covers. The 2 replay harnesses in [`verification.rs`](file-verification-rs.md) account for 5, including the cases in which an unwinding or axiom check is missing.

For FND-10 the bounded proofs cover the checked span range, the four annotation states and their contribution to the stale count, the graph-impact predicate and the shared two-flag authority boundary. The span check quantifies over unsigned 64-bit offsets, nonzero lengths and machine-sized source lengths. It compares the checked result to widened arithmetic. Kani takes digest equality, scan completeness and coverage equality as observations.

The [repository scenarios](file-repository-rs.md) and [limit tests](file-repository-bounds-rs.md) exercise parsing and the derivation of those observations. The codec fuzz target checks that decoding canonical bytes and encoding again preserves them. These checks leave the correctness of a producer's scan and the authenticity of supplied bytes to the examiner.

The decision functions operate on supplied facts without allocation. The harnesses specify both authority widths, the three-level order, outcome priority, inclusive signed limits and optional 64-bit timing observations. Timing uses saturating subtraction in production and widened addition in the harness. Digest equality and functional agreement enter the decision as Boolean observations.

For a valid decimal scale, each factor of ten adds one trailing zero bit. The conversion applies that many checked shifts by a decimal place. The harnesses quantify over every unsigned 64-bit value for scale membership and every pair of signed 64-bit inputs for one decimal shift. They assert strict order when both results fit. The composition check uses all ten scales for every signed 8-bit coefficient and both signed 64-bit endpoints.

The 4 finite-table agreement tests in [`formal_agreement.rs`](file-formal-agreement-rs.md) enumerate the authority bits, three gate statuses, 32 replay inputs, outcome pairs and environment triples. Timing combinations include absent readings, zero through three microseconds and the unsigned maximum, with every positive deadline in that set, every overhead limit, both deadline policies and an omitted budget. Channel checks include one-sided limits and the first values on either side of each signed overflow boundary.

The [assurance case](assurance.md) binds the Protocol receipt as evidence that Kani ran the decision and replay harnesses. The finite tables and [reader tests](file-instrumentation-equivalence-rs.md) specify checks on decisions and the extraction of observations from bytes. Use JUnit reports to establish which tests ran.

Wire has two input manifests. The [frozen inputs](file-inputs-sha256.md) apply to the [158 Kani selections](file-kani-tsv.md). On the [replay inputs](file-replay-inputs-sha256.md), Kani verified 4/4 harnesses and satisfied 13/13 covers. The [Wire replay receipt](file-kani-replay-covers.md) records the witnesses for one node-budget transition and for custody checks over zero to eight artifacts.

The replay manifest also lists the [partition](file-wire-kernel-partition.md) and [contract](file-wire-kernel-morphism.md) sources. The receipt contains no verdict for their ten harnesses. The [proposal tests](file-reduction-proposal-rs.md) check the reader separately, including preservation of an incompatible age gate.

## Compare an independent replay

A trusted runner can repeat a selected step in an isolated workspace. Pass the approved argument vector directly to the pinned tool, enforce the timeout and collect each role at its `output_relpath`. Compare the result with the supplier's `recorded` original under the selected comparison policy. If a required original is missing, parity remains unestablished.

Call `admit_replay_step` with observations from that same run. It returns the first failure in order of input integrity, tool match, successful completion, formal obligations and output parity. Only five positive observations produce `Pass`. Treat a required check with no result as false. The examiner determines which checks apply and cannot waive them on the strength of the recipe.

### Example from the C, C++ and Rust fixture

The [external overlay](file-verification-recipe.md) pairs Cppcheck with CBMC on C and CTest with Clang-Tidy on C++. For the CTest step, compare the supplier's `supplier/ctest.xml` with `out/ctest.xml` from the replay. The [test](file-verification-recipe-rs.md) changes the test count from one to zero without changing the report length. The digest changes and the verdict is `ParityMismatch`.

The Rust steps specify Nextest, Kani and a Lean proof with a separate agreement output. Follow the [recipe inventory](file-recipe-inventory.md) to the [Rust source](file-recipe-src-lib.md), [Lean input](file-recipe-proof-limit.md) and [recorded CTest report](file-recipe-supplier-ctest.md). Matching these files establishes byte identity. Proof credit requires a separate result.

## Read the proof receipt

For a standalone `critx-proof-receipt/1`, use `ProofReceipt::decode`. For a native envelope, `ProofReceipt::decode_native` checks the expected kind and schema and compares `record_id` with the embedded receipt's `id`. `ReleaseBinding::Independent` expects no release binding. An empty capability list refuses a header that requires additional capabilities.

```regen-include
proof
```

Inspect `statement`, `tool`, `execution` and `disposition` in the [sample receipt](file-proof.md). Its disposition is `unknown`, so the theorem name establishes no proof. Resolve artifact IDs through their bindings before comparing originals. Decoding the receipt runs no checker.

[Compare the assurance goals](assurance.md) with the design evidence they cite.
