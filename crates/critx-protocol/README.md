# critx-protocol 0.4.0

Use `critx-protocol` when you need to check a proof receipt against a pinned contract or confirm that lifecycle records (plans, runs, verdicts, and release decisions) match the exact artifact bytes you received. For a runnable example that decodes an enveloped proof receipt and verifies its kind, schema, and record ID against a pinned contract, see [Read a pinned proof receipt](https://github.com/CritX-AI/CritX-Foundation/blob/main/README.md#read-a-pinned-proof-receipt) in the root README.

Built over `critx-wire`, `critx-protocol` provides shared lifecycle record codecs, binding validation, and packaged schemas. `formats()` binds each registered record ID to its exact packaged schema bytes. Select the repository, ADD, recipe, measurement, equivalence and review readers explicitly. Identifiers referenced in module and test doc comments are defined in the Foundation repository's `docs/requirements.md`.

Use `contracts` for the policy, test discovery, assurance case, assurance set and examination IDs and Draft 2020-12 schema bytes. `formats()` registers them alongside the standalone evidence schemas. `REFERENCE_FORMATS` lists names outside the registry, including Workflow’s `critx.assurance-set-refresh/1`. Select the expected reader independently of packet profile names.

Use the [Protocol catalog](https://critx.ai/foundation/catalog/) in the [CritX Foundation guide](https://critx.ai/foundation/) to inspect record fields and follow bindings to the original files.

## Requirements and versioning

The crate requires Rust 1.98 or newer. The default feature set is empty; `review` enables the read-only review API. Because canonical JSON bytes depend on the serializer version, `critx-wire` requires `serde_json` 1.0.157 exactly with `float_roundtrip` and `raw_value` enabled. Adopting a newer serializer requires a new `critx-wire` release. Cargo cannot resolve a dependency that requires a later 1.0.x release (for example, `serde_json = "1.0.158"`) or pins a different 1.0.x release. With Cargo resolver 3, Cargo unifies `float_roundtrip` and `raw_value` for normal dependencies that share the same resolved `serde_json` instance, whereas build dependencies and procedural macros resolve features separately.

Before 1.0, a `0.4.z` release only restores the documented contract, while adding or breaking an API or reader increments the second number (for example, `0.5.0`), which Cargo treats as incompatible with `^0.4`. From 1.0 onward, patch releases restore the contract, minor releases add APIs or readers, and major releases may break APIs or drop readers. Changes to schema bytes, canonical encoding, binding meaning, or validation semantics require a new format ID.

## Check an Assurance-Driven Design handoff

An ADD handoff identifies the assurance case, repository graph and supporting evidence by their original bytes. Use `critx_protocol::add::AddBundle` for `critx.add-bundle/2` with the default features. The standalone reader checks the registered bundle shape independently of the lifecycle decoder. One gate may bind recipes, measurements and instrumentation comparisons together.

Start with the [example bundle](tests/golden/add-bundle.json). Its two gates repeat the case and graph bindings. The case, graph, `critx-guidelines.lock`, `Cargo.toml` and `src/lib.rs` produce five inventory entries. Supply the immutable originals separately and check every entry against the selected view.

```rust
use critx_protocol::add::AddBundle;
use critx_wire::{ArtifactSet, Limits, Refusal};

fn check_handoff(
    bytes: &[u8],
    originals: &ArtifactSet<'_>,
    limits: &Limits,
) -> Result<AddBundle, Refusal> {
    let bundle = AddBundle::decode(bytes, limits)?;
    for binding in bundle.all_bindings()? {
        originals.bind_bytes(&binding)?;
    }
    Ok(bundle)
}
```

Workflow can bind ReGen transformation records, reviews, a graph overlay and an infrastructure inventory alongside the required originals. `all_bindings()` rejects conflicting lengths, SHA-256 digests or role formats at one key and returns a key-sorted list for `critx_wire::inventory_bytes`. CERT can check these bytes offline without running the producer. Select the expected policy, required gates and evidence readers independently.

`decode` applies the caller's JSON limits and a 1 MiB ceiling. Use `from_payload` only after a bounded parse that rejects duplicate keys. The [Draft 2020-12 schema](schemas/add-bundle.schema.json) is available as `add::ADD_BUNDLE_SCHEMA`. The reader also checks integer spellings, the policy floor of 1.3.0, strict ordering and trace counts. `encode` validates before emitting canonical JSON.

A deferred gate needs a note beginning with `J-DEFERRED: `. A graph-impact pass requires a nonzero requirement count, both coverage counts equal to that total and zero stale overlay notes. Unresolved challenges preclude a challenge pass. Both `authority_boundary` flags must be false even if every gate passes. Domain acceptance and release authorization under `AoU-5` remain separate human decisions.

## Check repository evidence

Select `repo_graph::RepoGraph` for [`critx.repo-graph/2`](schemas/repo-graph.schema.json) and `repo_graph::GraphOverlay` for [`critx.repo-graph-overlay/1`](schemas/repo-graph-overlay.schema.json). ADD v2 binds the observed graph in `repo_graph`. Include `repo_graph_overlay` whenever declarations contributed. An absent overlay means there are no declarations. The readers reject earlier graph and ADD versions.

Use `decode_with_budget(bytes, limits, &mut remaining)` across the bundle, graph, overlay and any additional repository records. Each successful JSON parse debits the shared node budget once. Stop on the first failure. The readers accept bounded JSON and `encode` emits canonical bytes. For a sealed canonical member, compare its original bytes with that encoding as well as checking the original binding.

Pass the graph and optional overlay to `repo_graph::resolve`. It checks the workspace, endpoints, expanded inputs and containment hierarchy. The resulting view retains the origin of each relation. `repo_graph::trace` computes distinct requirement, implementation and verification sets from observed evidence. Compare these sets and the recomputed stale count with the bundle summary. A pass requires complete scanning, no omitted sources, a nonempty requirement set, both covered sets equal to it and no stale or missing-target notes. An authored link supplies no coverage. Test execution and the choice of evidence remain separate checks.

Use `repo_brief::RepoBrief` for the bounded [repository summary](schemas/repo-brief.schema.json). It records build rules, assurance changes and omissions. For a citation, `span::SessionSpanRef::slice_bytes` checks the half-open byte range and `verify_bytes` hashes that exact slice. `span::verify_batch` checks distinct ranges against caller-supplied originals. No reader opens a repository or executes a build.

## Check a verification recipe

Use `verification::VerificationRecipe::decode(bytes, &limits)` to read [`critx.verification-recipe/1`](schemas/verification-recipe.schema.json) with the default features. The [fixture](tests/golden/verification-recipe.json) covers C, C++ and Rust. The reader applies the caller's JSON limits within 1 MiB, rejects duplicate decoded keys and checks relationships between steps. Call `validate` after constructing a recipe in Rust. `encode` validates before producing canonical JSON. The recipe and its authority boundary omit public Serde deserialization. `all_bindings()` returns the inputs and recorded outputs by key.

A recipe describes up to 256 ordered steps. Each tool takes up to 128 literal arguments and 64 strictly sorted environment names. Each step allows 1,024 input and recorded output bindings combined. Compare the inventory and tool pins against independent expectations. Supply the five observations from one replay to `verification::admit_replay_step`. The library performs no execution, and the recipe's `executed`, `certified` and `authorized` fields must all be false.

## Check a target measurement

Use `measurement::TargetMeasurement::decode(bytes)` for [`critx.target-measurement/1`](schemas/target-measurement.schema.json) (FND-08, criteria `FND-08-01` through `FND-08-03`). The [campaign](tests/golden/target-measurement.json) binds the measured image or simulation model, stimulus and raw sample stream. Match the inventory reference and each entry from `all_bindings()` to the original bytes before examining the samples.

Call `environment_satisfied()` to check the declared minimum. Software-in-the-loop simulation, a hardware-in-the-loop bench and an embedded target satisfy progressively stronger requirements. A campaign below its declared minimum decodes with a negative result from this method. An omitted minimum leaves the examiner's policy in effect.

Check the sequence and timestamp columns, count samples per channel and compare each value with the declared bounds. `measurement::parse_scaled_i64` accepts signed ASCII integers and fixed-point decimals at scales from 1 through 1,000,000,000 in powers of ten. It returns `None` on overflow or excess fractional digits. At scale 100, `12.5` becomes 1,250 and `12.500` is refused.

## Compare instrumented and uninstrumented traces

Use `equivalence::InstrumentationEquivalence::decode(bytes)` for [`critx.instrumentation-equivalence/1`](schemas/instrumentation-equivalence.schema.json) (FND-09, criteria `FND-09-01` through `FND-09-04`). The [paired declaration](tests/golden/instrumentation-equivalence.json) binds distinct builds, a common stimulus corpus and separate traces. It refuses equal build keys or digests, repeated trace keys and declarations of shared mutable control state or control-loop allocation.

Use `equivalence::decode_stimulus_jsonl` for the corpus and `equivalence::decode_trace_jsonl` for each trace. Each stream admits up to 4 MiB and 1–4,096 distinct stimulus IDs. The corpus may contain scenario fields and blank lines. Traces require one closed object per line. Match both ID populations to the corpus before pairing observations. `EquivalenceTraceRow::functionally_equivalent` checks the stimulus, decision, outputs, final state, fault latch and exit code. Assess elapsed time and probe count separately.

Both readers use the default features. Use `decode_with_limits(bytes, &limits)` to narrow the Wire budgets within the 1 MiB declaration ceiling. `validate()`, `encode()` and `all_bindings()` check constructed records too. Both schemas appear in `formats()`. Both readers use `critx_protocol::MeasurementEnvironment`. Use `ChannelBudget::sample_outcome` or `InstrumentationEquivalence::compare_rows` to evaluate one observation. `OutcomeClass::combine` gives failure precedence over unknown and unknown precedence over pass. All authority flags must be false.

## Check a saved review

Enable `features = ["review"]` on `critx-protocol`. Call `review::decode` for `critx.review/1` and `review::Requirements::decode` for `critx.review-requirements/1`. Select requirements independently of the saved review, or derive them from original and baseline views with `review::derive_requirements`. These readers are separate from the lifecycle decoder and the `formats()` schema registry.

`review::check` compares each required item with the supplied originals and reports current judgments by unit and origin. A missing unit, stale judgment, unjudged item, and waiver remain distinct. Use `review::check_published` when revisions must name inventory members directly. `review::route::route_witnesses` compares judgments with the admission and receipt you selected, including the run's source inventory and answer. A witness establishes agreement among supplied records, not reviewer identity or independence.

The [review tests](tests/review.rs) show how to supply originals, check a packet with `review::packet`, and bind a traversal to the exact graph bytes with `review::graph`. The [route tests](tests/review_route.rs) show which substitutions invalidate a witness.

Decoding uses the supplied `critx_wire::Limits`. Requirements admit at most 65,536 units. Line comparison allows 64 MiB of changed pairs, 65,536 changed lines and 33,554,432 work units. `check_with_budget` can lower the 512 MiB location allowance. Graph source sets admit 256 files, 32 MiB per file and 128 MiB total. `ReviewLimits` can lower the graph limits of 32 million steps and 50,000 frontier entries.

## Lifecycle records, profiles, and tailorings

For lifecycle records, `decode(expected, bytes, limits)` checks the closed typed shape, `encode` emits canonical JSON, and `references` distinguishes raw and typed edges while naming their fields. Calling `add_installed_profiles(&mut artifacts)` adds the four packaged originals at `.critx/installed/profiles/<name>/<version>.json` before `ArtifactSet::new`. Validating a profile returns its effective `defaults`, `steps`, `path_floors`, `checks`, and release-root `risk_floor` in `Checked::resolved_profile`; the `change`, `mission`, and `release` roots require the `trace` check, whereas `quick` has no required checks. Any profile under `.critx/installed/` must have the packaged bytes for its exact key even in a view assembled without `add_installed_profiles`, so place custom profiles outside that namespace.

Profiles and plans may record ordered `tailorings` rows containing `rule`, `scope` (naming one or more logical keys), `reason`, `owner_ref`, and `revisit`. A plan's `tailorings` list is frozen at planning as the complete ordered list consisting of the bound profile chain's rows, root first, followed by the plan's own; readers consume this list directly without merging it again. For example, a `delivered_review_family` tailoring might record the reason `J-PLATFORM: The platform has no reviewer from a second family` and the revisit target `Before the next release candidate`.

Both `revisit` and `reason` share the configured JSON string byte limit: `revisit` must be non-blank, and `reason` must start with `J-` followed by uppercase ASCII words joined by hyphens, then `: `, then a non-blank explanation. For tailoring rows, `decode` checks only that members are present and correctly typed, whereas `validate` enforces the class syntax and a non-blank `revisit` across every row it reads, including ancestor profiles and predecessor plans. At planning time, Workflow checks class membership whenever the locked guidelines bytes are available and otherwise reports that membership was not checked.

### Choose the risk class for the affected scope

If a check overlooks missing evidence, consider who relies on the result and whether the team can reverse its effects. Use `consequential` when an error could change an engineering decision but the team can contain and correct it before delivery. For example, a reviewer could miss a defect in a local build and need to repeat the review.

Use `severe` when an error could cause serious harm or have effects that are hard to reverse. The same check warrants `severe` if it determines whether a safety claim goes into a published release. Reassess the class when the scope, audience, or ability to recover changes.

In `critx-protocol` 0.4.0, `risk_class` accepts only `routine`, `consequential`, and `severe`, in increasing order. The `mission` profile defaults to `consequential`. The installed `release` profile and its descendants require `severe` even for a `candidate`; any context with `release_type: "release"` also requires `severe`, regardless of profile. Selecting `severe` alone neither promotes a candidate nor authorizes publication.

Workflow applies path and operation floors when planning. Foundation's schemas and `decode` check the vocabulary; `validate` checks the release constraints and requires review routes for both nonroutine classes. Risk does not set the verification strength of a claim.

## View validation and execution bindings

`validate(expected, (view, key), &views, &limits)` takes original bytes in caller-supplied `ArtifactSet`s mapped by `ViewId`:

- `ViewId::Baseline(plan_key)`: the plan's subjects.
- `Attempt(run_key)`: a run's inputs and outputs.
- `Delivery`: the judged snapshot.

When a tool replaces its own input at the same key, also supply the input inventory and its bodies in `AttemptInputs(run_key)`. A missing baseline never falls back to `Delivery`. Git `observed_commits` record provenance rather than byte bindings.

For rows whose references it follows, `validate` binds `owner_ref` in the declaring record's view. A profile row's original must appear in the view where the profile is read, while a plan row's original must come from the trusted planning base in `ViewId::Baseline(plan_key)`. Predecessor and sibling plans are checked for form only, without binding their `owner_ref` originals.

The judged runs are the run references in `results[*].support`, and only their outputs must match the snapshot. A run may cite a predecessor of the decided plan; supply predecessor originals in the current baseline rather than historical baselines, while still supplying an earlier run's attempt view when validating that run. Supply known sibling plans, verdicts, and decisions by reference in the delivery view; validation covers only the supplied history and does not cover withheld records.

Build and delegate runs require the exact approving `dispatch_basis` whenever risk or profile requires criticism, except for a `delegate` run with activity `critic`. A verdict reads its critic receipt's single `answer` key and falls back to the sole output only when the role is absent; `CRITIC_ANSWER_SCHEMA` defines those original bytes without registering another record format. Build and verify runs always bind a selection, and completed or failed runs also bind a tool receipt. A planless run requires `routine` risk and a profile with none of `plan`, `critic`, or `decide` enabled after inheritance.

`tests/golden/lifecycle/` exemplifies a delegated edit (`repo/src/lib.rs` is `A` in its input view and `B` in its attempt), verification of `B` with a separate `report.json`, critic answer, review binding, and release decision; `tests/lifecycle.rs` constructs the views and validates the authorization from originals. External-format leaves demonstrate byte bindings only and do not establish a product examination, authentic native execution, or release authority.

## Release authorizations and checked outputs

`critx.release-authorization/1` records one effect, whereas [`critx.release-authorization/2`](schemas/release-authorization-v2.schema.json) records an allow or deny for exactly the steps listed in `members`, each with its sealed inventory entries, on one numbered, digest-bound release sheet. The [multi-step allow](tests/golden/lifecycle/multi-step-allow.json) lists the corrections it covers, while the [selected-row denial](tests/golden/lifecycle/row-deny.json) covers no corrections. Matching is exact across the full `(change, step, version, destination, audience)` tuple, with members sorted by step, entries by key, and matches by that tuple in strict lexicographic order; UTC timestamps must use the shortest spelling by omitting trailing fractional zeros and the separator when the fraction is zero.

Supply the release description in the promoted plan's baseline and the environment binding and sealed entries in delivery. `critx.release-description/1` and both versions of `critx.release-train` are Workflow references rather than foundation readers: the release description fixes the train version, so read the train with that version's reader and refuse any answer naming the other version. Validating an answer does not admit a send.

`Checked` returns raw and canonical digests separately. A `bound_only` edge establishes an original's key, length, and digest, leaving passing examination, authentic native answers, reviewer independence, and release permission to product readers and trusted policy.

## Proof receipts and proof coverage

`checks::ProofReceipt::decode` reads a bounded, closed `critx-proof-receipt/1` from supplied bytes; for a native envelope, verify the header against the caller's pinned spec before decoding the proof payload. `ProofReceipt::validate` checks declared shape and relationships without executing a tool or establishing a theorem, and a proof artifact's `id` is not an inventory path.

Kani 0.68.0 verified 12/12 Protocol harnesses and satisfied 40/40 covers. The [0.4.0 assurance case](https://github.com/CritX-AI/CritX-Foundation/blob/main/assurance-case.json) binds [`proofs/results.json`](https://github.com/CritX-AI/CritX-Foundation/blob/main/crates/critx-protocol/proofs/results.json) as observed execution (`Sn58`). The 10 harnesses in [`src/formal.rs`](https://github.com/CritX-AI/CritX-Foundation/blob/main/crates/critx-protocol/src/formal.rs) account for 35 covers across ADD authority, measurement and timing decisions, byte spans, stale notes and repository trace closure. The 2 replay admission harnesses in [`src/verification.rs`](https://github.com/CritX-AI/CritX-Foundation/blob/main/crates/critx-protocol/src/verification.rs) account for the remaining 5 covers.

The 4 finite-table agreement tests in [`tests/formal_agreement.rs`](https://github.com/CritX-AI/CritX-Foundation/blob/main/crates/critx-protocol/tests/formal_agreement.rs) specify independent expectations for gates, replay, environment order, scaled values, channel bounds and paired traces. The assurance case binds their source as design evidence (`Sn48`). Separate JUnit reports identify which tests ran.

The [Wire proof records](https://github.com/CritX-AI/CritX-Foundation/blob/main/crates/critx-wire/proofs/README.md) identify the verified sources and give the bounds of the 158 frozen Kani selections and 4 `wire-root` reruns. The [reference proof](https://github.com/CritX-AI/CritX-Foundation/blob/main/crates/critx-wire/proofs/README.md#ascii-reference-validation) covers ASCII inputs through 257 bytes with field label `field` and a 256-byte limit. Protocol tests exercise the receipt decoder separately.

## Refusals and boundaries

Lifecycle, proof, ADD, verification recipe and saved-review readers return `critx_wire::Refusal`. Match `code` to distinguish unsupported format, malformed input, limit, missing artifact, binding mismatch and invalid relationship. Preserve the typed location and `next` action when forwarding a refusal. A pointer can contain a decoded member name, including control characters. Use `Display` for a bounded, escaped summary rather than parsing it back into a location.

With `review`, distinguish `ReviewError::Invalid` from `LimitExceeded` and `Cancelled`. The latter two leave the computation incomplete; neither establishes eligibility. Inspect `ReviewError::Wire` for the underlying wire error. The libraries do not write logs, set exit status, read ambient files, fetch schemas or grant authority.
