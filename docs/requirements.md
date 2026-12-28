# Foundation requirements

Foundation links each requirement to its implementing modules and tests using the [verification strengths](https://critx.ai/guidelines/assurance/#verification-strength) defined in the CritX development guidelines. The [Wire proof runs](../crates/critx-wire/proofs/README.md) document the bounds and assumptions behind the proof results.

<details>
<summary>Trace audit and requirement import</summary>

Run `python3 ci/check_trace.py` to check module (`Implements:`) and test (`Verifies:`) links for all 33 criteria in `FND-01` through `FND-09` across verification strengths `V2`–`V5`. The checker maps proof-bound Wire modules to Foundation IDs without changing the source bytes.

Add `--regen REGEN_BIN --cert CERT_BIN` to import the tables with ReGen and check each mapped ID and strength. The mapping keeps the two-digit group and removes padding from the ordinal. For example, `FND-01-1` maps to `REQ-FND01-1` and `FND-08-01` to `REQ-FND08-1`. The authored IDs stay unchanged in the tables and Rust tags. CritX CERT audits the scratch inventory, including the mapped sources, and checks the imported set's source and mapping bindings.

</details>

## Scope of the Protocol checks

Protocol defines 9 Kani harnesses with 28 `kani::cover!` sites. [`formal.rs`](../crates/critx-protocol/src/formal.rs) defines 7 harnesses with 23 sites for authority flags, environment order, decimal scaling, channel comparisons and paired timing decisions. [`verification.rs`](../crates/critx-protocol/src/verification.rs) defines 2 harnesses with 5 sites for replay admission and required formal checks.

The 4 [finite-table agreement tests](../crates/critx-protocol/tests/formal_agreement.rs) enumerate the observation and numeric domains in the [proof guide](../guide/proof.md). These checks assume independently selected obligations and correctly paired observations. The assurance case binds their design. Kani and JUnit run receipts would establish execution. Protocol criteria retain their test-based strength.

## Requirements by group

### `FND-01` — Byte bindings, flat inventories, and view resolution

Wire identifies each original by logical key, byte length, and SHA-256 digest. Protocol resolves each reference it follows in the designated baseline, attempt, or delivery view.

Tagged modules: `critx-wire::artifacts`, `critx-wire::inventory`, `critx-protocol::validate`

| ID | Shall | Acceptance | Strength |
| --- | --- | --- | --- |
| FND-01-1 | Bindings shall distinguish equal-length, semantically equivalent JSON originals and reproduce the published golden encodings across supported platforms. | `foundation-consumer::lib::equal_length_originals_bind_only_to_their_own_digest` reproduces the golden bytes and rejects swapped digests. `critx-wire::native_boundaries::original_byte_identity_is_not_canonical_projection_identity` checks distinct originals with the same canonical form. The `json` fuzzer checks canonical round trips, and all three platforms run the consumer with and without `arbitrary_precision`. | ![](ranks/v3.svg) `V3` |
| FND-01-2 | A flat inventory shall enforce strict key order and all ten artifact and JSON ceilings while reporting missing, changed, and matching bodies without reading unselected packet members. | `foundation-consumer::lib::flat_inventory_reports_individual_outcomes_without_reading_packet_members` reports one missing, one changed, and 254 matching entries with zero reads of the unselected member. `critx-wire::artifacts::read_and_write_enforce_count_key_length_size_order_and_shape` checks order and all ten limits on all three platforms. The `inventory` fuzzer checks round trips. | ![](ranks/v3.svg) `V3` |
| FND-01-3 | View validation shall require the baseline original and match the selected run's output to the delivered bytes at the same key. | `critx-protocol::lifecycle::judge_baseline_and_selected_attempt_against_delivery` refuses a missing baseline and a selected output of `A` against delivery `B`. | ![](ranks/v2.svg) `V2` |

### `FND-02` — Bounded JSON decoding, native envelopes, and primitive proofs

Wire checks input budgets before and during decoding. The caller selects the expected native record kind, schema, release, and supported capabilities.

Tagged modules: `critx-wire::bounded`, `critx-wire::digest`, `critx-wire::format`, `critx-wire::json`, `critx-wire::native`

| ID | Shall | Acceptance | Strength |
| --- | --- | --- | --- |
| FND-02-1 | Bounded JSON and packet readers shall enforce byte, depth, node, string, and container ceilings. Refusals shall name the exhausted budget and give an escaped node pointer when available without displaying rejected values. | `critx-wire::limit_locations::display_omits_values_and_bounds_only_the_rendered_location` checks diagnostic output. `critx-wire::limit_locations::limit_names_the_budget_and_escaped_node` checks escaped and filtered pointers. `critx-wire::native_boundaries::exact_byte_depth_node_and_collection_limits_have_distinct_failures` distinguishes exhausted budgets. The `json` and `packet` fuzzers exercise the readers. The [recorded Kani run](../crates/critx-wire/proofs/results/kani.tsv) checked the charge or refusal for one `Budget` node transition with zero satisfied covers. The new witnesses await replay. | ![](ranks/v3.svg) `V3` |
| FND-02-2 | Native envelope decoding shall enforce closed header objects, separate header and payload byte ceilings, pinned schema digests, release bindings, and capability gates without fabricating source locations. | `critx-wire::native_boundaries::native_shape_errors_do_not_invent_source_positions` rejects malformed headers without invented positions. `critx-wire::native_boundaries::reader_pins_kind_schema_digest_release_and_supported_capabilities` checks the caller's pins. The [native boundary suite](../crates/critx-wire/tests/native_boundaries.rs) checks both byte ceilings on all three platforms. The `codec` fuzzer exercises native proof receipt decoding. | ![](ranks/v3.svg) `V3` |
| FND-02-3 | Within their bounded ASCII and hex domains, reference, identifier, and SHA-256 digest validators shall accept only nonempty strings within the declared byte limits and alphabets. They shall preserve accepted lengths and digits without panic or overflow. | [Kani 0.68.0](../crates/critx-wire/proofs/results/kani.tsv) checked [references and identifiers](../crates/critx-wire/src/json.rs) through 257 and 129 ASCII bytes respectively, digest parsing through 73 bytes, and formatting of all 64 accepted hex digits in `wire-ascii` and `wire-harness` against `wire-root`. The 257-byte `wire-ascii` reference selection records 5 satisfied covers. `critx-wire::native_boundaries::package_version_and_native_token_limits_reject_ambiguous_values` exercises runtime token and length boundaries. | ![](ranks/v4.svg) `V4` |

### `FND-03` — Packet custody ceilings, reference closures, and incremental carry

The kernel operates on inputs the caller has already constructed. For `FND-03-1`, the V4 assertion results apply to the frozen inputs. Custody reachability remains open pending Linux replay. The `V5` claims cover only the finite domains enumerated in the agreement table. Separate tests check how the packet adapter builds those inputs.

Tagged modules: `critx-wire::kernel`, `critx-wire::packet`

| ID | Shall | Acceptance | Strength |
| --- | --- | --- | --- |
| FND-03-1 | For zero to eight 64-bit artifact sizes and any 64-bit manifest size, custody admission shall enforce the manifest, artifact, total byte, and source count ceilings without overflow. Profile narrowing shall never raise an operator ceiling. | [Kani 0.68.0](../crates/critx-wire/proofs/results/kani.tsv) proved the assertions in `admitted_sizes_are_inside_every_ceiling`, `a_request_never_widens_custody` and `baseline_profile_is_the_documented_one` standalone and in the full crate. All six selections recorded zero satisfied covers. The admission harness compares checked 64-bit addition with a 128-bit sum. `critx-wire::artifacts::custody_is_inclusive_and_a_typed_edge_is_not_a_parser` and `critx-wire::packet_check::declared_custody_counts_the_manifest_and_withheld_sources` check custody accounting. | ![](ranks/v4.svg) `V4` |
| FND-03-2 | Over the modeled finite kernel domains, reference closure traversal shall admit only declared, verified members within budget. Public disclosure projection shall withhold a pass whenever a checked member or read region is withheld. | The [Lean 4.33.0 closure and disclosure theorems](../crates/critx-wire/proofs/results/lean.tsv) pair with [exhaustive Rust–Lean agreement](../crates/critx-wire/proofs/results/agreement.tsv) on `clo`, `ids`, `pcl`, `pbo`, `pol`, `pub`, and `opn` with zero disagreements. `critx-wire::packet_check::closures_depend_on_every_reachable_body` and `critx-wire::packet_tailoring::an_element_cannot_intersect_a_withheld_region` exercise the packet adapter. | ![](ranks/v5.svg) `V5` |
| FND-03-3 | Over the modeled finite kernel domains, carrying a closure with the same edges shall agree with full re-examination and refuse changed checked members. The kernel shall reject case-folded key conflicts, including containment, reject invalid relation endpoints, and detect intersecting extension regions. | [Lean 4.33.0](../crates/critx-wire/proofs/results/lean.tsv) proves properties of incremental carry, keys, extensions, relations, vocabulary, citations, and outcomes. The [remaining 23 agreement domains](../crates/critx-wire/proofs/results/agreement.tsv) include these checks. Rust and Lean agreed on all 1,982,450 cases across all 30 domains. `critx-wire::packet_check::packet_key_conflicts_are_located_at_the_member` and `critx-wire::packet_rules::relation_vocabulary_matches_the_declared_endpoints` check the adapter. | ![](ranks/v5.svg) `V5` |

### `FND-04` — Byte-bound review judgments and coverage states

The optional review feature checks saved judgments against independently selected review units and original bytes. For routed reviews, the caller selects the admission and receipt independently.

Tagged modules: `critx-protocol::review`

| ID | Shall | Acceptance | Strength |
| --- | --- | --- | --- |
| FND-04-1 | A saved review shall bind the original subject bytes separately from reviewer annotations. | `critx-protocol::review::equal_length_substitution_outside_the_quote_breaks_the_binding` reproduces the saved bytes and refuses an equal-length substitution outside the quoted span. | ![](ranks/v2.svg) `V2` |
| FND-04-2 | Review coverage shall distinguish missing units, unjudged units, stale judgments, and current waivers. | `critx-protocol::review::unjudged_reasons_follow_the_selected_original_and_item` checks all four outcomes and withdraws waiver credit when the item digest no longer matches. | ![](ranks/v2.svg) `V2` |
| FND-04-3 | A route witness shall bind the selected run and preserve judgments from other origins. | `critx-protocol::review_route::clean_witness_and_other_origins_blocker_survive_either_order` retains a blocking finding alongside a clean witness in either order. `critx-protocol::review_route::another_run_of_same_reviewer_is_not_this_origin` rejects a substituted run from the same reviewer. | ![](ranks/v2.svg) `V2` |

### `FND-05` — Plan approval, delivery comparison, and release authorization

Verifying delivery against an approved plan grants no release authority. A run records selected inputs and scan subjects separately from the tool receipt's reported outputs, coverage, and omissions.

Tagged modules: `critx-protocol::contracts`, `critx-protocol::model`

| ID | Shall | Acceptance | Strength |
| --- | --- | --- | --- |
| FND-05-1 | A build that requires approval shall cite an approving verdict for its own plan revision, consistent with the original critic answer. | `critx-protocol::lifecycle::revise_cannot_be_recorded_or_consumed_as_approve` accepts a matching approval and rejects approval from another revision or a verdict that contradicts a revise answer. | ![](ranks/v2.svg) `V2` |
| FND-05-2 | A delivery decision shall bind its snapshot and compare the selected attempt's outputs to delivery without substituting delivery for the baseline. | `critx-protocol::lifecycle::judge_baseline_and_selected_attempt_against_delivery` accepts baseline `A` and delivery `B` at one key and rejects a selected output of `A` even when the snapshot contains a newer run that produced `B`. | ![](ranks/v2.svg) `V2` |
| FND-05-3 | A release authorization shall name the candidate at the key designated by the promoted plan. | `critx-protocol::lifecycle::authorization_uses_promoted_plan_role_keys` refuses identical candidate bytes stored under another key in the same snapshot. | ![](ranks/v2.svg) `V2` |
| FND-05-4 | Protocol shall register the closed policy, test discovery, assurance case, assurance set and examination schemas with their exact SHA-256 digests. Registration shall preserve independent reader selection. | `critx-protocol::schema_agreement::shared_contracts_are_closed_and_preserve_optional_fields` checks IDs, ownership, optional fields, nested closure and lifecycle refusal. The registry snapshot pins all packaged schema digests. | ![](ranks/v2.svg) `V2` |

### `FND-06` — Assurance-Driven Design handoffs

Workflow and CERT can select the same [bundle reader](../crates/critx-protocol/src/add.rs) for `critx.add-bundle/1`. The [schema](../crates/critx-protocol/schemas/add-bundle.schema.json) describes the parsed value. The reader also checks the input bytes and relationships among declarations.

Tagged modules: `critx-protocol::add`, `critx-protocol::evidence`, `critx-protocol::formal`

| ID | Shall | Acceptance | Strength |
| --- | --- | --- | --- |
| FND-06-1 | The reader shall enforce the caller's JSON limits and a 1 MiB bundle ceiling, reject duplicate decoded keys and fractional integer spellings, and restrict refusal pointers to known fields and array indices. | `critx-protocol::add_bundle::byte_and_json_limits_preserve_safe_locations` checks both byte ceilings and a depth refusal under an unknown field. `critx-protocol::add_bundle::rejects_duplicate_keys_and_decimal_spellings` checks escaped duplicates and numeric spellings. | ![](ranks/v2.svg) `V2` |
| FND-06-2 | The explicitly selected reader shall accept only closed objects with a valid identifier, positive revision, policy version at least 1.3.0 and role-specific references. Encoding shall produce canonical JSON. | `critx-protocol::add_bundle::explicit_reader_round_trips_the_published_shape` checks canonical bytes, registered schema agreement and separation from the lifecycle decoder. `critx-protocol::add_bundle::every_struct_requires_a_closed_object` and `critx-protocol::add_bundle::identifiers_policy_and_record_roles_are_checked` exercise malformed fields and unsupported formats. | ![](ranks/v2.svg) `V2` |
| FND-06-3 | The bundle shall contain 1–64 gates in strict rule order, require a justified deferral and enforce strict key order within each binding list. Implemented and verified counts shall each stay within the total. Stale forged notes shall preclude a graph-impact pass and unresolved challenges shall preclude a challenge pass. | `critx-protocol::add_bundle::gate_and_binding_lists_require_strict_order` checks cardinality, duplicates and reversals. `critx-protocol::add_bundle::deferral_needs_a_bounded_justification` checks the prefix and UTF-8 byte limit. `critx-protocol::add_bundle::trace_counts_constrain_only_the_corresponding_pass` checks both contradictions and permits unmet gates. | ![](ranks/v2.svg) `V2` |
| FND-06-4 | All references to the same logical key shall agree on original length, SHA-256 and declared role format. A gate may cite recipe, measurement and equivalence originals together. The inventory projection shall contain one binding per key in strict key order. | `critx-protocol::add_bundle::one_original_per_key_across_all_roles` round-trips the Wire inventory and rejects conflicting lengths, digests and role formats. `critx-protocol::add_bundle::one_gate_binds_three_kinds_of_evidence` checks the combined projection. `critx-protocol::add_bundle::projected_bindings_detect_an_equal_length_substitution` checks the projected entries against an artifact set. | ![](ranks/v2.svg) `V2` |
| FND-06-5 | The reader and encoder shall omit public `serde::Deserialize` on `AddBundle` and `AddAuthorityBoundary` and require both `authority_boundary` flags to be present and false. A bundle shall never grant domain acceptance or release authorization under `AoU-5`. | `critx-protocol::add_bundle::passing_gates_never_authorize_acceptance_or_release` independently sets each flag, sets both and omits each in turn while every gate passes, paired with compile-fail doctests on `AddBundle` and `AddAuthorityBoundary`. `critx-protocol::formal_agreement::evidence_never_confers_authority` enumerates authority bits, gate statuses, replay inputs and sample and trace outcomes. | ![](ranks/v2.svg) `V2` |

### `FND-07` — Verification recipes and replay admission

The [explicit reader](../crates/critx-protocol/src/verification.rs) checks a declaration against the [recipe contract](../crates/critx-protocol/schemas/verification-recipe.schema.json). The examiner independently selects the inventory, tool, readers and policy. Replay observations must describe one invocation of the selected step. The [test suite](../crates/critx-protocol/tests/verification_recipe.rs) exercises these interfaces without running the declared tools.

Tagged modules: `critx-protocol::evidence`, `critx-protocol::formal`, `critx-protocol::verification`

| ID | Shall | Acceptance | Strength |
| --- | --- | --- | --- |
| FND-07-1 | The explicit reader shall preserve step and argument order and emit canonical JSON for all three onboarding modes and four verification pillars. The registered schema shall remain independent of lifecycle decoding. | `critx-protocol::verification_recipe::explicit_reader_round_trips_all_four_pillars` compares the C, C++ and Rust fixture with the schema, encoded bytes and inventory digest. `critx-protocol::verification_recipe::driver_names_and_modes_are_stable` checks the driver spellings and onboarding modes. | ![](ranks/v2.svg) `V2` |
| FND-07-2 | Recipes shall respect the caller's JSON limits and a 1 MiB input and encoding ceiling. Objects shall be closed and have unique decoded member names. Optional members shall be omitted when absent. | `critx-protocol::verification_recipe::byte_and_json_limits_are_inclusive` exercises both ceilings, escape expansion and the caller's parsing budgets. `critx-protocol::verification_recipe::closed_shapes_reject_ambiguous_values` checks duplicate keys, unknown fields, positional forms, nulls and integer spellings. | ![](ranks/v2.svg) `V2` |
| FND-07-3 | Recipes shall have 1–256 distinct step IDs. Each step shall bound its executable name, literal arguments, sorted environment names and original bindings, require a digest for custom tools, order inputs strictly by key and declare distinct roles and paths for at least one output. The projection shall merge matching inputs and recorded outputs across steps and exclude the inventory itself. | `critx-protocol::verification_recipe::invocations_are_literal_bounded_and_pinned` checks tool names, pins and token boundaries. `critx-protocol::verification_recipe::collection_ceilings_apply_to_constructed_and_decoded_recipes` tests each collection limit. `critx-protocol::verification_recipe::step_roles_and_originals_are_unambiguous` checks duplicates, order and conflicting bindings. | ![](ranks/v2.svg) `V2` |
| FND-07-4 | Model checks shall declare formal obligations at V4 or V5 and prover steps at V5. The recipe and authority types shall omit public deserialization. Every recipe shall set executed, certified and authorized to false. | `critx-protocol::verification_recipe::formal_steps_require_matching_strength_and_obligations` varies the requested strength and presence of obligations. `critx-protocol::verification_recipe::no_recipe_can_assert_authority` changes or omits each flag. `critx-protocol::formal_agreement::evidence_never_confers_authority` enumerates authority bits, gate statuses, replay inputs and sample and trace outcomes. | ![](ranks/v2.svg) `V2` |
| FND-07-5 | Replay admission shall return Pass exactly when the caller confirms input integrity, a matching tool pin, successful completion, fulfillment of required formal obligations and output parity. | `critx-protocol::verification_recipe::replay_requires_all_five_observations` checks all 32 Boolean combinations and an equal-length report substitution. Adjacent Kani harnesses specify the same admission rule and the effect of missing unwinding or axiom checks. | ![](ranks/v2.svg) `V2` |

### `FND-08` — Target measurements and channel budgets

The [measurement reader](../crates/critx-protocol/src/measurement.rs) checks a campaign declaration against the [contract](../crates/critx-protocol/schemas/target-measurement.schema.json). The examiner matches the originals, checks the sample population and applies the budgets in the declared clock domain.

Tagged modules: `critx-protocol::evidence`, `critx-protocol::formal`, `critx-protocol::measurement`

| ID | Shall | Acceptance | Strength |
| --- | --- | --- | --- |
| FND-08-01 | The explicit reader shall enforce closed objects, caller JSON limits, a 1 MiB document ceiling and false authority flags. Artifact, stimulus and stream bindings shall agree by key and exclude the inventory itself. | `critx-protocol::target_measurement::campaign_round_trips_and_projects_its_inventory` checks the schema, canonical bytes and inventory digest. `critx-protocol::target_measurement::bounded_objects_require_false_authority` varies the limits, shape and authority. `critx-protocol::target_measurement::originals_must_agree_and_exclude_the_inventory` varies the key, length and digest. `critx-protocol::formal_agreement::evidence_never_confers_authority` enumerates authority bits, gate statuses, replay inputs and sample and trace outcomes. | ![](ranks/v2.svg) `V2` |
| FND-08-02 | Each campaign shall declare 1–128 distinct channel IDs. The sequence and timestamp columns shall be distinct and excluded from channel data. Each budget shall include a unit of 1–64 UTF-8 bytes, a positive sample minimum, at least one ordered limit and at most 256 distinct requirement IDs. | `critx-protocol::target_measurement::channels_keep_distinct_roles_and_ordered_bounds` checks column collisions, duplicate IDs and missing or reversed bounds. `critx-protocol::target_measurement::channel_and_requirement_limits_are_inclusive` exercises the collection and unit limits. | ![](ranks/v2.svg) `V2` |
| FND-08-03 | Decimal scales shall be powers of ten from 1 through 1,000,000,000. Conversion shall reject excess precision and signed 64-bit overflow. Exact scaling shall preserve order where both products fit. An out-of-range sample shall fail even below the required environment. Otherwise a weaker environment shall leave target credit unknown. The environment check shall report whether the declared environment meets the optional minimum in ascending order of simulation, hardware bench and embedded target. | `critx-protocol::target_measurement::exact_samples_include_both_signed_endpoints` checks scale, syntax, precision and range. `critx-protocol::target_measurement::a_weaker_environment_remains_visible` checks all nine environment pairs. The [decision kernel](../crates/critx-protocol/src/formal.rs) checks decimal shifts, range admission and the environment order. `critx-protocol::formal_agreement::decimal_products_and_inclusive_intervals` checks scaled boundaries against widened products. `critx-protocol::formal_agreement::environment_and_outcome_tables` checks the order and failure priority. | ![](ranks/v2.svg) `V2` |

### `FND-09` — Instrumentation equivalence

The [equivalence reader](../crates/critx-protocol/src/equivalence.rs) checks the [paired build declaration](../crates/critx-protocol/schemas/instrumentation-equivalence.schema.json). The examiner matches both traces to the selected stimulus corpus and evaluates timing separately from functional behavior.

Tagged modules: `critx-protocol::equivalence`, `critx-protocol::evidence`, `critx-protocol::formal`

| ID | Shall | Acceptance | Strength |
| --- | --- | --- | --- |
| FND-09-01 | The explicit reader shall check closed objects within the caller's JSON limits and 1 MiB, preserve the declared environment and optional timing budget, bound distinct requirement IDs to 256 and emit canonical JSON. | `critx-protocol::instrumentation_equivalence::paired_builds_round_trip_and_bind_five_originals` checks the schema, inventory digest, environment floor and omitted options. `critx-protocol::instrumentation_equivalence::the_reader_bounds_closed_objects_and_requirement_ids` exercises byte, depth, shape and count refusals. | ![](ranks/v2.svg) `V2` |
| FND-09-02 | The builds shall have different keys and SHA-256 digests. Traces shall have different keys. Bindings shall agree by key and exclude the inventory. Shared mutable control state, control-loop allocation, worst-case execution time claims, certification and authorization shall all be false. | `critx-protocol::instrumentation_equivalence::distinct_artifacts_can_produce_identical_trace_bytes` checks both artifact substitutions, trace identity and conflicting bindings. `critx-protocol::instrumentation_equivalence::isolation_and_authority_flags_must_be_present_and_false` changes or removes each flag. `critx-protocol::formal_agreement::evidence_never_confers_authority` enumerates authority bits, gate statuses, replay inputs and sample and trace outcomes. | ![](ranks/v2.svg) `V2` |
| FND-09-03 | Each JSONL stream shall contain 1–4,096 distinct stimulus IDs within 4 MiB. Trace rows shall be closed and have at most 64 integer outputs. Functional comparison shall match stimulus ID, decision, outputs, final state, latched fault and exit code independently of elapsed time and probe count. | `critx-protocol::instrumentation_equivalence::stimulus_and_trace_ids_are_unique_in_source_order` checks ordering and duplicates. `critx-protocol::instrumentation_equivalence::streams_and_output_maps_have_inclusive_limits` and `critx-protocol::instrumentation_equivalence::trace_rows_reject_ambiguous_values_and_unknown_fields` check limits and shape. `critx-protocol::instrumentation_equivalence::functional_comparison_excludes_only_timing_and_probe_counts` changes each observation. | ![](ranks/v2.svg) `V2` |
| FND-09-04 | The comparison shall refuse identical binary digests. A functional mismatch, missed baseline deadline, missed mandatory instrumented deadline or excess positive overhead shall fail. Otherwise a missing required time or insufficient environment shall yield Unknown. Only a complete match shall pass. | `critx-protocol::formal_agreement::environment_and_outcome_tables` checks precedence and all environment triples. `critx-protocol::formal_agreement::distinct_builds_parity_deadlines_and_overhead` compares the production result with a widened arithmetic model over finite timing and observation domains. | ![](ranks/v2.svg) `V2` |

## Verification strengths

Each strength identifies the verification method for the tagged criterion. The acceptance column states its scope.

- ![](ranks/v2.svg) `V2` — **Example-tested:** Specification-derived nextest scenarios and golden fixtures in Protocol and the standalone consumer; establishes behavior on the tested multi-record views, review states, and authorization scenarios.
- ![](ranks/v3.svg) `V3` — **Systematically tested:** Boundary tests at every configured limit, five libFuzzer parser targets, and native suites on Linux, Windows, and macOS; establishes deterministic acceptance and refusal across tested parser input classes and supported platforms.
- ![](ranks/v4.svg) `V4` — **Bounded proof.** [Kani 0.68.0](../crates/critx-wire/proofs/results/kani.tsv) proved the bounded assertions in 158 Wire selections across 96 harnesses on the [frozen inputs](../crates/critx-wire/proofs/results/inputs.sha256). Only 25 primitive selections record satisfied covers, 72 in total.
- ![](ranks/v5.svg) `V5` — **Tied model proof:** 153 Lean 4.33.0 theorems ([lean.tsv](../crates/critx-wire/proofs/results/lean.tsv)) plus 1,982,450 mechanical Rust–Lean agreement cases ([agreement.tsv](../crates/critx-wire/proofs/results/agreement.tsv)) paired with packet adapter tests; establishes the modeled property over each finite domain where Rust and Lean agree exhaustively, including refusals.

For `G13`, `Sn21` binds the [`wire-ascii` reference proof](../crates/critx-wire/proofs/results/kani-wire-ascii-proved.json) through 257 bytes with label `field`. Its 5 satisfied covers count toward the 72. The 133 selections with zero satisfied covers carry no explicit reachability credit.

The new `kani::cover!` witnesses in [`custody.rs`](../crates/critx-wire/src/kernel/custody.rs) and [`bounded.rs`](../crates/critx-wire/src/bounded.rs) and the remaining standalone kernel harnesses await fresh Linux Kani replay under [`proof-tools.toml`](../proof-tools.toml). V4 reachability across all 158 selections requires recorded witnesses for the claimed paths.
