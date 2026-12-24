# Foundation requirements

Foundation links each requirement to its implementing modules and tests using the [verification strengths](https://critx.ai/guidelines/assurance/#verification-strength) defined in the CritX development guidelines. The [Wire proof runs](../crates/critx-wire/proofs/README.md) document the bounds and assumptions behind the proof results.

<details>
<summary>Trace audit and requirement import</summary>

Run `python3 ci/check_trace.py` to check module (`Implements:`) and test (`Verifies:`) links for all 20 criteria in `FND-01` through `FND-06` across verification strengths `V2`–`V5`. The checker maps proof-bound Wire modules to Foundation IDs without changing the source bytes.

Add `--regen REGEN_BIN --cert CERT_BIN` to import the tables with ReGen and check each mapped ID and strength. For example, `FND-01-1` becomes `REQ-FND01-1` and retains strength `V3`. CritX CERT audits the scratch inventory, including the mapped sources, and checks the imported set's source and mapping bindings.

</details>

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
| FND-02-1 | Bounded JSON and packet readers shall enforce byte, depth, node, string, and container ceilings. Refusals shall name the exhausted budget and give an escaped node pointer when available without displaying rejected values. | `critx-wire::limit_locations::display_omits_values_and_bounds_only_the_rendered_location` checks diagnostic output. `critx-wire::limit_locations::limit_names_the_budget_and_escaped_node` checks escaped and filtered pointers. `critx-wire::native_boundaries::exact_byte_depth_node_and_collection_limits_have_distinct_failures` distinguishes exhausted budgets. The `json` and `packet` fuzzers exercise the readers. [Kani](../crates/critx-wire/proofs/results/kani.tsv) proves the charge or refusal for one `Budget` node transition. | ![](ranks/v3.svg) `V3` |
| FND-02-2 | Native envelope decoding shall enforce closed header objects, separate header and payload byte ceilings, pinned schema digests, release bindings, and capability gates without fabricating source locations. | `critx-wire::native_boundaries::native_shape_errors_do_not_invent_source_positions` rejects malformed headers without invented positions. `critx-wire::native_boundaries::reader_pins_kind_schema_digest_release_and_supported_capabilities` checks the caller's pins. The [native boundary suite](../crates/critx-wire/tests/native_boundaries.rs) checks both byte ceilings on all three platforms. The `codec` fuzzer exercises native proof receipt decoding. | ![](ranks/v3.svg) `V3` |
| FND-02-3 | Within their bounded ASCII and hex domains, reference, identifier, and SHA-256 digest validators shall accept only nonempty strings within the declared byte limits and alphabets. They shall preserve accepted lengths and digits without panic or overflow. | [Kani 0.68.0](../crates/critx-wire/proofs/results/kani.tsv) checks [references and identifiers](../crates/critx-wire/src/json.rs) through 257 and 129 ASCII bytes respectively, digest parsing through 73 bytes, and formatting of all 64 accepted hex digits in `wire-ascii` and `wire-harness` against `wire-root`. `critx-wire::native_boundaries::package_version_and_native_token_limits_reject_ambiguous_values` exercises runtime token and length boundaries. | ![](ranks/v4.svg) `V4` |

### `FND-03` — Packet custody ceilings, reference closures, and incremental carry

The kernel operates on inputs the caller has already constructed. The `V5` claims cover only the finite domains enumerated in the agreement table. Separate tests check how the packet adapter builds those inputs.

Tagged modules: `critx-wire::kernel`, `critx-wire::packet`

| ID | Shall | Acceptance | Strength |
| --- | --- | --- | --- |
| FND-03-1 | For zero to eight 64-bit artifact sizes and any 64-bit manifest size, custody admission shall enforce the manifest, artifact, total byte, and source count ceilings without overflow. Profile narrowing shall never raise an operator ceiling. | [Kani 0.68.0](../crates/critx-wire/proofs/results/kani.tsv) proves `admitted_sizes_are_inside_every_ceiling`, `a_request_never_widens_custody`, and `baseline_profile_is_the_documented_one` standalone and in the full crate. The harness compares checked 64-bit addition with a 128-bit sum. `critx-wire::artifacts::custody_is_inclusive_and_a_typed_edge_is_not_a_parser` and `critx-wire::packet_check::declared_custody_counts_the_manifest_and_withheld_sources` check custody accounting. | ![](ranks/v4.svg) `V4` |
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

Tagged modules: `critx-protocol::model`

| ID | Shall | Acceptance | Strength |
| --- | --- | --- | --- |
| FND-05-1 | A build that requires approval shall cite an approving verdict for its own plan revision, consistent with the original critic answer. | `critx-protocol::lifecycle::revise_cannot_be_recorded_or_consumed_as_approve` accepts a matching approval and rejects approval from another revision or a verdict that contradicts a revise answer. | ![](ranks/v2.svg) `V2` |
| FND-05-2 | A delivery decision shall bind its snapshot and compare the selected attempt's outputs to delivery without substituting delivery for the baseline. | `critx-protocol::lifecycle::judge_baseline_and_selected_attempt_against_delivery` accepts baseline `A` and delivery `B` at one key and rejects a selected output of `A` even when the snapshot contains a newer run that produced `B`. | ![](ranks/v2.svg) `V2` |
| FND-05-3 | A release authorization shall name the candidate at the key designated by the promoted plan. | `critx-protocol::lifecycle::authorization_uses_promoted_plan_role_keys` refuses identical candidate bytes stored under another key in the same snapshot. | ![](ranks/v2.svg) `V2` |

### `FND-06` — Assurance-Driven Design handoffs

Workflow and CERT can select the same [bundle reader](../crates/critx-protocol/src/add.rs) for `critx.add-bundle/1`. The [schema](../crates/critx-protocol/schemas/add-bundle.schema.json) describes the parsed value. The reader also checks the input bytes and relationships among declarations.

Tagged modules: `critx-protocol::add`

| ID | Shall | Acceptance | Strength |
| --- | --- | --- | --- |
| FND-06-1 | The reader shall enforce the caller's JSON limits and a 1 MiB bundle ceiling, reject duplicate decoded keys and fractional integer spellings, and restrict refusal pointers to known fields and array indices. | `critx-protocol::add_bundle::byte_and_json_limits_preserve_safe_locations` checks both byte ceilings and a depth refusal under an unknown field. `critx-protocol::add_bundle::rejects_duplicate_keys_and_decimal_spellings` checks escaped duplicates and numeric spellings. | ![](ranks/v2.svg) `V2` |
| FND-06-2 | The explicitly selected reader shall accept only closed objects with a valid identifier, positive revision, policy version at least 1.3.0 and role-specific references. Encoding shall produce canonical JSON. | `critx-protocol::add_bundle::explicit_reader_round_trips_the_published_shape` checks canonical bytes, schema agreement and separation from both registries. `critx-protocol::add_bundle::every_struct_requires_a_closed_object` and `critx-protocol::add_bundle::identifiers_policy_and_record_roles_are_checked` exercise malformed fields and unsupported formats. | ![](ranks/v2.svg) `V2` |
| FND-06-3 | The bundle shall contain 1–64 gates in strict rule order, require a justified deferral and enforce strict key order within each binding list. Implemented and verified counts shall each stay within the total. Stale forged notes shall preclude a graph-impact pass and unresolved challenges shall preclude a challenge pass. | `critx-protocol::add_bundle::gate_and_binding_lists_require_strict_order` checks cardinality, duplicates and reversals. `critx-protocol::add_bundle::deferral_needs_a_bounded_justification` checks the prefix and UTF-8 byte limit. `critx-protocol::add_bundle::trace_counts_constrain_only_the_corresponding_pass` checks both contradictions and permits unmet gates. | ![](ranks/v2.svg) `V2` |
| FND-06-4 | All references to the same logical key shall agree on original length, SHA-256 and declared role format. The inventory projection shall contain one binding per key in strict key order. | `critx-protocol::add_bundle::one_original_per_key_across_all_roles` round-trips the Wire inventory and rejects conflicting lengths, digests and role formats. `critx-protocol::add_bundle::projected_bindings_detect_an_equal_length_substitution` checks the projected entries against an artifact set. | ![](ranks/v2.svg) `V2` |
| FND-06-5 | The reader and encoder shall omit public `serde::Deserialize` on `AddBundle` and `AddAuthorityBoundary` and require both `authority_boundary` flags to be present and false. A bundle shall never grant Domain Acceptance or release authorization under `AoU-5`. | `critx-protocol::add_bundle::passing_gates_never_authorize_acceptance_or_release` independently sets each flag, sets both and omits each in turn while every gate passes, paired with compile-fail doctests on `AddBundle` and `AddAuthorityBoundary`. | ![](ranks/v2.svg) `V2` |

## Verification strengths

Each strength identifies the verification method and scope established for the tagged criterion:

- ![](ranks/v2.svg) `V2` — **Example-tested:** Specification-derived nextest scenarios and golden fixtures in Protocol and the standalone consumer; establishes behavior on the tested multi-record views, review states, and authorization scenarios.
- ![](ranks/v3.svg) `V3` — **Systematically tested:** Boundary tests at every configured limit, five libFuzzer parser targets, and native suites on Linux, Windows, and macOS; establishes deterministic acceptance and refusal across tested parser input classes and supported platforms.
- ![](ranks/v4.svg) `V4` — **Bounded proof:** 158 Kani 0.68.0 proof selections across 96 harnesses ([kani.tsv](../crates/critx-wire/proofs/results/kani.tsv)) paired with boundary tests; establishes absence of panics, arithmetic overflow, and failed assertions within the stated harness bounds.
- ![](ranks/v5.svg) `V5` — **Tied model proof:** 153 Lean 4.33.0 theorems ([lean.tsv](../crates/critx-wire/proofs/results/lean.tsv)) plus 1,982,450 mechanical Rust–Lean agreement cases ([agreement.tsv](../crates/critx-wire/proofs/results/agreement.tsv)) paired with packet adapter tests; establishes the modeled property over each finite domain where Rust and Lean agree exhaustively, including refusals.
