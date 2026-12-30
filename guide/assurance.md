# Foundation assurance case

Revision 15 of [assurance-case.json](file-assurance-case.md) links 57 solutions (`Sn1` through `Sn57`) to design, test and proof records. Inspect the [gap list](gaps.md) for missing or changed originals.

## Scope and authority boundaries

Workflow and CERT share readers. The examiner independently selects the expected originals, policy, reader and tool (`C1`, `A1`). The Wire proof records (`Sn21`, `Sn22`) cover the frozen Wire inputs. The Linux `x86_64` Kani checks cover ASCII references through 257 bytes with the label `"field"`. The Rust-to-Lean comparison covers 1,982,450 vectors. The case binds the Protocol harnesses and finite tables as design evidence. Target qualification, domain acceptance and publication remain separate decisions (`C3`).

## Identify the governing schema

For `G25`, the [registry](file-protocol-lib-rs.md) and [contracts](file-contracts-rs.md) identify the schema bytes independently of reader selection. The [schema tests](file-schema-agreement-rs.md) check the digest inventory and reject unexpected fields in the [five shared contracts](wire.md).

## Repository evidence

For `G28`, the [graph reader](file-repo-graph-rs.md) separates observations from declarations. The [join](file-resolve-rs.md) checks containment and recomputes coverage from observed endpoints. For `G29` the [brief](file-repo-brief-rs.md) carries omissions explicitly. `G30` binds the three repository schemas. The [span reader](file-span-rs.md) bounds citation work and checks the selected bytes. Counter-goal `CG9` asks whether two checks of one requirement could hide a second uncovered requirement. The [test](file-repository-rs.md) adds that second check and confirms the gate stays closed. See [repository impact](assurance-driven-design.md) for the conditions of a pass.

## Defeating self-authorizing handoffs

Under `G9`, `G21` specifies the FND-06 `critx.add-bundle/2` [reader](file-add-rs.md) used in [assurance-driven design](assurance-driven-design.md), which enforces the caller's JSON limits within a 1 MiB ceiling while the [schema](file-add-bundle-schema.md) fixes both `authority_boundary` flags to `false`. The reader checks declared count totals, `J-DEFERRED:` deferral notes, trace-pass exclusions, and single-original role consistency per key.

Counter-goal `CG5` tests whether a producer could supply an otherwise valid [ADD bundle](file-add-bundle.md) JSON payload with `domain_acceptance` or `release_authorized` set to `true` (`Sn12`). `AddBundle` and `AddAuthorityBoundary` omit public `serde::Deserialize` (`Sn17`), and [add_bundle.rs](file-add-bundle-rs.md) (`Sn19`) defeats `CG5` by requiring `InvalidRelationship` at `/authority_boundary` across `decode`, `from_payload`, `validate`, `encode`, and `all_bindings`.

## Separate a recipe from a replay result

Under `G9`, `G22` covers the [verification recipe](proof.md). Counter-goal `CG6` asks whether a supplier can claim execution, certification or authorization by changing one flag in the [fixture](file-verification-recipe.md). The [reader](file-verification-rs.md) rejects true flags when reading a document or validating a constructed recipe. The [schema](file-verification-recipe-schema.md) requires all three fields to be false.

The [tests](file-verification-recipe-rs.md) specify each refusal and exercise all 32 combinations of the five replay observations. The caller must establish that those facts describe the same invocation. The [shared reader](file-evidence-rs.md) rejects conflicting originals before inventory projection.

## Challenge target and instrumentation claims

Under `G9`, strategy `S3` distinguishes the declared conditions of a campaign from the behavior observed with probes. The [shared reader](file-evidence-rs.md) (`Sn37`) bounds the input and rejects contradictory bindings before the examiner resolves the originals.

For `G23`, counter-goal `CG7` asks whether a supplier can claim target qualification by changing a flag in the [measurement fixture](file-target-measurement.md). The [reader](file-measurement-rs.md) and [schema](file-target-measurement-schema.md) require all three flags to be false. The [tests](file-target-measurement-rs.md) check each flag and exercise a weaker environment that remains visible to the examiner.

For `G24`, counter-goal `CG8` tests whether a supplier can reuse one build, declare probe interference or claim worst-case execution time in the [paired fixture](file-instrumentation-equivalence.md). The [reader](file-equivalence-rs.md) checks both build identities and the [schema](file-instrumentation-equivalence-schema.md) fixes the interference and authority flags. The [tests](file-instrumentation-equivalence-rs.md) permit equal trace bytes under distinct keys and vary the functional observations one at a time.

For `G26`, the [decision kernel](file-formal-rs.md) keeps observed failures visible when evidence is incomplete. The [finite comparisons](file-formal-agreement-rs.md) check the decision against independently expressed ordering and arithmetic rules. See the [proof guide](proof.md) for the quantified inputs and the limits of each claim.

## Synchronized requirements and cross-view verification

`G10` and `G19` join Wire's formal and canonical-byte checks (`Sn7` through `Sn10`, `Sn21`, `Sn22`) with Protocol's cross-view lifecycle and route-witness suites (`Sn14`, `Sn23`, `Sn24`), ensuring missing bodies, unjudged units, unquoted file edits, missing baselines, and single-reviewer reruns withhold pass credit. `G20` keeps [requirements.md](file-requirements.md) synchronized with Rust implementation and verification tags through `ci/check_trace.py` (`Sn16`).

```regen-include
argument
```
