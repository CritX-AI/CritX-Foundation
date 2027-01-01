# Foundation assurance case

Revision 22 of [assurance-case.json](file-assurance-case.md) links 58 solutions to design, test and proof records. Each evidence path resolves to an original with the recorded SHA-256 digest. Use [All files](catalog.md) to inspect the originals and their citations.

## Scope and authority boundaries

Workflow and CERT share readers. The examiner independently selects the inventory, policy, reader and tool and establishes reviewer independence (`C1`, `A1`). To establish whole-inventory closure, the examiner checks that every expected body matches and that the selection contains no unlisted members.

The Wire Kani receipt (`Sn21`) covers ASCII references through 257 bytes with the label `"field"` on the [frozen inputs](file-inputs-sha256.md). The [agreement results](file-agreement.md) (`Sn22`) cover the [replay inputs](file-replay-inputs-sha256.md). The [Rust driver](file-agreement-rs.md) checks each kind's count and the SHA-256 of all 1,982,450 rows from the [Lean generator](file-conformance-lean.md). For closure results it compares the checked count, table indices and IDs, or the refusal class. Two occurrences with the same ID occupy different indices.

The case binds two Kani receipts as observed execution. The [Protocol receipt](file-protocol-kani-results.md) (`Sn58`) covers the decision and replay harnesses. The [Wire replay receipt](file-kani-replay-covers.md) (`Sn59`) covers node charging and custody on the replay inputs. The Protocol finite tables remain design evidence. Target qualification, domain acceptance and publication remain separate decisions (`C3`).

## Identify the governing schema

For `G25`, the [registry](file-protocol-lib-rs.md) and [contracts](file-contracts-rs.md) identify the schema bytes independently of reader selection. The [schema tests](file-schema-agreement-rs.md) check the digest inventory and reject singleton objects for string tokens. The [five shared contracts](wire.md) close their record objects (`G27`). [Policy parameters](file-policy-schema.md) and [examination reader options](file-examination-schema.md) allow additional names. The three repository schemas close their records and nested rows (`G30`).

The [case schema](file-assurance-case-schema.md) requires an `away` object on two node kinds. A `module` node names only `away.module`. An `away_goal` node names both `away.module` and `away.goal`. All other node kinds omit `away`. The schema requires `claim_kind` on `goal` nodes and forbids it elsewhere.

## Repository evidence

For `G28`, the [graph reader](file-repo-graph-rs.md) separates observations from declarations. The [join](file-resolve-rs.md) checks containment and recomputes coverage from observed endpoints. For `G29` the [brief](file-repo-brief-rs.md) requires a baseline for listed and omitted changes. The [span reader](file-span-rs.md) bounds citation work and checks the selected bytes. Counter-goal `CG9` asks whether two checks of one requirement could hide a second uncovered requirement. The [test](file-repository-rs.md) adds that second check and confirms the gate stays closed. See [repository impact](assurance-driven-design.md) for the conditions of a pass.

## Defeating self-authorizing handoffs

Under `G9`, the [shared reader](file-evidence-rs.md) (`Sn37`) bounds the input and rejects contradictory bindings before the examiner resolves the originals.

For `G21`, the [ADD v2 reader](file-add-rs.md) checks count totals, `J-DEFERRED:` notes, conditions for passing a gate and role consistency per key. The [schema](file-add-bundle-schema.md) fixes both `authority_boundary` flags to `false`. See [assurance-driven design](assurance-driven-design.md) for the gate sequence.

Counter-goal `CG5` asks whether the reader admits an [ADD bundle](file-add-bundle.md) (`Sn20`) that asserts domain acceptance or release authorization. The [tests](file-add-bundle-rs.md) (`Sn19`) change each flag to `true` and require `InvalidRelationship` at `/authority_boundary` across `decode`, `from_payload`, `validate`, `encode` and `all_bindings`.

## Separate a recipe from a replay result

For `G22`, counter-goal `CG6` asks whether the [recipe reader](file-verification-rs.md) admits a [declaration](file-verification-recipe.md) claiming execution, certification or authorization. The reader rejects true flags when decoding a document or validating a constructed recipe. The [schema](file-verification-recipe-schema.md) requires all three fields to be false.

The [tests](file-verification-recipe-rs.md) specify each refusal and exercise all 32 combinations of the five [replay observations](proof.md). The caller must establish that those facts describe the same invocation.

## Challenge target and instrumentation claims

Strategy `S3` distinguishes the declared conditions of a campaign from the behavior observed with probes.

For `G23`, counter-goal `CG7` asks whether the [measurement reader](file-measurement-rs.md) admits a [campaign](file-target-measurement.md) claiming target qualification, certification or authorization. The reader and [schema](file-target-measurement-schema.md) require all three flags to be false. The [tests](file-target-measurement-rs.md) check each flag and exercise a weaker environment that remains visible to the examiner.

For `G24`, counter-goal `CG8` asks whether the [equivalence reader](file-equivalence-rs.md) admits a [pair](file-instrumentation-equivalence.md) that reuses one binary, declares probe interference or asserts target worst-case execution time, certification or authorization. The reader checks both build identities and the [schema](file-instrumentation-equivalence-schema.md) fixes the interference and authority flags. The [tests](file-instrumentation-equivalence-rs.md) permit equal trace bytes under distinct keys and vary the functional observations one at a time.

For `G26`, the [decision kernel](file-formal-rs.md) keeps observed failures visible when evidence is incomplete. The [finite comparisons](file-formal-agreement-rs.md) check the decision against independently expressed ordering and arithmetic rules. See the [proof guide](proof.md) for the quantified inputs and the limits of each claim.

## Synchronized requirements and cross-view verification

Under `G19`, the [lifecycle validator](file-validate-rs.md) checks baseline originals, snapshot membership and the selected output against delivery. The [lifecycle tests](file-lifecycle-rs.md) (`Sn23`) also check the promoted plan's candidate key. The [review tests](file-review-rs.md) (`Sn14`) distinguish `MissingUnit`, `NeverJudged`, `Stale` and `Waived` and detect edits outside a quotation. The [route tests](file-review-route-rs.md) (`Sn24`) bind each witness to its run, admission and receipt. Another run by the same reviewer cannot supply that witness.

For `G20`, the [trace checker](file-check-trace-py.md) compares [requirement groups](file-requirements.md) with implementing modules and individual criteria with tagged verification functions. Reviewers assess whether the functions establish each shall clause.

```regen-include
argument
```
