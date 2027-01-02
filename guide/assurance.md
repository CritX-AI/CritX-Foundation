# Foundation assurance case

Foundation binds each original by logical key, length and SHA-256 digest. Its readers check the structure of evidence and the consistency of decisions within the supplied records.

```regen-include
case-overview
```

Use [All files](catalog.md) to compare the cited originals with their recorded digests and follow each binding to its source.

## Scope and authority boundaries

Workflow and CERT share readers. The examiner independently selects the inventory, policy, reader and tool and establishes reviewer independence. Whole-inventory closure requires a matching body for every expected key and excludes unlisted members.

The Wire Kani receipt covers ASCII references through 257 bytes with the label `"field"` on the [frozen inputs](file-inputs-sha256.md). The [agreement results](file-agreement.md) cover the [replay inputs](file-replay-inputs-sha256.md). The [Rust driver](file-agreement-rs.md) checks each kind's count and the SHA-256 digest of all 1,982,450 rows from the [Lean generator](file-conformance-lean.md). For closure results, it compares the checked count, table indices and IDs, or the refusal class. The indices distinguish two occurrences with the same ID.

Two Kani receipts record execution on the sources they bind. The [Protocol receipt](file-protocol-kani-results.md) covers the decision and replay harnesses. The [Wire replay receipt](file-kani-replay-covers.md) covers node charging and custody on the replay inputs. The Protocol finite tables specify expected decisions. Target qualification, domain acceptance and publication remain separate decisions.

## Identify the governing schema

The [registry](file-protocol-lib-rs.md) and [contracts](file-contracts-rs.md) pin the schema bytes independently of the caller's choice of reader. The [schema tests](file-schema-agreement-rs.md) check the digest inventory and reject singleton objects substituted for string tokens.

The [shared catalog](wire.md) contains 13 contracts. The five policy, discovery, assurance and examination schemas reject undeclared record fields. [Policy parameters](file-policy-schema.md) and [examination reader options](file-examination-schema.md) allow additional names. The three repository schemas close both the records and their nested rows.

The [case schema](file-assurance-case-schema.md) requires an `away` object on two node kinds. A `module` node names only `away.module`. An `away_goal` node names both `away.module` and `away.goal`. All other node kinds omit `away`. The schema requires `claim_kind` on `goal` nodes and forbids it elsewhere.

The [reduction proposal schema](file-reduction-proposal-schema.md) describes the two sides of each import. The [reader](file-reduction-proposal-rs.md) preserves incompatible pairs for examination. The [contract checker](file-wire-kernel-morphism.md) tests whether the provider meets the consumer’s requirements.

## Repository evidence

The [graph reader](file-repo-graph-rs.md) separates observations from declarations. The [join](file-resolve-rs.md) checks containment and recomputes coverage from distinct observed endpoints. A second check of one requirement could inflate an edge count while leaving another requirement uncovered. The [test](file-repository-rs.md) adds that second check and confirms the gate stays closed. See [repository impact](assurance-driven-design.md) for the conditions of a pass.

The [brief](file-repo-brief-rs.md) requires a baseline for both listed and omitted changes. The [span reader](file-span-rs.md) bounds citation work and checks the selected bytes.

## Defeating self-authorizing handoffs

The [shared reader](file-evidence-rs.md) bounds the input and rejects contradictory bindings before the examiner resolves the originals. The [ADD v2 reader](file-add-rs.md) checks count totals, `J-DEFERRED:` notes, conditions for passing a gate and role consistency per key. See [assurance-driven design](assurance-driven-design.md) for the gate sequence.

A passing [ADD bundle](file-add-bundle.md) cannot grant domain acceptance or authorize release. The [schema](file-add-bundle-schema.md) fixes both `authority_boundary` flags to `false`. The [tests](file-add-bundle-rs.md) change each flag to `true` and require `InvalidRelationship` at `/authority_boundary` across `decode`, `from_payload`, `validate`, `encode` and `all_bindings`.

## Separate a recipe from a replay result

A [declaration](file-verification-recipe.md) describes the intended work. The [schema](file-verification-recipe-schema.md) requires the execution, certification and authorization flags to be false. The [recipe reader](file-verification-rs.md) rejects asserted flags both when decoding a document and when validating a constructed recipe.

The [tests](file-verification-recipe-rs.md) specify each refusal and exercise all 32 combinations of the five [replay observations](proof.md). The caller must establish that those facts describe the same invocation.

## Challenge target and instrumentation claims

A [campaign](file-target-measurement.md) identifies the conditions of a run. The [measurement reader](file-measurement-rs.md) and [schema](file-target-measurement-schema.md) require the target qualification, certification and authorization flags to be false. The [tests](file-target-measurement-rs.md) challenge each flag and check that a run below the required execution tier remains visible to the examiner.

A [pair](file-instrumentation-equivalence.md) must identify distinct builds even when the recorded traces agree. The [equivalence reader](file-equivalence-rs.md) rejects reuse of a binary, declared probe interference and assertions of target worst-case execution time, certification or authorization. The [schema](file-instrumentation-equivalence-schema.md) fixes the interference and authority flags. The [tests](file-instrumentation-equivalence-rs.md) permit equal trace bytes under distinct keys and vary the functional observations one at a time.

The [decision kernel](file-formal-rs.md) reports a passing channel or timing check as `Unknown` below the required execution tier. A functional mismatch or budget violation remains decisive at every tier. The [finite comparisons](file-formal-agreement-rs.md) check the decision against independently expressed ordering and arithmetic rules. See the [proof guide](proof.md) for the quantified inputs and the limits of each claim.

## Synchronized requirements and cross-view verification

The [lifecycle validator](file-validate-rs.md) checks baseline originals, snapshot membership and the selected output against delivery. The [lifecycle tests](file-lifecycle-rs.md) also check the promoted plan's candidate key. The [review tests](file-review-rs.md) distinguish `MissingUnit`, `NeverJudged`, `Stale` and `Waived` and detect edits outside a quotation. The [route tests](file-review-route-rs.md) bind each witness to its run, admission and receipt. Another run by the same reviewer cannot supply that witness.

For [representative review](review.md), the packet checker requires disjoint support. The witness retains the directly reviewed unit and revision. A current finding or open remark can block coverage for the entire group.

The [trace checker](file-check-trace-py.md) compares [requirement groups](file-requirements.md) with implementing modules and individual criteria with tagged verification functions. Reviewers assess whether the functions establish each shall clause.

## Explore the argument

```regen-include
claims
```

```regen-include
argument
```
