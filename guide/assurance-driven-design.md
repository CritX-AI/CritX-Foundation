# Assurance-driven design

A passing host test can establish a software property while leaving the target deadline open. State each claim with its operating conditions and identify an observation that would overturn it before choosing the checks.

## Shape the engineering lifecycle around falsifiable claims

For each change, trace the affected claims to requirements, implementation and evidence. Keep unresolved target assumptions visible when deciding what the delivery supports.

![Five-step assurance-driven engineering loop: frame claim and bounds, challenge the plan, build and propagate, verify and examine, and weigh and decide.](../diagrams/foundation-add-process.svg)

## 01 Separate software verification from system and hardware bounds

Separate the control logic from the physical conditions it assumes. A simulation can exercise the logic under a prescribed input sequence. Checking bus latency, sensor drift or execution time requires observations from an environment that can expose the relevant failure.

![System delivery argument splitting software verification, target and operational bounds, and non-self-authorizing handoff auditability.](../diagrams/foundation-add-system-split.svg)

## 02 Keep specifications, transformations, and code aligned as systems evolve

Engineering drift accumulates at handoff seams: a requirement table moves into an issue tracker, a deployment manifest is rewritten for a new orchestrator, or a shared module changes while architecture notes and review approvals remain frozen on yesterday's code. Assurance-driven design closes those seams continuously during development rather than reconstructing traceability after the fact:

- **Deterministic artifact transformations:** When requirements, configuration policies, or deployment topologies move across formats in [ReGen](https://regen.critx.ai/), each hop records element provenance and explicit structural loss metrics, and derives matching verification policies from the same source specification.
- **Co-forged repository impact maps:** [CritX Workflow](https://critx.ai/workflow/) links modules, callers, requirements, verification recipes, and human- or agent-authored design notes into a digest-bound graph. Modifying an interface immediately surfaces affected callers and marks any note whose underlying source bytes changed as stale.
- **Independent criticism and byte-quoted review:** Consequential plans and patches are routed to read-only critics from an independent model family, and human technical reviews ([Check a review](review.md)) quote exact file revisions so any subsequent edit invalidates stale sign-off automatically.

## 03 Enforce non-self-authorizing handoffs across teams and suppliers

Bind each record to the originals that an independent examiner needs. The examiner chooses the policy and readers and keeps deployment decisions separate from technical findings.

| Contract | Role in the engineering process | Boundary enforced |
| --- | --- | --- |
| [`critx.inventory/1`](wire.md) and [`critx-wire.packet/1`](wire.md) | Bind every delivered source file, specification, report, and selectively redacted supplier artifact by logical key, byte length, and SHA-256. | Any silent byte rewrite, whitespace reformat, or equal-length substitution fails digest verification before content credit is granted. |
| [`critx.verification-recipe/1`](proof.md) | Declare the pinned inputs, driver, pillar (`test`, `static_analysis`, `model_check`, `prover`), strength (`V1`–`V5`), and expected outputs for C, C++, and Rust checks. | Allows [CritX CERT](https://critx.ai/cert/) to examine recorded outputs offline with zero build tools or repeat steps independently in a clean workspace without letting the recipe pick executables. |
| [`critx.target-measurement/1`](proof.md) | Tie an image or model, stimulus and raw sample stream to a clock domain and channel budgets. | Rejects ambiguous column roles and invalid scales. The examiner checks whether the observed environment meets the required minimum. |
| [`critx.instrumentation-equivalence/1`](proof.md) | Compare two builds against one stimulus corpus and check probe overhead separately. | Requires distinct builds and trace keys. Rejects declared probe interference and claims of established target worst-case execution time. |
| [`critx.add-bundle/1`](file-add-bundle.md) | Reconcile requirement trace coverage, repository-graph freshness, resolved challenges, transformation receipts, and review status across six assurance gates. | Rejects passing gates when stale notes or open challenges remain, and refuses any payload that self-asserts `domain_acceptance` or `release_authorized`. |

An offline examination covers the checked originals and obligations. Accountable engineers weigh those results and any open operating bounds when making [acceptance and release decisions](lifecycle.md).
