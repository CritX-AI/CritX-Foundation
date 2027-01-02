# Assurance-driven design

A passing host test can establish a software property while leaving the target deadline open. State each claim with its operating conditions and identify an observation that would overturn it before choosing the checks.

## Shape the engineering lifecycle around falsifiable claims

For each change, trace the affected claims to requirements, implementation and evidence. Keep unresolved target assumptions visible when deciding what the delivery supports.

```regen-diagram
{
  "format": "regen.diagram/1",
  "id": "foundation-add-process",
  "title": "The assurance-driven engineering loop",
  "description": "Five steps connect a falsifiable claim to a decision. New target bounds and residual risks feed back into the next claim.",
  "root": "loop",
  "interactive": false,
  "views": [
    {
      "id": "loop",
      "title": "Closed-loop engineering process",
      "description": "Design scope is bounded up front by what the team can challenge, trace, and independently verify.",
      "size": "fit",
      "layout": {"kind": "steps", "direction": "down"},
      "nodes": [
        {"id": "frame", "label": "Frame claim & bounds", "description": "State the operating limits and what would disprove the claim.", "data": {"kind": "stage_step", "number": "01"}},
        {"id": "challenge", "label": "Challenge the plan", "description": "Ask an independent critic which failures the checks could miss.", "data": {"kind": "stage_step", "number": "02"}},
        {"id": "build", "label": "Build & propagate", "description": "Trace the change through callers, specifications, and deployments.", "data": {"kind": "stage_step", "number": "03"}},
        {"id": "examine", "label": "Verify & examine", "description": "Compare the checks that ran with the full set of required checks.", "data": {"kind": "stage_step", "number": "04"}},
        {"id": "decide", "label": "Weigh & decide", "focal": true, "description": "Weigh verified behavior against open target and operating risks.", "data": {"kind": "stage_step", "number": "05"}}
      ],
      "edges": [
        {"id": "e1", "from": "frame", "to": "challenge", "relation": "flow"},
        {"id": "e2", "from": "challenge", "to": "build", "relation": "flow"},
        {"id": "e3", "from": "build", "to": "examine", "relation": "flow"},
        {"id": "e4", "from": "examine", "to": "decide", "relation": "flow"},
        {"id": "e5", "from": "decide", "to": "frame", "label": "OPEN BOUNDS", "relation": "flow"}
      ]
    }
  ]
}
```

## 01 Separate software verification from system and hardware bounds

Separate the control logic from the physical conditions it assumes. A simulation can exercise the logic under a prescribed input sequence. Checking bus latency, sensor drift or execution time requires observations from an environment that can expose the relevant failure.

```regen-diagram
{
  "format": "regen.diagram/1",
  "id": "foundation-add-system-split",
  "title": "System and software claim decomposition",
  "description": "Drill into the software verification branch, the target-environment branch, or the non-self-authorizing handoff.",
  "root": "system",
  "views": [
    {
      "id": "system",
      "title": "System delivery argument",
      "description": "A system claim requires both verified software behavior and substantiated target-environment bounds.",
      "size": "fit",
      "layout": {"kind": "assurance_case"},
      "nodes": [
        {"id": "Top", "label": "System change is safe to integrate", "focal": true, "data": {"kind": "goal", "statement": "The delivered change satisfies its functional and safety obligations within the declared operating envelope.", "status": "in_progress"}},
        {"id": "Env", "label": "Declared operating envelope", "data": {"kind": "context", "statement": "Target platform, timing budget, resource ceilings, and physical or operational preconditions are stated explicitly in the claim."}},
        {"id": "Split", "label": "Argue software and target bounds separately", "data": {"kind": "strategy", "statement": "Establish software correctness through proportionate V1–V5 checks while tracking hardware, timing, and operational measurements as distinct obligations.", "status": "in_progress"}},
        {"id": "Sw", "label": "Software logic meets specification", "child": "software", "data": {"kind": "goal", "statement": "Implementation satisfies functional invariants, resource bounds, and failure-handling rules across all affected entry points.", "status": "supported"}},
        {"id": "Hw", "label": "Target & operational bounds hold", "child": "target", "data": {"kind": "goal", "statement": "Installed execution timing, hardware interfaces, and site operating assumptions are measured on the target system.", "status": "in_progress"}},
        {"id": "Pkg", "label": "Handoff preserves independent auditability", "child": "handoff", "data": {"kind": "goal", "statement": "Every check, transformation, and review binds to unmodified original bytes without self-asserting human release authority.", "status": "supported"}}
      ],
      "edges": [
        {"id": "c1", "from": "Top", "to": "Env", "relation": "in_context_of"},
        {"id": "s1", "from": "Top", "to": "Split", "relation": "supported_by"},
        {"id": "g1", "from": "Split", "to": "Sw", "relation": "supported_by"},
        {"id": "g2", "from": "Split", "to": "Hw", "relation": "supported_by"},
        {"id": "g3", "from": "Split", "to": "Pkg", "relation": "supported_by"}
      ]
    },
    {
      "id": "software",
      "title": "Proportionate software verification",
      "description": "Combine complementary verification pillars and challenge silent skips or unexercised paths.",
      "size": "fit",
      "layout": {"kind": "assurance_case"},
      "nodes": [
        {"id": "Sw", "label": "Software logic meets specification", "focal": true, "data": {"kind": "goal", "statement": "Implementation satisfies functional invariants, resource bounds, and failure-handling rules across all affected entry points.", "status": "supported"}},
        {"id": "Tier", "label": "Verification tier matched to risk", "data": {"kind": "context", "statement": "Routine changes run targeted tests and static checks (V2–V3); high-consequence kernels add bounded model checking or mechanized proofs (V4–V5)."}},
        {"id": "Tests", "label": "Behavioral & boundary tests pass", "data": {"kind": "solution", "statement": "Discovered unit, integration, and negative control suites execute completely and match recorded outcomes.", "status": "supported"}},
        {"id": "Analysis", "label": "Static & formal checks hold", "data": {"kind": "solution", "statement": "Static analyzers, bounded model checkers, or theorem provers establish absence of targeted fault classes within stated bounds.", "status": "supported"}},
        {"id": "SkipDef", "label": "Missing toolchain skips a test binary", "data": {"kind": "goal", "statement": "If a runner lacks an optional compiler or exits early, unexecuted suites could hide behind passing checks.", "status": "challenged"}},
        {"id": "PopCheck", "label": "Independent population reconciliation", "data": {"kind": "solution", "statement": "Offline examination compares independently discovered test populations against executed runs and flags any omitted suite.", "status": "supported"}}
      ],
      "edges": [
        {"id": "sw-c", "from": "Sw", "to": "Tier", "relation": "in_context_of"},
        {"id": "sw-1", "from": "Sw", "to": "Tests", "relation": "supported_by"},
        {"id": "sw-2", "from": "Sw", "to": "Analysis", "relation": "supported_by"},
        {"id": "sw-d", "from": "SkipDef", "to": "Tests", "relation": "challenges"},
        {"id": "sw-r", "from": "SkipDef", "to": "PopCheck", "relation": "supported_by"}
      ]
    },
    {
      "id": "target",
      "title": "Target and operational bounds",
      "description": "Keep unmeasured physical, timing, and clinical or field obligations visibly open until target testing closes them.",
      "size": "fit",
      "layout": {"kind": "assurance_case"},
      "nodes": [
        {"id": "Hw", "label": "Target & operational bounds hold", "focal": true, "data": {"kind": "goal", "statement": "Installed execution timing, hardware interfaces, and site operating assumptions are measured on the target system.", "status": "in_progress"}},
        {"id": "HostTrap", "label": "Host simulation cannot measure physical drift", "data": {"kind": "assumption", "statement": "Host runners validate control logic but cannot observe target bus latency, sensor wear, or environmental friction."}},
        {"id": "Timing", "label": "Worst-case target timing measured", "data": {"kind": "goal", "statement": "Hardware-in-the-loop execution confirms deadline margins under peak load.", "status": "not_run", "undeveloped": true}},
        {"id": "Field", "label": "Operational preconditions confirmed", "data": {"kind": "goal", "statement": "Deployment environment, calibration state, and operator procedures match the frozen assumptions.", "status": "not_run", "undeveloped": true}}
      ],
      "edges": [
        {"id": "hw-a", "from": "Hw", "to": "HostTrap", "relation": "in_context_of"},
        {"id": "hw-1", "from": "Hw", "to": "Timing", "relation": "supported_by"},
        {"id": "hw-2", "from": "Hw", "to": "Field", "relation": "supported_by"}
      ]
    },
    {
      "id": "handoff",
      "title": "Non-self-authorizing handoff",
      "description": "Bind plans, transformations, graph freshness, and reviews to raw bytes while reserving sign-off for humans.",
      "size": "fit",
      "layout": {"kind": "assurance_case"},
      "nodes": [
        {"id": "Pkg", "label": "Handoff preserves independent auditability", "focal": true, "data": {"kind": "goal", "statement": "Every check, transformation, and review binds to unmodified original bytes without self-asserting human release authority.", "status": "supported"}},
        {"id": "Human", "label": "Accountable human sign-off", "data": {"kind": "context", "statement": "Domain acceptance and release authorization are recorded by named human owners outside producer payloads."}},
        {"id": "Bundle", "label": "Sealed inventory & ADD bundle", "data": {"kind": "solution", "statement": "critx.inventory/1 and critx.add-bundle/2 reconcile trace counts, stale notes, open challenges, and SHA-256 bindings.", "status": "supported"}},
        {"id": "Offline", "label": "Producer-free examination & replay", "data": {"kind": "solution", "statement": "CritX CERT verifies recorded artifacts offline and optionally repeats pinned verification recipes in an isolated workspace.", "status": "supported"}}
      ],
      "edges": [
        {"id": "pk-c", "from": "Pkg", "to": "Human", "relation": "in_context_of"},
        {"id": "pk-1", "from": "Pkg", "to": "Bundle", "relation": "supported_by"},
        {"id": "pk-2", "from": "Pkg", "to": "Offline", "relation": "supported_by"}
      ]
    }
  ]
}
```

## 02 Keep specifications, transformations, and code aligned as systems evolve

Engineering drift accumulates at handoff seams: a requirement table moves into an issue tracker, a deployment manifest is rewritten for a new orchestrator, or a shared module changes while architecture notes and review approvals remain frozen on yesterday's code. Assurance-driven design closes those seams continuously during development rather than reconstructing traceability after the fact:

- **Deterministic artifact transformations:** When requirements, configuration policies, or deployment topologies move across formats in [ReGen](https://regen.critx.ai/), each hop records element provenance and explicit structural loss metrics, and derives matching verification policies from the same source specification.
- **Repository impact.** The observed graph records implementation, verification and evidence relationships. An overlay records authored groups, links, input declarations and notes. The resolved view keeps their origins visible.
- **Independent criticism and byte-quoted review:** Consequential plans and patches are routed to read-only critics from an independent model family, and human technical reviews ([Check a review](review.md)) quote exact file revisions so any subsequent edit invalidates stale sign-off automatically.

### Recompute repository impact

Bind the observed [graph](file-repo-graph-schema.md) and every original that supplies evidence. Include the [overlay](file-repo-graph-overlay-schema.md) when a declaration contributes. Pass both records to [`resolve`](file-resolve-rs.md), using `None` for an absent overlay. It checks workspace identity, endpoint kinds, tree inputs and subsystem membership. Containment must remain acyclic through depth 64. Ordinary dependency cycles remain visible.

A missing annotation target counts as stale. For a present target, an unbound note remains commentary. A bound note is fresh only if its digest matches the original source or the canonical defining row for a non-file target. A build target uses its canonical `BuildTarget` row. Record the manifest through `inputs` and omit `source` on the target node. A subsystem's row includes its sorted members.

[`trace`](file-resolve-rs.md) collects distinct requirement IDs from observed nodes and covered IDs from implementation and verification edges. Modules implement requirements. Modules and tests can verify them. Repeated edges to one requirement cannot cover another. A `CX-ADD-GRAPH-IMPACT` pass requires a complete scan, no omitted sources, a nonempty requirement set, both covered sets equal to that set and no stale notes. Declared links confer no coverage. A verification edge identifies a check. Its result needs separate evidence.

The [brief](file-repo-brief-schema.md) summarizes selected packages, build rules, checks, assurance changes and omissions. For a [session citation](file-span-rs.md), supply the original byte stream and verify exactly the indicated range, including any bytes across a chunk boundary. The caller supplies the capture evidence and decides which sources to trust.

## 03 Enforce non-self-authorizing handoffs across teams and suppliers

Bind each record to the originals that an independent examiner needs. The examiner chooses the policy and readers and keeps deployment decisions separate from technical findings.

| Contract | Role in the engineering process | Boundary enforced |
| --- | --- | --- |
| [`critx.inventory/1`](wire.md) and [`critx-wire.packet/1`](wire.md) | Bind every delivered source file, specification, report, and selectively redacted supplier artifact by logical key, byte length, and SHA-256. | Any silent byte rewrite, whitespace reformat, or equal-length substitution fails digest verification before content credit is granted. |
| [`critx.verification-recipe/1`](proof.md) | Declare the pinned inputs, driver, pillar (`test`, `static_analysis`, `model_check`, `prover`), strength (`V1`–`V5`), and expected outputs for C, C++, and Rust checks. | Allows [CritX CERT](https://critx.ai/cert/) to examine recorded outputs offline with zero build tools or repeat steps independently in a clean workspace without letting the recipe pick executables. |
| [`critx.target-measurement/1`](proof.md) | Tie an image or model, stimulus and raw sample stream to a clock domain and channel budgets. | Rejects ambiguous column roles and invalid scales. The examiner checks whether the observed environment meets the required minimum. |
| [`critx.instrumentation-equivalence/1`](proof.md) | Compare two builds against one stimulus corpus and check probe overhead separately. | Requires distinct builds and trace keys. Rejects declared probe interference and claims of established target worst-case execution time. |
| [`critx.repo-graph/2`](file-repo-graph.md) and [`critx.repo-graph-overlay/1`](file-repo-graph-overlay.md) | Join a snapshot to its declarations. | Rejects mismatched workspaces and unresolved members or links. |
| [`critx.repo-brief/1`](file-repo-brief.md) | Orient a reader to the snapshot and its assurance baseline. | Records missing inputs and omitted rows within 8,192 bytes. |
| [`critx.reduction-proposal/1`](review.md) | Assign listed bytes to review units and identify shared support and imported contracts. | The examiner checks the population and compatibility independently of the proposed grouping and owner questions. |
| [`critx.add-bundle/2`](file-add-bundle.md) | Reconcile requirement trace coverage, repository-graph freshness, resolved challenges, transformation receipts, and review status across the selected assurance gates. | Rejects passing gates when stale notes or open challenges remain, and refuses any payload that self-asserts `domain_acceptance` or `release_authorized`. |

An offline examination covers the checked originals and obligations. Accountable engineers weigh those results and any open operating bounds when making [acceptance and release decisions](lifecycle.md).
