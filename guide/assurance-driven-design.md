# Assurance-driven design

A parser can reject a 1,025-byte document delivered in a single read and still accept those exact bytes when a transport splits them across two reads. Assurance-driven design treats every consequential or severe change as an explicit assurance delta: you state the falsifiable claim, its operating assumptions, and a discriminating counter-observation before editing code, then bind every resulting check and review to unmodified original bytes.

## Worked assurance delta: one limit across two reads

Splitting an input stream after byte 1,024 exposes any counter that resets between read calls. In the four-view argument below, the [document-limit claim](#doc-diagram-1-view-claims) drives both the [caller and repository-graph scope](#doc-diagram-1-view-transform-and-graph) and the [frozen offline handoff](#doc-diagram-1-view-offline-gate) before any test runs.

```regen-diagram
{
  "format": "regen.diagram/1",
  "id": "foundation-add-loop",
  "title": "One limit across two reads",
  "description": "A proposed assurance delta for REQ-READER-1 before test execution.",
  "root": "root",
  "views": [
    {
      "id": "root",
      "title": "Reader handoff",
      "description": "Open a branch to inspect the discriminating read schedules, caller impact, or non-self-authorizing bundle.",
      "size": "fit",
      "layout": {"kind": "assurance_case"},
      "nodes": [
        {"id": "Handoff", "label": "The handoff covers the split read", "focal": true, "data": {"kind": "goal", "statement": "The delivery supports the 1,024-byte document-limit claim across single-read and split-read schedules.", "status": "in_progress"}},
        {"id": "Scope", "label": "One document per stream", "data": {"kind": "context", "statement": "REQ-READER-1 caps a document at 1,024 raw bytes on streams carrying one otherwise valid document."}},
        {"id": "Plan", "label": "Follow the claim to frozen bytes", "data": {"kind": "strategy", "statement": "Separate document length from per-read chunk length, trace every caller of the shared reader, and verify the handoff bundle offline.", "status": "in_progress"}},
        {"id": "Claim", "label": "Both schedules share one limit", "child": "claims", "data": {"kind": "goal", "statement": "The reader enforces one cumulative 1,024-byte ceiling across single and chunked reads.", "status": "not_run"}},
        {"id": "Impact", "label": "Checks reach every caller", "child": "transform-and-graph", "data": {"kind": "goal", "statement": "Derived fixtures and checks exercise both CLI and MCP callers on the selected runner cells.", "status": "not_run"}},
        {"id": "Gate", "label": "Handoff binds examined bytes", "child": "offline-gate", "data": {"kind": "goal", "statement": "critx.add-bundle/1 binds observations, graph freshness, and review records without self-asserting human authority.", "status": "not_run"}}
      ],
      "edges": [
        {"id": "scope", "from": "Handoff", "to": "Scope", "relation": "in_context_of"},
        {"id": "approach", "from": "Handoff", "to": "Plan", "relation": "supported_by"},
        {"id": "claim", "from": "Plan", "to": "Claim", "relation": "supported_by"},
        {"id": "coverage", "from": "Plan", "to": "Impact", "relation": "supported_by"},
        {"id": "binding", "from": "Plan", "to": "Gate", "relation": "supported_by"}
      ]
    },
    {
      "id": "claims",
      "title": "Document limit",
      "description": "Keep the payload fixed at 1,025 bytes and vary the read schedule so a per-read counter cannot hide.",
      "size": "fit",
      "layout": {"kind": "assurance_case"},
      "nodes": [
        {"id": "Claim", "label": "Both schedules share one limit", "focal": true, "data": {"kind": "goal", "statement": "The reader enforces one cumulative 1,024-byte ceiling across single and chunked reads.", "status": "not_run"}},
        {"id": "Harness", "label": "Harness observes chunk boundaries", "data": {"kind": "assumption", "statement": "The test harness forces and records read sizes at the reader boundary without coalescing buffers."}},
        {"id": "Control", "label": "Boundary documents pass", "data": {"kind": "goal", "statement": "Valid documents of 1,023 and 1,024 bytes decode cleanly so an unconditional refusal fails the control.", "status": "not_run", "undeveloped": true}},
        {"id": "Refusal", "label": "Byte 1,025 triggers refusal", "data": {"kind": "goal", "statement": "A 1,025-byte read and a 1,024-plus-1 split read return the same typed limit refusal.", "status": "not_run", "undeveloped": true}},
        {"id": "Reset", "label": "Counter resets per read", "data": {"kind": "goal", "statement": "If each read restarts the byte count, both chunks fit below 1,024 bytes and an oversized payload passes.", "status": "unknown", "undeveloped": true}}
      ],
      "edges": [
        {"id": "boundary", "from": "Claim", "to": "Harness", "relation": "in_context_of"},
        {"id": "control", "from": "Claim", "to": "Control", "relation": "supported_by"},
        {"id": "refusal", "from": "Claim", "to": "Refusal", "relation": "supported_by"},
        {"id": "defeater", "from": "Reset", "to": "Refusal", "relation": "challenges"}
      ]
    },
    {
      "id": "transform-and-graph",
      "title": "Caller and projection scope",
      "description": "Preserve byte units across fixture generation and trace the shared reader to every entry point.",
      "size": "fit",
      "layout": {"kind": "assurance_case"},
      "nodes": [
        {"id": "Impact", "label": "Checks reach every caller", "focal": true, "data": {"kind": "goal", "statement": "Derived fixtures and checks exercise both CLI and MCP callers on the selected runner cells.", "status": "not_run"}},
        {"id": "Spec", "label": "ReGen preserves byte units", "data": {"kind": "goal", "statement": "Converted fixture tables and derived policies preserve raw byte lengths, split offsets, and refusal codes without loss.", "status": "not_run", "undeveloped": true}},
        {"id": "Graph", "label": "Repository graph links callers", "data": {"kind": "goal", "statement": "The co-forged graph connects the shared reader to CLI and MCP entry points, tests, and cumulative-byte notes.", "status": "not_run", "undeveloped": true}},
        {"id": "Cells", "label": "Runner cells execute bound fixtures", "data": {"kind": "goal", "statement": "Staged runner cells execute both callers against the exact fixture digests under the 1,024-byte ceiling.", "status": "not_run", "undeveloped": true}}
      ],
      "edges": [
        {"id": "unit", "from": "Impact", "to": "Spec", "relation": "supported_by"},
        {"id": "paths", "from": "Impact", "to": "Graph", "relation": "supported_by"},
        {"id": "runs", "from": "Impact", "to": "Cells", "relation": "supported_by"}
      ]
    },
    {
      "id": "offline-gate",
      "title": "Offline handoff gate",
      "description": "Foundation's protocol reader enforces structural and authority boundaries before CERT credits the delivery.",
      "size": "fit",
      "layout": {"kind": "assurance_case"},
      "nodes": [
        {"id": "Gate", "label": "Handoff binds examined bytes", "focal": true, "data": {"kind": "goal", "statement": "critx.add-bundle/1 binds observations, graph freshness, and review records without self-asserting human authority.", "status": "not_run"}},
        {"id": "Owner", "label": "Sovereign human decisions", "data": {"kind": "context", "statement": "Named human owners decide Domain Acceptance and AoU-5 release authorization outside automated gates."}},
        {"id": "Bundle", "label": "AddBundle enforces consistency", "data": {"kind": "goal", "statement": "AddBundle::decode reconciles counts, blocks stale notes or open challenges, and rejects true authority flags.", "status": "not_run", "undeveloped": true}},
        {"id": "Exam", "label": "CERT verifies frozen originals", "data": {"kind": "goal", "statement": "Offline examination compares every RecordRef against the sealed inventory without running producers.", "status": "not_run", "undeveloped": true}}
      ],
      "edges": [
        {"id": "authority", "from": "Gate", "to": "Owner", "relation": "in_context_of"},
        {"id": "originals", "from": "Gate", "to": "Bundle", "relation": "supported_by"},
        {"id": "examination", "from": "Gate", "to": "Exam", "relation": "supported_by"}
      ]
    }
  ]
}
```

## 01 State the claim and falsifying observation first

Before dispatching an implementation worker, record what must hold, under which environment assumptions it holds, and which observation would prove the design wrong. Freezing positive controls alongside the split-read boundary prevents an overly broad refusal or a coalesced buffer from masquerading as a fix:

| Bytes at the reader | Expected observation | Fault exposed |
| --- | --- | --- |
| 1,023 in one read | Decode the document | Premature refusal below the ceiling |
| 1,024 in one read | Decode the document | Off-by-one boundary refusal |
| 1,025 in one read | Refuse with `limit` and name the budget pointer | Missing document ceiling |
| 1,024 followed by 1 | Return the same `limit` refusal for the split stream | Per-read counter reset |

Record the counter-reset hypothesis as an explicit counter-goal and freeze the table in a [plan record](file-plan.md) (`critx.plan/1`). For consequential and severe changes, an independent plan critic inspects that exact plan revision and issues an approving [critic verdict](file-critic-verdict.md) (`critx.critic-verdict/1`) before implementation begins.

## 02 Propagate across projections and repository graphs

Code rarely lives behind a single entry point: a shared reader, specification table, deployment topology, and policy file can drift independently unless every projection binds back to its source bytes.

- ReGen converts requirement tables, deployment manifests, and policy obligations deterministically while measuring structural coverage and preserving byte-span traces.
- CritX Workflow builds a co-forged repository graph connecting source modules, callers, invariants, tests, and GSN goals; editing the shared reader immediately selects both callers and flags any forged note whose underlying source digest changed.
- Independent technical review ([Check a saved review](review.md)) quotes exact spans on the delivered bytes so any post-review edit automatically marks the affected review unit stale.

## 03 Enforce non-self-authorizing handoffs in Foundation

At candidate or release handoff, Foundation's [`critx_protocol::add::AddBundle`](file-add-rs.md) reader turns the [core values](values.md) of integrity and discernment into machine-checked invariants over [`critx.add-bundle/1`](file-add-bundle.md):

1. Calling `AddBundle::decode` applies caller [JSON budgets](limits.md) within a 1 MiB ceiling and checks the closed [`add-bundle.schema.json`](file-add-bundle-schema.md) contract without fallback.
2. The validator reconciles requirement trace totals (`covered + uncovered + deferred == total`), rejects a passing graph-impact gate whenever `stale_forged_notes` is nonzero, rejects a passing challenge gate whenever `unresolved_challenges` is nonzero, and requires `J-DEFERRED:` rationales on deferred gates.
3. `AddBundle::all_bindings` projects every cited policy lock, assurance case, repository graph, transformation receipt, runner record, check output, and review into one deduplicated key sequence, refusing any conflicting byte length, SHA-256 digest, or role format at the same logical key.
4. Both `AddBundle` and `AddAuthorityBoundary` omit public `serde::Deserialize` and reject any payload where `domain_acceptance` or `release_authorized` is `true` ([add_bundle.rs](file-add-bundle-rs.md), defeating `CG5` in the [Foundation assurance case](assurance.md)).

Offline examination in CritX CERT verifies those bound originals against a flat [inventory](wire.md) without invoking Workflow, ReGen, or build scripts. Passing bundle examination establishes what the checks observed on the frozen bytes; named human owners still judge Domain Acceptance and [release authorization](lifecycle.md#distinguish-the-decision-from-permission) separately. See [Assurance-driven design rules](https://critx.ai/guidelines/assurance-driven-design/) in the CritX development guidelines for the normative `CX-ADD-*` enforcement table.
