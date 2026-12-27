# Design philosophy and use cases

To reuse a review or a test result, you need to know which files it covered and whether the delivery still contains those exact bytes. Foundation lets you check both the originals and the records that refer to them offline.

## Core philosophy

In [assurance-driven design](assurance-driven-design.md), state the claim, its operating assumptions and an observation that would overturn it before changing the implementation. Record which checks address the claim and which questions remain open.

`critx-wire` binds each original in an [inventory](wire.md) by logical key, byte length and SHA-256 of the raw bytes. `critx-protocol` defines the schemas and readers for records such as [`critx.add-bundle/1`](file-add-bundle.md). Its reader checks gate declarations and evidence references. Domain Acceptance and release authorization remain with the responsible people.

The CritX guidelines describe the [core values and engineering culture](https://critx.ai/guidelines/culture/) behind these practices.

```regen-diagram
{
  "format": "regen.diagram/1",
  "id": "foundation-architecture",
  "title": "From falsifiable claim to offline verification",
  "description": "Select a stage to see how Foundation binds claims, artifacts, and authority boundaries across the lifecycle.",
  "root": "flow",
  "views": [
    {
      "id": "flow",
      "title": "Philosophy to enabling mechanisms",
      "description": "Foundation keeps raw byte identity, protocol consistency, offline examination, and human sign-off distinct.",
      "size": "fit",
      "layout": {"kind": "architecture", "direction": "right"},
      "nodes": [
        {"id": "claim", "label": "01 Claim & challenge", "description": "Freeze the operating assumptions, falsifying observation, and independent critic verdict before dispatch (critx.plan/1, critx.critic-verdict/1)."},
        {"id": "wire", "label": "02 Raw-byte bindings", "description": "Bind every original by logical key, exact byte length, and SHA-256 under upfront parser budgets (critx-wire ArtifactSet, Limits)."},
        {"id": "protocol", "label": "03 Multi-view records", "description": "Reconcile baseline, attempt, and delivery views, quoted reviews, proof receipts, and ADD gates (critx-protocol, critx.add-bundle/1)."},
        {"id": "exam", "label": "04 Offline examination", "description": "Verify inventories, derived policies, test populations, and GSN arguments without running producers (CritX CERT)."},
        {"id": "owner", "label": "05 Human authority", "description": "Accountable domain owners judge residual risk and issue explicit release authorization outside self-asserted payloads."}
      ],
      "edges": [
        {"id": "e1", "from": "claim", "to": "wire", "description": "Fix expected originals and limits"},
        {"id": "e2", "from": "wire", "to": "protocol", "description": "Verify cross-view bindings"},
        {"id": "e3", "from": "protocol", "to": "exam", "description": "Seal non-self-authorizing bundle"},
        {"id": "e4", "from": "exam", "to": "owner", "description": "Report examined facts and gaps"}
      ]
    }
  ]
}
```

## Core intention and use cases

Foundation provides zero-I/O Rust building blocks (`#![forbid(unsafe_code)]`, empty default feature sets) that let single-user local checkouts, multi-agent worktrees, and cross-organization Git handoffs verify identical facts from identical bytes.

### 01 High-velocity agentic engineering without silent drift

Coding agents, formatters, and refactoring scripts frequently rewrite whitespace, Unicode escapes, or adjacent lines while preserving decoded JSON or AST values. Binding plans, isolated cross-family critic verdicts, test runs, and line-quoted reviews to raw SHA-256 digests ensures no stale approval survives an unreviewed edit across [CritX Workflow](https://critx.ai/workflow/) worktrees.

### 02 Cyber-physical and regulated operating envelopes

Across aerospace, automotive, medical-device, and robotics projects, passing host tests routinely sit beside open physical-envelope, timing, or clinical obligations. Foundation's Dialectical GSN records, `V1`–`V5` verification receipts, and explicit gap states let teams prove bounded software kernels (`V4` Kani, `V5` Rust-to-Lean agreement) while keeping unmeasured target assumptions visibly open until domain testing closes them.

### 03 Deterministic migrations and selective-disclosure supply chains

When organizations migrate legacy deployment stacks, normalize requirement sets, or redact private identifiers with [ReGen](https://regen.critx.ai/), Foundation's inventories (`critx.inventory/1`) and commitment packets (`critx-wire.packet/1`) preserve cryptographic provenance across every hop without exposing confidential paths or customer data to external partners.

### 04 Producer-free offline audits and release gates

External assessors, air-gapped CI gates, and release boards rarely trust — or want to execute — a supplier's build scripts, model generators, or solver toolchains. Packaging artifacts and [`critx.add-bundle/1`](file-add-bundle.md) records against a flat inventory lets [CritX CERT](https://critx.ai/cert/) audit every binding, policy obligation, and review unit offline from raw bytes alone.

### 05 Repeat a supplier's verification

Use a [verification recipe](proof.md) to identify the inputs, tool and expected outputs for each C, C++ or Rust check. Workflow can declare the same steps in a new project, during migration or in an external overlay that leaves the source tree unchanged. An examiner can check the original reports offline and compare them with outputs from an independent replay.

## Stepwise adoption

1. **01 Bind individual files and receipts:** Embed `critx-wire` or use `regen` and `critx-cert` on existing repositories to catch byte drift, enforce deterministic JSON limits, and audit JUnit, SARIF, or SBOM outputs without changing build systems.
2. **02 Connect multi-view plans, graphs, and reviews:** Add `critx-protocol` records via `critx-workflow` to link baseline, attempt, and delivery views, invalidate stale review quotes automatically, and derive deterministic CERT policies from requirements and repository maps.
3. **03 Seal full assurance-driven handoffs:** Package candidate and release deliveries as `critx.add-bundle/1` inventories backed by linked GSN arguments, reserving Domain Acceptance and `AoU-5` release authorization for accountable human owners.

## How Foundation enables this

The remainder of this guide is organized around the concrete mechanisms in `critx-wire` and `critx-protocol` that make these guarantees hold on real bytes, followed by Foundation's own verification records.

| Mechanism or record | Chapter | What it establishes |
| --- | --- | --- |
| Byte identity | [Compare two files](compare.md) | Why equal-length, equal-value JSON originals (`literal.json` vs. `escaped.json`) produce distinct bindings and deterministic `/sha256` refusals. |
| Sealed collections | [Inventories and packets](wire.md) | How flat `critx.inventory/1` manifests check file sets in strict key order and how `critx-wire.packet/1` separates opaque occurrences from explicit relations. |
| Upfront resource bounds | [Reader limits](limits.md) | How byte, depth, node, container, and string ceilings refuse malformed or oversized untrusted inputs before allocation or panics. |
| Cross-view lifecycles | [Trace a decision](lifecycle.md) | How plans, critic verdicts, runs, `critx.add-bundle/1` handoffs, and release authorizations stay distinct across baseline, attempt, and delivery views. |
| Quoted human reviews | [Check a saved review](review.md) | How `critx.review/1` ties findings and waivers to exact file revisions and quoted regions so unreviewed edits cannot inherit prior sign-off. |
| Verification and target evidence | [Examine recorded results](proof.md) | Match reports to recipes, check scaled samples and compare instrumented and uninstrumented traces for the same stimuli. |
| Self-applied argument | [Assurance case](assurance.md) | How revision 13 binds the reader designs, schemas, fixtures and tests to claims about the evidence they admit. |
| Complete fixture audit | [Evidence gaps](gaps.md) and [All files](catalog.md) | Every `Match`, `Stale`, and `Missing` binding across the selected originals, paired with downloadable raw bytes and `agents/all.txt`. |

CritX Foundation is licensed under the [Sustainable Use License 1.0](../LICENSE).
