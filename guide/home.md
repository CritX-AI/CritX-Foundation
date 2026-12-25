# Design philosophy and use cases

Engineering teams building dependable software face a compounding verification gap: requirements and deployment models fracture across incompatible tools, coding agents generate and reformat code faster than reviewers can inspect it, and green pipeline summaries routinely mask skipped tests or unstated operating bounds. CritX Foundation (`critx-wire` and `critx-protocol`) anchors the CritX suite around one premise: system and agent capabilities should scale only as fast as teams can verify them against unmodified original bytes, while keeping technical judgment and release authority strictly human.

## Core philosophy: values and assurance-driven design

Two linked chapters under **Core and values** define why Foundation separates raw byte identity, bounded decoding, verification evidence, and human authority:

- [Core values](values.md) ground every contract in **Integrity** (unmodified byte bindings and distinct failure, refusal, and unexamined states), **Respect** (local offline custody, selective-disclosure commitment vaults, and non-coercive tooling), **Discernment** (strict boundaries between automated observations, bounded formal proofs, and human decisions), and **Balance** (upfront parser budgets and rigor scaled to consequence).
- [Assurance-driven design](assurance-driven-design.md) turns those values into an operational engineering loop: state a falsifiable claim, explicit assumptions, and a discriminating counter-observation before editing code; propagate changes deterministically across projections and repository graphs; and examine the sealed [`critx.add-bundle/1`](file-add-bundle.md) delivery offline without trusting producer assertions.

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
| Formal proof envelopes | [Read a proof receipt](proof.md) | How `ProofReceipt::decode_native` checks `critx-native/2` headers, pinned schemas, and solver dispositions without re-running provers. |
| Self-applied argument | [Assurance case](assurance.md) | How Revision 8 of Foundation's GSN case binds 24 design, test, and formal proof records (`Sn1`–`Sn24`) and defeats self-authorizing bundles (`CG5`). |
| Complete fixture audit | [Evidence gaps](gaps.md) and [All files](catalog.md) | Every `Match`, `Stale`, and `Missing` binding across the 67 originals in this guide, paired with downloadable raw bytes and `agents/all.txt`. |

See [Engineering culture](https://critx.ai/guidelines/culture/) in the CritX development guidelines for the daily team, interface, and review practices built on this foundation. CritX Foundation is licensed under the [Sustainable Use License 1.0](../LICENSE).
