# CritX Foundation

CritX Foundation pairs a zero-I/O Rust wire kernel (`critx-wire`) with shared protocol schemas and readers (`critx-protocol`). The kernel binds each original by logical key, byte length, and SHA-256 digest of its raw bytes. These bindings link source files, repository graphs and architectural overlays, plans, reviews, verification recipes, assurance-driven design bundles, and Dialectical Goal Structuring Notation assurance cases. With resource bounds set before decoding, tools and offline examiners can verify the same claims from the exact delivered bytes without invoking producers.

## Core concepts

In [assurance-driven design](assurance-driven-design.md), state the claim, its operating assumptions and an observation that would overturn it before changing the implementation. Record which checks address the claim and which questions remain open.

`critx-wire` binds each original in an [inventory](wire.md) by logical key, byte length and SHA-256 of the raw bytes. `critx-protocol` defines the schemas and readers for records such as [`critx.add-bundle/2`](file-add-bundle.md). Its reader checks gate declarations and evidence references. Domain acceptance and release authorization remain with the responsible people.

The CritX guidelines describe the [core values and engineering culture](https://critx.ai/guidelines/culture/) behind these practices.

```regen-diagram
{
  "format": "regen.diagram/1",
  "id": "foundation-architecture",
  "title": "From claim to release authority",
  "description": "Follow a claim from independent challenge through byte identity, lifecycle records, and offline verification to the release owner.",
  "root": "flow",
  "interactive": false,
  "views": [
    {
      "id": "flow",
      "title": "Philosophy to enabling mechanisms",
      "description": "Foundation keeps raw byte identity, protocol consistency, offline examination, and human sign-off distinct.",
      "size": "fit",
      "layout": {"kind": "steps", "direction": "down"},
      "nodes": [
        {"id": "claim", "label": "Claim & challenge", "description": "Define what would disprove the claim and seek independent review.", "data": {"kind": "stage_step", "number": "01"}},
        {"id": "wire", "label": "Raw-byte bindings", "description": "Bind each original by logical key, byte length, and SHA-256.", "data": {"kind": "stage_step", "number": "02"}},
        {"id": "protocol", "label": "Multi-view records", "description": "Trace the baseline plan, the run, and the delivery to their originals.", "data": {"kind": "stage_step", "number": "03"}},
        {"id": "exam", "label": "Offline examination", "description": "Check the inventory, evidence, and gaps without running the producer.", "data": {"kind": "stage_step", "number": "04"}},
        {"id": "owner", "label": "Human authority", "focal": true, "description": "The release owner weighs residual risk and decides whether to release.", "data": {"kind": "stage_step", "number": "05"}}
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

Across aerospace, automotive, medical-device, and robotics projects, passing host tests routinely sit beside open physical-envelope, timing, or clinical obligations. Foundation's Dialectical GSN records, [`V1`–`V5` verification receipts](https://critx.ai/guidelines/assurance/) (from host checks up to target measurements and formal proofs), and explicit gap states let teams prove bounded software kernels (`V4` Kani, `V5` Rust-to-Lean agreement) while keeping unmeasured target assumptions visibly open until domain testing closes them.

### 03 Deterministic migrations and selective-disclosure supply chains

When organizations migrate legacy deployment stacks, normalize requirement sets, or redact private identifiers with [ReGen](https://regen.critx.ai/), Foundation's inventories (`critx.inventory/1`) and commitment packets (`critx-wire.packet/1`) preserve cryptographic provenance across every hop without exposing confidential paths or customer data to external partners.

### 04 Producer-free offline audits and release gates

External assessors, air-gapped CI gates, and release boards rarely trust — or want to execute — a supplier's build scripts, model generators, or solver toolchains. Packaging artifacts and [`critx.add-bundle/2`](file-add-bundle.md) records against a flat inventory lets [CritX CERT](https://critx.ai/cert/) audit every binding, policy obligation, and review unit offline from raw bytes alone.

### 05 Repeat a supplier's verification

Use a [verification recipe](proof.md) to identify the inputs, tool and expected outputs for each C, C++ or Rust check. Workflow can declare the same steps in a new project, during migration or in an external overlay that leaves the source tree unchanged. An examiner can check the original reports offline and compare them with outputs from an independent replay.

## Stepwise adoption

1. **Bind individual files and receipts:** Embed `critx-wire` or use `regen` and `critx-cert` on existing repositories to catch byte drift, enforce deterministic JSON limits, and audit JUnit, SARIF, or SBOM outputs without changing build systems.
2. **Connect multi-view plans, graphs, and reviews:** Add `critx-protocol` records via `critx-workflow` to link baseline, attempt, and delivery views, invalidate stale review quotes automatically, and derive deterministic CERT policies from requirements and repository maps.
3. **Seal full assurance-driven handoffs:** Package candidate and release deliveries as `critx.add-bundle/2` inventories backed by linked GSN arguments, reserving domain acceptance and human release authorization (`AoU-5`) for accountable owners.

## How Foundation enables this

The remainder of this guide is organized around the concrete mechanisms in `critx-wire` and `critx-protocol` that make these guarantees hold on real bytes, followed by Foundation's own verification records.

| Mechanism or record | Chapter | What it establishes |
| --- | --- | --- |
| Byte identity | [Compare two files](compare.md) | Why equal-length, equal-value JSON originals (`literal.json` vs. `escaped.json`) produce distinct bindings and deterministic `/sha256` refusals. |
| Sealed collections | [Inventories and packets](wire.md) | How flat `critx.inventory/1` manifests check file sets in strict key order and how `critx-wire.packet/1` separates opaque occurrences from explicit relations. |
| Upfront resource bounds | [Reader limits](limits.md) | How byte, depth, node, container, and string ceilings refuse malformed or oversized untrusted inputs before allocation or panics. |
| Cross-view lifecycles | [Trace a decision](lifecycle.md) | How plans, critic verdicts, runs, `critx.add-bundle/2` handoffs, and release authorizations stay distinct across baseline, attempt, and delivery views. |
| Quoted human reviews | [Check a saved review](review.md) | How `critx.review/1` ties findings and waivers to exact file revisions and quoted regions so unreviewed edits cannot inherit prior sign-off. |
| Representative review | [Review groups and proposals](review.md) | Check the support behind a representative judgment and distinguish proposed reductions from contract guarantees. |
| Verification and target evidence | [Examine recorded results](proof.md) | Match reports to recipes, check scaled samples and compare instrumented and uninstrumented traces for the same stimuli. |
| Verification methods | [Verification strategy and formalizations](verification-strategy.md) | Trace each kernel rule to its assumptions, source, applicable requirements and evidence. |
| Self-applied argument | [Assurance case](assurance.md) | How the case binds reader designs, schemas, fixtures, tests and Kani results to the claims they support. |
| Complete fixture audit | [All files](catalog.md) | Follow each binding to its matching original, download the bytes or inspect the full inventory in `agents/all.txt`. |

CritX Foundation is licensed under the [Sustainable Use License 1.0](../LICENSE).
