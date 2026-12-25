# Core values

Four core values govern why CritX binds truth to raw bytes, keeps human judgment sovereign, separates evidence from authority, and bounds resource budgets to risk. Together with [assurance-driven design](assurance-driven-design.md), they define Foundation's [design philosophy](home.md) and shape the day-to-day interface, AI-boundary, and review rules in [Engineering culture](https://critx.ai/guidelines/culture/).

## Integrity

Dependable engineering begins with unmodified facts: a system cannot reason honestly about software, hardware, or safety obligations when intermediates silently rewrite bytes or collapse distinct failures into green summaries.

Foundation binds every record directly to exact UTF-8 or binary sequences ([Compare two files](compare.md)) and exposes stale, unexamined, or missing inputs explicitly in [evidence gaps](gaps.md). Failure, refusal, and unexamined states remain distinct across every wire reader so unresolved gaps stay visible until addressed.

## Respect

Automation and assurance tooling exist to serve accountable engineers, reviewers, and operators without eroding their agency, privacy, or local custody over sensitive source material.

Foundation enforces offline verification, selective commitment vaults for private identifiers, and explicit actor attribution at every lifecycle step ([Trace a decision](lifecycle.md)). Saved records carry zero behavioral telemetry or coercive chrome, and technical reviews ([Check a review](review.md)) challenge claims, assumptions, and evidence directly.

## Discernment

Sound engineering judgment requires knowing the exact boundary between what a check observed, what an inference assumes, and which decisions still require domain expertise.

Foundation separates raw observations from derived verdicts, bounded formal harnesses from universal claims ([Read a proof receipt](proof.md), [Assurance case](assurance.md)), and automated gates from human authority; in `critx.add-bundle/1`, passing checks establish examined facts while Domain Acceptance and release sign-off remain strictly human decisions.

## Balance

Verification and governance remain sustainable only when rigor scales with consequence and reversibility rather than adding ceremony or unbounded complexity that outpaces understanding.

Foundation enforces explicit [reader limits](limits.md) before untrusted inputs can exhaust memory, parser depth, or reviewer attention, pairing small zero-toolchain decoders with proportionate assurance tiers so capabilities grow only as fast as teams can verify and maintain them.

These core values are adapted from [jan.toennemann.net/about](https://jan.toennemann.net/about); see [Engineering culture](https://critx.ai/guidelines/culture/) in the CritX development guidelines for the interface, architecture, and collaborative practices derived from them.
