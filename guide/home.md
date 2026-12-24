# Did the file change?

A reviewer checks a JSON file. A formatter rewrites it without changing its name, length or value. CritX Foundation lets the next tool detect the change before it reuses that review.

```regen-include
comparison
```

## Check the binding

Open [literal.bytes.json](file-literal-bytes.md) and follow its `key`. The reader compares the original length and SHA-256 digest at that key. Substitute the escaped file under the same key and the [refusal](file-refusal.md) points to `/sha256`. Restore the original rather than reformatting the replacement.

```regen-include
inventory
```

Select a file in the diagram to see its neighbors. Double-click, double-tap or press Shift+Enter on a file to open its record. Use Back to return to your place.

[Inspect the inventory](file-inventory.md) or [browse all files](catalog.md). The diagrams show selected references. Each file page lists the bindings in that original and the records that cite it.

## Choose a reader

Use `critx-wire` to [compare an inventory or inspect a packet](wire.md) under [explicit limits](limits.md). Add `critx-protocol` to [trace a decision](lifecycle.md), [check a saved review](review.md), or [read a proof receipt](proof.md).

Exact byte bindings sit underneath both agentic and regulated engineering workflows. Across aerospace, automotive, medical, and robotics handoffs, a coding agent, formatter, or transformation pass can silently alter spelling, paths, or revisions while preserving decoded values; `critx-wire` and `critx-protocol` let ReGen transformations, CritX Workflow plans and reviews, and offline CritX CERT examinations verify that every stage inspects the same unmodified bytes.

These are Foundation test fixtures. Matching bytes identify the file a record names; the receiving tool still needs a basis for trusting its producer, judging the result, and deciding whether an action is authorized.

The [Foundation assurance case](assurance.md) binds design records only; Wire's 158 Kani proofs, 153 Lean theorems, and 1,982,450 Rust–Lean agreement cases are reported separately in the proof records. Read CritX's [core values](values.md) for the principles behind these verification boundaries, and [Engineering culture](https://critx.ai/guidelines/culture/) in the development guidelines for team and interface practice. Foundation uses the [Sustainable Use License 1.0](../LICENSE).
