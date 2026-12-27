# Compare two files

A reviewer checks a JSON file, and a formatter later rewrites it without changing its name, byte length, or decoded value. CritX Foundation lets the next tool detect that substitution before reusing the earlier review or verification receipt.

```regen-include
comparison
```

## Check the binding

Open [literal.bytes.json](file-literal-bytes.md) and follow its `key`. The reader compares the original byte length and SHA-256 digest recorded for that logical key. Substitute the escaped file under the same key and the [refusal](file-refusal.md) points directly to `/sha256`; restore the unmodified original rather than reformatting the replacement.

```regen-include
inventory
```

Select a file in the diagram to inspect its neighbors. Double-click, double-tap, or press Shift+Enter on a node to open its record, and use Back to return to your place.

[Inspect the inventory](file-inventory.md) or [browse all files](catalog.md) to trace every reference. Each file page lists the bindings declared in that original alongside the records that cite it.

## How byte comparison enables the rest of Foundation

In [assurance-driven design](assurance-driven-design.md), the same comparison ties a claim to the files an examiner checked. If any file changes, the recorded digest lets the next examiner identify which evidence needs review.

- Use `critx-wire` to [record SHA-256 digests of the raw bytes in an inventory](wire.md) under [explicit reader limits](limits.md).
- Use the schemas and readers in `critx-protocol` to [trace decisions and `critx.add-bundle/1` handoffs](lifecycle.md), [check quoted review spans](review.md) or [decode proof receipts](proof.md).

The caller selects the reader and judges whether the evidence supports the claim. See Foundation's [design philosophy](home.md) and the CritX guidelines on [core values and engineering culture](https://critx.ai/guidelines/culture/).
