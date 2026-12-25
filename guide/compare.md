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

Exact byte identity is the lowest-level mechanism behind CritX's [design philosophy](home.md), [core values](values.md), and [assurance-driven design](assurance-driven-design.md). Once two equal-value files retain distinct digests, higher-level readers can verify multi-file deliveries without trusting intermediate producers:

- Use `critx-wire` to [seal flat inventories or selective-disclosure packets](wire.md) under [upfront parser limits](limits.md).
- Add `critx-protocol` to [trace multi-view decisions and ADD handoffs](lifecycle.md), [check quoted review spans](review.md), or [decode pinned proof receipts](proof.md).

These pages bind Foundation's golden test fixtures. Matching bytes confirm that a file equals the original a record names; callers still choose the expected reader, judge the technical evidence, and decide whether an action is authorized.
