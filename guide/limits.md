# Reader limits

When a reader refuses an input, use `code` to classify the problem and `next` to choose a correction. For a `limit` refusal, `pointer` names the budget and `node_pointer` locates the input when known. Reduce the selection or choose a larger caller budget within the format ceiling.

## Wire defaults

```regen-include
limits
```

`Limits::default()` counts depth from zero and includes keys in the node count. String limits count decoded UTF-8 bytes. The [JSON reader](file-bounded-rs.md) rejects duplicate decoded keys and trailing values.

## Packet ceilings

Packets allow at most 1 MiB, depth 16, 1,048,576 nodes, 65,536 entries per container and 65,536 bytes per string. A caller can lower these ceilings. Numeric values must be signed 64-bit integers; a floating-point spelling is invalid even for a whole number.

## Choose the next action

Check `key` for the affected original and `inventory_key` for the inventory that cites it. An empty pointer means the root. A missing key means the reader has no key to report.

When the parser reports a location, `position` gives the line and byte column. A valid JSON document can still have the wrong structure. If the reader reports `malformed_input` at the root of a [native envelope](proof.md) without a position, check the required header fields and their types.

The libraries return these fields to the caller without logging them. Display text escapes control characters and can shorten long locations. Serialize the refusal to retain exact keys and pointers; avoid logging a record or error dump to recover them.

A [binding mismatch](file-refusal.md) calls for the named original. An [unsupported format](file-refusal-unlocated.md) calls for a reader that supports the declared format. Trying another reader on the same bytes can hide the actual failure.
