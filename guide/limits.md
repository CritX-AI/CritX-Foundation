# Reader limits

When a reader refuses an input, use `code` to classify the problem and `next` to choose a correction. For a `limit` refusal, `pointer` names the budget and `node_pointer` locates the input when known. Reduce the selection or choose a larger caller budget within the format ceiling.

## Wire defaults

```regen-include
limits
```

`Limits::default()` counts depth from zero and includes keys in the node count. String limits count decoded UTF-8 bytes. The [JSON reader](file-bounded-rs.md) rejects duplicate decoded keys and trailing values.

## Packet ceilings

Packets allow at most 1 MiB, depth 16, 1,048,576 nodes, 65,536 entries per container and 65,536 bytes per string. A caller can lower these ceilings. Numeric values must be signed 64-bit integers; a floating-point spelling is invalid even for a whole number.

## Repository, ADD and reduction proposal ceilings

Use `decode_with_budget` with one remaining node count for the examination. Each successful parse debits one tree, including its keys. Stop on any refusal. The caller can lower every JSON ceiling. Both the input and the canonical encoding must fit the byte limit. Omit absent fields and keep ordered lists distinct.

| Record | Bytes | Nodes | Depth | Entries per container | String bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Graph](file-repo-graph-rs.md) | 16 MiB | 2,097,152 | 16 | 131,072 | 4,096 |
| [Overlay](file-repo-graph-overlay-schema.md) | 4 MiB | 524,288 | 16 | 16,384 | 4,096 |
| [Brief](file-repo-brief-rs.md) | 8,192 | 4,096 | 12 | 128 | 4,096 |
| [Standalone span](file-span-rs.md) | 2,048 | 9 | 1 | 4 | 1,024 |
| [ADD v2](file-add-rs.md) | 1 MiB | Caller | Caller | Caller | 4,096 |
| [Reduction proposal](file-reduction-proposal-rs.md) | 4 MiB | Caller | Caller | Caller | 4,096 |

Repository IDs allow 128 ASCII bytes. Labels allow 256 UTF-8 bytes, short brief fields 160 and long text 4,096. A key allows 1,024 bytes with 128 per component. The schemas count characters. The readers enforce byte limits too.

| Scope | Inclusive limits |
| --- | --- |
| Graph | 64 include roots, 32,768 nodes, 4,096 targets, 128 features per target, 131,072 edges and inputs combined, 16,384 omissions and 16,384 unresolved rows |
| Symbols | 4,096 per module, 65,536 in total |
| Overlay | 512 subsystems, 16,384 memberships, 4,096 annotations, 8,192 links and 4,096 declared inputs |
| Subsystem or annotation | 64 invariants each, 16 citations per annotation |
| Resolved view | 65,536 nodes, 262,144 relations, containment depth 64 |
| Citation | 2,048 canonical JSON bytes per citation, 1–16,384 original bytes per interval, 64 MiB total range work, distinct source, offset and length triples |
| Brief | 32 packages, 16 subsystems, 26 modules, 32 protected paths, 64 invariants, 32 checks, 8 missing source kinds and 14 omission rows |
| Brief lists | 6 roles per package, 16 triples, 16 assurance roots and 32 entries in each other nested list |
| ADD | 1–64 gates in rule ID order, with evidence in key order |

A brief needs a baseline to list changes in `opened`, `resolved` or `newly_stale`, including omission counts for those sections.

## Verification recipe ceilings

The [recipe reader](file-verification-rs.md) applies the caller's JSON limits within 1 MiB and 1,024 entries per container. The parser stops at the first excess entry, before typed decoding. The canonical encoding must also fit in 1 MiB. All ceilings are inclusive.

| Scope | Limit |
| --- | --- |
| Recipe | 1–256 steps with distinct IDs |
| Step | 128 arguments, 64 environment names, 1,024 requirement references, 1–1,024 outputs |
| Original bindings per step | 1,024 inputs and recorded outputs combined |
| Recipe ID, step ID, role, executable or environment name | 128 ASCII bytes each |
| Reader or requirement reference | 256 ASCII bytes each |
| Title, version or argument | 4,096 UTF-8 bytes each, without control characters |

Omit absent options. The [schema](file-verification-recipe-schema.md) counts characters, while the reader checks UTF-8 bytes, strict order, repeated bindings and portable output names.

## Measurement and equivalence limits

Both [target evidence readers](proof.md) apply the caller's JSON limits and a 1 MiB ceiling to each declaration. The canonical encoding must also fit in 1 MiB. Omit absent fields and keep all authority flags false.

| Scope | Inclusive limit |
| --- | --- |
| Measurement campaign | 1–128 channels with distinct IDs |
| Channel | 64 UTF-8 bytes per unit, 0–9 fractional digits, 256 distinct requirement IDs |
| Equivalence declaration | 256 distinct requirement IDs |
| Stimulus corpus or trace | 4 MiB per stream, 1–4,096 distinct stimulus IDs |
| Trace row | 256 UTF-8 bytes per decision, 64 signed 64-bit outputs |

## Choose the next action

Check `key` for the affected original and `inventory_key` for the inventory that cites it. An empty pointer means the root. A missing key means the reader has no key to report.

The [lifecycle codec](file-codec-rs.md) escapes `~` as `~0` and `/` as `~1` in producer field names. The [standalone evidence readers](file-evidence-rs.md) restrict diagnostic paths to known fields and array indices. A path stops before the first unrecognized field.

When the parser reports a location, `position` gives the line and byte column. A valid JSON document can still have the wrong structure. If the reader reports `malformed_input` at the root of a [native envelope](proof.md) without a position, check the required header fields and their types.

The libraries return these fields to the caller without logging them. Display text escapes control characters and can shorten long locations. Serialize the refusal to retain exact keys and pointers; avoid logging a record or error dump to recover them.

A [binding mismatch](file-refusal.md) calls for the named original. An [unsupported format](file-refusal-unlocated.md) calls for a reader that supports the declared format. Trying another reader on the same bytes can hide the actual failure.
