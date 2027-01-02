# critx-wire 0.4.0

Use `critx-wire` when you need to check that a file whose name stayed the same still matches its recorded bytes, without reading ambient files or trusting unverified paths. For a runnable walkthrough that binds a file against its recorded byte length and SHA-256 digest and rejects a same-length substitution, see [Check that a file matches its recorded bytes](https://github.com/CritX-AI/CritX-Foundation/blob/main/README.md#check-that-a-file-matches-its-recorded-bytes) in the root README.

On top of exact byte bindings, `critx-wire` reads bounded JSON and `critx-native/2` envelopes and provides inventory and packet readers under explicit size, nesting, and entry limits. Identifiers referenced in module and test doc comments are defined in the Foundation repository's `docs/requirements.md`.

To verify each file in an inventory and follow a packet root, see [Inventories and packets](https://critx.ai/foundation/wire/) in the [CritX Foundation guide](https://critx.ai/foundation/).

## Requirements and versioning

The crate has no optional features, exports an empty default feature set, and requires Rust 1.98 or newer. Because canonical JSON bytes depend on the serializer version, `critx-wire` requires `serde_json` 1.0.157 exactly with `float_roundtrip` and `raw_value` enabled. Adopting a newer serializer requires a new `critx-wire` release. Cargo cannot resolve a dependency that requires a later 1.0.x release (for example, `serde_json = "1.0.158"`) or pins a different 1.0.x release. With Cargo resolver 3, Cargo unifies `float_roundtrip` and `raw_value` for normal dependencies that share the same resolved `serde_json` instance, whereas build dependencies and procedural macros resolve features separately.

Before 1.0, a `0.4.z` release only restores the documented contract, while adding or breaking an API or reader increments the second number (for example, `0.5.0`), which Cargo treats as incompatible with `^0.4`. From 1.0 onward, patch releases restore the contract, minor releases add APIs or readers, and major releases may break APIs or drop readers. Changes to schema bytes, canonical encoding, binding meaning, or validation semantics require a new format ID.

## Bindings, inventories, and limits

Bind original bytes in a caller-supplied `ArtifactSet`: a `Bytes` edge carries `key`, `byte_len`, and unprefixed `sha256`, while a `RecordRef` adds the expected `format`, and neither binding dispatches a reader. `sha256_digest` produces the distinct `sha256:` spelling required by packets. `canonical_json_bytes` sorts object keys recursively, preserves array order, and adds no trailing newline; its output never substitutes for original bytes.

`inventory_bytes`, `read_inventory`, and `verify_inventory` write, admit, and compare `critx.inventory/1`, with rows sorted by original UTF-8 key. `read_inventory` checks shape only; `read_bound_inventory` and `verify_inventory` take the citer's `RecordRef` and `ArtifactSet`, bind the inventory before decoding, and exclude the inventory's own key. A packet inside an inventory is treated as a leaf. Verification reports every selected key, including missing or changed bodies, while checking that a package contains no extra files belongs to the caller.

`Limits::default()` allows 65,536 files, 256 MiB per file, and 4 GiB of total bodies, with key and component limits of 1,024 and 128 UTF-8 bytes. Keys preserve their spelling, and two names in the same directory that match after NFC, Unicode default case folding, and NFC again are refused as aliases. `Key::check_destination` checks names without inspecting the filesystem; the writer must contain link traversal when opening a destination.

Default JSON budgets cap inputs at 64 MiB, nesting depth 64 (root zero), 4,194,304 nodes including keys, 1,048,576 entries per container, and 8 MiB per decoded string; duplicate decoded keys and trailing values are refused. Integer tokens from −2^63 through 2^64−1 remain exact except that `-0` preserves its sign as binary64, while other integers and tokens with a decimal point or exponent round to the nearest binary64 and overflow to infinity is refused as malformed input. Canonical bytes use the pinned scalar encoding: `1e2` becomes `100.0`, `-0` becomes `-0.0`, and reading and writing the result produces the same bytes.

Use `parse_record_json_with_budget` across documents that share a node allowance. The field predicate takes a parent JSON pointer and decoded key. It limits the fields a diagnostic can name. It checks each document against the smaller of its own node limit and the remaining allowance. A successful parse debits the tree once, including object keys. Stop the examination on any parse or record error.

Avoid the private `serde_json` member name `$serde_json::private::RawValue`. The bounded reader refuses an object if that decoded name comes first in the input or would sort first in canonical JSON. The writer also refuses to emit it first, so canonicalization cannot produce an object the reader would reject for that reason.

Packet records allow only integer values from −2^63 through 2^63−1 and reject floating-point values even when mathematically integral. They enforce fixed ceilings of 1 MiB, depth 16, 1,048,576 nodes, 65,536 entries per container, and 65,536 bytes per string; caller limits can only lower those ceilings.

## Packets and native envelopes

Packet readers and `examine` consume only supplied bytes. Calling `examine(&reference, &set, level, &readers, &limits)` binds the manifest and resolves vocabulary from its bound profile. Like `packet::read_bound_packet`, it checks the manifest key for conflicts with member keys and counts the manifest's bytes and source slot against custody limits. `read_packet` alone is not an examination.

Pass a `Readers` selection by artifact key to interpret member contents. `PacketFacts` exposes byte, element, relation, and closure facts, including the bound occurrences behind a binder's attestation, bundle, and receipt. A failed extraction records a fact about its carrier rather than refusing other members. Every element table yields a result, and even a matching digest in an opaque holder gives no content credit.

For a target without a declared digest, a declarative reader reports `Unknown(WithheldSubject)` only if no carrier mismatch was found. That missing digest leaves the affected relation name open without affecting other names.

Wire does not decide whether a signer is trusted. For `critx-native/2` envelopes, pin a `NativeRecordSpec`, verify the envelope, and decode the payload with the expected typed reader.

## Error handling

The library returns data without writing logs or setting a process status. Use `Display` for a human summary. It escapes control characters and marks shortened labels with `…` after at most 256 UTF-8 bytes of each original label. Serialize the `Refusal` for an exact location and `next` action. A `WireError` or its source can retain rejected values; keep debug dumps out of diagnostics.

- `examine`, `packet::read_bound_packet`, `read_bound_inventory` (including `read_bound_inventory_with_budget`), and `verify_inventory` return every **operation error** as `WireError::Refused`, including shape defects such as `elements_meet` and `relation_kind_pair`. Member content failures and inventory body mismatches are individual results. Convert the error to a `Refusal`. Match on `Refusal::from(error).code` to classify it, and read the key and pointer from the `Refusal` itself.
- Packet custody limits, per-member limits in `ArtifactSet::new`, entry limits in `inventory_bytes` and `read_inventory`, and selected-body limits in `verify_inventory` produce a located refusal (`limit`, next `select_less`). The set's initial file-count check and the inventory writer's final encoded-byte cap return `WireError::Limit`.
- `Refusal::from` classifies `relation_duplicate`, `relation_kind_pair`, `relation_undeclared_end`, `relation_opaque_end`, and `profile_widens` as `Code::InvalidRelationship`, with serialized code `invalid_relationship` and `next` set to `fix_input`.

A `limit` refusal uses `pointer` for the budget name and, when known, locates the input or output site in `node_pointer` (naming the containing object if its next key was not admitted). Names are relative to `/limits/`:

| Prefix | Names | Meaning |
|---|---|---|
| `json/` | `max_bytes`, `max_depth`, `max_nodes`, `max_string_bytes`, `max_container_entries` | Caller's JSON budgets, including shared nodes. |
| `artifacts/` | `max_files`, `max_file_bytes`, `max_total_bytes`, `max_key_bytes`, `max_component_bytes` | Caller's set budgets, including inventory entries and packet custody. The inventory parser also caps each container at `max_files` (at least three to allow a row object) when that is tighter than the JSON budget. |
| `packet/` | `max_bytes`, `max_depth`, `max_nodes`, `max_string_bytes`, `max_container_entries`, `table_capacity` | Fixed packet-family format ceilings. |
| `packet/closure/` | `max_nodes`, `max_edges`, `max_depth`, `capacity` | Fixed closure traversal and storage ceilings. |
| `proof/` | `max_record_bytes`, `max_artifacts` | Fixed proof-receipt bytes and text-list length. |
| `text/` | `max_bytes` | Byte bound supplied to a primitive text reader; fixed for native header fields. |
| (none) | `native_payload_bytes`, `native_header_bytes` | Payload bound from the native spec (fixed for proof receipts); fixed native header ceiling. |

A packet-family or proof-receipt reader reports only fixed field names and array indices, stopping before an unfamiliar member, whereas the generic bounded JSON reader and lifecycle codec deliberately retain decoded member names in their locations. Packet syntax errors retain the parser's `position` (line and byte column). On bound inventory row failures, `inventory_key` identifies the inventory while `key` names its member.

## Proof coverage

Kani 0.68.0 proved the assertions in 158 selections across 96 harnesses on the frozen inputs in [`results/inputs.sha256`](https://github.com/CritX-AI/CritX-Foundation/blob/main/crates/critx-wire/proofs/results/inputs.sha256). Of these harnesses, 62 check the kernel in two builds. The [Wire proof records](https://github.com/CritX-AI/CritX-Foundation/blob/main/crates/critx-wire/proofs/README.md) give the bounds and methods for each selection. The [frozen results](https://github.com/CritX-AI/CritX-Foundation/blob/main/crates/critx-wire/proofs/results/kani.tsv) record 72 satisfied covers in 25 primitive selections and assertion verdicts without cover witnesses for the other 133.

On the inputs in [`replay-inputs.sha256`](https://github.com/CritX-AI/CritX-Foundation/blob/main/crates/critx-wire/proofs/replay-inputs.sha256), Kani verified 4/4 `wire-root` selections and satisfied 13/13 covers. The [replay receipt](https://github.com/CritX-AI/CritX-Foundation/blob/main/crates/critx-wire/proofs/results/kani-replay-covers.json) records 3 witnesses for node charging and refusal in `bounded.rs` and 10 for custody admission, overflow, profile narrowing and baseline ceilings in `custody.rs`.

The same replay manifest binds the Lean 4.33.0 build and the Rust–Lean agreement run. Lean checked 153 theorems and 82 examples about the model. Rust agreed with Lean on all 1,982,450 cases across 30 enumerated domains, including refusals.

Kernel checks start from constructed arguments. Packet adapters, end-to-end parsing, canonical number writing and SHA-256 are outside their scope.

The JSON reader's internal node-budget step admits a node whenever its depth is within the limit and at least one node remains, charging one node on admission and none on refusal. This holds for any target `usize` depth, depth limit, and node limit, given no prior failure and a remaining count no greater than the node limit.

- `Sha256Hex::parse` accepts a text if and only if it consists of 64 lowercase hex digits and preserves the accepted text; Kani proved this for every `str` up to 66 bytes and separately for ASCII inputs of 63, 64, 65, and 71 bytes.
- `Digest::parse` accepts a text if and only if it consists of `sha256:` followed by 64 lowercase hex digits and preserves the accepted text; the proof covers every `str` up to 73 bytes and separately ASCII inputs of 64, 70, 71, and 72 bytes.
- On ASCII inputs through 129 bytes, `validate_identifier` accepts exactly the nonempty strings of at most 128 bytes over `A-Za-z0-9-_.`. On ASCII inputs through 257 bytes, `validate_reference` accepts exactly the nonempty strings of at most 256 bytes over that alphabet plus `:/@+=`. Both checks use field label `field` and verify that acceptance preserves length. The [reference proof](https://github.com/CritX-AI/CritX-Foundation/blob/main/crates/critx-wire/proofs/README.md#ascii-reference-validation) composes the validator checks with a proof that the bounded-text model includes every result of the production scan.
- The bare hex encoder behind `sha256_hex` writes a lowercase digit pair that decodes to its input byte for every input of 1, 2, 4, or 32 bytes. The 1- and 2-byte checks use the library reserve, whereas the 4- and 32-byte pairwise checks assert spare capacity at each call and compose with a separate check verifying that real reserve preserves all initialized contents, length, capacity, and pointer for every fitting request on a string of capacity 0 through 71.
- For every 32-byte input, the bare output consists of 64 lowercase digits accepted by `Sha256Hex::parse`, and the prefixed output is accepted by `Digest::parse`. The bare check with library reserve relies on the separately checked one-byte width of ASCII characters; these properties concern the encoder rather than SHA-256.

For `Sha256Hex::to_artifact_digest`, the formatter check ranges over all 64 retained lowercase digits, checking the seven-byte `sha256:` prefix, total length 71, and equality at every suffix position. The two parser exactness checks connect this result to values accepted from a valid `str` through 66 bytes (including 64-byte ASCII inputs) and to acceptance of the output by `Digest::parse`. The formatter check runs on the copy of `digest.rs` included by the proof crate, while the parser checks run on the library built from the same file; the formatter check does not hash anything.
