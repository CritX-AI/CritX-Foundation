# Read a proof receipt

Before using a proof result, check which statement, inputs and tool the receipt identifies. A correctly bound receipt can still report an unknown outcome.

## Check the envelope

```regen-include
proof
```

`ProofReceipt::decode_native` checks the expected kind and schema and compares `record_id` with the embedded receipt's `id`. `ReleaseBinding::Independent` expects no release binding. The empty capability list refuses a header that requires additional capabilities.

## Read the result

Inspect `statement`, `tool`, `execution` and `disposition` in the [receipt](file-proof.md). The disposition is `unknown`. A theorem name alone does not establish a proof, and a proof artifact ID is not a path to an inventory member. Decoding the receipt does not run the checker.

[Compare the assurance goals](assurance.md) with the design evidence they cite.
