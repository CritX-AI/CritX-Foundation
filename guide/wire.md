# Inventories and packets

An inventory identifies the original files in a delivery. A packet records how selected artifacts relate. Use the inventory to check byte identity before interpreting a packet or native envelope.

## Bind the original before decoding

Resolve each logical key in the selected view and check its byte length and SHA-256. Two documents can have the same canonical JSON and different original digests. Substituting a canonical encoding for the supplied envelope would lose that distinction.

```regen-diagram
{
  "format": "regen.diagram/1",
  "id": "wire-admission",
  "title": "Envelope identity and decoding",
  "description": "Original bytes keep their inventory identity through bounded decoding.",
  "root": "admission",
  "interactive": false,
  "views": [{
    "id": "admission",
    "title": "Wire admission",
    "description": "The caller selects the inventory, envelope contract, and limits independently.",
    "layout": {"kind": "architecture", "direction": "down"},
    "size": "fit",
    "nodes": [
      {"id": "input", "label": "Untrusted envelope bytes"},
      {"id": "inventory", "label": "Sealed inventory entry"},
      {"id": "bind", "label": "Match key, length, and SHA-256", "focal": true},
      {"id": "contract", "label": "Expected kind, schema, and limits"},
      {"id": "decode", "label": "Check envelope and payload"},
      {"id": "refuse", "label": "Refuse input"},
      {"id": "canonical", "label": "Canonical JSON bytes", "focal": true}
    ],
    "edges": [
      {"id": "source", "from": "input", "to": "bind"},
      {"id": "identity", "from": "inventory", "to": "bind"},
      {"id": "match", "from": "bind", "to": "decode", "label": "MATCH"},
      {"id": "mismatch", "from": "bind", "to": "refuse", "label": "MISMATCH"},
      {"id": "policy", "from": "contract", "to": "decode"},
      {"id": "invalid", "from": "decode", "to": "refuse", "label": "INVALID"},
      {"id": "encode", "from": "decode", "to": "canonical", "label": "VALID"}
    ]
  }]
}
```

For a native record, select the expected kind, schema digest, release binding and supported capabilities before reading the header. Check the [reader limits](limits.md) and pass the payload to the selected reader. A matching inventory entry alone says nothing about the payload's validity.

## Select the schema and reader

Use [`critx_protocol::formats()`](file-protocol-lib-rs.md) to look up the expected ID, schema bytes, owner and SHA-256. The registry includes 10 Wire schemas and 21 Protocol schemas. Compare the digest with the [pinned schema inventory](file-schemas.md) when a consumer requires an exact contract revision.

[Protocol contracts](file-contracts-rs.md) register 13 shared schemas. Five describe policy, discovery, assurance and examination. Eight describe standalone evidence records, including the [reduction proposal](file-reduction-proposal-schema.md). Each constant ending in `_FORMAT` has a corresponding `_SCHEMA` byte slice.

| Expected ID | Format constant | What to check after matching the shape |
| --- | --- | --- |
| [`critx-cert-policy/1`](file-policy-schema.md) | `POLICY_FORMAT` | Select the policy independently and resolve each criterion and metric. |
| [`critx.test-discovery/1`](file-test-discovery-schema.md) | `TEST_DISCOVERY_FORMAT` | Compare the expected suites and cases with completed runs. |
| [`critx.assurance-case/2`](file-assurance-case-schema.md) | `ASSURANCE_CASE_FORMAT` | Check the revision chain, graph, challenges and evidence digests. |
| [`critx.assurance-set/1`](file-assurance-set-schema.md) | `ASSURANCE_SET_FORMAT` | Resolve each member and follow cross-case references from the root. |
| [`critx.examination/1`](file-examination-schema.md) | `EXAMINATION_FORMAT` | Match the selected inputs and account for every required obligation. |

A schema checks the parsed value. The selected reader also checks the input budget, duplicate keys and relationships. The lifecycle decoder accepts only its seven record types. Use the explicit [evidence readers](proof.md) for a bundle, recipe, measurement or paired trace declaration. Select [graph, overlay and brief readers](assurance-driven-design.md) explicitly as well. Use [`ReductionProposal::decode`](review.md) to check a proposed division of work between review units. A span has no format ID. `REFERENCE_FORMATS` names contracts outside the registry.

Wire's frozen packet profile table predates the repository, ADD, recipe, measurement, equivalence, reduction proposal and test discovery registrations. A profile can reuse one of those names. Choose the Protocol reader from your own contract before interpreting the original.

## Check every listed file

Open the [inventory](file-inventory.md). Follow each row to its original and compare it with the corresponding [literal](file-literal-ref.md) or [escaped](file-escaped-ref.md) record reference. A `RecordRef` adds an expected format to the key, length and digest. The caller chooses the reader.

`read_inventory` checks the shape and order of the rows. To check bodies, supply the inventory's own `RecordRef` and an `ArtifactSet` to `verify_inventory`. It binds the inventory before decoding it and reports missing or changed files individually. Check for extra files separately if the delivery must be closed.

An ADD gate can bind a recipe, campaign and paired trace declaration in one evidence list. Keep the entries sorted by key. `AddBundle::all_bindings()` returns a sorted list. The other three readers return maps keyed by original path. All four reject conflicting lengths or digests at a shared key. The bundle also rejects incompatible typed roles. The other readers exclude their own inventory.

## Follow a packet root

In the [packet](file-packet.md), follow `roots[0]` to the occurrence with the same `id`. Its `path` is the logical key. Its digest has a `sha256:` prefix, unlike an inventory digest. The [empty input](file-input.md) matches the recorded length and digest. The packet marks the occurrence as opaque, so the reader checks its bytes without interpreting them as a record.

This packet declares no relations. For comparison, the separate [derivation](file-derivation.md) relates an original occurrence to a derivative. The [attestation](file-attestation.md) names a subject by occurrence and digest. Neither supplies an edge for the packet: matching a label or finding the same digest elsewhere does not create a relationship.

The [verification strategy](verification-strategy.md) identifies which packet checks construct kernel arguments and which properties hold once the kernel receives them.

## Choose what to interpret

When a packet appears in an inventory, verification treats it as one file. For an examination, bind the packet, resolve its declared vocabulary and supply readers by artifact key. The [wire profile](file-wire-profile.md) shows the vocabulary fields. The [work profile](file-profile.md) instead sets lifecycle defaults.
