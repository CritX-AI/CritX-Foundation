# Inventories and packets

To check a delivery, first decide whether you need a list of files or a record of how the files relate.

## Check every listed file

Open the [inventory](file-inventory.md). Follow each row to its original and compare it with the corresponding [literal](file-literal-ref.md) or [escaped](file-escaped-ref.md) record reference. A `RecordRef` adds an expected format to the key, length and digest. The caller chooses the reader.

`read_inventory` checks the shape and order of the rows. To check bodies, supply the inventory's own `RecordRef` and an `ArtifactSet` to `verify_inventory`. It binds the inventory before decoding it and reports missing or changed files individually. Check for extra files separately if the delivery must be closed.

## Follow a packet root

In the [packet](file-packet.md), follow `roots[0]` to the occurrence with the same `id`. Its `path` is the logical key. Its digest has a `sha256:` prefix, unlike an inventory digest. The occurrence is opaque, and the selection contains no body for it. Even a byte match would tell you nothing about its contents.

This packet declares no relations. For comparison, the separate [derivation](file-derivation.md) relates an original occurrence to a derivative. The [attestation](file-attestation.md) names a subject by occurrence and digest. Neither supplies an edge for the packet: matching a label or finding the same digest elsewhere does not create a relationship.

## Choose what to interpret

When a packet appears in an inventory, verification treats it as one file. For an examination, bind the packet, resolve its declared vocabulary and supply readers by artifact key. The [wire profile](file-wire-profile.md) shows the vocabulary fields. The [work profile](file-profile.md) instead sets lifecycle defaults.
