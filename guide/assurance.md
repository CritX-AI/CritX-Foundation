# Foundation assurance case

Inspect how `critx-wire` and `critx-protocol` let independent consumers check the same raw bytes without trusting producer assertions. Revision 8 of [assurance-case.json](file-assurance-case.md) is a complete argument binding 24 repository design, test, and formal proof records (`Sn1` through `Sn24`), with every file reference verified in the [gap list](gaps.md).

## Scope and authority boundaries

`C1`, `C3`, and `A1` anchor the transfer boundary once. Workflow and CERT share Wire inventory checks and Protocol review and Assurance-Driven Design (`critx.add-bundle/1`) readers; agreement between them on shared code therefore requires callers to fix expected keys, readers, limits, required review units, and required gates independently of supplied inputs. Wire formal checks in `C3` cover the Linux `x86_64` Kani ASCII reference harnesses (`Sn21`, up to 257 bytes with label `"field"`) and the 1,982,450 Rust-to-Lean agreement vectors (`Sn22`); target-platform CI execution, Domain Acceptance, and `AoU-5` release authorization remain outside the design case.

## Defeating self-authorizing handoffs

Under `G9`, `G21` specifies the FND-06 `critx.add-bundle/1` [reader](file-add-rs.md) used in [assurance-driven design](assurance-driven-design.md), which enforces the caller's JSON limits within a 1 MiB ceiling while the [schema](file-add-bundle-schema.md) fixes both `authority_boundary` flags to `false`. The reader checks declared count totals, `J-DEFERRED:` deferral notes, trace-pass exclusions, and single-original role consistency per key.

Counter-goal `CG5` tests whether a producer could supply an otherwise valid [ADD bundle](file-add-bundle.md) JSON payload with `domain_acceptance` or `release_authorized` set to `true` (`Sn12`). `AddBundle` and `AddAuthorityBoundary` omit public `serde::Deserialize` (`Sn17`), and [add_bundle.rs](file-add-bundle-rs.md) (`Sn19`) defeats `CG5` by requiring `InvalidRelationship` at `/authority_boundary` across `decode`, `from_payload`, `validate`, `encode`, and `all_bindings`.

## Synchronized requirements and cross-view verification

`G10` and `G19` join Wire's formal and canonical-byte checks (`Sn7` through `Sn10`, `Sn21`, `Sn22`) with Protocol's cross-view lifecycle and route-witness suites (`Sn14`, `Sn23`, `Sn24`), ensuring missing bodies, unjudged units, unquoted file edits, missing baselines, and single-reviewer reruns withhold pass credit. `G20` keeps [requirements.md](file-requirements.md) synchronized with Rust implementation and verification tags through `ci/check_trace.py` (`Sn16`).

```regen-include
argument
```
