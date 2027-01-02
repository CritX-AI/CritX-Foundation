# Verification strategy and formalizations

Foundation separates the identity of an original from the decisions a reader can make about its contents. `critx-wire` binds bytes and checks packet structure. `critx-protocol` decodes evidence records and evaluates observations against independently selected obligations.

## Original bytes enter two admission paths

An [artifact set](file-artifacts-rs.md) supplies bytes by logical key. The [inventory reader](file-inventory-rs.md) returns an ordered `Vec<Bytes>`. Each row binds a `Key`, an exact length and a `Sha256Hex` digest computed before decoding. Both paths apply [reader limits](limits.md) and reject duplicate decoded JSON keys.

```regen-diagram
{
  "format": "regen.diagram/1",
  "id": "foundation-verification",
  "title": "Type architecture",
  "description": "Wire and Protocol share bounded decoding.",
  "root": "admission",
  "interactive": false,
  "views": [{
    "id": "admission",
    "title": "From original bytes to decisions",
    "description": "The caller selects the packet vocabulary or the evidence reader independently of the input.",
    "layout": {"kind": "architecture", "direction": "down"},
    "size": "fit",
    "nodes": [
      {"id": "original", "label": "Inventory and ArtifactSet", "technical": "Bytes, Key, Sha256Hex"},
      {"id": "budget", "label": "Bounded JSON", "technical": "Limits, Budget, unique keys", "focal": true},
      {"id": "packet", "label": "Wire packet adapter", "technical": "Packet, VocabularyProfile, Occurrence, RelationRow"},
      {"id": "records", "label": "Protocol closed_object!", "technical": "RepoGraph, GraphOverlay, RepoBrief, AddBundle, ReductionProposal, VerificationRecipe, TargetMeasurement, InstrumentationEquivalence, ProofReceipt"},
      {"id": "kernel", "label": "Wire kernel::*", "technical": "Profile, Occ, Edge, Citation, CheckOutcome, Segment, ContractKernelSpec"},
      {"id": "formal", "label": "Protocol formal::*", "technical": "MeasurementEnvironment, TimingEquivalenceBudget, OutcomeClass, admit_authority_flags"}
    ],
    "edges": [
      {"id": "bind", "from": "original", "to": "budget"},
      {"id": "manifest", "from": "budget", "to": "packet"},
      {"id": "declarations", "from": "budget", "to": "records"},
      {"id": "arguments", "from": "packet", "to": "kernel"},
      {"id": "proposal", "from": "records", "to": "kernel"},
      {"id": "observations", "from": "records", "to": "formal"}
    ]
  }]
}
```

The [packet reader](file-wire-packet-mod.md) resolves names in a `Packet` against the selected vocabulary profile and derives a custody `Profile` from the caller's `Limits`. The [adapter](file-wire-packet-examine.md) numbers occurrences and roles, records which bodies matched and enumerates references from selected readers. The [relation table](file-wire-packet-table.md) maps relation rows to typed edges. The [kernel modules](file-wire-kernel-mod.md) check these inputs. Separate rules determine whether a `Citation` identifies a result and how each `CheckOutcome` contributes to the verdict.

Protocol's [`closed_object!` decoders](file-evidence-rs.md) reject undeclared fields in repository records, handoffs and evidence. A [verification recipe](file-verification-rs.md) declares the intended run. A [proof receipt](file-records-rs.md) reports its result. The [decision functions](file-formal-rs.md) compare a `MeasurementEnvironment` with its minimum, apply any `TimingEquivalenceBudget` and combine observations into an `OutcomeClass`. The separate `admit_authority_flags` predicate requires every flag to be false, even after a successful replay.

## Four methods establish different properties

The packet adapter marks the boundary of the kernel proofs. Let $A$ construct kernel arguments from the bound packet and caller selections $b$. When construction succeeds, the packet check applies the Rust rule $K$ to those arguments. An adapter refusal ends the check before that rule runs.

$$
A(b)=x \implies \operatorname{check}(b)=K(x)
$$

| Method | Scope of the evidence |
| --- | --- |
| Lean 4.33.0 | Proofs establish properties under the model hypotheses. The [frozen Lean table](file-lean-tsv.md) lists 153 named theorems with their axioms and 82 examples. |
| Differential conformance | The [Rust driver](file-agreement-rs.md) matched the [Lean generator](file-conformance-lean.md) on [1,982,450 cases across 30 kinds](file-agreement.md), including refusals. It checks each count and the digest of the ordered stream. |
| Kani 0.68.0 | Bit-exact model checking covers arithmetic, decisions and unwinding within harness bounds. The [158 frozen Wire selections](file-kani-tsv.md) use 96 harnesses, including 62 shared by [`kani`](file-wire-kani.md) and the full `wire-root` graph. Separate runs check four Wire harnesses on the replay inputs and all 12 Protocol harnesses. |
| Finite tables and reader tests | Four [Protocol tables](file-formal-agreement-rs.md) compare decisions with independent expectations over every selected combination. Packet regressions under `nextest` check adapters. Five `cargo-fuzz` targets exercise readers and round trips. |

Let $D$ be the comparison domain, $L$ the Lean rule and $P$ a property of the compared result. When both rules use the same representation, agreement transfers that property to the Rust result for each compared input. The comparison establishes no equality outside $D$.

$$
\forall x \in D, K(x)=L(x) \land P(L(x)) \implies P(K(x))
$$

Kernel closure only covers the edges the adapter supplied. If a reader omits a dependency, the kernel can accept a closed set that omits its target. Packet tests exercise missing reachable bodies, withheld regions and manifest accounting at that boundary.

The [frozen inputs](file-inputs-sha256.md) identify the Wire Kani and Lean proof tables. In the frozen Kani run, 25 primitive selections report 72 satisfied covers. The [replay inputs](file-replay-inputs-sha256.md) bind the Rust–Lean comparison and four Kani reruns in `wire-root`. Kani verified 4/4 harnesses and satisfied 13/13 covers on those inputs. [`crates/critx-wire/proofs/results/kani-replay-covers.json`](file-kani-replay-covers.md) records 3 node-budget witnesses and 10 custody witnesses.

Kani verified 12/12 Protocol harnesses and satisfied 40/40 covers. [`crates/critx-protocol/proofs/results.json`](file-protocol-kani-results.md) binds the decision and replay sources to each verdict and unwind bound. The [proof guide](proof.md) describes the quantified inputs. The [Protocol](file-protocol-proof-digests-rs.md) and [Wire](file-wire-proof-digests-rs.md) digest tests compare the recorded inputs, harness names and cover counts with the checkout.

## Formalization units

`FM-WIRE-01` through `FM-WIRE-14` identify Wire rules. `FM-PROT-01` through `FM-PROT-05` identify Protocol decisions. Each unit links to related [criteria](file-requirements.md). The criteria for review coverage and schema registration describe the interfaces used by the proposal checks.

Separate scenario tests cover flat [inventories](wire.md) under FND-01, [review](review.md) under FND-04 and [lifecycle decisions](lifecycle.md) under FND-05. The `inventory` fuzzer checks round trips, and the `lifecycle` fuzzer exercises record validation.

The [assurance case](file-assurance-case.md) limits Rust–Lean agreement to the pinned comparison stream. The Wire replay receipt covers node charging and custody. The Protocol receipt covers replay admission and decision rules, including the priority of observed failures over insufficient execution fidelity.

### Partition, carry and contract checks

The [proposal reader](file-reduction-proposal-rs.md) (`FM-PROT-05`) checks ownership and interactions for the supplied population. Its six tests exercise round trips, unsigned witnesses, question and obligation identity, inconsistent bindings and input limits. The reader retains both sides of an incompatible import so the examiner can evaluate the failure independently. [Representative review](review.md) applies a stricter support rule that allows no interaction between items.

The [partition tests](file-wire-kernel-partition.md) (`FM-WIRE-13`) compare interval scans with byte enumeration for lengths through three and up to two segments. A separate comparison checks shared support against pairwise rules with up to two declarations, two touches and one interaction. A regression follows a removed dependency through a cycle to an invalidated question.

The [contract tests](file-wire-kernel-morphism.md) (`FM-WIRE-14`) enumerate ranges with endpoints from −1 through 1. For age gates they compare all ordered timestamp pairs within consumer horizons through 6 ns, scales from 0 through 4, age limits from 0 through 3 and all three rounding modes. Zero scale requires refusal.

The [partition](file-lean-partition.md) and [morphism](file-lean-morphism.md) models document these rules. The 30 Rust–Lean comparison domains exclude both modules. The finite Rust tests compare against independently expressed expectations.

### Kani receipts by unit

A satisfied cover establishes that at least one input in the harness domain reaches the specified condition. Fractions count verified harnesses and satisfied covers in the cited receipt. The replay manifest includes both new kernel sources. Their 23 cover sites have no recorded execution result.

| Unit | Receipt | Verified harnesses | Satisfied covers |
| --- | --- | ---: | ---: |
| `FM-PROT-01` Authority and replay | [Protocol](file-protocol-kani-results.md) | 3/3 | 8/8 |
| `FM-PROT-02` Execution fidelity and outcomes | [Protocol](file-protocol-kani-results.md) | 1/1 | 3/3 |
| `FM-PROT-03` Scaling and channel limits | [Protocol](file-protocol-kani-results.md) | 4/4 | 10/10 |
| `FM-PROT-04` Timing, spans and graph impact | [Protocol](file-protocol-kani-results.md) | 4/4 | 19/19 |
| `FM-PROT-05` Reduction proposals | [Reader tests](file-reduction-proposal-rs.md) | No harness | No cover sites |
| `FM-WIRE-02` Node budget | [Wire replay](file-kani-replay-covers.md) | 1/1 | 3/3 |
| `FM-WIRE-03` Custody | [Wire replay](file-kani-replay-covers.md) | 3/3 | 10/10 |
| `FM-WIRE-13` Partition and carry | [Source](file-wire-kernel-partition.md) | Unreported (7 harnesses) | Unreported (16 sites) |
| `FM-WIRE-14` Contract compatibility | [Source](file-wire-kernel-morphism.md) | Unreported (3 harnesses) | Unreported (7 sites) |

### Source inventory and frozen results

The source inventory lists 162 Lean theorem declarations. The frozen table reports 153 of them. The other nine are in the partition and morphism models. The agreement suites comprise four Protocol decision tables, six proposal tests and four Wire comparisons.

The generated Kani tables list 106 Wire and 12 Protocol harnesses. Verdicts and satisfied cover counts come exclusively from the [frozen Wire table](file-kani-tsv.md). Its 158 selections cover 96 Wire harnesses. Protocol and the two additional Wire modules show `Unreported`. The zero cover counts for `FM-WIRE-02` and `FM-WIRE-03` predate the replay witnesses. Composition links identify the property each check supplies to the next.

```regen-include
formalizations
```
