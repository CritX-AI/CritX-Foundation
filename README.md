<img src="guide/shell/bytes.svg" alt="CritX Foundation: 69-byte Möbius vortex" width="128" height="128">

# CritX Foundation

To check a delivery offline, you need to know which bytes a tool examined, which operating conditions it covered and which results remain open. CritX Foundation provides two Rust libraries for that work. `critx-wire` binds original files and bounds decoding. `critx-protocol` checks lifecycle records, verification recipes, target measurements and paired execution traces. Both libraries operate on bytes supplied by the caller.

## Core philosophy

[Assurance-driven design](guide/assurance-driven-design.md) starts with a claim, its operating assumptions and an observation that would disprove it. The delivery identifies the evidence for that claim so an examiner can check the same originals offline.

[`critx-wire`](guide/wire.md) records each file's logical key, length and SHA-256 digest of the raw bytes in an inventory. [`critx-protocol`](crates/critx-protocol/README.md) provides the schemas and readers for the records that use those bindings. The [`critx.add-bundle/2` reader](crates/critx-protocol/src/add.rs) checks gate declarations and evidence references while keeping domain acceptance and release authorization separate from the results.

The CritX guidelines describe the [core values and engineering culture](https://critx.ai/guidelines/culture/).

## Core intention and use cases

1. **High-velocity agentic engineering without silent drift:** Writers, isolated cross-family critics, and human reviewers collaborate across Git worktrees while `ArtifactSet` and `RecordRef` ensure that formatters, refactors, or coding agents cannot alter whitespace, escapes, or neighboring lines without invalidating stale approvals.
2. **Cyber-physical and regulated operating envelopes:** Aerospace, automotive, medical-device, and robotics teams bind software requirements, `V4` Kani / `V5` Lean proof receipts, and target constraints into Dialectical GSN arguments where passing host checks never masquerade as physical-envelope or clinical sign-off.
3. **Deterministic migrations and selective-disclosure supply chains:** Flat inventories (`critx.inventory/1`) and commitment packets (`critx-wire.packet/1`) preserve cryptographic byte provenance across legacy-infrastructure migrations, requirement imports, and PII-redacted supplier disclosures.
4. **Producer-free offline audits and release gates:** External assessors, release boards, and air-gapped CI gates verify complete `critx.add-bundle/2` handoffs, derived policies, and line-quoted reviews from raw bytes alone — with zero build-tool execution or cloud dependency.

## How Foundation enables this

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/foundation-architecture-dark.svg">
  <img src="docs/foundation-architecture-light.svg" alt="Wire binds the original bytes. Protocol checks lifecycle, repository, verification and target evidence for an ADD bundle that grants no release authority.">
</picture>

*Foundation architecture and ADD handoff.* [Diagram source](docs/foundation-architecture.diagram.json)

| Enabling mechanism | Crate | Guide chapter | What it provides |
| --- | --- | --- | --- |
| Tamper-evident byte identity | [`critx-wire`](crates/critx-wire/README.md) | [Compare two files](guide/compare.md) | `ArtifactSet`, `Bytes`, and `RecordRef` check logical key, exact byte length, and SHA-256 without collapsing equal-value JSON spellings (`literal.json` vs. `escaped.json`). |
| Sealed inventories and packets | [`critx-wire`](crates/critx-wire/README.md) | [Inventories and packets](guide/wire.md) | `verify_inventory` audits `critx.inventory/1` manifests in strict key order; `critx-wire.packet/1` separates opaque occurrences from explicit derivations and attestations. |
| Upfront parser budgets | [`critx-wire`](crates/critx-wire/README.md) | [Reader limits](guide/limits.md) | `Limits` caps bytes, nesting depth, node count, container entries, and decoded UTF-8 string sizes before untrusted JSON or native envelopes exhaust memory. |
| Multi-view lifecycle and ADD gates | [`critx-protocol`](crates/critx-protocol/README.md) | [Trace a decision](guide/lifecycle.md) | `decode`, `validate`, and [`add::AddBundle`](crates/critx-protocol/README.md#check-an-assurance-driven-design-handoff) reconcile baseline, attempt, and delivery views while rejecting true `authority_boundary` flags. |
| Quoted review invalidation | [`critx-protocol`](crates/critx-protocol/README.md) (`review`) | [Check a saved review](guide/review.md) | `review::decode` and `review::check` tie human judgments and waivers to exact revisions and quoted regions so unquoted edits automatically mark units stale. |
| Independent replay | [`critx-protocol`](crates/critx-protocol/README.md#check-a-verification-recipe) | [Check a verification recipe](guide/proof.md) | `verification::VerificationRecipe` binds a step to inputs, a tool description and expected outputs. `admit_replay_step` evaluates observations supplied by the examiner. |
| Target measurements (FND-08) | [`critx-protocol`](crates/critx-protocol/README.md#check-a-target-measurement) | [Check a measurement campaign](guide/proof.md#check-a-measurement-campaign) | [`critx.target-measurement/1`](crates/critx-protocol/schemas/target-measurement.schema.json) binds a model or image, stimulus and sample stream to an environment, clock and channel budgets. |
| Instrumentation equivalence (FND-09) | [`critx-protocol`](crates/critx-protocol/README.md#compare-instrumented-and-uninstrumented-traces) | [Compare two builds](guide/proof.md#compare-two-builds-with-the-same-stimuli) | [`critx.instrumentation-equivalence/1`](crates/critx-protocol/schemas/instrumentation-equivalence.schema.json) binds two builds to the same stimulus corpus. Trace comparison separates functional changes from timing and probe activity. |
| Repository evidence (FND-10) | [`critx-protocol`](crates/critx-protocol/README.md#check-repository-evidence) | [Assurance-driven design](guide/assurance-driven-design.md) | `resolve` joins the observed [`critx.repo-graph/2`](crates/critx-protocol/schemas/repo-graph.schema.json) to an optional [`critx.repo-graph-overlay/1`](crates/critx-protocol/schemas/repo-graph-overlay.schema.json). `trace` recomputes distinct requirement sets and counts stale notes. `RepoBrief` summarizes the snapshot in [`critx.repo-brief/1`](crates/critx-protocol/schemas/repo-brief.schema.json). `SessionSpanRef` binds exact byte ranges. |
| Pinned formal proof envelopes | [`critx-protocol`](crates/critx-protocol/README.md) | [Read a proof receipt](guide/proof.md) | `ProofReceipt::decode_native` checks `critx-native/2` headers, pinned schemas, release bindings, and solver metadata without re-executing Kani or Lean. |

```toml
[dependencies]
critx-wire = "=0.4.0"
critx-protocol = "=0.4.0" # add features = ["review"] to check saved reviews
serde_json = "=1.0.157"
```

Both crates require Rust 1.98 or newer (`rust-version = "1.98"`; this checkout pins `1.100.1` via [rust-toolchain.toml](rust-toolchain.toml)) and export empty default feature sets. Because canonical JSON bytes depend on the serializer version, `critx-wire` requires `serde_json = "=1.0.157"` with `float_roundtrip` and `raw_value` enabled; Cargo cannot resolve a dependency that demands a newer 1.0.x release (such as `serde_json = "1.0.158"`) or pins a different 1.0.x release. With Cargo resolver 3, `float_roundtrip` and `raw_value` unify across normal dependencies sharing that `serde_json` instance, whereas build dependencies and procedural macros resolve features separately.

## Quickstart

Because this repository root is a Cargo virtual workspace, create a sibling binary crate outside the checkout from the Foundation repository root so the relative fixture paths (`fixtures/golden/...`, `crates/critx-protocol/tests/golden/...`) resolve cleanly:

```text
cargo new --bin ../demo
```

Replace the empty `[dependencies]` section in `../demo/Cargo.toml` with the block above (or use `path = "../critx-foundation/crates/..."` alongside `version = "=0.4.0"` before publication), paste either example below into `../demo/src/main.rs`, and run it from the Foundation repository root:

```text
cargo run --manifest-path ../demo/Cargo.toml
```

### Check that a file matches its recorded bytes

[literal.json](fixtures/golden/literal.json) and [escaped.json](fixtures/golden/escaped.json) are both 19 bytes long and decode to the same JSON object `{"value":"a"}`, yet one spells `a` literally while the other spells `\u0061`. Put this program in `../demo/src/main.rs` and run `cargo run --manifest-path ../demo/Cargo.toml` from the repository root.

```rust
use critx_wire::{ArtifactSet, Bytes, Code, Limits, Refusal, SealedArtifact, sha256_hex};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let literal = std::fs::read("fixtures/golden/literal.json")?;
    let escaped = std::fs::read("fixtures/golden/escaped.json")?;
    assert_eq!(literal.len(), escaped.len());
    assert_ne!(sha256_hex(&literal), sha256_hex(&escaped));

    let record: Bytes =
        serde_json::from_slice(&std::fs::read("fixtures/golden/literal.bytes.json")?)?;
    let limits = Limits::default().artifacts;

    let set = ArtifactSet::new(
        &[SealedArtifact {
            key: "literal.json",
            bytes: &literal,
        }],
        limits,
    )?;
    let bound = set.bind_bytes(&record)?;
    assert_eq!(bound, literal.as_slice());
    println!("Binding matched: literal.json ({} bytes)", bound.len());

    let substituted = ArtifactSet::new(
        &[SealedArtifact {
            key: "literal.json",
            bytes: &escaped,
        }],
        limits,
    )?;
    let err = substituted.bind_bytes(&record).unwrap_err();
    assert_eq!(Refusal::from(err).code, Code::BindingMismatch);
    println!("Substituted file rejected: binding_mismatch");
    Ok(())
}
```

A passing run prints:

```text
Binding matched: literal.json (19 bytes)
Substituted file rejected: binding_mismatch
```

[literal.bytes.json](fixtures/golden/literal.bytes.json) records the key, byte length, and SHA-256 digest, and `ArtifactSet::bind_bytes` verifies all three against the supplied slice. The standalone [consumer test](fixtures/consumer/src/lib.rs) exercises the same check alongside `RecordRef` and flat inventories through the public API.

### Read a pinned proof receipt

A proof receipt identifies the statement a tool checked, the tool configuration, its inputs, and the reported disposition. Calling `ProofReceipt::decode_native` on [native-v2.json](crates/critx-protocol/tests/golden/native-v2.json) verifies the expected record kind, pinned schema, release binding, required header capabilities, and agreement between the envelope's `record_id` and the embedded receipt's `id` without re-executing the prover. Put this program in `../demo/src/main.rs` and run `cargo run --manifest-path ../demo/Cargo.toml` from the repository root.

```rust
use critx_protocol::checks::ProofReceipt;
use critx_wire::{Limits, ReleaseBinding};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = std::fs::read("crates/critx-protocol/tests/golden/native-v2.json")?;
    let receipt =
        ProofReceipt::decode_native(&bytes, &Limits::default(), ReleaseBinding::Independent, &[])?;
    assert_eq!(receipt.id, "proof");
    println!("Proof receipt: {}", receipt.id);
    Ok(())
}
```

A passing run prints:

```text
Proof receipt: proof
```

`ReleaseBinding::Independent` expects a receipt with no release binding, and the trailing `&[]` refuses any header that demands an unsupported capability. Altering the header's record ID yields `Code::BindingMismatch`, as exercised in [check_contracts.rs](crates/critx-protocol/tests/check_contracts.rs); [lifecycle.rs](crates/critx-protocol/tests/lifecycle.rs) demonstrates validating a full plan, run, verdict, and delivery decision across views.

### Build and test a checkout

From the repository root (POSIX shell or PowerShell):

```text
cargo build --workspace --locked
cargo test --workspace --locked
cargo test --locked --manifest-path fixtures/consumer/Cargo.toml
```

Passing workspace and standalone consumer runs include:

```text
test native_proof_requires_pinned_header_and_matching_typed_payload ... ok
test equal_length_originals_bind_only_to_their_own_digest ... ok
```

[fixtures/consumer/](fixtures/consumer/) compiles outside the Cargo workspace to verify the public API without workspace feature unification. Golden fixtures live in [fixtures/golden/](fixtures/golden/), [crates/critx-wire/tests/golden/](crates/critx-wire/tests/golden/), and [crates/critx-protocol/tests/golden/](crates/critx-protocol/tests/golden/).

## Verification, proofs, and scope boundaries

[Verification strength](https://critx.ai/guidelines/assurance/#verification-strength) describes the evidence for each criterion in [docs/requirements.md](docs/requirements.md). Each strength applies only within its stated test or proof domain.

| Strength | Verified in this workspace | Reference |
| --- | --- | --- |
| ![](docs/ranks/v2.svg) `V2` | Protocol scenarios check selected views, reviews, delivery, ADD handoffs, release authorization, measurements and paired traces. The standalone consumer checks golden encodings. | [Protocol tests](crates/critx-protocol/tests/), [consumer](fixtures/consumer/) |
| ![](docs/ranks/v3.svg) `V3` | Boundary tests exercise parser, inventory, repository and citation limits. Five libFuzzer targets cover `json`, `inventory`, `packet`, `codec`, and `lifecycle`. Native suites include consumer runs with and without `arbitrary_precision`. | [Wire tests](crates/critx-wire/tests/), [fuzz/run.sh](fuzz/run.sh), [ci.yml](.github/workflows/ci.yml) |
| ![](docs/ranks/v4.svg) `V4` | On the Wire inputs in [`results/inputs.sha256`](crates/critx-wire/proofs/results/inputs.sha256), Kani 0.68.0 proved the assertions in 158 selections across 96 harnesses. The receipts record 72 satisfied covers in 25 primitive selections. [Protocol](crates/critx-protocol/src/formal.rs) defines bounded checks for span, note and trace decisions (FND-10). | [Wire proof guide](crates/critx-wire/proofs/README.md), [kani.tsv](crates/critx-wire/proofs/results/kani.tsv) |
| ![](docs/ranks/v5.svg) `V5` | Lean 4.33.0 checked 153 theorems and 82 examples without `sorryAx`. Rust and Lean agreed on all 1,982,450 cases across 30 enumerated domains, including refusals. | [lean.tsv](crates/critx-wire/proofs/results/lean.tsv), [agreement.tsv](crates/critx-wire/proofs/results/agreement.tsv) |

**Verification strengths:** ![](docs/ranks/v2.svg) `V2` — Example-tested; ![](docs/ranks/v3.svg) `V3` — Systematically tested; ![](docs/ranks/v4.svg) `V4` — Bounded proof; ![](docs/ranks/v5.svg) `V5` — Tied model proof ([CritX guidelines](https://critx.ai/guidelines/assurance/#verification-strength)).

Previous workspace, documentation and consumer runs covered Linux x86_64 (kernel 7.3, glibc 2.44), Windows 11 x64 build 26200, and macOS 27 on Apple silicon. Both libraries enforce `#![forbid(unsafe_code)]` equivalents through [workspace lints](Cargo.toml) and perform no ambient filesystem or network I/O.

`ArtifactSet::bind_bytes` checks the original at the expected key against its recorded byte length and SHA-256 digest; `ArtifactSet::bind` also validates format-ID syntax. Callers select typed decoders and limits explicitly, authenticate authors or signers, decide domain acceptance, and authorize or execute releases.

For goal `G13`, solution `Sn21` binds the [`wire-ascii` reference proof](crates/critx-wire/proofs/results/kani-wire-ascii-proved.json) through 257 bytes with label `field`. Its 5 satisfied covers count toward the 72 above. No Kani receipt establishes cover reachability for the remaining 133 selections. The `kani::cover!` witnesses added to [`custody.rs`](crates/critx-wire/src/kernel/custody.rs) and [`bounded.rs`](crates/critx-wire/src/bounded.rs) after `results/inputs.sha256` was frozen have no recorded Kani receipt in 0.4.0.

[`replay-inputs.sha256`](crates/critx-wire/proofs/replay-inputs.sha256) binds the inputs to the [Lean 4.33.0 build](proof-tools.toml) and the Rust–Lean agreement run. Solution `Sn22` records the SHA-256 of the 1,982,450-case [comparison stream](crates/critx-wire/proofs/results/agreement.tsv) as `78c7122d73eaeb4419b57cefcaf415f884198dd2dd4cac19d3b2b1ff84b23e44`.

Kani checks constructed inputs to primitives and kernel functions. Full Serde parsing, packet adapters and SHA-256 computation lie outside those bounds. Lean results transfer to Rust only where the agreement suite exhausts the stated domain.

Revision 19 of the [assurance case](assurance-case.json) links 56 solutions to designs, tests and proof records. Context `C3` defines the scope of the Wire and Protocol evidence. Target-platform release execution, domain acceptance and publication under `AoU-5` require separate evidence or decisions.

Protocol defines 12 Kani harnesses with 40 `kani::cover!` sites. [`formal.rs`](crates/critx-protocol/src/formal.rs) contains 10 harnesses with 35 sites for the decision functions. [`verification.rs`](crates/critx-protocol/src/verification.rs) contains 2 harnesses with 5 sites for replay admission. [`formal_agreement.rs`](crates/critx-protocol/tests/formal_agreement.rs) defines 4 finite-table agreement tests. The case binds these sources as design evidence. Establishing execution requires separate Kani and JUnit receipts. The [criteria](docs/requirements.md) distinguish V2 scenarios, V3 repository tests and V4 decisions. The proofs take digest matches and coverage equality as inputs. They do not establish the completeness of a repository scan.

## Build the offline interactive guide

The [offline guide](guide/home.md) connects Foundation's design and [verification strategy](guide/verification-strategy.md) to its assurance case, proof tables and downloadable originals. The text inventory in `agents/all.txt` lists the same files and their bindings.

Use the pinned Rust toolchain, a populated Cargo cache and a ReGen build with `formalizations`, `gsn`, MathML, guide rendering and Sass support. Replace `REGEN_BIN` with the ReGen executable and `NEW_STAGE` with a directory that does not yet exist under an existing parent.

Run the guide builder from the repository root with a fresh stage directory.

```text
cargo run --manifest-path guide/Cargo.toml --locked --offline -- --regen REGEN_BIN --output NEW_STAGE
```

The builder stages the [ReGen project](guide/regen.project.json), original files, pages, [shell](guide/shell/NOTICE.txt) and GSN projection. ReGen extracts the [formalization units](guide/formalizations.json) from the Rust and Lean sources and recorded result tables. ReGen writes the site to `NEW_STAGE/public/index.html` and the text inventory to `NEW_STAGE/public/agents/all.txt`. Only `public/` is the site.

To inspect the staged inputs before rendering, use the positional form `foundation-guide NEW_STAGE REGEN_BIN`, then run `REGEN_BIN run --root NEW_STAGE`. Both forms leave existing directories untouched. If staging fails, check the operation reported on stderr and choose a fresh stage after correcting the input.

<details>
<summary>Guide producer limits, exit codes, and comparison states</summary>

- The [guide producer](guide/src/catalog.rs) reads only its listed originals. The UTF-8 ceiling is 96 KiB for the [Kani results](crates/critx-wire/proofs/results/kani.tsv) and 64 KiB for each other original. JSON limits are depth 24, 8,192 nodes, 512 entries per container and 4,096 bytes per decoded string. Each file may contribute at most 128 bindings with keys and field paths up to 1,024 bytes each. These authoring limits are separate from the [library defaults](crates/critx-wire/README.md#bindings-inventories-and-limits).
- `foundation-guide` exits `0` after writing the stage or for `--help` and `--version`, and exits `1` on misuse or failure with the affected operation on stderr.
- The [catalog test](guide/src/catalog.rs) checks that every selected binding resolves to an original with the recorded SHA-256 digest and, where specified, byte length.

</details>

## Repository checks

Run these checks from the repository root. Commands with `--all-features` include the `review` reader; repeat them with `--no-default-features` to verify the base crates without it. [ci.yml](.github/workflows/ci.yml) lists the hosted tool versions and image differences.

| Activity | Command |
| --- | --- |
| Formatting and lints | `cargo fmt --all -- --check`<br>`cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` |
| [Dependency policy](deny.toml) and minimum compiler | `cargo deny --locked check advisories bans licenses sources`<br>`cargo +1.98.0 check -p critx-wire -p critx-protocol --all-features --locked` |
| Workspace tests | `cargo nextest run --workspace --all-features --locked`<br>`cargo test --workspace --doc --all-features --locked` |
| Standalone consumer | `cargo test --locked --manifest-path fixtures/consumer/Cargo.toml`<br>`cargo test --locked --manifest-path fixtures/consumer/Cargo.toml --features arbitrary_precision` |
| [Installed profiles](crates/critx-protocol/tests/installed_profiles.rs) | `cargo test -p critx-protocol --locked --test installed_profiles -- --nocapture` |
| API documentation | `cargo doc --workspace --no-deps --all-features --locked` |
| [Parser fuzzing](fuzz/run.sh): JSON alone or all five targets | `bash fuzz/run.sh json 3600 results-json`<br>`bash fuzz/run.sh all 3600 results-all --jobs 5` |
| Fuzz scheduling without building the fuzzers | `python3 -B ci/test_fuzz_runner.py` |
| [Requirement trace](docs/requirements.md): local tags or tags plus import and audit | `python3 ci/check_trace.py`<br>`python3 ci/check_trace.py --regen REGEN_BIN --cert CERT_BIN` |

Run both consumer configurations on each tested system; neither crate has platform-specific extensions. To compare installed profiles against their originals, set `CRITX_GUIDELINES_DIR` to the absolute path of a guidelines checkout at the commit pinned in [critx-guidelines.lock](critx-guidelines.lock). Without that variable, the test checks `../critx-guidelines` when present and otherwise verifies the packaged digests only.

<details>
<summary>Fuzzing and trace-check runner contracts</summary>

- **Parser fuzzing (`fuzz/run.sh`):** Requires a fresh output directory on Linux x86_64 with Bash, Clang/libFuzzer, `cargo-fuzz` 0.13.1, and `nightly-2026-11-15`. Pass the duration in seconds per target (`60` for a change) and omit `--jobs 5` to run sequentially; when using a runner prefix, budget at least 1,536 MiB per concurrent target plus 512 MiB headroom, and at least 8 GiB for compilation. Each target writes `result.json`, `initial.sha256`, `final.sha256`, the evolved corpus, logs, and `artifacts/` for crashes; retain any failing input alongside its regression test, and treat native logs, corpora, and crash inputs as private. Exit `0` means every selected target completed; exit `2` means an unknown target or invalid count; exit `1` means missing arguments or incomplete output; on a finished campaign with a failure, the first failed session status is preserved.
- **Requirement trace (`ci/check_trace.py`)** requires Python 3.11+ and Git. It checks Rust `Implements:` and `Verifies:` tags and the module mappings for proof-bound Wire sources against `docs/requirements.md`. It scans tracked and non-ignored untracked Rust files outside `target/` and `.dd-12/`, so you can check new modules and tests before staging them. It rejects misplaced tags, gaps in numbering, invalid verification strengths, and missing links.

  In import and audit mode (`--regen` with default features or `imports`, and `--cert` with the `cli` feature), ReGen imports the Markdown requirement rows and generated ID map into a requirement set. The checker compares each imported ID and strength with the record. CritX CERT audits the scratch inventory and checks the imported set's source and mapping bindings.

  Add `--receipts NEW_DIR` to retain the mapping, imported set, inventory, policies and JSON audit and assessment records in a new directory. CI archives these files alongside the trace output and the CERT examinations of the JUnit reports and assurance case. Treat partial files from a failed run as diagnostics.

  Neither mode establishes test execution, freshness, or achieved strength. The checker exits with `0` on completion, `1` on a mismatch, tool failure, or I/O error, and `2` on invalid arguments. On failure, disregard partial stdout and read stderr.

</details>

The [Wire proof guide](crates/critx-wire/proofs/README.md) documents reproducing the Kani proofs, Lean theorems, and Rust–Lean agreement suite. The Miri campaign covers library tests in `critx-wire` and `critx-protocol`. Both crates forbid `unsafe_code`. Two release activities stay outside these commands: an independent review of the delivered change and a completeness check on the release's assurance case.

### Lint justification inventory: test builds

| Rule | Class and scope | Reason and removal trigger |
| --- | --- | --- |
| CX-RUST-LINTS | `J-FALSE-POSITIVE`, `critx-wire` and `critx-protocol` unit-test builds | Rust 1.100.0 diagnoses exported library API as unused in libtest binaries (`dead_code_pub_in_binary`) and diagnoses the item-local expectation itself (`unused_attributes`). Remove the paired expectations when rustc stops reporting library API in libtest builds. |

This exception dates from Rust 1.100.0 (November 2026) and applies only to the marked declarations rather than to either crate as a whole; list them with `rg -n 'rustc honors this libtest-only API expectation' crates/*/src`.

License: [Sustainable Use License 1.0](LICENSE). See [NOTICE.md](NOTICE.md).
