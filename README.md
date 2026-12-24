# CritX Foundation

CritX Foundation provides two Rust libraries — `critx-wire` and `critx-protocol` — for tamper-evident byte bindings, deterministic bounded parsing, canonical serialization, and typed verification of lifecycle records.

Exact byte bindings sit underneath both agentic and regulated engineering workflows. Across aerospace, automotive, medical, and robotics handoffs, a coding agent, formatter, or transformation pass can silently alter spelling, paths, or revisions while preserving decoded values; `critx-wire` and `critx-protocol` prevent that drift across ReGen transformations, [CritX Workflow](https://critx.ai/workflow) plans and reviews, and offline [CritX CERT](https://critx.ai/cert) examinations. Read [core values](guide/values.md) for the custody and verification principles behind these libraries, alongside [engineering culture](https://critx.ai/guidelines/culture/) in the CritX development guidelines.

## Choose a crate

| Crate | Use it when | Key types and formats | Optional features |
| --- | --- | --- | --- |
| [`critx-wire`](crates/critx-wire/README.md) | You need exact byte bindings, flat file inventories, multi-file packets, bounded JSON parsing and canonical serialization, or `critx-native/2` envelope checks. | `ArtifactSet`, `Bytes`, `RecordRef`, `Limits`, `critx.inventory/1`, `critx-wire.packet/1`, `critx-native/2` | None (empty default set) |
| [`critx-protocol`](crates/critx-protocol/README.md) | You also decode and validate lifecycle records (plans, profiles, verdicts, runs, decisions, release authorizations), inspect packaged schemas, check pinned proof receipts, read Assurance-Driven Design handoffs, or audit saved reviews. | `decode`, `validate`, `formats()`, `ProofReceipt`, [`add::AddBundle`](crates/critx-protocol/README.md#check-an-assurance-driven-design-handoff), `critx.plan/1`, `critx.run/1`, `critx.decision/1`, `critx.review/1` | `review` (empty default set) |

```toml
[dependencies]
critx-wire = "=0.3.0"
critx-protocol = "=0.3.0" # add features = ["review"] to check saved reviews
serde_json = "=1.0.157"
```

Both crates require Rust 1.98 or newer (`rust-version = "1.98"`; this checkout pins `1.100.1` via [rust-toolchain.toml](rust-toolchain.toml)) and export empty default feature sets. Because canonical JSON bytes depend on the serializer version, `critx-wire` requires `serde_json = "=1.0.157"` with `float_roundtrip` and `raw_value` enabled; Cargo cannot resolve a dependency that demands a newer 1.0.x release (such as `serde_json = "1.0.158"`) or pins a different 1.0.x release. With Cargo resolver 3, `float_roundtrip` and `raw_value` unify across normal dependencies sharing that `serde_json` instance, whereas build dependencies and procedural macros resolve features separately.

[CritX Workflow](https://critx.ai/workflow) uses these crates to record plans, runs, and decisions. [CritX CERT](https://critx.ai/cert) uses them to examine bound inventories and review evidence.

## Quickstart

Because this repository root is a Cargo virtual workspace, create a sibling binary crate outside the checkout from the Foundation repository root so the relative fixture paths (`fixtures/golden/...`, `crates/critx-protocol/tests/golden/...`) resolve cleanly:

```text
cargo new --bin ../demo
```

Replace the empty `[dependencies]` section in `../demo/Cargo.toml` with the block above (or use `path = "../critx-foundation/crates/..."` alongside `version = "=0.3.0"` before publication), paste either example below into `../demo/src/main.rs`, and run it from the Foundation repository root:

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
| ![](docs/ranks/v2.svg) `V2` | Protocol scenarios check selected views, review coverage, plan approval, delivery, ADD handoffs, and release authorization. The standalone consumer checks golden encodings. | [Protocol tests](crates/critx-protocol/tests/), [consumer](fixtures/consumer/) |
| ![](docs/ranks/v3.svg) `V3` | Boundary tests exercise parser and inventory limits. Five libFuzzer targets cover `json`, `inventory`, `packet`, `codec`, and `lifecycle`. Native suites include consumer runs with and without `arbitrary_precision`. | [Wire tests](crates/critx-wire/tests/), [fuzz/run.sh](fuzz/run.sh), [ci.yml](.github/workflows/ci.yml) |
| ![](docs/ranks/v4.svg) `V4` | Kani 0.68.0 proved all 158 selections across 96 harnesses. The 62 kernel harnesses passed both standalone and in the full Wire module graph. | [Wire proof guide](crates/critx-wire/proofs/README.md), [kani.tsv](crates/critx-wire/proofs/results/kani.tsv) |
| ![](docs/ranks/v5.svg) `V5` | Lean 4.33.0 checked 153 theorems and 82 examples without `sorryAx`. Rust and Lean agreed on all 1,982,450 cases across 30 enumerated domains, including refusals. | [lean.tsv](crates/critx-wire/proofs/results/lean.tsv), [agreement.tsv](crates/critx-wire/proofs/results/agreement.tsv) |

**Verification strengths:** ![](docs/ranks/v2.svg) `V2` — Example-tested; ![](docs/ranks/v3.svg) `V3` — Systematically tested; ![](docs/ranks/v4.svg) `V4` — Bounded proof; ![](docs/ranks/v5.svg) `V5` — Tied model proof ([CritX guidelines](https://critx.ai/guidelines/assurance/#verification-strength)).

Workspace, documentation, and consumer tests ran on Linux x86_64 (kernel 7.3, glibc 2.44), Windows 11 x64 build 26200, and macOS 27 on Apple silicon.

Both libraries enforce the equivalent of `#![forbid(unsafe_code)]` through [workspace lints](Cargo.toml) and perform no ambient filesystem or network I/O.

`ArtifactSet::bind_bytes` checks the original at the expected key against its recorded byte length and SHA-256 digest. `ArtifactSet::bind` also checks format-ID syntax. Use the typed decoder and validator you select to check record structure and relationships against your views and limits.

Callers authenticate authors or signers, decide domain acceptance, and authorize or execute releases.

Kani checks primitives and kernel functions on constructed inputs, excluding full Serde parsing, packet adapters, and SHA-256 computation. Lean proves model properties that transfer to Rust only where the comparison exhausts the stated domain. The comparison provides no general Rust refinement proof.

Revision 10 of the [assurance case](assurance-case.json) binds 20 design records (`Sn1`–`Sn20`). `G20` covers requirement traceability. `G21` covers bounded decoding of `critx.add-bundle/1` and the refusal of self-asserted Domain Acceptance or release authorization. The case answers `CG2`, `CG4` and `CG5` at the Wire and Protocol interfaces.

All nine observed leaf goals (`G7` and `G11`–`G18`) remain `not_run` in the design case. Wire's [proof receipts](crates/critx-wire/proofs/results/) report Kani and Rust–Lean results for `G13` and `G18`. Repository tests and fuzzing exercise `G11`, `G12` and `G17`. Cross-tool checks cover `G7`, `G14`–`G16` and the ongoing `G19` across Workflow and CERT.

## Build the offline interactive guide

The [offline guide](guide/home.md) lets you trace a decision back to its plan, compare recorded digests against fixture originals, download raw bytes per file, inspect [assurance-case.json](assurance-case.json) as a GSN diagram or outline, and read the browser-free text inventory (`agents/all.txt`).

Prerequisites: the pinned Rust toolchain, a populated Cargo cache, and ReGen 2.1+ (default features, or at least `documentation` and `scss`). Replace `REGEN_BIN` with the ReGen executable and `NEW_STAGE` with a directory that does not yet exist under an existing parent.

1. Stage the guide sources and generated pages from the repository root:

   ```text
   cargo run --manifest-path guide/Cargo.toml --locked --offline -- NEW_STAGE REGEN_BIN
   ```

   Expected result: `foundation-guide` exits `0` after copying [guide/regen.project.json](guide/regen.project.json) and the local [shell](guide/shell/NOTICE.txt) into `NEW_STAGE` and generating pages, inventory data, and the GSN projection there. If it exits `1`, inspect stderr and discard any incomplete stage before retrying in a fresh directory; an existing directory is left untouched.

2. Render the static site and text inventory against the stage directory (never the checkout):

   ```text
   REGEN_BIN run --root NEW_STAGE
   ```

   Expected result: ReGen exits `0` and writes `NEW_STAGE/public/index.html` and `NEW_STAGE/public/agents/all.txt`. Only `public/` is the site; repeat both commands with a fresh stage to pick up changed originals.

<details>
<summary>Guide producer limits, exit codes, and comparison states</summary>

- The [guide producer](guide/src/catalog.rs) reads only its listed originals, each capped at 64 KiB of UTF-8. Its JSON limits are depth 24, 8,192 nodes, 512 entries per container, and 4,096 bytes per decoded string; each file may contribute at most 128 bindings with keys and field paths up to 1,024 bytes each. These authoring limits are separate from the [library defaults](crates/critx-wire/README.md#bindings-inventories-and-limits).
- `foundation-guide` exits `0` after writing the stage or for `--help` and `--version`, and exits `1` on misuse or failure with the affected operation on stderr.
- A completed stage can list **Stale** or **Missing** bindings; those are comparison observations for the fixture selection, never build warnings or proof verdicts.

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

  Neither mode establishes test execution, freshness, or achieved strength. The checker exits with `0` on completion, `1` on a mismatch, tool failure, or I/O error, and `2` on invalid arguments. On failure, disregard partial stdout and read stderr.

</details>

The [Wire proof guide](crates/critx-wire/proofs/README.md) documents reproducing the Kani proofs, Lean theorems, and Rust–Lean agreement suite. Miri on allowlisted unsafe code does not apply because both crates forbid `unsafe_code`. Two release activities stay outside these commands: an independent review of the delivered change and a completeness check on the release's assurance case.

### Lint justification inventory: test builds

| Rule | Class and scope | Reason and removal trigger |
| --- | --- | --- |
| CX-RUST-LINTS | `J-FALSE-POSITIVE`, `critx-wire` and `critx-protocol` unit-test builds | Rust 1.100.0 diagnoses exported library API as unused in libtest binaries (`dead_code_pub_in_binary`) and diagnoses the item-local expectation itself (`unused_attributes`). Remove the paired expectations when rustc stops reporting library API in libtest builds. |

This exception dates from Rust 1.100.0 (November 2026) and applies only to the marked declarations rather than to either crate as a whole; list them with `rg -n 'rustc honors this libtest-only API expectation' crates/*/src`.

License: [Sustainable Use License 1.0](LICENSE). See [NOTICE.md](NOTICE.md).
