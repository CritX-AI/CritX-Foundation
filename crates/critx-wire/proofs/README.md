# Wire proof runs

Kani proved the acceptance rule for `validate_reference` on ASCII inputs through 257 bytes with field label `field`. The validator accepts exactly the nonempty strings of at most 256 bytes over `A-Za-z0-9-_.` plus `:/@+=`. Acceptance preserves the input length. The [reference proof](#ascii-reference-validation) includes the first length above the limit, 257 bytes.

All [158 Kani selections](results/kani.tsv) reached a verdict. The table records 158 `proved` results, 0 failures and 0 `unknown` results. Each selection pairs a workspace with a harness and lists the property, method, input and unwind bounds, verification time, service measurements and tool versions. Of the 96 distinct harnesses, 62 check the kernel both in isolation and in the full Wire module graph. [Kernel checks](#the-packet-boundary) start from arguments constructed by a caller.

Lean checked [153 named theorems and 82 examples](results/lean.tsv). Rust agreed with Lean on all [1,982,450 generated cases across 30 kinds](results/agreement.tsv), including refusals. The agreement table reports the enumerated domain and disagreement count for each kind.

## Source bindings

The [frozen manifest](results/inputs.sha256) identifies the inputs to the 158 Wire Kani selections and the Lean proof run. The Kani and job tables give its SHA-256 in `inputs_sha256` (`ceee11fb7b8e283e8b51791d5ef289cbf3934b8bb7a92e0a900e74b248b545ff`). Each frozen Kani receipt binds [jobs.tsv](results/jobs.tsv) through `effective_configuration`. The Lean receipt uses that field for [environment.txt](results/environment.txt). The environment lists the executables and wrapper by byte length and digest. `guarded-linux` indicates a memory-bounded Linux service. Bindings under `log/` identify private run outputs.

The frozen Wire Kani run satisfied 72 covers in 25 primitive selections, including 5 for the 257-byte `wire-ascii` reference proof.

The [agreement table](results/agreement.tsv) identifies [`replay-inputs.sha256`](replay-inputs.sha256) in `inputs_sha256` and the generated comparison stream in `stream_sha256`. These inputs identify the Lean 4.33.0 rebuild and Rust comparison.

On the replay inputs, Kani 0.68.0 verified 4/4 harnesses in [`wire-root`](primitives/wire-root/Cargo.toml) and satisfied 13/13 covers. [`results/kani-replay-covers.json`](results/kani-replay-covers.json) records 3 witnesses for one node-budget transition in [`bounded.rs`](../src/bounded.rs) and 10 for admission, profile narrowing and baseline ceilings in [`custody.rs`](../src/kernel/custody.rs). The [digest test](../tests/proof_digests.rs) checks the replay manifest, both source digests and each harness's witness descriptions.

The [Protocol receipt](../../critx-protocol/proofs/results.json) binds its own inputs. Kani verified 12/12 decision and replay harnesses and satisfied 40/40 covers.

The frozen manifest lists 85 paths. The replay manifest retains all 85, changes the SHA-256 digest of 24 files and adds four paths for a total of 89.

| Directory | Changed files | Added files |
| --- | --- | --- |
| Repository root | `Cargo.lock`, `Cargo.toml`, `proof-tools.toml` | |
| `crates/critx-wire/src` | `bounded.rs`, `error.rs`, `json.rs`, `kernel/custody.rs`, `kernel/mod.rs`, `lib.rs`, `native.rs` | `kernel/morphism.rs`, `kernel/partition.rs` |
| `crates/critx-wire/proofs/agreement` | `Cargo.lock`, `Cargo.toml`, `src/main.rs` | |
| `crates/critx-wire/proofs/kani` | `Cargo.lock`, `Cargo.toml` | |
| `crates/critx-wire/proofs/lean` | `Audit.lean`, `Conformance.lean`, `WireRevision.lean` | `WireRevision/Morphism.lean`, `WireRevision/Partition.lean` |
| `crates/critx-wire/proofs/primitives/wire-ascii` | `Cargo.lock`, `Cargo.toml` | |
| `crates/critx-wire/proofs/primitives/wire-harness` | `Cargo.lock`, `Cargo.toml` | |
| `crates/critx-wire/proofs/primitives/wire-root` | `Cargo.lock`, `Cargo.toml` | |

From the repository root, check the replay digests against the checkout and list changed and added files in replay order. The comparison fails if a frozen path is missing.

```sh
P=crates/critx-wire/proofs
sha256sum --quiet -c "$P/replay-inputs.sha256" &&
  awk '
    NR == FNR { frozen[$2] = $1; next }
    !($2 in frozen) { print "added", $2; next }
    frozen[$2] != $1 { print "changed", $2 }
    { delete frozen[$2] }
    END { for (path in frozen) exit 1 }
  ' "$P/results/inputs.sha256" "$P/replay-inputs.sha256"
```

## Reproduce from a checkout

On Linux x86_64, install the [Rust](../../../rust-toolchain.toml) and [Lean](../../../proof-tools.toml) toolchains with rustup and elan, along with a POSIX shell, Python 3, and GNU coreutils (`timeout`, `sha256sum`, `mktemp`). Kani setup installs its matching compiler and solvers; see the [recorded environment](results/environment.txt). From the repository root, before switching Cargo offline:

```sh
rustup toolchain install 1.100.1
elan toolchain install leanprover/lean4:v4.33.0
cargo install --locked kani-verifier --version 0.68.0
cargo kani setup
# For the adapter suite:
cargo install --locked cargo-nextest --version 0.9.143
cargo --config net.offline=false fetch --locked
```

Allow space for the pinned toolchains, registry cache, build outputs, and the 130 MB agreement case file; [jobs.tsv](results/jobs.tsv) lists wall time and peak memory for each Kani selection.

Fetch the locked dependencies in the five proof workspaces, which use relative path dependencies and need no registry override:

```sh
export P="$(pwd)/crates/critx-wire/proofs"
for ws in "$P/kani" "$P/primitives/wire-root" "$P/primitives/wire-harness" "$P/primitives/wire-ascii" "$P/agreement"; do
  (cd "$ws" && cargo --config net.offline=false fetch --locked) || exit 1
done
export RUN="$(mktemp -d)"
mkdir -p "$RUN/log" "$RUN/lean/WireRevision" "$RUN/tmp"
export CARGO_TARGET_DIR="$RUN/target" CARGO_BUILD_BUILD_DIR="$RUN/target/kani"
export TMPDIR="$RUN/tmp" CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=8 RAYON_NUM_THREADS=8
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 RUST_TEST_THREADS=4
sha256sum -c "$P/replay-inputs.sha256"
```

### Kani

[The runner](run-kani.py) reads each selection's workspace, harness, solver flags, timeout, worker count, and job wall limit from [jobs.tsv](results/jobs.tsv). From the repository root, run every selection into a new directory, or pass `--stem` and a stem from the table to run a single selection:

```sh
python3 "$P/run-kani.py" "$RUN"
```

Use `--jobs` only with a trusted job table: it specifies workspaces and command arguments. Keep native logs and exports private. The runner reports failed selections on stderr (the first 20, then a count) and returns the last nonzero child status. It exits 2 for usage, an empty selection or an existing output, and 1 for table or launch errors. Exit 0 means the selected commands succeeded; read the exports for individual verdicts.

Each selection writes `log/<stem>.log` and Kani's `log/<stem>.json`. Because `timeout` limits wall time rather than memory, reproducing the Linux service limits requires running each stem in its own systemd scope with `MemoryMax` set to the row's `memory_mib` in MiB, `MemoryHigh` set to three quarters of that ceiling, and `MemorySwapMax=0`. The `seconds` column in `kani.tsv` reports Kani's verification time, while the selection's wall time and cgroup peak include compilation and child processes.

Kani runs on its pinned nightly with safety, overflow, and loop-unwinding checks enabled; the `domain` column records input bounds and `unwind` records loop bounds, including any override for `memcmp`. Some selections omit the diagnostic reachability check per assertion while keeping all assertions, unwinding checks, and explicit `cover!` goals enabled.

The primitive harnesses separate the following checks:

- **Formatting an accepted value.** The bare parser's exactness check identifies its image on valid `str` through 66 bytes (and on 64 ASCII bytes) as exactly 64 lowercase hex digits preserved byte for byte. `formatter_preserves_every_accepted_digit` constructs the same `Sha256Hex(text.to_owned())` returned by the public parser with an independent nibble per digit and calls the production formatter. It checks the length and prefix, then compares an arbitrary suffix position across all 64 positions against its input. The resulting 71-byte text lies in the separately proved acceptance domain of `Digest::parse` through 73 bytes. This is a composition rather than a single execution of both parsers and the formatter. The formatter check runs on the copy of `digest.rs` included by `wire-harness`, while the parser checks run on the `critx-wire` library built from the same file.
- **Reserving encoder space.** `reserve_preserves_a_buffer_with_spare_capacity` constructs a `String` of any capacity up to 71 with any valid UTF-8 contents up to that capacity, verifies the constructed state, and calls the real `String::reserve` for any fitting request. It checks that allocation pointer, capacity, length, and complete contents remain unchanged. At each substituted call, the encoder harness asserts both the capacity bound and sufficient free space. The two checks compose for those calls; they make no claim about growing an allocation or preserving uninitialized spare bytes.
- **Reserving formatter space.** The formatter's `push_str` calls reserve space on a byte vector. `byte_reserve_preserves_a_buffer_with_spare_capacity` checks the real `Vec<u8>::reserve` for arbitrary byte contents at capacities 0 through 71 and fitting requests. Each formatter substitution asserts both bounds before leaving the vector unchanged.
- **ASCII character width.** The 32-byte bare-encoder selection calls the library reserve and substitutes a character-width check that asserts ASCII at each call and returns one. `ascii_width_matches_char_len_utf8` compares this result against the library across all 128 ASCII characters.

### ASCII reference validation

Both 257-byte harnesses call the production `validate_reference` with field label `field`. The [ASCII reference harness](primitives/wire-ascii/src/lib.rs) masks every byte to seven bits before constructing a `str`. The [checked harness](primitives/wire-harness/src/lib.rs) converts the full ASCII array to UTF-8 before taking a prefix. Separately, `checked_ascii_prefix_is_exact_up_to_257_bytes` checks direct conversion of every prefix, including the empty one. For nonempty prefixes it verifies both length and address. Reaching the multibyte decoder fails these conversion checks.

The two harnesses substitute [`bounded_reference`](primitives/ascii.rs) for `validate_bounded_text`. The model checks the 256-byte limit and field label, then refuses an overlength input with its exact length. For inputs of at most 256 bytes, the model probes one byte position. A probe that finds a control byte returns a refusal with an arbitrary code point. Any other probe, including one beyond the end of the input, returns the original slice. The harnesses check acceptance and preservation of length for every choice the model permits.

`bounded_text_result_is_in_the_control_probe_model` proves that the model includes every result of the production scan. One branch admits all ASCII prefixes through 257 bytes. A second restricts every byte to printable ASCII. Padding the unused suffix with spaces preserves every prefix in either domain.

On success, the scan returns the original slice within the limit. An overlength refusal reports the correct field, limit and length. A control refusal names the field and can occur only on an input within the limit that contains a control byte. A probe at that byte can therefore reproduce the refusal. Since the validator checks hold for every result the model permits, they also hold for the production scan.

The scan keeps `Chars::next` and substitutes `next_ascii_code_point` for its decoder. The decoder takes one byte from the iterator and asserts that it is ASCII. The 129-byte checked validator harnesses instead substitute the entire step with `next_ascii`. On every subslice of 257 ASCII bytes, `next_ascii_matches_chars_on_every_subslice` compares both substitutions with the library step. It checks the optional character value and the remaining slice's address and length, so the comparison applies again at the next step.

The bounded-text harness also substitutes `ascii_is_control`, which asserts that each argument is ASCII and tests for C0 or DEL. The separate `ascii_control_matches_char_is_control` harness compares that predicate with `char::is_control` on all 128 ASCII characters.

### Lean and agreement

With `P` and `RUN` set as above:

```sh
(
  set -e
  cd "$P/lean"
  export LEAN_PATH="$RUN/lean"
  for m in Custody Outcome Extension Closure Citation Keys Incremental Relation Disclosure Vocabulary Witness WitnessPacket Partition Morphism; do
    timeout 1800s lean -M 8192 -j 1 -Dtrace.Elab.command=true -Dtrace.profiler=true \
      -Dtrace.profiler.threshold=1000000 -DElab.async=false \
      -o "$RUN/lean/WireRevision/$m.olean" "WireRevision/$m.lean" > "$RUN/log/lean-$m.log" 2>&1
  done
  timeout 1800s lean -M 8192 -j 1 -o "$RUN/lean/WireRevision.olean" WireRevision.lean
  timeout 1800s lean -M 8192 -j 1 Audit.lean > "$RUN/log/lean-Audit.log"
  timeout 1800s lean -M 8192 -j 1 --run Conformance.lean > "$RUN/cases.tsv"
)
(cd "$P/agreement" && timeout 1800s cargo run --release --locked --offline -- "$RUN/cases.tsv")
```

The [driver](agreement/src/main.rs) reads UTF-8 rows of `kind`, `input` and `expected`, separated by tabs, with at most 65,536 bytes per row including its line ending. It writes counts and disagreements by kind to stdout and reports up to 20 disagreements with line numbers on stderr. Exit 0 requires agreement on every row, the exact counts for all 30 kinds and the SHA-256 of the entire stream, including row order and line endings. Exit 1 indicates a mismatch, malformed row or incomplete table. Exit 2 indicates misuse, unreadable input or failed output. `--help` and `--version` print to stdout and exit 0.

The [generator](lean/Conformance.lean) emits 1,982,450 rows in a 129,714,045-byte `cases.tsv` with SHA-256 `78c7122d73eaeb4419b57cefcaf415f884198dd2dd4cac19d3b2b1ff84b23e44`. The digest detects a repeated success in place of a refusal even when every remaining row agrees and the counts match.

For closure (`clo`), incremental examination (`inc`) and public disclosure (`pcl`), each result records the refusal class or the checked count and ordered `index=id` pairs. Lean resolves the first matching ID and maps each checked occurrence to the first identical table row. Rust enumerates the membership bitmap in table order. Two rows with the same ID retain distinct indices.

Each Lean invocation uses an 8192 MB memory limit. Allow 8192 MiB for the Rust job. The audit lists the trusted axioms of each named theorem in `lean.tsv`. None depends on `sorryAx`. Agreement transfers model results only over the enumerated inputs and compared outputs. Packet adapters, other Rust inputs and cryptographic properties lie outside that scope.

## Rust domains

`kani/` includes `src/kernel/mod.rs` by path, while `primitives/wire-root` builds the shipped `src/lib.rs` module graph with the shipped dependency features (`serde_json/raw_value` and `serde_json/float_roundtrip`) and repeats the kernel properties in that graph. Both `wire-harness` and `wire-ascii` depend on `wire-root`; `wire-harness` also includes the production `digest.rs` to call its private codec and build the formatter's entire input image.

| Family | Domain or limitation of the assertions |
|---|---|
| bounded | One `Budget::node` transition across any target `usize` depth, ceiling, and remaining count with `remaining <= max_nodes` and no prior failure. Admission charges one node; refusal charges none and records failure. Does not cover the complete JSON/Serde parser, cross-document accounting, refusal name, or filtered location. |
| digest API, encoding, alphabets | See the primitive domains below. Parser exactness concerns acceptance and, where asserted, preservation of the accepted text; encoder checks do not establish a property of SHA-256. |
| citation | At most two ordered bindings per side: citation compares the record, parameters, and each binding, and does not transfer between different closures. Of three fixed availability variants, only the retained one promises retrieval; the check does not retrieve anything. |
| closure | At most three occurrences, three edges, and one root; queue of four; node, edge, and depth limits 0–255. Checks resolution, root refusal, verified membership, closure under the supplied references, and budget accounting. Each checked occurrence is a root or a dependency of a checked interpreted occurrence (local justification rather than an independent root-to-member path check); edge extraction is outside the proof. |
| custody | Every `u64` ceiling, manifest, and size across zero to eight artifacts. Checks admission against a wider `u128` sum, baseline ceilings, and non-widening under `narrow`; packet admission does not use `narrow` to select its budget. |
| digest (kernel) | Equality of the two-word representation for every pair of 32-byte values; does not cover hashing bytes, `Hash`, or digest search. |
| disclosure | Presence of bytes and digests by entry class; equal internal entries with a two-row commitment function; uniqueness of two openings conditional on no collision on that pair. Withheld inputs block a pass (up to two reads and two regions of three tokens), and public/private closure checks use at most three occurrences/edges and one root. |
| extension | Intersection on shared positions, wildcard soundness and exactness without wildcards, allowed reads, and region disjointness. Covers up to four tokens per path/pattern, two unadmitted regions in the policy check, and three regions for disjointness; does not cover tokenization of packet pointers. |
| incremental | Classification, rejection of changed members, and equality of a carried closure with re-examination across at most three occurrences per side, two edges, one root, and budgets 0–255; carry compares the **same enumerated edges**. A separate witness checks that carrying is refused, in either order, between a table of three and a table of four occurrences. |
| keys | Segment grammar, equality/containment conflicts, and pairwise admission for up to six arbitrary bytes per symbolic key and at most three keys, plus literal file/directory and case-folding witnesses. Covers packet ASCII rules rather than Unicode inventory keys or filesystem containment. |
| lexical | Size admission and overflow safety on strings up to 20 bytes with arbitrary `u64` maximum, and unique spelling up to five bytes per string; specific larger decimal and invalid spellings are witnesses. |
| outcome | Satisfaction, coverage, optional obligations, non-vacuous completed receipts, refusal, and exit codes for up to six obligations over five outcomes and a required flag; does not cover validation of receipt bytes. |
| relation | First-declared kind, typed endpoints and refusal, functionality, and ranked acyclicity on up to three declarations/edges, plus influence direction on two edges. Impact closure, justification, and exact reachability cover up to three pairs, two changed IDs, capacity five, and budgets 0–255. |
| vocabulary | Image renaming, direction preservation, narrowing of admitted signatures, and refusal of widening across up to three declarations/edges; signature narrowing covers three extended/base kinds and relations numbered 0–2 with arbitrary signatures/maps on that universe. Does not cover profile parsing. |

### Primitive domains

All lengths below are in bytes. Both primitive workspaces use the same production library: `wire-harness` checks UTF-8 conversion, whereas `wire-ascii` constructs a `str` from bytes constrained to ASCII. An ASCII validator result says nothing about non-ASCII text.

| Property | Input domain and method | Loop-unwinding bound |
|---|---|---|
| `Sha256Hex::parse` accepts exactly 64 lowercase hex digits and preserves accepted text | Every valid `str` through 66 bytes; separately, ASCII lengths 63, 64, 65, and 71. A checked ASCII harness tests acceptance at 63, 64, and 65. | 67; 72; 66, respectively |
| `Digest::parse` accepts exactly `sha256:` followed by 64 lowercase hex digits and preserves accepted text | Every valid `str` through 73 bytes; separately, ASCII lengths 64, 70, 71, and 72. | 74; 73 |
| `validate_identifier` accepts nonempty text of at most 128 bytes over `A-Za-z0-9-_.` and nothing else; acceptance preserves length | Checked ASCII prefixes through 8, 32, 64, and 129 bytes; ASCII without the conversion through 16 and 129 bytes. Field label `field` only. The 129-byte checked harness substitutes `next_ascii` as described above. | One more than each prefix limit; `memcmp.0:6` for the checked 129-byte check |
| `validate_reference` accepts exactly the nonempty inputs of at most 256 bytes over the identifier alphabet plus `:/@+=`. Acceptance preserves length. | Checked ASCII prefixes through 8, 32, 64, 129 and 257 bytes. ASCII without the conversion through 16 and 257 bytes. Field label `field` only. Both 257-byte checks use the [composition above](#ascii-reference-validation). | One more than each prefix limit, with `memcmp.0:6` for the checked 129-byte check and both 257-byte checks. The scan uses 258 with `memcmp.0:6`, the iterator 258 and the control predicate 2. |
| `Sha256Hex::to_artifact_digest` produces `sha256:` followed by every accepted digit, and `Digest::parse` accepts the result | The whole image of the bare parser on valid `str` through 66 bytes, including values from exactly 64 ASCII bytes. Each of the 64 suffix positions is checked. | 65 with `memcmp.0:17`; 72 for byte-vector reserve |
| Bare `encode_hex` writes two lowercase digits per input byte and each pair decodes to that byte | Every input of 1, 2, 4, or 32 bytes. The 4- and 32-byte pairwise checks compose with the real-reserve property above. | 2, 3, 5, and 33; 72 for string reserve |
| The 32-byte encoder produces accepted text | Every 32-byte array. Bare output has 64 lowercase hex digits accepted by `valid_hex` and `Sha256Hex::parse`; prefixed output has 71 bytes, starts with `sha256:`, and is accepted by `Digest::parse`. See the table for each selection's substitutions. | 65; 2 for character width and 72 for string reserve |

## The packet boundary

A successful kernel proof begins **after** a caller has constructed its arguments; the ordinary tests below exercise the adapter layer that the kernel proofs do not cover:

| Adapter | Regression in the Wire suite |
|---|---|
| Manifest key and occurrence construction | `packet_check::a_located_packet_cannot_list_its_manifest_or_descend_through_it`, `packet_check::packet_key_conflicts_are_located_at_the_member` |
| Budget assembled from `Limits` and declared bodies, including withheld sources | `packet_check::declared_custody_counts_the_manifest_and_withheld_sources` |
| Reader/region tokenization and intersection | `packet_tailoring::reader_pattern_meets_only_intersecting_regions`, `packet_tailoring::an_element_cannot_intersect_a_withheld_region` |
| Carrier failure before opaque-element or digestless-subject uncertainty | `packet_tailoring::an_opaque_element_cannot_mask_a_carrier_failure`, `packet_tailoring::a_withheld_subject_cannot_mask_a_declarative_carrier_failure` |
| Recomputed opaque element resolves to its holder without content credit; a wrong digest does not | `packet_tailoring::matched_opaque_elements_bind_the_holder_but_earn_no_content_credit` |
| Digest-window prefilter, last hit, and near miss | `packet::examine::only_prefix_hits_need_full_digest_probes`, `packet_check::full_relation_table_scans_one_carrier_and_keeps_room_for_extracted_edges` (4,096 relations and 8 MiB of hex padding; no general scan-cost bound) |

From the repository root, `cargo nextest run --workspace --all-features --locked --offline` exercises these adapters. Because the standalone proof crates are outside the workspace Clippy selections, these records do not report a separate Clippy run for them.
