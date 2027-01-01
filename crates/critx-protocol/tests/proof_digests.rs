//! Match the recorded Kani run to the decision functions and their harnesses.
use critx_wire::{JsonLimits, Sha256Hex, parse_bounded_json, sha256_hex};
use serde::Deserialize;
use std::{collections::BTreeMap, error::Error, fs, path::Path};

const FORMAL: &str = "crates/critx-protocol/src/formal.rs";
const VERIFICATION: &str = "crates/critx-protocol/src/verification.rs";
const INPUTS: &[&str] = &[
    "Cargo.lock",
    "Cargo.toml",
    "proof-tools.toml",
    "rust-toolchain.toml",
    "crates/critx-wire/Cargo.toml",
    "crates/critx-protocol/Cargo.toml",
    "crates/critx-protocol/src/add.rs",
    "crates/critx-protocol/src/equivalence.rs",
    "crates/critx-protocol/src/evidence.rs",
    FORMAL,
    "crates/critx-protocol/src/lib.rs",
    "crates/critx-protocol/src/measurement.rs",
    "crates/critx-protocol/src/repo_graph.rs",
    "crates/critx-protocol/src/repo_graph/resolve.rs",
    "crates/critx-protocol/src/span.rs",
    VERIFICATION,
];

#[derive(Deserialize)]
struct Receipt {
    verifier: String,
    inputs: BTreeMap<String, Sha256Hex>,
    harnesses: [HarnessResult; 12],
}

#[derive(Deserialize)]
struct HarnessResult {
    harness: String,
    source: String,
    result: String,
    seconds: f64,
    unwind: usize,
    covers_satisfied: usize,
    covers_total: usize,
}

fn read(path: &Path) -> Result<String, Box<dyn Error>> {
    if fs::metadata(path)?.len() > 64 * 1024 {
        return Err(format!("{} exceeds 64 KiB", path.display()).into());
    }
    Ok(fs::read_to_string(path)?)
}

#[test]
fn kani_results_match_decision_sources() -> Result<(), Box<dyn Error>> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    // Cargo supplies Cargo.toml.orig in the archive and omits the proof directory.
    if dir.join("Cargo.toml.orig").try_exists()? && !dir.join("proofs").try_exists()? {
        return Ok(());
    }
    let text = read(&dir.join("proofs/results.json"))?;
    let receipt: Receipt =
        serde_json::from_value(parse_bounded_json(text.as_bytes(), JsonLimits::default())?)?;
    assert_eq!(receipt.verifier, "Kani 0.68.0");
    assert_eq!(receipt.inputs.len(), INPUTS.len());
    let root = dir.join("../..");
    for &path in INPUTS {
        let digest = sha256_hex(read(&root.join(path))?.as_bytes());
        assert_eq!(receipt.inputs.get(path), Some(&digest), "{path}");
    }

    for (path, module, count, covers) in [
        (FORMAL, "formal", 10, 35),
        (VERIFICATION, "verification", 2, 5),
    ] {
        let source = read(&root.join(path))?;
        assert_eq!(source.matches("#[kani::proof]").count(), count, "{path}");
        assert_eq!(source.matches("kani::cover!").count(), covers, "{path}");
        // Rustfmt indents functions in mod proofs. The span and graph proofs
        // live directly in the formal module.
        for proof in source.split("#[kani::proof]").skip(1) {
            let (unwind, function) = proof
                .trim_start()
                .split_once('\n')
                .ok_or("missing unwind")?;
            let (signature, body) = function
                .split_once("() {")
                .ok_or("invalid proof signature")?;
            let id = if let Some(name) = signature.strip_prefix("fn ") {
                format!("{module}::{name}")
            } else {
                let name = signature
                    .strip_prefix("    fn ")
                    .ok_or("expected proof function")?;
                format!("{module}::proofs::{name}")
            };
            let row = receipt
                .harnesses
                .iter()
                .find(|row| row.harness == id)
                .ok_or_else(|| format!("missing Kani result for {id}"))?;
            assert_eq!(row.source, path, "{id}");
            assert_eq!(row.result, "verified", "{id}");
            assert!(row.seconds > 0.0, "{id}");
            assert_eq!(
                unwind.trim(),
                format!("#[kani::unwind({})]", row.unwind),
                "{id}"
            );
            assert_eq!(
                row.covers_total,
                body.matches("kani::cover!").count(),
                "{id}"
            );
            assert_eq!(row.covers_satisfied, row.covers_total, "{id}");
        }
    }
    Ok(())
}
