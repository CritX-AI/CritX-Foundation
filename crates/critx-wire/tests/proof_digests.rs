//! The four Kani selections use the replay sources, distinct from the frozen run.
use critx_wire::{JsonLimits, Sha256Hex, parse_bounded_json, sha256_hex};
use serde::Deserialize;
use std::{collections::BTreeMap, error::Error, fs, path::Path};

const REPLAY_SHA256: &str = "c2544178c5db90476e7d625b8c582b3a43b1b3bda18fefe901e5e33dacfe66df";
const BOUNDED: &str = "crates/critx-wire/src/bounded.rs";
const CUSTODY: &str = "crates/critx-wire/src/kernel/custody.rs";

#[derive(Deserialize)]
struct Receipt {
    verifier: String,
    workspace: String,
    replay_inputs_sha256: Sha256Hex,
    inputs: BTreeMap<String, Sha256Hex>,
    harnesses: [HarnessResult; 4],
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
    satisfied_cover_descriptions: Vec<String>,
}

fn read(path: &Path) -> Result<String, Box<dyn Error>> {
    if fs::metadata(path)?.len() > 64 * 1024 {
        return Err(format!("{} exceeds 64 KiB", path.display()).into());
    }
    Ok(fs::read_to_string(path)?)
}

#[test]
fn kani_covers_match_replay_inputs() -> Result<(), Box<dyn Error>> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    // Cargo supplies Cargo.toml.orig in the archive and omits the proof directory.
    if dir.join("Cargo.toml.orig").try_exists()? && !dir.join("proofs").try_exists()? {
        return Ok(());
    }
    let text = read(&dir.join("proofs/results/kani-replay-covers.json"))?;
    let receipt: Receipt =
        serde_json::from_value(parse_bounded_json(text.as_bytes(), JsonLimits::default())?)?;
    assert_eq!(receipt.verifier, "Kani 0.68.0");
    assert_eq!(
        receipt.workspace,
        "crates/critx-wire/proofs/primitives/wire-root"
    );

    // Check the independently pinned manifest before using any of its paths.
    let manifest = read(&dir.join("proofs/replay-inputs.sha256"))?;
    assert_eq!(sha256_hex(manifest.as_bytes()).as_str(), REPLAY_SHA256);
    assert_eq!(receipt.replay_inputs_sha256.as_str(), REPLAY_SHA256);
    let root = dir.join("../..");
    for line in manifest.lines() {
        let (expected, path) = line.split_once("  ").ok_or("invalid replay input")?;
        let digest = sha256_hex(read(&root.join(path))?.as_bytes());
        assert_eq!(digest.as_str(), expected, "{path}");
    }

    assert_eq!(receipt.inputs.len(), 2);
    for (path, module, unwind, count, covers) in [
        (BOUNDED, "bounded", 65, 1, 3),
        (CUSTODY, "kernel::custody", 10, 3, 10),
    ] {
        let source = read(&root.join(path))?;
        assert_eq!(
            receipt.inputs.get(path),
            Some(&sha256_hex(source.as_bytes())),
            "{path}"
        );
        assert_eq!(source.matches("#[kani::proof]").count(), count, "{path}");
        assert_eq!(source.matches("kani::cover!").count(), covers, "{path}");
        for proof in source.split("#[kani::proof]").skip(1) {
            let (_, function) = proof.split_once("fn ").ok_or("missing proof function")?;
            let (name, body) = function
                .split_once("() {")
                .ok_or("invalid proof signature")?;
            let id = format!("{module}::proofs::{name}");
            let row = receipt
                .harnesses
                .iter()
                .find(|row| row.harness == id)
                .ok_or_else(|| format!("missing Kani result for {id}"))?;
            assert_eq!(row.source, path, "{id}");
            assert_eq!(row.result, "verified", "{id}");
            assert!(row.seconds > 0.0, "{id}");
            assert_eq!(row.unwind, unwind, "{id}");
            let labels = body
                .split("kani::cover!")
                .skip(1)
                .map(|site| site.split('"').nth(1).ok_or("missing cover description"))
                .collect::<Result<Vec<_>, _>>()?;
            assert_eq!(row.covers_total, labels.len(), "{id}");
            assert_eq!(row.covers_satisfied, row.covers_total, "{id}");
            assert_eq!(row.satisfied_cover_descriptions, labels, "{id}");
        }
    }
    Ok(())
}
