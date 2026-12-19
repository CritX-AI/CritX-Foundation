use std::path::Path;

use critx_wire::{ArtifactSet, Bytes, Code, Limits, Refusal, SealedArtifact, sha256_hex};

#[test]
fn readme_wire_quickstart_matches_literal_and_rejects_escaped()
-> Result<(), Box<dyn std::error::Error>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let literal = std::fs::read(root.join("fixtures/golden/literal.json"))?;
    let escaped = std::fs::read(root.join("fixtures/golden/escaped.json"))?;
    assert_eq!(literal.len(), escaped.len());
    assert_ne!(sha256_hex(&literal), sha256_hex(&escaped));

    let record: Bytes = serde_json::from_slice(&std::fs::read(
        root.join("fixtures/golden/literal.bytes.json"),
    )?)?;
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
    assert_eq!(bound.len(), 19);

    let substituted = ArtifactSet::new(
        &[SealedArtifact {
            key: "literal.json",
            bytes: &escaped,
        }],
        limits,
    )?;
    let err = substituted.bind_bytes(&record).unwrap_err();
    assert_eq!(Refusal::from(err).code, Code::BindingMismatch);
    Ok(())
}
