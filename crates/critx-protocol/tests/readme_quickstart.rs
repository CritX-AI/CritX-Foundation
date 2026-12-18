use std::path::Path;

use critx_protocol::checks::ProofReceipt;
use critx_wire::{Limits, ReleaseBinding};

#[test]
fn readme_protocol_quickstart_decodes_pinned_proof_receipt()
-> Result<(), Box<dyn std::error::Error>> {
    let bytes =
        std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/native-v2.json"))?;
    let receipt =
        ProofReceipt::decode_native(&bytes, &Limits::default(), ReleaseBinding::Independent, &[])?;
    assert_eq!(receipt.id, "proof");
    Ok(())
}
