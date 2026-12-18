#![no_main]
use critx_protocol::{checks::ProofReceipt, decode, encode};
use critx_wire::{Limits, ReleaseBinding};

fn exercise(data: &[u8]) {
    let limits = Limits::default();
    for id in foundation_fuzz::FORMATS {
        if let Ok(record) = decode(id, data, &limits) {
            let bytes = encode(&record).unwrap();
            assert_eq!(
                encode(&decode(id, &bytes, &limits).unwrap()).unwrap(),
                bytes
            );
        }
    }
    if let Ok(proof) = ProofReceipt::decode(data, &limits) {
        let bytes = proof.encode().unwrap();
        assert_eq!(
            ProofReceipt::decode(&bytes, &limits)
                .unwrap()
                .encode()
                .unwrap(),
            bytes
        );
    }
    let _ = ProofReceipt::decode_native(data, &limits, ReleaseBinding::Independent, &[]);
}

foundation_fuzz::fuzz_target!(exercise);
