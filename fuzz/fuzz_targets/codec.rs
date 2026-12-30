#![no_main]
use critx_protocol::{
    add::AddBundle, checks::ProofReceipt, decode, encode,
    equivalence::InstrumentationEquivalence, measurement::TargetMeasurement,
    repo_brief::RepoBrief, repo_graph::{GraphOverlay, RepoGraph},
    span::SessionSpanRef, verification::VerificationRecipe,
};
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
    macro_rules! round_trip {
        ($reader:path) => {
            if let Ok(value) = $reader(data, &limits) {
                let bytes = value.encode().unwrap();
                let decoded = $reader(&bytes, &limits).unwrap();
                assert_eq!(decoded.encode().unwrap(), bytes);
            }
        };
    }
    round_trip!(ProofReceipt::decode);
    round_trip!(AddBundle::decode);
    round_trip!(RepoGraph::decode);
    round_trip!(GraphOverlay::decode);
    round_trip!(RepoBrief::decode);
    round_trip!(SessionSpanRef::decode);
    round_trip!(VerificationRecipe::decode);
    round_trip!(TargetMeasurement::decode_with_limits);
    round_trip!(InstrumentationEquivalence::decode_with_limits);
    let _ = ProofReceipt::decode_native(data, &limits, ReleaseBinding::Independent, &[]);
}

foundation_fuzz::fuzz_target!(exercise);
