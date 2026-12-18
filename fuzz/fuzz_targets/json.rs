#![no_main]
use critx_wire::{JsonLimits, WireError, canonical_value_bytes, parse_bounded_json};

fn exercise(data: &[u8]) {
    let limits = JsonLimits {
        max_bytes: 8192,
        max_nodes: 1024,
        ..JsonLimits::default()
    };
    let result = parse_bounded_json(data, limits);
    if data.len() > limits.max_bytes {
        assert!(matches!(
            result,
            Err(WireError::JsonLimitExceeded { limit: "json/max_bytes", .. })
        ));
    } else if let Ok(value) = result {
        let bytes = canonical_value_bytes(&value).unwrap();
        let limits = JsonLimits {
            max_bytes: bytes.len(),
            ..limits
        };
        let reread = parse_bounded_json(&bytes, limits).unwrap();
        assert_eq!(canonical_value_bytes(&reread).unwrap(), bytes);
    }
}

foundation_fuzz::fuzz_target!(exercise);
