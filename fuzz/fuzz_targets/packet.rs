#![no_main]
use critx_wire::{Limits, packet::*, read_binder, read_packet, read_pins, read_plan, read_profile};

fn exercise(data: &[u8]) {
    let limits = Limits::default();
    if let Ok(packet) = read_packet(data, None, &limits) {
        assert!(packet.occurrences.len() <= MAX_OCCURRENCES);
    }
    for format in [
        ATTESTATION_FORMAT,
        DISCLOSURE_FORMAT,
        DERIVATION_FORMAT,
        OPENINGS_FORMAT,
    ] {
        if let Ok(binder) = read_binder(format, data, None, &limits) {
            assert_eq!(binder.format(), format);
        }
    }
    let _ = read_profile(data, &limits);
    let _ = read_plan(data, None, &limits);
    let _ = read_pins(data, &limits);
}

foundation_fuzz::fuzz_target!(exercise);
