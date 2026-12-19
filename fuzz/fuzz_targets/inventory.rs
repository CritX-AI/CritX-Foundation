#![no_main]
use critx_wire::{Limits, inventory_bytes, read_inventory};

fn exercise(data: &[u8]) {
    let limits = Limits::default();
    if let Ok(rows) = read_inventory(data, &limits) {
        let bytes = inventory_bytes(&rows, &limits).unwrap();
        assert_eq!(read_inventory(&bytes, &limits).unwrap(), rows);
    }
}

foundation_fuzz::fuzz_target!(exercise);
