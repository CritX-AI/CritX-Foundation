#![no_main]
use critx_protocol::{BindingViews, ViewId, add_installed_profiles, validate};
use critx_wire::{ArtifactSet, Key, Limits, SealedArtifact, sha256_hex};

fn exercise(data: &[u8]) {
    let limits = Limits::default();
    let mut items = vec![SealedArtifact {
        key: "entry",
        bytes: data,
    }];
    add_installed_profiles(&mut items);
    let set = ArtifactSet::new(&items, limits.artifacts).unwrap();
    let mut views = BindingViews::default();
    views.sets.insert(ViewId::Delivery, set);
    let key = Key::parse("entry").unwrap();
    for id in foundation_fuzz::FORMATS {
        if let Ok(checked) = validate(id, (ViewId::Delivery, &key), &views, &limits) {
            assert_eq!(checked.raw_sha256, sha256_hex(data));
            assert_eq!(checked.record.format(), id);
        }
    }
}

foundation_fuzz::fuzz_target!(exercise);
