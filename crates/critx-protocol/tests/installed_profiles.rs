use critx_protocol::BUILTIN_PROFILES;
use critx_wire::{JsonLimits, Sha256Hex, canonical_value_bytes, parse_bounded_json, sha256_hex};
use std::{collections::BTreeMap, error::Error, fs, path::Path};

#[test]
fn installed_profiles_match_guidelines() -> Result<(), Box<dyn Error>> {
    let pins: BTreeMap<String, Sha256Hex> =
        serde_json::from_slice(include_bytes!("golden/installed-profile-digests.json"))?;
    let sibling = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../critx-guidelines");
    let selected = std::env::var_os("CRITX_GUIDELINES_DIR");
    let compare_files = selected.is_some() || sibling.try_exists()?;
    let guidelines = selected.map_or(sibling, Into::into);
    if !compare_files {
        eprintln!(
            "Skipping guidelines file comparison: {} is absent; checking packaged digests only",
            guidelines.display()
        );
    }
    assert_eq!(pins.len(), BUILTIN_PROFILES.len());
    for (key, bytes) in BUILTIN_PROFILES {
        let profile = parse_bounded_json(bytes, JsonLimits::default())?;
        let name = profile
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or("missing profile name")?;
        assert_eq!(Some(&sha256_hex(bytes)), pins.get(name), "{key}");
        if compare_files {
            let original = fs::read(guidelines.join("profiles").join(format!("{name}.json")))?;
            let value = parse_bounded_json(&original, JsonLimits::default())?;
            assert_eq!(*bytes, canonical_value_bytes(&value)?, "{key}");
        }
    }
    Ok(())
}
