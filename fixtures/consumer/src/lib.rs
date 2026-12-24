//! Verify the foundation contract as an external crate, using public APIs only.
#![cfg(test)]
use critx_protocol::Refusal;
use critx_wire::{
    ArtifactSet, BodyStatus, Bytes, Code, Key, Limits, RecordRef, SealedArtifact,
    canonical_json_bytes, inventory_bytes, parse_bounded_json, read_inventory, sha256_hex,
    verify_inventory,
};
macro_rules! golden {
    ($name:literal) => {
        include_bytes!(concat!("../../golden/", $name))
    };
}

#[test]
fn packaged_golden_files_match_their_originals() {
    assert_eq!(
        include_bytes!("../../../crates/critx-protocol/tests/golden/inventory.json").as_slice(),
        golden!("inventory.json").as_slice()
    );
    assert_eq!(
        include_bytes!("../../../crates/critx-wire/tests/golden/attestation.json").as_slice(),
        include_bytes!("../../../crates/critx-protocol/tests/golden/attestation.json").as_slice()
    );
}

/// Verifies: FND-01-1
#[test]
fn equal_length_originals_bind_only_to_their_own_digest() -> Result<(), Box<dyn std::error::Error>>
{
    let a = golden!("literal.json").as_slice();
    let b = golden!("escaped.json").as_slice();
    assert_eq!(a.len(), b.len());
    assert_ne!(sha256_hex(a), sha256_hex(b));
    let l = Limits::default();
    let set = ArtifactSet::new(
        &[
            SealedArtifact {
                key: "literal.json",
                bytes: a,
            },
            SealedArtifact {
                key: "escaped.json",
                bytes: b,
            },
        ],
        l.artifacts,
    )?;
    let mut entries = Vec::new();
    for (original, other, raw, typed) in [
        (
            a,
            b,
            golden!("literal.bytes.json").as_slice(),
            golden!("literal.ref.json").as_slice(),
        ),
        (
            b,
            a,
            golden!("escaped.bytes.json").as_slice(),
            golden!("escaped.ref.json").as_slice(),
        ),
    ] {
        let mut binding: Bytes = serde_json::from_slice(raw)?;
        let mut reference: RecordRef = serde_json::from_slice(typed)?;
        assert_eq!(set.bind_bytes(&binding)?, original);
        assert_eq!(set.bind(&reference)?, original);
        assert_eq!(binding, Bytes::of(binding.key.clone(), original));
        assert_eq!(canonical_json_bytes(&binding)?, raw);
        assert_eq!(canonical_json_bytes(&reference)?, typed);
        assert_eq!(serde_json::to_vec(&reference)?, typed);
        assert_eq!(
            canonical_json_bytes(&parse_bounded_json(original, l.json)?)?,
            golden!("canonical.json").as_slice()
        );
        entries.push(binding.clone());
        binding.sha256 = sha256_hex(other);
        reference.sha256 = sha256_hex(other);
        let refusal = Refusal::from(set.bind_bytes(&binding).unwrap_err());
        if original == a {
            assert_eq!(
                canonical_json_bytes(&refusal)?,
                golden!("refusal.json").as_slice()
            );
        }
        assert_eq!(refusal.code, Code::BindingMismatch);
        assert_eq!(Refusal::from(set.bind(&reference).unwrap_err()), refusal);
    }
    assert_eq!(
        inventory_bytes(&entries, &l)?,
        golden!("inventory.json").as_slice()
    );
    Ok(())
}
/// Verifies: FND-01-2
#[test]
fn flat_inventory_reports_individual_outcomes_without_reading_packet_members()
-> Result<(), Box<dyn std::error::Error>> {
    let l = Limits::default();
    // This is a real packet declaration, not another inventory. Never open unselected.bin.
    let packet = serde_json::to_vec(
        &serde_json::json!({"format":"critx-wire.packet/1","id":"p","occurrences":[{"id":"o","kind":"source","role":"file","path":"unselected.bin","bytes":0,"sha256":critx_wire::sha256_digest(b""),"disclosure":"public","opaque":true}],"roots":["o"],"relations":[]}),
    )?;
    assert_eq!(
        critx_wire::read_packet(&packet, None, &l)?.occurrences[0].path,
        "unselected.bin"
    );
    let mut files = Vec::new();
    for n in 0..256 {
        let path = match n {
            2 => "docs/Review notes.md".into(),
            3 => "packet.json".into(),
            255 => "z/255".into(),
            _ => format!("a/{n:03}"),
        };
        files.push((
            Key::parse(&path)?,
            if n == 3 {
                packet.as_slice()
            } else {
                b"ok".as_slice()
            },
        ));
    }
    let entries = files
        .iter()
        .rev()
        .map(|(k, b)| Bytes::of(k.clone(), b))
        .collect::<Vec<_>>();
    let inventory = inventory_bytes(&entries, &l)?;
    let all = read_inventory(&inventory, &l)?;
    assert!(all.iter().is_sorted_by(|a, b| a.key < b.key));
    use std::{
        cell::Cell,
        io::{self, Read},
    };
    struct Count<'a>(&'a Cell<usize>);
    impl Read for Count<'_> {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            self.0.set(self.0.get() + 1);
            Ok(0)
        }
    }
    let opened = Cell::new(0);
    let reference = RecordRef {
        key: Key::parse("inventory.json")?,
        format: critx_wire::INVENTORY_FORMAT.into(),
        byte_len: inventory.len() as u64,
        sha256: sha256_hex(&inventory),
    };
    let view = ArtifactSet::new(
        &[SealedArtifact {
            key: "inventory.json",
            bytes: &inventory,
        }],
        l.artifacts,
    )?;
    let unselected = Key::parse("unselected.bin")?;
    let show = |missing: &Key, changed: Option<&Key>| {
        verify_inventory(
            &reference,
            &view,
            files
                .iter()
                .filter(|(k, _)| k != missing)
                .map(|(k, b)| {
                    (
                        k.clone(),
                        Box::new(if Some(k) == changed {
                            b"NO".as_slice()
                        } else {
                            *b
                        }) as Box<dyn Read>,
                    )
                })
                .chain(std::iter::once((
                    unselected.clone(),
                    Box::new(Count(&opened)) as Box<dyn Read>,
                ))),
            &l,
        )
    };
    let (last, _) = files.last().unwrap();
    let rows = show(last, None)?;
    assert_eq!(
        rows.iter()
            .filter(|(_, s)| *s == BodyStatus::MissingBody)
            .map(|(e, _)| &e.key)
            .collect::<Vec<_>>(),
        [last]
    );
    assert_eq!(
        rows.iter().filter(|(_, s)| *s == BodyStatus::Match).count(),
        255
    );
    // Name first and second by sorted key, keeping the review notes among matches.
    let ordered = [&all[0].key, &all[1].key];
    assert_eq!(last, &all.last().unwrap().key);
    let rows = show(ordered[0], Some(ordered[1]))?;
    assert_eq!(
        rows.iter().filter(|(_, s)| *s == BodyStatus::Match).count(),
        254
    );
    assert!(
        rows.iter()
            .any(|(e, s)| e.key == *ordered[0] && *s == BodyStatus::MissingBody)
    );
    assert!(
        rows.iter()
            .any(|(e, s)| e.key == *ordered[1] && *s == BodyStatus::BindingMismatch)
    );
    for name in ["docs/Review notes.md", "packet.json"] {
        assert!(
            rows.iter()
                .any(|(e, s)| e.key.as_str() == name && *s == BodyStatus::Match)
        );
    }
    assert_eq!(opened.get(), 0);
    Ok(())
}

#[test]
fn duplicate_digest_inventory_reports_missing_second_key_without_full_match()
-> Result<(), Box<dyn std::error::Error>> {
    let l = Limits::default();
    let payload = b"identical original bytes\n";
    let key_a = Key::parse("a.txt")?;
    let key_b = Key::parse("b.txt")?;
    let entry_a = Bytes::of(key_a.clone(), payload);
    let entry_b = Bytes::of(key_b.clone(), payload);
    assert_eq!(entry_a.byte_len, entry_b.byte_len);
    assert_eq!(entry_a.sha256, entry_b.sha256);

    let inventory = inventory_bytes(&[entry_a.clone(), entry_b.clone()], &l)?;
    let reference = RecordRef {
        key: Key::parse("inventory.json")?,
        format: critx_wire::INVENTORY_FORMAT.into(),
        byte_len: inventory.len() as u64,
        sha256: sha256_hex(&inventory),
    };
    let view = ArtifactSet::new(
        &[SealedArtifact {
            key: "inventory.json",
            bytes: &inventory,
        }],
        l.artifacts,
    )?;

    // Supply only a.txt; omit b.txt even though both entries record identical bytes and SHA-256.
    let rows = verify_inventory(
        &reference,
        &view,
        std::iter::once((key_a, payload.as_slice())),
        &l,
    )?;
    assert_eq!(
        rows,
        vec![
            (entry_a, BodyStatus::Match),
            (entry_b, BodyStatus::MissingBody),
        ]
    );
    let all_match = rows.iter().all(|(_, status)| *status == BodyStatus::Match);
    assert!(!all_match);
    Ok(())
}

#[test]
fn a_refusal_omits_an_absent_key() {
    let r = Refusal::new(Code::UnsupportedFormat, None, "/format");
    let bytes = golden!("refusal-unlocated.json").as_slice();
    assert_eq!(canonical_json_bytes(&r).unwrap(), bytes);
    assert_eq!(serde_json::from_slice::<Refusal>(bytes).unwrap(), r);
}

#[cfg(feature = "arbitrary_precision")]
#[test]
fn embedded_numbers_have_stable_wire_bytes() -> Result<(), Box<dyn std::error::Error>> {
    use critx_wire::{canonical_value_bytes, parse_unique_json};
    for (text, expected) in [
        ("1.50", "1.5"),
        ("1E2", "100.0"),
        ("-0", "-0.0"),
        ("123456789012345678901234567890", "1.2345678901234568e+29"),
    ] {
        let value = serde_json::Value::Number(text.parse()?);
        let bytes = canonical_value_bytes(&value)?;
        assert_eq!(bytes, expected.as_bytes());
        assert_eq!(canonical_value_bytes(&parse_unique_json(&bytes)?)?, bytes);
    }
    let overflow: serde_json::Value = serde_json::from_str("1e4000")?;
    assert!(canonical_value_bytes(&overflow).is_err());
    Ok(())
}

#[cfg(feature = "arbitrary_precision")]
#[test]
fn literal_marker_objects_keep_their_wire_semantics() -> Result<(), critx_wire::WireError> {
    use critx_wire::{WireError, canonical_value_bytes, parse_unique_json};

    let number = br#"{"$serde_json::private::Number":"1.25"}"#;
    let value = parse_unique_json(number)?;
    assert!(value.is_object());
    assert_eq!(canonical_value_bytes(&value)?, number);

    for input in [
        br#"{"$serde_json::private::RawValue":"[1,2]","!":0}"#.as_slice(),
        br#"{"z":0,"\u0024serde_json::private::RawValue":"[1,2]"}"#,
    ] {
        assert!(matches!(
            parse_unique_json(input),
            Err(WireError::JsonParse { .. })
        ));
    }
    let leading = serde_json::json!({"$serde_json::private::RawValue":"[1,2]"});
    assert!(matches!(
        canonical_value_bytes(&leading),
        Err(WireError::JsonSerialize { .. })
    ));

    let input = br#"{"z":0,"$serde_json::private::RawValue":"[1,2]","!":1}"#;
    let expected = br#"{"!":1,"$serde_json::private::RawValue":"[1,2]","z":0}"#;
    let value = parse_unique_json(input)?;
    assert_eq!(canonical_value_bytes(&value)?, expected);
    assert_eq!(parse_unique_json(expected)?, value);
    Ok(())
}
