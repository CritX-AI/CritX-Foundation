use critx_wire::{
    JsonLimits, NativeRecordSpec, ReleaseBinding, Sha256Hex, WireError, canonical_value_bytes,
    decode_native_envelope, parse_bounded_json,
};
use serde_json::{Value, json};

fn profile() -> JsonLimits {
    JsonLimits {
        max_bytes: 4096,
        max_depth: 8,
        max_nodes: 256,
        max_string_bytes: 256,
        max_container_entries: 32,
    }
}

fn fixture(schema: &Sha256Hex) -> Value {
    json!({
        "format":"critx-native/2", "kind":"fixture", "record_id":"record:test",
        "schema":{"id":"test.fixture/1", "sha256":schema},
        "producer":{"package":"fixture-producer", "version":"0.2.0"},
        "canonical_release":"Hephaestus", "required_capabilities":["test.read/1"],
        "payload":{"empty":"", "false":false, "null":null, "zero":0}
    })
}

fn spec(schema: &Sha256Hex) -> NativeRecordSpec<'_> {
    NativeRecordSpec {
        kind: "fixture",
        schema_id: "test.fixture/1",
        schema_sha256: schema,
        release: ReleaseBinding::Named("Hephaestus"),
        supported_capabilities: &["test.read/1"],
        max_payload_bytes: 8192,
    }
}

#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn bounded_decoding_preserves_distinct_absent_empty_false_null_zero_values() {
    let schema = Sha256Hex::from_bytes(b"synthetic schema, not a released contract");
    let bytes = serde_json::to_vec(&fixture(&schema)).unwrap();
    let envelope = decode_native_envelope(&bytes, profile(), spec(&schema)).unwrap();
    assert_eq!(
        envelope.payload,
        json!({"empty":"", "false":false, "null":null, "zero":0})
    );
    assert!(envelope.payload.get("absent").is_none());
    assert_eq!(envelope.schema.sha256, schema);
    assert_eq!(envelope.canonical_release.as_deref(), Some("Hephaestus"));
}

/// Verifies: FND-02-2.
#[test]
fn native_shape_errors_do_not_invent_source_positions() -> Result<(), Box<dyn std::error::Error>> {
    let schema = Sha256Hex::from_bytes(b"schema");
    for (field, value) in [
        ("format", json!("critx-native/1")),
        ("record_id", json!(42)),
        ("private\n\u{1b}[2J", Value::Null),
    ] {
        let mut candidate = fixture(&schema);
        candidate
            .as_object_mut()
            .ok_or("missing header")?
            .insert(field.into(), value);
        let bytes = serde_json::to_vec(&candidate)?;
        let error = decode_native_envelope(&bytes, profile(), spec(&schema))
            .err()
            .ok_or("accepted malformed header")?;
        assert!(matches!(error, WireError::JsonParse { .. }));
        assert_eq!(
            error.to_string(),
            "invalid JSON structure; check the input shape"
        );
        let refusal = critx_wire::Refusal::from(error);
        assert!(refusal.position.is_none());
        assert_eq!(
            serde_json::to_value(&refusal)?,
            json!({"code":"malformed_input", "pointer":"", "next":"fix_input"})
        );
    }
    Ok(())
}

#[test]
fn native_diagnostics_keep_real_positions_even_at_eof() -> Result<(), Box<dyn std::error::Error>> {
    let schema = Sha256Hex::from_bytes(b"schema");
    for (input, site, remedy) in [
        ("{}", "line 1, byte column 2", "check the input shape"),
        ("{\n?}", "line 2, byte column 1", "check the input syntax"),
        ("\n", "line 2, byte column 0", "check the input syntax"),
    ] {
        let error = decode_native_envelope(input.as_bytes(), profile(), spec(&schema))
            .err()
            .ok_or("accepted invalid input")?;
        let message = error.to_string();
        assert!(
            message.contains(site) && message.contains(remedy),
            "{message}"
        );
        assert!(critx_wire::Refusal::from(error).to_string().contains(site));
    }
    Ok(())
}

#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn required_header_fields_and_nested_closed_objects_cannot_be_bypassed() {
    let schema = Sha256Hex::from_bytes(b"schema");
    let complete = fixture(&schema);
    for field in [
        "format",
        "kind",
        "record_id",
        "schema",
        "producer",
        "canonical_release",
        "required_capabilities",
        "payload",
    ] {
        let mut candidate = complete.clone();
        candidate.as_object_mut().unwrap().remove(field);
        assert!(
            decode_native_envelope(
                &serde_json::to_vec(&candidate).unwrap(),
                profile(),
                spec(&schema)
            )
            .is_err(),
            "missing {field}"
        );
    }
    for pointer in ["", "/schema", "/producer"] {
        let mut candidate = complete.clone();
        candidate
            .pointer_mut(pointer)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("authority".into(), json!("granted"));
        assert!(
            decode_native_envelope(
                &serde_json::to_vec(&candidate).unwrap(),
                profile(),
                spec(&schema)
            )
            .is_err(),
            "unknown at {pointer}"
        );
    }
}

/// Verifies: FND-02-2.
#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn reader_pins_kind_schema_digest_release_and_supported_capabilities() {
    let schema = Sha256Hex::from_bytes(b"schema");
    for (pointer, replacement) in [
        ("/format", json!("critx-native/1")),
        ("/kind", json!("another_kind")),
        ("/schema/id", json!("test.fixture/2")),
        (
            "/schema/sha256",
            json!(Sha256Hex::from_bytes(b"different schema")),
        ),
        ("/canonical_release", json!("another-release")),
        ("/canonical_release", Value::Null),
        ("/required_capabilities", json!(["execute:anything"])),
        (
            "/required_capabilities",
            json!(["test.read/1", "test.read/1"]),
        ),
    ] {
        let mut candidate = fixture(&schema);
        *candidate.pointer_mut(pointer).unwrap() = replacement;
        assert!(
            decode_native_envelope(
                &serde_json::to_vec(&candidate).unwrap(),
                profile(),
                spec(&schema)
            )
            .is_err(),
            "binding {pointer}"
        );
    }
    let mut independent = fixture(&schema);
    independent["canonical_release"] = Value::Null;
    let mut policy = spec(&schema);
    policy.release = ReleaseBinding::Independent;
    assert_eq!(
        decode_native_envelope(
            &serde_json::to_vec(&independent).unwrap(),
            profile(),
            policy
        )
        .unwrap()
        .canonical_release,
        None
    );
    independent["canonical_release"] = json!("Hephaestus");
    assert!(
        decode_native_envelope(
            &serde_json::to_vec(&independent).unwrap(),
            profile(),
            policy
        )
        .is_err()
    );
}

/// Verifies: FND-02-3.
#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn package_version_and_native_token_limits_reject_ambiguous_values() {
    let schema = Sha256Hex::from_bytes(b"schema");
    for version in ["", "v0.2.0", "0.02.0", "0.2", "1.2.3-01", "1.2.3\n"] {
        let mut candidate = fixture(&schema);
        candidate["producer"]["version"] = json!(version);
        assert!(
            decode_native_envelope(
                &serde_json::to_vec(&candidate).unwrap(),
                profile(),
                spec(&schema)
            )
            .is_err(),
            "version {version:?}"
        );
    }
    let mut candidate = fixture(&schema);
    candidate["record_id"] = json!("r".repeat(129));
    assert!(matches!(
        decode_native_envelope(
            &serde_json::to_vec(&candidate).unwrap(),
            profile(),
            spec(&schema)
        ),
        Err(WireError::TextTooLong { .. })
    ));
    candidate["record_id"] = json!("record:\nowner");
    assert!(
        decode_native_envelope(
            &serde_json::to_vec(&candidate).unwrap(),
            profile(),
            spec(&schema)
        )
        .is_err()
    );
}

#[test]
fn duplicate_names_reject_after_escape_decoding_at_all_depths() {
    for input in [
        br#"{"a":1,"\u0061":2}"#.as_slice(),
        br#"{"payload":{"a":1,"a":2}}"#,
    ] {
        assert!(
            matches!(parse_bounded_json(input, profile()), Err(WireError::DuplicateJsonKey { key, .. }) if key == "a")
        );
    }
    assert!(matches!(
        parse_bounded_json(br"{} []", profile()),
        Err(WireError::JsonParse { .. })
    ));
}

/// Verifies: FND-02-1.
#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn exact_byte_depth_node_and_collection_limits_have_distinct_failures() {
    let bytes = br#"{"a":[false,null]}"#;
    let exact = JsonLimits {
        max_bytes: bytes.len(),
        max_depth: 2,
        max_nodes: 5,
        max_string_bytes: 1,
        max_container_entries: 2,
    };
    assert_eq!(
        parse_bounded_json(bytes, exact).unwrap(),
        json!({"a":[false,null]})
    );
    for (limit, changed) in [
        (
            "json/max_bytes",
            JsonLimits {
                max_bytes: bytes.len() - 1,
                ..exact
            },
        ),
        (
            "json/max_depth",
            JsonLimits {
                max_depth: 1,
                ..exact
            },
        ),
        (
            "json/max_nodes",
            JsonLimits {
                max_nodes: 4,
                ..exact
            },
        ),
        (
            "json/max_container_entries",
            JsonLimits {
                max_container_entries: 1,
                ..exact
            },
        ),
    ] {
        assert!(
            matches!(parse_bounded_json(bytes, changed), Err(WireError::JsonLimitExceeded { limit: observed, .. }) if observed == limit),
            "{limit}"
        );
    }
    assert!(matches!(
        parse_bounded_json(
            b"null",
            JsonLimits {
                max_nodes: 0,
                ..profile()
            }
        ),
        Err(WireError::InvalidJsonLimits { .. })
    ));
    assert!(matches!(
        parse_bounded_json(
            b"null",
            JsonLimits {
                max_depth: 65,
                ..profile()
            }
        ),
        Err(WireError::InvalidJsonLimits { .. })
    ));
}

#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn decoded_utf8_bounds_include_keys_and_escaped_strings() {
    let exact = JsonLimits {
        max_string_bytes: 4,
        ..profile()
    };
    assert_eq!(
        parse_bounded_json(br#"{"\u00e9":"\ud83e\udd80"}"#, exact).unwrap(),
        json!({"é":"🦀"})
    );
    let short = JsonLimits {
        max_string_bytes: 3,
        ..profile()
    };
    assert!(matches!(
        parse_bounded_json(br#"{"\u00e9":"\ud83e\udd80"}"#, short),
        Err(WireError::JsonLimitExceeded {
            limit: "json/max_string_bytes",
            ..
        })
    ));
    assert!(matches!(
        parse_bounded_json(br#"{"long-key":null}"#, exact),
        Err(WireError::JsonLimitExceeded {
            limit: "json/max_string_bytes",
            ..
        })
    ));
}

/// Verifies: FND-01-1.
#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn original_byte_identity_is_not_canonical_projection_identity() {
    let compact = br#"{"a":1,"b":false}"#;
    let spaced = br#"{ "b" : false, "a" : 1 }"#;
    let first = parse_bounded_json(compact, profile()).unwrap();
    let second = parse_bounded_json(spaced, profile()).unwrap();
    assert_ne!(
        Sha256Hex::from_bytes(compact),
        Sha256Hex::from_bytes(spaced)
    );
    assert_eq!(
        canonical_value_bytes(&first).unwrap(),
        canonical_value_bytes(&second).unwrap()
    );
    assert_eq!(canonical_value_bytes(&first).unwrap(), compact);
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn payload_size_uses_original_encoded_bytes_and_separate_header_budget() {
    let schema = Sha256Hex::from_bytes(b"schema");
    let mut value = fixture(&schema);
    value["payload"] = json!({});
    let bytes = serde_json::to_string(&value).unwrap();
    let mut policy = spec(&schema);
    policy.max_payload_bytes = 2;
    assert_eq!(
        decode_native_envelope(bytes.as_bytes(), profile(), policy)
            .unwrap()
            .payload,
        json!({})
    );
    let padded_payload = bytes.replacen("\"payload\":{}", "\"payload\":{ }", 1);
    assert!(matches!(
        decode_native_envelope(padded_payload.as_bytes(), profile(), policy),
        Err(WireError::JsonLimitExceeded {
            limit: "native_payload_bytes",
            maximum: 2,
            ..
        })
    ));

    let padded_header = format!("{}{bytes}", " ".repeat(critx_wire::MAX_NATIVE_HEADER_BYTES));
    let limits = JsonLimits {
        max_bytes: padded_header.len(),
        ..profile()
    };
    assert!(matches!(
        decode_native_envelope(padded_header.as_bytes(), limits, policy),
        Err(WireError::JsonLimitExceeded {
            limit: "native_header_bytes",
            ..
        })
    ));
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn numeric_values_and_literal_marker_objects_survive_feature_unification() {
    let value = parse_bounded_json(
        br#"{"ratio":1.25,"exponent":1e2,"negative_zero":-0,"integer":9007199254740993,"marker":{"$serde_json::private::Number":"1.25"}}"#,
        profile(),
    ).unwrap();
    assert_eq!(value["ratio"].as_f64(), Some(1.25));
    assert_eq!(value["exponent"].as_f64(), Some(100.0));
    assert!(value["negative_zero"].as_f64().unwrap().is_sign_negative());
    assert_eq!(value["integer"].as_u64(), Some(9_007_199_254_740_993));
    assert!(value["marker"].is_object());
    assert_eq!(value["marker"]["$serde_json::private::Number"], "1.25");
    let single = JsonLimits {
        max_nodes: 1,
        max_container_entries: 1,
        ..profile()
    };
    assert_eq!(
        parse_bounded_json(b"1.25", single).unwrap().as_f64(),
        Some(1.25)
    );
    assert!(parse_bounded_json(b"1e4000", profile()).is_err());
}

/// A serde-derived struct also deserializes from a sequence, member by
/// position. The fixture's array carries exactly the values of the object it
/// replaces, so only the object-only rule can refuse it.
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn header_array_is_refused(member: &'static str, replacement: Value) {
    let schema = Sha256Hex::from_bytes(b"schema");
    let complete = fixture(&schema);
    assert!(
        decode_native_envelope(
            &serde_json::to_vec(&complete).unwrap(),
            profile(),
            spec(&schema)
        )
        .is_ok(),
        "the object form is accepted"
    );
    let mut candidate = complete;
    candidate[member] = replacement;
    let error = decode_native_envelope(
        &serde_json::to_vec(&candidate).unwrap(),
        profile(),
        spec(&schema),
    )
    .unwrap_err();
    assert!(
        matches!(error, WireError::NativeField { field, reason }
            if field == member && reason == "expected a JSON object"),
        "{member}: {error}"
    );
}

#[test]
fn native_header_refuses_an_array_for_schema() {
    let schema = Sha256Hex::from_bytes(b"schema");
    header_array_is_refused("schema", json!(["test.fixture/1", schema]));
}

#[test]
fn native_header_refuses_an_array_for_producer() {
    header_array_is_refused("producer", json!(["fixture-producer", "0.2.0"]));
}

#[test]
fn raw_value_marker_cannot_lead_an_object_in_input_or_canonical_order() -> Result<(), WireError> {
    for original in [
        br#"{"$serde_json::private::RawValue":"[1,2]"}"#.as_slice(),
        br#"[{"\u0024serde_json::private::RawValue":"[1,2]","!":0}]"#,
        br#"[{"z":0,"\u0024serde_json::private::RawValue":"[1,2]"}]"#,
    ] {
        assert!(matches!(
            parse_bounded_json(original, profile()),
            Err(WireError::JsonParse { .. })
        ));
    }
    let constructed = json!([{"z":0,"$serde_json::private::RawValue":"[1,2]"}]);
    assert!(matches!(
        canonical_value_bytes(&constructed),
        Err(WireError::JsonSerialize { .. })
    ));

    let original = br#"{ "z":0, "\u0024serde_json::private::RawValue":"[1,2]", "!":1 }"#;
    let expected = br#"{"!":1,"$serde_json::private::RawValue":"[1,2]","z":0}"#;
    let value = parse_bounded_json(original, profile())?;
    assert_eq!(canonical_value_bytes(&value)?, expected);
    assert_eq!(parse_bounded_json(expected, profile())?, value);
    Ok(())
}

#[test]
fn rounded_large_number_has_stable_canonical_bytes() -> Result<(), WireError> {
    let limits = JsonLimits::default();
    let value = parse_bounded_json(include_bytes!("golden/rounded-number.json"), limits)?;
    let canonical = canonical_value_bytes(&value)?;
    assert_eq!(canonical, b"2.888888888888889e+53");
    assert_eq!(parse_bounded_json(&canonical, limits)?, value);
    let cases: &[(&[u8], &[u8])] = &[
        (b"-9223372036854775808", b"-9223372036854775808"),
        (b"18446744073709551615", b"18446744073709551615"),
        (b"18446744073709551616", b"1.8446744073709552e+19"),
        (b"1e2", b"100.0"),
        (b"-0", b"-0.0"),
    ];
    for &(input, expected) in cases {
        assert_eq!(
            canonical_value_bytes(&parse_bounded_json(input, limits)?)?,
            expected
        );
    }
    Ok(())
}
