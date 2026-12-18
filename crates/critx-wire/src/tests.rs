use serde_json::{Value, json};

use crate::{
    Digest, WireError, canonical_json_bytes, parse_unique_json, validate_bounded_text,
    validate_bounded_utf8, validate_identifier,
};

#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn digest_roundtrips_through_text_and_serde() {
    let digest = Digest::from_bytes(b"wire");
    let encoded = serde_json::to_string(&digest).unwrap();
    let decoded: Digest = serde_json::from_str(&encoded).unwrap();
    assert_eq!(decoded, digest);
    assert_eq!(digest.as_str().len(), 71);
    assert!(digest.as_str().starts_with("sha256:"));
}

#[test]
fn digest_rejects_noncanonical_forms() {
    for value in [
        "",
        "sha256:",
        "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "sha256:000000000000000000000000000000000000000000000000000000000000000g",
        "sha512:0000000000000000000000000000000000000000000000000000000000000000",
    ] {
        assert!(matches!(
            Digest::parse(value),
            Err(WireError::InvalidDigest { .. })
        ));
    }
}

#[test]
fn digest_rejects_an_oversized_read_count() {
    use std::io::{self, Read};

    struct OverreportingReader;
    impl Read for OverreportingReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            Ok(buf.len() + 1)
        }
    }

    assert!(
        Digest::from_reader(OverreportingReader)
            .is_err_and(|error| error.kind() == io::ErrorKind::InvalidData)
    );
}

#[test]
fn format_utc_millis_accepts_only_epoch_through_year_9999() {
    use crate::format_utc_millis;

    assert_eq!(
        format_utc_millis(0).as_deref(),
        Some("1970-01-01T00:00:00.000Z")
    );
    assert_eq!(
        format_utc_millis(253_402_300_799_999).as_deref(),
        Some("9999-12-31T23:59:59.999Z")
    );
    for millis in [
        -1,
        253_402_300_800_000,
        i128::from(i64::MAX) * 86_400_000,
        ((1_i128 << 64) + 20_000) * 86_400_000,
        i128::MIN,
        i128::MAX,
    ] {
        assert_eq!(format_utc_millis(millis), None, "{millis}");
    }
}

#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn canonical_bytes_ignore_object_insertion_order() {
    let mut first = serde_json::Map::new();
    first.insert("z".to_owned(), json!({"b": 2, "a": 1}));
    first.insert("a".to_owned(), json!([3, 2, 1]));
    let mut second = serde_json::Map::new();
    second.insert("a".to_owned(), json!([3, 2, 1]));
    second.insert("z".to_owned(), json!({"a": 1, "b": 2}));
    assert_eq!(
        canonical_json_bytes(&Value::Object(first)).unwrap(),
        canonical_json_bytes(&Value::Object(second)).unwrap()
    );
}

#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn duplicate_json_keys_are_rejected_at_each_depth() {
    let error = parse_unique_json(br#"{"outer":{"key":1,"key":2}}"#).unwrap_err();
    assert!(matches!(error, WireError::DuplicateJsonKey { key, .. } if key == "key"));
    let native = br#"{"payload":[{"01":{"key":1,"key":2}}]}"#;
    let error = crate::decode_native_record_envelope(
        native,
        crate::JsonLimits::default(),
        crate::NativeRecordSpec {
            kind: "example",
            schema_id: "test/1",
            schema_sha256: &crate::Sha256Hex::from_bytes(b"schema"),
            release: crate::ReleaseBinding::Independent,
            supported_capabilities: &[],
            max_payload_bytes: 1024,
        },
        |_, name| name == "payload",
    )
    .unwrap_err();
    assert_eq!(crate::Refusal::from(error).pointer, "/payload/0");
}

#[test]
fn bounded_and_control_validation_rejects_bad_text() {
    assert!(validate_bounded_text("ok", 2, "field").is_ok());
    assert!(matches!(
        validate_bounded_text("too long", 3, "field"),
        Err(WireError::TextTooLong { .. })
    ));
    assert!(matches!(
        validate_bounded_text("bad\0text", 32, "field"),
        Err(WireError::ControlCharacter { .. })
    ));
    assert!(matches!(
        validate_bounded_utf8(&[0xff], 32, "field"),
        Err(WireError::InvalidUtf8 { .. })
    ));
    assert!(validate_identifier("workflow-agent", "id").is_ok());
    assert!(validate_identifier("native:collector", "id").is_err());
}
