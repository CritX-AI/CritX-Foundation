//! Measurement declarations, fixed-point samples and inventory projection.
use critx_protocol::{
    Code, Refusal,
    measurement::{
        MAX_CHANNELS, MAX_TARGET_MEASUREMENT_BYTES, MeasurementEnvironment, SampleStreamFormat,
        TARGET_MEASUREMENT_FORMAT, TARGET_MEASUREMENT_SCHEMA, TargetMeasurement,
        is_valid_decimal_scale, parse_scaled_i64,
    },
};
use critx_wire::{Limits, inventory_bytes, sha256_hex};
use serde_json::{Value, json};
use std::num::NonZeroU64;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
const GOLDEN: &[u8] = include_bytes!("golden/target-measurement.json");

fn schema() -> Result<jsonschema::Validator> {
    Ok(jsonschema::validator_for(&serde_json::from_slice(
        TARGET_MEASUREMENT_SCHEMA,
    )?)?)
}

fn rejected(campaign: &TargetMeasurement, code: Code, at: &str) -> Result {
    let refusal = Refusal::new(code, None, at);
    assert_eq!(campaign.validate(), Err(refusal.clone()));
    assert_eq!(campaign.encode(), Err(refusal.clone()));
    assert_eq!(campaign.all_bindings(), Err(refusal.clone()));
    assert_eq!(
        TargetMeasurement::decode(&serde_json::to_vec(campaign)?),
        Err(refusal)
    );
    Ok(())
}

/// Verifies: FND-08-01.
#[test]
fn campaign_round_trips_and_projects_its_inventory() -> Result {
    let mut campaign = TargetMeasurement::decode(GOLDEN)?;
    assert_eq!(campaign.encode()?, GOLDEN);
    assert!(schema()?.is_valid(&serde_json::from_slice(GOLDEN)?));
    assert!(critx_protocol::formats().any(|f| f.id == TARGET_MEASUREMENT_FORMAT));
    let bindings = campaign.all_bindings()?;
    assert_eq!(bindings.len(), 3);
    let bytes = inventory_bytes(
        &bindings.into_values().collect::<Vec<_>>(),
        &Limits::default(),
    )?;
    assert_eq!(campaign.inventory.byte_len, bytes.len() as u64);
    assert_eq!(campaign.inventory.sha256, sha256_hex(&bytes));
    campaign.required_environment = None;
    campaign.samples.stream_format = SampleStreamFormat::Jsonl;
    assert!(campaign.environment_satisfied());
    let channel = campaign.channels.first_mut().ok_or("missing budget")?;
    channel.min_value = None;
    channel.requirement_ids.clear();
    let encoded = campaign.encode()?;
    let value: Value = serde_json::from_slice(&encoded)?;
    for path in [
        "/required_environment",
        "/channels/0/min_value",
        "/channels/0/requirement_ids",
    ] {
        assert!(value.pointer(path).is_none());
    }
    assert!(schema()?.is_valid(&value));
    assert_eq!(TargetMeasurement::decode(&encoded)?, campaign);
    Ok(())
}

/// Verifies: FND-08-01.
#[test]
fn bounded_objects_require_false_authority() -> Result {
    let mut padded = GOLDEN.to_vec();
    padded.resize(MAX_TARGET_MEASUREMENT_BYTES, b' ');
    TargetMeasurement::decode(&padded)?;
    padded.push(b' ');
    assert_eq!(
        TargetMeasurement::decode(&padded),
        Err(Refusal::new(
            Code::Limit,
            None,
            "/limits/measurement/max_bytes"
        ))
    );
    let mut limits = Limits::default();
    limits.json.max_bytes = GOLDEN.len() - 1;
    assert_eq!(
        TargetMeasurement::decode_with_limits(GOLDEN, &limits),
        Err(Refusal::new(Code::Limit, None, "/limits/json/max_bytes"))
    );
    let duplicate = std::str::from_utf8(GOLDEN)?.replacen('{', r#"{"\u0069d":"extra","#, 1);
    assert!(TargetMeasurement::decode(duplicate.as_bytes()).is_err());
    let validator = schema()?;
    for flag in ["target_qualified", "certified", "authorized"] {
        let mut campaign = TargetMeasurement::decode(GOLDEN)?;
        let a = &mut campaign.authority;
        match flag {
            "target_qualified" => a.target_qualified = true,
            "certified" => a.certified = true,
            _ => a.authorized = true,
        }
        rejected(&campaign, Code::InvalidRelationship, "/authority")?;
        let mut value = serde_json::to_value(campaign)?;
        assert!(!validator.is_valid(&value));
        value
            .get_mut("authority")
            .and_then(Value::as_object_mut)
            .ok_or("missing authority")?
            .remove(flag);
        assert!(TargetMeasurement::decode(&serde_json::to_vec(&value)?).is_err());
        assert!(!validator.is_valid(&value));
    }
    for (path, wrong) in [
        ("/environment", json!({"hil_bench":null})),
        ("/required_environment", Value::Null),
        ("/inventory/format", json!("critx.plan/1")),
        ("/authority", json!([false, false, false])),
        ("/provenance/target_id", json!("a/b")),
        ("/samples/stream_format", json!("csv")),
        ("/channels/0/min_value", Value::Null),
        ("/channels/0/min_samples", json!(0)),
        ("/channels/0/scale", json!(20)),
    ] {
        let mut value: Value = serde_json::from_slice(GOLDEN)?;
        *value.pointer_mut(path).ok_or("missing field")? = wrong;
        assert!(!validator.is_valid(&value), "{path}");
        assert!(
            TargetMeasurement::decode(&serde_json::to_vec(&value)?).is_err(),
            "{path}"
        );
    }
    Ok(())
}

/// Verifies: FND-08-01.
#[test]
fn originals_must_agree_and_exclude_the_inventory() -> Result {
    let mut campaign = TargetMeasurement::decode(GOLDEN)?;
    campaign.samples.source = campaign.provenance.stimulus.clone();
    assert_eq!(campaign.all_bindings()?.len(), 2);
    campaign.samples.source.byte_len += 1;
    rejected(&campaign, Code::InvalidRelationship, "/samples/source")?;
    campaign.samples.source.byte_len -= 1;
    campaign.samples.source.sha256 = sha256_hex(b"changed");
    rejected(&campaign, Code::InvalidRelationship, "/samples/source")?;
    campaign.samples.source.key = campaign.inventory.key.clone();
    rejected(&campaign, Code::InvalidRelationship, "/samples/source")
}

/// Verifies: FND-08-02.
#[test]
fn channels_keep_distinct_roles_and_ordered_bounds() -> Result {
    let mut campaign = TargetMeasurement::decode(GOLDEN)?;
    campaign
        .samples
        .timestamp_column
        .clone_from(&campaign.samples.sequence_column);
    rejected(
        &campaign,
        Code::InvalidRelationship,
        "/samples/timestamp_column",
    )?;
    let mut campaign = TargetMeasurement::decode(GOLDEN)?;
    let template = campaign.channels.first().ok_or("missing channel")?.clone();
    for column in ["seq", "timestamp_us"] {
        campaign.channels = vec![template.clone()];
        campaign
            .channels
            .first_mut()
            .ok_or("missing channel")?
            .column = column.into();
        rejected(&campaign, Code::InvalidRelationship, "/channels/0/column")?;
    }
    let mut channel = template.clone();
    channel.min_value = Some(1251);
    campaign.channels = vec![channel.clone()];
    rejected(
        &campaign,
        Code::InvalidRelationship,
        "/channels/0/max_value",
    )?;
    channel.max_value = None;
    campaign.channels = vec![channel.clone()];
    campaign.validate()?;
    channel.min_value = None;
    campaign.channels = vec![channel];
    rejected(&campaign, Code::MalformedInput, "/channels/0")?;
    campaign.channels = vec![template.clone(), template];
    rejected(&campaign, Code::InvalidRelationship, "/channels/1/id")?;
    campaign.channels.clear();
    rejected(&campaign, Code::MalformedInput, "/channels")
}

/// Verifies: FND-08-02.
#[test]
fn channel_and_requirement_limits_are_inclusive() -> Result {
    let mut campaign = TargetMeasurement::decode(GOLDEN)?;
    let mut channel = campaign.channels.pop().ok_or("missing channel")?;
    channel.unit = "µ".repeat(32);
    channel.requirement_ids = (0..256).map(|i| format!("R{i}")).collect();
    campaign.channels.push(channel.clone());
    TargetMeasurement::decode(&campaign.encode()?)?;
    channel.requirement_ids.push("R256".into());
    campaign.channels = vec![channel.clone()];
    assert_eq!(
        campaign.validate().err().ok_or("accepted 257 IDs")?.code,
        Code::Limit
    );
    channel.requirement_ids = vec!["R".into(), "R".into()];
    campaign.channels = vec![channel.clone()];
    rejected(
        &campaign,
        Code::InvalidRelationship,
        "/channels/0/requirement_ids/1",
    )?;
    channel.requirement_ids.clear();
    channel.unit.push('s');
    campaign.channels = vec![channel.clone()];
    rejected(&campaign, Code::MalformedInput, "/channels/0/unit")?;
    channel.unit = "us".into();
    campaign.channels = (0..MAX_CHANNELS)
        .map(|i| {
            let mut item = channel.clone();
            item.id = format!("C{i}");
            item
        })
        .collect();
    TargetMeasurement::decode(&campaign.encode()?)?;
    campaign.channels.push(channel);
    assert_eq!(
        campaign
            .validate()
            .err()
            .ok_or("accepted 129 channels")?
            .code,
        Code::Limit
    );
    Ok(())
}

/// Verifies: FND-08-03.
#[test]
fn exact_samples_include_both_signed_endpoints() -> Result {
    for exponent in 0..=9 {
        let scale = NonZeroU64::new(10_u64.pow(exponent)).ok_or("zero scale")?;
        assert!(is_valid_decimal_scale(scale.get()));
        assert_eq!(
            parse_scaled_i64("+01", scale),
            i64::try_from(scale.get()).ok()
        );
        assert_eq!(parse_scaled_i64("-0", scale), Some(0));
    }
    assert!(!is_valid_decimal_scale(0));
    for n in [2, 20, 1_000_000_001, 10_000_000_000, u64::MAX] {
        assert!(!is_valid_decimal_scale(n));
        assert_eq!(
            parse_scaled_i64("1", NonZeroU64::new(n).ok_or("zero")?),
            None
        );
    }
    let hundred = NonZeroU64::new(100).ok_or("zero")?;
    for (raw, expected) in [
        ("+3.1", 310),
        ("-3.01", -301),
        ("0.00", 0),
        ("001", 100),
        ("-92233720368547758.08", i64::MIN),
        ("92233720368547758.07", i64::MAX),
    ] {
        assert_eq!(parse_scaled_i64(raw, hundred), Some(expected), "{raw}");
    }
    for raw in [
        "",
        "+",
        "-",
        "-+2",
        "1.",
        ".1",
        "3.000",
        "1.2.3",
        "1e2",
        "1E2",
        "NaN",
        "inf",
        " 1",
        "1 ",
        "١",
        "0x1",
        "92233720368547758.08",
        "-92233720368547758.09",
    ] {
        assert_eq!(parse_scaled_i64(raw, hundred), None, "{raw}");
    }
    assert_eq!(parse_scaled_i64("1.0", NonZeroU64::MIN), None);
    Ok(())
}

/// Verifies: FND-08-03.
#[test]
fn a_weaker_environment_remains_visible() -> Result {
    use MeasurementEnvironment::{EmbeddedTarget, HilBench, SilSimulation};
    let mut campaign = TargetMeasurement::decode(GOLDEN)?;
    for (actual, expected) in [
        (SilSimulation, [true, false, false]),
        (HilBench, [true, true, false]),
        (EmbeddedTarget, [true, true, true]),
    ] {
        campaign.environment = actual;
        for (required, admitted) in [SilSimulation, HilBench, EmbeddedTarget]
            .into_iter()
            .zip(expected)
        {
            campaign.required_environment = Some(required);
            assert_eq!(
                TargetMeasurement::decode(&campaign.encode()?)?.environment_satisfied(),
                admitted
            );
        }
    }
    Ok(())
}
