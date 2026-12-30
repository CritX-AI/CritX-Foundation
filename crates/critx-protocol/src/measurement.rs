//! Target measurement declarations and exact sample conversion. Implements: FND-08.
//!
//! The examiner separately checks the original stream, sample population and
//! budgets. A declaration can describe an environment below the required level.

use crate::{
    P, Refusal,
    codec::check_size,
    evidence::{self, Bindings, closed_object, conflict, identifier, malformed, nested, present},
};
use critx_wire::{Bytes, Limits, RecordRef};
use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
};

pub const TARGET_MEASUREMENT_FORMAT: &str = "critx.target-measurement/1";
pub const TARGET_MEASUREMENT_SCHEMA: &[u8] =
    include_bytes!("../schemas/target-measurement.schema.json");
pub const MAX_TARGET_MEASUREMENT_BYTES: usize = 1024 * 1024;
pub const MAX_CHANNELS: usize = 128;
const BYTE_LIMIT: &str = "/limits/measurement/max_bytes";

use crate::formal::{self, OutcomeClass};
pub use crate::formal::{MeasurementEnvironment, is_valid_decimal_scale};

crate::evidence::string_enum! {
    "snake_case",
    pub enum SampleStreamFormat {
        TelemetryCsv,
        Jsonl,
    }
}

closed_object! {
    plain #[derive(Eq)]
    pub struct MeasurementProvenance {
        pub target_id: String,
        pub artifact: Bytes,
        pub stimulus: Bytes,
        pub clock_domain: String,
    }
}

closed_object! {
    plain #[derive(Eq)]
    pub struct SampleStreamBinding {
        pub source: Bytes,
        pub stream_format: SampleStreamFormat,
        pub sequence_column: String,
        pub timestamp_column: String,
    }
}

closed_object! {
    plain
    /// Inclusive bounds in units of 1/scale. At least one bound must be present.
    #[derive(Eq)]
    pub struct ChannelBudget {
        pub id: String,
        pub column: String,
        pub unit: String,
        pub scale: NonZeroU64,
        pub min_samples: NonZeroU64,
        #[serde(
            default,
            deserialize_with = "present",
            skip_serializing_if = "Option::is_none"
        )]
        pub min_value: Option<i64>,
        #[serde(
            default,
            deserialize_with = "present",
            skip_serializing_if = "Option::is_none"
        )]
        pub max_value: Option<i64>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub requirement_ids: Vec<String>,
    }
}

closed_object! {
    #[derive(Eq)]
    /// All three fields must be present and false.
    ///
    /// ```compile_fail
    /// fn bypass<'de, T: serde::Deserialize<'de>>() {}
    /// bypass::<critx_protocol::measurement::MeasurementAuthorityBoundary>();
    /// ```
    pub struct MeasurementAuthorityBoundary {
        pub target_qualified: bool,
        pub certified: bool,
        pub authorized: bool,
    }
}

closed_object! {
    #[derive(Eq)]
    /// Use [`Self::decode`] to check the bounded declaration and its relationships.
    ///
    /// ```compile_fail
    /// fn bypass<'de, T: serde::Deserialize<'de>>() {}
    /// bypass::<critx_protocol::measurement::TargetMeasurement>();
    /// ```
    pub struct TargetMeasurement {
        pub format: String,
        pub id: String,
        pub revision: NonZeroU64,
        pub environment: MeasurementEnvironment,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub required_environment: Option<MeasurementEnvironment>,
        pub inventory: RecordRef,
        pub provenance: MeasurementProvenance,
        pub samples: SampleStreamBinding,
        pub channels: Vec<ChannelBudget>,
        #[serde(deserialize_with = "nested")]
        pub authority: MeasurementAuthorityBoundary,
    }
}

impl TargetMeasurement {
    /// Read one declaration using the default Wire limits.
    ///
    /// # Errors
    /// The input exceeds a budget or violates the measurement contract.
    pub fn decode(bytes: &[u8]) -> P<Self> {
        Self::decode_with_limits(bytes, &Limits::default())
    }

    /// # Errors
    /// The input exceeds 1 MiB or a caller limit, or violates the measurement contract.
    pub fn decode_with_limits(bytes: &[u8], limits: &Limits) -> P<Self> {
        let record: Self = evidence::read(
            bytes,
            limits,
            MAX_TARGET_MEASUREMENT_BYTES,
            BYTE_LIMIT,
            TARGET_MEASUREMENT_FORMAT,
            |_, name| evidence::field(name),
        )?;
        record.validate()?;
        Ok(record)
    }

    /// # Errors
    /// A declaration violates a field, size or binding constraint.
    pub fn validate(&self) -> P<()> {
        self.checked_bindings().map(|_| ())
    }

    /// # Errors
    /// The declaration is invalid or cannot be encoded as canonical JSON.
    pub fn encode(&self) -> P<Vec<u8>> {
        self.validate()?;
        Ok(critx_wire::canonical_json_bytes(self)?)
    }

    /// Validate and collect the originals for the examiner's inventory comparison.
    ///
    /// # Errors
    /// Invalid declarations include conflicting originals and inventory self-references.
    pub fn all_bindings(&self) -> P<BTreeMap<String, Bytes>> {
        self.checked_bindings().map(Bindings::by_key)
    }

    fn checked_bindings(&self) -> P<Bindings<'_>> {
        evidence::header(
            &self.format,
            TARGET_MEASUREMENT_FORMAT,
            &self.id,
            &self.inventory,
        )?;
        let flags = &self.authority;
        evidence::authority(
            "/authority",
            [flags.target_qualified, flags.certified, flags.authorized],
        )?;
        let p = &self.provenance;
        identifier(&p.target_id, "/provenance/target_id")?;
        identifier(&p.clock_domain, "/provenance/clock_domain")?;
        let s = &self.samples;
        identifier(&s.sequence_column, "/samples/sequence_column")?;
        identifier(&s.timestamp_column, "/samples/timestamp_column")?;
        if s.sequence_column == s.timestamp_column {
            return Err(conflict("/samples/timestamp_column"));
        }
        if self.channels.is_empty() {
            return Err(malformed("/channels"));
        }
        if self.channels.len() > MAX_CHANNELS {
            return Err(Refusal::limit(
                "measurement/max_channels",
                None,
                "/channels",
            ));
        }
        let mut ids = BTreeSet::new();
        for (i, channel) in self.channels.iter().enumerate() {
            let at = format!("/channels/{i}");
            channel.check(&at, s)?;
            if !ids.insert(&channel.id) {
                return Err(conflict(format!("{at}/id")));
            }
        }
        check_size(self, MAX_TARGET_MEASUREMENT_BYTES, BYTE_LIMIT)?;
        evidence::bindings(
            &self.inventory,
            [
                ("/provenance/artifact", &p.artifact),
                ("/provenance/stimulus", &p.stimulus),
                ("/samples/source", &s.source),
            ],
        )
    }

    #[must_use]
    pub const fn environment_satisfied(&self) -> bool {
        self.environment.meets(self.required_environment)
    }
}

impl ChannelBudget {
    /// Check one scaled sample. The caller checks the population separately.
    #[must_use]
    pub fn sample_outcome(
        &self,
        scaled: i64,
        observed: MeasurementEnvironment,
        required: Option<MeasurementEnvironment>,
    ) -> OutcomeClass {
        formal::channel_outcome(scaled, self.min_value, self.max_value, observed, required)
    }

    fn check(&self, at: &str, samples: &SampleStreamBinding) -> P<()> {
        identifier(&self.id, &format!("{at}/id"))?;
        identifier(&self.column, &format!("{at}/column"))?;
        if self.column == samples.sequence_column || self.column == samples.timestamp_column {
            return Err(conflict(format!("{at}/column")));
        }
        evidence::text(&self.unit, 64, &format!("{at}/unit"))?;
        if !is_valid_decimal_scale(self.scale.get()) {
            return Err(malformed(format!("{at}/scale")));
        }
        match (self.min_value, self.max_value) {
            (None, None) => return Err(malformed(at)),
            (Some(min), Some(max)) if min > max => return Err(conflict(format!("{at}/max_value"))),
            _ => (),
        }
        evidence::requirements(&self.requirement_ids, &format!("{at}/requirement_ids"))
    }
}

/// Convert `[+-]?[0-9]+(\.[0-9]+)?` exactly. Trim surrounding whitespace at the
/// call site if the stream permits it. Excess precision and overflow return `None`.
#[must_use]
pub fn parse_scaled_i64(raw: &str, scale: NonZeroU64) -> Option<i64> {
    if !is_valid_decimal_scale(scale.get()) {
        return None;
    }
    let precision = scale.ilog10() as usize;
    let (whole, fraction) = match raw.split_once('.') {
        Some((_, "")) => return None,
        Some(parts) => parts,
        None => (raw, ""),
    };
    if fraction.len() > precision || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let base = formal::scale_integer(whole.parse().ok()?, scale.get())?;
    if fraction.is_empty() {
        return Some(base);
    }
    // The sign includes negative zero. A valid scale leaves at most nine digits.
    let digits = fraction.parse::<i64>().ok()?;
    let padding = scale
        .ilog10()
        .checked_sub(u32::try_from(fraction.len()).ok()?)?;
    let tail = formal::scale_integer(digits, 10_u64.checked_pow(padding)?)?;
    if raw.starts_with('-') {
        base.checked_sub(tail)
    } else {
        base.checked_add(tail)
    }
}

#[test]
fn packaged_campaign_uses_scaled_bounds() -> Result<(), Box<dyn std::error::Error>> {
    let schema: serde_json::Value = serde_json::from_slice(TARGET_MEASUREMENT_SCHEMA)?;
    let bytes = include_bytes!("../tests/golden/target-measurement.json");
    let campaign = TargetMeasurement::decode(bytes)?;
    assert_eq!(
        schema.get("$id").and_then(serde_json::Value::as_str),
        Some(campaign.format.as_str())
    );
    assert_eq!(campaign.encode()?, bytes);
    assert!(campaign.environment_satisfied());
    let channel = campaign.channels.first().ok_or("missing channel")?;
    let sample = parse_scaled_i64("12.5", channel.scale).ok_or("invalid sample")?;
    assert_eq!(Some(sample), channel.max_value);
    assert_eq!(
        channel.sample_outcome(sample, campaign.environment, campaign.required_environment),
        OutcomeClass::Pass
    );
    Ok(())
}
