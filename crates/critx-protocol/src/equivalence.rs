//! Instrumentation declarations and paired trace comparison. Implements: FND-09.
//!
//! Match the stimulus population and both traces to the selected originals before
//! comparing observations. Evaluate timing separately from functional behavior.

pub use crate::MeasurementEnvironment;
use crate::{
    Code, OutcomeClass, P, Refusal,
    codec::{check_size, record_shape_error},
    evidence::{self, Bindings, closed_object, conflict, identifier, malformed, nested, present},
};
use critx_wire::{Bytes, JsonLimits, Limits, RecordRef};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
};

pub const INSTRUMENTATION_EQUIVALENCE_FORMAT: &str = "critx.instrumentation-equivalence/1";
pub const INSTRUMENTATION_EQUIVALENCE_SCHEMA: &[u8] =
    include_bytes!("../schemas/instrumentation-equivalence.schema.json");
pub const MAX_INSTRUMENTATION_EQUIVALENCE_BYTES: usize = 1024 * 1024;
pub const MAX_STIMULI: usize = 4096;
const MAX_JSONL_BYTES: usize = 4 * 1024 * 1024;
const BYTE_LIMIT: &str = "/limits/equivalence/max_bytes";

crate::evidence::string_enum! {
    "snake_case",
    pub enum InstrumentationKind {
        Coverage,
        Tracing,
        Sanitizer,
        AssertionProbes,
        Profiling,
    }
}

crate::evidence::string_enum! {
    "snake_case",
    pub enum ProbeSinkKind {
        RingBuffer,
        SeparateUart,
        HostFile,
        DisabledInRelease,
    }
}

closed_object! {
    #[derive(Eq)]
    /// Probes must declare neither shared mutable control state nor allocation
    /// in the control loop. The examiner checks the implementation separately.
    ///
    /// ```compile_fail
    /// fn bypass<'de, T: serde::Deserialize<'de>>() {}
    /// bypass::<critx_protocol::equivalence::ProbeIsolationDeclaration>();
    /// ```
    pub struct ProbeIsolationDeclaration {
        pub shared_mutable_control_state: bool,
        pub allocates_in_control_loop: bool,
        pub probe_sink: ProbeSinkKind,
    }
}

closed_object! {
    plain #[derive(Eq)]
    pub struct TimingEquivalenceBudget {
        pub deadline_us: NonZeroU64,
        pub max_overhead_us: u64,
        pub require_instrumented_within_deadline: bool,
    }
}

closed_object! {
    #[derive(Eq)]
    /// All three fields must be present and false.
    ///
    /// ```compile_fail
    /// fn bypass<'de, T: serde::Deserialize<'de>>() {}
    /// bypass::<critx_protocol::equivalence::EquivalenceAuthorityBoundary>();
    /// ```
    pub struct EquivalenceAuthorityBoundary {
        pub target_wcet_established: bool,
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
    /// bypass::<critx_protocol::equivalence::InstrumentationEquivalence>();
    /// ```
    pub struct InstrumentationEquivalence {
        pub format: String,
        pub id: String,
        pub revision: NonZeroU64,
        pub instrumentation_kind: InstrumentationKind,
        pub environment: MeasurementEnvironment,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub required_environment: Option<MeasurementEnvironment>,
        pub inventory: RecordRef,
        pub uninstrumented_artifact: Bytes,
        pub instrumented_artifact: Bytes,
        pub stimulus_corpus: Bytes,
        pub uninstrumented_trace: Bytes,
        pub instrumented_trace: Bytes,
        #[serde(deserialize_with = "nested")]
        pub isolation: ProbeIsolationDeclaration,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub timing_budget: Option<TimingEquivalenceBudget>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub requirement_ids: Vec<String>,
        #[serde(deserialize_with = "nested")]
        pub authority: EquivalenceAuthorityBoundary,
    }
}

impl InstrumentationEquivalence {
    /// Read one declaration using the default Wire limits.
    ///
    /// # Errors
    /// The input exceeds a budget or violates the equivalence contract.
    pub fn decode(bytes: &[u8]) -> P<Self> {
        Self::decode_with_limits(bytes, &Limits::default())
    }

    /// # Errors
    /// The input exceeds 1 MiB or a caller limit, or violates the equivalence contract.
    pub fn decode_with_limits(bytes: &[u8], limits: &Limits) -> P<Self> {
        let record: Self = evidence::read(
            bytes,
            limits,
            MAX_INSTRUMENTATION_EQUIVALENCE_BYTES,
            BYTE_LIMIT,
            INSTRUMENTATION_EQUIVALENCE_FORMAT,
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

    /// Validate and collect both builds, the stimulus corpus and both traces.
    ///
    /// # Errors
    /// Invalid declarations include conflicting originals and inventory self-references.
    pub fn all_bindings(&self) -> P<BTreeMap<String, Bytes>> {
        self.checked_bindings().map(Bindings::by_key)
    }

    fn checked_bindings(&self) -> P<Bindings<'_>> {
        evidence::header(
            &self.format,
            INSTRUMENTATION_EQUIVALENCE_FORMAT,
            &self.id,
            &self.inventory,
        )?;
        let flags = &self.authority;
        evidence::authority(
            "/authority",
            [
                flags.target_wcet_established,
                flags.certified,
                flags.authorized,
            ],
        )?;
        if self.isolation.shared_mutable_control_state {
            return Err(conflict("/isolation/shared_mutable_control_state"));
        }
        if self.isolation.allocates_in_control_loop {
            return Err(conflict("/isolation/allocates_in_control_loop"));
        }
        if self.uninstrumented_artifact.key == self.instrumented_artifact.key {
            return Err(conflict("/instrumented_artifact/key"));
        }
        if self.uninstrumented_artifact.sha256 == self.instrumented_artifact.sha256 {
            return Err(conflict("/instrumented_artifact/sha256"));
        }
        if self.uninstrumented_trace.key == self.instrumented_trace.key {
            return Err(conflict("/instrumented_trace/key"));
        }
        evidence::requirements(&self.requirement_ids, "/requirement_ids")?;
        check_size(self, MAX_INSTRUMENTATION_EQUIVALENCE_BYTES, BYTE_LIMIT)?;
        evidence::bindings(
            &self.inventory,
            [
                ("/uninstrumented_artifact", &self.uninstrumented_artifact),
                ("/instrumented_artifact", &self.instrumented_artifact),
                ("/stimulus_corpus", &self.stimulus_corpus),
                ("/uninstrumented_trace", &self.uninstrumented_trace),
                ("/instrumented_trace", &self.instrumented_trace),
            ],
        )
    }

    /// Compare a pair of rows for a validated declaration. Equal build digests
    /// refuse comparison. Match the complete stimulus population separately.
    #[must_use]
    pub fn compare_rows(
        &self,
        base: &EquivalenceTraceRow,
        instrumented: &EquivalenceTraceRow,
    ) -> Option<OutcomeClass> {
        crate::formal::equivalence_outcome(
            self.uninstrumented_artifact.sha256 == self.instrumented_artifact.sha256,
            base.functionally_equivalent(instrumented),
            base.elapsed_us,
            instrumented.elapsed_us,
            self.timing_budget.as_ref(),
            self.environment,
            self.required_environment,
        )
    }

    #[must_use]
    pub const fn environment_satisfied(&self) -> bool {
        self.environment.meets(self.required_environment)
    }
}

closed_object! {
    plain
    /// One recorded observation. Use [`decode_trace_jsonl`] for untrusted streams.
    #[derive(Eq)]
    pub struct EquivalenceTraceRow {
        pub stimulus_id: String,
        pub decision: String,
        #[serde(default)]
        pub outputs: BTreeMap<String, i64>,
        pub final_state: String,
        pub fault_latched: bool,
        pub exit_code: i32,
        #[serde(
            default,
            deserialize_with = "present",
            skip_serializing_if = "Option::is_none"
        )]
        pub elapsed_us: Option<u64>,
        #[serde(
            default,
            deserialize_with = "present",
            skip_serializing_if = "Option::is_none"
        )]
        pub probe_events: Option<u64>,
    }
}

impl EquivalenceTraceRow {
    /// Compare behavior for one stimulus. Duration and probe counts can differ.
    #[must_use]
    pub fn functionally_equivalent(&self, other: &Self) -> bool {
        self.stimulus_id == other.stimulus_id
            && self.decision == other.decision
            && self.outputs == other.outputs
            && self.final_state == other.final_state
            && self.fault_latched == other.fault_latched
            && self.exit_code == other.exit_code
    }
}

fn row_field(name: &str) -> bool {
    matches!(
        name,
        "stimulus_id"
            | "decision"
            | "outputs"
            | "final_state"
            | "fault_latched"
            | "exit_code"
            | "elapsed_us"
            | "probe_events"
    )
}

fn trace_row(value: Value) -> P<EquivalenceTraceRow> {
    let row: EquivalenceTraceRow = serde_path_to_error::deserialize(value)
        .map_err(|error| record_shape_error(&error, row_field))?;
    identifier(&row.final_state, "/final_state")?;
    evidence::text(&row.decision, 256, "/decision")?;
    if row.outputs.len() > 64 {
        return Err(Refusal::limit("equivalence/max_outputs", None, "/outputs"));
    }
    Ok(row)
}

// Report physical line offsets even when the corpus has blank lines. Keep
// limit names distinct from the node that exhausted the budget.
fn on_line(mut r: Refusal, index: usize) -> Refusal {
    if let Some(position) = &mut r.position {
        position.line = index + 1;
    }
    if r.code == Code::Limit {
        r.node_pointer = Some(format!(
            "/lines/{index}{}",
            r.node_pointer.as_deref().unwrap_or_default()
        ));
    } else {
        r.pointer = format!("/lines/{index}{}", r.pointer);
    }
    r
}

fn read_lines<T>(
    bytes: &[u8],
    allow_blank: bool,
    read: fn(Value) -> P<T>,
    id: fn(&T) -> &str,
) -> P<Vec<T>> {
    if bytes.len() > MAX_JSONL_BYTES {
        return Err(Refusal::new(
            Code::Limit,
            None,
            "/limits/equivalence/max_jsonl_bytes",
        ));
    }
    let mut rows = Vec::new();
    let mut seen = BTreeSet::new();
    let input = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    for (i, line) in input.split(|&b| b == b'\n').enumerate() {
        if allow_blank && line.iter().all(|b| matches!(b, b' ' | b'\t' | b'\r')) {
            continue;
        }
        if rows.len() == MAX_STIMULI {
            return Err(Refusal::limit(
                "equivalence/max_stimuli",
                None,
                format!("/lines/{i}"),
            ));
        }
        let value =
            critx_wire::parse_record_json(line, JsonLimits::default(), |_, name| row_field(name))
                .map_err(|err| on_line(err.into(), i))?;
        let row = read(value).map_err(|r| on_line(r, i))?;
        let stimulus = id(&row);
        identifier(stimulus, "/stimulus_id").map_err(|r| on_line(r, i))?;
        if !seen.insert(stimulus.to_owned()) {
            return Err(conflict(format!("/lines/{i}/stimulus_id")));
        }
        rows.push(row);
    }
    if rows.is_empty() {
        return Err(malformed("/lines"));
    }
    Ok(rows)
}

/// Extract stimulus IDs in source order. Each object may carry scenario data.
/// Blank corpus lines are ignored.
///
/// # Errors
/// The corpus exceeds 4 MiB, contains fewer than 1 or more than 4096 objects,
/// or has invalid or duplicate IDs.
pub fn decode_stimulus_jsonl(bytes: &[u8]) -> P<Vec<String>> {
    read_lines(
        bytes,
        true,
        |value| {
            value
                .get("stimulus_id")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| malformed("/stimulus_id"))
        },
        String::as_str,
    )
}

/// Read closed trace objects in source order, one per line.
///
/// # Errors
/// The trace exceeds 4 MiB, contains fewer than 1 or more than 4096 rows,
/// repeats an ID or contains an invalid row.
pub fn decode_trace_jsonl(bytes: &[u8]) -> P<Vec<EquivalenceTraceRow>> {
    read_lines(bytes, false, trace_row, |row| &row.stimulus_id)
}

#[test]
fn packaged_equivalence_and_trace() -> Result<(), Box<dyn std::error::Error>> {
    let schema: Value = serde_json::from_slice(INSTRUMENTATION_EQUIVALENCE_SCHEMA)?;
    let bytes = include_bytes!("../tests/golden/instrumentation-equivalence.json");
    let pair = InstrumentationEquivalence::decode(bytes)?;
    assert_eq!(
        schema.get("$id").and_then(Value::as_str),
        Some(pair.format.as_str())
    );
    assert_eq!(pair.encode()?, bytes);
    assert!(pair.environment_satisfied());
    let ids = decode_stimulus_jsonl(br#"{"stimulus_id":"step"}"#)?;
    let trace = decode_trace_jsonl(br#"{"stimulus_id":"step","decision":"hold","final_state":"steady","fault_latched":false,"exit_code":0}"#)?;
    let row = trace.first().ok_or("missing trace row")?;
    assert_eq!(ids.first(), Some(&row.stimulus_id));
    assert!(row.functionally_equivalent(row));
    assert_eq!(pair.compare_rows(row, row), Some(OutcomeClass::Unknown));
    Ok(())
}
