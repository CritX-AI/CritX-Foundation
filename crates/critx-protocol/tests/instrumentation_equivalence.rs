//! Independent observations, isolation declarations and paired trace rows.
use critx_protocol::{
    Code, Refusal,
    equivalence::{
        INSTRUMENTATION_EQUIVALENCE_FORMAT, INSTRUMENTATION_EQUIVALENCE_SCHEMA,
        InstrumentationEquivalence, MAX_INSTRUMENTATION_EQUIVALENCE_BYTES, MAX_STIMULI,
        MeasurementEnvironment, decode_stimulus_jsonl, decode_trace_jsonl,
    },
};
use critx_wire::{Limits, inventory_bytes, sha256_hex};
use serde_json::{Value, json};
use std::fmt::Write;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
const GOLDEN: &[u8] = include_bytes!("golden/instrumentation-equivalence.json");
const ROW: &str = r#"{"stimulus_id":"step","decision":"hold","final_state":"steady","fault_latched":false,"exit_code":0}"#;

fn schema() -> Result<jsonschema::Validator> {
    Ok(jsonschema::validator_for(&serde_json::from_slice(
        INSTRUMENTATION_EQUIVALENCE_SCHEMA,
    )?)?)
}

fn rejected(pair: &InstrumentationEquivalence, at: &str) -> Result {
    let refusal = Refusal::new(Code::InvalidRelationship, None, at);
    assert_eq!(pair.validate(), Err(refusal.clone()));
    assert_eq!(pair.encode(), Err(refusal.clone()));
    assert_eq!(pair.all_bindings(), Err(refusal.clone()));
    assert_eq!(
        InstrumentationEquivalence::decode(&serde_json::to_vec(pair)?),
        Err(refusal)
    );
    Ok(())
}

/// Verifies: FND-09-01.
#[test]
fn paired_builds_round_trip_and_bind_five_originals() -> Result {
    let mut pair = InstrumentationEquivalence::decode(GOLDEN)?;
    assert_eq!(pair.encode()?, GOLDEN);
    assert!(schema()?.is_valid(&serde_json::from_slice(GOLDEN)?));
    assert!(critx_protocol::formats().any(|f| f.id == INSTRUMENTATION_EQUIVALENCE_FORMAT));
    let bindings = pair.all_bindings()?;
    assert_eq!(bindings.len(), 5);
    let bytes = inventory_bytes(
        &bindings.into_values().collect::<Vec<_>>(),
        &Limits::default(),
    )?;
    assert_eq!(pair.inventory.byte_len, bytes.len() as u64);
    assert_eq!(pair.inventory.sha256, sha256_hex(&bytes));
    pair.environment = MeasurementEnvironment::SilSimulation;
    assert!(!InstrumentationEquivalence::decode(&pair.encode()?)?.environment_satisfied());
    pair.required_environment = None;
    pair.timing_budget = None;
    pair.requirement_ids.clear();
    let encoded = pair.encode()?;
    let value: Value = serde_json::from_slice(&encoded)?;
    for field in ["required_environment", "timing_budget", "requirement_ids"] {
        assert!(value.get(field).is_none());
    }
    assert!(pair.environment_satisfied());
    assert!(schema()?.is_valid(&value));
    assert_eq!(InstrumentationEquivalence::decode(&encoded)?, pair);
    Ok(())
}

/// Verifies: FND-09-01.
#[test]
fn the_reader_bounds_closed_objects_and_requirement_ids() -> Result {
    let mut padded = GOLDEN.to_vec();
    padded.resize(MAX_INSTRUMENTATION_EQUIVALENCE_BYTES, b' ');
    InstrumentationEquivalence::decode(&padded)?;
    padded.push(b' ');
    assert_eq!(
        InstrumentationEquivalence::decode(&padded),
        Err(Refusal::new(
            Code::Limit,
            None,
            "/limits/equivalence/max_bytes"
        ))
    );
    let mut limits = Limits::default();
    limits.json.max_depth = 1;
    let refusal = InstrumentationEquivalence::decode_with_limits(GOLDEN, &limits)
        .err()
        .ok_or("accepted deep document")?;
    assert_eq!(refusal.pointer, "/limits/json/max_depth");
    let validator = schema()?;
    for (path, wrong) in [
        ("/inventory/format", json!("critx.plan/1")),
        ("/timing_budget/deadline_us", json!(0)),
        ("/timing_budget", json!(null)),
        ("/isolation", json!([false, false, "ring_buffer"])),
        ("/isolation/probe_sink", json!({"ring_buffer":null})),
        ("/authority", json!([false, false, false])),
        ("/instrumentation_kind", json!("unknown")),
        ("/requirement_ids", json!(["A", "A"])),
        ("/requirement_ids", json!(["bad id"])),
    ] {
        let mut v: Value = serde_json::from_slice(GOLDEN)?;
        *v.pointer_mut(path).ok_or("missing field")? = wrong;
        assert!(!validator.is_valid(&v), "{path}");
        assert!(
            InstrumentationEquivalence::decode(&serde_json::to_vec(&v)?).is_err(),
            "{path}"
        );
    }
    let mut pair = InstrumentationEquivalence::decode(GOLDEN)?;
    pair.requirement_ids = (0..256).map(|i| format!("R{i}")).collect();
    InstrumentationEquivalence::decode(&pair.encode()?)?;
    pair.requirement_ids.push("R256".into());
    assert_eq!(
        pair.validate().err().ok_or("accepted 257 IDs")?.code,
        Code::Limit
    );
    Ok(())
}

/// Verifies: FND-09-02.
#[test]
fn distinct_artifacts_can_produce_identical_trace_bytes() -> Result {
    let original = InstrumentationEquivalence::decode(GOLDEN)?;
    let mut pair = original.clone();
    pair.instrumented_artifact
        .key
        .clone_from(&pair.uninstrumented_artifact.key);
    rejected(&pair, "/instrumented_artifact/key")?;
    let mut pair = original.clone();
    pair.instrumented_artifact
        .sha256
        .clone_from(&pair.uninstrumented_artifact.sha256);
    rejected(&pair, "/instrumented_artifact/sha256")?;
    let mut pair = original.clone();
    pair.instrumented_trace
        .sha256
        .clone_from(&pair.uninstrumented_trace.sha256);
    pair.instrumented_trace.byte_len = pair.uninstrumented_trace.byte_len;
    InstrumentationEquivalence::decode(&pair.encode()?)?;
    pair.instrumented_trace
        .key
        .clone_from(&pair.uninstrumented_trace.key);
    rejected(&pair, "/instrumented_trace/key")?;
    let mut pair = original;
    pair.stimulus_corpus.key.clone_from(&pair.inventory.key);
    rejected(&pair, "/stimulus_corpus")?;
    pair.stimulus_corpus
        .key
        .clone_from(&pair.uninstrumented_artifact.key);
    rejected(&pair, "/stimulus_corpus")
}

/// Verifies: FND-09-02.
#[test]
fn isolation_and_authority_flags_must_be_present_and_false() -> Result {
    let validator = schema()?;
    for (group, flag) in [
        ("isolation", "shared_mutable_control_state"),
        ("isolation", "allocates_in_control_loop"),
        ("authority", "target_wcet_established"),
        ("authority", "certified"),
        ("authority", "authorized"),
    ] {
        let mut pair = InstrumentationEquivalence::decode(GOLDEN)?;
        match flag {
            "shared_mutable_control_state" => pair.isolation.shared_mutable_control_state = true,
            "allocates_in_control_loop" => pair.isolation.allocates_in_control_loop = true,
            "target_wcet_established" => pair.authority.target_wcet_established = true,
            "certified" => pair.authority.certified = true,
            _ => pair.authority.authorized = true,
        }
        let site = if group == "isolation" {
            format!("/isolation/{flag}")
        } else {
            "/authority".into()
        };
        rejected(&pair, &site)?;
        let mut value = serde_json::to_value(pair)?;
        assert!(!validator.is_valid(&value));
        value
            .get_mut(group)
            .and_then(Value::as_object_mut)
            .ok_or("missing group")?
            .remove(flag);
        assert!(InstrumentationEquivalence::decode(&serde_json::to_vec(&value)?).is_err());
        assert!(!validator.is_valid(&value));
    }
    Ok(())
}

/// Verifies: FND-09-03.
#[test]
fn stimulus_and_trace_ids_are_unique_in_source_order() -> Result {
    let corpus = b"\n{\"stimulus_id\":\"step\",\"load_ma\":400}\r\n \n{\"stimulus_id\":\"idle\"}\n";
    assert_eq!(decode_stimulus_jsonl(corpus)?, ["step", "idle"]);
    let trace = format!("{ROW}\r\n{}\n", ROW.replace("step", "idle"));
    let rows = decode_trace_jsonl(trace.as_bytes())?;
    assert_eq!(
        rows.iter()
            .map(|row| row.stimulus_id.as_str())
            .collect::<Vec<_>>(),
        ["step", "idle"]
    );
    let duplicate = format!("{ROW}\n{ROW}");
    let expected = Refusal::new(Code::InvalidRelationship, None, "/lines/1/stimulus_id");
    assert_eq!(
        decode_stimulus_jsonl(duplicate.as_bytes()),
        Err(expected.clone())
    );
    assert_eq!(decode_trace_jsonl(duplicate.as_bytes()), Err(expected));
    for raw in [
        "",
        " \n",
        "[]",
        "{}",
        r#"{"stimulus_id":"a/b"}"#,
        r#"{"stimulus_id":"x","\u0073timulus_id":"y"}"#,
        r#"{"stimulus_id":"x","inputs":{"n":1,"n":2}}"#,
    ] {
        assert!(decode_stimulus_jsonl(raw.as_bytes()).is_err());
    }
    let malformed = decode_trace_jsonl(format!("{ROW}\n{{").as_bytes())
        .err()
        .ok_or("accepted unterminated row")?;
    assert_eq!(malformed.position.map(|p| p.line), Some(2));
    Ok(())
}

/// Verifies: FND-09-03.
#[test]
fn streams_and_output_maps_have_inclusive_limits() -> Result {
    let mut input = String::new();
    for i in 0..MAX_STIMULI {
        writeln!(input, "{}", ROW.replace("step", &i.to_string()))?;
    }
    assert_eq!(decode_trace_jsonl(input.as_bytes())?.len(), MAX_STIMULI);
    assert_eq!(decode_stimulus_jsonl(input.as_bytes())?.len(), MAX_STIMULI);
    input.push_str(ROW);
    assert_eq!(
        decode_trace_jsonl(input.as_bytes())
            .err()
            .ok_or("too many rows")?
            .code,
        Code::Limit
    );
    assert_eq!(
        decode_stimulus_jsonl(input.as_bytes())
            .err()
            .ok_or("too many IDs")?
            .code,
        Code::Limit
    );
    let mut padded = ROW.as_bytes().to_vec();
    padded.resize(4 * 1024 * 1024, b' ');
    decode_trace_jsonl(&padded)?;
    decode_stimulus_jsonl(&padded)?;
    padded.push(b' ');
    assert_eq!(
        decode_trace_jsonl(&padded)
            .err()
            .ok_or("oversize trace")?
            .code,
        Code::Limit
    );
    assert_eq!(
        decode_stimulus_jsonl(&padded)
            .err()
            .ok_or("oversize corpus")?
            .code,
        Code::Limit
    );
    let mut row = decode_trace_jsonl(ROW.as_bytes())?
        .pop()
        .ok_or("missing row")?;
    row.outputs = (0..64).map(|i| (format!("out{i}"), i)).collect();
    row.decision = "µ".repeat(128);
    decode_trace_jsonl(&serde_json::to_vec(&row)?)?;
    row.outputs.insert("extra".into(), -1);
    let refusal = decode_trace_jsonl(&serde_json::to_vec(&row)?)
        .err()
        .ok_or("accepted 65 outputs")?;
    assert_eq!(refusal.node_pointer.as_deref(), Some("/lines/0/outputs"));
    row.outputs.clear();
    row.decision.push('x');
    assert!(decode_trace_jsonl(&serde_json::to_vec(&row)?).is_err());
    Ok(())
}

/// Verifies: FND-09-03.
#[test]
fn trace_rows_reject_ambiguous_values_and_unknown_fields() {
    for raw in [
        format!("{ROW}\n\n{ROW}"),
        ROW.replacen('{', r#"{"unknown":0,"#, 1),
        ROW.replacen('{', r#"{"outputs":{"duty":1,"duty":2},"#, 1),
        ROW.replacen('{', r#"{"outputs":{"duty":1.5},"#, 1),
        ROW.replacen('{', r#"{"elapsed_us":null,"#, 1),
        ROW.replace("hold", ""),
        ROW.replace("steady", "invalid state"),
        ROW.replace("step", "bad/id"),
        ROW.replace(":0}", ":2147483648}"),
        r#"["s","hold",{},"steady",false,0,1,1]"#.into(),
    ] {
        assert!(decode_trace_jsonl(raw.as_bytes()).is_err(), "{raw}");
    }
}

/// Verifies: FND-09-03.
#[test]
fn functional_comparison_excludes_only_timing_and_probe_counts() -> Result {
    let row = decode_trace_jsonl(ROW.as_bytes())?
        .pop()
        .ok_or("missing row")?;
    assert!(row.outputs.is_empty());
    assert_eq!((row.elapsed_us, row.probe_events), (None, None));
    let mut instrumented = row.clone();
    instrumented.elapsed_us = Some(42);
    instrumented.probe_events = Some(1);
    assert!(row.functionally_equivalent(&instrumented));
    for (field, replacement) in [
        ("stimulus_id", json!("idle")),
        ("decision", json!("reduce")),
        ("outputs", json!({"duty": 0})),
        ("final_state", json!("stopped")),
        ("fault_latched", json!(true)),
        ("exit_code", json!(-1)),
    ] {
        let mut value = serde_json::to_value(&instrumented)?;
        *value.get_mut(field).ok_or("missing field")? = replacement;
        let other = decode_trace_jsonl(&serde_json::to_vec(&value)?)?
            .pop()
            .ok_or("missing row")?;
        assert!(!row.functionally_equivalent(&other), "{field}");
    }
    Ok(())
}
