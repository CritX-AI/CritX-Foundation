//! Sampled shape agreement, not decoder equivalence. Schema validates a parsed value:
//! integer spelling, duplicate decoded keys, inventory order and binding/custody checks
//! remain decoder-only. Native schema covers the header, not a selected payload reader.
use critx_protocol::{Format, checks::ProofReceipt};
use critx_wire::{self as w, packet::*};
use serde_json::{Value, json};
macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!("golden/", $name, ".json")).as_slice()
    };
}
fn accepts(format: &Format, input: &[u8]) -> bool {
    let l = w::Limits::default();
    match format.id {
        PACKET_FORMAT => read_packet(input, None, &l).is_ok(),
        ATTESTATION_FORMAT | DERIVATION_FORMAT | OPENINGS_FORMAT | DISCLOSURE_FORMAT => {
            read_binder(format.id, input, None, &l).is_ok()
        }
        PLAN_FORMAT => read_plan(input, None, &l).is_ok(),
        PROFILE_FORMAT => read_profile(input, &l).is_ok(),
        PINS_FORMAT => read_pins(input, &l).is_ok(),
        w::INVENTORY_FORMAT => w::read_inventory(input, &l).is_ok(),
        ProofReceipt::FORMAT => ProofReceipt::decode(input, &l).is_ok(),
        "critx-native/2" => {
            ProofReceipt::decode_native(input, &l, w::ReleaseBinding::Independent, &[]).is_ok()
        }
        lifecycle => critx_protocol::decode(lifecycle, input, &l).is_ok(),
    }
}

#[test]
fn missing_native_header_field_has_no_byte_location() -> Result<(), Box<dyn std::error::Error>> {
    let mut envelope: Value = serde_json::from_slice(fixture!("native-v2"))?;
    envelope
        .as_object_mut()
        .ok_or("expected envelope")?
        .remove("producer");
    let refusal = ProofReceipt::decode_native(
        &serde_json::to_vec(&envelope)?,
        &w::Limits::default(),
        w::ReleaseBinding::Independent,
        &[],
    )
    .err()
    .ok_or("accepted missing producer")?;
    assert_eq!(refusal.code, w::Code::MalformedInput);
    assert_eq!(refusal.next, w::Action::FixInput);
    assert!(refusal.position.is_none());
    assert!(!refusal.to_string().contains("line "));

    // Previously serialized refusals still decode without displaying a fictitious site.
    let old = json!({"code":"malformed_input", "pointer":"", "next":"fix_input",
                     "position":{"line":0,"column":0}});
    let decoded: w::Refusal = serde_json::from_value(old.clone())?;
    assert_eq!(decoded.to_string(), refusal.to_string());
    assert_eq!(serde_json::to_value(decoded)?, old);
    Ok(())
}

const SCHEMA_FIXTURES: &[(&str, &[u8], &str)] = &[
    ("critx-native/2", fixture!("native-v2"), "/producer"),
    (
        "critx-proof-receipt/1",
        fixture!("proof"),
        "/tool/executable",
    ),
    ("critx-wire.packet/1", fixture!("packet"), "/occurrences/0"),
    (
        "critx-wire.attestation/1",
        fixture!("attestation"),
        "/subjects/0",
    ),
    (
        "critx-wire.derivation/1",
        fixture!("derivation"),
        "/original",
    ),
    (
        "critx-wire.disclosure/1",
        fixture!("disclosure"),
        "/original",
    ),
    ("critx-wire.openings/1", fixture!("openings"), "/disclosure"),
    ("critx-wire.trust-pins/1", fixture!("trust-pins"), "/pins/0"),
    ("critx-wire.profile/1", fixture!("profile"), "/statements"),
    (
        "critx-wire.assurance-plan/1",
        fixture!("assurance-plan"),
        "/classes/0",
    ),
    ("critx.inventory/1", fixture!("inventory"), "/entries/0"),
    (
        "critx.plan/1",
        fixture!("lifecycle/plan"),
        "/criteria/0/checks/0/definition",
    ),
    (
        "critx.run/1",
        fixture!("lifecycle/run"),
        "/selection/reader",
    ),
    (
        "critx.decision/1",
        fixture!("lifecycle/decision"),
        "/results/AC-1/status",
    ),
    (
        "critx.profile/1",
        fixture!("lifecycle/profile"),
        "/defaults/rigor",
    ),
    (
        "critx.critic-verdict/1",
        fixture!("lifecycle/critic-verdict"),
        "/critic_run",
    ),
    (
        "critx.release-authorization/1",
        fixture!("lifecycle/release-authorization"),
        "/effect/action",
    ),
    (
        critx_protocol::ReleaseAuthorizationV2::FORMAT,
        fixture!("lifecycle/multi-step-allow"),
        "/members/0/entries/0/key",
    ),
];

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn sampled_schema_boundaries_and_decoder_only_rules() -> Result<(), Box<dyn std::error::Error>> {
    let digests: std::collections::BTreeMap<String, w::Sha256Hex> =
        serde_json::from_slice(fixture!("schemas"))?;
    let fixtures = SCHEMA_FIXTURES;
    assert_eq!(digests.len(), fixtures.len());
    assert_eq!(critx_protocol::formats().count(), fixtures.len());
    for f in critx_protocol::formats() {
        let (_, original, nested) = fixtures.iter().find(|(id, _, _)| *id == f.id).unwrap();
        assert_eq!(digests[f.id], f.schema_sha256);
        let schema: Value = serde_json::from_slice(f.schema)?;
        let validator =
            jsonschema::validator_for(&schema).unwrap_or_else(|e| panic!("{}: {e}", f.id));
        let good: Value = serde_json::from_slice(original)?;
        assert!(
            validator.is_valid(&good) && accepts(f, original),
            "{}",
            f.id
        );
        let lifecycle = f.owner == "critx-protocol" && f.id != ProofReceipt::FORMAT;
        check_boundary(f, &good, &validator, lifecycle)?;
        // Draft 2020-12 integer is a value test. Each selected reader checks spelling.
        let mut decimal = good.clone();
        match f.id {
            w::INVENTORY_FORMAT => decimal["entries"][0]["byte_len"] = json!(1.0),
            ProofReceipt::FORMAT => decimal["revision"] = json!(1.0),
            "critx-native/2" => decimal["payload"]["revision"] = json!(1.0),
            critx_protocol::Profile::FORMAT => {
                decimal["extends"] = json!({"key":"p","byte_len":1.0,"sha256":"a".repeat(64),"format":"critx.profile/1"});
            }
            _ if lifecycle => decimal["revision"] = json!(1.0),
            _ => decimal["extensions"] = json!({"example":1.0}),
        }
        assert!(
            validator.is_valid(&decimal),
            "{} schema accepts integral value",
            f.id
        );
        assert!(
            !accepts(f, &serde_json::to_vec(&decimal)?),
            "{} decoder rejects fraction spelling",
            f.id
        );
        if f.id == w::INVENTORY_FORMAT {
            let mut unordered = good.clone();
            unordered["entries"].as_array_mut().unwrap().reverse();
            assert!(
                validator.is_valid(&unordered) && !accepts(f, &serde_json::to_vec(&unordered)?)
            );
        }
        let mut duplicate = original[..original.len() - 1].to_vec();
        duplicate.extend_from_slice(format!(r#","format":"{}"}}"#, f.id).as_bytes());
        assert!(
            validator.is_valid(&serde_json::from_slice(&duplicate)?) && !accepts(f, &duplicate),
            "{} duplicate",
            f.id
        );
        let mut extra = good.clone();
        extra["unrecognized"] = json!(true);
        let mut wrong = good.clone();
        wrong["format"] = json!("unknown/2");
        let mut missing = good.clone();
        missing.as_object_mut().unwrap().remove("format");
        let mut bad_nested = good.clone();
        *bad_nested.pointer_mut(nested).unwrap() = json!(42);
        for bad in [extra, wrong, missing, bad_nested, json!([])] {
            assert!(
                !validator.is_valid(&bad) && !accepts(f, &serde_json::to_vec(&bad)?),
                "{}: {bad}",
                f.id
            );
        }
    }
    Ok(())
}

#[expect(
    clippy::indexing_slicing,
    reason = "J-TEST: Boundary mutations use validated fixture fields."
)]
fn check_boundary(
    f: &Format,
    good: &Value,
    validator: &jsonschema::Validator,
    lifecycle: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // Inclusive bound and first refusal for each format.
    let mut boundary = good.clone();
    let ceiling = if lifecycle {
        1
    } else if f.id == w::INVENTORY_FORMAT {
        64
    } else {
        128
    };
    for (length, expected) in [(ceiling, true), (ceiling + 1, false)] {
        if lifecycle {
            if f.id == critx_protocol::Profile::FORMAT {
                boundary["steps"]["run"] = if expected { json!(true) } else { json!(2) };
            } else {
                boundary["revision"] = if expected { json!(1) } else { json!(0) };
            }
        } else if f.id == w::INVENTORY_FORMAT {
            // SHA-256 has an exact width, unlike an identifier's upper bound.
            boundary["entries"][0]["sha256"] = json!("a".repeat(length));
        } else if f.id == "critx-native/2" {
            boundary["record_id"] = json!("a".repeat(length));
            boundary["payload"]["id"] = boundary["record_id"].clone();
        } else {
            boundary["id"] = json!("a".repeat(length));
        }
        assert_eq!(
            validator.is_valid(&boundary),
            expected,
            "{} schema boundary",
            f.id
        );
        assert_eq!(
            accepts(f, &serde_json::to_vec(&boundary)?),
            expected,
            "{} reader boundary",
            f.id
        );
    }
    Ok(())
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn all_registered_identifiers_are_reserved_in_profiles() {
    let mut profile: Value = serde_json::from_slice(fixture!("profile")).unwrap();
    let implemented: std::collections::BTreeSet<_> = w::formats()
        .chain(critx_protocol::formats())
        .map(|f| f.id)
        .collect();
    for id in ["critx.review/1", "critx.review-requirements/1"] {
        assert!(critx_protocol::REFERENCE_FORMATS.contains(&(id, "critx-protocol")));
        assert_eq!(
            critx_protocol::decode(id, b"{}", &w::Limits::default())
                .unwrap_err()
                .code,
            w::Code::UnsupportedFormat,
        );
    }
    for id in [
        "critx.release-description/1",
        "critx.release-train/2",
        "critx.assurance-case/2",
        "critx.assurance-set/1",
        "critx.assurance-set-refresh/1",
    ] {
        assert!(critx_protocol::REFERENCE_FORMATS.contains(&(id, "critx-workflow")));
        assert_eq!(
            critx_protocol::decode(id, b"{}", &w::Limits::default())
                .unwrap_err()
                .code,
            w::Code::UnsupportedFormat,
        );
    }
    let reference_only = critx_protocol::REFERENCE_FORMATS.iter().map(|&(id, _)| id);
    assert!(reference_only.clone().all(|id| !implemented.contains(id)));
    for id in implemented.into_iter().chain(reference_only).chain([
        "critx.duroxide.plan/1",
        "critx.duroxide.frontier/1",
        "critx.duroxide.step/1",
        "critx.duroxide.wake/1",
        "critx.frontier/1",
        "critx.step/1",
        "critx.wake/1",
    ]) {
        profile["readers"] = json!([{"reader_id":id,"references":[]}]);
        let r = w::Refusal::from(
            read_profile(
                &serde_json::to_vec(&profile).unwrap(),
                &w::Limits::default(),
            )
            .unwrap_err(),
        );
        assert_eq!(
            (r.code, r.pointer.as_str()),
            (w::Code::MalformedInput, "/readers/0/reader_id"),
            "{id}"
        );
    }
}

#[test]
fn risk_vocabulary_matches_lifecycle_schemas() -> Result<(), Box<dyn std::error::Error>> {
    use critx_protocol::{Plan, Profile, Run};
    let plan: Value = serde_json::from_slice(fixture!("lifecycle/plan"))?;
    let mut run: Value = serde_json::from_slice(fixture!("lifecycle/run"))?;
    let fields = run.as_object_mut().ok_or("missing run")?;
    fields.remove("plan");
    fields.insert(
        "context".into(),
        plan.get("context").ok_or("missing context")?.clone(),
    );
    let mut profile: Value = serde_json::from_slice(fixture!("lifecycle/profile"))?;
    profile
        .as_object_mut()
        .ok_or("missing profile")?
        .insert("path_floors".into(), json!({"src":"severe"}));
    let limits = w::Limits::default();
    for (id, mut record, pointer) in [
        (Profile::FORMAT, profile.clone(), "/defaults/risk_class"),
        (Profile::FORMAT, profile, "/path_floors/src"),
        (Plan::FORMAT, plan, "/context/risk_class"),
        (Run::FORMAT, run, "/context/risk_class"),
    ] {
        let format = critx_protocol::formats()
            .find(|f| f.id == id)
            .ok_or("missing format")?;
        let schema = serde_json::from_slice(format.schema)?;
        let validator = jsonschema::validator_for(&schema)?;
        for (risk, accepted) in [
            ("consequential", true),
            ("severe", true),
            ("high_consequence", false),
        ] {
            *record.pointer_mut(pointer).ok_or("missing risk class")? = json!(risk);
            assert_eq!(
                validator.is_valid(&record),
                accepted,
                "{id} {pointer}: {risk}"
            );
            let decoded = critx_protocol::decode(id, &serde_json::to_vec(&record)?, &limits);
            if accepted {
                decoded?;
            } else {
                let err = decoded.err().ok_or("accepted retired risk class")?;
                assert_eq!(err.code, w::Code::MalformedInput);
                assert_eq!(err.pointer, pointer);
                assert_eq!(err.next, w::Action::FixInput);
            }
        }
    }
    Ok(())
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn lifecycle_schema_near_misses() {
    for (id, original, pointer, value) in [
        (
            critx_protocol::Plan::FORMAT,
            fixture!("lifecycle/plan"),
            "/context/risk_class",
            json!("other"),
        ),
        (
            critx_protocol::Plan::FORMAT,
            fixture!("lifecycle/plan"),
            "/routes",
            Value::Null,
        ),
        (
            critx_protocol::Plan::FORMAT,
            fixture!("lifecycle/plan"),
            "/revision",
            json!(0),
        ),
        (
            critx_protocol::Plan::FORMAT,
            fixture!("lifecycle/plan"),
            "/criteria/0/claim",
            json!({"property":"passes","strength":"V2","domain":"lib","targets":["linux"],"record":serde_json::from_slice::<Value>(fixture!("lifecycle/plan")).unwrap()["context"]["profile"],"element_id":"x"}),
        ),
        (
            critx_protocol::Run::FORMAT,
            fixture!("lifecycle/run"),
            "/tool_receipt/termination",
            json!({"code":0,"signal":"TERM"}),
        ),
        (
            critx_protocol::Run::FORMAT,
            fixture!("lifecycle/run"),
            "/selection/policy",
            json!("repo/../policy"),
        ),
        (
            critx_protocol::Plan::FORMAT,
            fixture!("lifecycle/plan"),
            "/routes/0/subject",
            json!("attempt"),
        ),
    ] {
        let f = critx_protocol::formats().find(|f| f.id == id).unwrap();
        let validator =
            jsonschema::validator_for(&serde_json::from_slice(f.schema).unwrap()).unwrap();
        let mut bad: Value = serde_json::from_slice(original).unwrap();
        *bad.pointer_mut(pointer).unwrap() = value;
        assert!(
            !validator.is_valid(&bad) && !accepts(f, &serde_json::to_vec(&bad).unwrap()),
            "{id} {pointer}"
        );
    }
}
