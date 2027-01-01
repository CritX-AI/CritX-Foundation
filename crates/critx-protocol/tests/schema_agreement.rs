//! Sampled shape agreement, not decoder equivalence. Schema validates a parsed value:
//! integer spelling, duplicate decoded keys, inventory order and binding/custody checks
//! remain decoder-only. Native schema covers the header, not a selected payload reader.
use critx_protocol::{
    Format,
    add::AddBundle,
    checks::ProofReceipt,
    contracts,
    equivalence::{INSTRUMENTATION_EQUIVALENCE_FORMAT, InstrumentationEquivalence},
    measurement::{TARGET_MEASUREMENT_FORMAT, TargetMeasurement},
    reduction_proposal::ReductionProposal,
    repo_brief::RepoBrief,
    repo_graph::{GraphOverlay, RepoGraph},
    verification::VerificationRecipe,
};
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
        ReductionProposal::FORMAT => ReductionProposal::decode(input, &l).is_ok(),
        AddBundle::FORMAT => AddBundle::decode(input, &l).is_ok(),
        RepoGraph::FORMAT => RepoGraph::decode(input, &l).is_ok(),
        GraphOverlay::FORMAT => GraphOverlay::decode(input, &l).is_ok(),
        RepoBrief::FORMAT => RepoBrief::decode(input, &l).is_ok(),
        VerificationRecipe::FORMAT => VerificationRecipe::decode(input, &l).is_ok(),
        TARGET_MEASUREMENT_FORMAT => TargetMeasurement::decode_with_limits(input, &l).is_ok(),
        INSTRUMENTATION_EQUIVALENCE_FORMAT => {
            InstrumentationEquivalence::decode_with_limits(input, &l).is_ok()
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
    (
        ReductionProposal::FORMAT,
        fixture!("reduction-proposal"),
        "/units/0/stratum",
    ),
    (AddBundle::FORMAT, fixture!("add-bundle"), "/gates/0/status"),
    (RepoGraph::FORMAT, fixture!("repo-graph"), "/nodes/0/kind"),
    (
        GraphOverlay::FORMAT,
        fixture!("repo-graph-overlay"),
        "/annotations/0/author",
    ),
    (RepoBrief::FORMAT, fixture!("repo-brief"), "/build/offline"),
    (
        VerificationRecipe::FORMAT,
        fixture!("verification-recipe"),
        "/steps/0/tool",
    ),
    (
        TARGET_MEASUREMENT_FORMAT,
        fixture!("target-measurement"),
        "/samples/source",
    ),
    (
        INSTRUMENTATION_EQUIVALENCE_FORMAT,
        fixture!("instrumentation-equivalence"),
        "/isolation",
    ),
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

/// Verifies: FND-05-4.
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
    let registered: std::collections::BTreeMap<_, _> = critx_protocol::formats()
        .map(|f| (f.id.to_owned(), f.schema_sha256.clone()))
        .collect();
    assert_eq!(registered, digests);
    assert_eq!(registered.len(), 31);
    assert_eq!(critx_protocol::formats().count(), registered.len());
    assert_eq!(
        registered.len(),
        SCHEMA_FIXTURES.len() + SHARED_SCHEMAS.len()
    );
    for &(id, original, nested) in SCHEMA_FIXTURES {
        let f = critx_protocol::formats().find(|f| f.id == id).unwrap();
        let schema: Value = serde_json::from_slice(f.schema)?;
        let validator =
            jsonschema::validator_for(&schema).unwrap_or_else(|e| panic!("{}: {e}", f.id));
        let good: Value = serde_json::from_slice(original)?;
        assert!(
            validator.is_valid(&good) && accepts(f, original),
            "{}",
            f.id
        );
        let has_revision = good.get("revision").is_some()
            && f.owner == "critx-protocol"
            && f.id != ProofReceipt::FORMAT;
        check_boundary(f, &good, &validator, has_revision)?;
        check_string_tokens(f, &good, &validator)?;
        // Draft 2020-12 integer is a value test. Each selected reader checks spelling.
        let mut decimal = good.clone();
        match f.id {
            w::INVENTORY_FORMAT => decimal["entries"][0]["byte_len"] = json!(1.0),
            RepoGraph::FORMAT => decimal["nodes"][0]["line"] = json!(1.0),
            GraphOverlay::FORMAT => {
                decimal["annotations"][0]["citations"][0]["byte_len"] = json!(1.0);
            }
            RepoBrief::FORMAT => decimal["modules"][0]["importers"] = json!(1.0),
            ProofReceipt::FORMAT => decimal["revision"] = json!(1.0),
            "critx-native/2" => decimal["payload"]["revision"] = json!(1.0),
            critx_protocol::Profile::FORMAT => {
                decimal["extends"] = json!({"key":"p","byte_len":1.0,"sha256":"a".repeat(64),"format":"critx.profile/1"});
            }
            _ if has_revision => decimal["revision"] = json!(1.0),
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
        duplicate.extend_from_slice(format!(r#","\u0066ormat":"{}"}}"#, f.id).as_bytes());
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
    reason = "J-TEST: the controls extend known fixture fields"
)]
fn check_string_tokens(
    format: &Format,
    good: &Value,
    validator: &jsonschema::Validator,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut control = good.clone();
    let fields: &[&str] = match format.id {
        "critx-native/2" => &["/format"],
        ProofReceipt::FORMAT => &["/disposition"],
        AddBundle::FORMAT => &["/gates/0/status"],
        ReductionProposal::FORMAT => &[
            "/occurrences/0/side",
            "/units/0/stratum",
            "/events/0/kind",
            "/witnesses/0/rule",
            "/morphisms/0/expected/kind",
            "/morphisms/0/supplied/quantization",
        ],
        RepoGraph::FORMAT => {
            control["complete"] = json!(false);
            control["unresolved"] = json!([{"source_id":"module","reason":"dynamic"}]);
            &[
                "/nodes/0/kind",
                "/edges/0/kind",
                "/targets/0/scope",
                "/inputs/0/kind",
                "/unresolved/0/reason",
            ]
        }
        GraphOverlay::FORMAT => &[
            "/annotations/0/author",
            "/links/0/relation",
            "/inputs/0/kind",
        ],
        RepoBrief::FORMAT => {
            control["omitted"] = json!([{"section":"gaps","count":1}]);
            &[
                "/missing/0",
                "/packages/0/roles/0",
                "/protected_paths/0/kind",
                "/protected_paths/0/floor",
                "/assurance/notes/0/status",
                "/omitted/0/section",
            ]
        }
        VerificationRecipe::FORMAT => &[
            "/onboarding_mode",
            "/steps/0/pillar",
            "/steps/0/language",
            "/steps/0/strength",
            "/steps/0/tool/driver",
        ],
        TARGET_MEASUREMENT_FORMAT => &[
            "/environment",
            "/required_environment",
            "/samples/stream_format",
        ],
        INSTRUMENTATION_EQUIVALENCE_FORMAT => &[
            "/environment",
            "/required_environment",
            "/instrumentation_kind",
            "/isolation/probe_sink",
        ],
        _ => return Ok(()),
    };
    let check = |value: &Value, at: &str| -> Result<(), Box<dyn std::error::Error>> {
        let word = value
            .pointer(at)
            .and_then(Value::as_str)
            .ok_or("missing token")?;
        let mut bad = value.clone();
        *bad.pointer_mut(at).ok_or("missing token")? = json!({(word): null});
        assert!(
            validator.is_valid(value) && accepts(format, &serde_json::to_vec(value)?),
            "{} {at} string",
            format.id
        );
        assert!(!validator.is_valid(&bad), "{} {at} schema", format.id);
        assert!(
            !accepts(format, &serde_json::to_vec(&bad)?),
            "{} {at} reader",
            format.id
        );
        Ok(())
    };
    for field in fields {
        check(&control, field)?;
    }
    if format.id == ProofReceipt::FORMAT {
        for word in ["proved", "disproved", "unknown", "error"] {
            control["disposition"] = json!(word);
            check(&control, "/disposition")?;
        }
    }
    Ok(())
}

#[test]
fn bare_tokens_reject_singleton_objects() {
    fn token<T: serde::de::DeserializeOwned>(word: &str) {
        assert!(serde_json::from_value::<T>(json!(word)).is_ok(), "{word}");
        for bad in [json!({(word):null}), json!(0), json!(null)] {
            assert!(serde_json::from_value::<T>(bad).is_err(), "{word}");
        }
    }
    token::<w::NativeFormat>("critx-native/2");
    token::<w::Code>("malformed_input");
    token::<w::Action>("fix_input");
    token::<critx_protocol::Termination>("incomplete");
    token::<critx_protocol::checks::ProofDisposition>("unknown");
    token::<critx_protocol::verification::VerifierDriver>("ctest");
    token::<critx_protocol::repo_brief::Section>("newly_stale");
    #[cfg(feature = "review")]
    {
        use critx_protocol::review::{self, graph};
        token::<review::Purpose>("delivered_change");
        token::<review::ActorKind>("person");
        token::<review::Observed>("rendered");
        token::<review::Verdict>("finding");
        token::<review::WaiverClass>("excluded");
        token::<review::Severity>("blocking");
        token::<review::SessionProvenance>("local-session");
        token::<review::Action>("accept");
        token::<graph::ObligationClass>("non_waivable");
        token::<graph::Criterion>("reviewed_units");
    }
}

#[cfg(feature = "review")]
#[test]
fn review_action_shapes() -> Result<(), Box<dyn std::error::Error>> {
    use critx_protocol::review::{self, Action};

    // Review is outside formats(). This test schema covers the accept and reject alternatives.
    let accept_or_reject = jsonschema::validator_for(&json!({
        "oneOf": [
            {"const": "accept"},
            {"type": "object", "required": ["reject"], "additionalProperties": false,
             "properties": {"reject": {
                 "type": "object", "required": ["reason"], "additionalProperties": false,
                 "properties": {"reason": {"type": "string"}}
             }}}
        ]
    }))?;
    // Decode raw JSON too. Serde JSON already rejects positional variant payloads
    // when given a parsed Value, even with the derived Action deserializer.
    let mut saved: Value = serde_json::from_slice(fixture!("review/review-r1"))?;
    let at = "/dispositions/0/action";
    let limits = w::Limits::default();
    for action in [json!("accept"), json!({"reject": {"reason": "reason"}})] {
        assert!(accept_or_reject.is_valid(&action));
        let decoded: Action = serde_json::from_slice(&serde_json::to_vec(&action)?)?;
        assert_eq!(serde_json::to_value(&decoded)?, action);
        *saved.pointer_mut(at).ok_or("missing action")? = action;
        let review = review::decode(&serde_json::to_vec(&saved)?, &limits)?;
        assert_eq!(
            review.dispositions.first().map(|d| &d.action),
            Some(&decoded)
        );
    }
    for (action, path) in [
        (json!({"reject": ["reason"]}), "reject"),
        (json!({"accept": null}), "accept"),
        (json!({"reject": {"reason": 0}}), "reject/reason"),
        (
            json!({"reject": {"reason": "reason", "extra": 0}}),
            "reject/extra",
        ),
    ] {
        assert!(!accept_or_reject.is_valid(&action));
        assert!(
            serde_json::from_slice::<Action>(&serde_json::to_vec(&action)?).is_err(),
            "{action}"
        );
        *saved.pointer_mut(at).ok_or("missing action")? = action;
        let err = review::decode(&serde_json::to_vec(&saved)?, &limits)
            .err()
            .ok_or("accepted malformed action")?;
        assert_eq!(err.code, w::Code::MalformedInput);
        assert_eq!(err.pointer, format!("{at}/{path}"));
    }
    Ok(())
}

#[cfg(feature = "review")]
#[test]
fn review_action_payloads_require_named_fields() -> Result<(), Box<dyn std::error::Error>> {
    use critx_protocol::review::Action;

    for action in [
        json!({"apply": {"proposal": "p", "edit": "e"}}),
        json!({"defer": {"reason": "reason", "to": "later"}}),
        json!({"resolve": {"reason": "reason", "support": {"edit": "e"}}}),
    ] {
        let decoded: Action = serde_json::from_slice(&serde_json::to_vec(&action)?)?;
        assert_eq!(serde_json::to_value(decoded)?, action);
    }
    for bad in [
        json!({}),
        json!({"apply": ["p", "e"]}),
        json!({"defer": ["reason", "later"]}),
        json!({"resolve": ["reason", {"edit": "e"}]}),
        json!({"apply": {"proposal": "p", "edit": "e"}, "reject": {"reason": "reason"}}),
    ] {
        assert!(
            serde_json::from_slice::<Action>(&serde_json::to_vec(&bad)?).is_err(),
            "{bad}"
        );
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
    has_revision: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if f.id == RepoGraph::FORMAT {
        let mut graph = good.clone();
        graph["nodes"][3]["source"] = good["nodes"][1]["source"].clone();
        assert!(!validator.is_valid(&graph));
        assert!(!accepts(f, &serde_json::to_vec(&graph)?));
    }
    // Inclusive bound and first refusal for each format.
    let mut boundary = good.clone();
    let ceiling = if has_revision || f.id == critx_protocol::Profile::FORMAT {
        1
    } else if f.id == w::INVENTORY_FORMAT {
        64
    } else {
        128
    };
    for (length, expected) in [(ceiling, true), (ceiling + 1, false)] {
        if f.id == critx_protocol::Profile::FORMAT {
            boundary["steps"]["run"] = if expected { json!(true) } else { json!(2) };
        } else if has_revision {
            boundary["revision"] = if expected { json!(1) } else { json!(0) };
        } else if f.id == w::INVENTORY_FORMAT {
            // SHA-256 has an exact width, unlike an identifier's upper bound.
            boundary["entries"][0]["sha256"] = json!("a".repeat(length));
        } else if matches!(
            f.id,
            RepoGraph::FORMAT | GraphOverlay::FORMAT | RepoBrief::FORMAT
        ) {
            boundary["workspace_id"] = json!("a".repeat(length));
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
fn wire_profile_reservations_and_protocol_registration_are_distinct() {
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
        // These IDs postdate Wire's frozen reservation table. A profile
        // declaration never selects a standalone Protocol reader.
        if matches!(
            id,
            AddBundle::FORMAT
                | ReductionProposal::FORMAT
                | RepoGraph::FORMAT
                | GraphOverlay::FORMAT
                | RepoBrief::FORMAT
                | VerificationRecipe::FORMAT
                | TARGET_MEASUREMENT_FORMAT
                | INSTRUMENTATION_EQUIVALENCE_FORMAT
                | contracts::TEST_DISCOVERY_FORMAT
        ) {
            assert_eq!(
                critx_protocol::decode(id, b"{}", &w::Limits::default())
                    .unwrap_err()
                    .code,
                w::Code::UnsupportedFormat
            );
            continue;
        }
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

/// Verifies: FND-05-4.
#[test]
fn assurance_case_examples() -> Result<(), Box<dyn std::error::Error>> {
    let schema: Value = serde_json::from_slice(contracts::ASSURANCE_CASE_SCHEMA)?;
    let validator = jsonschema::validator_for(&schema)?;
    // M-platform from CERT's assurance-case example.
    validator.validate(&json!({
        "format": contracts::ASSURANCE_CASE_FORMAT,
        "case":{"id":"demo","title":"Demo","subject":"Reader","root_goal":"G1",
            "revision":{"number":1,"predecessor_sha256":null},
            "modules":[{"id":"platform","title":"Platform argument"}]},
        "nodes":[{"id":"G1","kind":"goal","statement":"Originals match.","status":"supported",
            "undeveloped":false,"uninstantiated":false,"claim_kind":"design_goal"},
            {"id":"M-platform","kind":"module","statement":"The platform argument, developed separately.",
            "module":"platform","status":"supported","undeveloped":false,"uninstantiated":false,
            "away":{"module":"platform"}}],
        "links":[{"id":"L1","kind":"supported_by","from":"G1","to":"M-platform"}]
    })).map_err(|error| error.to_string())?;

    // A standalone crate has no sibling repositories. When supplied, the path
    // list must cover the complete release set exactly once.
    if let Some(paths) = std::env::var_os("CRITX_RELEASE_CASES") {
        let mut expected = std::collections::BTreeSet::from([
            "critx-guidelines",
            "critx-foundation",
            "regen",
            "critx-cert",
            "critx-workflow",
            "critx-integrations",
            "assurance",
        ]);
        let limits = w::JsonLimits::default();
        for path in std::env::split_paths(&paths) {
            let size = usize::try_from(std::fs::metadata(&path)?.len())?;
            assert!(size <= limits.max_bytes, "{}", path.display());
            let case = w::parse_bounded_json(&std::fs::read(&path)?, limits)?;
            let id = case
                .pointer("/case/id")
                .and_then(Value::as_str)
                .ok_or("missing case ID")?;
            assert!(expected.remove(id), "unexpected or repeated case {id}");
            validator
                .validate(&case)
                .map_err(|e| format!("{id}: {e}"))?;
            eprintln!("Validated release case {id}");
        }
        assert!(expected.is_empty(), "missing cases {expected:?}");
    }
    Ok(())
}

/// Verifies: FND-05-4.
#[test]
fn assurance_case_references_depend_on_node_kind() -> Result<(), Box<dyn std::error::Error>> {
    let schema: Value = serde_json::from_slice(contracts::ASSURANCE_CASE_SCHEMA)?;
    let validator = jsonschema::validator_for(&schema)?;
    let module = json!({"module":"mod_a"});
    let goal = json!({"module":"mod_a","goal":"G1"});
    for (kind, expected) in [
        ("module", Some(&module)),
        ("away_goal", Some(&goal)),
        ("goal", None),
        ("strategy", None),
        ("solution", None),
        ("context", None),
        ("assumption", None),
        ("justification", None),
    ] {
        for away in [
            None,
            Some(&module),
            Some(&goal),
            Some(&Value::Null),
            Some(&json!({})),
            Some(&json!({"goal":"G1"})),
            Some(&json!({"module":"mod_a","goal":null})),
            Some(&json!({"module":"mod_a","extra":true})),
            Some(&json!({"module":"mod_a","goal":"G1","extra":true})),
        ] {
            for claim in [false, true] {
                let mut node = json!({"id":"G1","kind":kind,"statement":"Argument","status":"planned",
                    "undeveloped":true,"uninstantiated":false});
                let fields = node.as_object_mut().ok_or("expected node")?;
                if claim {
                    fields.insert("claim_kind".into(), json!("design_goal"));
                }
                if let Some(reference) = away {
                    fields.insert("away".into(), reference.clone());
                }
                let case = json!({
                    "format":contracts::ASSURANCE_CASE_FORMAT,
                    "case":{"id":"demo","title":"Demo","subject":"Reader","root_goal":"G1",
                        "revision":{"number":1,"predecessor_sha256":null},"modules":[]},
                    "nodes":[node],"links":[]
                });
                assert_eq!(
                    validator.is_valid(&case),
                    away == expected && claim == (kind == "goal"),
                    "{node}"
                );
            }
        }
    }
    Ok(())
}

const SHARED_SCHEMAS: &[(&str, &[u8])] = &[
    (contracts::POLICY_FORMAT, contracts::POLICY_SCHEMA),
    (
        contracts::TEST_DISCOVERY_FORMAT,
        contracts::TEST_DISCOVERY_SCHEMA,
    ),
    (
        contracts::ASSURANCE_CASE_FORMAT,
        contracts::ASSURANCE_CASE_SCHEMA,
    ),
    (
        contracts::ASSURANCE_SET_FORMAT,
        contracts::ASSURANCE_SET_SCHEMA,
    ),
    (contracts::EXAMINATION_FORMAT, contracts::EXAMINATION_SCHEMA),
];

/// Verifies: FND-05-4.
#[test]
fn shared_contracts_are_closed_and_preserve_optional_fields()
-> Result<(), Box<dyn std::error::Error>> {
    let binding = json!({"key":"case.json","byte_len":564,"sha256":"a".repeat(64)});
    let samples = [
        (
            contracts::POLICY_FORMAT,
            "/criteria/0",
            json!({
                "release":"CritX Foundation", "parameters":{"limit":5},
                "metrics":{"n":{"source":"binding","path":"case.json","pointer":"/case/revision/number"}},
                "criteria":[{"id":"bound","check":"binding_matches","path":"case.json"},
                    {"id":"rev","check":"metric","expression":{"all":[{"metric":"n","op":"between",
                        "min":{"literal":1},"max":{"parameter":"limit"},"include_max":false}]}}]
            }),
        ),
        (
            contracts::TEST_DISCOVERY_FORMAT,
            "/suites/0/cases/0",
            json!({
                "producer":"nextest","suites":[{"suite":"protocol","status":"listed",
                    "cases":[{"classname":"schema","name":"closed","ignored":false}]}]
            }),
        ),
        (
            contracts::ASSURANCE_CASE_FORMAT,
            "/nodes/0",
            json!({
                "case":{"id":"demo","title":"Demo","subject":"Reader","root_goal":"G1",
                    "revision":{"number":1,"predecessor_sha256":null}},
                "nodes":[{"id":"G1","kind":"goal","statement":"Originals match.","status":"planned",
                    "undeveloped":true,"uninstantiated":false,"claim_kind":"design_goal"}],"links":[]
            }),
        ),
        (
            contracts::ASSURANCE_SET_FORMAT,
            "/cases/0",
            json!({
                "root":"demo","cases":[{"id":"demo","key":"case.json","byte_len":564,"sha256":"a".repeat(64)}]
            }),
        ),
        (
            contracts::EXAMINATION_FORMAT,
            "/obligations/0",
            json!({
                "purpose":"report","basis":"standalone","profile":null,"policy":null,"inventory":null,
                "checks":[],"expected":[{"id":"demo","binding":binding}],"subjects":[binding],
                "options":{"limits":{"max_files":10}},"readers":[{"id":"critx-cert","version":"0.3.0","build":"critx-cert@0.3.0"}],
                "checker":"critx-cert@0.3.0","obligations":[{"criterion":"native","check":null,"target":"case.json",
                    "required":true,"outcome":"pass","reason":"typed structure","evidence":[binding]}]
            }),
        ),
    ];
    for (id, nested, mut sample) in samples {
        let format = critx_protocol::formats()
            .find(|f| f.id == id)
            .ok_or("missing contract")?;
        assert_eq!(format.owner, "critx-protocol");
        assert!(SHARED_SCHEMAS.contains(&(id, format.schema)));
        let schema: Value = serde_json::from_slice(format.schema)?;
        assert_eq!(schema.get("$id").and_then(Value::as_str), Some(id));
        let validator = jsonschema::validator_for(&schema)?;
        assert!(!validator.is_valid(&sample));
        sample
            .as_object_mut()
            .ok_or("expected sample")?
            .insert("format".into(), json!(id));
        assert!(validator.is_valid(&sample), "{id}");
        assert!(matches!(
            critx_protocol::decode(id, &serde_json::to_vec(&sample)?, &w::Limits::default()),
            Err(w::Refusal {
                code: w::Code::UnsupportedFormat,
                ..
            })
        ));
        for pointer in ["", nested] {
            let mut bad = sample.clone();
            bad.pointer_mut(pointer)
                .and_then(Value::as_object_mut)
                .ok_or("missing object")?
                .insert("unexpected".into(), json!(true));
            assert!(!validator.is_valid(&bad), "{id} {pointer}");
        }
        *sample.get_mut("format").ok_or("missing format")? = json!("wrong/1");
        assert!(!validator.is_valid(&sample));
    }
    Ok(())
}
