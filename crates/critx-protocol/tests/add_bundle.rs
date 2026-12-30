//! Assurance-Driven Design handoffs, including producer and offline reader boundaries.
use critx_protocol::{
    Action, Code, P, Refusal,
    add::{ADD_BUNDLE_FORMAT, ADD_BUNDLE_SCHEMA, AddBundle, AddGateStatus, MAX_ADD_BUNDLE_BYTES},
};
use critx_wire::{
    ArtifactSet, Limits, SealedArtifact, canonical_json_bytes, inventory_bytes, read_inventory,
    sha256_hex,
};
use serde_json::{Value, json};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
const GOLDEN: &str = include_str!("golden/add-bundle.json");

fn schema() -> Result<jsonschema::Validator> {
    Ok(jsonschema::validator_for(&serde_json::from_slice(
        ADD_BUNDLE_SCHEMA,
    )?)?)
}

fn record(key: &str, format: &str) -> Value {
    json!({"key":key, "byte_len":2, "sha256":sha256_hex(b"{}"), "format":format})
}

// Include every optional role, both review formats and evidence unique to a gate.
fn full() -> Result<Value> {
    let mut v: Value = serde_json::from_str(GOLDEN)?;
    let fields = v.as_object_mut().ok_or("expected a bundle")?;
    fields.insert(
        "repo_graph_overlay".into(),
        record("graph-overlay", "critx.repo-graph-overlay/1"),
    );
    fields.insert(
        "infra_inventory".into(),
        record("infra", critx_wire::INVENTORY_FORMAT),
    );
    fields.insert(
        "transformations".into(),
        json!([
            record("inputs", "regen.requirement-set/1"),
            record("outputs", "regen.outputs/1")
        ]),
    );
    fields.insert(
        "reviews".into(),
        json!([
            record("review", "critx.review/1"),
            record("verdict", "critx.critic-verdict/1")
        ]),
    );
    let evidence = v
        .pointer_mut("/gates/0/evidence")
        .and_then(Value::as_array_mut)
        .ok_or("missing evidence")?;
    evidence.push(json!({"key":"witness", "byte_len":1, "sha256":sha256_hex(b"W")}));
    Ok(v)
}

fn set(v: &mut Value, pointer: &str, replacement: Value) -> Result {
    *v.pointer_mut(pointer)
        .ok_or_else(|| format!("missing fixture member {pointer}"))? = replacement;
    Ok(())
}

fn refused<T>(result: P<T>, code: Code, pointer: &str) -> Result {
    let r = result
        .err()
        .ok_or_else(|| format!("accepted invalid input at {pointer}"))?;
    assert_eq!(r, Refusal::new(code, None, pointer));
    Ok(())
}

fn check_rejection(v: &Value, code: Code, at: &str) -> Result {
    refused(AddBundle::from_payload(v.clone()), code, at)?;
    refused(
        AddBundle::decode(&serde_json::to_vec(v)?, &Limits::default()),
        code,
        at,
    )
}

/// Verifies: FND-06-2.
#[test]
fn explicit_reader_round_trips_the_published_shape() -> Result {
    let validator = schema()?;
    let limits = Limits::default();
    assert_eq!(AddBundle::FORMAT, ADD_BUNDLE_FORMAT);
    assert!(critx_protocol::formats().any(|f| f.id == ADD_BUNDLE_FORMAT));
    assert!(
        !critx_protocol::REFERENCE_FORMATS
            .iter()
            .any(|(id, _)| *id == ADD_BUNDLE_FORMAT)
    );
    refused(
        critx_protocol::decode(ADD_BUNDLE_FORMAT, GOLDEN.as_bytes(), &limits),
        Code::UnsupportedFormat,
        "/format",
    )?;

    let mut set_case = full()?;
    set(
        &mut set_case,
        "/assurance_case/format",
        json!("critx.assurance-set/1"),
    )?;
    set(&mut set_case, "/revision", json!(u64::MAX))?;
    set(&mut set_case, "/id", json!("a".repeat(128)))?;
    set(&mut set_case, "/policy_version", json!("1.3.0+build.2"))?;
    for v in [serde_json::from_str(GOLDEN)?, full()?, set_case] {
        let bundle = AddBundle::from_payload(v.clone())?;
        let bytes = bundle.encode()?;
        assert_eq!(bytes, canonical_json_bytes(&v)?);
        assert!(validator.is_valid(&serde_json::from_slice(&bytes)?));
        assert_eq!(AddBundle::decode(&bytes, &limits)?, bundle);
    }
    let mut omitted: Value = serde_json::from_str(GOLDEN)?;
    let fields = omitted.as_object_mut().ok_or("expected object")?;
    fields.insert("transformations".into(), json!([]));
    fields.insert("reviews".into(), json!([]));
    assert_eq!(
        AddBundle::from_payload(omitted)?.encode()?,
        GOLDEN.as_bytes()
    );
    Ok(())
}

/// Verifies: FND-06-1.
#[test]
fn byte_and_json_limits_preserve_safe_locations() -> Result {
    let mut limits = Limits::default();
    let mut padded = GOLDEN.as_bytes().to_vec();
    padded.resize(MAX_ADD_BUNDLE_BYTES, b' ');
    let mut bundle = AddBundle::decode(&padded, &limits)?;
    padded.push(b' ');
    let cap = "/limits/add/max_bundle_bytes";
    refused(AddBundle::decode(&padded, &limits), Code::Limit, cap)?;
    let rule = &mut bundle.gates.first_mut().ok_or("missing gate")?.rule_id;
    rule.push_str(&"A".repeat(4096 - rule.len()));
    bundle.validate()?;
    bundle
        .gates
        .first_mut()
        .ok_or("missing gate")?
        .rule_id
        .push('A');
    assert_eq!(
        bundle.encode().err(),
        Some(Refusal::limit(
            "json/max_string_bytes",
            None,
            "/gates/0/rule_id"
        ))
    );
    let mut bundle = AddBundle::decode(GOLDEN.as_bytes(), &limits)?;
    let source = bundle.guidelines_lock.clone();
    let mut room = MAX_ADD_BUNDLE_BYTES - bundle.encode()?.len() - br#","note":"""#.len();
    let gate = bundle.gates.first_mut().ok_or("missing gate")?;
    // Reserve one byte in the note to cross just the canonical size ceiling.
    while room >= 4096 {
        let i = gate.evidence.len();
        let name = format!("z{i:04}/{}", vec!["a".repeat(124); 8].join("/"));
        let row = critx_wire::Bytes {
            key: critx_wire::Key::parse(&name)?,
            ..source.clone()
        };
        room -= canonical_json_bytes(&row)?.len() + 1;
        gate.evidence.push(row);
    }
    gate.note = Some("x".repeat(room));
    let bytes = bundle.encode()?;
    assert_eq!(bytes.len(), MAX_ADD_BUNDLE_BYTES);
    assert_eq!(AddBundle::decode(&bytes, &limits)?, bundle);
    bundle.gates.first_mut().ok_or("missing gate")?.note = Some("x".repeat(room + 1));
    refused(bundle.encode(), Code::Limit, cap)?;
    limits.json.max_bytes = GOLDEN.len();
    AddBundle::decode(GOLDEN.as_bytes(), &limits)?;
    limits.json.max_bytes -= 1;
    refused(
        AddBundle::decode(GOLDEN.as_bytes(), &limits),
        Code::Limit,
        "/limits/json/max_bytes",
    )?;

    let nested = br#"{"gates":[{"private/~1":[[0]]}]}"#;
    limits.json.max_depth = 3;
    let r = AddBundle::decode(nested, &limits)
        .err()
        .ok_or("depth limit ignored")?;
    assert_eq!(r, Refusal::limit("json/max_depth", None, "/gates/0"));
    assert_eq!(r.next, Action::SelectLess);
    assert!(!r.to_string().contains("private"));
    Ok(())
}

/// Verifies: FND-06-1.
#[test]
fn rejects_duplicate_keys_and_decimal_spellings() -> Result {
    let limits = Limits::default();
    for (input, at) in [
        (r#"{"id":"a","\u0069d":"b"}"#, "/id"),
        (
            r#"{"gates":[{"status":"pass","status":"unmet"}]}"#,
            "/gates/0/status",
        ),
        (r#"{"gates":[{"secret/~1":0,"secret/~1":1}]}"#, "/gates/0"),
    ] {
        refused(
            AddBundle::decode(input.as_bytes(), &limits),
            Code::MalformedInput,
            at,
        )?;
    }
    for spelling in ["1.0", "1e0", "18446744073709551616"] {
        let text = GOLDEN.replace(r#""revision":1"#, &format!(r#""revision":{spelling}"#));
        refused(
            AddBundle::decode(text.as_bytes(), &limits),
            Code::MalformedInput,
            "/revision",
        )?;
    }
    for at in [
        "/trace_summary/verified_count",
        "/repo_graph/byte_len",
        "/gates/0/evidence/0/byte_len",
    ] {
        let mut v = full()?;
        set(&mut v, at, json!(1.0))?;
        check_rejection(&v, Code::MalformedInput, at)?;
    }
    Ok(())
}

/// Verifies: FND-06-2.
#[test]
fn every_struct_requires_a_closed_object() -> Result {
    let validator = schema()?;
    for at in [
        "",
        "/trace_summary",
        "/authority_boundary",
        "/gates/0",
        "/gates/0/evidence/0",
        "/repo_graph",
    ] {
        let mut v = full()?;
        v.pointer_mut(at)
            .and_then(Value::as_object_mut)
            .ok_or("missing object")?
            .insert("secret/~1".into(), json!(true));
        assert!(!validator.is_valid(&v));
        check_rejection(&v, Code::MalformedInput, at)?;
    }
    for (at, value) in [
        ("", json!([])),
        ("/trace_summary", json!([2, 2, 1, 0, 0])),
        ("/authority_boundary", json!([false, false])),
        (
            "/gates/0",
            json!(["CX-ADD-CHALLENGE", "pass", [], "reason"]),
        ),
        ("/gates/0/status", json!({"pass":null})),
        ("/gates/0/evidence/0", json!([1, "a", "0".repeat(64)])),
        (
            "/repo_graph",
            json!([1, "critx.repo-graph/2", "a", "0".repeat(64)]),
        ),
        ("/repo_graph_overlay", Value::Null),
        ("/infra_inventory", Value::Null),
        ("/revision", json!(0)),
    ] {
        let mut v = full()?;
        set(&mut v, at, value)?;
        assert!(!validator.is_valid(&v));
        check_rejection(
            &v,
            Code::MalformedInput,
            if at.is_empty() { "/format" } else { at },
        )?;
    }
    Ok(())
}

/// Verifies: FND-06-2.
#[test]
fn identifiers_policy_and_record_roles_are_checked() -> Result {
    let validator = schema()?;
    let mut wrong = full()?;
    set(&mut wrong, "/format", json!("critx.add-bundle/3"))?;
    check_rejection(&wrong, Code::UnsupportedFormat, "/format")?;
    assert!(!validator.is_valid(&wrong));
    for (at, values) in [
        ("/id", vec!["", ".", "..", "a/b", "é", &"a".repeat(129)]),
        (
            "/policy_version",
            vec!["1.2.99", "1.3.0-rc.1", "01.3.0", "1.3", "2.0.0-01"],
        ),
        ("/assurance_case/format", vec!["critx.assurance-case/1"]),
        (
            "/repo_graph/format",
            vec!["critx.repo-graph/1", "critx.repo-graph-overlay/1"],
        ),
        (
            "/repo_graph_overlay/format",
            vec!["critx.repo-graph/2", "critx.repo-graph-forge/1"],
        ),
        ("/infra_inventory/format", vec!["critx.inventory/2"]),
        ("/transformations/0/format", vec!["", "bad format"]),
        ("/reviews/1/format", vec!["critx.review/2"]),
        (
            "/gates/0/rule_id",
            vec!["CX-ADD-", "CX-ADD-a", "CX-ADD-CLAIM_FIRST", "OTHER"],
        ),
        ("/gates/0/status", vec!["Pass", "unknown"]),
    ] {
        for value in values {
            let mut v = full()?;
            set(&mut v, at, json!(value))?;
            assert!(!validator.is_valid(&v), "{at} accepted {value}");
            check_rejection(&v, Code::MalformedInput, at)?;
        }
    }
    Ok(())
}

/// Verifies: FND-06-3.
#[test]
fn gate_and_binding_lists_require_strict_order() -> Result {
    for at in [
        "/gates",
        "/gates/0/evidence",
        "/transformations",
        "/reviews",
    ] {
        let mut v = full()?;
        let rows = v
            .pointer_mut(at)
            .and_then(Value::as_array_mut)
            .ok_or("missing rows")?;
        rows.reverse();
        check_rejection(&v, Code::InvalidRelationship, at)?;
        let first = v.pointer(&format!("{at}/0")).ok_or("missing row")?.clone();
        set(&mut v, &format!("{at}/1"), first)?;
        check_rejection(&v, Code::InvalidRelationship, at)?;
    }
    let validator = schema()?;
    for n in [0, 1, 64, 65] {
        let rows: Vec<_> = (0..n)
            .map(|i| {
                json!({
                    "rule_id":format!("CX-ADD-R{i:02}"), "status":"unmet", "evidence":[]
                })
            })
            .collect();
        let mut v = full()?;
        set(&mut v, "/gates", json!(rows))?;
        let valid = matches!(n, 1 | 64);
        assert_eq!(validator.is_valid(&v), valid);
        if valid {
            AddBundle::from_payload(v)?;
        } else if n == 65 {
            assert_eq!(
                AddBundle::from_payload(v).err(),
                Some(Refusal::limit("add/max_gates", None, "/gates"))
            );
        } else {
            check_rejection(&v, Code::MalformedInput, "/gates")?;
        }
    }
    Ok(())
}

/// Verifies: FND-06-3.
#[test]
fn deferral_needs_a_bounded_justification() -> Result {
    let validator = schema()?;
    let mut bundle = AddBundle::from_payload(full()?)?;
    let gate = bundle.gates.first_mut().ok_or("missing gate")?;
    gate.status = AddGateStatus::Deferred;
    let at = "/gates/0/note";
    for note in [None, Some("later"), Some("J-DEFERRED:missing space")] {
        bundle.gates.first_mut().ok_or("missing gate")?.note = note.map(str::to_owned);
        let v = serde_json::to_value(&bundle)?;
        assert!(!validator.is_valid(&v));
        check_rejection(&v, Code::InvalidRelationship, at)?;
    }
    bundle.gates.first_mut().ok_or("missing gate")?.note = Some("J-DEFERRED: Await review".into());
    let bytes = bundle.encode()?;
    assert!(validator.is_valid(&serde_json::from_slice(&bytes)?));
    assert_eq!(AddBundle::decode(&bytes, &Limits::default())?, bundle);

    let mut v = serde_json::to_value(bundle)?;
    set(&mut v, "/gates/0/status", json!("unmet"))?;
    for note in [
        Value::Null,
        json!(""),
        json!(" "),
        json!(" x"),
        json!("x "),
        json!("a\nb"),
        json!("x\u{85}y"),
    ] {
        set(&mut v, at, note)?;
        assert!(!validator.is_valid(&v));
        check_rejection(&v, Code::MalformedInput, at)?;
    }
    set(&mut v, at, json!("é".repeat(2048)))?;
    AddBundle::from_payload(v.clone())?;
    set(&mut v, at, json!("é".repeat(2048) + "x"))?;
    let limit = Refusal::limit("json/max_string_bytes", None, at);
    assert_eq!(
        AddBundle::from_payload(v.clone()).err(),
        Some(limit.clone())
    );
    assert_eq!(
        AddBundle::decode(&serde_json::to_vec(&v)?, &Limits::default()).err(),
        Some(limit)
    );
    Ok(())
}

/// Verifies: FND-06-3.
#[test]
fn trace_counts_constrain_only_the_corresponding_pass() -> Result {
    let validator = schema()?;
    for name in ["implemented_count", "verified_count"] {
        let mut v = full()?;
        let at = format!("/trace_summary/{name}");
        set(&mut v, &at, json!(3))?;
        check_rejection(&v, Code::InvalidRelationship, &at)?;
        set(&mut v, &at, json!(0))?;
        check_rejection(&v, Code::InvalidRelationship, "/gates")?;
        set(&mut v, "/gates/1/status", json!("unmet"))?;
        AddBundle::from_payload(v)?;
    }
    let mut empty = full()?;
    for name in ["requirements_total", "implemented_count", "verified_count"] {
        set(&mut empty, &format!("/trace_summary/{name}"), json!(0))?;
    }
    check_rejection(&empty, Code::InvalidRelationship, "/gates")?;
    for (name, row) in [("unresolved_challenges", 0), ("stale_overlay_notes", 1)] {
        let mut v = full()?;
        set(&mut v, &format!("/trace_summary/{name}"), json!(1))?;
        assert!(!validator.is_valid(&v));
        check_rejection(&v, Code::InvalidRelationship, "/gates")?;
        set(&mut v, &format!("/gates/{row}/status"), json!("unmet"))?;
        assert!(validator.is_valid(&v));
        AddBundle::from_payload(v)?;
    }
    Ok(())
}

/// Verifies: FND-06-4.
#[test]
fn one_original_per_key_across_all_roles() -> Result {
    let limits = Limits::default();
    let bundle = AddBundle::from_payload(full()?)?;
    let entries = bundle.all_bindings()?;
    assert_eq!(
        entries.iter().map(|b| b.key.as_str()).collect::<Vec<_>>(),
        [
            "Cargo.toml",
            "assurance-case.json",
            "critx-guidelines.lock",
            "graph-overlay",
            "infra",
            "inputs",
            "outputs",
            "repo-graph.json",
            "review",
            "src/lib.rs",
            "verdict",
            "witness"
        ]
    );
    let bytes = inventory_bytes(&entries, &limits)?;
    assert_eq!(read_inventory(&bytes, &limits)?, entries);
    for (field, value) in [("sha256", json!("a".repeat(64))), ("byte_len", json!(0))] {
        let mut v = full()?;
        set(&mut v, &format!("/gates/0/evidence/0/{field}"), value)?;
        check_rejection(&v, Code::InvalidRelationship, "/gates/0/evidence/0")?;
    }
    let mut conflicting = bundle.clone();
    conflicting.repo_graph.key = conflicting.guidelines_lock.key.clone();
    refused(
        conflicting.all_bindings(),
        Code::InvalidRelationship,
        "/repo_graph",
    )?;
    refused(
        conflicting.encode(),
        Code::InvalidRelationship,
        "/repo_graph",
    )?;

    let mut role_collision = bundle.clone();
    role_collision.repo_graph.key = role_collision.assurance_case.key.clone();
    role_collision.repo_graph.byte_len = role_collision.assurance_case.byte_len;
    role_collision.repo_graph.sha256 = role_collision.assurance_case.sha256.clone();
    let role_json = serde_json::to_value(&role_collision)?;
    check_rejection(&role_json, Code::InvalidRelationship, "/repo_graph")?;
    refused(
        role_collision.validate(),
        Code::InvalidRelationship,
        "/repo_graph",
    )?;
    refused(
        role_collision.encode(),
        Code::InvalidRelationship,
        "/repo_graph",
    )?;
    refused(
        role_collision.all_bindings(),
        Code::InvalidRelationship,
        "/repo_graph",
    )?;

    let mut lock_collision = bundle.clone();
    lock_collision.repo_graph.key = lock_collision.guidelines_lock.key.clone();
    lock_collision.repo_graph.byte_len = lock_collision.guidelines_lock.byte_len;
    lock_collision.repo_graph.sha256 = lock_collision.guidelines_lock.sha256.clone();
    check_rejection(
        &serde_json::to_value(&lock_collision)?,
        Code::InvalidRelationship,
        "/repo_graph",
    )?;

    let mut invalid = bundle;
    invalid
        .transformations
        .first_mut()
        .ok_or("missing reference")?
        .format
        .clear();
    refused(
        invalid.validate(),
        Code::MalformedInput,
        "/transformations/0/format",
    )?;
    Ok(())
}

/// Verifies: FND-06-4.
#[test]
fn projected_bindings_detect_an_equal_length_substitution() -> Result {
    let limits = Limits::default();
    let bundle = AddBundle::decode(GOLDEN.as_bytes(), &limits)?;
    let entries = bundle.all_bindings()?;
    let check = |case: &[u8]| -> P<()> {
        let originals = ArtifactSet::new(
            &[
                SealedArtifact {
                    key: "assurance-case.json",
                    bytes: case,
                },
                SealedArtifact {
                    key: "critx-guidelines.lock",
                    bytes: include_bytes!("golden/add/critx-guidelines.lock"),
                },
                SealedArtifact {
                    key: "repo-graph.json",
                    bytes: include_bytes!("golden/repo-graph.json"),
                },
                SealedArtifact {
                    key: "Cargo.toml",
                    bytes: include_bytes!("golden/add/Cargo.toml.txt"),
                },
                SealedArtifact {
                    key: "src/lib.rs",
                    bytes: include_bytes!("golden/add/src/lib.rs"),
                },
            ],
            limits.artifacts,
        )?;
        for binding in &entries {
            originals.bind_bytes(binding)?;
        }
        Ok(())
    };
    check(include_bytes!("golden/add/assurance-case.json"))?;
    let r = check(br#"{"case":[]}"#)
        .err()
        .ok_or("credited a different case")?;
    assert_eq!(r.code, Code::BindingMismatch);
    assert_eq!(r.key, Some(bundle.assurance_case.key));
    assert_eq!(r.pointer, "/sha256");
    Ok(())
}

/// Verifies: FND-06-5.
#[test]
fn passing_gates_never_authorize_acceptance_or_release() -> Result {
    let validator = schema()?;
    let mut bundle = AddBundle::from_payload(full()?)?;
    assert!(
        bundle
            .gates
            .iter()
            .all(|gate| gate.status == AddGateStatus::Pass)
    );
    for (domain, release) in [(true, false), (false, true), (true, true)] {
        bundle.authority_boundary.domain_acceptance = domain;
        bundle.authority_boundary.release_authorized = release;
        let v = serde_json::to_value(&bundle)?;
        assert!(!validator.is_valid(&v));
        let at = "/authority_boundary";
        check_rejection(&v, Code::InvalidRelationship, at)?;
        refused(bundle.validate(), Code::InvalidRelationship, at)?;
        refused(bundle.encode(), Code::InvalidRelationship, at)?;
        refused(bundle.all_bindings(), Code::InvalidRelationship, at)?;
    }
    for field in ["domain_acceptance", "release_authorized"] {
        let mut v = full()?;
        v.get_mut("authority_boundary")
            .and_then(Value::as_object_mut)
            .ok_or("missing boundary")?
            .remove(field);
        assert!(!validator.is_valid(&v));
        check_rejection(
            &v,
            Code::MalformedInput,
            &format!("/authority_boundary/{field}"),
        )?;
    }
    let mut missing = full()?;
    missing
        .as_object_mut()
        .ok_or("missing bundle")?
        .remove("authority_boundary");
    assert!(!validator.is_valid(&missing));
    check_rejection(&missing, Code::MalformedInput, "/authority_boundary")?;
    Ok(())
}

/// Verifies: FND-06-4.
#[test]
fn one_gate_binds_three_kinds_of_evidence() -> Result {
    let limits = Limits::default();
    let mut bundle = AddBundle::decode(GOLDEN.as_bytes(), &limits)?;
    let originals = [
        (
            "equivalence.json",
            include_bytes!("golden/instrumentation-equivalence.json").as_slice(),
        ),
        (
            "measurement.json",
            include_bytes!("golden/target-measurement.json").as_slice(),
        ),
        (
            "recipe.json",
            include_bytes!("golden/verification-recipe.json").as_slice(),
        ),
    ];
    let gate = bundle.gates.first_mut().ok_or("missing gate")?;
    for (key, bytes) in originals {
        gate.evidence.push(critx_wire::Bytes {
            key: critx_wire::Key::parse(key)?,
            byte_len: bytes.len() as u64,
            sha256: sha256_hex(bytes),
        });
    }
    let decoded = AddBundle::decode(&bundle.encode()?, &limits)?;
    let entries = decoded.all_bindings()?;
    assert_eq!(entries.len(), 8);
    for (key, bytes) in originals {
        let binding = entries
            .iter()
            .find(|b| b.key.as_str() == key)
            .ok_or("missing evidence")?;
        assert_eq!(
            (binding.byte_len, &binding.sha256),
            (bytes.len() as u64, &sha256_hex(bytes))
        );
    }
    Ok(())
}
