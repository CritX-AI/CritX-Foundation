//! Proof receipt shape and declared relationships, without proof assessment.
use critx_protocol::checks::*;
use critx_wire::{Digest, Limits};
fn binding(id: &str, format: &str, bytes: &[u8]) -> ArtifactBinding {
    ArtifactBinding {
        id: id.into(),
        format: format.into(),
        digest: Digest::from_bytes(bytes),
        bytes: bytes.len() as u64,
    }
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: mutate known fields of the native proof fixture"
)]
fn native_format_and_proof_disposition_require_strings() {
    use serde_json::{Value, json};
    let limits = Limits::default();
    let native = |value: &Value| {
        ProofReceipt::decode_native(
            &serde_json::to_vec(value).unwrap(),
            &limits,
            critx_wire::ReleaseBinding::Independent,
            &[],
        )
    };
    let standalone =
        |payload: &Value| ProofReceipt::decode(&serde_json::to_vec(payload).unwrap(), &limits);
    let good: Value = serde_json::from_slice(include_bytes!("golden/native-v2.json")).unwrap();
    let mut bad = good.clone();
    bad["format"] = json!({"critx-native/2": null});
    assert_eq!(
        native(&bad).unwrap_err().code,
        critx_wire::Code::MalformedInput
    );

    for (word, expected) in [
        ("proved", ProofDisposition::Proved),
        ("disproved", ProofDisposition::Disproved),
        ("unknown", ProofDisposition::Unknown),
        ("error", ProofDisposition::Error),
    ] {
        let mut envelope = good.clone();
        envelope["payload"]["disposition"] = json!(word);
        assert_eq!(
            standalone(&envelope["payload"]).unwrap().disposition,
            expected
        );
        assert_eq!(native(&envelope).unwrap().disposition, expected);

        envelope["payload"]["disposition"] = json!({(word): null});
        for (error, site) in [
            (
                standalone(&envelope["payload"]).unwrap_err(),
                "/disposition",
            ),
            (native(&envelope).unwrap_err(), "/payload/disposition"),
        ] {
            assert_eq!(error.code, critx_wire::Code::MalformedInput);
            assert_eq!(error.pointer, site);
        }
    }
}

#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn proof_receipt_refuses_inverted_times_and_undeclared_assumptions() {
    let raw = b"synthetic proof evidence";
    let source = binding("source", "text/1", raw);
    let assumption = binding("assumption", "text/1", raw);
    let mut proof = ProofReceipt {
        format: ProofReceipt::FORMAT.into(),
        id: "proof".into(),
        revision: 1,
        statement: source.clone(),
        model: None,
        assumptions: vec![assumption.clone()],
        theorems: vec!["theorem:synthetic".into()],
        tool: ProofTool {
            package: "rocq".into(),
            version: "synthetic-not-installed".into(),
            executable: source.clone(),
        },
        effective_configuration: source.digest.clone(),
        inputs: vec![source.clone()],
        outputs: vec![],
        logs: vec![],
        disposition: ProofDisposition::Proved,
        execution: ProofExecution {
            receipt: None,
            environment: source.clone(),
            isolation_profile: "fixture".into(),
            observation: Some(source.clone()),
            started_at_ms: Some(1),
            completed_at_ms: Some(2),
            assumptions_checked: vec![assumption.clone()],
            bounds: vec![],
            limitations: vec!["no proof tool executed".into()],
        },
        exclusions: vec![],
    };
    let bytes = proof.encode().unwrap();
    assert_eq!(
        ProofReceipt::decode(&bytes, &Limits::default()).unwrap(),
        proof
    );
    proof.execution.completed_at_ms = Some(0);
    assert!(proof.encode().is_err());
    proof.execution.completed_at_ms = Some(2);
    proof.assumptions.clear();
    assert!(proof.encode().is_err());
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn native_proof_requires_pinned_header_and_matching_typed_payload() {
    let mut v: serde_json::Value =
        serde_json::from_slice(include_bytes!("golden/native-v2.json")).unwrap();
    let run = |v: &serde_json::Value| {
        ProofReceipt::decode_native(
            &serde_json::to_vec(v).unwrap(),
            &Limits::default(),
            critx_wire::ReleaseBinding::Independent,
            &[],
        )
    };
    assert_eq!(run(&v).unwrap().id, "proof");
    let mut missing = v.clone();
    missing["payload"].as_object_mut().unwrap().remove("model");
    assert_eq!(run(&missing).unwrap_err().pointer, "/payload/model");
    let mut wrong = v.clone();
    wrong["schema"]["sha256"] = serde_json::json!("0".repeat(64));
    assert!(run(&wrong).is_err());
    v["record_id"] = serde_json::json!("other");
    assert_eq!(
        run(&v).unwrap_err().code,
        critx_protocol::Code::BindingMismatch
    );
    v["record_id"] = serde_json::json!("proof");
    v["payload"]["tool"]["executable"] =
        serde_json::json!(["input", "raw", v["payload"]["effective_configuration"], 0]);
    assert_eq!(run(&v).unwrap_err().pointer, "/payload/tool/executable");
    v["kind"] = serde_json::json!("other");
    assert!(run(&v).is_err());
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn typed_proof_errors_name_only_fixed_fields_and_indices() {
    let limits = Limits {
        json: critx_wire::JsonLimits {
            max_depth: 5,
            ..Default::default()
        },
        ..Default::default()
    };
    for hostile in ["spoof/~1", "4321"] {
        for (subtree, duplicate) in [("[[[[[0]]]]]", false), (r#"{"again":0,"again":1}"#, true)] {
            let raw = format!(r#"{{"inputs":[{{"{hostile}":{subtree}}}]}}"#);
            let native = format!(r#"{{"payload":{raw}}}"#);
            for (r, site) in [
                (
                    ProofReceipt::decode(raw.as_bytes(), &limits).unwrap_err(),
                    "/inputs/0",
                ),
                (
                    ProofReceipt::decode_native(
                        native.as_bytes(),
                        &limits,
                        critx_wire::ReleaseBinding::Independent,
                        &[],
                    )
                    .unwrap_err(),
                    "/payload/inputs/0",
                ),
            ] {
                assert!(!format!("{r:?} {r}").contains(hostile.split('/').next().unwrap()));
                if duplicate {
                    assert_eq!(r.pointer, site);
                } else {
                    assert_eq!(r.pointer, "/limits/json/max_depth");
                    assert_eq!(r.node_pointer.as_deref(), Some(site));
                }
            }
        }
    }
    let original: serde_json::Value =
        serde_json::from_slice(include_bytes!("golden/proof.json")).unwrap();
    for (field, value, at) in [
        ("digest", serde_json::json!("bad"), "/inputs/0/digest"),
        ("bytes", serde_json::json!(1.0), "/inputs/0/bytes"),
        ("spoof/~1", serde_json::json!(1), "/inputs/0"),
    ] {
        let mut v = original.clone();
        v["inputs"] = serde_json::json!([v["statement"]]);
        v["inputs"][0][field] = value;
        assert_eq!(ProofReceipt::from_payload(v).unwrap_err().pointer, at);
    }
}
