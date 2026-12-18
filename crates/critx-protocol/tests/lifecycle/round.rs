use super::*;

const FORMAT: &str = p::ReleaseAuthorizationV2::FORMAT;
const ALLOW: &str = "multi-step-allow.json";
const DENY: &str = "row-deny.json";

#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
pub(super) fn samples(train: Option<&str>) -> Samples {
    let mut s = Samples::new();
    s.files.extend([
        (
            ALLOW,
            include_bytes!("../golden/lifecycle/multi-step-allow.json").to_vec(),
        ),
        (
            DENY,
            include_bytes!("../golden/lifecycle/row-deny.json").to_vec(),
        ),
    ]);
    s.set(
        "description.json",
        &json!({"format":"critx.release-description/1","id":"atlas","version":"1.4.0"}),
    );
    s.set(
        "lab.json",
        &json!({"destination":"archive","audience":"testers"}),
    );
    let mut plan = s.value("plan.json");
    plan["revision"] = json!(3);
    plan["predecessor"] = json!(s.reference("plan.json"));
    plan["scope"]["subjects"]
        .as_array_mut()
        .unwrap()
        .push(json!(Bytes::of(
            key("description.json"),
            &s.files["description.json"]
        )));
    if let Some(format) = train {
        s.set("train.json", &json!({"format":format}));
        plan["release"]["scope"] = json!("combined");
        plan["release"]["train"] = json!("train.json");
        plan["scope"]["outputs"]
            .as_array_mut()
            .unwrap()
            .push(json!("train.json"));
        s.snapshot(&[
            "train.json",
            "run.json",
            "exam.json",
            "candidate.json",
            "argument.json",
        ]);
    }
    s.set("child-plan.json", &plan);
    let mut d = s.value("decision.json");
    d["plan"] = json!(s.reference("child-plan.json"));
    s.set("decision.json", &d);
    s
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn sheet_answers_bind_the_promoted_originals_and_round_trip() {
    let mut s = samples(None);
    let entries = s.value("candidate.json")["entries"].clone();
    let members = json!([{"step":"deliver","entries":entries},{"step":"stage","entries":entries}]);
    let corrections = json!({"clause":"reviewed-fix","matches":[{"change":"rebuild-unpublished","step":"deliver","version":"1.4.0","destination":"archive","audience":"testers"}]});
    let sheet = json!({"number":7,"round":"atlas-14","batches":{"delivery":["stage","deliver"]},"members":members,"corrections":corrections});
    let mut a = json!({
        "format":FORMAT,"work_id":"release-1","id":"multi-step-answer","revision":1,
        "decision":s.reference("decision.json"),"candidate":s.reference("candidate.json"),"argument":s.reference("argument.json"),
        "round":"atlas-14","description":s.reference("description.json"),"environment":{"kind":"lab","binding":Bytes::of(key("lab.json"), &s.files["lab.json"])},
        "sheet":{"number":7,"sha256":sha256_hex(&json_bytes(&sheet))},"members":members,"corrections":corrections,
        "expires":"2026-10-10T12:00:00.11Z","authority":"release-owner","channel":"terminal",
        "instruction":"critx-workflow authorize atlas-14 --batch delivery@7 --corrections listed --allow","answered_at":"2026-10-10T12:00:00.1Z","answer":"allow"
    });
    for (file, deny) in [(ALLOW, false), (DENY, true)] {
        if deny {
            a["members"] = json!([members[0]]);
            a["corrections"] = json!("none");
            a["channel"] = json!("conversation");
            a["said_at"] = json!("2026-10-10T11:59:58Z");
            a["instruction"] = json!("Deny deliver on sheet 7 for atlas-14.\nKeep it private.");
            a["answer"] = json!("deny");
            a["id"] = json!("row-answer");
        }
        if let Some(dir) = std::env::var_os("CRITX_EXAMPLE_EXPORT") {
            std::fs::write(std::path::Path::new(&dir).join(file), json_bytes(&a)).unwrap();
            s.set(file, &a);
        }
        let checked = s.inspect(file, FORMAT).unwrap();
        assert_eq!(p::encode(&checked.record).unwrap(), json_bytes(&a));
        assert_eq!(checked.raw_sha256, checked.canonical_sha256);
    }
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn selected_rows_and_both_train_versions() {
    for train in ["critx.release-train/1", "critx.release-train/2"] {
        let mut s = samples(Some(train));
        let mut a = s.value(ALLOW);
        a["channel"] = json!("local-session");
        a["session"] = json!("studio-3");
        a["instruction"] = json!("Allow selected rows");
        a["train"] = json!(s.reference("train.json"));
        a["decision"] = json!(s.reference("decision.json"));
        s.set(ALLOW, &a);
        assert_eq!(
            p::encode(&s.inspect(ALLOW, FORMAT).unwrap().record).unwrap(),
            s.files[ALLOW]
        );
        a["session"] = json!("*");
        refuses(&a, Code::InvalidRelationship, "/session");
        a["session"] = json!("studio-3");
        a["train"]["unknown"] = json!(false);
        refuses(&a, Code::MalformedInput, "/train/unknown");
        a["train"].as_object_mut().unwrap().remove("unknown");
        a["train"]["format"] = json!("critx.release-train/3");
        s.set(ALLOW, &a);
        assert_eq!(s.inspect(ALLOW, FORMAT).unwrap_err().pointer, "/train");
    }
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn malformed_and_out_of_scope_answers_name_the_field() {
    let mut s = samples(None);
    let original = s.value(ALLOW);
    for (pointer, replacement, code) in [
        ("/bypass", Some(json!(true)), Code::MalformedInput),
        ("/batch", Some(json!("delivery")), Code::MalformedInput),
        ("/environment/binding", None, Code::MalformedInput),
        ("/members", Some(json!([])), Code::InvalidRelationship),
        ("/sheet/sha256", None, Code::MalformedInput),
        (
            "/expires",
            Some(json!("2026-10-10T12:00:00.099999Z")),
            Code::InvalidRelationship,
        ),
        (
            "/corrections/matches",
            Some(json!([])),
            Code::InvalidRelationship,
        ),
        (
            "/corrections/matches/0/step",
            Some(json!("unlisted")),
            Code::InvalidRelationship,
        ),
        (
            "/members/1/step",
            Some(json!("deliver")),
            Code::InvalidRelationship,
        ),
    ] {
        let mut bad = original.clone();
        let (parent, field) = pointer.rsplit_once('/').unwrap();
        let map = bad.pointer_mut(parent).unwrap().as_object_mut().unwrap();
        if let Some(v) = replacement {
            map.insert(field.into(), v);
        } else {
            map.remove(field);
        }
        refuses(&bad, code, pointer);
    }
    // Present in delivery, but not a member of the judged outgoing inventory.
    let mut bad = original.clone();
    bad["members"][0]["entries"][0] = json!(Bytes::of(key("report.json"), &s.files["report.json"]));
    s.set(ALLOW, &bad);
    assert_eq!(
        s.inspect(ALLOW, FORMAT).unwrap_err().pointer,
        "/members/0/entries/0"
    );
    // Right bytes at a different key are not the planned description.
    let mut bad = original;
    s.files
        .insert("other.json", s.files["description.json"].clone());
    bad["description"]["key"] = json!("other.json");
    s.set(ALLOW, &bad);
    assert_eq!(
        s.inspect(ALLOW, FORMAT).unwrap_err().pointer,
        "/description"
    );
}

#[expect(clippy::unwrap_used, reason = "J-TEST: expected refusal")]
fn refuses(answer: &Value, code: Code, pointer: &str) {
    let e = p::decode(FORMAT, &json_bytes(answer), &Limits::default()).unwrap_err();
    assert_eq!((e.code, e.pointer.as_str()), (code, pointer));
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn nested_objects_report_the_bad_field() {
    let s = samples(None);
    let original = s.value(ALLOW);
    for parent in [
        "/decision",
        "/description",
        "/candidate",
        "/argument",
        "/environment",
        "/environment/binding",
        "/sheet",
        "/members/0",
        "/members/0/entries/0",
        "/corrections",
        "/corrections/matches/0",
    ] {
        let mut bad = original.clone();
        bad.pointer_mut(parent).unwrap()["unknown"] = json!(false);
        refuses(&bad, Code::MalformedInput, &format!("{parent}/unknown"));
    }
    let mut bad = original;
    bad["corrections"]["matches"][0]["change"] = json!("a/../b");
    refuses(&bad, Code::MalformedInput, "/corrections/matches/0/change");
    bad = s.value(ALLOW);
    bad["environment"]["kind"] = json!("staging");
    refuses(&bad, Code::MalformedInput, "/environment/kind");
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn answer_scope_requires_identifiers_and_semver() {
    let original = samples(None).value(ALLOW);
    for pointer in [
        "/round",
        "/members/0/step",
        "/corrections/clause",
        "/corrections/matches/0/change",
        "/corrections/matches/0/step",
        "/corrections/matches/0/destination",
        "/corrections/matches/0/audience",
    ] {
        let mut bad = original.clone();
        *bad.pointer_mut(pointer).unwrap() = json!("*");
        refuses(&bad, Code::InvalidRelationship, pointer);
    }
    let mut bad = original;
    bad["corrections"]["matches"][0]["version"] = json!("1.*");
    refuses(
        &bad,
        Code::InvalidRelationship,
        "/corrections/matches/0/version",
    );
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn answer_times_are_shortest_utc_and_ordered() {
    let original = samples(None).value(DENY);
    for (pointer, value, code) in [
        (
            "/said_at",
            "2026-10-10T12:00:00.2Z",
            Code::InvalidRelationship,
        ),
        (
            "/answered_at",
            "2026-10-10T12:00:00.10Z",
            Code::InvalidRelationship,
        ),
        (
            "/said_at",
            "2026-10-10T11:59:58.0Z",
            Code::InvalidRelationship,
        ),
        (
            "/expires",
            "2026-10-10T12:00:00.110Z",
            Code::InvalidRelationship,
        ),
        ("/answered_at", "2026-10-10T12:00:00", Code::MalformedInput),
    ] {
        let mut bad = original.clone();
        *bad.pointer_mut(pointer).unwrap() = json!(value);
        refuses(&bad, code, pointer);
    }
    let mut equal = original;
    equal["said_at"] = equal["answered_at"].clone();
    p::decode(FORMAT, &json_bytes(&equal), &Limits::default()).unwrap();
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn answer_lists_are_strictly_ordered() {
    let original = samples(None).value(ALLOW);
    let mut bad = original.clone();
    bad["members"].as_array_mut().unwrap().reverse();
    refuses(&bad, Code::InvalidRelationship, "/members/1/step");

    let mut ordered = original;
    let entry = &mut ordered["members"][0]["entries"];
    let mut earlier = entry[0].clone();
    earlier["key"] = json!("archive.bin");
    entry.as_array_mut().unwrap().insert(0, earlier);
    let matches = &mut ordered["corrections"]["matches"];
    let mut later = matches[0].clone();
    later["change"] = json!("update-branch");
    matches.as_array_mut().unwrap().push(later);
    p::decode(FORMAT, &json_bytes(&ordered), &Limits::default()).unwrap();

    for (list, pointer) in [
        ("/members/0/entries", "/members/0/entries"),
        ("/corrections/matches", "/corrections/matches/1"),
    ] {
        let mut bad = ordered.clone();
        let rows = bad.pointer_mut(list).unwrap().as_array_mut().unwrap();
        rows.reverse();
        refuses(&bad, Code::InvalidRelationship, pointer);
        let rows = bad.pointer_mut(list).unwrap().as_array_mut().unwrap();
        rows[1] = rows[0].clone();
        refuses(&bad, Code::InvalidRelationship, pointer);
    }
}
