//! Original-byte and cross-view regression cases for the lifecycle readers.
use critx_protocol as p;
use critx_wire::{
    ArtifactSet, Bytes, Key, Limits, RecordRef, SealedArtifact, canonical_json_bytes,
    inventory_bytes, sha256_hex,
};
use p::{Code, ViewId};
use serde_json::{Value, json};
use std::collections::BTreeMap;
#[path = "lifecycle/round.rs"]
mod round;
const SUBJECT: &str = "repo/src/lib.rs";
const BASELINE: &[u8] = include_bytes!("golden/lifecycle/baseline-lib.rs.txt");
const DELIVERY: &[u8] = include_bytes!("golden/lifecycle/delivery-lib.rs.txt");
macro_rules! originals {
    ($($file:literal),+ $(,)?) => {
        [$(($file, include_bytes!(concat!("golden/lifecycle/", $file)).to_vec())),+]
    };
}
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn key(k: &str) -> Key {
    Key::parse(k).unwrap()
}
fn binding(k: &str, b: &[u8], format: &str) -> RecordRef {
    RecordRef {
        key: key(k),
        format: format.into(),
        byte_len: b.len() as u64,
        sha256: sha256_hex(b),
    }
}
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn json_bytes(v: &Value) -> Vec<u8> {
    canonical_json_bytes(v).unwrap()
}
struct Samples {
    files: BTreeMap<&'static str, Vec<u8>>,
    baseline: Option<&'static [u8]>,
    delivery: &'static [u8],
    implementation_input: Option<&'static [u8]>,
}
impl Samples {
    fn new() -> Self {
        let files = originals!(
            "profile.json",
            "plan-r1.json",
            "plan.json",
            "inputs.json",
            "run.json",
            "critic-run.json",
            "answer.json",
            "critic-verdict.json",
            "decision.json",
            "release-authorization.json",
            "description.json",
            "lab.json",
            "multi-step-allow.json",
            "row-deny.json",
            "candidate.json",
            "snapshot.json",
            "critic-inputs.json",
            "implementation.json",
            "implementation-inputs.json",
            "family-map.json",
            "report.json",
            "tool.toml",
            "policy.json",
            "native.json",
            "implementation-native.json",
            "guidelines.lock",
            "instruction",
            "exam.json",
            "argument.json",
            "review.json"
        )
        .into_iter()
        .collect();
        Self {
            files,
            baseline: Some(BASELINE),
            delivery: DELIVERY,
            implementation_input: Some(BASELINE),
        }
    }
    #[expect(
        clippy::indexing_slicing,
        clippy::unwrap_used,
        reason = "J-TEST: assertions require valid fixtures"
    )]
    fn value(&self, k: &str) -> Value {
        serde_json::from_slice(&self.files[k]).unwrap()
    }
    fn set(&mut self, k: &'static str, v: &Value) {
        self.files.insert(k, json_bytes(v));
    }
    #[expect(
        clippy::indexing_slicing,
        clippy::unwrap_used,
        reason = "J-TEST: assertions require valid fixtures"
    )]
    fn reference(&self, k: &str) -> RecordRef {
        binding(k, &self.files[k], self.value(k)["format"].as_str().unwrap())
    }
    fn artifacts<'a>(&'a self, subject: Option<&'a [u8]>) -> Vec<SealedArtifact<'a>> {
        self.files
            .iter()
            .map(|(&key, b)| SealedArtifact { key, bytes: b })
            .chain(subject.map(|bytes| SealedArtifact {
                key: SUBJECT,
                bytes,
            }))
            .collect()
    }
    #[expect(
        clippy::unwrap_used,
        reason = "J-TEST: assertions require valid fixtures"
    )]
    fn set_with<'a>(&'a self, subject: Option<&'a [u8]>) -> ArtifactSet<'a> {
        let mut items = self.artifacts(subject);
        p::add_installed_profiles(&mut items);
        ArtifactSet::new(&items, Limits::default().artifacts).unwrap()
    }
    fn inspect(&self, k: &str, id: &str) -> p::P<p::Checked<p::Record>> {
        let v = self.views();
        p::validate(id, (ViewId::Delivery, &key(k)), &v, &Limits::default())
    }
    fn views(&self) -> p::BindingViews<'_> {
        let mut v = p::BindingViews::default();
        v.sets
            .insert(ViewId::Delivery, self.set_with(Some(self.delivery)));
        for key_str in ["plan.json", "child-plan.json"] {
            v.sets
                .insert(ViewId::Baseline(key(key_str)), self.set_with(self.baseline));
        }
        for key_str in [
            "run.json",
            "critic-run.json",
            "build.json",
            "historical.json",
            "implementation.json",
        ] {
            v.sets.insert(
                ViewId::Attempt(key(key_str)),
                self.set_with(Some(if key_str == "historical.json" {
                    BASELINE
                } else {
                    DELIVERY
                })),
            );
        }
        if let Some(input) = self.implementation_input {
            v.sets.insert(
                ViewId::AttemptInputs(key("implementation.json")),
                self.set_with(Some(input)),
            );
        }
        if self.files.contains_key("sibling-plan.json") {
            v.other_plans.push(self.reference("sibling-plan.json"));
        }
        if self.files.contains_key("sibling-verdict.json") {
            v.other_verdicts
                .push(self.reference("sibling-verdict.json"));
        }
        if self.files.contains_key("fork.json") {
            v.other_decisions.push(self.reference("fork.json"));
        }
        v
    }
    #[expect(
        clippy::indexing_slicing,
        clippy::unwrap_used,
        reason = "J-TEST: assertions require valid fixtures"
    )]
    fn snapshot(&mut self, keys: &[&str]) {
        let all: std::collections::BTreeSet<_> = keys
            .iter()
            .copied()
            .chain(["implementation.json", "review.json", "report.json"])
            .collect();
        let mut entries: Vec<_> = all
            .iter()
            .map(|k| Bytes::of(key(k), &self.files[*k]))
            .collect();
        entries.push(Bytes::of(key(SUBJECT), self.delivery));
        self.files.insert(
            "snapshot.json",
            inventory_bytes(&entries, &Limits::default()).unwrap(),
        );
        let mut d = self.value("decision.json");
        d["snapshot"] = json!(self.reference("snapshot.json"));
        self.set("decision.json", &d);
    }
}
const LIFECYCLE: &[(&str, &str)] = &[
    ("plan.json", p::Plan::FORMAT),
    ("run.json", p::Run::FORMAT),
    ("decision.json", p::Decision::FORMAT),
    ("profile.json", p::Profile::FORMAT),
    ("critic-verdict.json", p::CriticVerdict::FORMAT),
    (
        "release-authorization.json",
        p::ReleaseAuthorization::FORMAT,
    ),
    ("multi-step-allow.json", p::ReleaseAuthorizationV2::FORMAT),
];
#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn golden_originals_bind_round_trip_and_refuse_unknown_fields() {
    let mut s = Samples::new();
    for &(file, id) in LIFECYCLE {
        let good = s.inspect(file, id).unwrap();
        assert_eq!(p::encode(&good.record).unwrap(), s.files[file]);
        assert_eq!(good.raw_sha256, good.canonical_sha256);
        let mut v = s.value(file);
        v["unknown/field"] = json!(false);
        let bad = p::decode(id, &json_bytes(&v), &Limits::default()).unwrap_err();
        assert_eq!(bad.pointer, "/unknown~1field");
        let mut v = s.value(file);
        v["x`, y`/\n~"] = json!(false);
        let bad = p::decode(id, &json_bytes(&v), &Limits::default()).unwrap_err();
        assert_eq!(bad.pointer, "/x`, y`~1\n~0");
        assert!(!bad.to_string().contains('\n'));
    }
    let mut p = s.value("plan.json");
    p.as_object_mut().unwrap().remove("predecessor");
    s.set("plan.json", &p);
    assert_eq!(
        s.inspect("plan.json", p::Plan::FORMAT).unwrap_err().pointer,
        "/predecessor"
    );
}
/// Verifies: FND-05-1. Only the answer bound by the named critic attempt counts.
#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn revise_cannot_be_recorded_or_consumed_as_approve() {
    let mut s = Samples::new();
    let plan = s.reference("plan.json");
    let orig = s.value("critic-verdict.json");
    let mut build = s.value("run.json");
    build["id"] = json!("build");
    build["role"] = json!("build");
    build["dispatch_basis"] = json!(s.reference("critic-verdict.json"));
    s.set("build.json", &build);
    s.inspect("build.json", p::Run::FORMAT).unwrap();
    let mut old = build.clone();
    old["plan"] = json!(s.reference("plan-r1.json"));
    s.set("build.json", &old);
    assert_eq!(
        s.inspect("build.json", p::Run::FORMAT).unwrap_err().pointer,
        "/dispatch_basis"
    );
    let findings =
        json!([{"id":"F1","target":"plan","issue":"Missing check","action":"Add check"}]);
    let answer = json!({"verdict":"revise","findings":findings});
    s.set("answer.json", &answer);
    let mut cr = s.value("critic-run.json");
    cr["outputs"] = json!([Bytes::of(key("answer.json"), &s.files["answer.json"])]);
    s.set("critic-run.json", &cr);
    let mut v = orig;
    v["critic_run"] = json!(s.reference("critic-run.json"));
    v["findings"] = findings;
    s.set("critic-verdict.json", &v);
    assert_eq!(
        s.inspect("critic-verdict.json", p::CriticVerdict::FORMAT)
            .unwrap_err()
            .pointer,
        "/verdict"
    );
    v["verdict"] = json!("revise");
    s.set("critic-verdict.json", &v);
    s.inspect("critic-verdict.json", p::CriticVerdict::FORMAT)
        .unwrap();
    build["dispatch_basis"] = json!(s.reference("critic-verdict.json"));
    s.set("build.json", &build);
    assert_eq!(
        s.inspect("build.json", p::Run::FORMAT).unwrap_err().pointer,
        "/dispatch_basis"
    );
    assert_eq!(s.reference("plan.json"), plan);
}
/// Verifies: FND-01-3, FND-05-2. A newer B run cannot replace the selected A run.
#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn judge_baseline_and_selected_attempt_against_delivery() {
    let mut s = Samples::new();
    s.inspect("decision.json", p::Decision::FORMAT).unwrap();
    s.baseline = None;
    let err = s.inspect("decision.json", p::Decision::FORMAT).unwrap_err();
    assert_eq!(
        (err.code, err.key, err.pointer),
        (
            Code::MissingArtifact,
            Some(key(SUBJECT)),
            "/scope/subjects/0".into()
        )
    );
    s.baseline = Some(BASELINE);
    s.delivery = BASELINE;
    assert_eq!(
        s.inspect("decision.json", p::Decision::FORMAT)
            .unwrap_err()
            .code,
        Code::BindingMismatch
    );
    s.delivery = DELIVERY;
    let mut old = s.value("run.json");
    old["id"] = json!("old");
    old["outputs"] = json!([Bytes::of(key(SUBJECT), BASELINE)]);
    s.set("historical.json", &old);
    s.snapshot(&[
        "exam.json",
        "run.json",
        "historical.json",
        "argument.json",
        "candidate.json",
    ]);
    s.inspect("decision.json", p::Decision::FORMAT).unwrap();
    let mut d = s.value("decision.json");
    d["results"]["AC-1"]["support"][1] = json!(s.reference("historical.json"));
    s.set("decision.json", &d);
    let e = s.inspect("decision.json", p::Decision::FORMAT).unwrap_err();
    assert_eq!(
        (e.code, e.pointer),
        (Code::BindingMismatch, "/outputs/0".into())
    );
}
#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn successor_changes_only_pending_owner_results() {
    let mut s = Samples::new();
    let mut p = s.value("plan.json");
    let mut owner = p["criteria"][0].clone();
    owner["id"] = json!("AC-2");
    owner["basis"] = json!("owner");
    owner["checks"] = json!([]);
    p["criteria"].as_array_mut().unwrap().push(owner);
    s.set("plan.json", &p);
    let mut d = s.value("decision.json");
    d["plan"] = json!(s.reference("plan.json"));
    d["results"]["AC-1"]["support"]
        .as_array_mut()
        .unwrap()
        .truncate(1);
    d["results"]["AC-2"] = json!({"status":"pending","support":[]});
    d["state"] = json!("awaiting_acceptance");
    s.set("decision.json", &d);
    s.inspect("decision.json", p::Decision::FORMAT).unwrap();
    d["revision"] = json!(2);
    d["predecessor"] = json!(s.reference("decision.json"));
    d["owner_input"] = json!(Bytes::of(key("instruction"), &s.files["instruction"]));
    d["results"]["AC-2"]["status"] = json!("accepted_by_owner");
    d["state"] = json!("fulfilled");
    s.set("successor.json", &d);
    s.inspect("successor.json", p::Decision::FORMAT).unwrap();
    let mut fork = d.clone();
    fork["results"]["AC-2"]["status"] = json!("rejected_by_owner");
    fork["state"] = json!("rejected");
    s.set("fork.json", &fork);
    assert_eq!(
        s.inspect("successor.json", p::Decision::FORMAT)
            .unwrap_err()
            .pointer,
        "/predecessor"
    );
    s.files.remove("fork.json");
    d["results"]["AC-1"]["reason"] = json!("changed after owner input");
    s.set("successor.json", &d);
    assert_eq!(
        s.inspect("successor.json", p::Decision::FORMAT)
            .unwrap_err()
            .pointer,
        "/results/AC-1"
    );
}
/// Verifies: FND-05-3. A different key in the same snapshot cannot fill the candidate role.
#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn authorization_uses_promoted_plan_role_keys() {
    let mut s = Samples::new();
    s.files
        .insert("another.json", s.files["candidate.json"].clone());
    s.snapshot(&[
        "run.json",
        "critic-verdict.json",
        "candidate.json",
        "another.json",
        "argument.json",
        "exam.json",
    ]);
    let mut a = s.value("release-authorization.json");
    a["decision"] = json!(s.reference("decision.json"));
    a["candidate"] = json!(s.reference("another.json"));
    s.set("release-authorization.json", &a);
    assert_eq!(
        s.inspect(
            "release-authorization.json",
            p::ReleaseAuthorization::FORMAT
        )
        .unwrap_err()
        .pointer,
        "/candidate"
    );
}
#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn installed_profiles_and_planless_selection() {
    let mut s = Samples::new();
    for (installed, bytes) in p::BUILTIN_PROFILES {
        let c = s.inspect(installed, p::Profile::FORMAT).unwrap();
        assert_eq!(p::encode(&c.record).unwrap(), *bytes);
        let p::Record::Profile(p) = c.record else {
            unreachable!()
        };
        assert_eq!(
            format!(".critx/installed/profiles/{}/{}.json", p.name, p.version),
            *installed
        );
    }
    let mut r = s.value("run.json");
    let mut ctx = s.value("plan.json")["context"].clone();
    ctx["risk_class"] = json!("routine");
    ctx["release_type"] = json!("development");
    let (installed, bytes) = p::BUILTIN_PROFILES[0];
    let quick = binding(installed, bytes, p::Profile::FORMAT);
    ctx["profile"] = json!(quick);
    r.as_object_mut().unwrap().remove("plan");
    r["context"] = ctx;
    r.as_object_mut().unwrap().remove("cell_id");
    r.as_object_mut().unwrap().remove("stage_id");
    s.set("run.json", &r);
    s.inspect("run.json", p::Run::FORMAT).unwrap();
    r["selection"]["policy"] = json!("unbound");
    s.set("run.json", &r);
    assert_eq!(
        s.inspect("run.json", p::Run::FORMAT).unwrap_err().pointer,
        "/selection/policy"
    );
    r["selection"]["policy"] = json!("policy.json");
    r["context"]["profile"] = json!(binding(
        p::BUILTIN_PROFILES[1].0,
        p::BUILTIN_PROFILES[1].1,
        p::Profile::FORMAT
    ));
    s.set("run.json", &r);
    assert_eq!(
        s.inspect("run.json", p::Run::FORMAT).unwrap_err().pointer,
        "/requirements"
    );
    for step in ["plan", "critic", "decide"] {
        s.set(
            "child.json",
            &json!({
                "format":p::Profile::FORMAT, "name":"child", "version":"1.0.0",
                "extends":quick, "steps":{(step):true}
            }),
        );
        r["context"]["profile"] = json!(s.reference("child.json"));
        s.set("run.json", &r);
        let err = s.inspect("run.json", p::Run::FORMAT).unwrap_err();
        assert_eq!(
            (err.code, err.key, err.pointer.as_str()),
            (Code::InvalidRelationship, Some(key("run.json")), "/context"),
            "{step}"
        );
    }
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn installed_profile_bindings_do_not_depend_on_view_assembly() {
    let mut s = Samples::new();
    let mission = ".critx/installed/profiles/mission/1.0.0.json";
    let mut modified: Value =
        serde_json::from_slice(include_bytes!("../profiles/mission.json")).unwrap();
    modified["steps"]["critic"] = json!(false);
    let modified = json_bytes(&modified);
    let mut plan = s.value("plan.json");
    plan["context"]["profile"] = json!(binding(mission, &modified, p::Profile::FORMAT));
    s.set("plan.json", &plan);

    let limits = Limits::default();
    let k = key("plan.json");
    for add_installed in [false, true] {
        let mut items = s.artifacts(s.baseline);
        if add_installed {
            p::add_installed_profiles(&mut items);
        } else {
            items.push(SealedArtifact {
                key: mission,
                bytes: &modified,
            });
        }
        let baseline = ViewId::Baseline(k.clone());
        let mut views = p::BindingViews::default();
        views.sets.insert(
            baseline.clone(),
            ArtifactSet::new(&items, limits.artifacts).unwrap(),
        );
        let err = p::validate(p::Plan::FORMAT, (baseline, &k), &views, &limits).unwrap_err();
        assert_eq!(
            (err.code, err.key, err.pointer.as_str()),
            (
                Code::BindingMismatch,
                Some(key(mission)),
                "/context/profile"
            )
        );
    }
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn dispatch_and_tool_fields_follow_role_and_outcome() {
    let mut s = Samples::new();
    let mut imp = s.value("implementation.json");
    imp.as_object_mut().unwrap().remove("dispatch_basis");
    s.set("implementation.json", &imp);
    assert_eq!(
        s.inspect("implementation.json", p::Run::FORMAT)
            .unwrap_err()
            .pointer,
        "/dispatch_basis"
    );
    let original = s.value("run.json");
    let mut build = original.clone();
    build["role"] = json!("build");
    build["activity"] = json!("critic");
    s.set("build.json", &build);
    let err = s.inspect("build.json", p::Run::FORMAT).unwrap_err();
    assert_eq!(
        (err.code, err.key, err.pointer.as_str()),
        (
            Code::InvalidRelationship,
            Some(key("build.json")),
            "/dispatch_basis"
        )
    );
    for role in ["build", "verify"] {
        for outcome in ["completed", "failed", "blocked", "cancelled", "uncertain"] {
            let mut r = original.clone();
            r["role"] = json!(role);
            r["outcome"] = json!(outcome);
            if role == "build" {
                r["dispatch_basis"] = json!(s.reference("critic-verdict.json"));
            }
            r.as_object_mut().unwrap().remove("tool_receipt");
            s.set("run.json", &r);
            let checked = s.inspect("run.json", p::Run::FORMAT);
            if matches!(outcome, "completed" | "failed") {
                assert_eq!(checked.unwrap_err().pointer, "/tool_receipt");
            } else {
                checked.unwrap();
            }
            r.as_object_mut().unwrap().remove("selection");
            s.set("run.json", &r);
            assert_eq!(
                s.inspect("run.json", p::Run::FORMAT).unwrap_err().pointer,
                "/selection"
            );
        }
    }
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn release_floor_refusal_names_the_cited_plan() {
    let mut s = Samples::new();
    let mut plan = s.value("plan.json");
    plan["context"]["release_type"] = json!("candidate");
    plan["context"]["risk_class"] = json!("routine");
    s.set("plan.json", &plan);
    let mut inputs = s.value("inputs.json");
    inputs["entries"][0] = json!(Bytes::of(key("plan.json"), &s.files["plan.json"]));
    s.set("inputs.json", &inputs);
    let mut run = s.value("run.json");
    run["role"] = json!("build");
    run["plan"] = json!(s.reference("plan.json"));
    run["inputs"] = json!(s.reference("inputs.json"));
    s.set("build.json", &run);
    let err = s.inspect("build.json", p::Run::FORMAT).unwrap_err();
    assert_eq!(
        (err.code, err.key, err.pointer.as_str()),
        (
            Code::InvalidRelationship,
            Some(key("plan.json")),
            "/context/risk_class"
        )
    );
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn consequential_work_cannot_substitute_for_severe_release_work() {
    let mut s = Samples::new();
    let mut plan = s.value("plan-r1.json");
    assert_eq!(plan["context"]["risk_class"], "severe");
    plan["context"]["risk_class"] = json!("consequential");
    // The installed release root already sets the floor for a candidate.
    s.set("plan.json", &plan);
    let err = s.inspect("plan.json", p::Plan::FORMAT).unwrap_err();
    assert_eq!(err.pointer, "/context/risk_class");

    let (key, bytes) = p::BUILTIN_PROFILES[2];
    plan["context"]["profile"] = json!(binding(key, bytes, p::Profile::FORMAT));
    plan["context"]["release_type"] = json!("development");
    s.set("plan.json", &plan);
    let checked = s.inspect("plan.json", p::Plan::FORMAT).unwrap();
    let p::Record::Plan(mission) = checked.record else {
        unreachable!()
    };
    assert_eq!(mission.context.risk_class, p::RiskClass::Consequential);

    // A release requires severe even without the installed release root.
    plan["context"]["release_type"] = json!("release");
    s.set("plan.json", &plan);
    let err = s.inspect("plan.json", p::Plan::FORMAT).unwrap_err();
    assert_eq!(err.code, Code::InvalidRelationship);
    assert_eq!(err.pointer, "/context/risk_class");
    plan["context"]["risk_class"] = json!("severe");
    s.set("plan.json", &plan);
    s.inspect("plan.json", p::Plan::FORMAT).unwrap();
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn frozen_context_and_criterion_contracts() {
    let mut s = Samples::new();
    let original = s.value("plan.json");
    for (at, value, expected) in [
        (
            "/context/risk_class",
            json!("routine"),
            "/context/risk_class",
        ),
        ("/criteria/0/basis", json!("owner"), "/criteria/0/basis"),
        (
            "/context/rules",
            original["context"]["catalog"].clone(),
            "/context/catalog",
        ),
        (
            "/context/catalog/0/sha256",
            json!("0".repeat(64)),
            "/context/catalog/0",
        ),
    ] {
        let mut bad = original.clone();
        *bad.pointer_mut(at).unwrap() = value;
        s.set("plan.json", &bad);
        assert_eq!(
            s.inspect("plan.json", p::Plan::FORMAT).unwrap_err().pointer,
            expected
        );
    }
    for field in ["domain", "targets"] {
        let mut bad = original.clone();
        bad["criteria"][0]["claim"]
            .as_object_mut()
            .unwrap()
            .remove(field);
        assert!(p::decode(p::Plan::FORMAT, &json_bytes(&bad), &Limits::default()).is_err());
    }
    let mut candidate = original;
    candidate["context"]["release_type"] = json!("candidate");
    candidate["context"]["risk_class"] = json!("routine");
    s.set("plan.json", &candidate);
    assert_eq!(
        s.inspect("plan.json", p::Plan::FORMAT).unwrap_err().pointer,
        "/context/risk_class"
    );
    let (k, b) = p::BUILTIN_PROFILES[0];
    candidate["context"]["profile"] = json!(binding(k, b, p::Profile::FORMAT));
    s.set("plan.json", &candidate);
    s.inspect("plan.json", p::Plan::FORMAT).unwrap();
    let mut run = s.value("run.json");
    run.as_object_mut().unwrap().remove("plan");
    run["context"] = candidate["context"].clone();
    run["context"]["release_type"] = json!("release");
    s.set("run.json", &run);
    assert_eq!(
        s.inspect("run.json", p::Run::FORMAT).unwrap_err().pointer,
        "/context/risk_class"
    );
    run["context"]["release_type"] = json!("candidate");
    run.as_object_mut().unwrap().remove("selection");
    s.set("run.json", &run);
    assert_eq!(
        s.inspect("run.json", p::Run::FORMAT).unwrap_err().pointer,
        "/selection"
    );
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn resolved_profile_preserves_root_steps_and_unions_floors() {
    let mut s = Samples::new();
    let mut root = s.value("profile.json");
    root["name"] = json!("custom");
    root["steps"] = json!({"review":true,"critic":false});
    root["checks"] = json!(["a"]);
    root["path_floors"] = json!({"src/*":"consequential"});
    s.set("root.json", &root);
    let mut child = json!({"format":p::Profile::FORMAT,"name":"child","version":"1.1.0","extends":s.reference("root.json"),"defaults":{"rigor":"critical"},"steps":{"critic":true},"checks":["b"],"path_floors":{"src/*":"routine","tests/*":"routine"}});
    s.set("child.json", &child);
    let grand = json!({"format":p::Profile::FORMAT,"name":"grand","version":"1.0.0","extends":s.reference("child.json"),"steps":{"critic":false}});
    s.set("grand.json", &grand);
    let resolved = s
        .inspect("grand.json", p::Profile::FORMAT)
        .unwrap()
        .resolved_profile
        .unwrap();
    assert!(!resolved.steps[&p::Step::Critic]);
    assert!(resolved.steps[&p::Step::Review]);
    assert_eq!(resolved.defaults.rigor, Some(p::Rigor::Critical));
    assert_eq!(resolved.defaults.risk_class, Some(p::RiskClass::Severe));
    assert_eq!(resolved.checks.into_iter().collect::<Vec<_>>(), ["a", "b"]);
    assert_eq!(resolved.path_floors["src/*"], p::RiskClass::Consequential);
    assert_eq!(resolved.path_floors["tests/*"], p::RiskClass::Routine);
    child["steps"]["review"] = json!(false);
    s.set("child.json", &child);
    let mut grand = grand;
    grand["extends"] = json!(s.reference("child.json"));
    s.set("grand.json", &grand);
    let e = s.inspect("grand.json", p::Profile::FORMAT).unwrap_err();
    assert_eq!(
        (e.key, e.pointer),
        (Some(key("child.json")), "/steps/review".into())
    );
}

fn tailoring(s: &Samples) -> Value {
    json!({
        "rule": "delivered_review_family",
        "scope": [SUBJECT],
        "reason": "J-EXAMPLE-ONLY: Separate sessions\nretain the exact reviewed bytes",
        "owner_ref": s.reference("exam.json"),
        "revisit": "Before the next release candidate"
    })
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn tailoring_rows_match_schema_and_validation_in_both_records() {
    let mut s = Samples::new();
    let row = tailoring(&s);
    for (key_str, format) in [
        ("profile.json", p::Profile::FORMAT),
        ("plan.json", p::Plan::FORMAT),
    ] {
        let schema = p::formats().find(|f| f.id == format).unwrap().schema;
        let schema = jsonschema::validator_for(&serde_json::from_slice(schema).unwrap()).unwrap();
        let mut record = s.value(key_str);
        record["tailorings"] = json!([row]);
        s.set(key_str, &record);
        assert!(schema.is_valid(&record));
        let checked = s.inspect(key_str, format).unwrap();
        let owner_view = if format == p::Plan::FORMAT {
            ViewId::Baseline(key(key_str))
        } else {
            ViewId::Delivery
        };
        assert!(checked.bound_only.iter().any(|edge| {
            edge.role.pointer == "/tailorings/0/owner_ref"
                && edge.reference == s.reference("exam.json")
                && edge.view == owner_view
        }));
        assert_eq!(p::encode(&checked.record).unwrap(), json_bytes(&record));

        for (field, bad) in [
            ("revisit", None),
            ("revisit", Some("")),
            ("revisit", Some("\u{85}\u{2003}")),
            ("reason", Some("Separate sessions")),
            ("reason", Some("J-lower: Separate sessions")),
            ("reason", Some("J-DOUBLE--HYPHEN: Separate sessions")),
            ("reason", Some("J-TEST:No space after colon")),
            ("reason", Some("J-TEST: \n\t")),
        ] {
            let mut invalid = row.clone();
            if let Some(text) = bad {
                invalid[field] = json!(text);
            } else {
                invalid.as_object_mut().unwrap().remove(field);
            }
            record["tailorings"] = json!([row, invalid]);
            assert!(!schema.is_valid(&record), "{format} {field}: {bad:?}");
            s.set(key_str, &record);
            let e = s.inspect(key_str, format).unwrap_err();
            let code = if bad.is_none() {
                Code::MalformedInput
            } else {
                Code::InvalidRelationship
            };
            assert_eq!(
                (e.code, e.key, e.pointer),
                (code, Some(key(key_str)), format!("/tailorings/1/{field}"))
            );
        }
    }
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn plan_tailoring_original_must_be_in_its_baseline() {
    let mut s = Samples::new();
    let mut plan = s.value("plan.json");
    plan["tailorings"] = json!([tailoring(&s)]);
    s.set("plan.json", &plan);

    let limits = Limits::default();
    let mut views = s.views();
    let mut items = s.artifacts(s.baseline);
    items.retain(|item| item.key != "exam.json");
    p::add_installed_profiles(&mut items);
    let plan_key = key("plan.json");
    views.sets.insert(
        ViewId::Baseline(plan_key.clone()),
        ArtifactSet::new(&items, limits.artifacts).unwrap(),
    );
    let err = p::validate(
        p::Plan::FORMAT,
        (ViewId::Delivery, &plan_key),
        &views,
        &limits,
    )
    .unwrap_err();
    assert_eq!(
        (err.code, err.key, err.pointer.as_str()),
        (
            Code::MissingArtifact,
            Some(key("exam.json")),
            "/tailorings/0/owner_ref"
        )
    );
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn inherited_tailoring_refusal_names_the_profile_that_declares_it() {
    let mut s = Samples::new();
    let mut parent = s.value("profile.json");
    parent["name"] = json!("parent");
    parent["tailorings"] = json!([tailoring(&s)]);
    s.set("parent.json", &parent);
    let mut child = json!({
        "format": p::Profile::FORMAT,
        "name": "child",
        "version": "1.0.0",
        "extends": s.reference("parent.json"),
        "tailorings": [tailoring(&s)]
    });
    s.set("child.json", &child);
    let checked = s.inspect("child.json", p::Profile::FORMAT).unwrap();
    assert!(checked.bound_only.iter().any(|edge| {
        edge.source == key("parent.json") && edge.role.pointer == "/tailorings/0/owner_ref"
    }));

    parent["tailorings"][0]["reason"] = json!("J-invalid: Separate sessions");
    s.set("parent.json", &parent);
    child["extends"] = json!(s.reference("parent.json"));
    s.set("child.json", &child);
    let e = s.inspect("child.json", p::Profile::FORMAT).unwrap_err();
    assert_eq!(
        (e.code, e.key, e.pointer),
        (
            Code::InvalidRelationship,
            Some(key("parent.json")),
            "/tailorings/0/reason".into()
        )
    );
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn judged_run_may_cite_only_a_plan_in_the_decided_lineage() {
    let mut s = Samples::new();
    let mut verify = s.value("run.json");
    let mut d = s.value("decision.json");
    verify["plan"] = json!(s.reference("plan-r1.json"));
    s.set("run.json", &verify);
    d["results"]["AC-1"]["support"][1] = json!(s.reference("run.json"));
    s.set("decision.json", &d);
    s.snapshot(&["run.json", "exam.json", "argument.json", "candidate.json"]);
    // The promoted baseline has the predecessor bytes; no r1 baseline is registered.
    s.inspect("decision.json", p::Decision::FORMAT).unwrap();
    let mut unrelated = s.value("plan-r1.json");
    unrelated["id"] = json!("other-plan");
    s.set("unrelated.json", &unrelated);
    verify["plan"] = json!(s.reference("unrelated.json"));
    s.set("run.json", &verify);
    d["results"]["AC-1"]["support"][1] = json!(s.reference("run.json"));
    s.set("decision.json", &d);
    s.snapshot(&["run.json", "exam.json", "argument.json", "candidate.json"]);
    assert_eq!(
        s.inspect("decision.json", p::Decision::FORMAT)
            .unwrap_err()
            .pointer,
        "/results/AC-1/support/1"
    );
    let mut old = s.value("plan-r1.json");
    old["work_id"] = json!("unrelated");
    s.set("plan-r1.json", &old);
    let mut plan = s.value("plan.json");
    plan["predecessor"] = json!(s.reference("plan-r1.json"));
    s.set("plan.json", &plan);
    assert_eq!(
        s.inspect("plan.json", p::Plan::FORMAT).unwrap_err().pointer,
        "/predecessor"
    );
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn sibling_plans_and_verdicts_cannot_fork_or_reverse() {
    let mut s = Samples::new();
    let mut fork = s.value("plan.json");
    fork["objective"] = json!("different successor");
    s.set("sibling-plan.json", &fork);
    assert_eq!(
        s.inspect("plan.json", p::Plan::FORMAT).unwrap_err().pointer,
        "/predecessor"
    );
    s.files.remove("sibling-plan.json");
    let mut v = s.value("critic-verdict.json");
    v["id"] = json!("other-verdict");
    v["findings"] =
        json!([{"id":"F1","target":"plan","issue":"missing input","action":"add input"}]);
    for outcome in ["revise", "escalate"] {
        v["verdict"] = json!(outcome);
        s.set("sibling-verdict.json", &v);
        assert_eq!(
            s.inspect("implementation.json", p::Run::FORMAT)
                .unwrap_err()
                .pointer,
            "/verdict"
        );
    }
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn critic_answer_role_precedes_sole_output_and_matches_schema() {
    let mut s = Samples::new();
    let mut cr = s.value("critic-run.json");
    let mut v = s.value("critic-verdict.json");
    let mut receipt = s.value("run.json")["tool_receipt"].clone();
    receipt["inputs"] = json!({});
    receipt["outputs"] = json!({"answer":["answer.json"]});
    cr["tool_receipt"] = receipt;
    let sole = cr["outputs"].clone();
    cr["outputs"].as_array_mut().unwrap().push(json!(Bytes::of(
        key("report.json"),
        &s.files["report.json"]
    )));
    for (outputs, roles, passes) in [
        (
            cr["outputs"].clone(),
            json!({"answer":["answer.json"]}),
            true,
        ),
        (cr["outputs"].clone(), json!({}), false),
        (sole.clone(), json!({"other":["answer.json"]}), true),
        (sole, json!({"answer":[]}), false),
    ] {
        cr["outputs"] = outputs;
        cr["tool_receipt"]["outputs"] = roles;
        s.set("critic-run.json", &cr);
        v["critic_run"] = json!(s.reference("critic-run.json"));
        s.set("critic-verdict.json", &v);
        assert_eq!(
            s.inspect("critic-verdict.json", p::CriticVerdict::FORMAT)
                .is_ok(),
            passes
        );
    }
    let schema =
        jsonschema::validator_for(&serde_json::from_slice(p::CRITIC_ANSWER_SCHEMA).unwrap())
            .unwrap();
    assert_eq!(
        sha256_hex(p::CRITIC_ANSWER_SCHEMA).as_str(),
        "099501646c979d1baa72f06c842880744d97474dd7e4847d3516f8078693284b"
    );
    let mut a = s.value("answer.json");
    assert!(schema.is_valid(&a));
    a["transcript"] = json!("extra");
    assert!(!schema.is_valid(&a));
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn authorization_expiry_is_strict_utc() {
    let mut s = Samples::new();
    let mut a = s.value("release-authorization.json");
    for (time, valid) in [
        ("2028-02-29T23:59:59.123456Z", true),
        ("2027-02-29T00:00:00Z", false),
        ("2028-02-29T00:00:00+00:00", false),
        ("later", false),
    ] {
        a["effect"]["expires"] = json!(time);
        s.set("release-authorization.json", &a);
        let r = s.inspect(
            "release-authorization.json",
            p::ReleaseAuthorization::FORMAT,
        );
        if valid {
            assert_eq!(
                p::encode(&r.unwrap().record).unwrap(),
                s.files["release-authorization.json"]
            );
        } else {
            assert_eq!(r.unwrap_err().pointer, "/effect/expires");
        }
    }
}

#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn parser_reports_decoded_path_and_syntax_coordinates() {
    let duplicate = br#"{"plan":[{"a/b~":{"key":1,"\u006bey":2}}]}"#;
    assert_eq!(
        p::decode(p::Run::FORMAT, duplicate, &Limits::default())
            .unwrap_err()
            .pointer,
        "/plan/0/a~1b~0/key"
    );
    let err = p::decode(p::Run::FORMAT, b"{\n  \"plan\": [1, }", &Limits::default()).unwrap_err();
    let pos = err.position.unwrap();
    assert_eq!((pos.line, pos.column), (2, 15));
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn release_example_compares_implementation_inputs_and_verify_report() {
    let mut s = Samples::new();
    let checked = s
        .inspect(
            "release-authorization.json",
            p::ReleaseAuthorization::FORMAT,
        )
        .unwrap();
    assert!(
        checked
            .bound_only
            .iter()
            .any(|e| e.reference.format == "critx.review/1")
    );
    let source = Bytes::of(key(SUBJECT), DELIVERY);
    let verify = s.value("run.json");
    assert_eq!(verify["activity"], "check-source");
    assert_eq!(
        verify["tool_receipt"]["outputs"]["report"],
        json!(["report.json"])
    );
    assert!(
        s.value("inputs.json")["entries"]
            .as_array()
            .unwrap()
            .contains(&json!(source))
    );
    s.implementation_input = None;
    let e = s
        .inspect(
            "release-authorization.json",
            p::ReleaseAuthorization::FORMAT,
        )
        .unwrap_err();
    assert_eq!((e.code, e.key), (Code::BindingMismatch, Some(key(SUBJECT))));
}

fn json_nodes(v: &Value) -> usize {
    1 + match v {
        Value::Array(a) => a.iter().map(json_nodes).sum::<usize>(),
        Value::Object(o) => o.len() + o.values().map(json_nodes).sum::<usize>(),
        _ => 0,
    }
}

#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn decode_limits_are_inclusive() {
    let v =
        json!({"format":p::Profile::FORMAT,"name":"a".repeat(24),"version":"1.0.0","checks":["a"]});
    let bytes = json_bytes(&v);
    // Required capacity for this original: object of four members, one nested list value.
    for (which, cap) in [
        ("bytes", bytes.len()),
        ("depth", 2),
        ("nodes", json_nodes(&v)),
        ("string", 24),
        ("entries", 4),
    ] {
        for limit in [cap - 1, cap, cap + 1] {
            let mut l = Limits::default();
            match which {
                "bytes" => l.json.max_bytes = limit,
                "depth" => l.json.max_depth = limit,
                "nodes" => l.json.max_nodes = limit,
                "string" => l.json.max_string_bytes = limit,
                _ => l.json.max_container_entries = limit,
            }
            let r = p::decode(p::Profile::FORMAT, &bytes, &l);
            if limit < cap {
                assert_eq!(r.unwrap_err().code, Code::Limit, "{which}");
            } else {
                r.unwrap();
            }
        }
    }
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn validation_shares_inclusive_file_byte_and_node_budgets() {
    let mut s = Samples::new();
    let root = s.value("profile.json");
    s.set("roots/release.json", &root);
    let child = json!({"format":p::Profile::FORMAT,"name":"child","version":"1.0.0","extends":s.reference("roots/release.json")});
    s.set("child.json", &child);
    let v = s.views();
    let root_len = s.files["roots/release.json"].len();
    let child_len = s.files["child.json"].len();
    for (which, cap) in [
        ("files", 2),
        ("file_bytes", root_len.max(child_len)),
        ("total_bytes", root_len + child_len),
        ("nodes", json_nodes(&root) + json_nodes(&child)),
        ("key_bytes", "roots/release.json".len()),
        ("component_bytes", "release.json".len()),
    ] {
        for limit in [cap - 1, cap, cap + 1] {
            let mut l = Limits::default();
            match which {
                "files" => l.artifacts.max_files = limit,
                "file_bytes" => l.artifacts.max_file_bytes = limit as u64,
                "total_bytes" => l.artifacts.max_total_bytes = limit as u64,
                "key_bytes" => l.artifacts.max_key_bytes = limit,
                "component_bytes" => l.artifacts.max_component_bytes = limit,
                _ => l.json.max_nodes = limit,
            }
            let r = p::validate(
                p::Profile::FORMAT,
                (ViewId::Delivery, &key("child.json")),
                &v,
                &l,
            );
            if limit < cap {
                assert_eq!(r.unwrap_err().code, Code::Limit, "{which}");
            } else {
                r.unwrap();
            }
        }
    }
}
