//! Packet vocabulary and element boundaries.
pub mod packet_support;
use critx_wire::{
    Digest, canonical_value_bytes,
    packet::{FactReason, Kind, Level, Pattern, Readers, RelationName, element_digests},
};
use packet_support::{
    Fixture, declared, read_binder, read_packet, read_pins, read_plan, read_profile, sha, small,
};
use serde_json::{Value, json};

/// A profile of the shape the mission's own profile has.
fn profile() -> Value {
    json!({
        "format": "critx-wire.profile/1",
        "id": "example.profile",
        "kinds": [{"name": "formal-model", "base": "source"}, {"name": "proof-record", "base": "evidence"}],
        "relations": [
            {"name": "mirrors", "base": "derives_from", "sources": ["source"], "targets": ["formal-model"]},
            {"name": "proves", "base": "verifies", "sources": ["proof-record"], "targets": ["formal-model", "source"]},
        ],
        "statements": [{"name": "proof-check", "base": "examination"}],
        "readers": [{"reader_id": "example.proof-record", "references": [{"at": "/sources/*/sha256", "relation": "verifies"}]}],
        "namespaces": [{"namespace": "example", "required": false}],
    })
}

#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn profile_defect(change: &dyn Fn(&mut Value)) -> (String, String) {
    let mut document = profile();
    change(&mut document);
    let defect = read_profile(&serde_json::to_vec(&document).unwrap()).unwrap_err();
    (defect.code.to_owned(), defect.at)
}

fn at(code: &str, place: &str) -> (String, String) {
    (code.to_owned(), place.to_owned())
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn profile_reader_reads_names_bases_readers_and_namespaces() {
    let read = read_profile(&serde_json::to_vec(&profile()).unwrap()).unwrap();
    assert_eq!(read.id, "example.profile");
    assert_eq!(read.base_kind("formal-model"), Some(Kind::Source));
    assert_eq!(read.base_kind("source"), Some(Kind::Source));
    assert_eq!(read.base_kind("unknown"), None);
    assert_eq!(read.base_relation("proves"), Some(RelationName::Verifies));
    assert_eq!(
        read.base_statement("proof-check").unwrap().as_str(),
        "examination"
    );
    assert_eq!(
        read.relations[1].targets.as_deref().unwrap(),
        ["formal-model", "source"]
    );
    let reader = read.reader("example.proof-record").unwrap();
    assert_eq!(reader.references[0].at.text, "/sources/*/sha256");
    assert!(!read.namespaces[0].required);
    // Closed, bounded, and with `extensions` on the profile itself only.
    assert_eq!(
        profile_defect(&|document| document["authority"] = json!(1)),
        at("unknown_member", "")
    );
    assert_eq!(
        profile_defect(&|document| document["kinds"][0]["extensions"] = json!({})),
        at("unknown_member", "/kinds/0")
    );
    assert_eq!(
        profile_defect(&|document| document["kinds"] = json!([["formal-model", "source"]])),
        at("wrong_type", "/kinds/0")
    );
    assert_eq!(
        profile_defect(&|document| document["format"] = json!("critx-wire.profile/2")),
        at("unsupported_format", "/format")
    );
    assert_eq!(
        profile_defect(&|document| document["relations"][0]["sources"] = json!(["binary"])),
        at("invalid_value", "/relations/0/sources/0")
    );
    assert_eq!(
        profile_defect(
            &|document| document["readers"][0]["references"][0]["at"] = json!("sources/*")
        ),
        at("invalid_value", "/readers/0/references/0/at")
    );
    assert_eq!(
        profile_defect(
            &|document| document["readers"][0]["references"][0]["relation"] = json!("blocks")
        ),
        at("invalid_value", "/readers/0/references/0/relation")
    );
    assert_eq!(
        profile_defect(
            &|document| document["readers"][0]["references"][0]["name"] = json!("/*/name")
        ),
        at("invalid_value", "/readers/0/references/0/name")
    );
    assert_eq!(
        profile_defect(&|document| document["namespaces"][0]["required"] = json!("no")),
        at("wrong_type", "/namespaces/0/required")
    );
    let many: Vec<Value> = (0..65)
        .map(|index| json!({"name": format!("k{index}"), "base": "source"}))
        .collect();
    assert_eq!(
        profile_defect(&|document| document["kinds"] = json!(many)),
        at("out_of_bounds", "/kinds")
    );
    let mut extended = profile();
    extended["extensions"] = json!({"vendor": {"note": "x"}});
    assert!(read_profile(&serde_json::to_vec(&extended).unwrap()).is_ok());
    // A reference of a reader may name a relation of the profile.
    let mut own = profile();
    own["readers"][0]["references"][0]["relation"] = json!("proves");
    assert!(read_profile(&serde_json::to_vec(&own).unwrap()).is_ok());
}

#[test]
#[expect(
    clippy::indexing_slicing,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn profile_refuses_a_new_name_that_shadows_the_core() {
    assert_eq!(
        profile_defect(&|document| document["kinds"][0]["name"] = json!("evidence")),
        at("name_shadows_core", "/kinds/0/name")
    );
    assert_eq!(
        profile_defect(&|document| document["relations"][0]["name"] = json!("depends_on")),
        at("name_shadows_core", "/relations/0/name")
    );
    assert_eq!(
        profile_defect(&|document| document["statements"][0]["name"] = json!("verdict")),
        at("name_shadows_core", "/statements/0/name")
    );
    // A declarative reader does not take the name of a reader of the build.
    for name in [
        "critx-wire.binder/1",
        "declared",
        "critx-wire.digest-mention/1",
        "pcx.critic-verdict",
        "pcx.mission-outcome",
        "regen.outputs",
        "critx-signed-release",
        "critx-wire.review-record/1",
        critx_wire::PROOF_RECEIPT_FORMAT,
    ]
    .into_iter()
    .chain(critx_wire::formats().map(|f| f.id))
    {
        assert_eq!(
            profile_defect(&|document| document["readers"][0]["reader_id"] = json!(name)),
            at("name_shadows_core", "/readers/0/reader_id"),
            "{name}"
        );
    }
    // A new name is declared once.
    assert_eq!(
        profile_defect(&|document| document["kinds"][1]["name"] = json!("formal-model")),
        at("duplicate_identifier", "/kinds/1/name")
    );
    assert_eq!(
        profile_defect(&|document| document["relations"][1]["name"] = json!("mirrors")),
        at("duplicate_identifier", "/relations/1/name")
    );
    assert_eq!(
        profile_defect(
            &|document| document["namespaces"] = json!([{"namespace": "a", "required": false}, {"namespace": "a", "required": true}])
        ),
        at("duplicate_identifier", "/namespaces/1/namespace")
    );
}

#[test]
#[expect(
    clippy::indexing_slicing,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn profile_refuses_a_chain_of_bases() {
    // The base of a new name is a name of the core, never another new name.
    assert_eq!(
        profile_defect(&|document| document["kinds"][1]["base"] = json!("formal-model")),
        at("base_not_core", "/kinds/1/base")
    );
    assert_eq!(
        profile_defect(&|document| document["relations"][1]["base"] = json!("mirrors")),
        at("base_not_core", "/relations/1/base")
    );
    assert_eq!(
        profile_defect(&|document| document["statements"][0]["base"] = json!("proof-check")),
        at("base_not_core", "/statements/0/base")
    );
    assert_eq!(
        profile_defect(&|document| document["kinds"][0]["base"] = json!("binary")),
        at("base_not_core", "/kinds/0/base")
    );
}

/// A packet whose contract binds a profile, with a carrier of the profile's
fn requirements() -> Value {
    json!({
        "items": {
            "REQ-1": {"title": "The kernel admits", "status": "open"},
            "REQ-2": {"title": "The kernel refuses", "status": "open"},
            "REQ-3": {"title": "The record is closed", "status": "open"},
        },
        "meta": {"project": "example", "revision": 7},
    })
}

/// A packet whose requirements file names one element per item.
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn with_elements(document: &Value) -> Fixture {
    let mut fixture = small();
    fixture.json_file(
        "reqs",
        "requirement",
        "requirements",
        "reqs.json",
        document,
        declared(),
    );
    let ids = ["REQ-1", "REQ-2", "REQ-3"];
    let pairs: Vec<(String, String)> = ids
        .iter()
        .map(|id| ((*id).to_owned(), format!("/items/{id}")))
        .collect();
    let borrowed: Vec<(&str, &str)> = pairs
        .iter()
        .map(|(id, pointer)| (id.as_str(), pointer.as_str()))
        .collect();
    let (digests, frame) = element_digests(document, &borrowed).unwrap();
    let elements: Vec<Value> = pairs
        .iter()
        .zip(&digests)
        .map(|((id, pointer), sha256)| json!({"id": id, "pointer": pointer, "sha256": sha256}))
        .collect();
    fixture.occurrence("reqs")["elements"] = json!(elements);
    fixture.occurrence("reqs")["frame_sha256"] = json!(frame);
    fixture
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn elements_digests_are_recomputed() {
    let mut f = with_elements(&requirements());
    let observed = |f: &mut Fixture| {
        f.examine(Level::Declared, &Readers::new())
            .unwrap()
            .elements[&4]
    };
    assert_eq!(observed(&mut f), Ok(()));
    let read = read_packet(&serde_json::to_vec(&f.manifest()).unwrap()).unwrap();
    let element = &read.occurrences[4].elements[1];
    let content = canonical_value_bytes(&requirements()["items"]["REQ-2"]).unwrap();
    assert_eq!(element.sha256, Digest::from_bytes(&content));
    let mut frame = requirements();
    for id in ["REQ-1", "REQ-2", "REQ-3"] {
        frame["items"][id] = json!({"critx-wire.element": id});
    }
    assert_eq!(
        read.occurrences[4].frame_sha256,
        Some(Digest::from_bytes(&canonical_value_bytes(&frame).unwrap()))
    );
    let mut changed = f.clone();
    changed.occurrence("reqs")["elements"][1]["sha256"] = json!(sha(b"other"));
    assert_eq!(
        observed(&mut changed),
        Err(FactReason::ElementDigestDiffers)
    );
    let mut changed = f.clone();
    changed.occurrence("reqs")["frame_sha256"] = json!(sha(b"other"));
    assert_eq!(observed(&mut changed), Err(FactReason::FrameDigestDiffers));
    let mut changed = f.clone();
    changed.occurrence("reqs")["elements"][2]["pointer"] = json!("/items/REQ-9");
    assert_eq!(observed(&mut changed), Err(FactReason::ElementUnresolved));
}
#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn elements_refuse_pointers_that_meet() {
    let refused = |change: &dyn Fn(&mut Value)| {
        let mut fixture = with_elements(&requirements());
        change(fixture.occurrence("reqs"));
        let defect = read_packet(&serde_json::to_vec(&fixture.manifest()).unwrap()).unwrap_err();
        (defect.code.into(), defect.at)
    };
    assert_eq!(
        refused(&|entry| entry["elements"][1]["pointer"] = json!("/items/REQ-1")),
        at("elements_meet", "/occurrences/4/elements/1/pointer")
    );
    assert_eq!(
        refused(&|entry| entry["elements"][2]["pointer"] = json!("/items/REQ-1/title")),
        at("elements_meet", "/occurrences/4/elements/2/pointer")
    );
    assert_eq!(
        refused(&|entry| entry["elements"][2]["pointer"] = json!("/items")),
        at("elements_meet", "/occurrences/4/elements/2/pointer")
    );
    // The identifiers are in the space of the occurrence identifiers.
    assert_eq!(
        refused(&|entry| entry["elements"][1]["id"] = json!("REQ-1")),
        at("duplicate_identifier", "/occurrences/4/elements/1/id")
    );
    assert_eq!(
        refused(&|entry| entry["elements"][1]["id"] = json!("kernel")),
        at("duplicate_identifier", "/occurrences/4/elements/1/id")
    );
    // The frame digest goes with the elements.
    assert_eq!(
        refused(&|entry| {
            entry.as_object_mut().unwrap().remove("frame_sha256");
        }),
        at("inconsistent_members", "/occurrences/4/frame_sha256")
    );
    assert_eq!(
        refused(&|entry| {
            entry.as_object_mut().unwrap().remove("elements");
        }),
        at("inconsistent_members", "/occurrences/4/frame_sha256")
    );
    assert_eq!(
        refused(&|entry| entry["elements"] = json!([])),
        at("out_of_bounds", "/occurrences/4/elements")
    );
    assert_eq!(
        refused(&|entry| entry["elements"][0]["pointer"] = json!("items/REQ-1")),
        at("invalid_value", "/occurrences/4/elements/0/pointer")
    );
    assert_eq!(
        refused(&|entry| entry["elements"][0] = json!(["REQ-1", "/items/REQ-1", sha(b"x")])),
        at("wrong_type", "/occurrences/4/elements/0")
    );
    assert_eq!(
        refused(&|entry| entry["elements"][0]["extensions"] = json!({})),
        at("unknown_member", "/occurrences/4/elements/0")
    );
}

/// Per packet shape: a `null`, a float and an integer of 2^63 are each refused.
#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn no_shape_holds_a_null_a_float_or_an_integer_of_two_to_the_63() {
    type Reader = fn(&[u8]) -> Option<String>;
    fn code<T>(result: Result<T, critx_wire::packet::Defect>) -> Option<String> {
        result.err().map(|defect| defect.code.to_owned())
    }
    let digest = sha(b"x");
    let shapes: Vec<(&str, Value, &str, Reader)> = vec![
        (
            "manifest",
            small().manifest(),
            "/occurrences/0/bytes",
            |bytes| code(read_packet(bytes)),
        ),
        (
            "plan",
            json!({"format": "critx-wire.assurance-plan/1", "id": "p", "work_id": "w",
                "classes": [{"class": "c", "kinds": ["source"], "reviewed": false}],
                "rules": [{"id": "r", "statement": "review", "subject": {"kinds": ["source"]}, "role": "reviewer",
                    "min_signers": 1, "verified": false, "person": false, "apart": []}],
                "disclosure": {"default": "public", "minimum": []}, "experimental": {"sampled": [], "units": false}}),
            "/rules/0/min_signers",
            |bytes| code(read_plan(bytes)),
        ),
        (
            "pins",
            json!({"format": "critx-wire.trust-pins/1", "id": "p", "pins": [{"signer": "s", "role": "r", "class": "tool"}]}),
            "/pins/0/role",
            |bytes| code(read_pins(bytes)),
        ),
        ("profile", profile(), "/namespaces/0/required", |bytes| {
            code(read_profile(bytes))
        }),
        (
            "attestation",
            json!({"format": "critx-wire.attestation/1", "id": "a", "statement": "review", "signer": {"id": "x", "class": "tool"},
                "subjects": [{"occurrence": "a", "sha256": digest}], "not_before": "2026-11-17T10:00:00Z"}),
            "/not_before",
            |bytes| code(read_binder("critx-wire.attestation/1", bytes)),
        ),
        (
            "derivation",
            json!({"format": "critx-wire.derivation/1", "id": "d", "original": {"occurrence": "a", "sha256": digest},
                "derivative": {"occurrence": "b", "sha256": digest}, "relation": "explicit_projection"}),
            "/relation",
            |bytes| code(read_binder("critx-wire.derivation/1", bytes)),
        ),
        (
            "disclosure",
            json!({"format": "critx-wire.disclosure/1", "id": "d", "original": {"commitment": digest},
                "omissions": [{"occurrence": "a", "class": "restricted", "bytes": 1, "sha256": digest}]}),
            "/omissions/0/bytes",
            |bytes| code(read_binder("critx-wire.disclosure/1", bytes)),
        ),
        (
            "openings",
            json!({"format": "critx-wire.openings/1", "id": "o", "disclosure": {"bytes": 1, "sha256": digest},
                "original": {"salt": "ab".repeat(32), "sha256": digest, "bytes": 1},
                "openings": [{"occurrence": "a", "salt": "ab".repeat(32), "sha256": digest, "bytes": 1}]}),
            "/openings/0/bytes",
            |bytes| code(read_binder("critx-wire.openings/1", bytes)),
        ),
    ];
    for (shape, document, pointer, read) in shapes {
        assert_eq!(
            read(&serde_json::to_vec(&document).unwrap()),
            None,
            "{shape} is read as it is"
        );
        for (value, expected) in [
            (Value::Null, "null_value"),
            (json!(1.5), "invalid_number"),
            (json!(9_223_372_036_854_775_808_u64), "invalid_number"),
        ] {
            let mut changed = document.clone();
            *changed.pointer_mut(pointer).unwrap() = value.clone();
            assert_eq!(
                read(&serde_json::to_vec(&changed).unwrap()).as_deref(),
                Some(expected),
                "{shape}: {value} at {pointer}"
            );
            // Anywhere in the document, an annotation included.
            let mut annotated = document.clone();
            annotated["extensions"] = json!({"vendor": {"value": value}});
            assert_eq!(
                read(&serde_json::to_vec(&annotated).unwrap()).as_deref(),
                Some(expected),
                "{shape}: {value} in extensions"
            );
        }
        // The largest integer every representation holds is admitted where a number may stand.
        let mut annotated = document.clone();
        annotated["extensions"] = json!({"vendor": {"value": 9_223_372_036_854_775_807_u64, "negative": -9_223_372_036_854_775_808_i64}});
        assert_eq!(
            read(&serde_json::to_vec(&annotated).unwrap()),
            None,
            "{shape}: 2^63 - 1 in extensions"
        );
    }
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn tailored_relations_require_matching_bound_profile_and_reader() {
    use critx_wire::packet::{ContentFact, SelectedReader};
    let profile_doc = profile();
    let bytes = serde_json::to_vec(&profile_doc).unwrap();
    let profile = read_profile(&bytes).unwrap();
    let mut f = small();
    f.file("p", "policy", "profile", "profile.json", &bytes, declared())
        .manifest_profile("p");
    let model = sha(b"model");
    f.file(
        "model",
        "formal-model",
        "model",
        "model",
        b"model",
        declared(),
    );
    let proof = json!({"sources":[{"sha256":model}]});
    f.json_file(
        "proof",
        "proof-record",
        "proof",
        "proof",
        &proof,
        packet_support::reader("example.proof-record"),
    );
    f.relation("v", "proof", "proof", "verifies", "model");
    let readers = Readers::from([(
        critx_wire::Key::parse("proof").unwrap(),
        SelectedReader::Declarative(profile.reader("example.proof-record").unwrap()),
    )]);
    assert_eq!(
        f.examine(Level::Content, &readers).unwrap().content[&6],
        ContentFact::Agrees
    );
    for (target, relation, body) in [
        ("spec", "verifies", b"different".as_slice()),
        ("copy", "verifies", b"model"),
        ("copy", "depends_on", b"other"),
    ] {
        let mut extra = f.clone();
        extra
            .file("copy", "source", "item", "copy", body, declared())
            .relation("extra", "proof", "proof", relation, target);
        assert_eq!(
            extra.examine(Level::Content, &readers).unwrap().content[&6],
            ContentFact::Differs(FactReason::UnmentionedRelation)
        );
    }
    f.occurrence("proof")["regions"] = json!([{"pointer":"/sources/0","class":"restricted"}]);
    assert_eq!(
        f.examine(Level::Content, &readers).unwrap().content[&6],
        ContentFact::Agrees
    );
    let mut public = f.clone();
    public.root("proof");
    public.files.remove("model"); // the withheld carrier must not traverse this missing target
    for (pointer, reason) in [
        ("/sources/0", FactReason::WithheldRegion),
        ("/checker", FactReason::Withheld),
    ] {
        public.occurrence("proof")["regions"] = json!([{"pointer":pointer,"class":"restricted"}]);
        public.occurrence("proof")["withheld"] = json!({"class":"restricted"});
        let facts = public.examine(Level::Content, &readers).unwrap();
        assert_eq!(facts.content[&6], ContentFact::Unknown(reason));
        assert_eq!(
            facts.closures["proof"],
            critx_wire::packet::ClosureFact::Withheld
        );
    }
    let mut bad = f.clone();
    bad.files.insert("proof".into(), b"bad".to_vec());
    bad.occurrence("proof")["bytes"] = json!(3);
    bad.occurrence("proof")["sha256"] = json!(sha(b"bad"));
    bad.root("proof");
    let facts = bad.examine(Level::Content, &readers).unwrap();
    assert_eq!(
        facts.content[&6],
        ContentFact::Differs(FactReason::UnreadableCarrier)
    );
    assert!(matches!(
        facts.closures["proof"],
        critx_wire::packet::ClosureFact::Bound(_)
    )); // no extracted edge for patterns
    f.relations.pop();
    assert_eq!(
        f.examine(Level::Content, &readers).unwrap().content[&6],
        ContentFact::Differs(FactReason::UndeclaredMention)
    );
    f.files.remove("profile.json");
    assert!(f.examine(Level::Content, &readers).is_err());
}
/// Verifies: FND-03-2.
#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn an_element_cannot_intersect_a_withheld_region() {
    let mut f = with_elements(&requirements());
    for (pointer, expected) in [
        ("/items/REQ-2", 1),
        ("/items", 0),
        ("/items/REQ-3/title", 2),
    ] {
        f.occurrence("reqs")["regions"] = json!([{"pointer":pointer,"class":"internal"}]);
        let err = read_packet(&serde_json::to_vec(&f.manifest()).unwrap()).unwrap_err();
        assert_eq!(
            (err.code, err.at),
            (
                "element_meets_region",
                format!("/occurrences/4/elements/{expected}/pointer")
            )
        );
    }
    f.occurrence("reqs")["regions"] = json!([{"pointer":"/meta","class":"restricted"}]);
    assert_eq!(
        read_packet(&serde_json::to_vec(&f.manifest()).unwrap())
            .unwrap()
            .occurrences[4]
            .regions[0]
            .pointer,
        "/meta"
    );
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn assurance_plan_declares_its_credit_classes() {
    use critx_wire::packet::{Conclusion, PrincipalClass};
    let plan = |review: Option<Value>| {
        let mut document = json!({
            "format": "critx-wire.assurance-plan/1", "id": "example.plan", "work_id": "example",
            "classes": [{"class": "all", "kinds": ["source"], "reviewed": true, "floor": true, "admits": ["carried"]}],
            "rules": [],
            "disclosure": {"default": "public", "minimum": []},
            "experimental": {"sampled": [], "units": false},
        });
        if let Some(review) = review {
            document["review"] = review;
        }
        read_plan(&serde_json::to_vec(&document).unwrap())
    };
    // The default: `accepted` only, and `person` only.
    let default = plan(None).unwrap().review;
    assert!(default.counts(Conclusion::Accepted, PrincipalClass::Person));
    assert!(!default.counts(Conclusion::Visited, PrincipalClass::Person));
    assert!(!default.counts(Conclusion::Accepted, PrincipalClass::Tool));
    assert_eq!(plan(Some(json!({}))).unwrap().review, default);
    let wide = plan(Some(
        json!({"credits": ["accepted", "visited"], "classes": ["person", "tool"]}),
    ))
    .unwrap()
    .review;
    assert!(wide.counts(Conclusion::Visited, PrincipalClass::Tool));
    // A concern or a rejection never gives a credit.
    assert!(
        !wide.counts(Conclusion::Concern, PrincipalClass::Person)
            && !wide.counts(Conclusion::Rejected, PrincipalClass::Person)
    );
    let defect = |review: Value| {
        let defect = plan(Some(review)).unwrap_err();
        (defect.code.to_owned(), defect.at)
    };
    assert_eq!(
        defect(json!({"credits": ["visited"]})),
        at("inconsistent_members", "/review/credits")
    );
    assert_eq!(
        defect(json!({"credits": ["accepted", "concern"]})),
        at("invalid_value", "/review/credits/1")
    );
    assert_eq!(
        defect(json!({"credits": []})),
        at("out_of_bounds", "/review/credits")
    );
    assert_eq!(
        defect(json!({"classes": ["agent"]})),
        at("invalid_value", "/review/classes/0")
    );
    assert_eq!(
        defect(json!({"classes": []})),
        at("out_of_bounds", "/review/classes")
    );
    assert_eq!(
        defect(json!({"levels": 1})),
        at("unknown_member", "/review")
    );
    assert_eq!(defect(json!(["accepted"])), at("wrong_type", "/review"));
}

#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn reader_pattern_meets_only_intersecting_regions() {
    let pattern = Pattern::parse("/sources/*/sha256").unwrap();
    assert!(
        pattern.may_meet(&["/sources/3"])
            && pattern.may_meet(&["/sources"])
            && pattern.may_meet(&["/sources/0/sha256/x"])
    );
    assert!(
        !pattern.may_meet(&["/checker"])
            && !pattern.may_meet(&["/sources/0/name"])
            && !pattern.may_meet(&[])
    );
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn a_full_element_table_checks_shared_prefixes_once() {
    use critx_wire::packet::{MAX_BINDER_BYTES, MAX_ELEMENTS, MAX_REGIONS};
    let mut f = small();
    let entry = f.occurrence("spec");
    let prefix = "/first/second/third/fourth".repeat(3);
    let digest = sha(b"value");
    entry["elements"] = json!(
        (0..MAX_ELEMENTS)
            .map(|i| json!({"id":format!("e{i}"),
        "pointer":format!("{prefix}/e{i}"), "sha256":digest}))
            .collect::<Vec<_>>()
    );
    entry["frame_sha256"] = json!(digest);
    entry["regions"] = json!(
        (0..MAX_REGIONS)
            .map(|i| json!({"pointer":format!("{prefix}/r{i}"),
        "class":"restricted"}))
            .collect::<Vec<_>>()
    );
    let bytes = serde_json::to_vec(&f.manifest()).unwrap();
    assert!(bytes.len() <= MAX_BINDER_BYTES);
    let start = std::time::Instant::now();
    assert_eq!(
        read_packet(&bytes).unwrap().occurrences[0].elements.len(),
        MAX_ELEMENTS
    );
    assert!(start.elapsed() < std::time::Duration::from_secs(10));
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn matched_opaque_elements_bind_the_holder_but_earn_no_content_credit() {
    use critx_wire::packet::{ClosureFact, ContentFact, DIGEST_MENTION_READER, SelectedReader};
    let mut f = with_elements(&requirements());
    let d = f.occurrence("reqs")["elements"][0]["sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    f.file(
        "c",
        "contract",
        "carrier",
        "text",
        d.as_bytes(),
        packet_support::reader(DIGEST_MENTION_READER),
    )
    .relation("r", "c", "c", "binds", "REQ-1")
    .root("c");
    let readers = Readers::from([(
        critx_wire::Key::parse("text").unwrap(),
        SelectedReader::DigestMention,
    )]);
    assert_eq!(
        f.examine(Level::Content, &readers).unwrap().content[&5],
        ContentFact::Agrees
    );
    f.occurrence("reqs")
        .as_object_mut()
        .unwrap()
        .remove("reader");
    f.occurrence("reqs")["opaque"] = json!(true);
    let facts = f.examine(Level::Content, &readers).unwrap();
    assert_eq!(facts.elements[&4], Err(FactReason::OpaqueHolder));
    assert_eq!(
        facts.content[&5],
        ContentFact::Unknown(FactReason::OpaqueHolder)
    );
    assert_eq!(facts.closures["c"], ClosureFact::Bound(vec![4, 5]));
    f.occurrence("reqs")["elements"][1]["sha256"] = json!(sha(b"wrong"));
    let facts = f.examine(Level::Content, &readers).unwrap();
    assert_eq!(facts.elements[&4], Err(FactReason::ElementDigestDiffers));
    assert_eq!(
        facts.closures["c"],
        ClosureFact::Unresolved(critx_wire::kernel::closure::Refusal::Missing)
    );
    f.files.remove("reqs.json");
    assert_eq!(
        f.examine(Level::Content, &readers).unwrap().elements[&4],
        Err(FactReason::MissingFile)
    );
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn an_opaque_element_cannot_mask_a_carrier_failure() {
    use critx_wire::Key;
    use critx_wire::packet::{
        ATTESTATION_FORMAT, BINDER_READER, ContentFact, DIGEST_MENTION_READER, SelectedReader,
    };
    use packet_support::reader;

    let mut f = with_elements(&requirements());
    let holder = f.occurrence("reqs").as_object_mut().unwrap();
    holder.remove("reader");
    holder.insert("opaque".into(), json!(true));
    let digest = holder["elements"][0]["sha256"].as_str().unwrap().to_owned();
    f.file(
        "c",
        "contract",
        "carrier",
        "text",
        digest.as_bytes(),
        reader(DIGEST_MENTION_READER),
    )
    .relation("unmentioned", "c", "c", "binds", "spec");
    let mut readers = Readers::from([(Key::parse("text").unwrap(), SelectedReader::DigestMention)]);
    let failed = ContentFact::Differs(FactReason::DigestNotMentioned);
    assert_eq!(
        f.examine(Level::Content, &readers).unwrap().content[&5],
        failed
    );
    f.relation("opaque-element", "c", "c", "binds", "REQ-1");
    assert_eq!(
        f.examine(Level::Content, &readers).unwrap().content[&5],
        failed
    );

    // A statement naming the element still has to match its digest and a declared triple.
    readers.insert(
        Key::parse("att.json").unwrap(),
        SelectedReader::Binder {
            format: ATTESTATION_FORMAT,
        },
    );
    for (stated, reason) in [
        (sha(b"other"), FactReason::DigestDiffers),
        (digest, FactReason::UndeclaredRelation),
    ] {
        let mut packet = f.clone();
        packet.json_file(
            "att",
            "attestation",
            "signature",
            "att.json",
            &json!({
                "format": ATTESTATION_FORMAT, "id": "att", "statement": "signature",
                "signer": {"id": "signed", "class": "tool"}, "not_before": "2026-11-17T10:00:00Z",
                "subjects": [{"occurrence": "REQ-1", "sha256": stated}]
            }),
            reader(BINDER_READER),
        );
        assert_eq!(
            packet.examine(Level::Content, &readers).unwrap().content[&6],
            ContentFact::Differs(reason)
        );
    }
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn a_withheld_subject_cannot_mask_a_declarative_carrier_failure() {
    use critx_wire::packet::{ContentFact, SelectedReader};

    let mut vocabulary = profile();
    vocabulary["readers"][0]["references"] = json!([
        {"at":"/binding/sha256","relation":"binds","name":"/name"},
        {"at":"/verified","relation":"verifies"}
    ]);
    let bytes = serde_json::to_vec(&vocabulary).unwrap();
    let profile = read_profile(&bytes).unwrap();
    let readers = Readers::from([(
        critx_wire::Key::parse("proof").unwrap(),
        SelectedReader::Declarative(profile.reader("example.proof-record").unwrap()),
    )]);
    let mut base = small();
    base.file("p", "policy", "profile", "profile.json", &bytes, declared())
        .manifest_profile("p");
    base.occurrences.push(json!({
        "id":"hidden","kind":"source","role":"item","path":"hidden","reader":declared(),
        "disclosure":"internal","withheld":{"class":"internal","commitment":sha(b"commitment")}
    }));
    let carrier = base.occurrences.len();
    let digest = base.digest("kernel");
    let compare = |document: Value, relation: Option<&str>| {
        let mut f = base.clone();
        f.json_file(
            "proof",
            "evidence",
            "proof",
            "proof",
            &document,
            json!({"reader_id":"example.proof-record","names":[{"native":"hidden","occurrence":"hidden"}]}),
        );
        if let Some(relation) = relation {
            f.relation("known", "proof", "proof", relation, "kernel");
        }
        let before = f.examine(Level::Content, &readers).unwrap().content[&carrier];
        f.relation("withheld", "proof", "proof", "binds", "hidden");
        let after = f.examine(Level::Content, &readers).unwrap().content[&carrier];
        (before, after)
    };
    for (document, relation, reason) in [
        (
            json!({"binding":{"sha256":false}}),
            None,
            FactReason::UnreadableCarrier,
        ),
        (
            json!({"binding":{"name":"other","sha256":digest}}),
            None,
            FactReason::UnmappedName,
        ),
        (
            json!({"verified":digest}),
            None,
            FactReason::UndeclaredMention,
        ),
        (json!({}), Some("binds"), FactReason::UnmentionedRelation),
        (
            json!({}),
            Some("depends_on"),
            FactReason::UnmentionedRelation,
        ),
    ] {
        let failure = ContentFact::Differs(reason);
        assert_eq!(compare(document, relation), (failure, failure));
    }
    assert_eq!(
        compare(json!({"binding":{"name":"hidden","sha256":digest}}), None),
        (
            ContentFact::Differs(FactReason::UndeclaredMention),
            ContentFact::Unknown(FactReason::WithheldSubject)
        )
    );
}
