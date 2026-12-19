//! Relation facts, not a product examination report.
#[expect(
    dead_code_pub_in_binary,
    unused_attributes,
    reason = "J-FALSE-POSITIVE: rustc honors this shared-fixture expectation but diagnoses its scope"
)]
pub mod packet_support;
use critx_wire::packet::*;
use packet_support::{Fixture, declared, shape, small};
use serde_json::json;
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn check(f: &mut Fixture) -> PacketFacts<'_> {
    f.examine(Level::Declared, &Readers::new()).unwrap()
}
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn refused(f: &mut Fixture) -> (String, String) {
    let d = shape(f.examine(Level::Declared, &Readers::new()).unwrap_err());
    (d.code.into(), d.at)
}
fn at(code: &str, place: &str) -> (String, String) {
    (code.into(), place.into())
}
/// Verifies: FND-03-3.
#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn relation_vocabulary_matches_the_declared_endpoints() {
    // Each row specifies source kinds, target kinds (`*` is any), one
    // target per source, no cycle.
    let table: [(&str, &str, &str, bool, bool); 13] = [
        ("supersedes", "*", "same", true, true),
        ("derives_from", "*", "*", false, true),
        ("refines", "requirement", "requirement", false, true),
        (
            "projects",
            "report source record policy case",
            "*",
            false,
            true,
        ),
        (
            "satisfies",
            "source evidence report case",
            "requirement contract",
            false,
            false,
        ),
        ("verifies", "evidence record review", "*", false, false),
        ("supported_by", "case", "*", false, false),
        ("reviews", "review verdict attestation", "*", false, false),
        ("signs", "attestation", "*", false, false),
        ("decides", "decision attestation outcome", "*", false, false),
        ("binds", "*", "*", false, false),
        ("explains", "explanation report", "*", false, false),
        ("depends_on", "*", "*", false, false),
    ];
    let names: Vec<&str> = RelationName::ALL
        .iter()
        .map(|relation| relation.as_str())
        .collect();
    assert_eq!(names, table.map(|row| row.0));
    assert_eq!(Kind::ALL.len(), 16);
    let listed = |kinds: &str, kind: Kind| {
        kinds == "*" || kinds.split(' ').any(|name| name == kind.as_str())
    };
    for (name, sources, targets, functional, strict) in table {
        let relation = RelationName::parse(name).unwrap();
        assert_eq!(relation_is_functional(relation), functional, "{name}");
        assert_eq!(relation_is_strict(relation), strict, "{name}");
        // `supersedes` carries no influence; every other relation carries
        // it from the target to the source.
        assert_eq!(
            relation_carries_influence(relation),
            name != "supersedes",
            "{name}"
        );
        for source in Kind::ALL {
            for target in Kind::ALL {
                let expected = listed(sources, *source)
                    && if targets == "same" {
                        source == target
                    } else {
                        listed(targets, *target)
                    };
                assert_eq!(
                    relation_permits(relation, *source, *target),
                    expected,
                    "{name}: {source} to {target}"
                );
            }
        }
        let (from, to) = relation_ends(relation);
        assert_eq!(from.len() == 16, sources == "*", "{name}");
        assert_eq!(
            to.len() == 16,
            targets == "*" || targets == "same",
            "{name}"
        );
    }
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn packet_refuses_a_relation_with_an_undeclared_end() {
    for (member, place) in [
        ("target", "/relations/3"),
        ("source", "/relations/3"),
        ("carrier", "/relations/3"),
    ] {
        let mut fixture = small();
        fixture.relation("r-new", "kernel", "kernel", "depends_on", "spec");
        fixture.relations[3][member] = json!("ghost");
        assert_eq!(
            refused(&mut fixture),
            at("invalid_relationship", place),
            "{member}"
        );
    }
    // A carrier is an occurrence, never an element.
    let mut fixture = small();
    fixture.json_file(
        "reqs",
        "requirement",
        "requirements",
        "reqs.json",
        &json!({"a": 1}),
        declared(),
    );
    let (digests, frame) = element_digests(&json!({"a": 1}), &[("REQ-a", "/a")]).unwrap();
    fixture.occurrence("reqs")["elements"] =
        json!([{"id": "REQ-a", "pointer": "/a", "sha256": digests[0]}]);
    fixture.occurrence("reqs")["frame_sha256"] = json!(frame);
    fixture.relation("r-el", "REQ-a", "kernel", "satisfies", "REQ-a");
    assert_eq!(
        refused(&mut fixture),
        at("invalid_relationship", "/relations/3")
    );
    // With an occurrence as its carrier the same row, to an element, is admitted.
    fixture.relations[3]["carrier"] = json!("kernel");
    assert!(check(&mut fixture).acyclic);
}

#[test]
fn packet_refuses_a_kind_pair_the_vocabulary_does_not_permit() {
    for (source, relation, target) in [
        ("kernel", "signs", "spec"),      // only an attestation signs
        ("kernel", "refines", "spec"),    // a requirement refines a requirement
        ("run", "satisfies", "kernel"),   // work satisfies a requirement or a contract
        ("kernel", "supersedes", "spec"), // a revision supersedes one of its own kind
        ("spec", "reviews", "kernel"),
    ] {
        let mut fixture = small();
        fixture.relation("r-new", source, source, relation, target);
        assert_eq!(
            refused(&mut fixture),
            at("invalid_relationship", "/relations/3"),
            "{source} {relation} {target}"
        );
    }
    let mut same_kind = small();
    same_kind.file(
        "spec-2",
        "requirement",
        "specification",
        "spec-2.md",
        b"revised\n",
        declared(),
    );
    same_kind.relation("r-new", "spec-2", "spec-2", "supersedes", "spec");
    assert!(check(&mut same_kind).acyclic);
}

#[test]
fn packet_refuses_an_opaque_source() {
    // An opaque occurrence is byte custody only: the source of no relation
    // and the carrier of none. It can be rested on.
    let mut source = small();
    source.relation("r-new", "kernel", "logo", "depends_on", "spec");
    assert_eq!(
        refused(&mut source),
        at("invalid_relationship", "/relations/3")
    );
    let mut carrier = small();
    carrier.relation("r-new", "logo", "kernel", "explains", "spec");
    assert_eq!(refused(&mut carrier).0, "invalid_relationship");
    let mut carrier = small();
    carrier.relation("r-new", "logo", "run", "depends_on", "spec");
    assert_eq!(
        refused(&mut carrier),
        at("invalid_relationship", "/relations/3")
    );
    assert!(
        check(&mut small()).acyclic,
        "`kernel depends_on logo` rests on an opaque file"
    );
}

#[test]
fn packet_fails_a_second_target_of_a_functional_relation() {
    let mut fixture = small();
    fixture
        .file(
            "spec-1",
            "requirement",
            "specification",
            "spec-1.md",
            b"first\n",
            declared(),
        )
        .file(
            "spec-0",
            "requirement",
            "specification",
            "spec-0.md",
            b"zeroth\n",
            declared(),
        )
        .relation("r-s1", "spec", "spec", "supersedes", "spec-1");
    assert!(check(&mut fixture).functional);
    fixture.relation("r-s0", "spec", "spec", "supersedes", "spec-0");
    assert!(!check(&mut fixture).functional);
    assert!(check(&mut small()).functional);
}
#[test]
fn packet_fails_a_cycle_of_a_strict_relation() {
    let mut fixture = small();
    fixture
        .file("a", "source", "kernel", "a.rs", b"a", declared())
        .file("b", "source", "kernel", "b.rs", b"b", declared())
        .file("c", "source", "kernel", "c.rs", b"c", declared())
        .relation("r-ab", "a", "a", "derives_from", "b")
        .relation("r-bc", "b", "b", "derives_from", "c");
    assert!(check(&mut fixture).acyclic);
    fixture.relation("r-ca", "c", "c", "derives_from", "a");
    assert!(!check(&mut fixture).acyclic);
    let mut own = small();
    own.relation("r-self", "kernel", "kernel", "projects", "kernel");
    assert!(!check(&mut own).acyclic);
    // A relation that may cycle does.
    let mut loose = small();
    loose
        .relation("r-back", "spec", "spec", "depends_on", "run")
        .relation("r-self", "kernel", "kernel", "depends_on", "kernel");
    assert!(check(&mut loose).acyclic);
}

#[test]
fn packet_refuses_two_rows_for_one_relation_source_and_target() {
    let mut fixture = small();
    fixture.relation("r-again", "run", "kernel", "satisfies", "spec");
    assert_eq!(
        refused(&mut fixture),
        at("invalid_relationship", "/relations/3")
    );
    // Another relation, source or target is another row.
    let mut other = small();
    other.relation("r-also", "kernel", "kernel", "depends_on", "spec");
    assert!(check(&mut other).acyclic);
}

#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn a_bound_profile_may_narrow_but_not_widen_a_relation() {
    let run = |sources: serde_json::Value| {
        let doc = json!({"format":PROFILE_FORMAT,"id":"p","kinds":[],"relations":[{"name":"seals","base":"signs","sources":sources}],"readers":[],"statements":[],"namespaces":[]});
        let mut f = small();
        f.json_file("p", "policy", PROFILE_ROLE, "p.json", &doc, declared())
            .manifest_profile("p");
        f.examine(Level::Declared, &Readers::new())
            .map(|facts| facts.acyclic)
    };
    assert!(run(json!(["attestation"])).unwrap());
    assert_eq!(
        shape(run(json!(["source"])).unwrap_err()).code,
        "invalid_relationship"
    );
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn the_core_image_has_read_only_kinds_and_edges() {
    let packet =
        packet_support::read_packet(&serde_json::to_vec(&small().manifest()).unwrap()).unwrap();
    let table = Table::of(&packet, None);
    assert_eq!(table.kinds()[1].id, table.id("kernel").unwrap());
    let edge = table.edges()[0];
    assert_eq!(
        (table.name(edge.src), table.name(edge.dst)),
        (Some("kernel"), Some("spec"))
    );
}
