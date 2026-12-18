//! Wire locates the glossary and binds the vocabulary, without judging the terms.
#[expect(
    dead_code_pub_in_binary,
    unused_attributes,
    reason = "J-FALSE-POSITIVE: rustc honors this shared-fixture expectation but diagnoses its scope"
)]
pub mod packet_support;
use critx_wire::packet::*;
use packet_support::{declared, reader, small};
use serde_json::json;
#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn glossary_and_profile_are_bound_occurrences_not_reader_selections() {
    let mut f = small();
    f.file(
        "glossary",
        "source",
        GLOSSARY_ROLE,
        "terms.json",
        b"not interpreted here",
        reader(GLOSSARY_READER),
    );
    let profile = json!({"format":PROFILE_FORMAT,"id":"p","kinds":[{"name":"code","base":"source","term":"code"}],"relations":[],"statements":[],"readers":[],"namespaces":[]});
    f.json_file(
        "p",
        "policy",
        PROFILE_ROLE,
        "vocab.json",
        &profile,
        declared(),
    );
    f.manifest_profile("p");
    let facts = f.examine(Level::Content, &Readers::new()).unwrap();
    assert_eq!(facts.glossary, Some(4));
    assert_eq!(facts.profile.unwrap().terms(), ["code"]);
    assert!(facts.content.is_empty());
    f.files.remove("vocab.json");
    assert!(
        f.examine(Level::Content, &Readers::new())
            .unwrap()
            .profile
            .is_none()
    );
    f.file(
        "g2",
        "policy",
        GLOSSARY_ROLE,
        "terms-2.json",
        b"",
        reader(GLOSSARY_READER),
    );
    assert_eq!(
        packet_support::shape(f.examine(Level::Declared, &Readers::new()).unwrap_err()).code,
        "malformed_input"
    );
    f.occurrences.pop();
    f.occurrence("glossary")["kind"] = json!("record");
    assert!(f.examine(Level::Declared, &Readers::new()).is_err());
}

use packet_support::read_profile;
use serde_json::Value;
#[expect(
    clippy::indexing_slicing,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn profile(terms: [Option<&str>; 3]) -> Value {
    let named = |name: Value, term: Option<&str>| {
        let mut entry = name;
        if let Some(term) = term {
            entry["term"] = json!(term);
        }
        entry
    };
    json!({
        "format": "critx-wire.profile/1",
        "id": "fixture.profile",
        "kinds": [
            named(json!({"name": "formal-model", "base": "source"}), terms[0]),
            {"name": "vocabulary", "base": "policy"},
        ],
        "relations": [named(json!({"name": "mirrors", "base": "derives_from"}), terms[1])],
        "statements": [named(json!({"name": "proof-check", "base": "examination"}), terms[2])],
        "readers": [],
        "namespaces": [],
    })
}

/// The terms the fixture's profile gives, each an entry of [`glossary`].
const TERMS: [Option<&str>; 3] = [Some("formal-model"), Some("mirroring"), Some("proof-check")];

/// The small packet with a profile that a contract binds and, unless
/// `None`, a glossary of kind `source`, as the last occurrence.
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn canonical(document: &Value) -> Vec<u8> {
    critx_wire::canonical_value_bytes(document).unwrap()
}
#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn a_term_is_documentation_and_no_part_of_the_signature() {
    let read = read_profile(&canonical(&profile(TERMS))).unwrap();
    assert_eq!(read.kinds[0].term.as_deref(), Some("formal-model"));
    assert_eq!(read.kinds[1].term, None);
    assert_eq!(read.relations[0].term.as_deref(), Some("mirroring"));
    assert_eq!(read.statements[0].term.as_deref(), Some("proof-check"));
    assert_eq!(read.terms(), ["formal-model", "mirroring", "proof-check"]);
    let twice = read_profile(&canonical(&profile([
        Some("zeta-model"),
        Some("alpha-link"),
        Some("zeta-model"),
    ])))
    .unwrap();
    assert_eq!(twice.terms(), ["alpha-link", "zeta-model"]);

    // A term is an entry identifier of a glossary, of at most 128 bytes.
    let defect = |member: &str, term: Value| {
        let mut document = profile(TERMS);
        document[member][0]["term"] = term;
        let defect = read_profile(&canonical(&document)).unwrap_err();
        (defect.code.to_owned(), defect.at)
    };
    let invalid = |member: &str| ("invalid_value".to_owned(), format!("/{member}/0/term"));
    for member in ["kinds", "relations", "statements"] {
        for term in [
            json!("Formal-Model"),
            json!("-formal"),
            json!("formal_model"),
            json!("formal model"),
            json!(""),
            json!("a".repeat(129)),
        ] {
            assert_eq!(defect(member, term.clone()), invalid(member), "{term}");
        }
        assert_eq!(
            defect(member, json!(7)),
            ("wrong_type".to_owned(), format!("/{member}/0/term"))
        );
    }
    let mut longest = profile(TERMS);
    longest["kinds"][0]["term"] = json!("a".repeat(128));
    assert!(read_profile(&canonical(&longest)).is_ok());
    // Only the names a profile adds have a term.
    let mut reader_term = profile(TERMS);
    reader_term["readers"] =
        json!([{"reader_id": "fixture.reader", "references": [], "term": "formal-model"}]);
    assert_eq!(
        read_profile(&canonical(&reader_term)).unwrap_err().at,
        "/readers/0"
    );
    let mut shadowing = profile(TERMS);
    shadowing["readers"] = json!([{"reader_id": GLOSSARY_READER, "references": []}]);
    let defect = read_profile(&canonical(&shadowing)).unwrap_err();
    assert_eq!(
        (defect.code, defect.at.as_str()),
        ("name_shadows_core", "/readers/0/reader_id")
    );
}

#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn a_glossary_may_use_a_bound_specialization_of_source() {
    let mut f = small();
    let p = profile(TERMS);
    f.json_file("p", "policy", PROFILE_ROLE, "p.json", &p, declared())
        .manifest_profile("p");
    f.file(
        "g",
        "formal-model",
        GLOSSARY_ROLE,
        "terms",
        b"terms",
        reader(GLOSSARY_READER),
    );
    assert_eq!(
        f.examine(Level::Declared, &Readers::new())
            .unwrap()
            .glossary,
        Some(5)
    );
}
