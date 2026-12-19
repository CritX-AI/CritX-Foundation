//! A packet's verified bodies, relations and extracted statements remain distinguishable.
#[expect(
    dead_code_pub_in_binary,
    unused_attributes,
    reason = "J-FALSE-POSITIVE: rustc honors this shared-fixture expectation but diagnoses its scope"
)]
pub mod packet_support;
use critx_wire::{
    self as wire, Code, ContentStatement as ReaderStatement, Key, Limits, Refusal, W, packet::*,
};
use packet_support::{declared, reader, sha, small};
use serde_json::json;

/// Verifies: FND-03-2.
#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn closures_depend_on_every_reachable_body() {
    let mut packet = small();
    let facts = packet.examine(Level::Declared, &Readers::new()).unwrap();
    assert_eq!(facts.closures["run"], ClosureFact::Bound(vec![0, 1, 2, 3]));
    packet.files.remove("spec.md");
    packet.files.insert("logo.bin".into(), vec![0; 4]);
    let facts = packet.examine(Level::Declared, &Readers::new()).unwrap();
    assert_eq!(facts.files[0], FileState::Missing);
    assert_eq!(facts.files[3], FileState::BindingMismatch);
    assert!(matches!(
        facts.closures["run"],
        ClosureFact::Unresolved(wire::kernel::closure::Refusal::Unverified)
    ));
    packet.roots.push("absent".into());
    assert_eq!(
        packet
            .examine(Level::Declared, &Readers::new())
            .unwrap()
            .closures["absent"],
        ClosureFact::Unresolved(wire::kernel::closure::Refusal::Missing)
    );
}

struct Probe(std::cell::Cell<usize>);
impl ContentReader for Probe {
    fn statements(&self, _: &[u8], _: &Limits) -> W<Vec<ReaderStatement>> {
        self.0.set(self.0.get() + 1);
        Ok(Vec::new())
    }
}
#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn only_a_matching_explicit_selection_reads_verified_content() {
    let probe = Probe(std::cell::Cell::new(0));
    let mut f = small();
    f.file(
        "extra",
        "policy",
        "notes",
        "notes",
        b"original",
        reader("example.notes/1"),
    );
    let mut readers = Readers::from([(
        Key::parse("notes").unwrap(),
        SelectedReader::Content {
            id: "wrong/1",
            reader: &probe,
        },
    )]);
    assert_eq!(
        Refusal::from(f.examine(Level::Content, &readers).unwrap_err()).code,
        Code::InvalidRelationship
    );
    assert_eq!(probe.0.get(), 0);
    readers.insert(
        Key::parse("notes").unwrap(),
        SelectedReader::Content {
            id: "example.notes/1",
            reader: &probe,
        },
    );
    assert!(
        f.examine(Level::Declared, &readers)
            .unwrap()
            .content
            .is_empty()
    );
    let facts = f.examine(Level::Content, &readers).unwrap();
    assert_eq!(probe.0.get(), 1);
    assert_eq!(facts.content.get(&4), Some(&ContentFact::Agrees));
    assert!(!facts.content.contains_key(&3)); // opaque logo
    f.relation("extra-link", "extra", "extra", "depends_on", "spec");
    assert_eq!(
        f.examine(Level::Content, &readers).unwrap().content[&4],
        ContentFact::Differs(FactReason::UnstatedRelation)
    );
    f.files.insert("notes".into(), b"changed!".to_vec());
    assert!(
        !f.examine(Level::Content, &readers)
            .unwrap()
            .content
            .contains_key(&4)
    );
    assert_eq!(probe.0.get(), 2);
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn binders_and_digest_mentions_retain_the_named_occurrences() {
    let mut f = small();
    f.file(
        "bundle",
        "record",
        "bundle",
        "bundle.bin",
        b"bundle",
        declared(),
    );
    f.file(
        "receipt",
        "evidence",
        "receipt",
        "receipt.json",
        b"receipt",
        declared(),
    );
    f.json_file("att","attestation","signature","att.json",&json!({"format":ATTESTATION_FORMAT,"id":"att","statement":"signature","signer":{"id":"signed","class":"tool"},
        "subjects":[{"occurrence":"spec","sha256":f.digest("spec")}],"not_before":"2026-11-17T10:00:00Z",
        "bundle":{"occurrence":"bundle","sha256":sha(b"bundle")},"receipt":{"occurrence":"receipt","sha256":sha(b"receipt")}}),reader(BINDER_READER));
    for (id, rel) in [
        ("spec", "signs"),
        ("bundle", "depends_on"),
        ("receipt", "depends_on"),
    ] {
        f.relation(&format!("r-{id}"), "att", "att", rel, id);
    }
    f.file(
        "text",
        "contract",
        "binding",
        "text",
        f.digest("att").as_bytes(),
        reader(DIGEST_MENTION_READER),
    );
    f.relation("mention", "text", "text", "binds", "att");
    let readers = Readers::from([
        (
            Key::parse("att.json").unwrap(),
            SelectedReader::Binder {
                format: ATTESTATION_FORMAT,
            },
        ),
        (Key::parse("text").unwrap(), SelectedReader::DigestMention),
    ]);
    let facts = f.examine(Level::Content, &readers).unwrap();
    assert_eq!(facts.content[&6], ContentFact::Agrees);
    assert_eq!(facts.content[&7], ContentFact::Agrees);
    assert_eq!(facts.attestations[&6].bundle, Some(b"bundle".as_slice()));
    assert_eq!(facts.attestations[&6].receipt, Some(b"receipt".as_slice()));
    f.files.remove("receipt.json");
    assert!(
        f.examine(Level::Content, &readers).unwrap().attestations[&6]
            .receipt
            .is_none()
    );
    f.files.insert("text".into(), b"none".to_vec());
    f.occurrence("text")["bytes"] = json!(4);
    f.occurrence("text")["sha256"] = json!(sha(b"none"));
    assert_eq!(
        f.examine(Level::Content, &readers).unwrap().content[&7],
        ContentFact::Differs(FactReason::DigestNotMentioned)
    );
}

#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn a_located_packet_cannot_list_its_manifest_or_descend_through_it() {
    let l = Limits::default();
    for key in ["packet.json", "PACKET.json", "packet.json/member"] {
        let mut f = small();
        f.occurrence("spec")["path"] = json!(key);
        let manifest = serde_json::to_vec(&f.manifest()).unwrap();
        let reference = wire::RecordRef {
            key: Key::parse("packet.json").unwrap(),
            format: PACKET_FORMAT.into(),
            byte_len: manifest.len() as u64,
            sha256: wire::sha256_hex(&manifest),
        };
        let set = wire::ArtifactSet::new(
            &[wire::SealedArtifact {
                key: "packet.json",
                bytes: &manifest,
            }],
            l.artifacts,
        )
        .unwrap();
        for error in [
            read_bound_packet(&reference, &set, None, &l).unwrap_err(),
            examine(&reference, &set, Level::Declared, &Readers::new(), &l).unwrap_err(),
        ] {
            let r = Refusal::from(error);
            assert_eq!(
                (r.code, r.key.as_ref(), r.pointer.as_str()),
                (
                    Code::InvalidRelationship,
                    Some(&reference.key),
                    "/occurrences/0/path"
                )
            );
        }
    }
}

/// Verifies: FND-03-3.
#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn packet_key_conflicts_are_located_at_the_member() {
    for (paths, bad) in [
        (vec!["report", "report.json", "report/units.json"], 2),
        (vec!["a", "a"], 1),
        (vec!["Plan.json", "plan.json"], 1),
        (vec!["Runs", "runs/one.txt"], 1),
        (vec!["Docs/a", "docs/b"], 1),
    ] {
        let mut f = packet_support::Fixture::new();
        for (i, path) in paths.into_iter().enumerate() {
            f.file(&format!("o{i}"), "record", "file", path, b"", declared());
        }
        f.root("o0");
        let e = Refusal::from(
            read_packet(
                &serde_json::to_vec(&f.manifest()).unwrap(),
                None,
                &Limits::default(),
            )
            .unwrap_err(),
        );
        assert_eq!(
            (e.code, e.pointer),
            (
                Code::InvalidRelationship,
                format!("/occurrences/{bad}/path")
            )
        );
        f.occurrences.remove(bad);
        assert!(
            read_packet(
                &serde_json::to_vec(&f.manifest()).unwrap(),
                None,
                &Limits::default()
            )
            .is_ok()
        );
    }
}
/// Verifies: FND-03-1.
#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn declared_custody_counts_the_manifest_and_withheld_sources() {
    let mut f = small();
    f.occurrence("logo")["disclosure"] = json!("restricted");
    f.occurrence("logo")["withheld"] = json!({"class":"restricted"});
    let bytes = serde_json::to_vec(&f.manifest()).unwrap();
    let mut l = Limits::default();
    l.artifacts.max_total_bytes = bytes.len() as u64 + 23 + 18 + 9;
    l.artifacts.max_files = 5;
    l.artifacts.max_file_bytes = 23;
    assert!(read_packet(&bytes, None, &l).is_ok());
    for change in ["total", "sources", "file"] {
        let mut lower = l;
        match change {
            "total" => lower.artifacts.max_total_bytes -= 1,
            "sources" => lower.artifacts.max_files -= 1,
            _ => lower.artifacts.max_file_bytes -= 1,
        }
        let r = Refusal::from(read_packet(&bytes, None, &lower).unwrap_err());
        let (name, node) = match change {
            "total" => ("max_total_bytes", "/occurrences"),
            "sources" => ("max_files", "/occurrences"),
            _ => ("max_file_bytes", "/occurrences/0/bytes"),
        };
        assert_eq!(r.code, Code::Limit);
        assert_eq!(r.pointer, format!("/limits/artifacts/{name}"));
        assert_eq!(r.node_pointer.as_deref(), Some(node));
    }
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn failed_reader_extractions_do_not_hide_independent_roots() {
    struct Failed;
    impl ContentReader for Failed {
        fn statements(&self, _: &[u8], _: &Limits) -> W<Vec<ContentStatement>> {
            Err(Refusal::new(Code::MalformedInput, None, "").into())
        }
    }
    let mut f = small();
    f.file(
        "b",
        "attestation",
        "signer",
        "b.json",
        b"bad",
        reader(BINDER_READER),
    )
    .root("b");
    f.file("c", "record", "log", "c.json", b"bad", reader("example/1"))
        .root("c");
    let readers = Readers::from([
        (
            Key::parse("b.json").unwrap(),
            SelectedReader::Binder {
                format: ATTESTATION_FORMAT,
            },
        ),
        (
            Key::parse("c.json").unwrap(),
            SelectedReader::Content {
                id: "example/1",
                reader: &Failed,
            },
        ),
    ]);
    let facts = f.examine(Level::Content, &readers).unwrap();
    assert_eq!(facts.closures["run"], ClosureFact::Bound(vec![0, 1, 2, 3]));
    for (i, id) in [(4, "b"), (5, "c")] {
        assert_eq!(
            facts.content[&i],
            ContentFact::Differs(FactReason::UnreadableCarrier)
        );
        assert_eq!(
            facts.closures[id],
            ClosureFact::Unresolved(wire::kernel::closure::Refusal::Missing)
        );
    }
    let mut bad: serde_json::Value =
        serde_json::from_slice(include_bytes!("golden/attestation.json")).unwrap();
    bad["statement"] = json!("undeclared");
    let bytes = serde_json::to_vec(&bad).unwrap();
    f.files.insert("b.json".into(), bytes.clone());
    f.occurrence("b")["bytes"] = json!(bytes.len());
    f.occurrence("b")["sha256"] = json!(sha(&bytes));
    let r = Refusal::from(f.examine(Level::Declared, &readers).unwrap_err());
    assert_eq!(
        (r.code, r.key, r.pointer.as_str()),
        (
            Code::MalformedInput,
            Some(Key::parse("b.json").unwrap()),
            "/statement"
        )
    );
}
#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn bound_plan_and_profile_refusals_name_the_member() {
    for role in [PLAN_ROLE, PROFILE_ROLE] {
        let mut f = small();
        f.file("p", "policy", role, "p.json", b"{}", declared());
        if role == PLAN_ROLE {
            f.plan = Some("p".into());
        } else {
            f.manifest_profile("p");
        }
        let r = Refusal::from(f.examine(Level::Declared, &Readers::new()).unwrap_err());
        assert_eq!(
            (r.code, r.key, r.pointer.as_str()),
            (
                Code::MalformedInput,
                Some(Key::parse("p.json").unwrap()),
                "/format"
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
fn full_relation_table_scans_one_carrier_and_keeps_room_for_extracted_edges() {
    use std::time::{Duration, Instant};
    struct Mention;
    impl ContentReader for Mention {
        fn statements(&self, _: &[u8], _: &Limits) -> W<Vec<ContentStatement>> {
            let mention = ContentStatement {
                relation: None,
                source: Who::Carrier,
                source_digest: None,
                target: Who::Occurrence("o0".into()),
                target_digest: None,
                target_bytes: None,
            };
            Ok(vec![mention; MAX_ITEMS]) // repeated extraction costs one edge
        }
    }
    let mut f = packet_support::Fixture::new();
    let mut body = vec![b'f'; 8 << 20];
    for i in 0..64 {
        let id = format!("o{i}");
        f.file(&id, "source", "item", &id, &[i], declared());
        body.extend_from_slice(wire::sha256_hex(&[i]).as_str().as_bytes());
        for j in 0..64 {
            f.relation(&format!("r{i}-{j}"), "text", &id, "binds", &format!("o{j}"));
        }
    }
    f.file(
        "text",
        "contract",
        "binding",
        "text",
        &body,
        reader(DIGEST_MENTION_READER),
    );
    f.file(
        "extra",
        "record",
        "note",
        "extra",
        b"note",
        reader("example/1"),
    )
    .root("extra");
    let readers = Readers::from([
        (Key::parse("text").unwrap(), SelectedReader::DigestMention),
        (
            Key::parse("extra").unwrap(),
            SelectedReader::Content {
                id: "example/1",
                reader: &Mention,
            },
        ),
    ]);
    let start = Instant::now();
    let facts = f.examine(Level::Content, &readers).unwrap();
    assert_eq!(facts.content[&64], ContentFact::Agrees);
    assert_eq!(
        facts.closures["extra"],
        ClosureFact::Bound((0..64).chain([65]).collect())
    );
    assert!(start.elapsed() < Duration::from_secs(10));

    // Same length and prefix, but now the last needle is absent from the whole hex run.
    let last = body.last_mut().unwrap();
    *last = if *last == b'0' { b'1' } else { b'0' };
    f.occurrence("text")["sha256"] = json!(sha(&body));
    f.files.insert("text".into(), body);
    assert_eq!(
        f.examine(Level::Content, &readers).unwrap().content[&64],
        ContentFact::Differs(FactReason::DigestNotMentioned)
    );
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn lexical_refusals_do_not_echo_untrusted_names() {
    // A numeric object name is not an array index, even when their pointers look alike.
    for hostile in ["spoof/~1", "4321"] {
        let input =
            format!(r#"{{"occurrences":[{{"{hostile}":[[["a string longer than the name"]]]}}]}}"#);
        for (depth, string, budget) in [(4, 64, "max_depth"), (16, 12, "max_string_bytes")] {
            let mut limits = Limits::default();
            limits.json.max_depth = depth;
            limits.json.max_string_bytes = string;
            let bytes = input.as_bytes();
            for err in [
                read_packet(bytes, None, &limits).unwrap_err(),
                read_binder("critx-wire.attestation/1", bytes, None, &limits).unwrap_err(),
                read_plan(bytes, None, &limits).unwrap_err(),
                read_pins(bytes, &limits).unwrap_err(),
                read_profile(bytes, &limits).unwrap_err(),
            ] {
                let public = format!("{err:?} {err}");
                let r = Refusal::from(err);
                assert_eq!(r.pointer, format!("/limits/json/{budget}"));
                assert_eq!(r.node_pointer.as_deref(), Some("/occurrences/0"));
                assert!(
                    !format!("{public} {r:?} {r}").contains(hostile.split('/').next().unwrap())
                );
            }
        }
    }
    let mut doc = small().manifest();
    let odd = "untrusted/~".repeat(100);
    doc["occurrences"][0][&odd] = json!(null);
    let mut limits = Limits::default();
    for (bytes, code, pointer) in [
        (
            serde_json::to_vec(&doc).unwrap(),
            Code::MalformedInput,
            "/occurrences/0",
        ),
        (
            format!(r#"{{"{odd}":1,"{odd}":1}}"#).into_bytes(),
            Code::MalformedInput,
            "",
        ),
        (
            serde_json::to_vec(&small().manifest()).unwrap(),
            Code::Limit,
            "/limits/json/max_nodes",
        ),
    ] {
        if code == Code::Limit {
            limits.json.max_nodes = 1;
        }
        let reference = wire::RecordRef {
            key: Key::parse("p.json").unwrap(),
            format: PACKET_FORMAT.into(),
            byte_len: bytes.len() as u64,
            sha256: wire::sha256_hex(&bytes),
        };
        let set = wire::ArtifactSet::new(
            &[wire::SealedArtifact {
                key: "p.json",
                bytes: &bytes,
            }],
            limits.artifacts,
        )
        .unwrap();
        let r = Refusal::from(read_bound_packet(&reference, &set, None, &limits).unwrap_err());
        assert_eq!(
            (r.code, r.key, r.pointer.as_str()),
            (code, Some(reference.key), pointer)
        );
    }
}

#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn examination_requires_the_actual_cited_packet_and_ascii_manifest_key() {
    let bytes = serde_json::to_vec(&small().manifest()).unwrap();
    let l = Limits::default();
    let set = wire::ArtifactSet::new(
        &[
            wire::SealedArtifact {
                key: "p",
                bytes: &bytes,
            },
            wire::SealedArtifact {
                key: "Review notes",
                bytes: &bytes,
            },
        ],
        l.artifacts,
    )
    .unwrap();
    for (name, len, code, at) in [
        ("p", bytes.len() + 1, Code::BindingMismatch, "/byte_len"),
        ("missing", bytes.len(), Code::MissingArtifact, ""),
        ("Review notes", bytes.len(), Code::MalformedInput, "/key"),
    ] {
        let reference = wire::RecordRef {
            key: Key::parse(name).unwrap(),
            format: PACKET_FORMAT.into(),
            byte_len: len as u64,
            sha256: wire::sha256_hex(&bytes),
        };
        let r = Refusal::from(
            examine(&reference, &set, Level::Declared, &Readers::new(), &l).unwrap_err(),
        );
        assert_eq!(
            (r.code, r.key, r.pointer.as_str()),
            (code, Some(reference.key), at)
        );
    }
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn a_closure_uses_the_retained_depth_ceiling() {
    let mut f = packet_support::Fixture::new();
    for i in 0..=65 {
        let id = format!("o{i}");
        f.file(&id, "record", "file", &id, b"x", declared());
        if i != 0 {
            let parent = format!("o{}", i - 1);
            f.relation(&id, &parent, &parent, "depends_on", &id);
        }
    }
    f.root("o1");
    assert!(matches!(
        f.examine(Level::Declared, &Readers::new())
            .unwrap()
            .closures["o1"],
        ClosureFact::Bound(_)
    ));
    f.root("o0");
    let r = Refusal::from(f.examine(Level::Declared, &Readers::new()).unwrap_err());
    assert_eq!(r.node_pointer.as_deref(), Some("/roots/1"));
    assert_eq!(
        (r.code, r.key, r.pointer.as_str()),
        (
            Code::Limit,
            Some(Key::parse("packet.json").unwrap()),
            "/limits/packet/closure/max_depth"
        )
    );
}
