//! The strict readers of the packet shapes.
#[expect(
    dead_code_pub_in_binary,
    unused_attributes,
    reason = "J-FALSE-POSITIVE: rustc honors this shared-fixture expectation but diagnoses its scope"
)]
pub mod packet_support;

use critx_wire::{
    kernel::{custody, lexical},
    packet::{
        AssurancePlan as Plan, Binder, Defect, Disclosure, Interpretation, Kind, MAX_INTEGER,
        RelationName, ReviewBasis, Statement,
    },
};
use packet_support::{read_binder, read_packet, read_pins, read_plan, sha, small};
use serde_json::{Value, json};

#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn packet(manifest: &Value) -> Result<critx_wire::packet::Packet, Defect> {
    read_packet(&serde_json::to_vec(manifest).unwrap())
}

#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn defect(manifest: &Value) -> (String, String) {
    let defect = packet(manifest).unwrap_err();
    (defect.code.to_owned(), defect.at)
}

fn refused(code: &str, at: &str, manifest: &Value) {
    assert_eq!(defect(manifest), (code.to_owned(), at.to_owned()));
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn manifest_reader_returns_the_declared_table() {
    let packet = packet(&small().manifest()).unwrap();
    assert_eq!(packet.id, "fixture");
    assert_eq!(packet.occurrences.len(), 4);
    assert_eq!(packet.occurrences[0].kind, Kind::Requirement);
    assert_eq!(packet.occurrences[1].path, "src/kernel.rs");
    assert_eq!(packet.occurrences[1].bytes, Some(18));
    assert_eq!(packet.occurrences[1].disclosure, Disclosure::Public);
    assert_eq!(packet.occurrences[3].interpretation, Interpretation::Opaque);
    assert_eq!(packet.relations[1].relation, RelationName::Verifies);
    assert_eq!(packet.roots, ["run"]);
    assert_eq!(packet.plan, None);
    assert!(!packet.is_public());
    // What is read is what is written: the closed object round-trips.
    assert_eq!(packet.to_value(), small().manifest());
}

#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn manifest_reader_refuses_a_duplicate_key_before_anything_else() {
    // The second `id` is refused although the document is also not a packet.
    let defect = read_packet(br#"{"format":"other","id":"a","id":"b"}"#).unwrap_err();
    assert_eq!(defect.code, "duplicate_key");
    let nested = br#"{"format":"critx-wire.packet/1","id":"a","occurrences":[{"id":"x","id":"x"}],"roots":["x"],"relations":[]}"#;
    assert_eq!(read_packet(nested).unwrap_err().code, "duplicate_key");
}

#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn manifest_reader_refuses_what_is_not_utf8_json() {
    for bytes in [&b"{"[..], b"\xff\xfe", b"", b"{} {}", b"[1,]"] {
        assert_eq!(
            read_packet(bytes).unwrap_err().code,
            "not_json",
            "{bytes:?}"
        );
    }
}

#[test]
#[expect(
    clippy::indexing_slicing,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn manifest_reader_refuses_an_unknown_member_at_every_object() {
    let mut top = small().manifest();
    top["authority"] = json!("granted");
    refused("unknown_member", "", &top);

    let mut occurrence = small().manifest();
    occurrence["occurrences"][0]["profile"] = json!("x");
    refused("unknown_member", "/occurrences/0", &occurrence);

    let mut reader = small().manifest();
    reader["occurrences"][0]["reader"]["level"] = json!("content");
    refused("unknown_member", "/occurrences/0/reader", &reader);

    let mut relation = small().manifest();
    relation["relations"][0]["note"] = json!("x");
    refused("unknown_member", "/relations/0", &relation);

    let mut predecessor = small().manifest();
    predecessor["predecessor"] = json!({"bytes": 1, "sha256": sha(b"p"), "id": "x"});
    refused("unknown_member", "/predecessor", &predecessor);
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn manifest_reader_refuses_a_missing_member() {
    for member in ["format", "id", "occurrences", "roots", "relations"] {
        let mut manifest = small().manifest();
        manifest.as_object_mut().unwrap().remove(member);
        refused("missing_member", &format!("/{member}"), &manifest);
    }
    for member in ["id", "kind", "role", "path", "disclosure"] {
        let mut manifest = small().manifest();
        manifest["occurrences"][0]
            .as_object_mut()
            .unwrap()
            .remove(member);
        refused(
            "missing_member",
            &format!("/occurrences/0/{member}"),
            &manifest,
        );
    }
    for member in ["id", "carrier", "source", "relation", "target"] {
        let mut manifest = small().manifest();
        manifest["relations"][0]
            .as_object_mut()
            .unwrap()
            .remove(member);
        refused(
            "missing_member",
            &format!("/relations/0/{member}"),
            &manifest,
        );
    }
}

/// An object-typed member is a JSON object and nothing else. Each array here
/// carries exactly the values of the object it replaces, in member order.
#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn manifest_reader_refuses_an_array_where_an_object_is_specified() {
    let digest = sha(b"x");
    let mut manifest = small().manifest();
    manifest["occurrences"][0]["reader"] = json!(["declared", []]);
    refused("wrong_type", "/occurrences/0/reader", &manifest);

    let mut manifest = small().manifest();
    manifest["relations"][0] = json!(["r-satisfies", "kernel", "kernel", "satisfies", "spec"]);
    refused("wrong_type", "/relations/0", &manifest);

    let mut manifest = small().manifest();
    manifest["predecessor"] = json!([1, digest]);
    refused("wrong_type", "/predecessor", &manifest);

    let mut manifest = small().manifest();
    manifest["catalog"] = json!(["catalog", 1, digest]);
    refused("wrong_type", "/catalog", &manifest);

    let mut manifest = small().manifest();
    let first = manifest["occurrences"][0].clone();
    manifest["occurrences"][0] =
        Value::Array(first.as_object().unwrap().values().cloned().collect());
    refused("wrong_type", "/occurrences/0", &manifest);

    assert_eq!(read_packet(b"[]").unwrap_err().code, "wrong_type");
}

/// A size is accepted exactly when the lexical kernel accepts its text: `0`
/// or a non-zero digit followed by digits, within the maximum.
#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn size_acceptance_agrees_with_the_lexical_kernel() {
    let ceiling = critx_wire::ArtifactLimits::default().max_file_bytes;
    let spellings = [
        "0",
        "7",
        "18",
        "8388608",
        "8388609",
        "268435456",
        "268435457",
        "7.0",
        "1.0",
        "1e0",
        "1E0",
        "07",
        "00",
        "-1",
        "-0",
        "0.0",
        "1e2",
        "18446744073709551615",
        "18446744073709551616",
        "18446744073709551617",
        "99999999999999999999999999",
        "\"7\"",
        "true",
        "null",
        "[7]",
    ];
    let mut accepted = Vec::new();
    for spelling in spellings {
        // The spelling is put into the manifest as raw text, so the reader
        // sees exactly these bytes for the number.
        let text = serde_json::to_string(&small().manifest())
            .unwrap()
            .replacen("\"bytes\":23", &format!("\"bytes\":{spelling}"), 1);
        assert!(
            text.contains(&format!("\"bytes\":{spelling}")),
            "{spelling}"
        );
        let result = read_packet(text.as_bytes());
        let kernel = lexical::parse_decimal(ceiling, spelling.as_bytes());
        assert_eq!(result.is_ok(), kernel.is_some(), "{spelling}: {result:?}");
        if let Ok(packet) = &result {
            assert_eq!(packet.occurrences[0].bytes, kernel, "{spelling}");
            accepted.push(spelling);
        }
    }
    assert_eq!(
        accepted,
        ["0", "7", "18", "8388608", "8388609", "268435456"]
    );

    // The same rule holds where the maximum is 2^63 - 1, the largest
    // integer every representation of the shapes holds.
    for spelling in [
        "0",
        "7.0",
        "1e0",
        "07",
        "9223372036854775807",
        "9223372036854775808",
        "18446744073709551615",
        "18446744073709551617",
    ] {
        let text = format!(
            r#"{{"format":"critx-wire.packet/1","id":"p","predecessor":{{"bytes":{spelling},"sha256":"{}"}},"occurrences":[],"roots":[],"relations":[]}}"#,
            sha(b"p")
        );
        let size_refused = matches!(
            read_packet(text.as_bytes()),
            Err(Defect {
                code: "invalid_size" | "invalid_number" | "not_json",
                ..
            })
        );
        let kernel = lexical::parse_decimal(MAX_INTEGER, spelling.as_bytes());
        assert_eq!(!size_refused, kernel.is_some(), "{spelling}");
    }
}

#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn manifest_reader_names_the_defect_of_a_size() {
    let with = |spelling: &str| {
        serde_json::to_string(&small().manifest())
            .unwrap()
            .replacen("\"bytes\":23", &format!("\"bytes\":{spelling}"), 1)
    };
    // A float and an integer above 2^63 - 1 are refused as numbers no
    // shape holds; a negative integer is no size.
    for (spelling, code) in [
        ("7.0", "invalid_number"),
        ("1e0", "invalid_number"),
        ("-1", "invalid_size"),
        ("9223372036854775808", "invalid_number"),
        ("18446744073709551617", "invalid_number"),
    ] {
        let defect = read_packet(with(spelling).as_bytes()).unwrap_err();
        assert_eq!(
            (defect.code, defect.at.as_str()),
            (code, "/occurrences/0/bytes"),
            "{spelling}"
        );
    }
    // A padded integer is not JSON at all.
    assert_eq!(
        read_packet(with("07").as_bytes()).unwrap_err().code,
        "not_json"
    );
    assert_eq!(
        read_packet(with("\"7\"").as_bytes()).unwrap_err().code,
        "wrong_type"
    );
    // A size above the per-file ceiling is a custody refusal, not a spelling.
    let defect = read_packet(with("268435457").as_bytes()).unwrap_err();
    assert_eq!(
        (defect.code, defect.at.as_str()),
        ("custody_exceeded", "/limits/artifacts/max_file_bytes")
    );
    // A request lowers the ceiling.
    let lowered = custody::Profile {
        max_artifact: 22,
        ..custody::BASELINE
    };
    let bytes = serde_json::to_vec(&small().manifest()).unwrap();
    assert!(read_packet(&bytes).is_ok());
    assert_eq!(
        critx_wire::read_packet(
            &bytes,
            None,
            &critx_wire::Limits {
                artifacts: critx_wire::ArtifactLimits {
                    max_file_bytes: lowered.max_artifact,
                    ..Default::default()
                },
                ..Default::default()
            }
        )
        .map_err(packet_support::shape)
        .unwrap_err()
        .code,
        "custody_exceeded"
    );
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn manifest_reader_checks_identifiers_digests_keys_and_vocabularies() {
    let cases: [(&str, Value, &str); 16] = [
        ("/id", json!("a b"), "invalid_identifier"),
        ("/id", json!(""), "invalid_identifier"),
        ("/id", json!("i".repeat(129)), "invalid_identifier"),
        ("/id", json!(7), "wrong_type"),
        ("/occurrences/0/id", json!("native:x"), "invalid_identifier"),
        ("/occurrences/0/role", json!("a/b"), "invalid_identifier"),
        ("/occurrences/0/kind", json!("binary"), "unknown_name"),
        (
            "/occurrences/0/disclosure",
            json!("secret"),
            "invalid_value",
        ),
        (
            "/occurrences/0/sha256",
            json!(sha(b"x").to_uppercase()),
            "invalid_digest",
        ),
        (
            "/occurrences/0/sha256",
            json!(sha(b"x").trim_start_matches("sha256:")),
            "invalid_digest",
        ),
        ("/occurrences/0/path", json!("a/../b"), "invalid_key"),
        ("/occurrences/0/path", json!("/a"), "invalid_key"),
        ("/occurrences/0/path", json!("a//b"), "invalid_key"),
        (
            "/occurrences/0/reader/reader_id",
            json!("a reader"),
            "invalid_value",
        ),
        ("/relations/0/relation", json!("blocks"), "unknown_name"),
        ("/roots/0", json!("a b"), "invalid_identifier"),
    ];
    for (pointer, value, code) in cases {
        let mut manifest = small().manifest();
        *manifest.pointer_mut(pointer).unwrap() = value.clone();
        refused(code, pointer, &manifest);
    }
    let mut manifest = small().manifest();
    manifest["format"] = json!("critx-wire.packet/2");
    refused("unsupported_format", "/format", &manifest);
    let mut manifest = small().manifest();
    manifest["plan"] = json!("a plan");
    refused("invalid_identifier", "/plan", &manifest);
}

#[test]
#[expect(
    clippy::indexing_slicing,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn manifest_reader_refuses_an_identifier_used_twice() {
    let mut manifest = small().manifest();
    manifest["occurrences"][2]["id"] = json!("spec");
    refused("duplicate_identifier", "/occurrences/2/id", &manifest);

    let mut manifest = small().manifest();
    manifest["relations"][1]["id"] = json!("r-satisfies");
    refused("duplicate_identifier", "/relations/1/id", &manifest);

    let mut manifest = small().manifest();
    manifest["roots"] = json!(["run", "run"]);
    refused("duplicate_identifier", "/roots/1", &manifest);

    let mut manifest = small().manifest();
    manifest["occurrences"][0]["reader"] = json!({
        "reader_id": "critx.assurance-case/2",
        "names": [{"native": "a", "occurrence": "spec"}, {"native": "a", "occurrence": "run"}],
    });
    refused(
        "duplicate_identifier",
        "/occurrences/0/reader/names/1/native",
        &manifest,
    );
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn manifest_reader_enforces_occurrence_and_relation_limits() {
    let mut manifest = small().manifest();
    manifest["occurrences"] = json!([]);
    refused("out_of_bounds", "/occurrences", &manifest);

    let mut manifest = small().manifest();
    manifest["roots"] = json!([]);
    refused("out_of_bounds", "/roots", &manifest);

    let occurrence = |index: usize| {
        json!({
            "id": format!("o{index}"), "kind": "record", "role": "log", "path": format!("o{index}"),
            "bytes": 0, "sha256": sha(b""), "disclosure": "public", "opaque": true,
        })
    };
    // At most one row per source, relation and target: every row has its own pair.
    let relation = |index: usize| json!({"id": format!("r{index}"), "carrier": "o0", "source": format!("o{}", index / 254), "relation": "depends_on", "target": format!("o{}", index % 254 + 1)});
    let table = |occurrences: usize, relations: usize| {
        json!({
            "format": "critx-wire.packet/1", "id": "bounds",
            "occurrences": (0..occurrences).map(occurrence).collect::<Vec<_>>(),
            "roots": ["o0"],
            "relations": (0..relations).map(relation).collect::<Vec<_>>(),
        })
    };
    assert_eq!(packet(&table(255, 4_096)).unwrap().relations.len(), 4_096);
    refused("out_of_bounds", "/occurrences", &table(256, 0));
    refused("out_of_bounds", "/relations", &table(2, 4_097));

    // The fixed manifest ceiling is inclusive; a budget cannot raise it.
    let mut large = small().manifest();
    large["id"] = json!("p");
    let mut bytes = serde_json::to_vec(&large).unwrap();
    bytes.extend(std::iter::repeat_n(b' ', 1_048_577 - bytes.len()));
    assert_eq!(read_packet(&bytes).unwrap_err().code, "limit_exceeded");
    bytes.pop();
    assert!(read_packet(&bytes).is_ok());
    let mut limits = critx_wire::Limits::default();
    limits.json.max_bytes = bytes.len() - 1;
    assert_eq!(
        critx_wire::Refusal::from(critx_wire::read_packet(&bytes, None, &limits).unwrap_err()).code,
        critx_wire::Code::Limit
    );

    let mut doc = small().manifest();
    for value in [
        json!("x".repeat(65_537)),
        json!(vec![0; 65_537]),
        (0..16).fold(json!(0), |inner, _| json!([inner])),
    ] {
        doc["extensions"] = json!({"example":value});
        assert_eq!(packet(&doc).unwrap_err().code, "limit_exceeded");
    }
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn occurrence_has_exactly_one_of_opaque_and_reader() {
    let mut both = small().manifest();
    both["occurrences"][0]["opaque"] = json!(true);
    refused("inconsistent_members", "/occurrences/0/reader", &both);

    let mut neither = small().manifest();
    neither["occurrences"][0]
        .as_object_mut()
        .unwrap()
        .remove("reader");
    refused("inconsistent_members", "/occurrences/0/reader", &neither);

    let mut not_true = small().manifest();
    not_true["occurrences"][3]["opaque"] = json!(false);
    refused("invalid_value", "/occurrences/3/opaque", &not_true);

    // The reader `declared` reads nothing, and `names` is then empty.
    let mut names = small().manifest();
    names["occurrences"][0]["reader"]["names"] = json!([{"native": "a", "occurrence": "run"}]);
    refused(
        "inconsistent_members",
        "/occurrences/0/reader/names",
        &names,
    );
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn withheld_entries_carry_a_digest_or_a_commitment_and_never_both() {
    let commitment = sha(b"commitment");
    let with = |change: &dyn Fn(&mut Value)| {
        let mut manifest = small().manifest();
        change(&mut manifest["occurrences"][0]);
        manifest
    };
    // Restricted: the declared length and digest stay.
    let restricted = with(&|entry| {
        entry["disclosure"] = json!("restricted");
        entry["withheld"] = json!({"class": "restricted"});
    });
    let read = packet(&restricted).unwrap();
    assert!(read.is_public());
    assert!(read.occurrences[0].sha256.is_some());
    assert_eq!(read.to_value(), restricted);

    // Internal: a commitment, and neither digest nor length.
    let internal = with(&|entry| {
        entry["disclosure"] = json!("internal");
        entry["withheld"] = json!({"class": "internal", "commitment": commitment});
        entry.as_object_mut().unwrap().remove("sha256");
        entry.as_object_mut().unwrap().remove("bytes");
    });
    let read = packet(&internal).unwrap();
    assert_eq!(
        (
            read.occurrences[0].bytes,
            read.occurrences[0].sha256.clone()
        ),
        (None, None)
    );
    assert_eq!(read.to_value(), internal);

    refused(
        "inconsistent_members",
        "/occurrences/0/sha256",
        &with(&|entry| {
            entry["disclosure"] = json!("internal");
            entry["withheld"] = json!({"class": "internal", "commitment": commitment});
        }),
    );
    refused(
        "inconsistent_members",
        "/occurrences/0/bytes",
        &with(&|entry| {
            entry["disclosure"] = json!("internal");
            entry["withheld"] = json!({"class": "internal", "commitment": commitment});
            entry.as_object_mut().unwrap().remove("sha256");
        }),
    );
    refused(
        "inconsistent_members",
        "/occurrences/0/withheld",
        &with(&|entry| {
            entry["disclosure"] = json!("internal");
            entry["withheld"] = json!({"class": "internal"});
        }),
    );
    refused(
        "inconsistent_members",
        "/occurrences/0/withheld",
        &with(&|entry| {
            entry["disclosure"] = json!("restricted");
            entry["withheld"] = json!({"class": "restricted", "commitment": commitment});
        }),
    );
    // The class withheld is the class declared.
    refused(
        "inconsistent_members",
        "/occurrences/0/withheld",
        &with(&|entry| {
            entry["withheld"] = json!({"class": "restricted"});
        }),
    );
    refused(
        "invalid_value",
        "/occurrences/0/withheld/class",
        &with(&|entry| {
            entry["withheld"] = json!({"class": "public"});
        }),
    );
    refused(
        "inconsistent_members",
        "/occurrences/0/sha256",
        &with(&|entry| {
            entry.as_object_mut().unwrap().remove("sha256");
        }),
    );
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn regions_belong_to_a_public_occurrence() {
    let with = |change: &dyn Fn(&mut Value)| {
        let mut manifest = small().manifest();
        change(&mut manifest["occurrences"][0]);
        manifest
    };
    let regions = json!([{"pointer": "/author", "class": "internal"}, {"pointer": "/notes/0", "class": "restricted"}]);
    let read = packet(&with(&|entry| entry["regions"] = regions.clone())).unwrap();
    assert_eq!(read.occurrences[0].regions.len(), 2);
    assert_eq!(read.occurrences[0].regions[0].class, Disclosure::Internal);
    // The original of a projected file stays in the public table, withheld
    // as internal when a region is internal, as restricted otherwise.
    let commitment = sha(b"commitment");
    assert!(
        packet(&with(&|entry| {
            entry["regions"] = regions.clone();
            entry["withheld"] = json!({"class": "internal", "commitment": commitment});
            entry.as_object_mut().unwrap().remove("sha256");
            entry.as_object_mut().unwrap().remove("bytes");
        }))
        .is_ok()
    );
    for (regions, withheld) in [
        (regions.clone(), json!({"class": "restricted"})),
        (
            json!([{"pointer": "/notes/0", "class": "restricted"}]),
            json!({"class": "internal", "commitment": commitment}),
        ),
    ] {
        let internal = withheld["class"] == "internal";
        let defect = packet(&with(&|entry| {
            entry["regions"] = regions.clone();
            entry["withheld"] = withheld.clone();
            if internal {
                entry.as_object_mut().unwrap().remove("sha256");
                entry.as_object_mut().unwrap().remove("bytes");
            }
        }))
        .unwrap_err();
        assert_eq!(
            (defect.code, defect.at.as_str()),
            ("inconsistent_members", "/occurrences/0/withheld")
        );
    }
    assert!(
        packet(&with(&|entry| {
            entry["regions"] = json!([{"pointer": "/notes/0", "class": "restricted"}]);
            entry["withheld"] = json!({"class": "restricted"});
        }))
        .is_ok()
    );

    refused(
        "inconsistent_members",
        "/occurrences/0/regions",
        &with(&|entry| {
            entry["regions"] = regions.clone();
            entry["disclosure"] = json!("restricted");
        }),
    );
    refused(
        "invalid_value",
        "/occurrences/0/regions/0/class",
        &with(&|entry| {
            entry["regions"] = json!([{"pointer": "/a", "class": "public"}]);
        }),
    );
    refused(
        "invalid_value",
        "/occurrences/0/regions/0/pointer",
        &with(&|entry| {
            entry["regions"] = json!([{"pointer": "a", "class": "internal"}]);
        }),
    );
    refused(
        "invalid_value",
        "/occurrences/0/regions/0/pointer",
        &with(&|entry| {
            entry["regions"] = json!([{"pointer": "", "class": "internal"}]);
        }),
    );
    refused(
        "out_of_bounds",
        "/occurrences/0/regions",
        &with(&|entry| entry["regions"] = json!([])),
    );
    let many = |count: usize| {
        let regions: Vec<Value> = (0..count)
            .map(|index| json!({"pointer": format!("/r{index}"), "class": "restricted"}))
            .collect();
        with(&|entry| entry["regions"] = json!(regions))
    };
    assert_eq!(
        packet(&many(256)).unwrap().occurrences[0].regions.len(),
        256
    );
    refused("out_of_bounds", "/occurrences/0/regions", &many(257));
    refused(
        "wrong_type",
        "/occurrences/0/regions/0",
        &with(&|entry| {
            entry["regions"] = json!([["/a", "internal"]]);
        }),
    );
}

#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn binder(document: &Value) -> Result<Binder, Defect> {
    read_binder(
        document["format"].as_str().unwrap(),
        &serde_json::to_vec(document).unwrap(),
    )
}

#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn binder_defect(document: &Value) -> (String, String) {
    let defect = binder(document).unwrap_err();
    (defect.code.to_owned(), defect.at)
}

fn at(code: &str, place: &str) -> (String, String) {
    (code.to_owned(), place.to_owned())
}

fn attestation() -> Value {
    json!({
        "format": "critx-wire.attestation/1",
        "id": "verdict-1",
        "statement": "verdict",
        "signer": {"id": "route:critic", "class": "tool"},
        "subjects": [{"occurrence": "contract", "sha256": sha(b"c")}],
        "result": "approve",
        "not_before": "2026-11-17T10:00:00Z",
        "expires": "2027-11-17T10:00:00Z",
        "source": {"occurrence": "verdict", "sha256": sha(b"v")},
    })
}

fn derivation() -> Value {
    json!({
        "format": "critx-wire.derivation/1",
        "id": "derivation-1",
        "original": {"occurrence": "model", "sha256": sha(b"m")},
        "derivative": {"occurrence": "table", "sha256": sha(b"t")},
        "relation": "explicit_projection",
        "operation": {"occurrence": "conversion", "sha256": sha(b"o")},
        "checker": {"check": "round-trip", "result": {"occurrence": "check", "sha256": sha(b"r")}},
    })
}

fn disclosure_record() -> Value {
    json!({
        "format": "critx-wire.disclosure/1",
        "id": "disclosure",
        "original": {"commitment": sha(b"c0")},
        "omissions": [
            {"occurrence": "log", "class": "restricted", "bytes": 4, "sha256": sha(b"log")},
            {"occurrence": "notes", "class": "internal", "commitment": sha(b"c1")},
            {"occurrence": "case", "pointer": "/author", "class": "internal", "commitment": sha(b"c2")},
            {"occurrence": "case", "pointer": "/cost", "class": "restricted", "bytes": 2,
             "sha256": sha(b"42"), "commitment": sha(b"c3")},
        ],
    })
}

fn openings_record() -> Value {
    json!({
        "format": "critx-wire.openings/1",
        "id": "disclosure.openings",
        "disclosure": {"bytes": 10, "sha256": sha(b"disclosure")},
        "original": {"salt": "ef".repeat(32), "sha256": sha(b"private manifest"), "bytes": 16},
        "openings": [
            {"occurrence": "notes", "salt": "ab".repeat(32), "sha256": sha(b"notes"), "bytes": 5},
            {"occurrence": "case", "pointer": "/author", "salt": "cd".repeat(32), "sha256": sha(b"a"), "bytes": 1},
        ],
    })
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn binder_reader_reads_each_of_the_four_records() {
    let Binder::Attestation(attested) = binder(&attestation()).unwrap() else {
        panic!("an attestation");
    };
    assert_eq!(attested.statement, Statement::Verdict);
    assert!(attested.expires.is_some() && attested.bundle.is_none());

    let Binder::Derivation(derived) = binder(&derivation()).unwrap() else {
        panic!("a derivation");
    };
    assert_eq!(derived.derivative.occurrence, "table");
    assert_eq!(derived.checker.unwrap().check, "round-trip");

    let Binder::Disclosure(disclosed) = binder(&disclosure_record()).unwrap() else {
        panic!("a disclosure record");
    };
    assert_eq!(disclosed.omissions.len(), 4);
    assert_eq!(disclosed.to_value(), disclosure_record());

    let Binder::Openings(openings) = binder(&openings_record()).unwrap() else {
        panic!("an openings record");
    };
    assert_eq!(openings.openings[0].salt, [0xab; 32]);
    assert_eq!(openings.to_value(), openings_record());
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn binder_reader_is_closed_and_refuses_duplicate_keys_and_arrays() {
    for document in [
        attestation(),
        derivation(),
        disclosure_record(),
        openings_record(),
    ] {
        let mut unknown = document.clone();
        unknown["authority"] = json!(true);
        assert_eq!(binder_defect(&unknown), at("unknown_member", ""));
        let mut other = document.clone();
        other["format"] = json!("critx-wire.unknown/1");
        assert_eq!(binder_defect(&other), at("unsupported_format", "/format"));
        let mut missing = document;
        missing.as_object_mut().unwrap().remove("id");
        assert_eq!(binder_defect(&missing), at("missing_member", "/id"));
    }
    assert_eq!(
        read_binder(
            critx_wire::packet::ATTESTATION_FORMAT,
            br#"{"format":"critx-wire.attestation/1","id":"a","id":"b"}"#
        )
        .unwrap_err()
        .code,
        "duplicate_key"
    );
    let mut record = attestation();
    record["subjects"][0] = json!(["contract", sha(b"c")]);
    assert_eq!(binder_defect(&record), at("wrong_type", "/subjects/0"));
    assert_eq!(
        read_binder(critx_wire::packet::ATTESTATION_FORMAT, b"[]")
            .unwrap_err()
            .code,
        "wrong_type"
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "J-TEST: keep the boundary cases for this contract together"
)]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn binder_reader_checks_principals_times_vocabularies_and_bounds() {
    let change = |mut document: Value, pointer: &str, value: Value| {
        *document.pointer_mut(pointer).unwrap() = value;
        binder_defect(&document)
    };
    // A principal identifier is in the reference alphabet, up to 256 bytes.
    assert_eq!(
        change(attestation(), "/signer/id", json!("a b")),
        at("invalid_value", "/signer/id")
    );
    assert_eq!(
        change(attestation(), "/signer/id", json!("")),
        at("invalid_value", "/signer/id")
    );
    assert_eq!(
        change(attestation(), "/signer/id", json!("k".repeat(257))),
        at("invalid_value", "/signer/id")
    );
    let mut long = attestation();
    long["signer"]["id"] = json!(format!("openpgp:{}", "A".repeat(248)));
    assert!(binder(&long).is_ok());
    assert_eq!(
        change(attestation(), "/signer/class", json!("agent")),
        at("invalid_value", "/signer/class")
    );
    assert_eq!(
        change(attestation(), "/subjects/0/sha256", json!("sha256:00")),
        at("invalid_digest", "/subjects/0/sha256")
    );
    assert_eq!(
        change(attestation(), "/subjects/0/occurrence", json!("a b")),
        at("invalid_identifier", "/subjects/0/occurrence")
    );
    assert_eq!(
        change(attestation(), "/subjects", json!([])),
        at("out_of_bounds", "/subjects")
    );
    assert_eq!(
        change(
            attestation(),
            "/subjects",
            json!([{"occurrence":"a","sha256":sha(b"a")},{"occurrence":"a","sha256":sha(b"a")}])
        ),
        at("duplicate_identifier", "/subjects/1/occurrence")
    );
    // Times are strict UTC.
    for time in [
        "2026-11-17T10:00:00+01:00",
        "2026-11-17 10:00:00Z",
        "2026-02-30T10:00:00Z",
        "2026-11-17T10:00:60Z",
        "today",
    ] {
        assert_eq!(
            change(attestation(), "/not_before", json!(time)),
            at("invalid_time", "/not_before"),
            "{time}"
        );
        assert_eq!(
            change(attestation(), "/expires", json!(time)),
            at("invalid_time", "/expires"),
            "{time}"
        );
    }
    assert_eq!(
        change(attestation(), "/not_before", json!(1_794_909_600)),
        at("wrong_type", "/not_before")
    );
    let items: Vec<Value> = (0..4_097)
        .map(|index| json!({"occurrence": format!("i{index}"), "sha256": sha(b"i")}))
        .collect();
    assert_eq!(
        change(attestation(), "/subjects", json!(items)),
        at("out_of_bounds", "/subjects")
    );

    assert_eq!(
        change(attestation(), "/statement", json!("opinion")),
        at("unknown_name", "/statement")
    );
    assert_eq!(
        change(attestation(), "/subjects", json!([])),
        at("out_of_bounds", "/subjects")
    );
    // A result is one the statement can conclude; only an authorization names an action.
    assert_eq!(
        change(attestation(), "/result", json!("accepted")),
        at("inconsistent_members", "/result")
    );
    assert_eq!(
        change(attestation(), "/result", json!("fine")),
        at("invalid_value", "/result")
    );
    let mut acted = attestation();
    acted["action"] = json!("deploy");
    assert_eq!(binder_defect(&acted), at("inconsistent_members", "/action"));
    let mut authorization = attestation();
    authorization["statement"] = json!("authorization");
    authorization.as_object_mut().unwrap().remove("result");
    authorization["action"] = json!("deploy");
    assert!(binder(&authorization).is_ok());

    assert_eq!(
        change(derivation(), "/relation", json!("copy")),
        at("invalid_value", "/relation")
    );
    assert_eq!(
        change(derivation(), "/checker/check", json!("a b")),
        at("invalid_identifier", "/checker/check")
    );
    assert_eq!(
        change(derivation(), "/original", json!("model")),
        at("wrong_type", "/original")
    );
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn disclosure_and_openings_records_account_for_each_omission_once() {
    let change = |mut document: Value, pointer: &str, value: Value| {
        *document.pointer_mut(pointer).unwrap() = value;
        binder_defect(&document)
    };
    // Internal: a commitment and neither length nor digest.
    assert_eq!(
        change(
            disclosure_record(),
            "/omissions/1",
            json!({"occurrence": "notes", "class": "internal", "sha256": sha(b"n"), "commitment": sha(b"c")})
        ),
        at("inconsistent_members", "/omissions/1")
    );
    assert_eq!(
        change(
            disclosure_record(),
            "/omissions/1",
            json!({"occurrence": "notes", "class": "internal"})
        ),
        at("inconsistent_members", "/omissions/1")
    );
    // Restricted: length and digest.
    assert_eq!(
        change(
            disclosure_record(),
            "/omissions/0",
            json!({"occurrence": "log", "class": "restricted", "bytes": 4})
        ),
        at("inconsistent_members", "/omissions/0")
    );
    assert_eq!(
        change(disclosure_record(), "/omissions/0/class", json!("public")),
        at("invalid_value", "/omissions/0/class")
    );
    assert_eq!(
        change(disclosure_record(), "/omissions/1/occurrence", json!("log")),
        at("duplicate_identifier", "/omissions/1")
    );
    assert_eq!(
        change(
            disclosure_record(),
            "/omissions/3/pointer",
            json!("/author")
        ),
        at("duplicate_identifier", "/omissions/3")
    );
    assert_eq!(
        change(disclosure_record(), "/omissions/0/bytes", json!(4.0)),
        at("invalid_number", "/omissions/0/bytes")
    );
    assert_eq!(
        change(disclosure_record(), "/original", json!([10, sha(b"m")])),
        at("wrong_type", "/original")
    );
    // The private manifest is bound by a commitment alone, and opened by a
    // salt, a digest and a length.
    assert_eq!(
        change(
            disclosure_record(),
            "/original",
            json!({"commitment": sha(b"c0"), "bytes": 16})
        ),
        at("unknown_member", "/original")
    );
    assert_eq!(
        change(
            disclosure_record(),
            "/original",
            json!({"bytes": 16, "sha256": sha(b"m")})
        ),
        at("unknown_member", "/original")
    );
    let mut unopened = openings_record();
    unopened.as_object_mut().unwrap().remove("original");
    assert_eq!(binder_defect(&unopened), at("missing_member", "/original"));
    assert_eq!(
        change(openings_record(), "/original/salt", json!("ab")),
        at("invalid_value", "/original/salt")
    );
    let mut extra = openings_record();
    extra["original"]["size"] = json!(1);
    assert_eq!(binder_defect(&extra), at("unknown_member", "/original"));

    for salt in ["ab", &"AB".repeat(32), &"zz".repeat(32), &"ab".repeat(33)] {
        assert_eq!(
            change(openings_record(), "/openings/0/salt", json!(salt)),
            at("invalid_value", "/openings/0/salt")
        );
    }
    assert_eq!(
        change(openings_record(), "/openings/1/pointer", json!("author")),
        at("invalid_value", "/openings/1/pointer")
    );
    assert_eq!(
        change(openings_record(), "/openings/0/bytes", json!("5")),
        at("wrong_type", "/openings/0/bytes")
    );
    let mut twice = openings_record();
    twice["openings"][1] = twice["openings"][0].clone();
    assert_eq!(
        binder_defect(&twice),
        at("duplicate_identifier", "/openings/1")
    );
}

/// A plan of the shape the mission's own plan has.
#[must_use]
pub fn plan() -> Value {
    json!({
        "format": "critx-wire.assurance-plan/1",
        "id": "example.plan",
        "work_id": "example-work",
        "classes": [
            {"class": "contract", "kinds": ["contract", "policy", "requirement"], "reviewed": true, "floor": true, "admits": ["carried"]},
            {"class": "specification", "kinds": ["source"], "roles": ["specification", "model"], "reviewed": true, "floor": true, "admits": ["carried"]},
            {"class": "implementation", "kinds": ["source"], "roles": ["kernel", "implementation", "test"], "reviewed": true, "floor": false, "admits": ["carried", "verified"]},
            {"class": "any-source", "kinds": ["source"], "reviewed": true, "floor": false, "admits": ["carried", "verified", "proved", "sampled", "excluded"]},
            {"class": "evidence", "kinds": ["evidence", "record"], "reviewed": false},
        ],
        "rules": [
            {"id": "critic-verdict", "statement": "verdict", "subject": {"kinds": ["contract"]}, "result": "approve",
             "role": "critic", "min_signers": 1, "verified": false, "person": false, "apart": ["author"]},
            {"id": "domain-acceptance", "statement": "acceptance", "subject": {"kinds": ["outcome"]}, "result": "accepted",
             "role": "domain_owner", "min_signers": 1, "verified": true, "person": true, "apart": []},
        ],
        "disclosure": {"default": "public", "minimum": [{"kinds": ["record", "orchestration"], "class": "restricted"}]},
        "experimental": {"sampled": [], "queue": "support_weight", "units": false},
    })
}

#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn read(document: &Value) -> Result<Plan, Defect> {
    read_plan(&serde_json::to_vec(document).unwrap())
}

#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn plan_defect(pointer: &str, value: Value) -> (String, String) {
    let mut document = plan();
    *document.pointer_mut(pointer).unwrap() = value;
    let defect = read(&document).unwrap_err();
    (defect.code.to_owned(), defect.at)
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn plan_first_matching_class_wins() {
    let plan = read(&plan()).unwrap();
    // `source` with the role `kernel` matches the third class and the
    // fourth; the third is first.
    let kernel = plan.class_of(Kind::Source, "kernel");
    assert_eq!(
        (kernel.class, kernel.index),
        (Some("implementation"), Some(2))
    );
    assert_eq!(kernel.admits, [ReviewBasis::Carried, ReviewBasis::Verified]);
    assert!(kernel.reviewed && !kernel.floor);
    // The role decides between classes of one kind.
    let model = plan.class_of(Kind::Source, "model");
    assert_eq!((model.class, model.floor), (Some("specification"), true));
    // A role none of the earlier classes lists falls to the class without roles.
    let tool = plan.class_of(Kind::Source, "tool");
    assert_eq!((tool.class, tool.index), (Some("any-source"), Some(3)));
    // A class outside the review population.
    let evidence = plan.class_of(Kind::Evidence, "test-run");
    assert_eq!(
        (evidence.class, evidence.reviewed, evidence.floor),
        (Some("evidence"), false, false)
    );
    assert_eq!(evidence.admits, []);
    // With the two `source` classes swapped the other one wins.
    let mut swapped = self::plan();
    swapped["classes"].as_array_mut().unwrap().swap(2, 3);
    let swapped = read(&swapped).unwrap();
    assert_eq!(
        swapped.class_of(Kind::Source, "kernel").class,
        Some("any-source")
    );
}

#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn plan_unclassified_occurrence_is_floor() {
    let plan = read(&plan()).unwrap();
    for (kind, role) in [
        (Kind::Case, "argument"),
        (Kind::Verdict, "critic-verdict"),
        (Kind::Report, "figure"),
    ] {
        let unclassified = plan.class_of(kind, role);
        assert_eq!((unclassified.class, unclassified.index), (None, None));
        assert!(unclassified.reviewed && unclassified.floor);
        assert_eq!(unclassified.admits, [ReviewBasis::Carried]);
    }
    // The empty plan classifies nothing: everything is reviewed and floor.
    let empty = Plan::empty();
    for kind in Kind::ALL {
        let class = empty.class_of(*kind, "any");
        assert!(class.class.is_none() && class.reviewed && class.floor);
        assert_eq!(class.admits, [ReviewBasis::Carried]);
        assert_eq!(empty.minimum_disclosure(*kind, "any"), Disclosure::Public);
    }
    assert_eq!(empty.rules, [] as [critx_wire::packet::Rule; 0]);
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn plan_refuses_a_floor_class_that_admits_more_than_carried() {
    assert_eq!(
        plan_defect("/classes/0/admits", json!(["carried", "verified"])),
        at("inconsistent_members", "/classes/0/admits")
    );
    assert_eq!(
        plan_defect("/classes/1/admits", json!(["excluded"])),
        at("inconsistent_members", "/classes/1/admits")
    );
    // A floor class may admit `carried` or nothing.
    let mut nothing = plan();
    nothing["classes"][0]["admits"] = json!([]);
    assert_eq!(
        read(&nothing)
            .unwrap()
            .class_of(Kind::Contract, "contract")
            .admits,
        []
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "J-TEST: keep the boundary cases for this contract together"
)]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn plan_reader_is_closed_and_bounded() {
    assert_eq!(
        plan_defect("/format", json!("critx-wire.assurance-plan/2")),
        at("unsupported_format", "/format")
    );
    assert_eq!(
        plan_defect("/work_id", json!("a b")),
        at("invalid_identifier", "/work_id")
    );
    assert_eq!(
        plan_defect("/classes", json!([])),
        at("out_of_bounds", "/classes")
    );
    assert_eq!(
        plan_defect(
            "/classes/0",
            json!(["contract", ["contract"], true, true, ["carried"]])
        ),
        at("wrong_type", "/classes/0")
    );
    assert_eq!(
        plan_defect("/classes/0/kinds", json!(["binary"])),
        at("unknown_name", "/classes/0/kinds/0")
    );
    assert_eq!(
        plan_defect("/classes/0/kinds", json!([])),
        at("out_of_bounds", "/classes/0/kinds")
    );
    assert_eq!(
        plan_defect("/classes/1/roles", json!([])),
        at("out_of_bounds", "/classes/1/roles")
    );
    assert_eq!(
        plan_defect("/classes/0/admits", json!(["reviewed"])),
        at("invalid_value", "/classes/0/admits/0")
    );
    assert_eq!(
        plan_defect("/classes/1/class", json!("contract")),
        at("duplicate_identifier", "/classes/1/class")
    );
    // A reviewed class states its floor and its bases; another class has neither.
    let mut document = plan();
    document["classes"][0]
        .as_object_mut()
        .unwrap()
        .remove("floor");
    assert_eq!(read(&document).unwrap_err().at, "/classes/0/floor");
    let mut document = plan();
    document["classes"][4]["admits"] = json!(["carried"]);
    let defect = read(&document).unwrap_err();
    assert_eq!(
        (defect.code, defect.at.as_str()),
        ("inconsistent_members", "/classes/4/admits")
    );
    let mut document = plan();
    document["classes"][0]["weight"] = json!(1);
    assert_eq!(read(&document).unwrap_err().code, "unknown_member");
    let classes: Vec<Value> = (0..65)
        .map(|index| json!({"class": format!("c{index}"), "kinds": ["source"], "reviewed": false}))
        .collect();
    assert_eq!(
        plan_defect("/classes", json!(classes)),
        at("out_of_bounds", "/classes")
    );

    assert_eq!(
        plan_defect("/rules/0/min_signers", json!(0)),
        at("invalid_size", "/rules/0/min_signers")
    );
    assert_eq!(
        plan_defect("/rules/0/min_signers", json!(1.0)),
        at("invalid_number", "/rules/0/min_signers")
    );
    assert_eq!(
        plan_defect("/rules/0/statement", json!("opinion")),
        at("unknown_name", "/rules/0/statement")
    );
    assert_eq!(
        plan_defect("/rules/0/result", json!("accepted")),
        at("inconsistent_members", "/rules/0/result")
    );
    assert_eq!(
        plan_defect("/rules/0/verified", json!("no")),
        at("wrong_type", "/rules/0/verified")
    );
    assert_eq!(
        plan_defect("/rules/0/subject", json!(["contract"])),
        at("wrong_type", "/rules/0/subject")
    );
    assert_eq!(
        plan_defect("/rules/0/apart", json!(["author", "author"])),
        at("duplicate_identifier", "/rules/0/apart/1")
    );
    assert_eq!(
        plan_defect("/rules/1/id", json!("critic-verdict")),
        at("duplicate_identifier", "/rules/1/id")
    );
    let mut document = plan();
    document["rules"][0]["action"] = json!("deploy");
    assert_eq!(read(&document).unwrap_err().at, "/rules/0/action");
    document["rules"][0]["statement"] = json!("authorization");
    document["rules"][0]
        .as_object_mut()
        .unwrap()
        .remove("result");
    assert_eq!(
        read(&document).unwrap().rules[0].action.as_deref(),
        Some("deploy")
    );

    assert_eq!(
        plan_defect("/disclosure/default", json!("secret")),
        at("invalid_value", "/disclosure/default")
    );
    assert_eq!(
        plan_defect("/disclosure", json!([])),
        at("wrong_type", "/disclosure")
    );
    assert_eq!(
        plan_defect("/experimental/queue", json!("fifo")),
        at("invalid_value", "/experimental/queue")
    );
    assert_eq!(
        plan_defect("/experimental/units", json!(0)),
        at("wrong_type", "/experimental/units")
    );
    assert_eq!(
        plan_defect(
            "/experimental/sampled",
            json!([{"family": "table", "min": 0}])
        ),
        at("invalid_size", "/experimental/sampled/0/min")
    );
    assert_eq!(
        plan_defect(
            "/experimental/sampled",
            json!([{"family": "table", "min": 2}, {"family": "table", "min": 3}])
        ),
        at("duplicate_identifier", "/experimental/sampled/1/family")
    );
    // `queue?` is `support_weight` or absent; a null in its place is refused.
    assert!(read(&plan()).unwrap().experimental.queue_by_support_weight);
    let mut document = plan();
    document["experimental"]
        .as_object_mut()
        .unwrap()
        .remove("queue");
    document["experimental"]["sampled"] = json!([{"family": "table", "min": 2}]);
    let read_plan = read(&document).unwrap();
    assert!(!read_plan.experimental.queue_by_support_weight);
    assert_eq!(read_plan.experimental.sampled[0].min, 2);
    assert_eq!(
        plan_defect("/experimental/queue", Value::Null),
        at("null_value", "/experimental/queue")
    );
}

#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn plan_minimum_disclosure_is_the_most_restricted_matching_entry() {
    let mut document = plan();
    document["disclosure"]["minimum"] = json!([
        {"kinds": ["record"], "class": "restricted"},
        {"kinds": ["record"], "roles": ["transcript"], "class": "internal"},
    ]);
    let plan = read(&document).unwrap();
    assert_eq!(
        plan.minimum_disclosure(Kind::Record, "log"),
        Disclosure::Restricted
    );
    assert_eq!(
        plan.minimum_disclosure(Kind::Record, "transcript"),
        Disclosure::Internal
    );
    assert_eq!(
        plan.minimum_disclosure(Kind::Source, "kernel"),
        Disclosure::Public
    );
    assert!(
        Disclosure::Public < Disclosure::Restricted
            && Disclosure::Restricted < Disclosure::Internal
    );
}

fn pins() -> Value {
    json!({
        "format": "critx-wire.trust-pins/1",
        "id": "example.pins",
        "pins": [
            {"signer": "owner", "role": "domain_owner", "class": "person"},
            {"signer": "route:critic", "role": "critic", "class": "tool"},
            {"signer": "route:critic", "role": "independent_reviewer", "class": "tool"},
        ],
    })
}

#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn pins_reader_is_closed_and_bounded() {
    let read = |document: &Value| read_pins(&serde_json::to_vec(document).unwrap());
    let pinned = read(&pins()).unwrap();
    assert_eq!(pinned.pins.len(), 3);
    assert!(pinned.names("route:critic") && !pinned.names("route:author"));
    let change = |pointer: &str, value: Value| {
        let mut document = pins();
        *document.pointer_mut(pointer).unwrap() = value;
        let defect = read(&document).unwrap_err();
        (defect.code.to_owned(), defect.at)
    };
    assert_eq!(
        change("/format", json!("critx-wire.trust-pins/2")),
        at("unsupported_format", "/format")
    );
    assert_eq!(
        change("/pins/0/signer", json!("an owner")),
        at("invalid_value", "/pins/0/signer")
    );
    assert_eq!(
        change("/pins/0/role", json!("domain owner")),
        at("invalid_identifier", "/pins/0/role")
    );
    assert_eq!(
        change("/pins/0/class", json!("agent")),
        at("invalid_value", "/pins/0/class")
    );
    assert_eq!(
        change("/pins/0", json!(["owner", "domain_owner", "person"])),
        at("wrong_type", "/pins/0")
    );
    assert_eq!(
        change(
            "/pins/0",
            json!({"signer": "owner", "role": "r", "class": "person", "key": "k"})
        ),
        at("unknown_member", "/pins/0")
    );
    let many: Vec<Value> = (0..1_025)
        .map(|index| json!({"signer": format!("s{index}"), "role": "r", "class": "tool"}))
        .collect();
    assert_eq!(change("/pins", json!(many)), at("out_of_bounds", "/pins"));
    assert!(read(&json!({"format": "critx-wire.trust-pins/1", "id": "none", "pins": []})).is_ok());
    assert_eq!(
        read_pins(br#"{"format":"critx-wire.trust-pins/1","id":"a","pins":[],"pins":[]}"#)
            .unwrap_err()
            .code,
        "duplicate_key"
    );
}

/// No shape uses JSON `null`: a member that has nothing to say is omitted,
/// and a `null` where a value is expected is refused, wherever it stands.
#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn no_shape_admits_null() {
    let null_at = |mut document: Value, pointer: &str, parent: &str, member: &str| {
        document.pointer_mut(parent).unwrap()[member] = Value::Null;
        (document, pointer.to_owned())
    };
    // The manifest: an optional member, a required member, a nested member, a list entry.
    for (parent, member) in [
        ("", "plan"),
        ("", "catalog"),
        ("", "predecessor"),
        ("", "id"),
        ("/occurrences/0", "format"),
        ("/occurrences/0", "media_type"),
        ("/occurrences/0", "withheld"),
        ("/occurrences/0", "regions"),
        ("/occurrences/0", "sha256"),
        ("/occurrences/0/reader", "names"),
        ("/occurrences/3", "opaque"),
        ("/relations/0", "target"),
        ("", "extensions"),
    ] {
        let place = format!("{parent}/{member}");
        let (manifest, place) = null_at(small().manifest(), &place, parent, member);
        refused("null_value", &place, &manifest);
    }
    let mut roots = small().manifest();
    roots["roots"] = json!(["run", null]);
    refused("null_value", "/roots/1", &roots);
    let mut inside = small().manifest();
    inside["extensions"] = json!({"vendor": {"note": null}});
    refused("null_value", "/extensions", &inside);

    for (document, parent, member) in [
        (attestation(), "", "result"),
        (attestation(), "", "expires"),
        (attestation(), "", "action"),
        (derivation(), "", "losses"),
        (derivation(), "", "checker"),
        (disclosure_record(), "/omissions/0", "commitment"),
        (openings_record(), "/openings/0", "pointer"),
    ] {
        let place = format!("{parent}/{member}");
        let (document, place) = null_at(document, &place, parent, member);
        assert_eq!(binder_defect(&document), at("null_value", &place));
    }
    for (parent, member) in [
        ("/classes/1", "roles"),
        ("/rules/0", "result"),
        ("/experimental", "queue"),
        ("", "rules"),
    ] {
        let (document, place) = null_at(plan(), &format!("{parent}/{member}"), parent, member);
        let defect = read(&document).unwrap_err();
        assert_eq!((defect.code, defect.at), ("null_value", place));
    }
    let (document, _) = null_at(pins(), "/pins/0/role", "/pins/0", "role");
    assert_eq!(
        read_pins(&serde_json::to_vec(&document).unwrap())
            .unwrap_err()
            .code,
        "null_value"
    );
}

/// Every object of a packet shape admits `extensions`: an object whose keys
/// are namespace identifiers and whose values are any JSON.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "J-TEST: keep the boundary cases for this contract together"
)]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn extensions_are_admitted_and_read_by_no_rule() {
    let extension = json!({
        "vendor.tooling": {"build": 7, "offset": -3, "tags": ["a", "b"], "nested": {"deep": [[1], {"x": true}]}},
        "another_namespace-1": "text",
    });
    let mut manifest = small().manifest();
    manifest["extensions"] = extension.clone();
    for occurrence in manifest["occurrences"].as_array_mut().unwrap() {
        occurrence["extensions"] = extension.clone();
    }
    for relation in manifest["relations"].as_array_mut().unwrap() {
        relation["extensions"] = extension.clone();
    }
    let extended = packet(&manifest).unwrap();
    let plain = packet(&small().manifest()).unwrap();
    // What a rule can read is the same; the extensions are kept as written.
    assert_eq!(extended.occurrences.len(), plain.occurrences.len());
    for (with, without) in extended.occurrences.iter().zip(&plain.occurrences) {
        assert_eq!(with.declaration(), without.declaration());
        assert_eq!(
            with.extensions
                .as_ref()
                .map(|map| Value::Object(map.clone())),
            Some(extension.clone())
        );
        assert!(without.extensions.is_none());
    }
    for (with, without) in extended.relations.iter().zip(&plain.relations) {
        assert_eq!(with.declaration(), without.declaration());
    }
    assert_eq!(extended.to_value(), manifest);

    for document in [
        attestation(),
        derivation(),
        disclosure_record(),
        openings_record(),
    ] {
        let plain = binder(&document).unwrap();
        let mut extended = document;
        extended["extensions"] = extension.clone();
        assert_eq!(binder(&extended).unwrap(), plain);
    }
    let mut extended_plan = plan();
    extended_plan["extensions"] = extension.clone();
    assert_eq!(read(&extended_plan).unwrap(), read(&plan()).unwrap());
    let mut extended_pins = pins();
    extended_pins["extensions"] = extension.clone();
    assert_eq!(
        read_pins(&serde_json::to_vec(&extended_pins).unwrap()).unwrap(),
        read_pins(&serde_json::to_vec(&pins()).unwrap()).unwrap()
    );

    // An object, with namespace identifiers as keys.
    let with = |extensions: Value| {
        let mut manifest = small().manifest();
        manifest["occurrences"][1]["extensions"] = extensions;
        manifest
    };
    refused(
        "wrong_type",
        "/occurrences/1/extensions",
        &with(json!([{"vendor": 1}])),
    );
    refused(
        "wrong_type",
        "/occurrences/1/extensions",
        &with(json!("vendor")),
    );
    refused(
        "invalid_identifier",
        "/occurrences/1/extensions",
        &with(json!({"a namespace": 1})),
    );
    refused(
        "invalid_identifier",
        "/occurrences/1/extensions",
        &with(json!({"": 1})),
    );
    refused(
        "invalid_identifier",
        "/occurrences/1/extensions",
        &with(json!({"native:x": 1})),
    );
    assert!(packet(&with(json!({}))).is_ok());
    // No shape holds a float or an integer above 2^63 - 1, an annotation included.
    refused(
        "invalid_number",
        "/occurrences/1/extensions",
        &with(json!({"vendor": {"ratio": 0.25}})),
    );
    refused(
        "invalid_number",
        "/occurrences/1/extensions",
        &with(json!({"vendor": 9_223_372_036_854_775_808_u64})),
    );
    // The member belongs to the objects of a shape, not to the objects inside them.
    let mut nested = small().manifest();
    nested["occurrences"][0]["reader"]["extensions"] = json!({"vendor": 1});
    refused("unknown_member", "/occurrences/0/reader", &nested);
    let mut class = plan();
    class["classes"][0]["extensions"] = json!({"vendor": 1});
    assert_eq!(read(&class).unwrap_err().at, "/classes/0");
    let mut pin = pins();
    pin["pins"][0]["extensions"] = json!({"vendor": 1});
    assert_eq!(
        read_pins(&serde_json::to_vec(&pin).unwrap())
            .unwrap_err()
            .at,
        "/pins/0"
    );
}
