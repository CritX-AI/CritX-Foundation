//! Key collisions and limits are checked before interpreting a member.
use critx_wire::*;
use serde_json::{Value, json};
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn key(k: &str) -> Key {
    Key::parse(k).unwrap()
}

#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn aliases_are_per_directory_and_spelling_is_preserved() {
    for (a, b) in [
        ("x", "x"),
        ("Maße/a", "MASSE/b"),
        ("e\u{301}/a", "É/b"),
        ("a/b", "A"),
        ("here/file", "here/FILE/a"),
        ("leaf", "leaf/child"),
        ("leaf/child", "leaf"),
    ] {
        let files = [
            SealedArtifact { key: a, bytes: b"" },
            SealedArtifact { key: b, bytes: b"" },
        ];
        assert!(
            ArtifactSet::new(&files, ArtifactLimits::default()).is_err(),
            "{a}, {b}"
        );
        assert!(
            inventory_bytes(
                &[Bytes::of(key(a), b""), Bytes::of(key(b), b"")],
                &Limits::default()
            )
            .is_err()
        );
    }
    let files = [
        SealedArtifact {
            key: "é/doc 1",
            bytes: b"a",
        },
        SealedArtifact {
            key: "é/doc 2",
            bytes: b"b",
        },
        SealedArtifact {
            key: "x/É",
            bytes: b"c",
        },
    ];
    let set = ArtifactSet::new(&files, ArtifactLimits::default()).unwrap();
    assert_eq!(set.get(&key("é/doc 1")).unwrap(), b"a");
    assert!(set.get(&key("É/doc 1")).is_err());
    for k in ["", "a/..", "/abs", "a//b", "a/", "a/./b", "a\\b", "C:/x"] {
        assert!(Key::parse(k).is_err(), "{k}");
    }
    for k in [
        "devices/NUL.txt",
        "a/COM¹.dat",
        "foo.",
        "docs/a ",
        "docs/name:stream",
        "SHORT~1.txt",
    ] {
        assert!(key(k).check_destination().is_err(), "{k}");
    }
    assert!(key("docs/Review notes.md").check_destination().is_ok());
}
/// Verifies: FND-01-2.
#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn read_and_write_enforce_count_key_length_size_order_and_shape() {
    let mut limits = Limits {
        artifacts: ArtifactLimits {
            max_files: 2,
            max_key_bytes: 5,
            max_component_bytes: 3,
            max_file_bytes: 2,
            max_total_bytes: 3,
        },
        ..Limits::default()
    };
    let a = Bytes::of(key("a"), b"A");
    let b = Bytes::of(key("b/123"), b"BB");
    let exact = inventory_bytes(&[b.clone(), a.clone()], &limits).unwrap();
    limits.json.max_bytes = exact.len();
    assert_eq!(
        read_inventory(&exact, &limits).unwrap(),
        [a.clone(), b.clone()]
    );
    assert_eq!(
        inventory_bytes(&[a.clone(), b.clone()], &limits).unwrap(),
        exact
    );
    let mut cases = Vec::new();
    for change in [
        "max_files",
        "max_key_bytes",
        "max_component_bytes",
        "max_file_bytes",
        "max_total_bytes",
        "max_bytes",
        "max_depth",
        "max_nodes",
        "max_container_entries",
        "max_string_bytes",
    ] {
        let mut less = limits;
        match change {
            "max_files" => less.artifacts.max_files = 1,
            "max_key_bytes" => less.artifacts.max_key_bytes = 4,
            "max_component_bytes" => less.artifacts.max_component_bytes = 2,
            "max_file_bytes" => less.artifacts.max_file_bytes = 1,
            "max_total_bytes" => less.artifacts.max_total_bytes = 2,
            "max_bytes" => less.json.max_bytes -= 1,
            "max_depth" => less.json.max_depth = 2,
            "max_nodes" => less.json.max_nodes = 18,
            "max_container_entries" => less.json.max_container_entries = 2,
            _ => less.json.max_string_bytes = 63,
        }
        assert!(
            inventory_bytes(&[a.clone(), b.clone()], &less).is_err(),
            "{change} write"
        );
        assert!(read_inventory(&exact, &less).is_err(), "{change} read");
    }
    for entries in [
        json!([b, a]),
        json!([a, a]),
        json!([a,{"key":"A/x","byte_len":1,"sha256":b.sha256}]),
        json!([[1, "a", a.sha256]]),
        json!([{"key":"../a","byte_len":1,"sha256":a.sha256}]),
        json!([{"key":"a","byte_len":1,"sha256":a.sha256,"format":"x"}]),
    ] {
        cases.push(json!({"format":INVENTORY_FORMAT,"entries":entries}));
    }
    cases.extend([
        json!({"format":"critx.inventory/2","entries":[]}),
        json!({"format":INVENTORY_FORMAT,"entries":[],"parts":[]}),
        json!([[], INVENTORY_FORMAT]),
    ]);
    for bad in cases {
        assert!(
            read_inventory(&serde_json::to_vec(&bad).unwrap(), &Limits::default()).is_err(),
            "{bad}"
        );
    }
    assert!(
        read_inventory(
            br#"{"format":"critx.inventory/1","entries":[],"\u0065ntries":[]}"#,
            &Limits::default()
        )
        .is_err()
    );
    assert_eq!(
        read_inventory(&inventory_bytes(&[], &limits).unwrap(), &limits).unwrap(),
        []
    );
    for bad in [
        json!([1, "a", a.sha256]),
        json!({"byte_len":1,"key":"a","sha256":a.sha256,"other":0}),
    ] {
        assert!(serde_json::from_value::<Bytes>(bad).is_err());
    }
    let unknown: Value =
        json!({"byte_len":1,"format":"example/1","key":"a","sha256":a.sha256,"other":0});
    assert!(serde_json::from_value::<RecordRef>(unknown).is_err());
}

/// Verifies: FND-03-1.
#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn custody_is_inclusive_and_a_typed_edge_is_not_a_parser() {
    let files = [
        SealedArtifact {
            key: "a",
            bytes: b"ab",
        },
        SealedArtifact {
            key: "b",
            bytes: b"c",
        },
    ];
    let exact = ArtifactLimits {
        max_files: 2,
        max_file_bytes: 2,
        max_total_bytes: 3,
        max_key_bytes: 1,
        max_component_bytes: 1,
    };
    let set = ArtifactSet::new(&files, exact).unwrap();
    let reference = RecordRef {
        key: key("a"),
        byte_len: 2,
        format: "external.record/1".into(),
        sha256: sha256_hex(b"ab"),
    };
    assert_eq!(set.bind(&reference).unwrap(), b"ab"); // Not JSON; binding does not interpret it.
    let changed = RecordRef {
        byte_len: 1,
        ..reference
    };
    assert_eq!(
        Refusal::from(set.bind(&changed).unwrap_err()).code,
        Code::BindingMismatch
    );
    for limit in [
        ArtifactLimits {
            max_files: 1,
            ..exact
        },
        ArtifactLimits {
            max_file_bytes: 1,
            ..exact
        },
        ArtifactLimits {
            max_total_bytes: 2,
            ..exact
        },
    ] {
        assert_eq!(
            Refusal::from(ArtifactSet::new(&files, limit).unwrap_err()).code,
            Code::Limit
        );
    }
    let too_many_bytes = [
        Bytes {
            key: key("a"),
            byte_len: u64::MAX,
            sha256: sha256_hex(b""),
        },
        Bytes::of(key("b"), b"x"),
    ];
    let limits = Limits {
        artifacts: ArtifactLimits {
            max_file_bytes: u64::MAX,
            max_total_bytes: u64::MAX,
            ..exact
        },
        ..Limits::default()
    };
    assert_eq!(
        Refusal::from(inventory_bytes(&too_many_bytes, &limits).unwrap_err()).code,
        Code::Limit
    );
}

#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn cited(bytes: &[u8]) -> (RecordRef, ArtifactSet<'_>) {
    (
        RecordRef {
            byte_len: bytes.len() as u64,
            format: INVENTORY_FORMAT.into(),
            key: key("inv"),
            sha256: sha256_hex(bytes),
        },
        ArtifactSet::new(
            &[SealedArtifact { key: "inv", bytes }],
            ArtifactLimits::default(),
        )
        .unwrap(),
    )
}
#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn verification_never_drains_a_long_or_unselected_stream() {
    use std::cell::Cell;
    use std::io::{self, Read};
    struct Count<'a>(&'a Cell<usize>);
    impl Read for Count<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            buf.fill(b'x');
            self.0.set(self.0.get() + buf.len());
            Ok(buf.len())
        }
    }
    let hits = Cell::new(0);
    let skipped = Cell::new(0);
    let inv = inventory_bytes(&[Bytes::of(key("expected"), b"xxx")], &Limits::default()).unwrap();
    let (reference, view) = cited(&inv);
    let mut limits = Limits::default();
    limits.artifacts.max_files = 1;
    let rows = verify_inventory(
        &reference,
        &view,
        [
            (key("extra"), Count(&skipped)),
            (key("expected"), Count(&hits)),
        ]
        .into_iter(),
        &limits,
    )
    .unwrap();
    assert_eq!((hits.get(), skipped.get()), (4, 0));
    assert_eq!(rows[0].1, BodyStatus::BindingMismatch);
}

#[test]
fn typed_edges_allow_unknown_revisions_but_not_alias_spellings() {
    for (format, valid) in [
        ("critx.example-record/10", true),
        ("critx.native-test.lab-enrollment/1", true),
        ("critx.Example/1", false),
        ("critx.rec/01", false),
        ("critx.rec/0", false),
        ("critx.rec--part/2", false),
        ("critx.duroxide.plan/1", false),
        ("", false),
    ] {
        let v = json!({"key":"x","format":format,"byte_len":0,"sha256":sha256_hex(b"")});
        assert_eq!(
            serde_json::from_value::<RecordRef>(v).is_ok(),
            valid,
            "{format}"
        );
    }
}

#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn unreadable_and_ambiguous_bodies_do_not_erase_other_observations() {
    use std::io::{self, Read};
    struct Failed;
    impl Read for Failed {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::UnexpectedEof.into())
        }
    }
    let entries = ["a", "b", "c"].map(|k| Bytes::of(key(k), b"x"));
    let inventory = inventory_bytes(&entries, &Limits::default()).unwrap();
    let bodies: Vec<(Key, Box<dyn Read>)> = vec![
        (key("a"), Box::new(Failed)),
        (key("b"), Box::new(b"x".as_slice())),
        (key("b"), Box::new(b"x".as_slice())),
        (key("c"), Box::new(b"x".as_slice())),
    ];
    let (reference, view) = cited(&inventory);
    let rows = verify_inventory(&reference, &view, bodies.into_iter(), &Limits::default()).unwrap();
    assert_eq!(
        rows.into_iter().map(|(_, s)| s).collect::<Vec<_>>(),
        [
            BodyStatus::MissingBody,
            BodyStatus::BindingMismatch,
            BodyStatus::Match
        ]
    );
}

#[test]
#[expect(
    clippy::panic,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn a_cited_inventory_is_bound_before_decode_or_body_reads() {
    let (mut reference, set) = cited(b"not JSON");
    let l = Limits::default();
    reference.sha256 = sha256_hex(b"different");
    let unused = std::iter::from_fn(|| -> Option<(Key, &[u8])> { panic!("read before binding") });
    let r = Refusal::from(verify_inventory(&reference, &set, unused, &l).unwrap_err());
    assert_eq!(
        (r.code, r.key, r.pointer.as_str()),
        (Code::BindingMismatch, Some(key("inv")), "/sha256")
    );
    reference.format = "other/1".into();
    assert_eq!(
        Refusal::from(read_bound_inventory(&reference, &set, &l).unwrap_err()).code,
        Code::UnsupportedFormat
    );
    let b = inventory_bytes(&[Bytes::of(key("INV/child"), b"")], &l).unwrap();
    let (reference, set) = cited(&b);
    let r = Refusal::from(read_bound_inventory(&reference, &set, &l).unwrap_err());
    assert_eq!(
        (r.code, r.key, r.pointer.as_str()),
        (
            Code::InvalidRelationship,
            Some(key("INV/child")),
            "/entries/0/key"
        )
    );
}
#[test]
#[expect(
    clippy::many_single_char_names,
    reason = "J-TEST: the test uses short local names for its compared bindings"
)]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn inventory_failures_locate_the_entry_and_field() {
    let mut l = Limits::default();
    let a = Bytes::of(key("a"), b"A");
    let b = Bytes::of(key("b"), b"BB");
    let inv = inventory_bytes(&[a.clone(), b.clone()], &l).unwrap();
    l.artifacts.max_total_bytes = 2;
    let r = Refusal::from(read_inventory(&inv, &l).unwrap_err());
    assert_eq!(
        (r.code, r.key.as_ref(), r.pointer.as_str()),
        (
            Code::Limit,
            Some(&key("b")),
            "/limits/artifacts/max_total_bytes"
        )
    );
    assert_eq!(r.node_pointer.as_deref(), Some("/entries/1/byte_len"));
    let write_error = Refusal::from(inventory_bytes(&[a.clone(), b.clone()], &l).unwrap_err());
    assert_eq!(write_error, r);
    let mut count = Limits::default();
    count.artifacts.max_files = 1;
    for err in [
        read_inventory(&inv, &count).unwrap_err(),
        inventory_bytes(&[a.clone(), b.clone()], &count).unwrap_err(),
    ] {
        let r = Refusal::from(err);
        assert_eq!(r.pointer, "/limits/artifacts/max_files");
        assert_eq!(r.node_pointer.as_deref(), Some("/entries"));
    }
    let (reference, set) = cited(&inv);
    let r = Refusal::from(read_bound_inventory(&reference, &set, &l).unwrap_err());
    assert_eq!(r.inventory_key.as_deref(), Some(&reference.key));
    assert_eq!(r.key, Some(key("b")));
    let v = json!({"format":INVENTORY_FORMAT,"entries":[a,{"key":"a/x", "sha256":a.sha256, "byte_len":0}]});
    let mut bad = v.clone();
    bad["entries"][1]["sha256"] = json!(false);
    for (input, code, field) in [
        (v, Code::InvalidRelationship, "key"),
        (bad, Code::MalformedInput, "sha256"),
    ] {
        let r =
            Refusal::from(read_inventory(&serde_json::to_vec(&input).unwrap(), &l).unwrap_err());
        assert_eq!(
            (r.code, r.key, r.pointer),
            (code, Some(key("a/x")), format!("/entries/1/{field}"))
        );
    }
}

#[test]
#[expect(
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn known_sites_survive_conversion_to_refusals() {
    let limits = ArtifactLimits {
        max_file_bytes: 0,
        ..Default::default()
    };
    let r = Refusal::from(
        ArtifactSet::new(
            &[SealedArtifact {
                key: "file",
                bytes: b"x",
            }],
            limits,
        )
        .unwrap_err(),
    );
    assert_eq!(
        (r.code, r.key, r.pointer.as_str()),
        (
            Code::Limit,
            Some(key("file")),
            "/limits/artifacts/max_file_bytes"
        )
    );
    assert_eq!(r.node_pointer.as_deref(), Some("/byte_len"));
    for (label, pointer) in [
        ("producer.version", "/producer/version"),
        ("untrusted/~", ""),
    ] {
        let r = Refusal::from(WireError::InvalidUtf8 {
            field: label.into(),
        });
        assert_eq!(r.pointer, pointer);
    }
}
