#![cfg(feature = "review")]
use critx_protocol::review::{
    self, ArtifactSet, Bytes, Key, Limits, RecordRef, Requirements, Span, Subject, Target,
    Unjudged, Verdict,
    graph::{
        Graph, ReviewBudget, ReviewDocument, ReviewError, ReviewLimits, ReviewRecordKind, SourceSet,
    },
    packet::{PacketReview, ReviewInputs},
    reduction::Decision,
};
use critx_wire::{Code, SealedArtifact, sha256_digest, sha256_hex};
use serde_json::{Value, json};

type Test = Result<(), Box<dyn std::error::Error>>;
const SAVED: &[u8] = include_bytes!("golden/review/review-r1.json");
const DRAFT: &[u8] = include_bytes!("golden/review/draft.md");
const PROFILE: &[u8] = include_bytes!("golden/review/profile.json");

#[test]
fn refusal_keeps_the_decoded_member_without_printing_control_characters() -> Test {
    let mut value: Value = serde_json::from_slice(SAVED)?;
    let id = format!("other`/\n\u{1b}~{}", "α".repeat(512));
    value
        .as_object_mut()
        .ok_or("expected review")?
        .insert(id.clone(), json!(true));
    let refusal = review::decode(&serde_json::to_vec(&value)?, &Limits::default())
        .err()
        .ok_or("unknown member admitted")?;
    assert_eq!(
        refusal.pointer,
        format!("/other`~1\n\u{1b}~0{}", "α".repeat(512))
    );
    let invalid = ReviewError::Invalid {
        code: "invalid_unit",
        id,
    };
    for text in [invalid.to_string(), refusal.to_string()] {
        assert!(text.contains("other`"));
        assert!(!text.contains(char::is_control));
        assert!(text.contains('…'));
    }
    Ok(())
}

fn originals(body: &[u8]) -> Result<ArtifactSet<'_>, review::Error> {
    originals_at("originals/draft-1.md", body)
}

fn originals_at<'a>(key: &'a str, body: &'a [u8]) -> Result<ArtifactSet<'a>, review::Error> {
    Ok(ArtifactSet::new(
        &[
            SealedArtifact { key, bytes: body },
            SealedArtifact {
                key: "source.json",
                bytes: include_bytes!("golden/review/source.json"),
            },
        ],
        Limits::default().artifacts,
    )?)
}

fn draft_requirements(subject: &Key, revision: &Bytes) -> Requirements {
    let mut required = Requirements::default();
    for (id, start, end, bytes) in [
        ("status", 32, 39, b"blocked".as_slice()),
        ("title", 2, 10, b"Delivery"),
        ("table", 14, 19, b"State"),
    ] {
        required.units.push(
            review::Unit {
                id: id.into(),
                subject: subject.clone(),
                anchor: review::Anchor {
                    document: subject.clone(),
                    revision: revision.clone(),
                    target: Target::Span {
                        span: Span { start, end },
                    },
                },
                item_sha256: sha256_hex(bytes),
                criterion: Some("available".into()),
                consequential: true,
            }
            .into(),
        );
    }
    required
}

/// Verifies: FND-04-2.
#[test]
fn unjudged_reasons_follow_the_selected_original_and_item() -> Test {
    let limits = Limits::default();
    let mut saved = review::decode(SAVED, &limits)?;
    let set = originals(DRAFT)?;
    let revision = Bytes::of(Key::parse("originals/draft-1.md")?, DRAFT);
    let required = draft_requirements(&Key::parse("repo/draft.md")?, &revision);
    let required = Requirements::decode(&required.canonical_bytes()?, &limits)?;
    let waiver = saved.waivers.pop().ok_or("missing title waiver")?;
    let coverage = review::check_published(&saved, &set, &required)?;
    assert_eq!(
        coverage
            .current
            .get(&("status", "draft-review"))
            .map(|j| j.verdict),
        Some(Verdict::Finding)
    );
    assert_eq!(coverage.unjudged.get("table"), Some(&Unjudged::MissingUnit));
    assert_eq!(coverage.unjudged.get("title"), Some(&Unjudged::NeverJudged));
    saved
        .judgements
        .first_mut()
        .ok_or("missing judgment")?
        .item_sha256 = sha256_hex(b"cleared");
    saved.waivers.push(waiver);
    let coverage = review::check(&saved, &set, &required)?;
    assert!(coverage.current.is_empty());
    assert_eq!(coverage.unjudged.get("status"), Some(&Unjudged::Stale));
    assert_eq!(coverage.unjudged.get("title"), Some(&Unjudged::Waived));
    assert!(coverage.waived.contains_key("title"));
    saved
        .waivers
        .first_mut()
        .ok_or("missing waiver")?
        .item_sha256 = sha256_hex(b"earlier");
    let coverage = review::check(&saved, &set, &required)?;
    assert!(coverage.waived.is_empty());
    assert_eq!(coverage.unjudged.get("title"), Some(&Unjudged::Stale));
    Ok(())
}

#[test]
fn projected_revision_is_current_but_cannot_be_published() -> Test {
    // The origin inventory still names repo/draft.md, not the renamed subject.
    let alias = format!(
        ".critx/work/delivery/review-context/{}/{}",
        sha256_hex(b"repo/draft.md"),
        sha256_hex(DRAFT)
    );
    let projected = str::from_utf8(SAVED)?
        .replace("repo/draft.md", "repo/renamed.md")
        .replace("originals/draft-1.md", &alias);
    let saved = review::decode(projected.as_bytes(), &Limits::default())?;
    let set = originals_at(&alias, DRAFT)?;
    let revision = Bytes::of(Key::parse(&alias)?, DRAFT);
    let required = draft_requirements(&Key::parse("repo/renamed.md")?, &revision);
    let coverage = review::check(&saved, &set, &required)?;
    assert!(coverage.current.contains_key(&("status", "draft-review")));

    let err = review::check_published(&saved, &set, &required)
        .err()
        .ok_or("published a projected revision")?;
    assert_eq!(err.code, Code::InvalidRelationship);
    assert_eq!(err.pointer, "/judgements/0/revision");
    Ok(())
}

/// Verifies: FND-04-1.
#[test]
fn equal_length_substitution_outside_the_quote_breaks_the_binding() -> Test {
    let saved = review::decode(SAVED, &Limits::default())?;
    assert_eq!(review::canonical_bytes(&saved)?, SAVED);
    let mut changed = DRAFT.to_vec();
    *changed.last_mut().ok_or("empty original")? = b' ';
    let err = review::check(&saved, &originals(&changed)?, &Requirements::default())
        .err()
        .ok_or("accepted a substituted subject")?;
    assert_eq!(err.code, Code::BindingMismatch);
    assert_eq!(err.key, Some(Key::parse("originals/draft-1.md")?));
    Ok(())
}

#[test]
fn derivation_distinguishes_line_endings_at_one_logical_path() -> Test {
    let subject = |bytes| -> Result<Subject, review::Error> {
        Ok(Subject {
            path: Key::parse("repo/draft.md")?,
            original: Bytes::of(Key::parse("originals/draft-1.md")?, bytes),
        })
    };
    let old = b"start\ntext\r\n";
    let new = b"start\ntext\n";
    let req = review::derive_requirements(
        (&[subject(new)?], &originals(new)?),
        Some((&[subject(old)?], &originals(old)?)),
        &[],
    )?;
    let [before, after] = req.units.as_slice() else {
        return Err("expected both changed spans".into());
    };
    assert_ne!(before.unit.id, after.unit.id);
    assert_eq!(before.unit.item_sha256, sha256_hex(b"text\r\n"));
    assert_eq!(after.unit.item_sha256, sha256_hex(b"text\n"));
    Ok(())
}

#[test]
fn traversal_binds_the_original_graph_not_its_json_value() -> Test {
    let raw = include_bytes!("golden/review/graph.synthetic.json");
    let mut traversal: Value =
        serde_json::from_slice(include_bytes!("golden/review/traversal.synthetic.json"))?;
    *traversal
        .pointer_mut("/graph/digest")
        .ok_or("missing graph pin")? = json!(sha256_digest(raw));
    let digest = sha256_digest(&serde_json::to_vec(&traversal)?);
    let declaration = ReviewDocument::new(ReviewRecordKind::Traversal, traversal, digest)?;
    let sources = SourceSet::new(&[])?;
    let mut budget = ReviewBudget::new(ReviewLimits::default(), &|| false)?;
    let graph = |bytes: &[u8]| -> Result<_, Box<dyn std::error::Error>> {
        Ok(ReviewDocument::new(
            ReviewRecordKind::Graph,
            serde_json::from_slice(bytes)?,
            sha256_digest(bytes),
        )?)
    };
    let bound = graph(raw)?;
    let result = Graph::new(&bound, &mut budget)?;
    let analysis = result.analyze_traversal(&declaration, &sources, &mut budget)?;
    assert!(!analysis.claims_match());
    assert_eq!(analysis.coverage.artifact_occurrences.reviewed, 0);
    let other = graph(&serde_json::to_vec(bound.value())?)?;
    let other = Graph::new(&other, &mut budget)?;
    assert!(matches!(
        other.analyze_traversal(&declaration, &sources, &mut budget),
        Err(ReviewError::Invalid {
            code: "record_binding_mismatch",
            ..
        })
    ));
    Ok(())
}

#[test]
fn a_bound_packet_without_review_credit_stays_in_the_queue() -> Test {
    let format = critx_wire::packet::PACKET_FORMAT;
    let packet = serde_json::to_vec(
        &json!({"format":format,"id":"example","roots":["source"],"relations":[],
        "occurrences":[{"id":"source","kind":"source","role":"implementation","path":"draft.md","bytes":DRAFT.len(),"sha256":sha256_digest(DRAFT),"disclosure":"public","reader":{"reader_id":"declared","names":[]}}]}),
    )?;
    let head = RecordRef {
        key: Key::parse("packet.json")?,
        byte_len: packet.len() as u64,
        sha256: sha256_hex(&packet),
        format: format.into(),
    };
    let limits = Limits::default();
    let set = ArtifactSet::new(
        &[
            SealedArtifact {
                key: "packet.json",
                bytes: &packet,
            },
            SealedArtifact {
                key: "draft.md",
                bytes: DRAFT,
            },
        ],
        limits.artifacts,
    )?;
    let (result, witnesses) =
        PacketReview::with_coverage(&head, &set, None, &ReviewInputs::default(), &limits)?;
    assert!(!result.complete);
    assert_eq!(result.queue, ["source"]);
    assert_eq!(result.decisions.get("source"), Some(&Decision::Review));
    assert!(witnesses.is_empty());
    Ok(())
}

#[test]
fn two_required_units_on_one_file_with_one_judgment_leave_second_unit_unjudged() -> Test {
    let limits = Limits::default();
    let lib_bytes = b"pub fn a() -> u32 { 1 }\npub fn b() -> u32 { 2 }\n";
    let lib_key = Key::parse("repo/src/lib.rs")?;
    let revision = Bytes::of(lib_key.clone(), lib_bytes);
    let source_inv = critx_wire::inventory_bytes(std::slice::from_ref(&revision), &limits)?;
    let source_ref = RecordRef {
        key: Key::parse("source.json")?,
        format: critx_wire::INVENTORY_FORMAT.into(),
        byte_len: source_inv.len() as u64,
        sha256: sha256_hex(&source_inv),
    };
    let make_unit = |id: &str, start: u64, end: u64, slice: &[u8]| review::Unit {
        id: id.into(),
        subject: lib_key.clone(),
        anchor: review::Anchor {
            document: lib_key.clone(),
            revision: revision.clone(),
            target: Target::Span {
                span: Span { start, end },
            },
        },
        item_sha256: sha256_hex(slice),
        criterion: Some("correctness".into()),
        consequential: true,
    };
    let u1 = make_unit("U1", 0, 23, b"pub fn a() -> u32 { 1 }");
    let u2 = make_unit("U2", 24, 47, b"pub fn b() -> u32 { 2 }");

    let mut required = Requirements::default();
    required.units.push(u1.clone().into());
    required.units.push(u2.clone().into());
    let required = Requirements::decode(&required.canonical_bytes()?, &limits)?;

    let saved = review::decode(
        &serde_json::to_vec(&json!({
            "format": review::FORMAT,
            "work_id": "single-file-two-units",
            "id": "review-cg4",
            "revision": 1,
            "purpose": "delivered_change",
            "profile": {
                "key": "profile.json",
                "format": "critx.profile/1",
                "byte_len": PROFILE.len(),
                "sha256": sha256_hex(PROFILE),
            },
            "scope": {"subjects": ["repo/src/lib.rs"], "criteria": ["correctness"]},
            "subjects": [{"path": "repo/src/lib.rs", "original": revision}],
            "baselines": [],
            "evidence": [],
            "units": [u1, u2],
            "observations": [{
                "actor": "reviewer", "unit": "U1", "revision": revision,
                "view": "source", "observed": "examined"
            }],
            "judgements": [{
                "origin": "origin-1", "unit": "U1", "revision": revision,
                "item_sha256": u1.item_sha256, "verdict": "clean", "remarks": []
            }],
            "waivers": [],
            "actors": [{"id": "reviewer", "kind": "person", "user": "reviewer"}],
            "origins": [{"id": "origin-1", "actor": "reviewer", "run_id": "run-1", "source": source_ref}],
            "remarks": [], "comments": [], "proposals": [], "dispositions": [], "edits": [],
        }))?,
        &limits,
    )?;
    let set = ArtifactSet::new(
        &[
            SealedArtifact {
                key: "repo/src/lib.rs",
                bytes: lib_bytes,
            },
            SealedArtifact {
                key: "source.json",
                bytes: &source_inv,
            },
        ],
        limits.artifacts,
    )?;

    for coverage in [
        review::check(&saved, &set, &required)?,
        review::check_published(&saved, &set, &required)?,
    ] {
        assert_eq!(coverage.current.len(), 1);
        assert_eq!(
            coverage.current.get(&("U1", "origin-1")).map(|j| j.verdict),
            Some(Verdict::Clean)
        );
        assert!(!coverage.current.contains_key(&("U2", "origin-1")));
        assert!(coverage.waived.is_empty());
        assert_eq!(coverage.unjudged.len(), 1);
        assert_eq!(coverage.unjudged.get("U2"), Some(&Unjudged::NeverJudged));
    }
    Ok(())
}
