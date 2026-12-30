//! Independent handoff, structural and source-custody checks.
use critx_protocol::{
    Code, P, Refusal,
    add::AddBundle,
    repo_brief::RepoBrief,
    repo_graph::{
        AnnotationStatus, BuildTarget, EdgeKind, GraphEdge, GraphNode, GraphOverlay, InputBinding,
        InputKind, NodeKind, Origin, RepoGraph, TargetScope, resolve, trace,
    },
    span::{SessionSpanRef, verify_batch},
};
use critx_wire::{
    ArtifactSet, Bytes, Key, Limits, SealedArtifact, canonical_json_bytes, sha256_hex,
};
use serde_json::{Value, json};
use std::num::NonZeroU64;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
const GRAPH: &[u8] = include_bytes!("golden/repo-graph.json");
const OVERLAY: &[u8] = include_bytes!("golden/repo-graph-overlay.json");
const BRIEF: &[u8] = include_bytes!("golden/repo-brief.json");
const ADD: &[u8] = include_bytes!("golden/add-bundle.json");

fn refused<T>(result: P<T>, code: Code, pointer: &str) -> Result {
    let refusal = result.err().ok_or("unexpected acceptance")?;
    assert_eq!(refusal, Refusal::new(code, None, pointer));
    Ok(())
}

fn count(value: &Value) -> usize {
    1 + match value {
        Value::Array(a) => a.iter().map(count).sum::<usize>(),
        Value::Object(overlay) => overlay.len() + overlay.values().map(count).sum::<usize>(),
        _ => 0,
    }
}

/// Verifies: FND-06-1, FND-10-01.
#[test]
fn debit_each_tree_once_and_stop_on_refusal() -> Result {
    let limits = Limits::default();
    let mut budget = 0;
    for bytes in [ADD, GRAPH, OVERLAY, BRIEF] {
        budget += count(&serde_json::from_slice(bytes)?);
    }
    let mut short = budget - 1;
    let a = AddBundle::decode_with_budget(ADD, &limits, &mut budget)?;
    let graph = RepoGraph::decode_with_budget(GRAPH, &limits, &mut budget)?;
    let overlay = GraphOverlay::decode_with_budget(OVERLAY, &limits, &mut budget)?;
    let b = RepoBrief::decode_with_budget(BRIEF, &limits, &mut budget)?;
    assert_eq!(budget, 0);
    assert_eq!(a.encode()?, ADD);
    assert_eq!(graph.encode()?, GRAPH);
    assert_eq!(overlay.encode()?, OVERLAY);
    assert_eq!(b.encode()?, BRIEF);
    AddBundle::decode_with_budget(ADD, &limits, &mut short)?;
    RepoGraph::decode_with_budget(GRAPH, &limits, &mut short)?;
    GraphOverlay::decode_with_budget(OVERLAY, &limits, &mut short)?;
    let before = short;
    let refusal = RepoBrief::decode_with_budget(BRIEF, &limits, &mut short)
        .err()
        .ok_or("overspent")?;
    assert_eq!(
        refusal,
        Refusal::limit("json/max_nodes", None, "/workspace_id")
    );
    assert_eq!(short, before);
    let mut remaining = 20;
    refused(
        RepoGraph::decode_with_budget(
            br#"{"nodes":[{"hidden/~":1,"hidden/~":2}]}"#,
            &limits,
            &mut remaining,
        ),
        Code::MalformedInput,
        "/nodes/0",
    )?;
    assert_eq!(remaining, 20);
    refused(
        RepoGraph::decode_with_budget(
            br#"{"format":"critx.repo-graph/1"}"#,
            &limits,
            &mut remaining,
        ),
        Code::UnsupportedFormat,
        "/format",
    )?;
    assert_eq!(remaining, 17);
    Ok(())
}

fn decode(bytes: &[u8], original: &[u8]) -> P<()> {
    let limits = Limits::default();
    match original {
        GRAPH => RepoGraph::decode(bytes, &limits).map(drop),
        OVERLAY => GraphOverlay::decode(bytes, &limits).map(drop),
        BRIEF => RepoBrief::decode(bytes, &limits).map(drop),
        _ => AddBundle::decode(bytes, &limits).map(drop),
    }
}

/// Verifies: FND-06-2, FND-10-01.
#[test]
fn closed_records_reject_ambiguous_forms_and_retired_fields() -> Result {
    let limits = Limits::default();
    let mut constructed = RepoGraph::decode(GRAPH, &limits)?;
    constructed.format = "critx.repo-graph/1".into();
    refused(constructed.encode(), Code::UnsupportedFormat, "/format")?;
    let mut bundle = AddBundle::decode(ADD, &limits)?;
    bundle.format = "critx.add-bundle/1".into();
    refused(bundle.all_bindings(), Code::UnsupportedFormat, "/format")?;
    for original in [GRAPH, OVERLAY, BRIEF, ADD] {
        let mut bytes = original.to_vec();
        bytes.pop();
        bytes.extend_from_slice(br#","f\u006frmat":"x"}"#);
        refused(decode(&bytes, original), Code::MalformedInput, "/format")?;
        assert!(decode(&[original, b"{}"].concat(), original).is_err());
        for flag in ["domain_acceptance", "release_authorized"] {
            let mut value: Value = serde_json::from_slice(original)?;
            *value
                .pointer_mut(&format!("/authority_boundary/{flag}"))
                .ok_or("flag")? = json!(true);
            refused(
                decode(&serde_json::to_vec(&value)?, original),
                Code::InvalidRelationship,
                "/authority_boundary",
            )?;
        }
    }
    for (original, at, replacement) in [
        (GRAPH, "/nodes/0/source", Value::Null),
        (GRAPH, "/nodes/0/package", Value::Null),
        (GRAPH, "/nodes/0/symbols/0", json!(["read", "fn", 1])),
        (GRAPH, "/nodes/0/kind", json!({"module":null})),
        (GRAPH, "/targets/0/entry", Value::Null),
        (GRAPH, "/inputs/0/site_id", Value::Null),
        (GRAPH, "/inputs/0/line", json!(0)),
        (GRAPH, "/nodes/0/line", json!(4_294_967_296_u64)),
        (OVERLAY, "/annotations/0/role", Value::Null),
        (OVERLAY, "/annotations/0/bound_sha256", Value::Null),
        (
            OVERLAY,
            "/annotations/0/citations/0",
            json!(["a", 0, 1, "f".repeat(64)]),
        ),
        (BRIEF, "/build", json!([true, true])),
        (BRIEF, "/protected_paths/0/floor", json!({"severe":null})),
        (BRIEF, "/focus", Value::Null),
        (BRIEF, "/focus", json!("bad id")),
        (BRIEF, "/build/guard", Value::Null),
        (BRIEF, "/git_tree", Value::Null),
        (BRIEF, "/assurance/notes/0/current_sha256", Value::Null),
        (BRIEF, "/modules/0/importers", json!(-1)),
    ] {
        let mut v: Value = serde_json::from_slice(original)?;
        *v.pointer_mut(at).ok_or("fixture")? = replacement;
        refused(
            decode(&serde_json::to_vec(&v)?, original),
            Code::MalformedInput,
            at,
        )?;
    }
    let mut old: Value = serde_json::from_slice(ADD)?;
    old.as_object_mut()
        .ok_or("object")?
        .insert("repo_graph_forge".into(), json!({}));
    refused(AddBundle::from_payload(old), Code::MalformedInput, "")?;
    let old = std::str::from_utf8(ADD)?.replace("stale_overlay_notes", "stale_forged_notes");
    refused(
        decode(old.as_bytes(), ADD),
        Code::MalformedInput,
        "/trace_summary",
    )?;
    let old = std::str::from_utf8(ADD)?.replace("add-bundle/2", "add-bundle/1");
    refused(
        decode(old.as_bytes(), ADD),
        Code::UnsupportedFormat,
        "/format",
    )
}

fn node(name: &str, kind: NodeKind) -> GraphNode {
    GraphNode {
        id: name.to_owned(),
        kind,
        label: name.to_owned(),
        source: None,
        line: None,
        language: None,
        package: None,
        summary: None,
        symbols: vec![],
    }
}

fn edge(id: &str, from: &str, to: &str, kind: EdgeKind) -> GraphEdge {
    GraphEdge {
        id: id.into(),
        from: from.into(),
        to: to.into(),
        kind,
        detail: None,
    }
}

fn empty_graph() -> P<RepoGraph> {
    let mut graph = RepoGraph::decode(GRAPH, &Limits::default())?;
    graph.nodes.clear();
    graph.edges.clear();
    graph.targets.clear();
    graph.inputs.clear();
    Ok(graph)
}

/// Verifies: FND-10-02.
#[test]
#[expect(
    clippy::indexing_slicing,
    reason = "J-TEST: mutations address fixed rows in a decoded golden graph"
)]
fn identities_kinds_and_originals_constrain_observations() -> Result {
    let graph = RepoGraph::decode(GRAPH, &Limits::default())?;
    for (at, bad) in [
        ("/nodes/0/kind", json!("subsystem")),
        ("/nodes/0/kind", json!("asset")),
        ("/nodes/0/package", json!("req")),
        ("/edges/0/kind", json!("declared_link")),
        ("/edges/0/kind", json!("reads_input")),
        ("/edges/0/to", json!("missing")),
        ("/edges/1/from", json!("test")),
        ("/edges/1/to", json!("module")),
        ("/edges/2/from", json!("pkg")),
        ("/edges/2/to", json!("pkg")),
        ("/targets/0/id", json!("module")),
        ("/targets/0/package", json!("module")),
        ("/targets/0/entry", json!("req")),
        ("/inputs/0/site_id", json!("target")),
        ("/inputs/0/source_id", json!("req")),
        ("/inputs/0/target_id", json!("module")),
        (
            "/unresolved",
            json!([{"source_id":"module","target_id":"test","reason":"dynamic"}]),
        ),
    ] {
        let mut v: Value = serde_json::from_slice(GRAPH)?;
        *v.pointer_mut(at).ok_or("fixture")? = bad;
        let error = decode(&serde_json::to_vec(&v)?, GRAPH)
            .err()
            .ok_or_else(|| format!("accepted {at}"))?;
        assert_eq!(error.code, Code::InvalidRelationship, "{at}");
    }
    let mut changed = graph.clone();
    changed
        .edges
        .push(edge("z", "module", "req", EdgeKind::ImplementsRequirement));
    refused(changed.encode(), Code::InvalidRelationship, "/edges/3")?;
    changed.edges[3].detail = Some("Alternate implementation".into());
    changed.validate()?;
    assert_eq!(trace(&resolve(&changed, None)?).implemented.len(), 1);
    assert_ne!(
        changed.edges[1].derived_id()?,
        changed.edges[3].derived_id()?
    );
    changed.nodes[4].source = changed.nodes[0].source.clone();
    changed.validate()?;
    changed.nodes[4].source.as_mut().ok_or("source")?.sha256 = sha256_hex(b"other");
    refused(
        changed.validate(),
        Code::InvalidRelationship,
        "/nodes/4/source",
    )?;
    for kind in [
        NodeKind::Module,
        NodeKind::Package,
        NodeKind::Contract,
        NodeKind::Asset,
    ] {
        let mut bad = graph.clone();
        bad.nodes[0].kind = kind;
        bad.nodes[0].source = None;
        refused(bad.validate(), Code::InvalidRelationship, "/nodes/0/source")?;
    }
    let mut bad = graph.clone();
    bad.nodes[3].source = graph.nodes[1].source.clone();
    refused(bad.validate(), Code::InvalidRelationship, "/nodes/3/source")?;
    bad.nodes[3].source = None;
    bad.targets[0].package = None;
    refused(
        bad.validate(),
        Code::InvalidRelationship,
        "/targets/0/package",
    )?;
    bad.targets.clear();
    refused(bad.validate(), Code::InvalidRelationship, "/targets")?;
    bad = graph;
    bad.nodes.swap(0, 1);
    refused(bad.validate(), Code::InvalidRelationship, "/nodes")
}

/// Verifies: FND-10-02.
#[test]
fn evidence_flows_from_originals_to_solutions_and_parent_goals() -> Result {
    use NodeKind::{Asset, GsnGoal, GsnSolution};
    let mut graph = empty_graph()?;
    let mut file = node("asset", Asset);
    file.source = Some(Bytes::of(Key::parse("evidence")?, b"ok"));
    let mut solution = node("solution", GsnSolution);
    solution.source = file.source.clone();
    graph.nodes = vec![
        file,
        node("goal", GsnGoal),
        node("parent", GsnGoal),
        solution,
    ];
    for (from, to, allowed) in [
        ("asset", "solution", true),
        ("solution", "goal", true),
        ("goal", "parent", true),
        ("asset", "goal", false),
        ("goal", "solution", false),
        ("solution", "asset", false),
    ] {
        graph.edges = vec![edge("support", from, to, EdgeKind::EvidencesGoal)];
        assert_eq!(graph.validate().is_ok(), allowed, "{from} -> {to}");
    }
    graph.nodes.last_mut().ok_or("solution")?.source = None;
    graph.edges = vec![edge("support", "solution", "goal", EdgeKind::EvidencesGoal)];
    refused(graph.validate(), Code::InvalidRelationship, "/edges/0/kind")
}

/// Verifies: FND-10-02, FND-10-03.
#[test]
fn containment_checks_the_longest_joined_path_only() -> Result {
    let mut graph = empty_graph()?;
    graph.nodes = (0..=65)
        .map(|i| node(&format!("n{i:02}"), NodeKind::Test))
        .collect();
    let link = |i| {
        edge(
            &format!("e{i:02}"),
            &format!("n{i:02}"),
            &format!("n{:02}", i + 1),
            EdgeKind::Contains,
        )
    };
    graph.edges = (0..64).map(link).collect();
    graph
        .edges
        .push(edge("p", "n00", "n63", EdgeKind::Contains));
    graph.validate()?;
    let mut overlay = GraphOverlay::decode(OVERLAY, &Limits::default())?;
    overlay.links.clear();
    overlay.inputs.clear();
    overlay.subsystems.first_mut().ok_or("group")?.members = vec!["n00".into()];
    assert_eq!(
        resolve(&graph, Some(&overlay)).err(),
        Some(Refusal::limit("repo_graph/max_depth", None, "/edges"))
    );
    graph.edges.pop();
    graph.edges.push(link(64));
    assert_eq!(
        graph.validate().err(),
        Some(Refusal::limit("repo_graph/max_depth", None, "/edges"))
    );
    for last in ["n00", "n02"] {
        graph.edges = vec![link(0), link(1), edge("z", "n02", last, EdgeKind::Contains)];
        refused(graph.validate(), Code::InvalidRelationship, "/edges")?;
        for e in &mut graph.edges {
            e.kind = EdgeKind::DependsOn;
        }
        graph.validate()?;
    }
    overlay.subsystems.first_mut().ok_or("group")?.members = vec!["group".into()];
    refused(overlay.validate(), Code::InvalidRelationship, "/subsystems")
}

/// Verifies: FND-10-03.
#[test]
#[expect(
    clippy::indexing_slicing,
    reason = "J-TEST: mutations address fixed rows in the two golden records"
)]
fn overlay_join_requires_endpoints_and_preserves_origin() -> Result {
    let limits = Limits::default();
    let mut graph = RepoGraph::decode(GRAPH, &limits)?;
    let overlay = GraphOverlay::decode(OVERLAY, &limits)?;
    for (field, duplicate) in [
        ("/annotations/0/id", "group"),
        ("/links/0/id", "note"),
        ("/inputs/0/id", "link"),
    ] {
        let mut v: Value = serde_json::from_slice(OVERLAY)?;
        *v.pointer_mut(field).ok_or("fixture")? = json!(duplicate);
        refused(
            decode(&serde_json::to_vec(&v)?, OVERLAY),
            Code::InvalidRelationship,
            field,
        )?;
    }
    let mut changed = overlay.clone();
    changed.subsystems[0].id = "pkg".into();
    refused(
        resolve(&graph, Some(&changed)),
        Code::InvalidRelationship,
        "/subsystems/0/id",
    )?;
    changed = overlay.clone();
    changed.workspace_id = "elsewhere".into();
    refused(
        resolve(&graph, Some(&changed)),
        Code::InvalidRelationship,
        "/workspace_id",
    )?;
    changed = overlay.clone();
    changed.subsystems[0].members.push("unknown".into());
    refused(
        resolve(&graph, Some(&changed)),
        Code::InvalidRelationship,
        "/subsystems/0/members/2",
    )?;
    changed = overlay.clone();
    changed.links[0].from = "absent".into();
    refused(
        resolve(&graph, Some(&changed)),
        Code::InvalidRelationship,
        "/links/0",
    )?;
    changed = overlay.clone();
    changed.inputs[0].target_id = "module".into();
    refused(
        resolve(&graph, Some(&changed)),
        Code::InvalidRelationship,
        "/inputs/0/target_id",
    )?;
    changed = overlay.clone();
    changed.inputs[0].tree = false;
    refused(
        resolve(&graph, Some(&changed)),
        Code::InvalidRelationship,
        "/inputs/0/key",
    )?;
    changed.inputs[0].key = Key::parse("src/lib.rs")?;
    let mut other = node("z", NodeKind::Asset);
    other.source = Some(Bytes::of(Key::parse("src-other/ignored")?, b""));
    graph.nodes.push(other);
    let tree = resolve(&graph, Some(&overlay))?;
    let exact = resolve(&graph, Some(&changed))?;
    assert_eq!(tree.graph(), &graph);
    assert_eq!(exact.overlay(), Some(&changed));
    for view in [&tree, &exact] {
        assert_eq!(
            view.relations()
                .iter()
                .filter(|r| matches!(r.origin, Origin::Declaration(_)))
                .count(),
            1
        );
        assert!(
            view.relations()
                .iter()
                .any(|r| matches!(r.origin, Origin::Binding(_))
                    && r.from == "target"
                    && r.to == "module")
        );
        assert!(
            view.relations()
                .iter()
                .any(|r| matches!(r.origin, Origin::Link(_)) && r.kind == EdgeKind::DeclaredLink)
        );
    }
    graph
        .edges
        .retain(|e| e.kind != EdgeKind::VerifiesRequirement);
    let t = trace(&resolve(&graph, Some(&overlay))?);
    assert!(t.verified.is_empty() && !t.passes);
    Ok(())
}

/// Verifies: FND-10-03.
#[test]
#[expect(
    clippy::indexing_slicing,
    reason = "J-TEST: the golden overlay contains a subsystem and a note"
)]
fn notes_bind_sources_or_canonical_definitions_and_never_refresh() -> Result {
    use AnnotationStatus::{Fresh, Stale, TargetMissing, Unbound};
    let limits = Limits::default();
    let graph = RepoGraph::decode(GRAPH, &limits)?;
    let mut overlay = GraphOverlay::decode(OVERLAY, &limits)?;
    let mut note = overlay.annotations[0].clone();
    note.citations.clear();
    for (target, hash) in [
        (
            "group",
            Some(sha256_hex(&canonical_json_bytes(&overlay.subsystems[0])?)),
        ),
        (
            "target",
            Some(sha256_hex(&canonical_json_bytes(&graph.targets[0])?)),
        ),
        (
            "req",
            Some(sha256_hex(&canonical_json_bytes(&graph.nodes[2])?)),
        ),
        ("module", None),
        ("gone", None),
        ("gone", Some(sha256_hex(b"old"))),
        ("module", Some(sha256_hex(b"old"))),
    ] {
        note.id = format!("note{}", overlay.annotations.len());
        note.target_id = target.into();
        note.bound_sha256 = hash;
        overlay.annotations.push(note.clone());
    }
    let bytes = overlay.encode()?;
    let view = resolve(&graph, Some(&overlay))?;
    assert_eq!(
        view.annotations().values().copied().collect::<Vec<_>>(),
        [
            Fresh,
            Fresh,
            Fresh,
            Fresh,
            Unbound,
            TargetMissing,
            TargetMissing,
            Stale
        ]
    );
    assert_eq!(trace(&view).stale_overlay_notes, 3);
    assert!(!trace(&view).passes);
    assert_eq!(bytes, overlay.encode()?);
    overlay.annotations.truncate(5);
    assert!(trace(&resolve(&graph, Some(&overlay))?).passes);
    overlay.subsystems[0].members.pop();
    assert_eq!(
        trace(&resolve(&graph, Some(&overlay))?).stale_overlay_notes,
        1
    );
    Ok(())
}

/// Verifies: FND-10-03.
#[test]
fn target_notes_track_the_canonical_build_target() -> Result {
    let limits = Limits::default();
    let mut graph = RepoGraph::decode(GRAPH, &limits)?;
    // Keep the manifest fixed and let the defining row alone specify the package.
    graph.inputs.push(InputBinding {
        target_id: "target".into(),
        source_id: "pkg".into(),
        kind: InputKind::WorkspaceConfig,
        site_id: None,
        line: None,
    });
    graph
        .nodes
        .iter_mut()
        .find(|n| n.kind == NodeKind::Target)
        .ok_or("target node")?
        .package = None;
    let definition = graph.targets.first().ok_or("target")?;
    let mut overlay = GraphOverlay::decode(OVERLAY, &limits)?;
    let note = overlay.annotations.first_mut().ok_or("note")?;
    note.target_id.clone_from(&definition.id);
    note.bound_sha256 = Some(sha256_hex(&canonical_json_bytes(definition)?));
    let view = resolve(&graph, Some(&overlay))?;
    assert_eq!(
        view.annotations().get("note"),
        Some(&AnnotationStatus::Fresh)
    );

    let changes: [fn(&mut BuildTarget); 8] = [
        |row| row.package = None,
        |row| row.name = "renamed".into(),
        |row| row.scope = TargetScope::Bin,
        |row| row.triple = "aarch64-unknown-linux-gnu".into(),
        |row| row.features.clear(),
        |row| row.default_features = !row.default_features,
        |row| row.entry = None,
        |row| row.profile = "release".into(),
    ];
    for change in changes {
        let mut changed = graph.clone();
        let row = changed.targets.first_mut().ok_or("target")?;
        change(row);
        let digest = sha256_hex(&canonical_json_bytes(row)?);
        let view = resolve(&changed, Some(&overlay))?;
        assert_eq!(view.current_digests().get("target"), Some(&digest));
        assert_eq!(
            view.annotations().get("note"),
            Some(&AnnotationStatus::Stale)
        );
        assert!(!trace(&view).passes);
    }
    Ok(())
}

/// Verifies: FND-10-03.
#[test]
fn closure_needs_a_complete_scan_and_both_distinct_sets() -> Result {
    let mut graph = RepoGraph::decode(GRAPH, &Limits::default())?;
    assert!(trace(&resolve(&graph, None)?).passes);
    graph.complete = false;
    assert!(!trace(&resolve(&graph, None)?).passes);
    graph.complete = true;
    graph.omitted_sources.push(Key::parse("missing")?);
    assert!(!trace(&resolve(&graph, None)?).passes);
    graph.omitted_sources.clear();
    graph.nodes.push(node("uncovered", NodeKind::Requirement));
    graph
        .edges
        .push(edge("z", "module", "req", EdgeKind::VerifiesRequirement));
    let coverage = trace(&resolve(&graph, None)?);
    assert_eq!(coverage.verified.len(), 1);
    assert!(!coverage.passes);
    assert!(!trace(&resolve(&empty_graph()?, None)?).passes);
    Ok(())
}

/// Verifies: FND-10-05.
#[test]
fn spans_bind_exact_bytes_across_chunks_through_eof() -> Result {
    let mut body = vec![0; 256 * 1024 - 1];
    body.extend_from_slice(&[0x80, b'\n', 0xef, 0xbb, 0xbf]);
    let key = Key::parse("capture/raw")?;
    let mut span = SessionSpanRef {
        source_key: key.clone(),
        byte_offset: 256 * 1024 - 1,
        byte_len: NonZeroU64::new(5).ok_or("length")?,
        sha256: sha256_hex(&[0x80, b'\n', 0xef, 0xbb, 0xbf]),
    };
    let limits = Limits::default();
    let originals = ArtifactSet::new(
        &[SealedArtifact {
            key: key.as_str(),
            bytes: &body,
        }],
        limits.artifacts,
    )?;
    verify_batch([&span], &originals)?;
    refused(
        verify_batch([&span, &span], &originals),
        Code::InvalidRelationship,
        "",
    )?;
    let mut remaining = 9;
    let bytes = span.encode()?;
    assert_eq!(
        SessionSpanRef::decode_with_budget(&bytes, &limits, &mut remaining)?,
        span
    );
    assert_eq!(remaining, 0);
    span.sha256 = sha256_hex(&body);
    assert_eq!(
        span.verify_bytes(&body).err(),
        Some(Refusal::new(Code::BindingMismatch, Some(key), "/sha256"))
    );
    span.byte_offset += 1;
    refused(
        span.slice_bytes(&body),
        Code::InvalidRelationship,
        "/byte_offset",
    )?;
    span.byte_offset = u64::MAX;
    refused(span.encode(), Code::InvalidRelationship, "/byte_offset")?;
    for spelling in ["0", "-0", "1.0", "1e0", "18446744073709551616"] {
        let bad = std::str::from_utf8(&bytes)?
            .replace("\"byte_len\":5", &format!("\"byte_len\":{spelling}"));
        refused(
            SessionSpanRef::decode(bad.as_bytes(), &limits),
            Code::MalformedInput,
            "/byte_len",
        )?;
    }
    assert!(
        SessionSpanRef::decode(br#"{"source_key":"a","source_\u006bey":"b"}"#, &limits).is_err()
    );
    assert!(SessionSpanRef::decode(b"[]", &limits).is_err());
    Ok(())
}
