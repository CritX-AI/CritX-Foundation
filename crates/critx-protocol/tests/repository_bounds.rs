//! Inclusive format limits and their first refusals.
use critx_protocol::{
    Code, P, Refusal,
    repo_brief::{MAX_REPO_BRIEF_BYTES, RepoBrief},
    repo_graph::{
        GapKind, GraphEdge, GraphNode, GraphOverlay, MAX_GRAPH_OVERLAY_BYTES, MAX_REPO_GRAPH_BYTES,
        NodeKind, RepoGraph, SymbolEntry, UnresolvedInput, resolve,
    },
    span::{CitationBudget, MAX_RANGE_BYTES, MAX_RANGE_WORK, MAX_SPAN_BYTES, SessionSpanRef},
};
use critx_wire::{Bytes, Key, Limits, canonical_json_bytes, sha256_hex};
use serde_json::{Value, json};
use std::num::NonZeroU64;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
const GRAPH: &[u8] = include_bytes!("golden/repo-graph.json");
const OVERLAY: &[u8] = include_bytes!("golden/repo-graph-overlay.json");
const BRIEF: &[u8] = include_bytes!("golden/repo-brief.json");

fn limit<T>(r: P<T>, parameter: &str, at: &str) {
    assert_eq!(r.err(), Some(Refusal::limit(parameter, None, at)), "{at}");
}

fn names(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("i{i:06}")).collect()
}

fn keys(n: usize) -> Result<Vec<Key>> {
    Ok(names(n)
        .iter()
        .map(|s| Key::parse(s))
        .collect::<std::result::Result<_, _>>()?)
}

fn span() -> Result<SessionSpanRef> {
    Ok(SessionSpanRef {
        source_key: Key::parse("a")?,
        byte_offset: 0,
        byte_len: NonZeroU64::MIN,
        sha256: sha256_hex(b"a"),
    })
}

macro_rules! document_bounds {
    ($root:ty, $bytes:expr, $max:expr, $parameter:literal) => {{
        let mut bytes = $bytes.to_vec();
        let mut limits = Limits::default();
        limits.json.max_bytes = bytes.len();
        let record = <$root>::decode(&bytes, &limits)?;
        assert_eq!(record.encode()?, bytes);
        limits.json.max_bytes -= 1;
        assert_eq!(
            <$root>::decode(&bytes, &limits).err(),
            Some(Refusal::new(Code::Limit, None, "/limits/json/max_bytes"))
        );
        limits = Limits::default();
        bytes.resize($max, b' ');
        assert_eq!(<$root>::decode(&bytes, &limits)?, record);
        bytes.push(b' ');
        let expected = Refusal::new(Code::Limit, None, $parameter);
        assert_eq!(
            <$root>::decode(&bytes, &limits).err(),
            Some(expected.clone())
        );
        expected
    }};
}

/// Verifies: FND-10-05.
#[test]
fn span_byte_limit_applies_before_charging() -> Result {
    let limits = Limits::default();
    let mut citation = span()?;
    let span_limit = document_bounds!(
        SessionSpanRef,
        citation.encode()?,
        MAX_SPAN_BYTES,
        "/limits/span/max_bytes"
    );
    let overhead = citation.encode()?.len() - 1;
    let escaped = MAX_SPAN_BYTES - overhead - 1024;
    let key = |quotes: usize| -> Result<Key> {
        let data = "\"".repeat(quotes) + &"a".repeat(1017 - quotes);
        let parts = data
            .as_bytes()
            .chunks(128)
            .map(std::str::from_utf8)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(Key::parse(&parts.join("/"))?)
    };
    citation.source_key = key(escaped)?;
    assert_eq!(citation.encode()?.len(), MAX_SPAN_BYTES);
    let mut overlay = GraphOverlay::decode(OVERLAY, &limits)?;
    overlay.annotations.first_mut().ok_or("note")?.citations = vec![citation.clone()];
    overlay.validate()?;

    // One more quote adds one escape byte without changing the decoded key length.
    let oversized = SessionSpanRef {
        source_key: key(escaped + 1)?,
        ..citation.clone()
    };
    assert_eq!(oversized.source_key.as_str().len(), 1024);
    let bytes = canonical_json_bytes(&oversized)?;
    assert_eq!(bytes.len(), MAX_SPAN_BYTES + 1);
    overlay.annotations.first_mut().ok_or("note")?.citations = vec![oversized.clone()];
    let nested = canonical_json_bytes(&overlay)?;
    let expected = Some(span_limit);
    assert_eq!(SessionSpanRef::decode(&bytes, &limits).err(), expected);
    assert_eq!(oversized.validate().err(), expected);
    assert_eq!(GraphOverlay::decode(&nested, &limits).err(), expected);
    assert_eq!(overlay.validate().err(), expected);
    assert_eq!(overlay.encode().err(), expected);

    let mut budget = CitationBudget::default();
    assert_eq!(budget.charge(&oversized).err(), expected);
    assert_eq!(budget, CitationBudget::default());
    budget.charge(&citation)?;
    Ok(())
}

/// Verifies: FND-10-01, FND-10-04.
#[test]
fn raw_and_canonical_bytes_are_separate_ceilings() -> Result {
    let limits = Limits::default();
    let brief_limit = document_bounds!(
        RepoBrief,
        BRIEF,
        MAX_REPO_BRIEF_BYTES,
        "/limits/repo_brief/max_bytes"
    );
    let mut b = RepoBrief::decode(BRIEF, &limits)?;
    b.invariants = names(64);
    let mut needed = MAX_REPO_BRIEF_BYTES - b.encode()?.len();
    for id in b.invariants.iter_mut().rev() {
        let n = needed.min(128 - id.len());
        id.push_str(&"x".repeat(n));
        needed -= n;
    }
    assert_eq!(b.encode()?.len(), MAX_REPO_BRIEF_BYTES);
    b.invariants.first_mut().ok_or("ID")?.push('x');
    assert_eq!(b.encode().err(), Some(brief_limit));

    graph_and_overlay_byte_limits()
}

fn graph_and_overlay_byte_limits() -> Result {
    let limits = Limits::default();
    let graph_limit = document_bounds!(
        RepoGraph,
        GRAPH,
        MAX_REPO_GRAPH_BYTES,
        "/limits/repo_graph/max_bytes"
    );
    let mut graph = RepoGraph::decode(GRAPH, &limits)?;
    let template = graph.nodes.last().ok_or("test")?.clone();
    graph
        .nodes
        .extend(names(4096).into_iter().map(|name| GraphNode {
            id: format!("z{name}"),
            summary: Some("x".into()),
            ..template.clone()
        }));
    let mut needed = MAX_REPO_GRAPH_BYTES - serde_json::to_vec(&graph)?.len();
    for text in graph
        .nodes
        .iter_mut()
        .rev()
        .filter_map(|row| row.summary.as_mut())
    {
        let n = needed.min(4095);
        text.push_str(&"x".repeat(n));
        needed -= n;
    }
    assert_eq!(graph.encode()?.len(), MAX_REPO_GRAPH_BYTES);
    graph
        .nodes
        .iter_mut()
        .find_map(|r| r.summary.as_mut())
        .ok_or("summary")?
        .push('x');
    assert_eq!(graph.encode().err(), Some(graph_limit));

    let overlay_limit = document_bounds!(
        GraphOverlay,
        OVERLAY,
        MAX_GRAPH_OVERLAY_BYTES,
        "/limits/graph_overlay/max_bytes"
    );
    let mut overlay = GraphOverlay::decode(OVERLAY, &limits)?;
    let mut note = overlay.annotations.pop().ok_or("note")?;
    note.citations.clear();
    note.summary = "x".into();
    overlay.annotations = names(1024)
        .into_iter()
        .map(|id| {
            let mut row = note.clone();
            row.id = id;
            row
        })
        .collect();
    let mut needed = MAX_GRAPH_OVERLAY_BYTES - serde_json::to_vec(&overlay)?.len();
    for row in overlay.annotations.iter_mut().rev() {
        let n = needed.min(4095);
        row.summary.push_str(&"x".repeat(n));
        needed -= n;
    }
    assert_eq!(overlay.encode()?.len(), MAX_GRAPH_OVERLAY_BYTES);
    overlay
        .annotations
        .first_mut()
        .ok_or("note")?
        .summary
        .push('x');
    assert_eq!(overlay.validate().err(), Some(overlay_limit));
    Ok(())
}

// The deepest valid shapes need fewer levels than the parser ceilings. At the
// ceiling a synthetic array reaches shape validation. One more level must not.
fn shape_probe<T>(
    read: fn(&[u8], &Limits) -> P<T>,
    depth: usize,
    entries: usize,
    strings: usize,
    nodes: usize,
) -> Result {
    let check = |bytes: &[u8], parameter: &str| -> Result {
        let r = read(bytes, &Limits::default())
            .err()
            .ok_or("unexpected acceptance")?;
        if parameter.is_empty() {
            assert_eq!(r.code, Code::MalformedInput);
        } else {
            assert_eq!(r.code, Code::Limit);
            assert_eq!(r.pointer, format!("/limits/json/{parameter}"));
        }
        Ok(())
    };
    for extra in [0, 1] {
        let level = depth + extra;
        let nested = format!("{}0{}", "[".repeat(level), "]".repeat(level));
        check(nested.as_bytes(), if extra == 0 { "" } else { "max_depth" })?;
        let huge = format!("\"{}\"", "x".repeat(strings + extra));
        check(
            huge.as_bytes(),
            if extra == 0 { "" } else { "max_string_bytes" },
        )?;
        let list = format!("[0{}]", ",0".repeat(entries + extra - 1));
        check(
            list.as_bytes(),
            if extra == 0 {
                ""
            } else {
                "max_container_entries"
            },
        )?;
        if depth > 1 {
            let mut size = nodes + extra - 1;
            let mut tree = String::from("[");
            while size > 0 {
                if tree.len() > 1 {
                    tree.push(',');
                }
                let n = size.min(entries + 1);
                if n == 1 {
                    tree.push('0');
                } else {
                    tree.push_str("[0");
                    tree.push_str(&",0".repeat(n - 2));
                    tree.push(']');
                }
                size -= n;
            }
            tree.push(']');
            if depth == 12 && extra == 1 {
                // Even a minimal 4,097-node JSON tree exceeds the brief byte cap.
                assert!(tree.len() > MAX_REPO_BRIEF_BYTES);
            } else {
                check(tree.as_bytes(), if extra == 0 { "" } else { "max_nodes" })?;
            }
        }
    }
    Ok(())
}

/// Verifies: FND-10-01.
#[test]
fn document_json_limits_clamp_all_dimensions() -> Result {
    shape_probe(RepoGraph::decode, 16, 131_072, 4096, 2_097_152)?;
    shape_probe(GraphOverlay::decode, 16, 16_384, 4096, 524_288)?;
    shape_probe(RepoBrief::decode, 12, 128, 4096, 4096)?;
    shape_probe(SessionSpanRef::decode, 1, 4, 1024, 9)?;
    let bytes = span()?.encode()?;
    let mut limits = Limits::default();
    limits.json.max_nodes = 9;
    limits.json.max_depth = 1;
    limits.json.max_container_entries = 4;
    limits.json.max_string_bytes = 64;
    SessionSpanRef::decode(&bytes, &limits)?;
    for (field, parameter) in [
        (0, "max_nodes"),
        (1, "max_depth"),
        (2, "max_container_entries"),
        (3, "max_string_bytes"),
    ] {
        let mut lower = limits;
        match field {
            0 => lower.json.max_nodes -= 1,
            1 => lower.json.max_depth -= 1,
            2 => lower.json.max_container_entries -= 1,
            _ => lower.json.max_string_bytes -= 1,
        }
        let r = SessionSpanRef::decode(&bytes, &lower)
            .err()
            .ok_or("accepted lower budget")?;
        assert_eq!(r.pointer, format!("/limits/json/{parameter}"));
    }
    Ok(())
}

/// Verifies: FND-10-02.
#[test]
fn graph_collections_and_aggregate_edges_are_inclusive() -> Result {
    let base = RepoGraph::decode(GRAPH, &Limits::default())?;
    let mut graph = base.clone();
    graph.include_roots = keys(64)?;
    graph.omitted_sources = keys(16_384)?;
    graph.validate()?;
    graph.include_roots.push(Key::parse("z")?);
    limit(
        graph.validate(),
        "repo_graph/max_include_roots",
        "/include_roots",
    );
    graph.include_roots.clear();
    graph.omitted_sources.push(Key::parse("z")?);
    limit(
        graph.validate(),
        "repo_graph/max_omitted_sources",
        "/omitted_sources",
    );
    graph = base.clone();
    let module = graph.nodes.first().ok_or("module")?.clone();
    graph.nodes.extend(
        names(32_768 - graph.nodes.len())
            .into_iter()
            .map(|s| GraphNode {
                id: format!("z{s}"),
                ..module.clone()
            }),
    );
    graph.unresolved = graph
        .nodes
        .iter()
        .rev()
        .take(16_384)
        .rev()
        .map(|node| UnresolvedInput {
            source_id: node.id.clone(),
            target_id: Some("target".into()),
            reason: GapKind::Dynamic,
        })
        .collect();
    graph.validate()?;
    graph
        .unresolved
        .push(graph.unresolved.first().ok_or("row")?.clone());
    limit(graph.validate(), "repo_graph/max_unresolved", "/unresolved");
    graph.nodes.push(module);
    limit(graph.validate(), "repo_graph/max_nodes", "/nodes");
    graph = base.clone();
    let target = graph.targets.pop().ok_or("target")?;
    let node = graph
        .nodes
        .iter()
        .find(|row| row.kind == NodeKind::Target)
        .ok_or("target node")?
        .clone();
    graph.nodes.retain(|n| n.kind != NodeKind::Target);
    graph.inputs.clear();
    for id in names(4096) {
        let mut row = target.clone();
        row.id = format!("z{id}");
        graph.nodes.push(GraphNode {
            id: row.id.clone(),
            ..node.clone()
        });
        graph.targets.push(row);
    }
    graph.targets.first_mut().ok_or("target")?.features = names(128);
    graph.validate()?;
    graph
        .targets
        .first_mut()
        .ok_or("target")?
        .features
        .push("z".into());
    limit(
        graph.validate(),
        "repo_graph/max_features",
        "/targets/0/features",
    );
    graph.targets.push(target);
    limit(graph.validate(), "repo_graph/max_targets", "/targets");
    graph = base;
    let template = graph.edges.pop().ok_or("edge")?;
    graph.edges = names(131_071)
        .into_iter()
        .map(|id| GraphEdge {
            detail: Some(id.clone()),
            id,
            ..template.clone()
        })
        .collect();
    graph.validate()?;
    graph.edges.push(template);
    limit(graph.validate(), "repo_graph/max_edges_inputs", "/edges");
    Ok(())
}

/// Verifies: FND-10-02.
#[test]
fn symbol_counts_and_order_apply_across_modules() -> Result {
    let mut graph = RepoGraph::decode(GRAPH, &Limits::default())?;
    let mut module = graph.nodes.first().ok_or("module")?.clone();
    module.symbols = (1..=4096)
        .map(|line| SymbolEntry {
            name: "n".into(),
            kind: "fn".into(),
            line,
        })
        .collect();
    graph.nodes.first_mut().ok_or("module")?.symbols.clear();
    graph
        .nodes
        .extend(names(16).into_iter().map(|name| GraphNode {
            id: format!("z{name}"),
            ..module.clone()
        }));
    graph.validate()?;
    let symbol = SymbolEntry {
        name: "z".into(),
        kind: "fn".into(),
        line: u32::MAX,
    };
    graph
        .nodes
        .last_mut()
        .ok_or("module")?
        .symbols
        .push(symbol.clone());
    limit(
        graph.validate(),
        "repo_graph/max_module_symbols",
        "/nodes/20/symbols",
    );
    graph.nodes.last_mut().ok_or("module")?.symbols.pop();
    graph
        .nodes
        .first_mut()
        .ok_or("module")?
        .symbols
        .push(symbol);
    limit(
        graph.validate(),
        "repo_graph/max_symbols",
        "/nodes/20/symbols",
    );
    graph.nodes.last_mut().ok_or("module")?.symbols.swap(0, 1);
    assert_eq!(
        graph.validate().err(),
        Some(Refusal::new(
            Code::InvalidRelationship,
            None,
            "/nodes/20/symbols"
        ))
    );
    Ok(())
}

/// Verifies: FND-10-03.
#[test]
fn overlay_collections_have_local_and_shared_limits() -> Result {
    let base = GraphOverlay::decode(OVERLAY, &Limits::default())?;
    macro_rules! rows {
        ($field:ident,$n:expr,$limit:literal) => {{
            let mut overlay = base.clone();
            let mut row = overlay.$field.pop().ok_or("template")?;
            overlay.$field = names($n)
                .into_iter()
                .map(|id| {
                    row.id = id;
                    row.clone()
                })
                .collect();
            overlay.validate()?;
            overlay.$field.push(row);
            limit(overlay.validate(), $limit, concat!("/", stringify!($field)));
        }};
    }
    let mut overlay = base.clone();
    let mut note = overlay.annotations.pop().ok_or("template")?;
    note.citations.clear();
    overlay.annotations = names(4096)
        .into_iter()
        .map(|id| {
            note.id = id;
            note.clone()
        })
        .collect();
    overlay.validate()?;
    overlay.annotations.push(note);
    limit(
        overlay.validate(),
        "graph_overlay/max_annotations",
        "/annotations",
    );
    rows!(subsystems, 512, "graph_overlay/max_subsystems");
    rows!(inputs, 4096, "graph_overlay/max_inputs");
    rows!(links, 8192, "graph_overlay/max_links");
    let mut overlay = base;
    let mut group = overlay.subsystems.first().ok_or("subsystem")?.clone();
    group.id = "subsystem".into();
    group.members = names(16_382);
    group.invariants = names(64);
    overlay.subsystems.push(group);
    let note = overlay.annotations.first_mut().ok_or("note")?;
    note.invariants = names(64);
    let s = span()?;
    note.citations = (0..16)
        .map(|byte_offset| SessionSpanRef {
            byte_offset,
            ..s.clone()
        })
        .collect();
    overlay.validate()?;
    overlay
        .subsystems
        .last_mut()
        .ok_or("group")?
        .members
        .push("z".into());
    limit(
        overlay.validate(),
        "graph_overlay/max_memberships",
        "/subsystems/1/members",
    );
    overlay
        .subsystems
        .last_mut()
        .ok_or("group")?
        .members
        .clear();
    overlay
        .subsystems
        .last_mut()
        .ok_or("group")?
        .invariants
        .push("z".into());
    limit(
        overlay.validate(),
        "graph_overlay/max_invariants",
        "/subsystems/1/invariants",
    );
    overlay
        .subsystems
        .last_mut()
        .ok_or("group")?
        .invariants
        .clear();
    overlay
        .annotations
        .first_mut()
        .ok_or("note")?
        .citations
        .push(s);
    limit(
        overlay.validate(),
        "graph_overlay/max_citations",
        "/annotations/0/citations",
    );
    Ok(())
}

/// Verifies: FND-10-03.
#[test]
fn expanded_tree_reads_share_the_resolved_relation_budget() -> Result {
    let limits = Limits::default();
    let mut graph = RepoGraph::decode(GRAPH, &limits)?;
    graph.edges.clear();
    graph.inputs.clear();
    let mut overlay = GraphOverlay::decode(OVERLAY, &limits)?;
    overlay.links.clear();
    overlay.subsystems.clear();
    let mut input = overlay.inputs.pop().ok_or("input")?;
    let mut target = graph.targets.pop().ok_or("target")?;
    let node = graph
        .nodes
        .iter()
        .find(|n| n.kind == NodeKind::Target)
        .ok_or("target")?
        .clone();
    graph.nodes.retain(|n| n.kind != NodeKind::Target);
    let module = graph.nodes.first().ok_or("module")?.clone();
    for name in names(1023) {
        let source = Bytes::of(Key::parse(&format!("src/{name}"))?, b"");
        graph.nodes.push(GraphNode {
            id: format!("y{name}"),
            source: Some(source),
            ..module.clone()
        });
    }
    for id in names(256) {
        target.id = format!("z{id}");
        input.id = id;
        input.target_id = target.id.clone();
        graph.nodes.push(GraphNode {
            id: target.id.clone(),
            ..node.clone()
        });
        graph.targets.push(target.clone());
        overlay.inputs.push(input.clone());
    }
    assert_eq!(resolve(&graph, Some(&overlay))?.relations().len(), 262_144);
    input.id = "zz".into();
    input.key = Key::parse("src/lib.rs")?;
    input.tree = false;
    overlay.inputs.push(input);
    limit(
        resolve(&graph, Some(&overlay)),
        "repo_graph/max_relations",
        "/inputs/256",
    );
    Ok(())
}

/// Verifies: FND-10-04.
#[test]
fn brief_section_limits_apply_before_projection() -> Result {
    let limits = Limits::default();
    let mut base: Value = serde_json::from_slice(BRIEF)?;
    let fields = base.as_object_mut().ok_or("brief")?;
    fields.insert("baseline_sha256".into(), json!("b".repeat(64)));
    fields.insert("missing".into(), json!([]));
    let sections = [
        (
            "/packages",
            32,
            "packages",
            json!({"id":"","name":"p","manifest":"m","roles":[],"depends_on":[]}),
        ),
        (
            "/subsystems",
            16,
            "subsystems",
            json!({"id":"","title":"t","members":[]}),
        ),
        (
            "/modules",
            26,
            "modules",
            json!({"id":"","key":"k","entry":false,"imports":0,"importers":0}),
        ),
        (
            "/build/feature_sets",
            32,
            "feature_sets",
            json!({"id":"","package":"p","defaults":true,"features":[]}),
        ),
        (
            "/protected_paths",
            32,
            "protected_paths",
            json!({"pattern":"","kind":"kani"}),
        ),
        (
            "/checks",
            32,
            "checks",
            json!({"id":"","owners":[],"features":[],"triples":[],"command":"test"}),
        ),
        (
            "/assurance/roots",
            16,
            "roots",
            json!({"id":"","statement":"s","status":"open"}),
        ),
        (
            "/assurance/gaps",
            32,
            "gaps",
            json!({"id":"","key":"k","line":1,"summary":"s"}),
        ),
        (
            "/assurance/notes",
            32,
            "notes",
            json!({"id":"","target_id":"t","author":"human","status":"target_missing"}),
        ),
    ];
    for (at, max, param, template) in sections {
        let mut v = base.clone();
        let mut rows = vec![];
        for name in names(max + 1) {
            let mut item = template.clone();
            let field = if at == "/protected_paths" {
                "pattern"
            } else {
                "id"
            };
            *item.get_mut(field).ok_or("key")? = json!(name);
            rows.push(item);
        }
        let last = rows.pop().ok_or("row")?;
        *v.pointer_mut(at).ok_or("section")? = Value::Array(rows);
        RepoBrief::decode(&serde_json::to_vec(&v)?, &limits)?;
        v.pointer_mut(at)
            .and_then(Value::as_array_mut)
            .ok_or("rows")?
            .push(last);
        limit(
            RepoBrief::decode(&serde_json::to_vec(&v)?, &limits),
            &format!("repo_brief/max_{param}"),
            at,
        );
    }
    check_nested_lists(&base)
}

fn check_nested_lists(base: &Value) -> Result {
    let limits = Limits::default();
    for (at, max, param) in [
        ("/build/triples", 16, "triples"),
        ("/invariants", 64, "invariants"),
        ("/packages/0/depends_on", 32, "items"),
        ("/subsystems/0/members", 32, "items"),
        ("/checks/0/owners", 32, "items"),
        ("/checks/0/features", 32, "items"),
        ("/checks/0/triples", 16, "triples"),
        ("/build/feature_sets/0/features", 32, "items"),
        ("/assurance/open", 32, "items"),
        ("/assurance/opened", 32, "items"),
        ("/assurance/resolved", 32, "items"),
        ("/assurance/newly_stale", 32, "items"),
    ] {
        let mut v = base.clone();
        *v.pointer_mut(at).ok_or("list")? = json!(names(max));
        RepoBrief::decode(&serde_json::to_vec(&v)?, &limits)?;
        *v.pointer_mut(at).ok_or("list")? = json!(names(max + 1));
        limit(
            RepoBrief::decode(&serde_json::to_vec(&v)?, &limits),
            &format!("repo_brief/max_{param}"),
            at,
        );
    }
    Ok(())
}

/// Verifies: FND-10-04.
#[test]
fn guard_tree_and_assurance_rows_are_consistent() -> Result {
    let limits = Limits::default();
    let mut b = RepoBrief::decode(BRIEF, &limits)?;
    for size in [39, 40, 41, 63, 64, 65] {
        b.git_tree = Some("f".repeat(size));
        assert_eq!(b.validate().is_ok(), matches!(size, 40 | 64));
    }
    b.git_tree = Some("F".repeat(40));
    assert!(b.validate().is_err());
    b.git_tree = None;
    for bits in 0..8 {
        b.build.guard = (bits & 1 != 0).then(|| "guard".to_owned());
        b.build.memory_mib = (bits & 2 != 0).then_some(u32::MAX);
        b.build.seconds = (bits & 4 != 0).then_some(u32::MAX);
        assert_eq!(b.encode().is_ok(), matches!(bits, 0 | 7));
    }
    for (at, value) in [
        ("/build/locked", json!(false)),
        ("/build/offline", json!(false)),
        ("/missing", json!([])),
        ("/missing", json!(["gaps", "baseline"])),
        ("/missing", json!(["baseline", "baseline"])),
        ("/assurance/opened", json!(["CG1"])),
        ("/assurance/notes/0/status", json!("unbound")),
        ("/omitted", json!([{"section":"gaps","count":0}])),
        (
            "/omitted",
            json!([{"section":"gaps","count":1},{"section":"gaps","count":2}]),
        ),
        (
            "/assurance/gaps",
            json!([{"id":"a","key":"k","line":0,"summary":"s"}]),
        ),
        ("/packages/0/roles", json!(["lib", "cli"])),
        ("/packages/0/roles", json!([{"lib":null}])),
        ("/assurance/open", json!(["a", "a"])),
        ("/checks/0/command", json!(" test")),
    ] {
        let mut v: Value = serde_json::from_slice(BRIEF)?;
        *v.pointer_mut(at).ok_or("fixture")? = value;
        assert!(
            RepoBrief::decode(&serde_json::to_vec(&v)?, &limits).is_err(),
            "{at}"
        );
    }
    check_enum_sets()
}

/// Verifies: FND-10-04.
#[test]
fn omitted_deltas_require_a_baseline() -> Result {
    let limits = Limits::default();
    let mut brief = RepoBrief::decode(BRIEF, &limits)?;
    for section in ["opened", "resolved", "newly_stale", "open", "gaps"] {
        brief.omitted = serde_json::from_value(json!([{"section": section, "count": 1}]))?;
        let decoded = RepoBrief::decode(&serde_json::to_vec(&brief)?, &limits);
        if matches!(section, "open" | "gaps") {
            assert_eq!(decoded?, brief);
        } else {
            let error = Refusal::new(Code::InvalidRelationship, None, "/omitted/0/section");
            assert_eq!(decoded, Err(error.clone()));
            assert_eq!(brief.encode(), Err(error));
        }
        let mut with_baseline = brief.clone();
        with_baseline.baseline_sha256 = Some(sha256_hex(b"baseline"));
        with_baseline
            .missing
            .retain(|kind| *kind != critx_protocol::repo_brief::SourceKind::Baseline);
        assert_eq!(
            RepoBrief::decode(&with_baseline.encode()?, &limits)?,
            with_baseline
        );
    }
    Ok(())
}

fn check_enum_sets() -> Result {
    let limits = Limits::default();
    let sections = [
        "checks",
        "features",
        "gaps",
        "invariants",
        "modules",
        "newly_stale",
        "notes",
        "open",
        "opened",
        "packages",
        "paths",
        "resolved",
        "roots",
        "subsystems",
    ];
    for (at, param, rows) in [
        (
            "/missing",
            "missing",
            json!([
                "baseline",
                "case",
                "catalog",
                "gaps",
                "guard",
                "guidelines",
                "host",
                "profile"
            ]),
        ),
        (
            "/packages/0/roles",
            "roles",
            json!(["cli", "lib", "mcp", "other", "proof", "wasm"]),
        ),
        (
            "/omitted",
            "omitted",
            json!(sections.map(|s| json!({"section":s,"count":u32::MAX}))),
        ),
    ] {
        let mut v: Value = serde_json::from_slice(BRIEF)?;
        if at == "/omitted" {
            let brief = v.as_object_mut().ok_or("brief")?;
            brief.insert("baseline_sha256".into(), json!(sha256_hex(b"baseline")));
            brief.insert("missing".into(), json!(["gaps"]));
        }
        *v.pointer_mut(at).ok_or("list")? = rows;
        RepoBrief::decode(&serde_json::to_vec(&v)?, &limits)?;
        let list = v
            .pointer_mut(at)
            .and_then(Value::as_array_mut)
            .ok_or("array")?;
        list.push(list.last().ok_or("row")?.clone());
        limit(
            RepoBrief::decode(&serde_json::to_vec(&v)?, &limits),
            &format!("repo_brief/max_{param}"),
            at,
        );
    }
    Ok(())
}

/// Verifies: FND-10-01, FND-10-04.
#[test]
fn string_and_key_bounds_count_decoded_utf8_bytes() -> Result {
    let limits = Limits::default();
    let mut graph = RepoGraph::decode(GRAPH, &limits)?;
    for invalid in [":a", "_a", "a b", "a/b", "aé", ""] {
        graph.workspace_id = invalid.into();
        assert_eq!(
            graph.validate().err(),
            Some(Refusal::new(Code::MalformedInput, None, "/workspace_id"))
        );
    }
    graph.workspace_id = "A:".into();
    graph.workspace_id.push_str(&"x".repeat(126));
    graph.validate()?;
    graph.workspace_id.push('x');
    limit(graph.validate(), "repository/max_id_bytes", "/workspace_id");
    graph.workspace_id = "a".into();
    graph.nodes.first_mut().ok_or("node")?.label = "é".repeat(128);
    graph.validate()?;
    graph.nodes.first_mut().ok_or("node")?.label.push('x');
    limit(
        graph.validate(),
        "repository/max_label_bytes",
        "/nodes/0/label",
    );
    let mut overlay = GraphOverlay::decode(OVERLAY, &limits)?;
    overlay.annotations.first_mut().ok_or("note")?.summary = "é".repeat(2048);
    overlay.validate()?;
    overlay
        .annotations
        .first_mut()
        .ok_or("note")?
        .summary
        .push('x');
    limit(
        overlay.validate(),
        "repository/max_text_bytes",
        "/annotations/0/summary",
    );
    limit(
        GraphOverlay::decode(&serde_json::to_vec(&overlay)?, &limits),
        "json/max_string_bytes",
        "/annotations/0/summary",
    );
    let mut b = RepoBrief::decode(BRIEF, &limits)?;
    b.checks.first_mut().ok_or("suite")?.command = "é".repeat(80);
    b.validate()?;
    b.checks.first_mut().ok_or("suite")?.command.push('x');
    limit(
        b.validate(),
        "repo_brief/max_short_bytes",
        "/checks/0/command",
    );
    let mut s = span()?;
    s.source_key = Key::parse(&"a".repeat(128))?;
    s.validate()?;
    s.source_key = Key::parse(&"a".repeat(129))?;
    limit(s.validate(), "artifacts/max_component_bytes", "/source_key");
    let prefix = "a".repeat(127) + "/";
    s.source_key = Key::parse(&(prefix.repeat(7) + &"b".repeat(128)))?;
    s.validate()?;
    s.source_key = Key::parse(&(prefix.repeat(8) + "b"))?;
    limit(s.validate(), "artifacts/max_key_bytes", "/source_key");
    Ok(())
}

/// Verifies: FND-10-05.
#[test]
fn one_examination_charges_distinct_intervals_through_sixty_four_mib() -> Result {
    let mut s = span()?;
    s.byte_len = NonZeroU64::new(MAX_RANGE_BYTES).ok_or("length")?;
    let body = vec![42; 16_384];
    s.sha256 = sha256_hex(&body);
    s.verify_bytes(&body)?;
    let mut spans: Vec<_> = (0..MAX_RANGE_WORK / MAX_RANGE_BYTES)
        .map(|i| SessionSpanRef {
            byte_offset: i * MAX_RANGE_BYTES,
            ..s.clone()
        })
        .collect();
    spans.push(SessionSpanRef {
        byte_offset: MAX_RANGE_WORK,
        byte_len: NonZeroU64::MIN,
        ..s.clone()
    });
    let (last, rest) = spans.split_last().ok_or("batch")?;
    let mut budget = CitationBudget::default();
    for row in rest {
        budget.charge(row)?;
    }
    limit(budget.charge(last), "span/max_range_work", "");
    s.byte_len = NonZeroU64::new(MAX_RANGE_BYTES + 1).ok_or("length")?;
    limit(s.validate(), "span/max_range_bytes", "/byte_len");
    let mut overlay = GraphOverlay::decode(OVERLAY, &Limits::default())?;
    let mut note = overlay.annotations.first().ok_or("note")?.clone();
    note.id = "second".into();
    overlay.annotations.push(note);
    assert_eq!(
        overlay.validate().err(),
        Some(Refusal::new(
            Code::InvalidRelationship,
            None,
            "/annotations/1/citations/0"
        ))
    );
    Ok(())
}

/// Verifies: FND-10-01.
#[test]
fn dense_constructed_graph_respects_the_parser_node_budget() -> Result {
    use critx_protocol::repo_graph::EdgeKind;
    let mut graph = RepoGraph::decode(GRAPH, &Limits::default())?;
    graph.inputs.clear();
    graph.include_roots.clear();
    let mut target = graph.targets.pop().ok_or("target")?;
    target.package = None;
    target.entry = None;
    target.features = (0..128).map(|i| format!("{i:03}")).collect();
    let mut node = graph.nodes.pop().ok_or("test")?;
    node.kind = NodeKind::Target;
    graph.nodes.clear();
    for i in 0..4096 {
        target.id = format!("t{i:04}");
        node.id.clone_from(&target.id);
        graph.targets.push(target.clone());
        graph.nodes.push(node.clone());
    }
    node.kind = NodeKind::Module;
    node.source = Some(Bytes::of(Key::parse("src")?, b""));
    node.symbols = (1..=4096)
        .map(|line| SymbolEntry {
            name: "n".into(),
            kind: "f".into(),
            line,
        })
        .collect();
    for i in 0..16 {
        node.id = format!("z{i:02}");
        graph.nodes.push(node.clone());
    }
    // Root and flags, target nodes and definitions, modules, symbols. A four-field
    // edge spends nine nodes. Include roots use the remainder one key at a time.
    let available = 2_097_152 - (29 + 4096 * (9 + 15 + 128) + 16 * 17 + 65_536 * 7);
    graph.edges = (0..available / 9)
        .map(|i| GraphEdge {
            id: format!("e{i:06}"),
            from: format!("t{:04}", i / 4096),
            to: format!("t{:04}", i % 4096),
            kind: EdgeKind::DependsOn,
            detail: None,
        })
        .collect();
    graph.include_roots = keys(available % 9)?;
    graph.validate()?;
    graph.include_roots.push(Key::parse("z")?);
    limit(graph.encode(), "json/max_nodes", "");
    Ok(())
}
