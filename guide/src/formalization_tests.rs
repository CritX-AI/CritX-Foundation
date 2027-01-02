//! Check the guide selection against the repository without running ReGen.
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use serde::Deserialize;

use super::{FileRecord, Result, catalog, find};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Spec {
    format: String,
    id: String,
    title: String,
    kani_tsv: String,
    lean_tsv: String,
    agreement_tsv: String,
    requirements_md: String,
    assurance_case_json: String,
    source_links: BTreeMap<String, String>,
    require_complete_coverage: bool,
    units: Vec<Unit>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Unit {
    id: String,
    title: String,
    layer: String,
    summary: String,
    invariants_math: Vec<String>,
    requirements: Vec<String>,
    rust_sources: Vec<Source>,
    lean_modules: Vec<String>,
    agreement_kinds: Vec<String>,
    composes_with: Vec<Edge>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    path: String,
    #[serde(default)]
    kani_prefixes: Vec<String>,
    #[serde(default)]
    kani_harnesses: Vec<String>,
    include_in_file_kani: Option<bool>,
    #[serde(default)]
    agreement_tests: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Edge {
    to: String,
    label: String,
    rationale: String,
}

fn spec() -> Result<Spec> {
    let source = catalog::read(Path::new("formalizations.json"), 256 * 1024)?;
    let spec: Spec = serde_json::from_value(critx_wire::parse_unique_json(source.as_bytes())?)?;
    assert_eq!(spec.format, "regen.formalization-spec/1");
    assert_eq!(spec.id, "foundation-formalizations");
    assert_eq!(spec.title, "Foundation formalizations");
    assert!(spec.require_complete_coverage);
    let expected = (1..=5)
        .map(|i| format!("FM-PROT-{i:02}"))
        .chain((1..=14).map(|i| format!("FM-WIRE-{i:02}")));
    assert!(spec.units.iter().map(|u| u.id.as_str()).eq(expected));
    Ok(spec)
}

#[test]
fn units_link_to_selected_originals_criteria_and_case_nodes() -> Result<()> {
    let spec = spec()?;
    let files = catalog::selection(Path::new(".."))?;
    let ids = files.iter().map(|f| &f.id).collect::<BTreeSet<_>>();
    assert_eq!(ids.len(), files.len(), "duplicate guide page ID");
    for (path, link) in &spec.source_links {
        let id = link.strip_suffix(".md").ok_or("expected a guide page")?;
        assert_eq!(&find(&files, id)?.path, path, "{link}");
    }
    for file in files.iter().filter(|f| f.group == "Formalizations") {
        assert!(spec.source_links.contains_key(&file.path), "{}", file.path);
    }
    for (path, id) in [
        (&spec.kani_tsv, "file-kani-tsv"),
        (&spec.lean_tsv, "file-lean-tsv"),
        (&spec.agreement_tsv, "file-agreement"),
        (&spec.requirements_md, "file-requirements"),
        (&spec.assurance_case_json, "file-assurance-case"),
    ] {
        assert_eq!(&find(&files, id)?.path, path);
        assert!(spec.source_links.contains_key(path), "{path}");
    }
    let case = find(&files, "file-assurance-case")?;
    for link in &case.links {
        assert_eq!(link.state, "Match", "{}", link.key);
    }
    let nodes = case
        .fields
        .as_ref()
        .and_then(|v| v.get("nodes"))
        .and_then(|v| v.as_array())
        .ok_or("assurance case nodes")?;
    let tags: BTreeMap<String, Vec<String>> =
        serde_json::from_str(&catalog::read(Path::new("assurance-tags.json"), 16 * 1024)?)?;
    let goals = tags.get("verification-strategy").ok_or("chapter goals")?;
    assert!(!goals.is_empty());
    for goal in goals {
        assert!(
            nodes
                .iter()
                .any(|n| n["id"] == *goal && n["kind"] == "goal"),
            "{goal}"
        );
    }

    let criteria = &find(&files, "file-requirements")?.text;
    // ReGen orders IDs lexically. The flow runs from Wire to Protocol.
    let mut flow: Vec<_> = spec.units.iter().collect();
    flow.sort_by_key(|u| u.id.starts_with("FM-PROT-"));
    let mut reached = BTreeSet::from(["FM-WIRE-01"]);
    for (i, unit) in flow.iter().enumerate() {
        assert!(reached.contains(unit.id.as_str()), "isolated {}", unit.id);
        let wire = unit.id.starts_with("FM-WIRE-");
        assert_eq!(unit.layer, if wire { "Wire" } else { "Protocol" });
        assert!(!unit.title.is_empty() && !unit.summary.is_empty());
        assert!((1..=2).contains(&unit.invariants_math.len()));
        assert!(unit.invariants_math.iter().all(|m| !m.trim().is_empty()));
        assert!(!unit.requirements.is_empty() && !unit.rust_sources.is_empty());
        for criterion in &unit.requirements {
            let prefix = format!("| {criterion} |");
            assert!(
                criteria.lines().any(|line| line.starts_with(&prefix)),
                "{criterion}"
            );
        }
        for source in &unit.rust_sources {
            assert!(
                spec.source_links.contains_key(&source.path),
                "{}",
                source.path
            );
            if wire {
                assert!(source.path.starts_with("crates/critx-wire/"));
                assert!(source.kani_harnesses.is_empty());
                if !source.agreement_tests.is_empty() {
                    let file = files
                        .iter()
                        .find(|f| f.path == source.path)
                        .ok_or("Wire source")?;
                    let tests = functions(file, "#[test]")?;
                    for name in &source.agreement_tests {
                        assert!(tests.contains(name.as_str()), "{name}");
                    }
                }
            } else {
                assert!(source.path.starts_with("crates/critx-protocol/"));
                assert!(source.kani_prefixes.is_empty());
            }
        }
        if !wire {
            assert!(unit.lean_modules.is_empty() && unit.agreement_kinds.is_empty());
        }
        for edge in &unit.composes_with {
            assert!(!edge.label.is_empty() && !edge.rationale.is_empty());
            assert!(
                flow.iter().skip(i + 1).any(|u| u.id == edge.to),
                "{} to {}",
                unit.id,
                edge.to
            );
            reached.insert(edge.to.as_str());
        }
    }
    Ok(())
}

fn rows(file: &FileRecord) -> impl Iterator<Item = &str> {
    file.text.lines().skip(1)
}

#[test]
fn wire_selections_partition_the_recorded_results() -> Result<()> {
    let spec = spec()?;
    let files = catalog::selection(Path::new(".."))?;
    let mut selections = BTreeSet::new();
    let mut harnesses = BTreeSet::new();
    let mut prefixes = BTreeMap::new();
    for source in spec.units.iter().flat_map(|u| &u.rust_sources) {
        for prefix in &source.kani_prefixes {
            assert_eq!(source.include_in_file_kani, Some(false));
            let file = files
                .iter()
                .find(|f| f.path == source.path)
                .ok_or("Rust source")?;
            assert!(!prefix.is_empty() && prefixes.insert(prefix.as_str(), file).is_none());
        }
    }
    let mut used = BTreeSet::new();
    for row in rows(find(&files, "file-kani-tsv")?) {
        let mut fields = row.split('\t');
        let workspace = fields.next().ok_or("workspace")?;
        let harness = fields.next().ok_or("harness")?;
        assert!(selections.insert((workspace, harness)));
        harnesses.insert(harness);
        let mut matches = prefixes
            .iter()
            .filter(|(prefix, _)| harness.starts_with(**prefix));
        let (prefix, file) = matches
            .next()
            .ok_or_else(|| format!("unassigned {harness}"))?;
        assert!(matches.next().is_none(), "multiple matches for {harness}");
        used.insert(prefix);
        let name = harness.rsplit("::").next().ok_or("harness name")?;
        assert!(
            file.text.contains(&format!("fn {name}(")),
            "{} {harness}",
            file.path
        );
    }
    assert_eq!(used.len(), prefixes.len());
    assert_eq!((selections.len(), harnesses.len()), (158, 96));

    let mut modules = BTreeMap::new();
    for path in spec.units.iter().flat_map(|u| &u.lean_modules) {
        assert!(spec.source_links.contains_key(path), "{path}");
        let file = files
            .iter()
            .find(|f| f.path == *path)
            .ok_or("Lean module")?;
        assert!(modules.insert(path, file).is_none(), "{path}");
    }
    let mut used_modules = BTreeSet::new();
    let mut declarations = BTreeSet::new();
    let mut examples = 0;
    for row in rows(find(&files, "file-lean-tsv")?) {
        let mut fields = row.split('\t');
        let (source, line) = fields
            .next()
            .and_then(|v| v.split_once(':'))
            .ok_or("source:line")?;
        let declaration = fields.next().ok_or("declaration")?;
        let path = format!("crates/critx-wire/proofs/lean/{source}");
        let file = modules
            .get(&path)
            .ok_or_else(|| format!("unassigned {path}"))?;
        used_modules.insert(path);
        let statement = file
            .text
            .lines()
            .nth(line.parse::<usize>()?.checked_sub(1).ok_or("line zero")?)
            .ok_or("Lean declaration")?;
        if declaration == "example" {
            assert!(statement.starts_with("example"));
            examples += 1;
        } else {
            let name = statement
                .strip_prefix("theorem ")
                .and_then(|s| s.split_whitespace().next())
                .ok_or("Lean theorem")?;
            let module = source
                .strip_suffix(".lean")
                .ok_or("Lean file")?
                .replace('/', ".");
            assert_eq!(declaration, format!("{module}.{name}"));
            assert!(declarations.insert(declaration), "{declaration}");
        }
    }
    // Only the modules bound to the frozen run have rows in lean.tsv.
    let frozen = &find(&files, "file-inputs-sha256")?.text;
    let expected = frozen
        .lines()
        .filter_map(|line| line.split_once("  "))
        .filter(|(_, path)| path.contains("/WireRevision/") && path.ends_with(".lean"))
        .map(|(_, path)| path.to_owned())
        .collect();
    assert_eq!(used_modules, expected);
    assert_eq!((declarations.len(), examples), (153, 82));

    let mut cases = 0_u64;
    let mut kinds = BTreeSet::new();
    for row in rows(find(&files, "file-agreement")?) {
        let mut fields = row.split('\t');
        let kind = fields.next().ok_or("kind")?;
        cases += fields.next().ok_or("cases")?.parse::<u64>()?;
        assert_eq!(fields.next(), Some("0"), "{kind} disagreements");
        assert!(kinds.insert(kind));
    }
    assert_eq!((kinds.len(), cases), (30, 1_982_450));
    for kind in spec.units.iter().flat_map(|u| &u.agreement_kinds) {
        assert!(
            kinds.remove(kind.as_str()),
            "duplicate or unknown kind {kind}"
        );
    }
    assert!(kinds.is_empty(), "missing {kinds:?}");
    Ok(())
}

// The tagged harnesses and tests have only attributes between the marker and fn.
fn functions<'a>(file: &'a FileRecord, marker: &str) -> Result<BTreeSet<&'a str>> {
    let mut names = BTreeSet::new();
    let mut lines = file.text.lines().map(str::trim);
    while lines.any(|line| line == marker) {
        let name = lines
            .find(|line| !line.starts_with("#["))
            .and_then(|line| line.strip_prefix("fn "))
            .and_then(|line| line.split_once('('))
            .ok_or("expected a function after the attribute")?
            .0;
        assert!(names.insert(name), "{name}");
    }
    Ok(names)
}

#[test]
fn protocol_units_partition_harnesses_and_finite_tables() -> Result<()> {
    let spec = spec()?;
    let files = catalog::selection(Path::new(".."))?;
    let mut proofs = BTreeSet::new();
    for (id, count) in [("file-formal-rs", 10), ("file-verification-rs", 2)] {
        let file = find(&files, id)?;
        let names = functions(file, "#[kani::proof]")?;
        assert_eq!(names.len(), count);
        proofs.extend(names.into_iter().map(|name| (file.path.as_str(), name)));
    }
    let mut tests = BTreeSet::new();
    for (id, count) in [
        ("file-formal-agreement-rs", 4),
        ("file-reduction-proposal-rs", 6),
    ] {
        let file = find(&files, id)?;
        let names = functions(file, "#[test]")?;
        assert_eq!(names.len(), count);
        tests.extend(names.into_iter().map(|name| (file.path.as_str(), name)));
    }
    for unit in spec.units.iter().filter(|u| u.layer == "Protocol") {
        let mut suites = 0;
        for source in &unit.rust_sources {
            for name in &source.kani_harnesses {
                assert!(
                    proofs.remove(&(source.path.as_str(), name.as_str())),
                    "{name}"
                );
            }
            for name in &source.agreement_tests {
                assert!(
                    tests.remove(&(source.path.as_str(), name.as_str())),
                    "{name}"
                );
                suites += 1;
            }
        }
        assert_eq!(
            suites,
            if unit.id == "FM-PROT-05" { 6 } else { 1 },
            "{}",
            unit.id
        );
    }
    assert!(
        proofs.is_empty() && tests.is_empty(),
        "missing {proofs:?} {tests:?}"
    );
    Ok(())
}
