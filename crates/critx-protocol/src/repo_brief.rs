//! Bounded repository orientation for the locked, offline Rust profile. Implements: FND-10.

use crate::{
    P,
    add::AddAuthorityBoundary,
    evidence::{
        bound, closed_object, conflict, id, key, malformed, nested, optional_token, ordered,
        present, prose, repository_record, strings, token, tokens,
    },
    repo_graph::{AnnotationStatus, Author},
};
use critx_wire::{JsonLimits, Key, Sha256Hex};
use serde::{Deserialize, Serialize};

pub const REPO_BRIEF_FORMAT: &str = "critx.repo-brief/1";
pub const REPO_BRIEF_SCHEMA: &[u8] = include_bytes!("../schemas/repo-brief.schema.json");
pub const MAX_REPO_BRIEF_BYTES: usize = 8_192;
const REPO_BRIEF_LIMITS: JsonLimits = JsonLimits {
    max_bytes: MAX_REPO_BRIEF_BYTES,
    max_nodes: 4_096,
    max_depth: 12,
    max_container_entries: 128,
    max_string_bytes: 4096,
};

repository_record!(
    RepoBrief,
    REPO_BRIEF_FORMAT,
    REPO_BRIEF_LIMITS,
    "/limits/repo_brief/max_bytes",
    PackageRow,
    GroupRow,
    ModuleRow,
    BuildRules,
    FeatureSet,
    ProtectedPath,
    SuiteRow,
    AssuranceDelta,
    Claim,
    Gap,
    NoteState,
    Omission
);

// Declaration order follows the wire tokens for lexicographic set comparisons.

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageRole {
    Cli,
    Lib,
    Mcp,
    Other,
    Proof,
    Wasm,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protection {
    Kani,
    Lean,
    Lint,
    Profile,
    Replay,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Floor {
    Consequential,
    Severe,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    Baseline,
    Case,
    Catalog,
    Gaps,
    Guard,
    Guidelines,
    Host,
    Profile,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Section {
    Checks,
    Features,
    Gaps,
    Invariants,
    Modules,
    NewlyStale,
    Notes,
    Open,
    Opened,
    Packages,
    Paths,
    Resolved,
    Roots,
    Subsystems,
}

closed_object! {
    #[derive(Eq)]
    pub struct RepoBrief {
        pub format: String,
        pub workspace_id: String,
        pub graph_sha256: Sha256Hex,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub overlay_sha256: Option<Sha256Hex>,
        pub manifest_sha256: Sha256Hex,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub git_tree: Option<String>,
        pub inputs_sha256: Sha256Hex,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub baseline_sha256: Option<Sha256Hex>,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub focus: Option<String>,
        pub packages: Vec<PackageRow>,
        pub subsystems: Vec<GroupRow>,
        pub modules: Vec<ModuleRow>,
        pub build: BuildRules,
        pub protected_paths: Vec<ProtectedPath>,
        pub invariants: Vec<String>,
        pub checks: Vec<SuiteRow>,
        pub assurance: AssuranceDelta,
        #[serde(deserialize_with = "tokens")]
        pub missing: Vec<SourceKind>,
        pub omitted: Vec<Omission>,
        #[serde(deserialize_with = "nested")]
        pub authority_boundary: AddAuthorityBoundary,
    }
}

closed_object! {
    plain #[derive(Eq)]
    pub struct PackageRow {
        pub id: String,
        pub name: String,
        pub manifest: Key,
        #[serde(deserialize_with = "tokens")]
        pub roles: Vec<PackageRole>,
        pub depends_on: Vec<String>,
    }
}

closed_object! {
    plain #[derive(Eq)]
    pub struct GroupRow {
        pub id: String,
        pub title: String,
        pub members: Vec<String>,
    }
}

closed_object! {
    plain #[derive(Eq)]
    pub struct ModuleRow {
        pub id: String,
        pub key: Key,
        pub entry: bool,
        pub importers: u32,
        pub imports: u32,
    }
}

closed_object! {
    plain #[derive(Eq)]
    pub struct BuildRules {
        pub locked: bool,
        pub offline: bool,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub guard: Option<String>,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub memory_mib: Option<u32>,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub seconds: Option<u32>,
        pub triples: Vec<String>,
        pub feature_sets: Vec<FeatureSet>,
    }
}

closed_object! {
    plain #[derive(Eq)]
    pub struct FeatureSet {
        pub id: String,
        pub package: String,
        pub defaults: bool,
        pub features: Vec<String>,
    }
}

closed_object! {
    plain #[derive(Eq, PartialOrd, Ord)]
    pub struct ProtectedPath {
        pub pattern: String,
        #[serde(deserialize_with = "token")]
        pub kind: Protection,
        #[serde(default, deserialize_with = "optional_token", skip_serializing_if = "Option::is_none")]
        pub floor: Option<Floor>,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub binding: Option<Sha256Hex>,
    }
}

closed_object! {
    plain #[derive(Eq)]
    pub struct SuiteRow {
        pub id: String,
        pub owners: Vec<String>,
        pub features: Vec<String>,
        pub triples: Vec<String>,
        pub command: String,
    }
}

closed_object! {
    plain #[derive(Eq)]
    pub struct AssuranceDelta {
        pub roots: Vec<Claim>,
        pub open: Vec<String>,
        pub gaps: Vec<Gap>,
        pub notes: Vec<NoteState>,
        pub opened: Vec<String>,
        pub resolved: Vec<String>,
        pub newly_stale: Vec<String>,
    }
}

closed_object! {
    plain #[derive(Eq)]
    pub struct Claim {
        pub id: String,
        pub statement: String,
        pub status: String,
    }
}

closed_object! {
    plain #[derive(Eq)]
    pub struct Gap {
        pub id: String,
        pub key: Key,
        pub line: u32,
        pub summary: String,
    }
}

closed_object! {
    plain #[derive(Eq)]
    pub struct NoteState {
        pub id: String,
        pub target_id: String,
        #[serde(deserialize_with = "token")]
        pub author: Author,
        #[serde(deserialize_with = "token")]
        pub status: AnnotationStatus,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub bound_sha256: Option<Sha256Hex>,
        #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
        pub current_sha256: Option<Sha256Hex>,
    }
}

closed_object! {
    plain #[derive(Eq)]
    pub struct Omission {
        #[serde(deserialize_with = "token")]
        pub section: Section,
        pub count: u32,
    }
}

fn ids(rows: &[String], at: &str) -> P<()> {
    strings(rows, 32, 128, "repo_brief/max_items", at)
}

fn triples(rows: &[String], at: &str) -> P<()> {
    strings(rows, 16, 256, "repo_brief/max_triples", at)
}

fn by_id<T>(rows: &[T], max: usize, at: &str, name: impl Fn(&T) -> &str) -> P<()> {
    bound(
        rows.len(),
        max,
        &format!(
            "repo_brief/max_{}",
            at.rsplit('/').next().unwrap_or_default()
        ),
        at,
    )?;
    ordered(rows, |a, b| name(a) < name(b), at)?;
    for (i, row) in rows.iter().enumerate() {
        id(name(row), &format!("{at}/{i}/id"))?;
    }
    Ok(())
}

impl RepoBrief {
    /// Check the compact Rust orientation record. References may point to rows
    /// omitted from the projection. Commands are display text only.
    ///
    /// # Errors
    /// A size, shape, ordering, build, baseline or authority constraint is violated.
    pub fn validate(&self) -> P<()> {
        self.check_header()?;
        if let Some(tree) = &self.git_tree
            && (!matches!(tree.len(), 40 | 64)
                || !tree
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
        {
            return Err(malformed("/git_tree"));
        }
        if let Some(focus) = &self.focus {
            id(focus, "/focus")?;
        }
        by_id(&self.packages, 32, "/packages", |p| &p.id)?;
        for (i, package) in self.packages.iter().enumerate() {
            let at = format!("/packages/{i}");
            prose(&package.name, 256, &format!("{at}/name"))?;
            key(&package.manifest, &format!("{at}/manifest"))?;
            bound(
                package.roles.len(),
                6,
                "repo_brief/max_roles",
                &format!("{at}/roles"),
            )?;
            ordered(&package.roles, |a, b| a < b, &format!("{at}/roles"))?;
            ids(&package.depends_on, &format!("{at}/depends_on"))?;
        }
        by_id(&self.subsystems, 16, "/subsystems", |s| &s.id)?;
        for (i, group) in self.subsystems.iter().enumerate() {
            prose(&group.title, 160, &format!("/subsystems/{i}/title"))?;
            ids(&group.members, &format!("/subsystems/{i}/members"))?;
        }
        by_id(&self.modules, 26, "/modules", |m| &m.id)?;
        for (i, module) in self.modules.iter().enumerate() {
            key(&module.key, &format!("/modules/{i}/key"))?;
        }
        self.build.check()?;
        bound(
            self.protected_paths.len(),
            32,
            "repo_brief/max_protected_paths",
            "/protected_paths",
        )?;
        ordered(&self.protected_paths, |a, b| a < b, "/protected_paths")?;
        for (i, path) in self.protected_paths.iter().enumerate() {
            prose(&path.pattern, 256, &format!("/protected_paths/{i}/pattern"))?;
        }
        strings(
            &self.invariants,
            64,
            128,
            "repo_brief/max_invariants",
            "/invariants",
        )?;
        by_id(&self.checks, 32, "/checks", |s| &s.id)?;
        for (i, suite) in self.checks.iter().enumerate() {
            let at = format!("/checks/{i}");
            ids(&suite.owners, &format!("{at}/owners"))?;
            ids(&suite.features, &format!("{at}/features"))?;
            triples(&suite.triples, &format!("{at}/triples"))?;
            prose(&suite.command, 160, &format!("{at}/command"))?;
        }
        bound(self.missing.len(), 8, "repo_brief/max_missing", "/missing")?;
        ordered(&self.missing, |a, b| a < b, "/missing")?;
        let baseline = self.baseline_sha256.is_some();
        if self.missing.contains(&SourceKind::Baseline) == baseline {
            return Err(conflict("/missing"));
        }
        self.assurance.check(baseline)?;
        bound(self.omitted.len(), 14, "repo_brief/max_omitted", "/omitted")?;
        ordered(&self.omitted, |a, b| a.section < b.section, "/omitted")?;
        for (i, row) in self.omitted.iter().enumerate() {
            if row.count == 0 {
                return Err(malformed(format!("/omitted/{i}/count")));
            }
            if !baseline
                && matches!(
                    row.section,
                    Section::Opened | Section::Resolved | Section::NewlyStale
                )
            {
                return Err(conflict(format!("/omitted/{i}/section")));
            }
        }
        Ok(())
    }
}

impl BuildRules {
    fn check(&self) -> P<()> {
        if !self.locked || !self.offline {
            return Err(conflict("/build"));
        }
        if self.guard.is_some() != self.memory_mib.is_some()
            || self.guard.is_some() != self.seconds.is_some()
        {
            return Err(conflict("/build/guard"));
        }
        if let Some(guard) = &self.guard {
            id(guard, "/build/guard")?;
        }
        triples(&self.triples, "/build/triples")?;
        by_id(&self.feature_sets, 32, "/build/feature_sets", |s| &s.id)?;
        for (i, set) in self.feature_sets.iter().enumerate() {
            id(&set.package, &format!("/build/feature_sets/{i}/package"))?;
            strings(
                &set.features,
                32,
                256,
                "repo_brief/max_items",
                &format!("/build/feature_sets/{i}/features"),
            )?;
        }
        Ok(())
    }
}

impl AssuranceDelta {
    fn check(&self, baseline: bool) -> P<()> {
        by_id(&self.roots, 16, "/assurance/roots", |r| &r.id)?;
        for (i, claim) in self.roots.iter().enumerate() {
            prose(
                &claim.statement,
                160,
                &format!("/assurance/roots/{i}/statement"),
            )?;
            prose(&claim.status, 256, &format!("/assurance/roots/{i}/status"))?;
        }
        ids(&self.open, "/assurance/open")?;
        by_id(&self.gaps, 32, "/assurance/gaps", |g| &g.id)?;
        for (i, gap) in self.gaps.iter().enumerate() {
            let at = format!("/assurance/gaps/{i}");
            key(&gap.key, &format!("{at}/key"))?;
            if gap.line == 0 {
                return Err(malformed(format!("{at}/line")));
            }
            prose(&gap.summary, 160, &format!("{at}/summary"))?;
        }
        by_id(&self.notes, 32, "/assurance/notes", |n| &n.id)?;
        for (i, note) in self.notes.iter().enumerate() {
            id(&note.target_id, &format!("/assurance/notes/{i}/target_id"))?;
            if AnnotationStatus::classify(note.bound_sha256.as_ref(), note.current_sha256.as_ref())
                != note.status
            {
                return Err(conflict(format!("/assurance/notes/{i}/status")));
            }
        }
        for (at, rows) in [
            ("/assurance/opened", &self.opened),
            ("/assurance/resolved", &self.resolved),
            ("/assurance/newly_stale", &self.newly_stale),
        ] {
            ids(rows, at)?;
            if !baseline && !rows.is_empty() {
                return Err(conflict(at));
            }
        }
        Ok(())
    }
}
