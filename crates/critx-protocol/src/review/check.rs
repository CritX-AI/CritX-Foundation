//! Current judgements and edit witnesses over independently selected originals.
//! Implements: FND-04.
use super::{
    Action, Anchor, ArtifactSet, Bytes, Code, CommentTarget, Disposition, Edit, Error, Evidence,
    Judgement, Key, Limits, Location, Remark, Replacement, Requirements, Resolution, Review,
    Sha256Hex, Suggestion, Target, Unit, Waiver,
    locate::{SubjectIndex, charge},
    review_judgement, validate,
    validate::{proposal_matches, require, validate},
};
use critx_wire::{read_bound_inventory_with_budget, sha256_hex};
use std::collections::{BTreeMap, BTreeSet};
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Unjudged {
    MissingUnit,
    Stale,
    NeverJudged,
    Waived,
}
#[derive(Debug, Default)]
pub struct Coverage<'r> {
    pub current: BTreeMap<(&'r str, &'r str), &'r Judgement>,
    /// Current waiver bindings, including on units with a current judgement.
    pub waived: BTreeMap<&'r str, &'r Waiver>,
    pub unjudged: BTreeMap<String, Unjudged>,
    pub orphaned_remarks: BTreeMap<&'r str, Location>,
    pub checked_edits: BTreeSet<&'r str>,
    pub unsupported_edits: BTreeSet<&'r str>,
    pub checked_applies: BTreeSet<&'r str>,
    review: Option<&'r Review>,
    projected_member: Option<usize>,
    // Only an edit on the remark's before span and the current delivery can resolve it.
    resolution_witness: BTreeSet<&'r str>,
}
/// Aggregate bytes scanned, hashed or reserved for location work; callers may lower it.
pub const LOCATION_BUDGET: usize = 512 * 1024 * 1024;
fn identity(a: &Bytes, b: &Bytes) -> bool {
    a.sha256 == b.sha256 && a.byte_len == b.byte_len
}
/// # Errors
/// Refuses invalid records, unbound originals, inconsistent origins, or exhausted budgets.
pub fn check<'r>(
    r: &'r Review,
    set: &ArtifactSet<'_>,
    req: &Requirements,
) -> Result<Coverage<'r>, Error> {
    check_with_budget(r, set, req, LOCATION_BUDGET)
}
/// Check an unprojected publication. Each judgment must name a source inventory member directly.
///
/// # Errors
/// In addition to [`check`] refusals, rejects projected revision aliases.
pub fn check_published<'r>(
    review: &'r Review,
    set: &ArtifactSet<'_>,
    req: &Requirements,
) -> Result<Coverage<'r>, Error> {
    let limits = Limits::default();
    let mut left = LOCATION_BUDGET;
    let mut nodes = limits.json.max_nodes;
    check_published_remaining(review, set, req, &limits, &mut left, &mut nodes)
}
pub(super) fn check_published_remaining<'r>(
    r: &'r Review,
    set: &ArtifactSet<'_>,
    req: &Requirements,
    limits: &Limits,
    left: &mut usize,
    nodes: &mut usize,
) -> Result<Coverage<'r>, Error> {
    let coverage = check_remaining(r, set, req, limits, left, nodes)?;
    if let Some(i) = coverage.projected_member {
        return Err(Error::new(
            Code::InvalidRelationship,
            None,
            format!("/judgements/{i}/revision"),
        ));
    }
    Ok(coverage)
}
/// # Errors
/// Returns the same refusals as [`check`] with a caller-supplied ceiling on location work.
pub fn check_with_budget<'r>(
    r: &'r Review,
    set: &ArtifactSet<'_>,
    req: &Requirements,
    budget: usize,
) -> Result<Coverage<'r>, Error> {
    let limits = Limits::default();
    let mut nodes = limits.json.max_nodes;
    check_remaining(
        r,
        set,
        req,
        &limits,
        &mut budget.min(LOCATION_BUDGET),
        &mut nodes,
    )
}
fn check_remaining<'r>(
    r: &'r Review,
    set: &ArtifactSet<'_>,
    req: &Requirements,
    limits: &Limits,
    left: &mut usize,
    nodes: &mut usize,
) -> Result<Coverage<'r>, Error> {
    validate(r)?;
    let mut c = Coverage {
        review: Some(r),
        ..Default::default()
    };

    let bodies = bind_subjects(r, set, left)?;
    let sources = bind_origins(r, set, limits, left, nodes)?;
    check_judgements(r, req, &bodies, &sources, &mut c, left)?;
    let locations = locate_remarks(r, &bodies, &mut c, left)?;
    let spans = check_edits(r, &bodies, &mut c, left)?;
    check_dispositions(r, &bodies, &locations, &spans, &mut c, left)?;
    Ok(c)
}

type Bodies<'r, 'a> = BTreeMap<&'r Key, Option<SubjectIndex<'a>>>;
type Locations<'r> = BTreeMap<&'r str, (&'r Anchor, std::ops::Range<usize>)>;
type Spans<'r> = BTreeMap<&'r str, (&'r Edit, Vec<(std::ops::Range<usize>, &'r Replacement)>)>;
type Source<'r> = (&'r Key, &'r Sha256Hex, u64);
struct Sources<'r> {
    prefix: String,
    origins: BTreeMap<&'r str, Source<'r>>,
    inventories: BTreeMap<Source<'r>, BTreeMap<Key, Bytes>>,
    aliases: BTreeMap<&'r Key, BTreeMap<String, (Sha256Hex, u64)>>,
}

fn charge_binding(
    set: &ArtifactSet<'_>,
    left: &mut usize,
    key: &Key,
    len: u64,
) -> Result<(), Error> {
    if let Ok(bytes) = set.get(key)
        && bytes.len() as u64 == len
    {
        charge(left, bytes.len())?;
    }
    Ok(())
}
fn bind_subjects<'r, 'a>(
    r: &'r Review,
    set: &ArtifactSet<'a>,
    left: &mut usize,
) -> Result<Bodies<'r, 'a>, Error> {
    let endpoints: BTreeSet<_> = r
        .edits
        .iter()
        .flat_map(|e| [&e.before.key, &e.after.key])
        .collect();
    let mut bodies = BTreeMap::new();
    let mut bind = |b: &'r Bytes| -> Result<(), Error> {
        if bodies.contains_key(&b.key) {
            return Ok(());
        }
        charge_binding(set, left, &b.key, b.byte_len)?;
        let body = match set.bind_bytes(b) {
            Ok(v) => Some(SubjectIndex::new(v)),
            Err(e) => {
                let e = Error::from(e);
                if !endpoints.contains(&b.key)
                    || !matches!(e.code, Code::BindingMismatch | Code::MissingArtifact)
                {
                    return Err(e);
                }
                None
            }
        };
        bodies.insert(&b.key, body);
        Ok(())
    };
    for s in r.subjects.iter().chain(&r.baselines) {
        bind(&s.original)?;
    }
    for b in r
        .units
        .iter()
        .map(|u| &u.anchor.revision)
        .chain(r.remarks.iter().map(|v| &v.anchor.revision))
        .chain(r.comments.iter().filter_map(|v| match &v.target {
            CommentTarget::Anchor(a) => Some(&a.revision),
            CommentTarget::Remark(_) => None,
        }))
        .chain(r.proposals.iter().map(|v| &v.target.revision))
        .chain(r.edits.iter().flat_map(|v| [&v.before, &v.after]))
        .chain(r.judgements.iter().map(|v| &v.revision))
        .chain(r.observations.iter().map(|v| &v.revision))
    {
        bind(b)?;
    }
    for v in &r.evidence {
        match v {
            Evidence::Record(r) => {
                charge_binding(set, left, &r.key, r.byte_len)?;
                set.bind(r)?;
            }
            Evidence::Raw(b) => {
                charge_binding(set, left, &b.key, b.byte_len)?;
                set.bind_bytes(b)?;
            }
        }
    }
    Ok(bodies)
}
fn bind_origins<'r>(
    r: &'r Review,
    set: &ArtifactSet<'_>,
    limits: &Limits,
    left: &mut usize,
    nodes: &mut usize,
) -> Result<Sources<'r>, Error> {
    let mut inventories = BTreeMap::new();
    let mut origins = BTreeMap::new();
    let prefix = format!(".critx/work/{}/review-context/", r.work_id);
    let projected: BTreeSet<_> = r
        .judgements
        .iter()
        .filter(|j| j.revision.key.as_str().starts_with(&prefix))
        .map(|j| &j.origin)
        .collect();
    let projected_sources: BTreeSet<_> = r
        .origins
        .iter()
        .filter(|o| projected.contains(&o.id))
        .map(|o| &o.source.key)
        .collect();
    let mut aliases = BTreeMap::new();
    for o in &r.origins {
        let k = (&o.source.key, &o.source.sha256, o.source.byte_len);
        if let std::collections::btree_map::Entry::Vacant(entry) = inventories.entry(k) {
            charge_binding(set, left, &o.source.key, o.source.byte_len)?;
            let rows = read_bound_inventory_with_budget(&o.source, set, limits, nodes)?;
            // The origin inventory is immutable. A renamed revision still has
            // to name this exact entry, not just match some member's digest.
            if projected_sources.contains(&o.source.key) {
                let mut members = BTreeMap::new();
                for b in &rows {
                    charge(left, b.key.as_str().len())?;
                    members.insert(
                        sha256_hex(b.key.as_str().as_bytes()).to_string(),
                        (b.sha256.clone(), b.byte_len),
                    );
                }
                aliases.insert(&o.source.key, members);
            }
            entry.insert(
                rows.into_iter()
                    .map(|b| (b.key.clone(), b))
                    .collect::<BTreeMap<_, _>>(),
            );
        }
        origins.insert(o.id.as_str(), k);
    }
    Ok(Sources {
        prefix,
        origins,
        inventories,
        aliases,
    })
}
#[expect(
    clippy::indexing_slicing,
    reason = "J-INTERFACE: Local validation checks every judgement and waiver against the saved units."
)]
fn check_judgements<'r>(
    r: &'r Review,
    req: &Requirements,
    bodies: &Bodies<'_, '_>,
    sources: &Sources<'_>,
    c: &mut Coverage<'r>,
    left: &mut usize,
) -> Result<(), Error> {
    let Sources {
        prefix,
        origins,
        inventories,
        aliases,
    } = sources;
    let saved: BTreeMap<_, _> = r.units.iter().map(|u| (u.id.as_str(), u)).collect();
    let mut matched = BTreeSet::new();
    let mut seen = BTreeSet::new();
    for (i, requirement) in req.units.iter().enumerate() {
        let u = &requirement.unit;
        require(
            seen.insert(&u.id)
                && u.subject == u.anchor.document
                && validate::valid_target(&u.anchor.target, &u.anchor.revision),
            format!("/requirements/units/{i}"),
        )?;
        let s = saved.get(u.id.as_str());
        let mut reason = if s.is_some() {
            Unjudged::Stale
        } else {
            Unjudged::MissingUnit
        };
        if let Some(s) = s
            && let Some(b) = &bodies[&s.anchor.revision.key]
            && unit_matches(s, u, b, left)?
        {
            matched.insert(s.id.as_str());
            reason = Unjudged::NeverJudged;
        }
        if requirement.judge {
            c.unjudged.insert(u.id.clone(), reason);
        }
    }
    for (i, j) in r.judgements.iter().enumerate() {
        let u = saved[j.unit.as_str()];
        let missing = || {
            Error::new(
                Code::InvalidRelationship,
                None,
                format!("/judgements/{i}/origin"),
            )
        };
        let source = origins.get(j.origin.as_str()).ok_or_else(missing)?;
        let inventory = inventories.get(source).ok_or_else(missing)?;
        let original = contains_revision(inventory, &u.subject, &j.revision);
        if !original {
            c.projected_member.get_or_insert(i);
        }
        require(
            original
                || j.revision
                    .key
                    .as_str()
                    .strip_prefix(prefix.as_str())
                    .and_then(|k| k.split_once('/'))
                    .is_some_and(|(path, digest)| {
                        digest == j.revision.sha256.as_str()
                            && aliases.get(source.0).and_then(|m| m.get(path)).is_some_and(
                                |(sha, len)| {
                                    sha == &j.revision.sha256 && *len == j.revision.byte_len
                                },
                            )
                    }),
            format!("/judgements/{i}/revision"),
        )?;
        if review_judgement::record(
            &mut c.current,
            (&j.unit, &j.origin),
            j,
            matched.contains(j.unit.as_str()),
            u.anchor.revision == j.revision,
            u.item_sha256 == j.item_sha256,
        ) {
            c.unjudged.remove(&j.unit);
        } else if let Some(reason) = c.unjudged.get_mut(&j.unit) {
            *reason = Unjudged::Stale;
        }
    }
    for w in &r.waivers {
        let u = saved[w.unit.as_str()];
        let current = matched.contains(w.unit.as_str())
            && w.revision == u.anchor.revision
            && w.item_sha256 == u.item_sha256;
        if current {
            c.waived.insert(&w.unit, w);
        }
        if let Some(reason) = c.unjudged.get_mut(&w.unit) {
            *reason = if current {
                Unjudged::Waived
            } else {
                Unjudged::Stale
            };
        }
    }
    Ok(())
}
fn locate_remarks<'r>(
    r: &'r Review,
    bodies: &Bodies<'_, '_>,
    c: &mut Coverage<'r>,
    left: &mut usize,
) -> Result<Locations<'r>, Error> {
    let mut locations = BTreeMap::new();
    for r in &r.remarks {
        let loc = if let Some(reason) = &r.unmatched_reason {
            Location::Imported(reason.clone())
        } else if let Some(b) = &bodies[&r.anchor.revision.key] {
            b.locate(&r.anchor.target, true, left)?
        } else {
            Location::Missing("unbound original")
        };
        if let Location::Exact(range) = loc {
            locations.insert(r.id.as_str(), (&r.anchor, range));
        } else {
            c.orphaned_remarks.insert(&r.id, loc);
        }
    }
    Ok(locations)
}
#[expect(
    clippy::indexing_slicing,
    reason = "J-INTERFACE: Located spans are within the original and the previous index is read only after the first edit."
)]
fn check_edits<'r>(
    r: &'r Review,
    bodies: &Bodies<'_, '_>,
    c: &mut Coverage<'r>,
    left: &mut usize,
) -> Result<Spans<'r>, Error> {
    let mut spans = BTreeMap::new();
    for e in &r.edits {
        let mut ranges = Vec::new();
        if let (Some(before), Some(after)) = (&bodies[&e.before.key], &bodies[&e.after.key])
            && e.before.sha256 != e.after.sha256
        {
            for p in &e.replacements {
                if let Location::Exact(range) = before.locate(&p.target, true, left)? {
                    ranges.push((range, p));
                } else {
                    break;
                }
            }
            ranges.sort_by_key(|(r, _)| (r.start, r.end));
            let mut end = 0;
            let mut rest = Some(after.bytes);
            charge(left, before.bytes.len().saturating_add(after.bytes.len()))?;
            for (i, (r, p)) in ranges.iter().enumerate() {
                if r.start < end || i > 0 && ranges[i - 1].0.start == r.start {
                    rest = None;
                    break;
                }
                rest = rest
                    .and_then(|s| s.strip_prefix(&before.bytes[end..r.start]))
                    .and_then(|s| s.strip_prefix(p.replacement.as_bytes()));
                end = r.end;
            }
            if ranges.len() == e.replacements.len() && rest == Some(&before.bytes[end..]) {
                c.checked_edits.insert(e.id.as_str());
                spans.insert(e.id.as_str(), (e, ranges));
                continue;
            }
        }
        c.unsupported_edits.insert(e.id.as_str());
    }
    Ok(spans)
}
#[expect(
    clippy::indexing_slicing,
    reason = "J-INTERFACE: The edit witness supplies a located range within the same bound original."
)]
fn check_dispositions<'r>(
    r: &'r Review,
    bodies: &Bodies<'_, '_>,
    locations: &Locations<'_>,
    spans: &Spans<'_>,
    c: &mut Coverage<'r>,
    left: &mut usize,
) -> Result<(), Error> {
    let proposals: BTreeMap<_, _> = r.proposals.iter().map(|p| (p.id.as_str(), p)).collect();
    let current: BTreeMap<_, _> = r.subjects.iter().map(|s| (&s.path, &s.original)).collect();
    // An apply batch cannot smuggle an unrelated change into the witnessed edit.
    let mut batch_witnesses = BTreeMap::<&str, (BTreeSet<usize>, Vec<&str>)>::new();
    for d in &r.dispositions {
        let witness = |id: &str| {
            let (e, ranges) = spans.get(id)?;
            let (a, r) = locations.get(d.remark.as_str())?;
            (current.get(&e.document) == Some(&&e.after)
                && a.document == e.document
                && a.revision == e.before
                && ranges.iter().any(|(x, _)| {
                    (x.start < r.end && r.start < x.end)
                        || (x.is_empty() && (r.start..=r.end).contains(&x.start))
                }))
            .then_some((*e, ranges))
        };
        match &d.action {
            Action::Apply { proposal, edit } => {
                let p = proposals[proposal.as_str()];
                if let Some((e, ranges)) = witness(edit)
                    && let Some((_, found)) = locations.get(d.remark.as_str())
                    && let Some((range, _)) = ranges.iter().find(|(span, change)| {
                        proposal_matches(p, e, change)
                            && ((found.start < span.end && span.start < found.end)
                                || (span.is_empty()
                                    && (found.start..=found.end).contains(&span.start)))
                    })
                {
                    let Some(b) = bodies[&e.before.key].as_ref() else {
                        continue;
                    };
                    charge(left, range.len())?;
                    if (!matches!(p.suggestion, Suggestion::Insertion(_)) || range.is_empty())
                        && sha256_hex(&b.bytes[range.clone()]) == p.expected_sha256
                    {
                        let (covered, ids) = batch_witnesses.entry(edit).or_default();
                        covered.insert(range.start);
                        ids.push(&d.id);
                    }
                }
            }
            Action::Resolve {
                support: Resolution::Edit(id),
                ..
            } if witness(id).is_some() => {
                c.resolution_witness.insert(d.id.as_str());
            }
            _ => (),
        }
    }
    for (edit, (covered, ids)) in batch_witnesses {
        if covered.len() == spans[edit].1.len() {
            c.checked_applies.extend(ids);
        }
    }
    Ok(())
}
/// Same-issue policy is caller-owned; closure, link traversal and checked witnesses are not.
pub fn closed_remarks<'r>(
    c: &Coverage<'r>,
    same_issue: impl Fn(&Remark, &Remark) -> bool,
) -> BTreeSet<&'r str> {
    closed_remarks_where(c, same_issue, |_| true)
}

/// Filter decisions before propagating closure. Each remark has at most one
/// disposition and enters the closed set once, even with shared support.
#[expect(
    clippy::indexing_slicing,
    reason = "J-INTERFACE: The private review comes from a validated coverage result with resolved remark IDs."
)]
pub(super) fn closed_remarks_where<'r>(
    c: &Coverage<'r>,
    same_issue: impl Fn(&Remark, &Remark) -> bool,
    admit: impl Fn(&Disposition) -> bool,
) -> BTreeSet<&'r str> {
    let Some(r) = c.review else {
        return BTreeSet::new();
    };
    let mut closed = BTreeSet::new();
    let mut next: BTreeMap<&str, Vec<&Disposition>> = BTreeMap::new();
    let mut work = Vec::new();
    let remarks: BTreeMap<_, _> = r.remarks.iter().map(|v| (v.id.as_str(), v)).collect();
    let decisions: BTreeMap<_, _> = r
        .dispositions
        .iter()
        .map(|d| (d.remark.as_str(), d))
        .collect();
    let mut needed = BTreeMap::new();
    for d in &r.dispositions {
        if !admit(d) {
            continue;
        }
        match &d.action {
            Action::Reject { .. } => work.push(d),
            Action::Apply { .. } if c.checked_applies.contains(d.id.as_str()) => work.push(d),
            Action::Resolve {
                support: Resolution::Edit(_),
                ..
            } if c.resolution_witness.contains(d.id.as_str()) => work.push(d),
            Action::Resolve {
                support: Resolution::Disposition(id),
                ..
            } if let Some(cited) = &remarks[d.remark.as_str()].cites => {
                // Resolving an endorsement needs every cited decision to close;
                // an unrelated decision (even a closed one) is not support.
                if cited
                    .iter()
                    .any(|r| decisions.get(r.as_str()).is_some_and(|s| &s.id == id))
                {
                    needed.insert(d.id.as_str(), cited.len());
                    for r in cited {
                        if let Some(s) = decisions.get(r.as_str()) {
                            next.entry(&s.id).or_default().push(d);
                        }
                    }
                }
            }
            Action::Resolve {
                support: Resolution::Disposition(id),
                ..
            } => next.entry(id).or_default().push(d),
            _ => (),
        }
    }
    while let Some(d) = work.pop() {
        if !closed.insert(d.remark.as_str()) {
            continue;
        }
        for s in next.remove(d.id.as_str()).unwrap_or_default() {
            if let Some(n) = needed.get_mut(s.id.as_str()) {
                *n -= 1;
                if *n == 0 {
                    work.push(s);
                }
                continue;
            }
            if remarks
                .get(s.remark.as_str())
                .zip(remarks.get(d.remark.as_str()))
                .is_some_and(|(a, b)| same_issue(a, b))
            {
                work.push(s);
            }
        }
    }
    closed
}

pub(super) fn contains_revision(
    inventory: &BTreeMap<Key, Bytes>,
    subject: &Key,
    revision: &Bytes,
) -> bool {
    [subject, &revision.key]
        .iter()
        .any(|key| inventory.get(*key).is_some_and(|b| identity(b, revision)))
}

pub(super) fn unit_matches(
    saved: &Unit,
    expected: &Unit,
    body: &SubjectIndex<'_>,
    left: &mut usize,
) -> Result<bool, Error> {
    if saved.subject == expected.subject
        && identity(&saved.anchor.revision, &expected.anchor.revision)
        && saved.item_sha256 == expected.item_sha256
        && saved.criterion == expected.criterion
        && (!matches!(expected.anchor.target, Target::Element { .. })
            || saved.anchor.target == expected.anchor.target)
        && let Location::Exact(range) = body.locate(&expected.anchor.target, true, left)?
        && (saved.anchor.target == expected.anchor.target
            || body.locate(&saved.anchor.target, true, left)? == Location::Exact(range.clone()))
    {
        charge(left, range.len())?;
        return Ok(body
            .bytes
            .get(range)
            .is_some_and(|bytes| sha256_hex(bytes) == expected.item_sha256));
    }
    Ok(false)
}
