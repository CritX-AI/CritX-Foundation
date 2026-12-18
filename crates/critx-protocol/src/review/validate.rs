//! Local shape and reference integrity. No policy, attribution or independence credit.
use super::{
    Action, Actor, ActorKind, Bytes, Code, Comment, CommentTarget, Disposition, Edit, Error,
    FORMAT, Key, Origin, Proposal, Remark, Replacement, Resolution, Review, Span, Suggestion,
    Target, Unit, Verdict,
};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn require(ok: bool, at: impl Into<String>) -> Result<(), Error> {
    if ok {
        Ok(())
    } else {
        Err(Error::new(Code::InvalidRelationship, None, at))
    }
}
fn index<'a, T>(
    rows: &'a [T],
    key: impl Fn(&T) -> &str,
    name: &str,
) -> Result<BTreeMap<&'a str, &'a T>, Error> {
    let mut out = BTreeMap::new();
    for (i, row) in rows.iter().enumerate() {
        let id = key(row);
        let at = format!("/{name}/{i}/id");
        require(
            critx_wire::validate_identifier(id, "id").is_ok() && out.insert(id, row).is_none(),
            at,
        )?;
    }
    Ok(out)
}
fn text(s: &str) -> bool {
    !s.trim().is_empty()
}
fn span_valid(s: &Span, b: &Bytes) -> bool {
    s.start <= s.end && s.end <= b.byte_len
}
pub(super) fn valid_target(t: &Target, b: &Bytes) -> bool {
    match t {
        Target::Span { span } => span_valid(span, b),
        Target::Element { id, span, .. } => text(id) && span_valid(span, b),
        Target::Quote {
            quote,
            section,
            occurrence,
        } => !quote.is_empty() && section.as_deref().is_none_or(text) && *occurrence != Some(0),
        Target::Section { heading } => text(heading),
    }
}
// Each node has at most one successor. Visit each link once, without recursion.
#[expect(
    clippy::indexing_slicing,
    reason = "J-INTERFACE: Callers check every successor against the same indexed rows before cycle detection."
)]
fn acyclic<'a>(
    edges: impl Iterator<Item = (&'a String, Option<&'a String>)>,
    name: &str,
    field: &str,
) -> Result<(), Error> {
    let links: BTreeMap<_, _> = edges
        .enumerate()
        .map(|(i, (id, next))| (id, (i, next)))
        .collect();
    let mut done = BTreeSet::new();
    for &start in links.keys() {
        let mut path = BTreeSet::new();
        let mut node = start;
        while !done.contains(node) {
            let (i, next) = links[node];
            require(path.insert(node), format!("/{name}/{i}/{field}"))?;
            let Some(next) = next else { break };
            node = next;
        }
        done.append(&mut path);
    }
    Ok(())
}
pub(super) fn proposal_matches(p: &Proposal, e: &Edit, r: &Replacement) -> bool {
    p.target.document == e.document
        && p.target.revision == e.before
        && p.target.target == r.target
        && match &p.suggestion {
            Suggestion::Replacement(t) | Suggestion::Insertion(t) => t == &r.replacement,
            Suggestion::Disposition(_) => false,
        }
}
type Index<'a, T> = BTreeMap<&'a str, &'a T>;
pub(super) fn validate(r: &Review) -> Result<(), Error> {
    if r.format != FORMAT {
        return Err(Error::new(Code::UnsupportedFormat, None, "/format"));
    }
    require(r.revision > 0, "/revision")?;
    for (value, at) in [(&r.id, "/id"), (&r.work_id, "/work_id")] {
        require(critx_wire::validate_identifier(value, at).is_ok(), at)?;
    }
    require(r.profile.format == "critx.profile/1", "/profile/format")?;
    require(
        r.scope
            .plan
            .as_ref()
            .is_none_or(|p| p.format == "critx.plan/1"),
        "/scope/plan/format",
    )?;
    let actors = index(&r.actors, |v| &v.id, "actors")?;
    let origins = index(&r.origins, |v| &v.id, "origins")?;
    let units = index(&r.units, |v| &v.id, "units")?;
    let remarks = index(&r.remarks, |v| &v.id, "remarks")?;
    let comments = index(&r.comments, |v| &v.id, "comments")?;
    let proposals = index(&r.proposals, |v| &v.id, "proposals")?;
    let dispositions = index(&r.dispositions, |v| &v.id, "dispositions")?;
    let edits = index(&r.edits, |v| &v.id, "edits")?;
    let mut evidence = BTreeSet::new();
    for (i, v) in r.evidence.iter().enumerate() {
        require(evidence.insert(v.key()), format!("/evidence/{i}"))?;
    }
    let mut criteria = BTreeSet::new();
    for (i, c) in r.scope.criteria.iter().enumerate() {
        require(
            text(c) && criteria.insert(c),
            format!("/scope/criteria/{i}"),
        )?;
    }
    let paths: BTreeSet<_> = r
        .subjects
        .iter()
        .chain(&r.baselines)
        .map(|s| &s.path)
        .collect();
    let mut selected = BTreeSet::new();
    for (i, k) in r.scope.subjects.iter().enumerate() {
        require(
            paths.contains(k) && selected.insert(k),
            format!("/scope/subjects/{i}"),
        )?;
    }
    let mut versions = BTreeMap::new();
    let mut bind = |path: &Key, b: &Bytes, at: &str| {
        let pair = (path, b);
        require(
            paths.contains(path)
                && versions
                    .get(&b.key)
                    .is_none_or(|(p, v)| p == pair.0 && v == pair.1),
            at,
        )?;
        versions
            .entry(b.key.clone())
            .or_insert_with(|| (path.clone(), b.clone()));
        Ok::<_, Error>(())
    };
    anchors(r, &criteria, &mut bind)?;
    participants(r, &actors, &units)?;
    findings(
        r,
        &actors,
        &origins,
        &units,
        &remarks,
        (&criteria, &evidence),
        &mut bind,
    )?;
    discussion(r, &actors, &origins, &remarks, &comments)?;
    actions(r, &actors, &remarks, &dispositions, &edits, &proposals)?;
    changes(r, &actors, &mut bind)
}

fn anchors(
    r: &Review,
    criteria: &BTreeSet<&String>,
    bind: &mut impl FnMut(&Key, &Bytes, &str) -> Result<(), Error>,
) -> Result<(), Error> {
    for (name, rows) in [("subjects", &r.subjects), ("baselines", &r.baselines)] {
        let mut seen = BTreeSet::new();
        for (i, s) in rows.iter().enumerate() {
            require(seen.insert(&s.path), format!("/{name}/{i}/path"))?;
            bind(&s.path, &s.original, &format!("/{name}/{i}/original"))?;
        }
    }
    for (a, at) in r
        .units
        .iter()
        .enumerate()
        .map(|(i, v)| (&v.anchor, format!("/units/{i}/anchor")))
        .chain(
            r.remarks
                .iter()
                .enumerate()
                .map(|(i, v)| (&v.anchor, format!("/remarks/{i}/anchor"))),
        )
        .chain(
            r.proposals
                .iter()
                .enumerate()
                .map(|(i, v)| (&v.target, format!("/proposals/{i}/target"))),
        )
        .chain(
            r.comments
                .iter()
                .enumerate()
                .filter_map(|(i, v)| match &v.target {
                    CommentTarget::Anchor(a) => Some((a, format!("/comments/{i}/target/anchor"))),
                    CommentTarget::Remark(_) => None,
                }),
        )
    {
        bind(&a.document, &a.revision, &at)?;
        require(valid_target(&a.target, &a.revision), format!("{at}/target"))?;
    }
    for (i, u) in r.units.iter().enumerate() {
        require(
            u.subject == u.anchor.document
                && u.criterion.as_ref().is_none_or(|c| criteria.contains(c)),
            format!("/units/{i}"),
        )?;
    }
    Ok(())
}

fn participants(
    r: &Review,
    actors: &Index<'_, Actor>,
    units: &Index<'_, Unit>,
) -> Result<(), Error> {
    let mut waived = BTreeSet::new();
    for (i, w) in r.waivers.iter().enumerate() {
        require(
            actors
                .get(w.actor.as_str())
                .is_some_and(|a| a.kind == ActorKind::Person),
            format!("/waivers/{i}/actor"),
        )?;
        require(
            units.contains_key(w.unit.as_str()) && waived.insert(w.unit.as_str()),
            format!("/waivers/{i}/unit"),
        )?;
        require(text(&w.reason), format!("/waivers/{i}/reason"))?;
    }
    for (i, a) in r.actors.iter().enumerate() {
        require(text(&a.user), format!("/actors/{i}/user"))?;
    }
    let mut runs = BTreeSet::new();
    for (i, o) in r.origins.iter().enumerate() {
        let actor = actors.get(o.actor.as_str());
        require(
            actor.is_some_and(|a| o.agent.is_none() || a.kind == ActorKind::Agent),
            format!("/origins/{i}/actor"),
        )?;
        require(
            o.source.format == critx_wire::INVENTORY_FORMAT,
            format!("/origins/{i}/source/format"),
        )?;
        require(
            text(&o.run_id) && runs.insert((&o.actor, &o.run_id)),
            format!("/origins/{i}/run_id"),
        )?;
        require(
            o.session.is_none() || actor.is_some_and(|a| a.kind == ActorKind::Person),
            format!("/origins/{i}/session"),
        )?;
        if let Some(a) = &o.agent {
            require(
                [&a.harness, &a.model, &a.effort]
                    .into_iter()
                    .all(|s| text(s)),
                format!("/origins/{i}/agent"),
            )?;
            require(
                a.run.as_ref().is_none_or(|r| r.format == "critx.run/1"),
                format!("/origins/{i}/agent/run/format"),
            )?;
            require(
                a.route_receipt
                    .as_ref()
                    .is_none_or(|r| r.format == "critx.delegation-run/1"),
                format!("/origins/{i}/agent/route_receipt/format"),
            )?;
        }
    }
    Ok(())
}

fn findings(
    r: &Review,
    actors: &Index<'_, Actor>,
    origins: &Index<'_, Origin>,
    units: &Index<'_, Unit>,
    remarks: &Index<'_, Remark>,
    scope: (&BTreeSet<&String>, &BTreeSet<&Key>),
    bind: &mut impl FnMut(&Key, &Bytes, &str) -> Result<(), Error>,
) -> Result<(), Error> {
    let (criteria, evidence) = scope;
    for (i, v) in r.observations.iter().enumerate() {
        let at = format!("/observations/{i}");
        let u = units
            .get(v.unit.as_str())
            .ok_or_else(|| Error::new(Code::InvalidRelationship, None, format!("{at}/unit")))?;
        bind(&u.subject, &v.revision, &at)?;
        require(
            actors.contains_key(v.actor.as_str())
                && text(&v.view)
                && v.selection
                    .as_ref()
                    .is_none_or(|s| span_valid(s, &v.revision)),
            at,
        )?;
    }
    for (i, v) in r.remarks.iter().enumerate() {
        require(
            origins.get(v.origin.as_str()).is_some_and(|origin| {
                v.cites.as_ref().is_none_or(|ids| {
                    v.kind == "review finding"
                        && v.unit.is_some()
                        && !ids.is_empty()
                        && origin.agent.is_none()
                        && ids.iter().collect::<BTreeSet<_>>().len() == ids.len()
                        && ids.iter().all(|id| {
                            remarks.get(id.as_str()).is_some_and(|other| {
                                other.cites.is_none() && other.anchor.document == v.anchor.document
                            })
                        })
                })
            }) && text(&v.kind)
                && text(&v.text)
                && v.unmatched_reason.as_deref().is_none_or(text)
                && v.unit.as_ref().is_none_or(|id| {
                    units
                        .get(id.as_str())
                        .is_some_and(|u| u.subject == v.anchor.document)
                })
                && v.criterion.as_ref().is_none_or(|c| criteria.contains(c))
                && v.evidence.iter().all(|e| evidence.contains(e)),
            format!("/remarks/{i}"),
        )?;
    }
    for (i, j) in r.judgements.iter().enumerate() {
        let at = format!("/judgements/{i}");
        let u = units
            .get(j.unit.as_str())
            .ok_or_else(|| Error::new(Code::InvalidRelationship, None, format!("{at}/unit")))?;
        bind(&u.subject, &j.revision, &at)?;
        require(
            origins.contains_key(j.origin.as_str()),
            format!("{at}/origin"),
        )?;
        let mut ids = BTreeSet::new();
        require(
            (j.verdict == Verdict::Clean) == j.remarks.is_empty()
                && j.remarks.iter().all(|id| {
                    ids.insert(id)
                        && remarks.get(id.as_str()).is_some_and(|v| {
                            v.origin == j.origin
                                && v.anchor.revision == j.revision
                                && v.anchor.document == u.subject
                                && v.unit.as_ref().is_none_or(|id| id == &j.unit)
                        })
                }),
            format!("{at}/remarks"),
        )?;
    }
    Ok(())
}

fn discussion(
    r: &Review,
    actors: &Index<'_, Actor>,
    origins: &Index<'_, Origin>,
    remarks: &Index<'_, Remark>,
    comments: &Index<'_, Comment>,
) -> Result<(), Error> {
    for (i, c) in r.comments.iter().enumerate() {
        require(
            actors.contains_key(c.actor.as_str())
                && text(&c.text)
                && c.parent
                    .as_ref()
                    .is_none_or(|p| comments.contains_key(p.as_str())),
            format!("/comments/{i}"),
        )?;
        if let CommentTarget::Remark(id) = &c.target {
            require(
                remarks.contains_key(id.as_str()),
                format!("/comments/{i}/target"),
            )?;
        }
    }
    acyclic(
        r.comments.iter().map(|c| (&c.id, c.parent.as_ref())),
        "comments",
        "parent",
    )?;
    for (i, p) in r.proposals.iter().enumerate() {
        require(
            origins.contains_key(p.origin.as_str()),
            format!("/proposals/{i}/origin"),
        )?;
    }
    Ok(())
}

fn actions(
    r: &Review,
    actors: &Index<'_, Actor>,
    remarks: &Index<'_, Remark>,
    dispositions: &Index<'_, Disposition>,
    edits: &Index<'_, Edit>,
    proposals: &Index<'_, Proposal>,
) -> Result<(), Error> {
    let mut disposed = BTreeSet::new();
    for (i, d) in r.dispositions.iter().enumerate() {
        require(
            actors.contains_key(d.actor.as_str())
                && remarks.contains_key(d.remark.as_str())
                && disposed.insert(&d.remark),
            format!("/dispositions/{i}"),
        )?;
        require(
            match &d.action {
                Action::Accept => true,
                Action::Reject { reason } => text(reason),
                Action::Defer { reason, to } => text(reason) && text(to),
                Action::Resolve { reason, support } => {
                    text(reason)
                        && match support {
                            Resolution::Edit(id) => {
                                remarks[d.remark.as_str()].cites.is_none()
                                    && edits.contains_key(id.as_str())
                            }
                            Resolution::Disposition(id) => {
                                dispositions.get(id.as_str()).is_some_and(|t| {
                                    !matches!(t.action, Action::Accept | Action::Defer { .. })
                                        && remarks[d.remark.as_str()]
                                            .cites
                                            .as_ref()
                                            .is_none_or(|ids| ids.contains(&t.remark))
                                })
                            }
                        }
                }
                Action::Apply { proposal, edit } => proposals
                    .get(proposal.as_str())
                    .zip(edits.get(edit.as_str()))
                    .is_some_and(|(p, e)| e.replacements.iter().any(|r| proposal_matches(p, e, r))),
            },
            format!("/dispositions/{i}/action"),
        )?;
    }
    acyclic(
        r.dispositions.iter().map(|d| {
            (
                &d.id,
                match &d.action {
                    Action::Resolve {
                        support: Resolution::Disposition(id),
                        ..
                    } => Some(id),
                    _ => None,
                },
            )
        }),
        "dispositions",
        "action/resolve/support",
    )?;
    Ok(())
}

fn changes(
    r: &Review,
    actors: &Index<'_, Actor>,
    bind: &mut impl FnMut(&Key, &Bytes, &str) -> Result<(), Error>,
) -> Result<(), Error> {
    for (i, e) in r.edits.iter().enumerate() {
        let at = format!("/edits/{i}");
        require(
            actors.contains_key(e.actor.as_str())
                && e.before.key != e.after.key
                && !e.replacements.is_empty(),
            &at,
        )?;
        bind(&e.document, &e.before, &at)?;
        bind(&e.document, &e.after, &at)?;
        let mut known = Vec::new();
        for (k, p) in e.replacements.iter().enumerate() {
            require(
                valid_target(&p.target, &e.before),
                format!("{at}/replacements/{k}/target"),
            )?;
            if let Target::Span { span } | Target::Element { span, .. } = &p.target {
                known.push((span.start, span.end, k));
            }
        }
        known.sort_unstable();
        for [first, second] in known.array_windows() {
            require(
                second.0 >= first.1 && second.0 != first.0,
                format!("{at}/replacements/{}/target", second.2),
            )?;
        }
    }
    Ok(())
}
