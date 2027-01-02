//! Review-set reduction for a bound packet. No reader is selected by payload bytes.
//! Implements: FND-04.
use super::entries;
use crate::review::{
    Action, Actor, ActorKind, Anchor, ArtifactSet, Code, Coverage, Error, Judgement, Limits,
    RecordRef, Requirement, Requirements, Resolution, Review, Target, Verdict, Waiver, WaiverClass,
    check::{check_published_remaining, closed_remarks_where},
    decode_remaining, reduction as kernel,
};
use critx_wire::{
    kernel::{
        incremental::Change,
        partition::{SupportTouch, admit_grouped_units},
        relation::{Direction, influence_of},
    },
    packet::{
        self, AssurancePlan as Plan, ClosureFact, Conclusion, ContentFact, Kind, Level, MAX_ITEMS,
        PrincipalClass, Readers, RelationName, ReviewBasis, TrustPins,
    },
};
use std::collections::{BTreeMap, BTreeSet};

/// The current judgement that covers an item. For group coverage, the unit
/// and revision identify the directly reviewed representative.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoveringReview {
    pub review: RecordRef,
    pub user: String,
    pub unit: String,
    pub revision: crate::review::Bytes,
}
impl CoveringReview {
    fn order(&self) -> (&crate::review::Key, &crate::review::Sha256Hex, &str, &str) {
        (
            &self.review.key,
            &self.review.sha256,
            &self.unit,
            &self.user,
        )
    }

    fn record(rows: &mut Covered, item: &str, binding: &RecordRef, j: &Judgement, actor: &Actor) {
        let order = (
            &binding.key,
            &binding.sha256,
            j.unit.as_str(),
            actor.user.as_str(),
        );
        if rows.get(item).is_none_or(|old| order < old.order()) {
            rows.insert(
                item.into(),
                Self {
                    review: binding.clone(),
                    user: actor.user.clone(),
                    unit: j.unit.clone(),
                    revision: j.revision.clone(),
                },
            );
        }
    }
}
/// The exact selected review and the statement used to leave this item out.
#[derive(Debug)]
pub struct WaiverSource {
    pub review: RecordRef,
    pub user: String,
    pub statement: Statement,
}
#[derive(Debug)]
pub enum Statement {
    Waiver(Waiver),
    Carried(Judgement),
}
#[derive(Debug, Default)]
pub struct ReviewInputs<'a> {
    pub readers: Readers<'a>,
    pub pins: Option<&'a TrustPins>,
    /// May lower the aggregate allowance for all selected reviews.
    pub review_budget: Option<usize>,
    /// Explicitly selected review occurrences. No other member is decoded as a review.
    pub reviews: &'a [&'a str],
}
#[derive(Debug)]
pub struct PacketReview {
    pub head: RecordRef,
    pub base: Option<RecordRef>,
    /// Nonpassing byte, element, reader, closure or relation fact sites (including unchanged failures).
    pub limiting: BTreeSet<String>,
    pub classification: BTreeMap<String, Change>,
    pub decisions: BTreeMap<String, kernel::Decision>,
    pub waived: BTreeMap<String, WaiverSource>,
    pub pending: BTreeMap<String, kernel::Basis>,
    pub queue: Vec<String>,
    pub complete: bool,
    pub advisory: BTreeSet<String>,
}
/// Exact full result remains available by reference; unchanged passing rows are omitted.
#[derive(Debug)]
pub struct ReviewDelta<'a> {
    pub head: &'a PacketReview,
    pub decisions: BTreeMap<&'a str, kernel::Decision>,
    pub omitted_waived: usize,
}
#[must_use]
pub fn delta<'a>(base: &PacketReview, head: &'a PacketReview) -> ReviewDelta<'a> {
    let decisions: BTreeMap<_, _> = head
        .decisions
        .iter()
        .filter(|(id, d)| {
            kernel::is_review(**d)
                || base.decisions.get(*id) != Some(*d)
                || head.classification.get(*id) != Some(&Change::Unchanged)
        })
        .map(|(id, d)| (id.as_str(), *d))
        .collect();
    ReviewDelta {
        omitted_waived: head.decisions.len() - decisions.len(),
        head,
        decisions,
    }
}
/// What the review kernel asks about the plan.
struct PlanView<'a> {
    plan: &'a Plan,
}

const UNCLASSIFIED: u32 = u32::MAX;

fn basis_of(kind: u8) -> Option<ReviewBasis> {
    match kind {
        kernel::CARRIED => Some(ReviewBasis::Carried),
        kernel::VERIFIED => Some(ReviewBasis::Verified),
        kernel::PROVED => Some(ReviewBasis::Proved),
        kernel::SAMPLED => Some(ReviewBasis::Sampled),
        kernel::EXCLUDED => Some(ReviewBasis::Excluded),
        _ => None,
    }
}

impl kernel::Plan for PlanView<'_> {
    fn admits(&self, class: u32, kind: u8) -> bool {
        let Some(basis) = basis_of(kind) else {
            return false;
        };
        match usize::try_from(class)
            .ok()
            .and_then(|index| self.plan.classes.get(index))
        {
            Some(class) => class.admits.contains(&basis),
            // An occurrence no class matches admits `carried` only.
            None => basis == ReviewBasis::Carried,
        }
    }

    fn floor(&self, class: u32) -> bool {
        usize::try_from(class)
            .ok()
            .and_then(|index| self.plan.classes.get(index))
            .is_none_or(|class| class.floor)
    }

    fn sample_min(&self, family: u32) -> usize {
        usize::try_from(family)
            .ok()
            .and_then(|index| self.plan.experimental.sampled.get(index))
            .map_or(0, |sampled| {
                usize::try_from(sampled.min).unwrap_or(usize::MAX)
            })
    }
}

/// What the review kernel asks about the current examination, by item
/// number. Every table is filled before the kernel is called.
#[derive(Default)]
struct FactsView {
    credit: BTreeSet<u32>,
    /// The checks that passed; a check has the number of the item it is
    /// cited for, plus an offset per basis.
    passed: BTreeSet<u32>,
    justified: BTreeSet<(u32, u8)>,
    /// When set, every justification counts as accepted: what would be
    /// left out once one is.
    assume_justified: bool,
    origin: BTreeMap<u32, kernel::Link>,
    statement: BTreeMap<u32, kernel::Link>,
    family: BTreeMap<u32, u32>,
    in_sample: BTreeSet<u32>,
    reviewed_ok: BTreeSet<u32>,
}

impl kernel::Facts for FactsView {
    fn credit(&self, id: u32) -> bool {
        self.credit.contains(&id)
    }
    fn passed(&self, check: u32) -> bool {
        self.passed.contains(&check)
    }
    fn justified(&self, id: u32, kind: u8) -> bool {
        self.assume_justified || self.justified.contains(&(id, kind))
    }
    fn origin(&self, id: u32) -> Option<kernel::Link> {
        self.origin.get(&id).copied()
    }
    fn statement(&self, id: u32) -> Option<kernel::Link> {
        self.statement.get(&id).copied()
    }
    fn family(&self, id: u32) -> Option<u32> {
        self.family.get(&id).copied()
    }
    fn in_sample(&self, id: u32) -> bool {
        self.in_sample.contains(&id)
    }
    fn reviewed_ok(&self, id: u32) -> bool {
        self.reviewed_ok.contains(&id)
    }
}

/// The check an item's `verified` basis cites has the item's number; the
/// check its `proved` basis cites has that number above the items.
const PROOF_CHECKS: u32 = 1 << 20;

/// Reduce the head in its citing view. The base contributes declarations, never byte credit.
/// # Errors
/// Refuses invalid packets, unsupported plans, invalid selections, and budget exhaustion.
pub fn review_set(
    head: &RecordRef,
    set: &ArtifactSet<'_>,
    base: Option<(&RecordRef, &ArtifactSet<'_>)>,
    inputs: &ReviewInputs<'_>,
    limits: &Limits,
) -> Result<PacketReview, Error> {
    reduce(head, set, base, inputs, limits, None)
}

impl PacketReview {
    /// Reduce once and return the direct or group witness for each covered review item.
    /// # Errors
    /// Returns the same refusals as [`review_set`].
    pub fn with_coverage(
        head: &RecordRef,
        set: &ArtifactSet<'_>,
        base: Option<(&RecordRef, &ArtifactSet<'_>)>,
        inputs: &ReviewInputs<'_>,
        limits: &Limits,
    ) -> Result<(Self, BTreeMap<String, CoveringReview>), Error> {
        let mut covered = BTreeMap::new();
        let partition = reduce(head, set, base, inputs, limits, Some(&mut covered))?;
        Ok((partition, covered))
    }
}

type Covered = BTreeMap<String, CoveringReview>;

struct PacketIndex<'a> {
    head: &'a RecordRef,
    packet: &'a packet::Packet,
    prior: Option<&'a packet::Packet>,
    plan: &'a Plan,
    examined: &'a packet::PacketFacts<'a>,
    table: packet::Table<'a>,
    classification: BTreeMap<String, Change>,
    members: Members<'a>,
    paths: BTreeMap<&'a str, &'a str>,
    items: Vec<kernel::Item>,
    touched: Vec<u32>,
}
#[derive(Default)]
struct Credit {
    facts: FactsView,
    sources: BTreeMap<(u32, u8), WaiverSource>,
    concerns: BTreeSet<u32>,
    flagged_files: BTreeSet<u32>,
    advisory: BTreeSet<String>,
}
#[derive(Clone, Copy)]
struct HeadTarget {
    holder: u32,
    element: Option<u32>,
}
struct ReviewUnits<'a> {
    req: Requirements,
    head_targets: BTreeMap<&'a str, HeadTarget>,
    targets: BTreeMap<&'a str, u32>,
    waiver_targets: BTreeMap<&'a str, u32>,
}
fn reduce(
    head: &RecordRef,
    set: &ArtifactSet<'_>,
    base: Option<(&RecordRef, &ArtifactSet<'_>)>,
    inputs: &ReviewInputs<'_>,
    limits: &Limits,
    mut covered: Option<&mut Covered>,
) -> Result<PacketReview, Error> {
    let examined = packet::examine(head, set, Level::Content, &inputs.readers, limits)?;
    let profile = examined.profile.as_ref();
    let packet = packet::read_bound_packet(head, set, profile, limits)?;
    // Untailored declarations need only the base manifest. A tailored base is interpreted
    // with its own bound vocabulary, never the head's vocabulary.
    let mut prior_profile = None;
    let mut prior = None;
    if let Some((r, s)) = base {
        prior = Some(match packet::read_bound_packet(r, s, None, limits) {
            Ok(p) if p.profile.is_none() => p,
            _ => {
                prior_profile =
                    packet::examine(r, s, Level::Declared, &Readers::new(), limits)?.profile;
                packet::read_bound_packet(r, s, prior_profile.as_ref(), limits)?
            }
        });
    }
    let empty = Plan::empty();
    let plan = examined.plan.as_ref().unwrap_or(&empty);
    let classification = classify(&packet, &examined, prior.as_ref())?;
    let table = packet::Table::of(&packet, profile);
    let touched = impact(
        head,
        base.map(|(r, _)| r),
        &classification,
        &table,
        prior.as_ref(),
        prior_profile.as_ref(),
    )?;
    let mut credit = Credit::default();
    let mut groups = ReviewGroups::new();
    let (items, members) =
        review_items(head, &packet, &table, plan, &mut credit.facts, &mut groups)?;
    let paths: BTreeMap<_, _> = packet
        .occurrences
        .iter()
        .map(|o| (o.path.as_str(), o.id.as_str()))
        .collect();

    let index = PacketIndex {
        head,
        packet: &packet,
        prior: prior.as_ref(),
        plan,
        examined: &examined,
        table,
        classification,
        members,
        paths,
        items,
        touched,
    };
    if plan.experimental.units {
        index.check_groups()?;
    }
    index.read_reviews(inputs, set, limits, &mut credit, covered.as_deref_mut())?;
    if plan.experimental.units {
        index.cover_groups(&groups, &mut credit, covered.as_deref_mut())?;
    }
    index.check_evidence(&mut credit.facts);
    index.finish(base.map(|(r, _)| r), credit, covered)
}

#[expect(
    clippy::indexing_slicing,
    reason = "J-INTERFACE: File states follow the occurrence order of the examined packet."
)]
fn valid(examined: &packet::PacketFacts<'_>, i: usize) -> bool {
    examined.files[i].bytes().is_some() && examined.elements.get(&i).is_none_or(Result::is_ok)
}
fn classify(
    packet: &packet::Packet,
    examined: &packet::PacketFacts<'_>,
    prior: Option<&packet::Packet>,
) -> Result<BTreeMap<String, Change>, Error> {
    let before = prior
        .map(|p| entries(p, &|_| true))
        .transpose()?
        .unwrap_or_default();
    let after = entries(packet, &|i| valid(examined, i))?;
    let classification: BTreeMap<_, _> = before
        .keys()
        .chain(after.keys())
        .map(|k| {
            (
                k.clone(),
                match (before.get(k), after.get(k)) {
                    (Some(a), Some(b)) if a == b => Change::Unchanged,
                    (Some(_), Some(_)) => Change::Modified,
                    (_, None) => Change::Removed,
                    _ => Change::Added,
                },
            )
        })
        .collect();

    Ok(classification)
}
fn impact(
    head: &RecordRef,
    base: Option<&RecordRef>,
    classification: &BTreeMap<String, Change>,
    table: &packet::Table<'_>,
    prior: Option<&packet::Packet>,
    prior_profile: Option<&packet::VocabularyProfile>,
) -> Result<Vec<u32>, Error> {
    let mut changed: BTreeSet<_> = classification
        .iter()
        .filter(|(_, v)| **v != Change::Unchanged)
        .map(|(k, _)| k.as_str())
        .collect();
    let limit = || Error::new(Code::Limit, Some(head.key.clone()), "/relations");
    if let Some(p) = prior {
        let t = packet::Table::of(p, prior_profile);
        t.admit(p).map_err(|e| {
            Error::new(
                Code::InvalidRelationship,
                base.map(|r| r.key.clone()),
                format!("/relations/{}", e.row),
            )
        })?;
        let ids = changed.iter().filter_map(|s| t.id(s)).collect::<Vec<_>>();
        changed.extend(
            t.impact(&ids)
                .map_err(|_overflow| limit())?
                .into_iter()
                .filter_map(|id| t.name(id)),
        );
    }
    let ids = changed
        .iter()
        .filter_map(|s| table.id(s))
        .collect::<Vec<_>>();

    table.impact(&ids).map_err(|_overflow| limit())
}
type Members<'a> = BTreeMap<&'a str, (usize, u32)>;
type ReviewGroups<'a> = BTreeMap<(u32, &'a str), Vec<u32>>;
#[expect(
    clippy::indexing_slicing,
    reason = "J-INTERFACE: The table supplies both item IDs and the rank vector."
)]
fn review_items<'a>(
    head: &RecordRef,
    packet: &'a packet::Packet,
    table: &packet::Table<'_>,
    plan: &Plan,
    facts: &mut FactsView,
    groups: &mut ReviewGroups<'a>,
) -> Result<(Vec<kernel::Item>, Members<'a>), Error> {
    let limit = || Error::new(Code::Limit, Some(head.key.clone()), "/relations");
    let ranks = table.ranks(|r| matches!(r, RelationName::DerivesFrom | RelationName::Verifies));
    let mut items = Vec::new();
    let mut members = BTreeMap::new();
    for (i, o) in packet.occurrences.iter().enumerate() {
        for (name, (kind_name, kind, role)) in std::iter::once((
            o.id.as_str(),
            (o.kind_name.as_deref(), o.kind, o.role.as_str()),
        ))
        .chain(
            o.elements
                .iter()
                .map(|e| (e.id.as_str(), o.element_class(e))),
        ) {
            let Some(id) = table.id(name) else { continue };
            members.insert(name, (i, id));
            let class = plan.class_of_written(kind_name, kind, role);
            if !class.reviewed {
                continue;
            }
            let class = class
                .index
                .map(u32::try_from)
                .transpose()
                .map_err(|_overflow| limit())?
                .unwrap_or(UNCLASSIFIED);
            if plan.experimental.units {
                groups.entry((class, role)).or_default().push(id);
            }
            items.push(kernel::Item {
                id,
                class,
                rank: ranks[id as usize],
            });
            if let Some(f) = plan
                .experimental
                .sampled
                .iter()
                .position(|s| s.family == role)
            {
                facts
                    .family
                    .insert(id, u32::try_from(f).map_err(|_overflow| limit())?);
            }
        }
    }

    Ok((items, members))
}
impl Credit {
    fn flag(&mut self, target: HeadTarget) {
        self.concerns.insert(target.holder);
        if let Some(id) = target.element {
            self.concerns.insert(id);
        } else {
            self.flagged_files.insert(target.holder);
        }
    }

    fn record_waivers(
        &mut self,
        inputs: &ReviewInputs<'_>,
        name: &str,
        binding: &RecordRef,
        actors: &BTreeMap<&str, &Actor>,
        waiver_targets: &BTreeMap<&str, u32>,
        waived: BTreeMap<&str, &Waiver>,
    ) {
        for (unit, w) in waived {
            let Some(&id) = waiver_targets.get(unit) else {
                continue;
            };
            let actor = actors[w.actor.as_str()];
            if !inputs
                .pins
                .is_some_and(|p| p.holds(&actor.user, PrincipalClass::Person))
            {
                self.advisory.insert(name.to_owned());
                continue;
            }
            let kinds: &[u8] = match w.class {
                WaiverClass::Mechanical => &[kernel::VERIFIED, kernel::PROVED],
                WaiverClass::Sampled => &[kernel::SAMPLED],
                WaiverClass::Excluded => &[kernel::EXCLUDED],
            };
            for &kind in kinds {
                self.facts.justified.insert((id, kind));
                self.sources
                    .entry((id, kind))
                    .or_insert_with(|| WaiverSource {
                        review: binding.clone(),
                        user: actor.user.clone(),
                        statement: Statement::Waiver(w.clone()),
                    });
            }
        }
    }
}

impl PacketIndex<'_> {
    fn invalid(&self) -> Error {
        Error::new(
            Code::InvalidRelationship,
            Some(self.head.key.clone()),
            "/occurrences",
        )
    }
    #[expect(
        clippy::indexing_slicing,
        reason = "J-INTERFACE: Member indexes identify occurrences and files in the same bound packet."
    )]
    fn read_reviews(
        &self,
        inputs: &ReviewInputs<'_>,
        set: &ArtifactSet<'_>,
        limits: &Limits,
        credit: &mut Credit,
        mut covered: Option<&mut Covered>,
    ) -> Result<(), Error> {
        let head = self.head;
        let mut left = inputs
            .review_budget
            .unwrap_or(crate::review::LOCATION_BUDGET)
            .min(crate::review::LOCATION_BUDGET);
        let mut nodes = limits.json.max_nodes;
        let mut selected = BTreeSet::new();
        for &name in inputs.reviews {
            if !selected.insert(name) {
                continue;
            }
            let Some(&(i, _)) = self.members.get(name) else {
                return Err(self.invalid());
            };
            let rec = &self.packet.occurrences[i];
            if rec.id != name || rec.format.as_deref() != Some(crate::review::FORMAT) {
                return Err(Error::new(
                    Code::UnsupportedFormat,
                    Some(head.key.clone()),
                    format!("/occurrences/{i}/format"),
                ));
            }
            let Some(body) = self.examined.files[i].bytes() else {
                credit.advisory.insert(name.to_owned());
                continue;
            };
            // A failed member supplies no facts; it does not hide unrelated items.
            let key = crate::review::Key::parse(&rec.path)?;
            let at_review = |mut e: Error| {
                if e.key.is_none() {
                    e.key = Some(key.clone());
                }
                e
            };
            crate::review::locate::charge(&mut left, body.len()).map_err(at_review)?;
            let r = match decode_remaining(body, limits, &mut nodes) {
                Ok(r) => r,
                Err(e) if e.code == Code::Limit => return Err(at_review(e)),
                Err(_) => {
                    credit.advisory.insert(name.to_owned());
                    continue;
                }
            };

            let binding = RecordRef {
                key: key.clone(),
                format: crate::review::FORMAT.into(),
                byte_len: body.len() as u64,
                sha256: crate::review::Sha256Hex::parse(
                    rec.sha256
                        .as_ref()
                        .and_then(|d| d.as_str().strip_prefix("sha256:"))
                        .ok_or_else(|| self.invalid())?,
                )?,
            };

            let units = self.review_units(&r, name);
            let c =
                match check_published_remaining(&r, set, &units.req, limits, &mut left, &mut nodes)
                {
                    Ok(c) => c,
                    Err(e) if e.code == Code::Limit => return Err(at_review(e)),
                    Err(_) => {
                        credit.advisory.insert(name.to_owned());
                        continue;
                    }
                };

            self.record_credit(
                inputs,
                name,
                &binding,
                (&r, c, units),
                credit,
                covered.as_deref_mut(),
            )?;
        }
        self.apply_concerns(credit)
    }

    fn apply_concerns(&self, credit: &mut Credit) -> Result<(), Error> {
        let Credit {
            facts, concerns, ..
        } = credit;
        // Packet elements have JSON pointers and canonical digests, but no
        // source byte ranges. Without an explicit element target, every
        // element of a flagged file can overlap. Expand each holder once.
        for o in &self.packet.occurrences {
            if !o.elements.is_empty()
                && credit
                    .flagged_files
                    .contains(&self.table.id(&o.id).ok_or_else(|| self.invalid())?)
            {
                for e in &o.elements {
                    concerns.insert(self.table.id(&e.id).ok_or_else(|| self.invalid())?);
                }
            }
        }
        facts.justified.retain(|(id, _)| !concerns.contains(id));
        for id in concerns.iter() {
            facts.reviewed_ok.remove(id);
            facts.credit.remove(id);
        }

        Ok(())
    }

    fn head_revision(
        &self,
        path: &str,
        revision: &crate::review::Bytes,
    ) -> Option<(&str, usize, u32)> {
        let &name = self.paths.get(path)?;
        let &(index, holder) = self.members.get(name)?;
        let o = self.packet.occurrences.get(index)?;
        (o.bytes == Some(revision.byte_len)
            && o.sha256.as_ref() == Some(&revision.sha256.to_artifact_digest()))
        .then_some((name, index, holder))
    }

    fn head_target(&self, anchor: &Anchor) -> Option<HeadTarget> {
        let (name, index, holder) =
            self.head_revision(anchor.document.as_str(), &anchor.revision)?;
        let element = match &anchor.target {
            Target::Element { id, .. } if id != name => self
                .members
                .get(id.as_str())
                .filter(|(i, _)| *i == index)
                .map(|&(_, id)| id),
            _ => None,
        };
        Some(HeadTarget { holder, element })
    }

    fn closed_at_head<'r>(
        &self,
        inputs: &ReviewInputs<'_>,
        actors: &BTreeMap<&str, &Actor>,
        r: &Review,
        coverage: &Coverage<'r>,
    ) -> BTreeSet<&'r str> {
        // A witnessed edit binds the review's subject, which may differ from
        // the packet revision. The document path identifies the occurrence.
        let landed: BTreeSet<_> = r
            .edits
            .iter()
            .filter(|e| self.head_revision(e.document.as_str(), &e.after).is_some())
            .map(|e| e.id.as_str())
            .collect();
        // Follow explicit endorsements only. A packet has no policy for
        // inferring that independently authored remarks concern the same issue.
        closed_remarks_where(
            coverage,
            |_, _| false,
            |d| {
                actors.get(d.actor.as_str()).is_some_and(|actor| {
                    actor.kind == ActorKind::Person
                        && inputs
                            .pins
                            .is_some_and(|p| p.holds(&actor.user, PrincipalClass::Person))
                }) && match &d.action {
                    Action::Apply { edit, .. }
                    | Action::Resolve {
                        support: Resolution::Edit(edit),
                        ..
                    } => landed.contains(edit.as_str()),
                    Action::Reject { .. }
                    | Action::Resolve {
                        support: Resolution::Disposition(_),
                        ..
                    } => true,
                    Action::Accept | Action::Defer { .. } => false,
                }
            },
        )
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "J-INTERFACE: The member index and classification use IDs from this packet."
    )]
    fn review_units<'r>(&self, r: &'r Review, name: &str) -> ReviewUnits<'r> {
        let mut req = Requirements::default();
        let mut head_targets = BTreeMap::new();
        let mut targets = BTreeMap::new();
        let mut waiver_targets = BTreeMap::new();
        for u in &r.units {
            // Verify a head fragment against its own bytes. Only exact item
            // digests below can earn direct credit or justify a waiver.
            let head = self.head_target(&u.anchor);
            if let Some(target) = head {
                head_targets.insert(u.id.as_str(), target);
                req.units.push(Requirement::from(u.clone()));
            }
            let item = if let Target::Element { id, .. } = &u.anchor.target {
                id.as_str()
            } else if let Some(&name) = self.paths.get(u.subject.as_str()) {
                name
            } else {
                continue;
            };
            let Some(&(holder, id)) = self.members.get(item) else {
                continue;
            };
            let o = &self.packet.occurrences[holder];
            if !valid(self.examined, holder) || o.path != u.subject.as_str() {
                continue;
            }
            // Carry tests an earlier judgement on its own bytes; a current sample
            // must instead bind the head. The kernel separately tests impact.
            let previous = self
                .prior
                .filter(|_| self.classification[name] == Change::Unchanged);
            let matches = |p: &packet::Packet| {
                p.occurrence(&o.id).is_some_and(|source| {
                    source.path == o.path
                        && source.bytes == Some(u.anchor.revision.byte_len)
                        && source.sha256.as_ref()
                            == Some(&u.anchor.revision.sha256.to_artifact_digest())
                        && p.digest_of(item).flatten() == Some(&u.item_sha256.to_artifact_digest())
                })
            };
            let current = matches(self.packet);
            let credit = previous.map_or(current, matches);
            if credit && head.is_none() {
                req.units.push(Requirement::from(u.clone()));
            }
            if credit {
                targets.insert(u.id.as_str(), id);
            }
            if current {
                waiver_targets.insert(u.id.as_str(), id);
            }
        }

        ReviewUnits {
            req,
            head_targets,
            targets,
            waiver_targets,
        }
    }
    #[expect(
        clippy::indexing_slicing,
        reason = "J-INTERFACE: Validated reviews supply actor and origin IDs, and the selected occurrence has a classification."
    )]
    fn record_credit(
        &self,
        inputs: &ReviewInputs<'_>,
        name: &str,
        binding: &RecordRef,
        review: (&Review, Coverage<'_>, ReviewUnits<'_>),
        credit: &mut Credit,
        mut covered: Option<&mut Covered>,
    ) -> Result<(), Error> {
        let (r, c, units) = review;
        let plan = self.plan;
        let actors: BTreeMap<_, _> = r.actors.iter().map(|a| (a.id.as_str(), a)).collect();
        let origins: BTreeMap<_, _> = r.origins.iter().map(|o| (o.id.as_str(), o)).collect();
        let pinned = |origin: &str| {
            let actor = actors[origins[origin].actor.as_str()];
            let class = if actor.kind == ActorKind::Person {
                PrincipalClass::Person
            } else {
                PrincipalClass::Tool
            };
            inputs
                .pins
                .filter(|p| p.holds(&actor.user, class))
                .map(|_| (actor, class))
        };
        let closed = self.closed_at_head(inputs, &actors, r, &c);
        for remark in &r.remarks {
            if !closed.contains(remark.id.as_str())
                && !c.orphaned_remarks.contains_key(remark.id.as_str())
                && pinned(&remark.origin).is_some()
                && let Some(target) = self.head_target(&remark.anchor)
            {
                credit.flag(target);
            }
        }
        credit.record_waivers(
            inputs,
            name,
            binding,
            &actors,
            &units.waiver_targets,
            c.waived,
        );
        for ((unit, origin), j) in c.current {
            let Some((actor, class)) = pinned(origin) else {
                credit.advisory.insert(name.to_owned());
                continue;
            };
            if j.verdict == Verdict::Finding
                && let Some(&target) = units.head_targets.get(unit)
            {
                credit.flag(target);
            }
            if !plan.review.classes.contains(&class) {
                credit.advisory.insert(name.to_owned());
                continue;
            }
            let Some(&id) = units.targets.get(unit) else {
                continue;
            };
            let facts = &mut credit.facts;
            let clean = j.verdict == Verdict::Clean;
            let counts = plan.review.counts(
                if clean {
                    Conclusion::Accepted
                } else {
                    Conclusion::Concern
                },
                class,
            );
            if self.classification[name] == Change::Unchanged {
                if counts {
                    facts.credit.insert(id);
                    credit
                        .sources
                        .entry((id, kernel::CARRIED))
                        .or_insert_with(|| WaiverSource {
                            review: binding.clone(),
                            user: actor.user.clone(),
                            statement: Statement::Carried(j.clone()),
                        });
                }
            } else {
                facts.in_sample.insert(id);
                if counts && clean {
                    facts.reviewed_ok.insert(id);
                    if let Some(rows) = covered.as_deref_mut() {
                        let item = self.table.name(id).ok_or_else(|| self.invalid())?;
                        CoveringReview::record(rows, item, binding, j, actor);
                    }
                } else {
                    credit.concerns.insert(id);
                }
            }
        }

        Ok(())
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "J-INTERFACE: File, member and binder indexes come from the same packet examination."
    )]
    fn check_evidence(&self, facts: &mut FactsView) {
        let packet = self.packet;
        let examined = self.examined;
        let members = &self.members;
        let table = &self.table;
        let evidence_passes = |name: &str| {
            members.get(name).is_some_and(|&(i, _)| {
                packet.occurrences[i].id == name
                    && packet.occurrences[i].kind == Kind::Evidence
                    && valid(examined, i)
                    && examined
                        .closures
                        .values()
                        .any(|c| matches!(c,ClosureFact::Bound(v) if v.contains(&i)))
            })
        };
        // A mechanical statement never supplies its own proof check. The verified
        // relation must start at this very proof and agree in the bound carrier.
        for row in &packet.relations {
            if row.relation == RelationName::Verifies
                && evidence_passes(&row.source)
                && members
                    .get(row.carrier.as_str())
                    .is_some_and(|(i, _)| examined.content.get(i) == Some(&ContentFact::Agrees))
                && let (Some(id), Some(target)) = (table.id(&row.source), table.id(&row.target))
            {
                facts.statement.insert(
                    id,
                    kernel::Link {
                        check: id | PROOF_CHECKS,
                        target,
                    },
                );
                facts.passed.insert(id | PROOF_CHECKS);
            }
        }
        for (i, b) in &examined.binders {
            if let packet::Binder::Derivation(d) = b
                && let (Some(check), Some(id), Some(target)) = (
                    &d.checker,
                    table.id(&d.derivative.occurrence),
                    table.id(&d.original.occurrence),
                )
                && packet.digest_of(&d.derivative.occurrence) == Some(Some(&d.derivative.sha256))
                && packet.digest_of(&d.original.occurrence) == Some(Some(&d.original.sha256))
                && packet.digest_of(&check.result.occurrence) == Some(Some(&check.result.sha256))
                && packet.relations.iter().any(|row| {
                    row.carrier == packet.occurrences[*i].id
                        && row.source == d.derivative.occurrence
                        && row.target == d.original.occurrence
                        && row.relation == RelationName::DerivesFrom
                        && examined.content.get(i) == Some(&ContentFact::Agrees)
                })
            {
                facts.origin.insert(id, kernel::Link { check: id, target });
                if evidence_passes(&check.result.occurrence) {
                    facts.passed.insert(id);
                }
            }
        }
    }
    // Use the table's core vocabulary and the same carrier and target
    // influence as Table::impact, including for tailored relations.
    fn adjacency(&self, reverse: bool) -> Result<Vec<Vec<u32>>, Error> {
        let limit = || Error::new(Code::Limit, Some(self.head.key.clone()), "/relations");
        let mut adj = vec![Vec::new(); self.table.len().checked_add(1).ok_or_else(limit)?];
        let mut left = packet::MAX_INFLUENCE_PAIRS;
        for edge in self.table.edges() {
            let relation = usize::try_from(edge.rel)
                .ok()
                .and_then(|i| RelationName::ALL.get(i))
                .ok_or_else(|| self.invalid())?;
            let direction = Direction {
                forward: false,
                backward: packet::relation_carries_influence(*relation),
            };
            for pair in influence_of(direction, edge).as_slice() {
                left = left.checked_sub(1).ok_or_else(limit)?;
                let (from, to) = if reverse {
                    (pair.to, pair.from)
                } else {
                    (pair.from, pair.to)
                };
                usize::try_from(from)
                    .ok()
                    .and_then(|i| adj.get_mut(i))
                    .ok_or_else(limit)?
                    .push(to);
            }
        }
        Ok(adj)
    }

    fn check_groups(&self) -> Result<(), Error> {
        // Check each item as its own group. Sharing a class and role never
        // permits two representatives to depend on the same support.
        let independent: Vec<_> = self.items.iter().map(|item| (item.id, item.id)).collect();
        let mut touches = Vec::new();
        // Record repeated visits before pruning. On a shared node the second
        // unit already conflicts, so each direction expands each node once.
        for reverse in [false, true] {
            let mut adj = self.adjacency(reverse)?;
            // Containment is mutual support for grouping only. The packet
            // bounds these extra edges by two per declared element.
            for o in &self.packet.occurrences {
                let holder = self.table.id(&o.id).ok_or_else(|| self.invalid())?;
                for e in &o.elements {
                    let element = self.table.id(&e.id).ok_or_else(|| self.invalid())?;
                    for (from, to) in [(holder, element), (element, holder)] {
                        usize::try_from(from)
                            .ok()
                            .and_then(|i| adj.get_mut(i))
                            .ok_or_else(|| self.invalid())?
                            .push(to);
                    }
                }
            }
            let mut expanded = vec![false; adj.len()];
            let mut stack = Vec::new();
            for &(unit, _) in &independent {
                stack.push(unit);
                while let Some(support) = stack.pop() {
                    touches.push(SupportTouch { unit, support });
                    let i = usize::try_from(support).map_err(|_overflow| self.invalid())?;
                    let seen = expanded.get_mut(i).ok_or_else(|| self.invalid())?;
                    if !*seen {
                        *seen = true;
                        stack.extend_from_slice(adj.get(i).ok_or_else(|| self.invalid())?);
                    }
                }
            }
        }
        if !admit_grouped_units(&independent, &touches, &[]) {
            let key = self
                .packet
                .plan
                .as_deref()
                .and_then(|id| self.packet.occurrence(id))
                .map(|o| crate::review::Key::parse(&o.path))
                .transpose()?;
            return Err(Error::new(
                Code::InvalidRelationship,
                key,
                "/experimental/units",
            ));
        }
        Ok(())
    }

    fn cover_groups(
        &self,
        groups: &ReviewGroups<'_>,
        credit: &mut Credit,
        mut covered: Option<&mut Covered>,
    ) -> Result<(), Error> {
        use kernel::Plan as _;
        let view = PlanView { plan: self.plan };
        let clean = &mut credit.facts.reviewed_ok;
        for (&(class, _), units) in groups {
            if view.floor(class) || units.iter().any(|id| credit.concerns.contains(id)) {
                continue;
            }
            // Groups partition the population by class and role. Count direct
            // clean reviews before adding any siblings to this family's group.
            let direct = units.iter().copied().filter(|id| clean.contains(id));
            let Some(representative) = direct
                .clone()
                .find(|id| self.touched.binary_search(id).is_ok())
            else {
                continue;
            };
            if let Some(&family) = credit.facts.family.get(&representative)
                && direct.count() < view.sample_min(family).max(1)
            {
                continue;
            }
            for &unit in units {
                if clean.contains(&unit) {
                    continue;
                }
                let name = self.table.name(unit).ok_or_else(|| self.invalid())?;
                let &(holder, _) = self.members.get(name).ok_or_else(|| self.invalid())?;
                if !valid(self.examined, holder) {
                    continue;
                }
                if let Some(rows) = covered.as_deref_mut() {
                    let witness = self
                        .table
                        .name(representative)
                        .and_then(|source| rows.get(source))
                        .ok_or_else(|| self.invalid())?;
                    rows.insert(name.to_owned(), witness.clone());
                }
                clean.insert(unit);
            }
        }
        Ok(())
    }

    fn weighted_queue(&self, queue: Vec<String>) -> Result<Vec<String>, Error> {
        if queue.is_empty() {
            return Ok(queue);
        }
        let table = &self.table;
        let limit = || Error::new(Code::Limit, Some(self.head.key.clone()), "/relations");
        let adj = self.adjacency(false)?;
        let mut cached = BTreeMap::<u32, usize>::new();
        let mut seen = vec![0u64; adj.len()];
        let mut stack = Vec::new();
        let mut stamp = 0u64;
        let mut weighted = Vec::with_capacity(queue.len());
        for n in queue {
            let id = table.id(&n).ok_or_else(|| self.invalid())?;
            let weight = if let Some(&w) = cached.get(&id) {
                w
            } else {
                stamp += 1;
                stack.clear();
                let mut count = 0usize;
                let mut visit = |node: u32, stack: &mut Vec<u32>| -> Result<(), Error> {
                    let slot = usize::try_from(node)
                        .ok()
                        .and_then(|idx| seen.get_mut(idx))
                        .ok_or_else(limit)?;
                    if *slot != stamp {
                        *slot = stamp;
                        count += 1;
                        if count > MAX_ITEMS {
                            return Err(limit());
                        }
                        stack.push(node);
                    }
                    Ok(())
                };
                visit(id, &mut stack)?;
                while let Some(cur) = stack.pop() {
                    if let Some(nexts) = usize::try_from(cur).ok().and_then(|idx| adj.get(idx)) {
                        for &next in nexts {
                            visit(next, &mut stack)?;
                        }
                    }
                }
                cached.insert(id, count);
                count
            };
            weighted.push((std::cmp::Reverse(weight), n));
        }
        weighted.sort_by_key(|r| r.0);
        Ok(weighted.into_iter().map(|r| r.1).collect())
    }
    #[expect(
        clippy::indexing_slicing,
        reason = "J-INTERFACE: The table enumerates classified members and the decision loop records each item."
    )]
    fn finish(
        self,
        base: Option<&RecordRef>,
        credit: Credit,
        covered: Option<&mut Covered>,
    ) -> Result<PacketReview, Error> {
        let Credit {
            mut facts,
            mut sources,
            concerns,
            advisory,
            ..
        } = credit;
        let head = self.head;
        let plan = self.plan;
        let table = &self.table;
        let items = &self.items;
        let invalid = || self.invalid();
        let limit = || Error::new(Code::Limit, Some(head.key.clone()), "/relations");
        let view = PlanView { plan };
        let ctx = kernel::Ctx {
            items,
            touched: &self.touched,
            facts: &facts,
        };
        if items.len() > MAX_ITEMS {
            return Err(limit());
        }
        let mut complete = true;
        let mut decisions = BTreeMap::new();
        let mut waived = BTreeMap::new();
        let mut queue = Vec::new();
        for item in items {
            let name = table.name(item.id).ok_or_else(invalid)?;
            let decision = kernel::dispose(&view, &ctx, item);
            if let kernel::Decision::Waived(basis) = decision {
                waived.insert(
                    name.to_owned(),
                    sources
                        .remove(&(item.id, basis.kind()))
                        .ok_or_else(invalid)?,
                );
            }
            decisions.insert(name.to_owned(), decision);
            if kernel::is_review(decision) {
                complete &= facts.reviewed_ok.contains(&item.id);
                queue.push(name.to_owned());
            }
        }
        if let Some(rows) = covered {
            rows.retain(|name, _| {
                decisions.get(name) == Some(&kernel::Decision::Review)
                    && facts.reviewed_ok.contains(&self.members[name.as_str()].1)
            });
        }
        if plan.experimental.queue_by_support_weight {
            queue = self.weighted_queue(queue)?;
        }
        facts.assume_justified = true;
        let ctx = kernel::Ctx {
            items,
            touched: &self.touched,
            facts: &facts,
        };
        let pending = items
            .iter()
            .filter_map(|item| {
                let name = table.name(item.id)?;
                if decisions[name] == kernel::Decision::Review
                    && !concerns.contains(&item.id)
                    && let kernel::Decision::Waived(b) = kernel::dispose(&view, &ctx, item)
                {
                    Some((name.to_owned(), b))
                } else {
                    None
                }
            })
            .collect();

        let limiting = limiting_facts(self.packet, self.examined);
        Ok(PacketReview {
            head: head.clone(),
            base: base.cloned(),
            limiting,
            classification: self.classification,
            decisions,
            waived,
            pending,
            queue,
            complete,
            advisory,
        })
    }
}
#[expect(
    clippy::indexing_slicing,
    reason = "J-INTERFACE: Each occurrence has a file state in the bound packet examination."
)]
fn limiting_facts(packet: &packet::Packet, examined: &packet::PacketFacts<'_>) -> BTreeSet<String> {
    let mut limiting = BTreeSet::new();
    if !examined.acyclic {
        limiting.insert("acyclic".into());
    }
    if !examined.functional {
        limiting.insert("functional".into());
    }
    for (i, o) in packet.occurrences.iter().enumerate() {
        if examined.files[i].bytes().is_none() {
            limiting.insert(format!("bytes:{}", o.id));
        }
        if examined.elements.get(&i).is_some_and(Result::is_err) {
            limiting.insert(format!("elements:{}", o.id));
        }
        if examined
            .content
            .get(&i)
            .is_some_and(|c| *c != ContentFact::Agrees)
        {
            limiting.insert(format!("content:{}", o.id));
        }
    }
    for (id, c) in &examined.closures {
        if !matches!(c, ClosureFact::Bound(_)) {
            limiting.insert(format!("closure:{id}"));
        }
    }

    limiting
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::review::Key;
    use critx_wire::{SealedArtifact, sha256_digest, sha256_hex};
    use serde_json::json;

    type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

    #[derive(Default, Clone, Copy, PartialEq, Eq)]
    enum Second {
        #[default]
        Omitted,
        Clean,
        Finding,
        SpanFinding,
        QuoteFinding,
        SectionFinding,
        ElementFinding,
        ElementSpan,
        OpenRemark,
        RejectedRemark(ActorKind, &'static str),
        EditedRemark,
        CleanSpan,
    }

    const FIXED: &str = "second\n# Details\nfixed\n";

    #[derive(Default, Clone, Copy, PartialEq, Eq)]
    enum Coupling {
        #[default]
        None,
        Dependency,
        Shared,
        CrossRole,
        Element,
    }

    #[derive(Default, Clone, Copy)]
    struct GroupCase {
        coupling: Coupling,
        second: Second,
        floor: bool,
        sample_min: Option<u32>,
    }

    fn group_plan(case: GroupCase) -> TestResult<Vec<u8>> {
        let sampled: Vec<_> = case
            .sample_min
            .into_iter()
            .map(|min| json!({"family":"implementation","min":min}))
            .collect();
        Ok(serde_json::to_vec(&json!({
            "format":packet::PLAN_FORMAT,"id":"plan","work_id":"work",
            "classes":[{"class":"sources","kinds":["source"],"reviewed":true,"floor":case.floor,"admits":[]},
                {"class":"other","kinds":["policy","review","record"],"reviewed":false}],
            "rules":[],"disclosure":{"default":"public","minimum":[]},
            "experimental":{"sampled":sampled,"units":true}
        }))?)
    }

    fn relations(coupling: Coupling) -> serde_json::Value {
        match coupling {
            Coupling::Dependency => json!([
                {"id":"b-a","carrier":"b","source":"b","relation":"depends_on","target":"a"}
            ]),
            Coupling::Shared | Coupling::CrossRole => json!([
                {"id":"a-common","carrier":"a","source":"a","relation":"depends_on","target":"common"},
                {"id":"c-common","carrier":"c","source":"c","relation":"depends_on","target":"common"}
            ]),
            Coupling::None | Coupling::Element => json!([]),
        }
    }

    fn remark_disposition(
        second: Second,
        actors: &mut Vec<serde_json::Value>,
    ) -> serde_json::Value {
        let actor = if let Second::RejectedRemark(kind, user) = second {
            actors.push(json!({"id":"closer","kind":kind,"user":user}));
            "closer"
        } else {
            "person"
        };
        let action = if second == Second::EditedRemark {
            json!({"resolve":{"reason":"Fixed.","support":{"edit":"fix"}}})
        } else {
            // Reject findings to isolate their judgement from the open-remark veto.
            json!({"reject":{"reason":"The exception applies."}})
        };
        json!({"id":"decision","actor":actor,"remark":"issue","action":action})
    }

    fn group_review(
        originals: &[crate::review::Bytes],
        inventory: &[u8],
        second: Second,
    ) -> TestResult<Vec<u8>> {
        let mut subjects = Vec::new();
        let mut units = Vec::new();
        let mut observations = Vec::new();
        let mut judgements = Vec::new();
        let mut remarks = Vec::new();
        let mut dispositions = Vec::new();
        let mut actors = vec![json!({"id":"person","kind":"person","user":"reviewer"})];
        let mut baselines = Vec::new();
        let mut edits = Vec::new();
        for (i, revision) in originals
            .iter()
            .take(if second == Second::Omitted { 1 } else { 2 })
            .enumerate()
        {
            let path = &revision.key;
            let unit = format!("u{i}");
            let (target, digest) = match (i, second) {
                (1, Second::SpanFinding | Second::CleanSpan | Second::OpenRemark) => (
                    json!({"kind":"span","span":{"start":0,"end":6}}),
                    sha256_hex(b"second"),
                ),
                (1, Second::QuoteFinding) => (
                    json!({"kind":"quote","quote":"second"}),
                    sha256_hex(b"second"),
                ),
                (1, Second::SectionFinding) => (
                    json!({"kind":"section","heading":"Details"}),
                    sha256_hex(b"# Details\nfault\n"),
                ),
                (1, Second::ElementFinding) => (
                    json!({"kind":"element","id":"part","span":{"start":8,"end":9},
                        "sha256":sha256_hex(b"2")}),
                    sha256_hex(b"2"),
                ),
                (1, Second::ElementSpan) => (
                    json!({"kind":"span","span":{"start":8,"end":9}}),
                    sha256_hex(b"2"),
                ),
                _ => (
                    json!({"kind":"span","span":{"start":0,"end":revision.byte_len}}),
                    revision.sha256.clone(),
                ),
            };
            let anchor = json!({"document":path,"revision":revision,"target":target});
            if i == 1 && second == Second::EditedRemark {
                let after = crate::review::Bytes::of(Key::parse("fixed.txt")?, FIXED.as_bytes());
                baselines.push(json!({"path":path,"original":revision}));
                subjects.push(json!({"path":path,"original":after}));
                edits.push(json!({"id":"fix","actor":"person","document":path,
                    "before":revision,"after":after,
                    "replacements":[{"target":target,"replacement":FIXED}]}));
            } else {
                subjects.push(json!({"path":path, "original":revision}));
            }
            units.push(
                json!({"id":unit,"subject":path,"anchor":anchor,"item_sha256":digest,
                "criterion":"behavior","consequential":true}),
            );
            observations.push(json!({"actor":"person","unit":unit,"revision":revision,
                "view":"source","observed":"examined"}));
            let (verdict, cites) = if i == 0 || matches!(second, Second::Clean | Second::CleanSpan)
            {
                ("clean", vec![])
            } else {
                remarks.push(json!({"id":"issue","origin":"run","kind":"finding","severity":"blocking",
                    "unit":unit,"text":"The second source violates the contract.","anchor":anchor,"evidence":[]}));
                if second == Second::OpenRemark {
                    continue;
                }
                dispositions.push(remark_disposition(second, &mut actors));
                if matches!(second, Second::RejectedRemark(..) | Second::EditedRemark) {
                    continue;
                }
                ("finding", vec!["issue"])
            };
            judgements.push(json!({"origin":"run","unit":unit,"revision":revision,
                "item_sha256":digest,"verdict":verdict,"remarks":cites}));
        }
        let paths: Vec<_> = originals
            .iter()
            .take(subjects.len())
            .map(|r| &r.key)
            .collect();
        Ok(serde_json::to_vec(&json!({
            "format":crate::review::FORMAT,"id":"review","work_id":"work","purpose":"delivered_change","revision":1,
            "profile":{"key":"profile.json","format":"critx.profile/1","byte_len":2,"sha256":sha256_hex(b"{}")},
            "scope":{"subjects":paths,"criteria":["behavior"]},"subjects":subjects,
            "units":units,"observations":observations,"judgements":judgements,"remarks":remarks,
            "actors":actors,
            "origins":[{"id":"run","actor":"person","run_id":"run","source":{
                "key":"source.json","format":critx_wire::INVENTORY_FORMAT,"byte_len":inventory.len(),"sha256":sha256_hex(inventory)
            }}],
            "baselines":baselines,"evidence":[],"waivers":[],"comments":[],"proposals":[],"dispositions":dispositions,"edits":edits
        }))?)
    }

    fn occurrence(
        name: &str,
        kind: &str,
        role: &str,
        path: &str,
        body: &[u8],
    ) -> serde_json::Value {
        json!({
            "id":name,"kind":kind,"role":role,"path":path,"bytes":body.len(),"sha256":sha256_digest(body),
            "disclosure":"public","reader":{"reader_id":"declared","names":[]}
        })
    }

    fn group_source(
        name: &str,
        key: &str,
        bytes: &[u8],
        case: GroupCase,
        element: bool,
    ) -> TestResult<serde_json::Value> {
        let role = if case.coupling == Coupling::CrossRole && name == "c" {
            "interface"
        } else {
            "implementation"
        };
        let holder = element && name == "b";
        let mut source = occurrence(
            name,
            if holder { "record" } else { "source" },
            role,
            key,
            bytes,
        );
        if holder || (case.coupling == Coupling::Element && name == "a") {
            let (digests, frame) =
                packet::element_digests(&serde_json::from_slice(bytes)?, &[("part", "/part")])
                    .map_err(|i| format!("invalid fixture element {i}"))?;
            let sha = digests.first().ok_or("missing fixture element")?;
            let part_role = if holder {
                "implementation"
            } else {
                "interface"
            };
            let object = source.as_object_mut().ok_or("missing source object")?;
            object.insert(
                "elements".into(),
                json!([{"id":"part", "pointer":"/part",
                "kind":"source", "role":part_role, "sha256":sha}]),
            );
            object.insert("frame_sha256".into(), json!(frame));
        }
        Ok(source)
    }

    fn grouped_packet(case: GroupCase) -> TestResult<(PacketReview, Covered)> {
        let limits = Limits::default();
        let element = matches!(case.second, Second::ElementFinding | Second::ElementSpan);
        let second: &[u8] = if element {
            br#"{"part":2}"#
        } else {
            b"second\n# Details\nfault\n"
        };
        let sources = [
            ("a", "a.txt", br#"{"part":1}"#.as_slice()),
            ("b", "b.txt", second),
            ("c", "c.txt", b"third"),
        ];
        let mut originals = Vec::new();
        let mut files = Vec::new();
        let mut occurrences = Vec::new();
        for (name, key, bytes) in sources {
            originals.push(crate::review::Bytes::of(Key::parse(key)?, bytes));
            occurrences.push(group_source(name, key, bytes, case, element)?);
            files.push(SealedArtifact { key, bytes });
        }
        let inventory = critx_wire::inventory_bytes(&originals, &limits)?;
        if case.second == Second::EditedRemark {
            files.push(SealedArtifact {
                key: "fixed.txt",
                bytes: FIXED.as_bytes(),
            });
        }
        let review = group_review(&originals, &inventory, case.second)?;
        let mut selected = occurrence("review", "review", "delivery", "review.json", &review);
        selected
            .as_object_mut()
            .ok_or("review object")?
            .insert("format".into(), json!(crate::review::FORMAT));
        occurrences.push(selected);
        let plan = group_plan(case)?;
        occurrences.push(occurrence(
            "plan",
            "policy",
            packet::PLAN_ROLE,
            "plan.json",
            &plan,
        ));
        occurrences.push(occurrence(
            "common",
            "record",
            "support",
            "common.txt",
            b"common",
        ));
        let packet = serde_json::to_vec(&json!({
            "format":packet::PACKET_FORMAT,"id":"grouped","plan":"plan","roots":["a","b","c"],
            "occurrences":occurrences,"relations":relations(case.coupling)
        }))?;
        let head = RecordRef {
            key: Key::parse("packet.json")?,
            byte_len: u64::try_from(packet.len())?,
            sha256: sha256_hex(&packet),
            format: packet::PACKET_FORMAT.into(),
        };
        files.extend(
            [
                ("packet.json", packet.as_slice()),
                ("source.json", &inventory),
                ("review.json", &review),
                ("plan.json", &plan),
                ("common.txt", b"common"),
            ]
            .map(|(key, bytes)| SealedArtifact { key, bytes }),
        );
        let set = ArtifactSet::new(&files, limits.artifacts)?;
        let pins = TrustPins {
            id: "pins".into(),
            pins: vec![packet::Pin {
                signer: "reviewer".into(),
                role: "reviewer".into(),
                class: PrincipalClass::Person,
            }],
        };
        let inputs = ReviewInputs {
            pins: Some(&pins),
            reviews: &["review"],
            ..ReviewInputs::default()
        };
        Ok(PacketReview::with_coverage(
            &head, &set, None, &inputs, &limits,
        )?)
    }

    #[test]
    fn disjoint_group_keeps_the_representative_review() -> TestResult<()> {
        let (review, covered) = grouped_packet(GroupCase::default())?;
        assert!(review.advisory.is_empty());
        assert!(review.complete);
        assert!(review.waived.is_empty());
        assert_eq!(review.queue, ["a", "b", "c"]);
        let witness = covered.get("a").ok_or("missing direct review")?;
        assert_eq!(witness.revision.key.as_str(), "a.txt");
        assert_eq!(witness.unit, "u0");
        assert_eq!(covered.get("b"), Some(witness));
        assert_eq!(covered.get("c"), Some(witness));
        Ok(())
    }

    #[test]
    fn coupled_items_refuse_within_and_across_roles() -> TestResult<()> {
        for coupling in [
            Coupling::Dependency,
            Coupling::Shared,
            Coupling::CrossRole,
            Coupling::Element,
        ] {
            let error = grouped_packet(GroupCase {
                coupling,
                ..GroupCase::default()
            })
            .err()
            .ok_or("accepted shared support")?;
            let refusal = error.downcast_ref::<Error>().ok_or("missing refusal")?;
            assert_eq!(refusal.code, Code::InvalidRelationship);
            assert_eq!(refusal.key.as_ref().map(Key::as_str), Some("plan.json"));
            assert_eq!(refusal.pointer, "/experimental/units");
        }
        Ok(())
    }

    #[test]
    fn floor_requires_each_siblings_own_review() -> TestResult<()> {
        let (review, covered) = grouped_packet(GroupCase {
            floor: true,
            ..GroupCase::default()
        })?;
        assert!(review.advisory.is_empty());
        assert!(!review.complete);
        assert_eq!(covered.keys().collect::<Vec<_>>(), ["a"]);
        Ok(())
    }

    #[test]
    fn sampled_group_requires_distinct_direct_clean_reviews() -> TestResult<()> {
        let run = |second| {
            grouped_packet(GroupCase {
                second,
                sample_min: Some(2),
                ..GroupCase::default()
            })
        };
        let (review, covered) = run(Second::Omitted)?;
        assert!(!review.complete);
        assert_eq!(covered.keys().collect::<Vec<_>>(), ["a"]);
        let (review, covered) = run(Second::Clean)?;
        assert!(review.complete);
        assert_eq!(covered.get("b").ok_or("missing direct review")?.unit, "u1");
        assert_eq!(covered.get("c"), covered.get("a"));
        Ok(())
    }

    #[test]
    fn current_findings_and_open_remarks_block_the_whole_group() -> TestResult<()> {
        for second in [
            Second::Finding,
            Second::SpanFinding,
            Second::QuoteFinding,
            Second::SectionFinding,
            Second::ElementFinding,
            Second::ElementSpan,
            Second::OpenRemark,
        ] {
            let (review, covered) = grouped_packet(GroupCase {
                second,
                ..GroupCase::default()
            })?;
            assert!(review.advisory.is_empty());
            assert!(!review.complete);
            assert_eq!(covered.keys().collect::<Vec<_>>(), ["a"]);
        }
        Ok(())
    }

    #[test]
    fn head_remark_rejection_requires_a_pinned_person() -> TestResult<()> {
        for (kind, user, complete) in [
            (ActorKind::Person, "reviewer", true),
            (ActorKind::Person, "unpinned", false),
            (ActorKind::Agent, "reviewer", false),
        ] {
            let (review, covered) = grouped_packet(GroupCase {
                second: Second::RejectedRemark(kind, user),
                ..GroupCase::default()
            })?;
            assert!(review.advisory.is_empty());
            assert_eq!(review.complete, complete, "{kind:?} {user}");
            assert_eq!(covered.contains_key("c"), complete);
        }
        Ok(())
    }

    #[test]
    fn head_remark_stays_open_until_the_witnessed_edit_lands() -> TestResult<()> {
        let (review, covered) = grouped_packet(GroupCase {
            second: Second::EditedRemark,
            ..GroupCase::default()
        })?;
        assert!(review.advisory.is_empty());
        assert!(!review.complete);
        assert_eq!(covered.keys().collect::<Vec<_>>(), ["a"]);
        Ok(())
    }

    #[test]
    fn clean_fragment_cannot_supply_a_direct_sample() -> TestResult<()> {
        let (review, covered) = grouped_packet(GroupCase {
            second: Second::CleanSpan,
            sample_min: Some(2),
            ..GroupCase::default()
        })?;
        assert!(review.advisory.is_empty());
        assert!(!review.complete);
        assert_eq!(covered.keys().collect::<Vec<_>>(), ["a"]);
        Ok(())
    }

    #[test]
    fn weighted_queue_matches_table_impact_and_preserves_tie_order()
    -> Result<(), Box<dyn std::error::Error>> {
        let body = b"content";
        let digest = sha256_digest(body);
        let plan_bytes = serde_json::to_vec(&json!({
            "format": packet::PLAN_FORMAT,
            "id": "plan",
            "work_id": "work",
            "classes": [
                {"class": "sources", "kinds": ["source"], "reviewed": true, "floor": true, "admits": []},
                {"class": "plans", "kinds": ["policy"], "reviewed": false}
            ],
            "rules": [],
            "disclosure": {"default": "public", "minimum": []},
            "experimental": {"sampled": [], "units": false, "queue": "support_weight"}
        }))?;
        let packet_bytes = serde_json::to_vec(&json!({
            "format": packet::PACKET_FORMAT,
            "id": "weighted-example",
            "plan": "plan",
            "roots": ["top", "mid", "leaf-b", "leaf-a", "superseded"],
            "occurrences": [
                {"id": "plan", "kind": "policy", "role": packet::PLAN_ROLE, "path": "plan.json", "bytes": plan_bytes.len(), "sha256": sha256_digest(&plan_bytes), "disclosure": "public", "reader": {"reader_id": "declared", "names": []}},
                {"id": "top", "kind": "source", "role": "implementation", "path": "top.txt", "bytes": body.len(), "sha256": digest, "disclosure": "public", "reader": {"reader_id": "declared", "names": []}},
                {"id": "mid", "kind": "source", "role": "implementation", "path": "mid.txt", "bytes": body.len(), "sha256": digest, "disclosure": "public", "reader": {"reader_id": "declared", "names": []}},
                {"id": "leaf-b", "kind": "source", "role": "implementation", "path": "leaf-b.txt", "bytes": body.len(), "sha256": digest, "disclosure": "public", "reader": {"reader_id": "declared", "names": []}},
                {"id": "leaf-a", "kind": "source", "role": "implementation", "path": "leaf-a.txt", "bytes": body.len(), "sha256": digest, "disclosure": "public", "reader": {"reader_id": "declared", "names": []}},
                {"id": "superseded", "kind": "source", "role": "implementation", "path": "superseded.txt", "bytes": body.len(), "sha256": digest, "disclosure": "public", "reader": {"reader_id": "declared", "names": []}}
            ],
            "relations": [
                {"id": "r1", "carrier": "top", "source": "top", "relation": "depends_on", "target": "mid"},
                {"id": "r2", "carrier": "mid", "source": "mid", "relation": "depends_on", "target": "leaf-a"},
                {"id": "r3", "carrier": "top", "source": "top", "relation": "depends_on", "target": "leaf-b"},
                {"id": "r4", "carrier": "top", "source": "top", "relation": "supersedes", "target": "superseded"}
            ]
        }))?;
        let head = RecordRef {
            key: Key::parse("packet.json")?,
            byte_len: packet_bytes.len() as u64,
            sha256: sha256_hex(&packet_bytes),
            format: packet::PACKET_FORMAT.into(),
        };
        let limits = Limits::default();
        let set = ArtifactSet::new(
            &[
                SealedArtifact {
                    key: "packet.json",
                    bytes: &packet_bytes,
                },
                SealedArtifact {
                    key: "plan.json",
                    bytes: &plan_bytes,
                },
                SealedArtifact {
                    key: "top.txt",
                    bytes: body,
                },
                SealedArtifact {
                    key: "mid.txt",
                    bytes: body,
                },
                SealedArtifact {
                    key: "leaf-b.txt",
                    bytes: body,
                },
                SealedArtifact {
                    key: "leaf-a.txt",
                    bytes: body,
                },
                SealedArtifact {
                    key: "superseded.txt",
                    bytes: body,
                },
            ],
            limits.artifacts,
        )?;
        let review = review_set(&head, &set, None, &ReviewInputs::default(), &limits)?;
        // Impact weights: leaf-a -> {leaf-a, mid, top} = 3; mid -> {mid, top} = 2;
        // leaf-b -> {leaf-b, top} = 2; top -> {top} = 1; superseded -> {superseded} = 1
        // (supersedes carries no backward influence). Ties keep occurrence order.
        let pkt = packet::read_bound_packet(&head, &set, None, &limits)?;
        let table = packet::Table::of(&pkt, None);
        let mut expected = vec![
            "top".to_owned(),
            "mid".to_owned(),
            "leaf-b".to_owned(),
            "leaf-a".to_owned(),
            "superseded".to_owned(),
        ];
        expected.sort_by_key(|name| {
            let id = table.id(name).unwrap_or(0);
            std::cmp::Reverse(table.impact(&[id]).map_or(0, |v| v.len()))
        });
        assert_eq!(review.queue, expected);
        assert_eq!(
            review.queue,
            vec!["leaf-a", "mid", "leaf-b", "top", "superseded"]
        );
        Ok(())
    }
}
