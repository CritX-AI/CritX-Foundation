//! Relate current judgements to one externally selected delivery dispatch. No policy or I/O.
use super::{
    Actor, ArtifactSet, Bytes, Code, Error, FORMAT, Judgement, LOCATION_BUDGET, Limits, Origin,
    RecordRef, Requirements, Review, Sha256Hex, Unit, Verdict,
    check::{contains_revision, unit_matches},
    decode, decode_shape,
    locate::{SubjectIndex, charge},
    validate,
};
use crate::{Outcome, Record, Role, Run};
use critx_wire::{Digest, parse_bounded_json, read_bound_inventory};
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, btree_map::Entry},
    sync::Arc,
};

/// A reason is local to the (unit, origin); it does not remove another origin's finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoWitness {
    AnotherRun,
    AmbiguousOrigin,
    NoAdmission,
    SourceMismatch,
    UnsupportedAnswer,
    StaleUnit,
    Limit,
}
impl NoWitness {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::AnotherRun => "another_run",
            Self::AmbiguousOrigin => "ambiguous_origin",
            Self::NoAdmission => "no_admission",
            Self::SourceMismatch => "source_mismatch",
            Self::UnsupportedAnswer => "unsupported_answer",
            Self::StaleUnit => "stale_unit",
            Self::Limit => "limit",
        }
    }
}

/// Bindings shared by all witnessed judgements of this run.
#[derive(Debug, PartialEq, Eq)]
pub struct ReviewRun {
    pub review: RecordRef,
    pub run: RecordRef,
    pub receipt: RecordRef,
    pub admission: RecordRef,
    pub source: RecordRef,
    pub answer: Bytes,
    pub provider: String,
    pub model: String,
}
#[derive(Debug, PartialEq, Eq)]
pub struct RouteWitness {
    pub index: usize,
    pub route: Arc<ReviewRun>,
    pub revision: Bytes,
    pub item_sha256: Sha256Hex,
    pub verdict: Verdict,
}
/// Keys are (unit ID, origin ID) within the selected review.
pub type RouteRows = BTreeMap<(String, String), Result<RouteWitness, NoWitness>>;

// The native admission body is a journal statement without a format member. Its pin
// supplies the type. Compare required, typed fields; two absent fields must not agree.
#[derive(Deserialize, PartialEq, Eq)]
struct Dispatch {
    role: String,
    run: String,
    plan: RecordRef,
    admission_sha256: Digest,
    policy_sha256: Digest,
    executable_sha256: Sha256Hex,
}
#[derive(Deserialize)]
struct Admission {
    work: String,
    #[serde(flatten)]
    dispatch: Dispatch,
}
#[derive(Deserialize)]
struct Observed {
    provider: String,
    model: String,
    basis: String,
}
#[derive(Deserialize)]
struct Receipt {
    format: String,
    admission: RecordRef,
    inputs: RecordRef,
    answer: Bytes,
    observed: Observed,
    #[serde(flatten)]
    dispatch: Dispatch,
}

impl Receipt {
    fn origin_run<'a>(
        &self,
        o: &'a Origin,
        actor: &Actor,
        receipt: &RecordRef,
    ) -> Result<&'a RecordRef, NoWitness> {
        let agent = o.agent.as_ref().ok_or(NoWitness::NoAdmission)?;
        if agent.route_receipt.as_ref() != Some(receipt) {
            return Err(NoWitness::NoAdmission);
        }
        if o.run_id != self.dispatch.run
            || agent.model != self.observed.model
            || actor
                .user
                .strip_prefix(&self.observed.provider)
                .and_then(|s| s.strip_prefix('/'))
                != Some(self.observed.model.as_str())
        {
            return Err(NoWitness::AnotherRun);
        }
        if o.source != self.inputs {
            return Err(NoWitness::SourceMismatch);
        }
        agent.run.as_ref().ok_or(NoWitness::AnotherRun)
    }
}

fn reason(code: Code, otherwise: NoWitness) -> NoWitness {
    if code == Code::Limit {
        NoWitness::Limit
    } else {
        otherwise
    }
}
struct Reader<'a, 'b> {
    set: &'a ArtifactSet<'b>,
    limits: &'a Limits,
    left: usize,
}
impl Reader<'_, '_> {
    fn review(&mut self, pin: &RecordRef) -> Result<Review, Error> {
        if pin.format != FORMAT {
            return Err(Error::new(
                Code::UnsupportedFormat,
                Some(pin.key.clone()),
                "/format",
            ));
        }
        self.reserve(pin.byte_len)
            .map_err(|_exhausted| Error::new(Code::Limit, Some(pin.key.clone()), ""))?;
        decode(self.set.bind(pin)?, self.limits)
    }
    fn reserve(&mut self, len: u64) -> Result<(), NoWitness> {
        let n = usize::try_from(len).map_err(|_overflow| NoWitness::Limit)?;
        if n > self.limits.json.max_bytes {
            return Err(NoWitness::Limit);
        }
        charge(&mut self.left, n).map_err(|_exhausted| NoWitness::Limit)
    }
    fn json<T: serde::de::DeserializeOwned>(&mut self, pin: &RecordRef) -> Result<T, NoWitness> {
        self.reserve(pin.byte_len)?;
        let bytes = self
            .set
            .bind(pin)
            .map_err(|e| reason(Error::from(e).code, NoWitness::NoAdmission))?;
        let value = parse_bounded_json(bytes, self.limits.json)
            .map_err(|e| reason(Error::from(e).code, NoWitness::NoAdmission))?;
        decode_shape(value).map_err(|e| reason(e.code, NoWitness::NoAdmission))
    }
    fn dispatch(
        &mut self,
        review: &Review,
        admission: &RecordRef,
        receipt: &RecordRef,
    ) -> Result<Receipt, NoWitness> {
        if admission.format != "critx.critic-admission/1"
            || receipt.format != "critx.delegation-run/1"
        {
            return Err(NoWitness::NoAdmission);
        }
        let a: Admission = self.json(admission)?;
        let r: Receipt = self.json(receipt)?;
        if r.format != receipt.format
            || r.admission != *admission
            || a.work != review.work_id
            || r.dispatch != a.dispatch
            || r.dispatch.role != "review"
            || Some(&r.dispatch.plan) != review.scope.plan.as_ref()
            || r.observed.basis != "observed"
            || r.observed.provider.is_empty()
            || r.observed.model.is_empty()
        {
            return Err(NoWitness::NoAdmission);
        }
        Ok(r)
    }
    fn run(
        &mut self,
        pin: &RecordRef,
        review: &Review,
        r: &Receipt,
        receipt: &RecordRef,
    ) -> Result<(), NoWitness> {
        self.reserve(pin.byte_len)?;
        let body = self
            .set
            .bind(pin)
            .map_err(|e| reason(Error::from(e).code, NoWitness::AnotherRun))?;
        let Record::Run(run) = crate::decode(Run::FORMAT, body, self.limits)
            .map_err(|e| reason(e.code, NoWitness::AnotherRun))?
        else {
            return Err(NoWitness::AnotherRun);
        };
        let mut receipts = run
            .native
            .iter()
            .flatten()
            .filter(|n| n.format == receipt.format);
        if run.id != r.dispatch.run
            || run.work_id != review.work_id
            || run.revision.get() != 1
            || run.context.is_some()
            || run.plan != review.scope.plan
            || run.role != Role::Delegate
            || run.activity != "review"
            || run.outcome != Outcome::Completed
            || receipts.next() != Some(receipt)
            || receipts.next().is_some()
        {
            return Err(NoWitness::AnotherRun);
        }
        if run.inputs != r.inputs {
            return Err(NoWitness::SourceMismatch);
        }
        let mut answers = run.outputs.iter().filter(|b| b.key == r.answer.key);
        if answers.next() != Some(&r.answer)
            || answers.next().is_some()
            || run
                .tool_receipt
                .as_ref()
                .and_then(|t| t.outputs.get("answer"))
                .is_some_and(|keys| keys.as_slice() != std::slice::from_ref(&r.answer.key))
        {
            return Err(NoWitness::UnsupportedAnswer);
        }
        Ok(())
    }
    fn origin_runs<'a>(
        &mut self,
        review: &'a Review,
        dispatch: &Receipt,
        receipt: &RecordRef,
        include: impl Fn(&Origin) -> bool,
    ) -> BTreeMap<&'a str, Result<&'a RecordRef, NoWitness>> {
        let actors: BTreeMap<_, _> = review.actors.iter().map(|a| (a.id.as_str(), a)).collect();
        let mut first = None;
        let mut ambiguous = false;
        let mut limited = false;
        let mut runs = BTreeMap::new();
        for o in review.origins.iter().filter(|o| include(o)) {
            let resolved = (|| {
                let actor = actors.get(o.actor.as_str()).ok_or(NoWitness::AnotherRun)?;
                let run = dispatch.origin_run(o, actor, receipt)?;
                if first != Some(run) {
                    self.run(run, review, dispatch, receipt)?;
                }
                ambiguous |= first.is_some();
                first.get_or_insert(run);
                Ok(run)
            })();
            limited |= resolved == Err(NoWitness::Limit);
            runs.insert(o.id.as_str(), resolved);
        }
        // An unchecked candidate cannot establish that the successful one is unique.
        if ambiguous || limited {
            let reason = if ambiguous {
                NoWitness::AmbiguousOrigin
            } else {
                NoWitness::Limit
            };
            for resolved in runs.values_mut().filter(|r| r.is_ok()) {
                *resolved = Err(reason);
            }
        }
        runs
    }
    fn answers(
        &mut self,
        answer: &Bytes,
    ) -> Result<BTreeMap<String, Option<Judgement>>, NoWitness> {
        self.reserve(answer.byte_len)?;
        let bytes = self
            .set
            .bind_bytes(answer)
            .map_err(|e| reason(Error::from(e).code, NoWitness::UnsupportedAnswer))?;
        let Value::Array(rows) = parse_bounded_json(bytes, self.limits.json)
            .map_err(|e| reason(Error::from(e).code, NoWitness::UnsupportedAnswer))?
        else {
            return Err(NoWitness::UnsupportedAnswer);
        };
        let mut out = BTreeMap::new();
        for mut row in rows {
            // The caller supplies origin, never the answer. Reuse the closed judgement reader.
            if row
                .as_object_mut()
                .ok_or(NoWitness::UnsupportedAnswer)?
                .insert("origin".into(), Value::String(String::new()))
                .is_some()
            {
                return Err(NoWitness::UnsupportedAnswer);
            }
            let j: Judgement =
                decode_shape(row).map_err(|e| reason(e.code, NoWitness::UnsupportedAnswer))?;
            match out.entry(j.unit.clone()) {
                Entry::Vacant(slot) => {
                    slot.insert(Some(j));
                }
                Entry::Occupied(mut slot) if slot.get().as_ref() != Some(&j) => {
                    slot.insert(None);
                }
                Entry::Occupied(_) => (),
            }
        }
        Ok(out)
    }
}

/// Examine one admission/receipt pair selected independently of the review. An empty
/// or unbound route earns no witness. Historical rows do not replace a current row.
///
/// # Errors
/// The selected review cannot be bound or decoded, requirements are invalid, or the
/// review/current-unit join exceeds its budget. Route-body failures are row reasons.
pub fn route_witnesses(
    review: &RecordRef,
    requirements: &Requirements,
    set: &ArtifactSet<'_>,
    admission: &RecordRef,
    receipt: &RecordRef,
    limits: &Limits,
) -> Result<RouteRows, Error> {
    examine_rows(review, requirements, set, admission, receipt, limits, None)
}

/// Compare only the judgement rows selected by the caller against the dispatch answer.
/// Only origins with selected rows participate in dispatch uniqueness on this host path.
///
/// # Errors
/// Returns the same binding, requirement and budget errors as [`route_witnesses`].
pub fn route_witnesses_for(
    review: &RecordRef,
    requirements: &Requirements,
    set: &ArtifactSet<'_>,
    admission: &RecordRef,
    receipt: &RecordRef,
    limits: &Limits,
    selected_row: impl Fn(usize) -> bool,
) -> Result<RouteRows, Error> {
    examine_rows(
        review,
        requirements,
        set,
        admission,
        receipt,
        limits,
        Some(&selected_row),
    )
}

fn examine_rows(
    review: &RecordRef,
    requirements: &Requirements,
    set: &ArtifactSet<'_>,
    admission: &RecordRef,
    receipt: &RecordRef,
    limits: &Limits,
    selected_row: Option<&dyn Fn(usize) -> bool>,
) -> Result<RouteRows, Error> {
    let mut reader = Reader {
        set,
        limits,
        left: LOCATION_BUDGET,
    };
    let r = reader.review(review)?;
    let selected = current_units(&r, requirements, &mut reader)?;
    let mut rows = RouteRows::new();
    let mut current = BTreeMap::new();
    for (i, j) in r
        .judgements
        .iter()
        .enumerate()
        .filter(|(i, _)| selected_row.is_none_or(|select| select(*i)))
    {
        let key = (j.unit.as_str(), j.origin.as_str());
        let slot = current.entry(key).or_insert(None);
        if let Some(u) = selected.get(j.unit.as_str())
            && j.revision == u.anchor.revision
            && j.item_sha256 == u.item_sha256
        {
            *slot = Some((i, j, *u));
        }
    }
    let dispatch = reader.dispatch(&r, admission, receipt).map(|d| {
        let origins: std::collections::BTreeSet<_> =
            current.keys().map(|(_, origin)| *origin).collect();
        let runs = reader.origin_runs(&r, &d, receipt, |o| {
            selected_row.is_none() || origins.contains(o.id.as_str())
        });
        (d, runs)
    });
    let mut shared = None;
    let mut sources = None;
    let mut answers = None;
    for ((unit, origin), entry) in current {
        let witness = (|| {
            let (index, j, u) = entry.ok_or(NoWitness::StaleUnit)?;
            let (delivery, runs) = dispatch.as_ref().map_err(|e| *e)?;
            let run = runs.get(origin).copied().ok_or(NoWitness::AnotherRun)??;
            let route = shared.get_or_insert_with(|| {
                Arc::new(ReviewRun {
                    review: review.clone(),
                    run: run.clone(),
                    receipt: receipt.clone(),
                    admission: admission.clone(),
                    source: delivery.inputs.clone(),
                    answer: delivery.answer.clone(),
                    provider: delivery.observed.provider.clone(),
                    model: delivery.observed.model.clone(),
                })
            });
            // A selected receipt designates exactly one input inventory and one answer.
            let inventory = sources
                .get_or_insert_with(|| {
                    reader.reserve(route.source.byte_len)?;
                    Ok(read_bound_inventory(&route.source, set, limits)
                        .map_err(|e| reason(Error::from(e).code, NoWitness::SourceMismatch))?
                        .into_iter()
                        .map(|b| (b.key.clone(), b))
                        .collect())
                })
                .as_ref()
                .map_err(|e| *e)?;
            if !contains_revision(inventory, &u.subject, &j.revision) {
                return Err(NoWitness::SourceMismatch);
            }
            let rows = answers
                .get_or_insert_with(|| reader.answers(&route.answer))
                .as_ref()
                .map_err(|e| *e)?;
            let a = rows
                .get(unit)
                .and_then(Option::as_ref)
                .ok_or(NoWitness::UnsupportedAnswer)?;
            if a.revision != j.revision
                || a.item_sha256 != j.item_sha256
                || a.verdict != j.verdict
                || a.remarks != j.remarks
                || a.note != j.note
            {
                return Err(NoWitness::UnsupportedAnswer);
            }
            Ok(RouteWitness {
                index,
                route: Arc::clone(route),
                revision: j.revision.clone(),
                item_sha256: j.item_sha256.clone(),
                verdict: j.verdict,
            })
        })();
        rows.insert((unit.to_owned(), origin.to_owned()), witness);
    }
    Ok(rows)
}

fn current_units<'a>(
    r: &'a Review,
    req: &Requirements,
    reader: &mut Reader<'_, '_>,
) -> Result<BTreeMap<&'a str, &'a Unit>, Error> {
    let mut expected = BTreeMap::new();
    if req.units.len() > reader.limits.json.max_container_entries {
        return Err(Error::new(Code::Limit, None, "/requirements/units"));
    }
    for (i, row) in req.units.iter().enumerate() {
        let u = &row.unit;
        validate::require(
            u.subject == u.anchor.document
                && validate::valid_target(&u.anchor.target, &u.anchor.revision)
                && expected.insert(u.id.as_str(), u).is_none(),
            format!("/requirements/units/{i}"),
        )?;
    }
    let mut matched = BTreeMap::new();
    let mut originals = BTreeMap::new();
    for u in &r.units {
        let Some(req) = expected.get(u.id.as_str()) else {
            continue;
        };
        let b = &u.anchor.revision;
        if let Entry::Vacant(slot) = originals.entry(&b.key) {
            if let Ok(bytes) = reader.set.get(&b.key)
                && bytes.len() as u64 == b.byte_len
            {
                charge(&mut reader.left, bytes.len())?;
            }
            slot.insert(reader.set.bind_bytes(b).ok().map(SubjectIndex::new));
        }
        if let Some(Some(body)) = originals.get(&b.key)
            && unit_matches(u, req, body, &mut reader.left)?
        {
            matched.insert(u.id.as_str(), u);
        }
    }
    Ok(matched)
}
