//! Invariants over one record, independent of environment or policy.
use crate::{
    Code, P, Refusal,
    codec::escape,
    model::{
        Basis, Claim, Context, Decision, Orchestration, Outcome, Plan, Profile, Record,
        ReleaseType, RiskClass, Role, Run, State, Status, Tailoring, Verdict,
    },
};
use critx_wire::Key;
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn require(ok: bool, pointer: impl Into<String>) -> P<()> {
    if ok {
        Ok(())
    } else {
        Err(Refusal::new(Code::InvalidRelationship, None, pointer))
    }
}
fn distinct<T: Ord>(xs: impl IntoIterator<Item = T>) -> bool {
    let mut seen = BTreeSet::new();
    xs.into_iter().all(|x| seen.insert(x))
}
fn numbered(s: &str) -> bool {
    s.as_bytes()
        .first()
        .is_some_and(|c| matches!(c, b'1'..=b'9'))
        && s.bytes().all(|c| c.is_ascii_digit())
}
fn criterion_id(s: &str) -> bool {
    s.strip_prefix("AC-").is_some_and(numbered)
        || s.strip_prefix("REQ-")
            .and_then(|s| s.split_once('-'))
            .is_some_and(|(unit, n)| {
                unit.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
                    && unit
                        .bytes()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
                    && numbered(n)
            })
}
fn header(work: &str, id: &str) -> P<()> {
    for (s, p) in [(work, "/work_id"), (id, "/id")] {
        require(
            critx_wire::validate_identifier(s, p).is_ok() && !matches!(s, "." | ".."),
            p,
        )?;
    }
    Ok(())
}
fn graph(rows: &[Orchestration]) -> P<()> {
    let mut counts = BTreeMap::new();
    let mut dependents: BTreeMap<&Key, Vec<&Key>> = BTreeMap::new();
    for (i, row) in rows.iter().enumerate() {
        require(
            !row.owner.trim().is_empty() && !row.recovery.trim().is_empty(),
            format!("/orchestration/{i}"),
        )?;
        require(
            counts.insert(&row.output, row.needs.len()).is_none(),
            format!("/orchestration/{i}/output"),
        )?;
        for dep in &row.needs {
            dependents.entry(dep).or_default().push(&row.output);
        }
    }
    let mut ready: Vec<_> = counts
        .iter()
        .filter_map(|(k, n)| (*n == 0).then_some(*k))
        .collect();
    let mut done = 0;
    while let Some(k) = ready.pop() {
        done += 1;
        for output in dependents.get(k).into_iter().flatten() {
            if let Some(n) = counts.get_mut(output) {
                *n -= 1;
                if *n == 0 {
                    ready.push(output);
                }
            }
        }
    }
    require(done == rows.len(), "/orchestration")
}
fn context(c: &Context) -> P<()> {
    require(
        c.release_type != ReleaseType::Release || c.risk_class == RiskClass::Severe,
        "/context/risk_class",
    )?;
    let rules: BTreeSet<_> = c.rules.iter().map(|b| &b.key).collect();
    require(
        c.catalog.iter().all(|b| !rules.contains(&b.key)),
        "/context/catalog",
    )
}
fn tailorings(rows: &[Tailoring]) -> P<()> {
    for (i, t) in rows.iter().enumerate() {
        let justified = t.reason.strip_prefix("J-").and_then(|s| s.split_once(": "));
        let field = if t.scope.is_empty() {
            "scope"
        } else if !justified.is_some_and(|(class, reason)| {
            class
                .split('-')
                .all(|word| !word.is_empty() && word.bytes().all(|c| c.is_ascii_uppercase()))
                && !reason.trim().is_empty()
        }) {
            "reason"
        } else if t.revisit.trim().is_empty() {
            "revisit"
        } else {
            continue;
        };
        return Err(Refusal::new(
            Code::InvalidRelationship,
            None,
            format!("/tailorings/{i}/{field}"),
        ));
    }
    Ok(())
}
fn plan(p: &Plan) -> P<()> {
    header(&p.work_id, &p.id)?;
    context(&p.context)?;
    require(
        (p.revision.get() > 1) == p.predecessor.is_some(),
        "/predecessor",
    )?;
    require(!p.objective.trim().is_empty(), "/objective")?;
    require(!p.domain_owner.trim().is_empty(), "/domain_owner")?;
    tailorings(p.tailorings.as_deref().unwrap_or_default())?;
    let subjects: BTreeSet<_> = p.scope.subjects.iter().map(|b| &b.key).collect();
    let outputs: BTreeSet<_> = p.scope.outputs.iter().collect();
    require(subjects.len() == p.scope.subjects.len(), "/scope/subjects")?;
    require(outputs.len() == p.scope.outputs.len(), "/scope/outputs")?;
    let mut ids = BTreeSet::new();
    for (i, c) in p.criteria.iter().enumerate() {
        let at = format!("/criteria/{i}");
        require(criterion_id(&c.id) && ids.insert(&c.id), format!("{at}/id"))?;
        require(
            subjects.contains(&c.subject) || outputs.contains(&c.subject),
            format!("{at}/subject"),
        )?;
        require(
            distinct(c.checks.iter().map(|k| &k.id)),
            format!("{at}/checks"),
        )?;
        require(
            c.basis == Basis::Evidence || c.checks.is_empty(),
            format!("{at}/basis"),
        )?;
        if let Claim::Technical(t) = &c.claim {
            require(
                !t.property.trim().is_empty(),
                format!("{at}/claim/property"),
            )?;
            require(!t.domain.trim().is_empty(), format!("{at}/claim/domain"))?;
            require(
                !t.targets.is_empty() && t.targets.iter().all(|s| !s.trim().is_empty()),
                format!("{at}/claim/targets"),
            )?;
        }
    }
    if let Some(rows) = &p.orchestration {
        graph(rows)?;
        require(
            rows.iter().all(|r| outputs.contains(&r.output)),
            "/orchestration",
        )?;
    }
    if let Some(r) = &p.release {
        require(!r.scope.trim().is_empty(), "/release/scope")?;
        require(
            (r.scope == "combined") == r.train.is_some(),
            "/release/train",
        )?;
        let mut roles = BTreeSet::new();
        for (key, name) in [(&r.candidate, "candidate"), (&r.argument, "argument")]
            .into_iter()
            .chain(r.train.iter().map(|k| (k, "train")))
        {
            require(
                outputs.contains(key) && roles.insert(key),
                format!("/release/{name}"),
            )?;
        }
        require(p.cells.is_some(), "/cells")?;
    }
    if let Some(cells) = &p.cells {
        require(distinct(cells.iter().map(|c| &c.id)), "/cells")?;
        for (i, c) in cells.iter().enumerate() {
            require(
                !c.units.is_empty() && distinct(&c.units),
                format!("/cells/{i}/units"),
            )?;
        }
    }
    Ok(())
}
fn round_identifier(value: &Key, at: impl Into<String>) -> P<()> {
    require(
        critx_wire::validate_identifier(value.as_str(), "identifier").is_ok(),
        at,
    )
}
fn shortest_time<'a>(value: &'a crate::UtcTime, at: &str) -> P<&'a str> {
    let text = value.as_str();
    require(!text.contains('.') || !text.ends_with("0Z"), at)?;
    Ok(text)
}
fn round_times(a: &crate::ReleaseAuthorizationV2) -> P<()> {
    let answered = shortest_time(&a.answered_at, "/answered_at")?;
    if a.said_at.is_none() && a.expires.is_none() {
        return Ok(());
    }
    let answered = critx_wire::parse_utc_micros(answered, "answered_at")?;
    if let Some(said) = &a.said_at {
        let said = shortest_time(said, "/said_at")?;
        require(
            critx_wire::parse_utc_micros(said, "said_at")? <= answered,
            "/said_at",
        )?;
    }
    if let Some(expires) = &a.expires {
        let expires = shortest_time(expires, "/expires")?;
        require(
            critx_wire::parse_utc_micros(expires, "expires")? >= answered,
            "/expires",
        )?;
    }
    Ok(())
}
fn round_scope(a: &crate::ReleaseAuthorizationV2) -> P<()> {
    require(!a.members.is_empty(), "/members")?;
    let mut previous = None;
    for (i, row) in a.members.iter().enumerate() {
        round_identifier(&row.step, format!("/members/{i}/step"))?;
        require(
            previous.is_none_or(|step| step < &row.step),
            format!("/members/{i}/step"),
        )?;
        previous = Some(&row.step);
        require(
            !row.entries.is_empty()
                && row
                    .entries
                    .windows(2)
                    .all(|pair| matches!(pair, [left, right] if left.key < right.key)),
            format!("/members/{i}/entries"),
        )?;
    }
    if let crate::CorrectionTerms::Listed(terms) = &a.corrections {
        round_identifier(&terms.clause, "/corrections/clause")?;
        require(!terms.matches.is_empty(), "/corrections/matches")?;
        let mut previous = None;
        for (i, m) in terms.matches.iter().enumerate() {
            let at = format!("/corrections/matches/{i}");
            for (field, value) in [
                ("change", &m.change),
                ("step", &m.step),
                ("destination", &m.destination),
                ("audience", &m.audience),
            ] {
                round_identifier(value, format!("{at}/{field}"))?;
            }
            require(
                a.members
                    .binary_search_by(|row| row.step.cmp(&m.step))
                    .is_ok(),
                format!("{at}/step"),
            )?;
            require(
                semver::Version::parse(&m.version).is_ok(),
                format!("{at}/version"),
            )?;
            let key = (
                &m.change,
                &m.step,
                m.version.as_str(),
                &m.destination,
                &m.audience,
            );
            require(previous.is_none_or(|prev| prev < key), at)?;
            previous = Some(key);
        }
    }
    Ok(())
}
pub(super) fn round_answer(a: &crate::ReleaseAuthorizationV2) -> P<()> {
    header(&a.work_id, &a.id)?;
    require(a.revision.get() == 1, "/revision")?;
    for (r, expected, p) in [
        (
            &a.description,
            "critx.release-description/1",
            "/description",
        ),
        (&a.decision, Decision::FORMAT, "/decision"),
        (&a.candidate, critx_wire::INVENTORY_FORMAT, "/candidate"),
        (
            &a.argument,
            crate::contracts::ASSURANCE_CASE_FORMAT,
            "/argument",
        ),
    ] {
        require(r.format == expected, p)?;
    }
    if let Some(t) = &a.train {
        require(
            matches!(
                t.format.as_str(),
                "critx.release-train/1" | "critx.release-train/2"
            ),
            "/train",
        )?;
    }
    round_identifier(&a.round, "/round")?;
    require(!a.authority.trim().is_empty(), "/authority")?;
    require(!a.instruction.trim().is_empty(), "/instruction")?;
    require(
        a.said_at.is_some() == (a.channel == crate::AnswerChannel::Conversation),
        "/said_at",
    )?;
    require(
        a.session.is_some() == (a.channel == crate::AnswerChannel::LocalSession),
        "/session",
    )?;
    if let Some(session) = &a.session {
        round_identifier(session, "/session")?;
    }
    round_times(a)?;
    round_scope(a)
}
fn profile(p: &Profile) -> P<()> {
    let bytes = p.name.as_bytes();
    require(
        bytes.first().is_some_and(u8::is_ascii_lowercase)
            && p.name.split('-').all(|s| {
                !s.is_empty()
                    && s.bytes()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            }),
        "/name",
    )?;
    require(semver::Version::parse(&p.version).is_ok(), "/version")?;
    if p.extends.is_none() {
        require(
            p.defaults.as_ref().is_some_and(|d| {
                d.risk_class.is_some() && d.rigor.is_some() && d.release_type.is_some()
            }),
            "/defaults",
        )?;
        require(p.steps.is_some(), "/steps")?;
    }
    tailorings(p.tailorings.as_deref().unwrap_or_default())?;
    for (i, d) in p.deferrals.iter().flatten().enumerate() {
        require(!d.scope.is_empty(), format!("/deferrals/{i}/scope"))?;
        for (s, name) in [
            (&d.activity, "activity"),
            (&d.reason, "reason"),
            (&d.target_release, "target_release"),
            (&d.trigger, "trigger"),
        ] {
            require(!s.trim().is_empty(), format!("/deferrals/{i}/{name}"))?;
        }
    }
    Ok(())
}
fn run(r: &Run) -> P<()> {
    header(&r.work_id, &r.id)?;
    require(r.revision.get() == 1, "/revision")?;
    require(r.plan.is_some() != r.context.is_some(), "/context")?;
    require(
        r.plan.is_none() || (r.requirements.is_none() && r.subjects.is_none()),
        "/context",
    )?;
    if let Some(c) = &r.context {
        context(c)?;
    }
    require(r.cell_id.is_some() == r.stage_id.is_some(), "/stage_id")?;
    require(
        r.dispatch_basis.is_none() || r.plan.is_some(),
        "/dispatch_basis",
    )?;
    require(
        r.role == Role::Delegate || r.selection.is_some(),
        "/selection",
    )?;
    require(
        r.role == Role::Delegate
            || !matches!(r.outcome, Outcome::Completed | Outcome::Failed)
            || r.tool_receipt.is_some(),
        "/tool_receipt",
    )?;
    require(distinct(r.outputs.iter().map(|b| &b.key)), "/outputs")?;
    require(
        r.role != Role::Delegate || r.native.as_ref().is_some_and(|n| !n.is_empty()),
        "/native",
    )
}
fn decision(d: &Decision) -> P<()> {
    header(&d.work_id, &d.id)?;
    require(d.revision.get() <= 2, "/revision")?;
    require(
        (d.revision.get() == 2) == d.predecessor.is_some(),
        "/predecessor",
    )?;
    require(
        d.predecessor.is_some() == d.owner_input.is_some(),
        "/owner_input",
    )?;
    require(!d.reason.trim().is_empty(), "/reason")?;
    for (id, r) in &d.results {
        let at = format!("/results/{}", escape(id));
        require(criterion_id(id), &at)?;
        if r.status == Status::AcceptedOnEvidence {
            require(
                r.support
                    .iter()
                    .any(|s| s.format == crate::contracts::EXAMINATION_FORMAT),
                format!("{at}/support"),
            )?;
        }
        if matches!(r.status, Status::AcceptedByOwner | Status::RejectedByOwner) {
            require(d.predecessor.is_some(), format!("{at}/status"))?;
        }
    }
    let has = |s| d.results.values().any(|r| r.status == s);
    require(
        match d.state {
            State::Fulfilled => d.results.values().all(|r| {
                matches!(
                    r.status,
                    Status::AcceptedOnEvidence | Status::AcceptedByOwner
                )
            }),
            State::AwaitingAcceptance => {
                has(Status::Pending) && !has(Status::Unmet) && !has(Status::RejectedByOwner)
            }
            State::Rejected => {
                has(Status::RejectedByOwner) && !has(Status::Pending) && !has(Status::Unmet)
            }
            State::Blocked | State::Unfulfilled => d.predecessor.is_none(),
        },
        "/state",
    )
}
pub(super) fn local(record: &Record) -> P<()> {
    match record {
        Record::Plan(p) => plan(p),
        Record::Profile(p) => profile(p),
        Record::Run(r) => run(r),
        Record::CriticVerdict(v) => {
            header(&v.work_id, &v.id)?;
            require(v.revision.get() == 1, "/revision")?;
            require(
                (v.verdict == Verdict::Approve || !v.findings.is_empty())
                    && distinct(v.findings.iter().map(|f| &f.id)),
                "/findings",
            )
        }
        Record::Decision(d) => decision(d),
        Record::ReleaseAuthorizationV2(a) => round_answer(a),
        Record::ReleaseAuthorization(a) => {
            header(&a.work_id, &a.id)?;
            require(a.revision.get() == 1, "/revision")?;
            require(!a.owner.trim().is_empty(), "/owner")?;
            for (s, p) in [
                (&a.effect.action, "action"),
                (&a.effect.destination, "destination"),
                (&a.effect.audience, "audience"),
            ] {
                require(!s.trim().is_empty(), format!("/effect/{p}"))?;
            }
            Ok(())
        }
    }
}
