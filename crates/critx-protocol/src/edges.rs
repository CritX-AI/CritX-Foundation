//! Binding roles are chosen by the field, never by the target's advertised format.
use crate::{
    codec::escape,
    model::{
        Actor, Claim, Condition, Context, CriticVerdict, Decision, Plan, Profile, Record,
        ReleaseAuthorizationV2, Run,
    },
};
use critx_wire::{Bytes, INVENTORY_FORMAT, RecordRef};

#[derive(Clone, Copy, Debug)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub enum EdgeRef<'a> {
    Raw(&'a Bytes),
    Typed(&'a RecordRef),
}
#[derive(Clone, Debug)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct FieldRole {
    pub pointer: String,
    pub expected: Option<&'static str>,
}

struct Edges<'a>(Vec<(FieldRole, EdgeRef<'a>)>);

impl<'a> Edges<'a> {
    fn typed(
        &mut self,
        pointer: impl Into<String>,
        r: &'a RecordRef,
        expected: Option<&'static str>,
    ) {
        self.0.push((
            FieldRole {
                pointer: pointer.into(),
                expected,
            },
            EdgeRef::Typed(r),
        ));
    }
    fn raw(&mut self, pointer: impl Into<String>, b: &'a Bytes) {
        self.0.push((
            FieldRole {
                pointer: pointer.into(),
                expected: None,
            },
            EdgeRef::Raw(b),
        ));
    }
    fn list(&mut self, pointer: &str, refs: &'a [RecordRef], expected: Option<&'static str>) {
        for (i, r) in refs.iter().enumerate() {
            self.typed(format!("{pointer}/{i}"), r, expected);
        }
    }
    fn raws(&mut self, pointer: &str, refs: &'a [Bytes]) {
        for (i, r) in refs.iter().enumerate() {
            self.raw(format!("{pointer}/{i}"), r);
        }
    }
    fn context(&mut self, c: &'a Context) {
        self.typed("/context/profile", &c.profile, Some(Profile::FORMAT));
        self.raw("/context/guidelines", &c.guidelines);
        self.raws("/context/rules", &c.rules);
        self.raws("/context/catalog", &c.catalog);
    }
    fn plan(&mut self, p: &'a Plan) {
        self.context(&p.context);
        self.raws("/scope/subjects", &p.scope.subjects);
        if let Some(r) = &p.predecessor {
            self.typed("/predecessor", r, Some(Plan::FORMAT));
        }
        self.list("/basis", p.basis.as_deref().unwrap_or_default(), None);
        for (i, t) in p.tailorings.iter().flatten().enumerate() {
            self.typed(format!("/tailorings/{i}/owner_ref"), &t.owner_ref, None);
        }
        for (i, r) in p.routes.iter().flatten().enumerate() {
            for (name, a) in [("author", &r.author), ("reviewer", &r.reviewer)] {
                if let Actor::Agent(a) = a {
                    self.raw(format!("/routes/{i}/{name}/family_map"), &a.family_map);
                }
            }
        }
        for (i, c) in p.criteria.iter().enumerate() {
            if let Condition::Element(e) = &c.condition {
                self.typed(format!("/criteria/{i}/condition/record"), &e.record, None);
            }
            if let Claim::Element(e) = &c.claim {
                self.typed(format!("/criteria/{i}/claim/record"), &e.record, None);
            }
            for (j, e) in c.goals.iter().flatten().enumerate() {
                self.typed(
                    format!("/criteria/{i}/goals/{j}/record"),
                    &e.record,
                    Some(crate::contracts::ASSURANCE_CASE_FORMAT),
                );
            }
            for (j, k) in c.checks.iter().enumerate() {
                let at = format!("/criteria/{i}/checks/{j}");
                self.raw(format!("{at}/definition"), &k.definition);
                self.typed(
                    format!("{at}/policy"),
                    &k.policy,
                    Some(crate::contracts::POLICY_FORMAT),
                );
                if let Some(r) = &k.mapping {
                    self.raw(format!("{at}/mapping"), r);
                }
            }
        }
    }
    fn round_answer(&mut self, a: &'a ReleaseAuthorizationV2) {
        self.typed("/decision", &a.decision, Some(Decision::FORMAT));
        self.typed(
            "/description",
            &a.description,
            Some("critx.release-description/1"),
        );
        self.typed("/candidate", &a.candidate, Some(INVENTORY_FORMAT));
        self.typed(
            "/argument",
            &a.argument,
            Some(crate::contracts::ASSURANCE_CASE_FORMAT),
        );
        if let Some(t) = &a.train {
            let expected = if t.format == "critx.release-train/2" {
                "critx.release-train/2"
            } else {
                "critx.release-train/1"
            };
            self.typed("/train", t, Some(expected));
        }
        self.raw("/environment/binding", &a.environment.binding);
        for (i, row) in a.members.iter().enumerate() {
            for (j, entry) in row.entries.iter().enumerate() {
                self.raw(format!("/members/{i}/entries/{j}"), entry);
            }
        }
    }
}

/// Enumerate the direct edges. Inventory members belong to their inventory, not this list.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn references(record: &Record) -> impl Iterator<Item = (FieldRole, EdgeRef<'_>)> {
    let mut edges = Edges(Vec::new());
    match record {
        Record::Profile(p) => {
            if let Some(r) = &p.extends {
                edges.typed("/extends", r, Some(Profile::FORMAT));
            }
            for (i, t) in p.tailorings.iter().flatten().enumerate() {
                edges.typed(format!("/tailorings/{i}/owner_ref"), &t.owner_ref, None);
            }
            for (i, d) in p.deferrals.iter().flatten().enumerate() {
                edges.typed(format!("/deferrals/{i}/owner_ref"), &d.owner_ref, None);
            }
        }
        Record::Plan(p) => edges.plan(p),
        Record::Run(r) => {
            if let Some(p) = &r.plan {
                edges.typed("/plan", p, Some(Plan::FORMAT));
            }
            if let Some(c) = &r.context {
                edges.context(c);
            }
            if let Some(v) = &r.dispatch_basis {
                edges.typed("/dispatch_basis", v, Some(CriticVerdict::FORMAT));
            }
            edges.typed("/inputs", &r.inputs, Some(INVENTORY_FORMAT));
            edges.raws("/outputs", &r.outputs);
            edges.raws("/subjects", r.subjects.as_deref().unwrap_or_default());
            edges.list(
                "/requirements",
                r.requirements.as_deref().unwrap_or_default(),
                Some("regen.requirement-set/1"),
            );
            edges.list("/native", r.native.as_deref().unwrap_or_default(), None);
        }
        Record::CriticVerdict(v) => {
            edges.typed("/plan", &v.plan, Some(Plan::FORMAT));
            edges.typed("/critic_run", &v.critic_run, Some(Run::FORMAT));
        }
        Record::Decision(d) => {
            edges.typed("/plan", &d.plan, Some(Plan::FORMAT));
            edges.typed("/snapshot", &d.snapshot, Some(INVENTORY_FORMAT));
            if let Some(p) = &d.predecessor {
                edges.typed("/predecessor", p, Some(Decision::FORMAT));
            }
            if let Some(b) = &d.owner_input {
                edges.raw("/owner_input", b);
            }
            for (id, res) in &d.results {
                for (i, r) in res.support.iter().enumerate() {
                    edges.typed(format!("/results/{}/support/{i}", escape(id)), r, None);
                }
            }
        }
        Record::ReleaseAuthorization(a) => {
            edges.typed("/decision", &a.decision, Some(Decision::FORMAT));
            edges.typed("/candidate", &a.candidate, Some(INVENTORY_FORMAT));
            edges.typed(
                "/argument",
                &a.argument,
                Some(crate::contracts::ASSURANCE_CASE_FORMAT),
            );
            if let Some(t) = &a.train {
                edges.typed("/train", t, Some("critx.release-train/1"));
            }
            edges.raw("/instruction", &a.instruction);
        }
        Record::ReleaseAuthorizationV2(a) => edges.round_answer(a),
    }
    edges.0.into_iter()
}
