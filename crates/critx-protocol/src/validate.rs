//! Validate only the supplied originals and caller-selected views. Implements: FND-01, FND-05.
use crate::{
    Code, P, Refusal,
    codec::{decode_with_budget, escape, typed},
    edges::{EdgeRef, FieldRole, references},
    encode,
    model::{
        Basis, Context, CriticAnswer, CriticVerdict, Decision, Defaults, Outcome, Plan, Profile,
        Record, ReleaseAuthorization, ReleaseAuthorizationV2, ReleaseType, RiskClass, Role, Run,
        State, Status, Step, Verdict,
    },
    rules::{local, require},
};
use critx_wire::{
    ArtifactSet, Bytes, INVENTORY_FORMAT, Key, Limits, RecordRef, Sha256Hex,
    parse_bounded_json_with_budget, read_bound_inventory_with_budget, sha256_hex,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub enum ViewId {
    Baseline(Key),
    Attempt(Key),
    AttemptInputs(Key),
    Delivery,
}
/// Plan and attempt views are indexed by immutable record key, not mutable work ID.
#[derive(Debug, Default)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct BindingViews<'a> {
    pub sets: BTreeMap<ViewId, ArtifactSet<'a>>,
    /// Known siblings in the delivery view; inventory leaves are never discovered as records.
    pub other_decisions: Vec<RecordRef>,
    pub other_plans: Vec<RecordRef>,
    pub other_verdicts: Vec<RecordRef>,
}
#[derive(Debug)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct BoundEdge {
    pub source: Key,
    pub view: ViewId,
    pub role: FieldRole,
    pub reference: RecordRef,
}
#[derive(Debug)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Checked<T> {
    pub record: T,
    pub raw_sha256: Sha256Hex,
    pub canonical_sha256: Sha256Hex,
    pub bound_only: Vec<BoundEdge>,
    /// Effective rules when the entry is a profile.
    pub resolved_profile: Option<ResolvedProfile>,
}

#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct ResolvedProfile {
    pub defaults: Defaults,
    /// Installed release-root minimum; independent of overlaid defaults.
    pub risk_floor: Option<RiskClass>,
    pub steps: BTreeMap<Step, bool>,
    pub path_floors: BTreeMap<String, RiskClass>,
    pub checks: BTreeSet<String>,
}

type Location = (ViewId, Key);
type Records = BTreeMap<Location, (Sha256Hex, Rc<Record>)>;
struct PlanChain {
    baseline: ViewId,
    oldest: Rc<Record>,
    plans: BTreeMap<Key, RecordRef>,
}
type Inventory = Rc<Vec<Bytes>>;
struct Walker<'v, 'a> {
    views: &'v BindingViews<'a>,
    limits: &'v Limits,
    bytes: u64,
    nodes: usize,
    scheduled: BTreeSet<Location>,
    historical: BTreeSet<(Key, Sha256Hex)>,
    profiles: BTreeMap<Location, ResolvedProfile>,
    bound: BTreeMap<Location, (&'a [u8], Sha256Hex)>,
    records: Records,
    inventories: BTreeMap<Location, Inventory>,
    profile_ids: BTreeMap<(ViewId, String, String), Sha256Hex>,
    ancestry: BTreeSet<Location>,
    queue: Vec<(Location, Rc<Record>)>,
    external: Vec<BoundEdge>,
}
fn at(mut e: Refusal, k: &Key, ptr: &str) -> Refusal {
    if e.key.is_none() {
        e.key = Some(k.clone());
    }
    if e.pointer.is_empty() && e.position.is_none() {
        e.pointer = ptr.into();
    }
    e
}
fn matches(r: &RecordRef, b: &Bytes) -> bool {
    r.key == b.key && r.byte_len == b.byte_len && r.sha256 == b.sha256
}
fn member<'a>(rows: &'a [Bytes], k: &Key) -> Option<&'a Bytes> {
    rows.binary_search_by(|b| b.key.cmp(k))
        .ok()
        .and_then(|i| rows.get(i))
}
fn includes(rows: &[Bytes], r: &RecordRef) -> bool {
    member(rows, &r.key).is_some_and(|b| matches(r, b))
}
fn owned_view(source: &ViewId, id: &str, k: &Key) -> ViewId {
    match id {
        Plan::FORMAT => ViewId::Baseline(k.clone()),
        Run::FORMAT => ViewId::Attempt(k.clone()),
        Decision::FORMAT | ReleaseAuthorization::FORMAT | ReleaseAuthorizationV2::FORMAT => {
            ViewId::Delivery
        }
        _ => source.clone(),
    }
}
impl<'a> Walker<'_, 'a> {
    fn body(&mut self, view: &ViewId, k: &Key, ptr: &str) -> P<&(&'a [u8], Sha256Hex)> {
        use std::collections::btree_map::Entry;
        let files = self.bound.len();
        let slot = match self.bound.entry((view.clone(), k.clone())) {
            Entry::Occupied(entry) => return Ok(entry.into_mut()),
            Entry::Vacant(slot) => slot,
        };
        let limits = &self.limits.artifacts;
        let err = |c, p: &str| Refusal::new(c, Some(k.clone()), p);
        let data = self
            .views
            .sets
            .get(view)
            .ok_or_else(|| err(Code::MissingArtifact, ptr))?
            .get(k)
            .map_err(|e| at(e.into(), k, ptr))?;
        let len = data.len() as u64;
        if k.as_str().len() > limits.max_key_bytes {
            return Err(Refusal::limit(
                "artifacts/max_key_bytes",
                Some(k.clone()),
                ptr,
            ));
        }
        if k.as_str()
            .split('/')
            .any(|c| c.len() > limits.max_component_bytes)
        {
            return Err(Refusal::limit(
                "artifacts/max_component_bytes",
                Some(k.clone()),
                ptr,
            ));
        }
        if files >= limits.max_files {
            return Err(Refusal::limit("artifacts/max_files", Some(k.clone()), ptr));
        }
        if len > limits.max_file_bytes {
            return Err(Refusal::limit(
                "artifacts/max_file_bytes",
                Some(k.clone()),
                ptr,
            ));
        }
        self.bytes = self
            .bytes
            .checked_add(len)
            .filter(|v| *v <= limits.max_total_bytes)
            .ok_or_else(|| Refusal::limit("artifacts/max_total_bytes", Some(k.clone()), ptr))?;
        Ok(slot.insert((data, sha256_hex(data))))
    }
    fn bind(&mut self, v: &ViewId, k: &Key, len: u64, hash: &Sha256Hex, ptr: &str) -> P<&'a [u8]> {
        let (b, h) = self.body(v, k, ptr)?;
        if b.len() as u64 != len || h != hash {
            return Err(Refusal::new(Code::BindingMismatch, Some(k.clone()), ptr));
        }
        Ok(b)
    }
    fn load(&mut self, view: &ViewId, id: &str, r: &RecordRef, ptr: &str) -> P<Rc<Record>> {
        let record = self.header(view, id, r, ptr)?;
        let loc = (owned_view(view, id, &r.key), r.key.clone());
        if self.scheduled.insert(loc.clone()) {
            self.queue.push((loc, Rc::clone(&record)));
        }
        Ok(record)
    }
    fn header(&mut self, view: &ViewId, id: &str, r: &RecordRef, ptr: &str) -> P<Rc<Record>> {
        require(r.format == id, ptr)?;
        let body = self.bind(view, &r.key, r.byte_len, &r.sha256, ptr)?;
        if id == Profile::FORMAT
            && r.key.as_str().starts_with(".critx/installed/")
            && !crate::BUILTIN_PROFILES
                .iter()
                .any(|&(key, bytes)| key == r.key.as_str() && bytes == body)
        {
            return Err(Refusal::new(
                Code::BindingMismatch,
                Some(r.key.clone()),
                ptr,
            ));
        }
        let loc = (owned_view(view, id, &r.key), r.key.clone());
        if let Some((h, record)) = self.records.get(&loc) {
            require(h == &r.sha256 && record.format() == id, ptr)?;
            return Ok(Rc::clone(record));
        }
        let record = Rc::new(
            decode_with_budget(id, body, self.limits, &mut self.nodes)
                .map_err(|e| at(e, &r.key, ptr))?,
        );
        local(&record).map_err(|e| at(e, &r.key, ptr))?;
        if let Record::Profile(p) = &*record {
            let id = (view.clone(), p.name.clone(), p.version.clone());
            if self
                .profile_ids
                .insert(id, r.sha256.clone())
                .is_some_and(|hash| hash != r.sha256)
            {
                return Err(Refusal::new(
                    Code::InvalidRelationship,
                    Some(r.key.clone()),
                    "/extends",
                ));
            }
        }
        self.records
            .insert(loc, (r.sha256.clone(), Rc::clone(&record)));
        Ok(record)
    }
    #[expect(
        clippy::indexing_slicing,
        reason = "J-FALSE-POSITIVE: the view exists before resolving its inventory"
    )]
    fn inventory(&mut self, view: &ViewId, r: &RecordRef, ptr: &str) -> P<Inventory> {
        require(r.format == INVENTORY_FORMAT, ptr)?;
        self.bind(view, &r.key, r.byte_len, &r.sha256, ptr)?;
        let loc = (view.clone(), r.key.clone());
        if let Some(rows) = self.inventories.get(&loc) {
            return Ok(Rc::clone(rows));
        }
        let rows = Rc::new(
            read_bound_inventory_with_budget(
                r,
                &self.views.sets[view],
                self.limits,
                &mut self.nodes,
            )
            .map_err(|e| at(e.into(), &r.key, ptr))?,
        );
        for (i, b) in rows.iter().enumerate() {
            let p = format!("{ptr}/entries/{i}");
            require(b.key != r.key, &p)?;
            self.bind(view, &b.key, b.byte_len, &b.sha256, &p)?;
        }
        self.inventories.insert(loc, Rc::clone(&rows));
        Ok(rows)
    }
    fn input_view(&self, view: &ViewId) -> ViewId {
        if let ViewId::Attempt(k) = view {
            let input = ViewId::AttemptInputs(k.clone());
            if self.views.sets.contains_key(&input) {
                return input;
            }
        }
        view.clone()
    }
    fn edges(&mut self, view: &ViewId, k: &Key, record: &Record) -> P<()> {
        for (role, edge) in references(record) {
            let input;
            let v = if matches!(record, Record::Run(_)) && role.pointer == "/inputs" {
                input = self.input_view(view);
                &input
            } else if let Record::ReleaseAuthorizationV2(a) = record
                && role.pointer == "/description"
            {
                let decision = self.load(view, Decision::FORMAT, &a.decision, "/decision")?;
                let Record::Decision(d) = &*decision else {
                    return Err(crate::codec::unsupported());
                };
                input = ViewId::Baseline(d.plan.key.clone());
                &input
            } else {
                view
            };
            let p = &role.pointer;
            match edge {
                EdgeRef::Raw(b) => {
                    self.bind(v, &b.key, b.byte_len, &b.sha256, p)?;
                }
                EdgeRef::Typed(r) => match role.expected {
                    Some(Plan::FORMAT) if p == "/predecessor" => {} // Header continuity in relations.
                    Some(Plan::FORMAT) if p == "/plan" && self.is_historical(r) => {
                        self.header(v, Plan::FORMAT, r, p)?;
                    }
                    Some(INVENTORY_FORMAT) => {
                        let entries = self.inventory(v, r, p)?;
                        require(member(&entries, k).is_none(), p)?;
                    }
                    Some(
                        id @ (Plan::FORMAT
                        | Profile::FORMAT
                        | Run::FORMAT
                        | CriticVerdict::FORMAT
                        | Decision::FORMAT),
                    ) => {
                        self.load(v, id, r, p)?;
                    }
                    expected => {
                        require(expected.is_none_or(|id| r.format == id), p)?;
                        self.bind(v, &r.key, r.byte_len, &r.sha256, p)?;
                        self.external.push(BoundEdge {
                            source: k.clone(),
                            view: v.clone(),
                            role,
                            reference: r.clone(),
                        });
                    }
                },
            }
        }
        Ok(())
    }
    fn is_historical(&self, r: &RecordRef) -> bool {
        self.historical.contains(&(r.key.clone(), r.sha256.clone()))
    }
    fn predecessor(&mut self, view: &ViewId, p: &Plan, r: &RecordRef) -> P<Rc<Record>> {
        let prev = self.header(view, Plan::FORMAT, r, "/predecessor")?;
        let Record::Plan(q) = &*prev else {
            return Err(crate::codec::unsupported());
        };
        require(
            q.work_id == p.work_id
                && q.id == p.id
                && q.revision.get().checked_add(1) == Some(p.revision.get()),
            "/predecessor",
        )?;
        Ok(prev)
    }
    #[expect(
        clippy::indexing_slicing,
        reason = "J-FALSE-POSITIVE: the profile cache contains this location on the hit path"
    )]
    fn resolve(&mut self, view: &ViewId, key: &Key, profile: &Profile) -> P<&ResolvedProfile> {
        let loc = (view.clone(), key.clone());
        if !self.profiles.contains_key(&loc) {
            let mut seen = BTreeSet::from([key.clone()]);
            let mut parents: Vec<(Key, Rc<Record>)> = Vec::new();
            loop {
                let current = match parents.last() {
                    None => profile,
                    Some((_, record)) => {
                        let Record::Profile(p) = &**record else {
                            return Err(crate::codec::unsupported());
                        };
                        p
                    }
                };
                let Some(r) = &current.extends else { break };
                require(seen.insert(r.key.clone()), "/extends")?;
                let record = self.load(view, Profile::FORMAT, r, "/extends")?;
                parents.push((r.key.clone(), record));
            }
            let mut chain = parents
                .iter()
                .rev()
                .filter_map(|(k, r)| match &**r {
                    Record::Profile(p) => Some((k, p.as_ref())),
                    _ => None,
                })
                .chain(std::iter::once((key, profile)));
            let (root_key, root) = chain.next().ok_or_else(crate::codec::unsupported)?;
            let mut result = ResolvedProfile {
                defaults: root
                    .defaults
                    .clone()
                    .ok_or_else(crate::codec::unsupported)?,
                risk_floor: if root_key.as_str() == crate::RELEASE_PROFILE_KEY {
                    root.defaults.as_ref().and_then(|d| d.risk_class)
                } else {
                    None
                },
                steps: root.steps.clone().unwrap_or_default(),
                path_floors: root.path_floors.clone().unwrap_or_default(),
                checks: root.checks.iter().flatten().cloned().collect(),
            };
            for (child_key, p) in chain {
                if let Some(d) = &p.defaults {
                    if d.risk_class.is_some() {
                        result.defaults.risk_class = d.risk_class;
                    }
                    if d.rigor.is_some() {
                        result.defaults.rigor = d.rigor;
                    }
                    if d.release_type.is_some() {
                        result.defaults.release_type = d.release_type;
                    }
                }
                for (&k, &v) in p.steps.iter().flatten() {
                    if !v && root.steps.as_ref().and_then(|m| m.get(&k)) == Some(&true) {
                        return Err(Refusal::new(
                            Code::InvalidRelationship,
                            Some(child_key.clone()),
                            format!("/steps/{}", k.as_str()),
                        ));
                    }
                    result.steps.insert(k, v);
                }
                for (glob, &risk) in p.path_floors.iter().flatten() {
                    let floor = result.path_floors.entry(glob.clone()).or_insert(risk);
                    *floor = (*floor).max(risk);
                }
                result.checks.extend(p.checks.iter().flatten().cloned());
            }
            self.ancestry
                .extend(seen.into_iter().map(|k| (view.clone(), k)));
            return Ok(self.profiles.entry(loc).or_insert(result));
        }
        Ok(&self.profiles[&loc])
    }
    fn relations(&mut self, view: &ViewId, key: &Key, record: &Record) -> P<()> {
        match record {
            Record::Profile(p) => {
                if !self.ancestry.contains(&(view.clone(), key.clone())) {
                    self.resolve(view, key, p)?;
                }
                Ok(())
            }
            Record::Plan(p) => {
                if let Some(r) = &p.predecessor {
                    self.predecessor(view, p, r)?;
                }
                if self.step(view, &p.context, Step::Authorize)? {
                    require(p.release.is_some(), "/release")?;
                }
                if p.context.risk_class != RiskClass::Routine
                    || self.step(view, &p.context, Step::Critic)?
                {
                    require(p.routes.as_ref().is_some_and(|r| !r.is_empty()), "/routes")?;
                }
                Ok(())
            }
            Record::Run(r) => self.run(view, r),
            Record::CriticVerdict(v) => self.verdict(view, v),
            Record::Decision(d) => self.decision(view, d),
            Record::ReleaseAuthorization(a) => self
                .authorization(
                    view,
                    &a.work_id,
                    &a.decision,
                    &a.candidate,
                    &a.argument,
                    a.train.as_ref(),
                )
                .map(|_| ()),
            Record::ReleaseAuthorizationV2(a) => {
                let plan = self.authorization(
                    view,
                    &a.work_id,
                    &a.decision,
                    &a.candidate,
                    &a.argument,
                    a.train.as_ref(),
                )?;
                let Record::Plan(p) = &*plan else {
                    return Err(crate::codec::unsupported());
                };
                require(
                    p.scope.subjects.iter().any(|b| matches(&a.description, b)),
                    "/description",
                )?;
                let sealed = self.inventory(view, &a.candidate, "/candidate")?;
                for (i, row) in a.members.iter().enumerate() {
                    for (j, b) in row.entries.iter().enumerate() {
                        require(
                            member(&sealed, &b.key) == Some(b),
                            format!("/members/{i}/entries/{j}"),
                        )?;
                    }
                }
                Ok(())
            }
        }
    }
    fn run(&mut self, view: &ViewId, r: &Run) -> P<()> {
        if let Some(pr) = &r.plan {
            let plan = self.header(view, Plan::FORMAT, pr, "/plan")?;
            let Record::Plan(p) = &*plan else {
                return Err(crate::codec::unsupported());
            };
            require(p.work_id == r.work_id, "/plan")?;
            if let Some(id) = &r.cell_id {
                require(
                    p.cells
                        .iter()
                        .flatten()
                        .any(|c| &c.id == id && c.target == r.target),
                    "/cell_id",
                )?;
            }
            if matches!(r.role, Role::Build | Role::Delegate)
                && !(r.role == Role::Delegate && r.activity == "critic")
                && (p.context.risk_class != RiskClass::Routine || {
                    let gate_view = if self.is_historical(pr) {
                        view
                    } else {
                        &ViewId::Baseline(pr.key.clone())
                    };
                    self.step(gate_view, &p.context, Step::Critic)
                        .map_err(|e| at(e, &pr.key, ""))?
                })
            {
                require(r.dispatch_basis.is_some(), "/dispatch_basis")?;
            }
        }
        if let Some(v) = &r.dispatch_basis {
            let record = self.load(view, CriticVerdict::FORMAT, v, "/dispatch_basis")?;
            let Record::CriticVerdict(v) = &*record else {
                return Err(crate::codec::unsupported());
            };
            require(
                v.verdict == Verdict::Approve
                    && Some(&v.plan) == r.plan.as_ref()
                    && v.work_id == r.work_id,
                "/dispatch_basis",
            )?;
        }
        if let Some(c) = &r.context {
            require(
                c.risk_class == RiskClass::Routine
                    && !self.step(view, c, Step::Plan)?
                    && !self.step(view, c, Step::Critic)?
                    && !self.step(view, c, Step::Decide)?,
                "/context",
            )?;
            if self.step(view, c, Step::Requirements)? {
                require(
                    r.requirements.as_ref().is_some_and(|s| !s.is_empty()),
                    "/requirements",
                )?;
                require(
                    r.subjects.as_ref().is_some_and(|s| !s.is_empty()),
                    "/subjects",
                )?;
            }
        }
        self.run_io_keys(view, r)
    }

    fn run_io_keys(&mut self, view: &ViewId, r: &Run) -> P<()> {
        let inputs = self.inventory(&self.input_view(view), &r.inputs, "/inputs")?;
        let check_keys = |keys: &[Key], at: &str| -> P<()> {
            for (i, k) in keys.iter().enumerate() {
                require(member(&inputs, k).is_some(), format!("{at}/{i}"))?;
            }
            Ok(())
        };
        if let Some(s) = &r.selection {
            for (name, k) in [("catalog_entry", &s.catalog_entry), ("policy", &s.policy)]
                .into_iter()
                .chain(s.mapping.iter().map(|k| ("mapping", k)))
            {
                require(member(&inputs, k).is_some(), format!("/selection/{name}"))?;
            }
            for (name, roles) in [("inputs", &s.inputs), ("subjects", &s.subjects)] {
                for (role, keys) in roles {
                    check_keys(keys, &format!("/selection/{name}/{}", escape(role)))?;
                }
            }
            for (name, keys) in [
                ("expected_members", &s.expected_members),
                ("scan_subjects", &s.scan_subjects),
            ] {
                if let Some(keys) = keys {
                    check_keys(keys, &format!("/selection/{name}"))?;
                }
            }
        }
        if let Some(t) = &r.tool_receipt {
            for (role, keys) in &t.inputs {
                check_keys(keys, &format!("/tool_receipt/inputs/{}", escape(role)))?;
            }
            let outputs: BTreeSet<_> = r.outputs.iter().map(|b| &b.key).collect();
            for (role, keys) in &t.outputs {
                for (i, k) in keys.iter().enumerate() {
                    require(
                        outputs.contains(k),
                        format!("/tool_receipt/outputs/{}/{i}", escape(role)),
                    )?;
                }
            }
        }
        Ok(())
    }
    fn step(&mut self, view: &ViewId, ctx: &Context, step: Step) -> P<bool> {
        let profile = self.load(view, Profile::FORMAT, &ctx.profile, "/context/profile")?;
        let Record::Profile(p) = &*profile else {
            return Err(crate::codec::unsupported());
        };
        let profile = self.resolve(view, &ctx.profile.key, p)?;
        require(
            profile
                .risk_floor
                .is_none_or(|floor| ctx.risk_class >= floor),
            "/context/risk_class",
        )?;
        Ok(profile.steps.get(&step) == Some(&true))
    }
    fn verdict(&mut self, view: &ViewId, v: &CriticVerdict) -> P<()> {
        let run = self.load(view, Run::FORMAT, &v.critic_run, "/critic_run")?;
        let Record::Run(r) = &*run else {
            return Err(crate::codec::unsupported());
        };
        require(
            r.outcome == Outcome::Completed
                && r.activity == "critic"
                && r.role == Role::Delegate
                && r.work_id == v.work_id
                && r.plan.as_ref() == Some(&v.plan),
            "/critic_run",
        )?;
        require(
            r.native
                .iter()
                .flatten()
                .any(|n| n.format == "critx.delegation-run/1"),
            "/native",
        )?;
        let attempt = ViewId::Attempt(v.critic_run.key.clone());
        let inputs = self.inventory(&self.input_view(&attempt), &r.inputs, "/inputs")?;
        require(includes(&inputs, &v.plan), "/critic_run/inputs")?;
        let answer = if let Some(keys) = r
            .tool_receipt
            .as_ref()
            .and_then(|t| t.outputs.get("answer"))
        {
            match keys.as_slice() {
                [k] => r.outputs.iter().find(|b| &b.key == k),
                _ => None,
            }
        } else {
            match r.outputs.as_slice() {
                [b] => Some(b),
                _ => None,
            }
        }
        .ok_or_else(|| {
            Refusal::new(
                Code::InvalidRelationship,
                Some(v.critic_run.key.clone()),
                "/outputs",
            )
        })?;
        let bytes = self.bind(
            &attempt,
            &answer.key,
            answer.byte_len,
            &answer.sha256,
            "/critic_run/outputs",
        )?;
        let a: CriticAnswer = typed(
            parse_bounded_json_with_budget(bytes, self.limits.json, &mut self.nodes)
                .map_err(|e| at(e.into(), &answer.key, ""))?,
        )
        .map_err(|e| at(e, &answer.key, "/critic_run/outputs"))?;
        require(a.verdict == v.verdict, "/verdict")?;
        require(a.findings == v.findings, "/findings")
    }
    fn decision(&mut self, view: &ViewId, d: &Decision) -> P<()> {
        let plan = self.load(view, Plan::FORMAT, &d.plan, "/plan")?;
        let Record::Plan(p) = &*plan else {
            return Err(crate::codec::unsupported());
        };
        require(p.work_id == d.work_id, "/plan")?;
        let rows = self.inventory(view, &d.snapshot, "/snapshot")?;
        // Only cited runs are judged. Walk immutable predecessor headers as far as reuse needs.
        let mut chain = PlanChain {
            baseline: ViewId::Baseline(d.plan.key.clone()),
            oldest: Rc::clone(&plan),
            plans: BTreeMap::from([(d.plan.key.clone(), d.plan.clone())]),
        };
        let mut judged = BTreeSet::new();
        require(d.results.len() == p.criteria.len(), "/results")?;
        for c in &p.criteria {
            let ptr = format!("/results/{}", escape(&c.id));
            let res = d
                .results
                .get(&c.id)
                .ok_or_else(|| Refusal::new(Code::InvalidRelationship, None, &ptr))?;
            require(
                match res.status {
                    Status::AcceptedOnEvidence => c.basis == Basis::Evidence,
                    Status::Pending | Status::AcceptedByOwner | Status::RejectedByOwner => {
                        c.basis == Basis::Owner
                    }
                    Status::Unmet => true,
                },
                format!("{ptr}/status"),
            )?;
            if res.status != Status::Unmet
                && matches!(
                    d.state,
                    State::Fulfilled | State::AwaitingAcceptance | State::Rejected
                )
            {
                require(
                    member(&rows, &c.subject).is_some(),
                    format!("{ptr}/subject"),
                )?;
            }
            for (i, r) in res.support.iter().enumerate() {
                let at = format!("{ptr}/support/{i}");
                require(includes(&rows, r), &at)?;
                if r.format != Run::FORMAT || !judged.insert(&r.key) {
                    continue;
                }
                self.cited_run(view, r, &at, &d.work_id, &rows, &mut chain)?;
            }
        }
        if matches!(
            d.state,
            State::Fulfilled | State::AwaitingAcceptance | State::Rejected
        ) {
            for k in &p.scope.outputs {
                require(member(&rows, k).is_some(), "/snapshot/entries")?;
            }
        }
        self.decision_predecessor(view, d)
    }
    fn cited_run(
        &mut self,
        view: &ViewId,
        r: &RecordRef,
        at: &str,
        work_id: &str,
        rows: &[Bytes],
        chain: &mut PlanChain,
    ) -> P<()> {
        let record = self.load(view, Run::FORMAT, r, at)?;
        let Record::Run(run) = &*record else {
            return Err(crate::codec::unsupported());
        };
        let pr = run
            .plan
            .as_ref()
            .ok_or_else(|| Refusal::new(Code::InvalidRelationship, Some(r.key.clone()), "/plan"))?;
        while !chain.plans.contains_key(&pr.key) {
            let Record::Plan(p) = &*chain.oldest else {
                return Err(crate::codec::unsupported());
            };
            let Some(prev) = &p.predecessor else { break };
            let older = self.predecessor(&chain.baseline, p, prev)?;
            self.historical
                .insert((prev.key.clone(), prev.sha256.clone()));
            chain.plans.insert(prev.key.clone(), prev.clone());
            chain.oldest = older;
        }
        require(
            run.work_id == work_id && chain.plans.get(&pr.key) == Some(pr),
            at,
        )?;
        for (j, b) in run.outputs.iter().enumerate() {
            if member(rows, &b.key) != Some(b) {
                return Err(Refusal::new(
                    Code::BindingMismatch,
                    Some(r.key.clone()),
                    format!("/outputs/{j}"),
                ));
            }
        }
        Ok(())
    }
    fn decision_predecessor(&mut self, view: &ViewId, d: &Decision) -> P<()> {
        if let Some(prev) = &d.predecessor {
            let prev = self.load(view, Decision::FORMAT, prev, "/predecessor")?;
            let Record::Decision(old) = &*prev else {
                return Err(crate::codec::unsupported());
            };
            require(
                old.work_id == d.work_id
                    && old.id == d.id
                    && old.revision.get() == 1
                    && old.state == State::AwaitingAcceptance
                    && old.plan == d.plan
                    && old.snapshot == d.snapshot,
                "/predecessor",
            )?;
            require(
                matches!(d.state, State::Fulfilled | State::Rejected),
                "/state",
            )?;
            for (id, r) in &old.results {
                let next = d.results.get(id);
                require(
                    if r.status == Status::Pending {
                        next.is_some_and(|n| {
                            matches!(n.status, Status::AcceptedByOwner | Status::RejectedByOwner)
                                && r.support == n.support
                        })
                    } else {
                        next == Some(r)
                    },
                    format!("/results/{}", escape(id)),
                )?;
            }
        }
        Ok(())
    }
    fn authorization(
        &mut self,
        view: &ViewId,
        work_id: &str,
        decision: &RecordRef,
        candidate: &RecordRef,
        argument: &RecordRef,
        train: Option<&RecordRef>,
    ) -> P<Rc<Record>> {
        let decision = self.load(view, Decision::FORMAT, decision, "/decision")?;
        let Record::Decision(d) = &*decision else {
            return Err(crate::codec::unsupported());
        };
        require(
            d.state == State::Fulfilled && d.work_id == work_id,
            "/decision",
        )?;
        let plan = self.load(view, Plan::FORMAT, &d.plan, "/plan")?;
        let Record::Plan(p) = &*plan else {
            return Err(crate::codec::unsupported());
        };
        require(
            p.context.release_type == ReleaseType::Release && p.predecessor.is_some(),
            "/decision/plan",
        )?;
        let release = p
            .release
            .as_ref()
            .ok_or_else(|| Refusal::new(Code::InvalidRelationship, None, "/release"))?;
        let rows = self.inventory(view, &d.snapshot, "/snapshot")?;
        require(release.train.as_ref() == train.map(|r| &r.key), "/train")?;
        for (r, k, ptr) in [
            (candidate, &release.candidate, "/candidate"),
            (argument, &release.argument, "/argument"),
        ]
        .into_iter()
        .chain(
            train
                .into_iter()
                .zip(&release.train)
                .map(|(r, k)| (r, k, "/train")),
        ) {
            require(&r.key == k && includes(&rows, r), ptr)?;
        }
        Ok(plan)
    }
}
fn check_revision_consistency(records: &Records) -> P<()> {
    let mut revisions = BTreeMap::new();
    let mut successors = BTreeMap::new();
    let mut verdicts = BTreeMap::new();
    for ((_, key), (hash, record)) in records {
        macro_rules! identity {
            ($r:expr) => {
                (&$r.work_id, &$r.id, $r.revision)
            };
        }
        let predecessor = match &**record {
            Record::Plan(p) => p.predecessor.as_ref(),
            Record::Decision(d) => d.predecessor.as_ref(),
            _ => None,
        };
        if let Some(prev) = predecessor
            && successors
                .insert((&prev.key, &prev.sha256), (key, hash))
                .is_some_and(|other| other != (key, hash))
        {
            return Err(Refusal::new(
                Code::InvalidRelationship,
                Some(key.clone()),
                "/predecessor",
            ));
        }
        let id = match &**record {
            Record::Profile(_) => continue,
            Record::Plan(p) => identity!(p),
            Record::Decision(d) => identity!(d),
            Record::Run(r) => identity!(r),
            Record::ReleaseAuthorization(a) => identity!(a),
            Record::ReleaseAuthorizationV2(a) => identity!(a),
            Record::CriticVerdict(v) => {
                let approve = v.verdict == Verdict::Approve;
                if verdicts
                    .insert((&v.plan.key, &v.plan.sha256), approve)
                    .is_some_and(|prior| prior != approve)
                {
                    return Err(Refusal::new(
                        Code::InvalidRelationship,
                        Some(key.clone()),
                        "/verdict",
                    ));
                }
                identity!(v)
            }
        };
        if revisions
            .insert(id, (key, hash))
            .is_some_and(|other| other != (key, hash))
        {
            return Err(Refusal::new(
                Code::InvalidRelationship,
                Some(key.clone()),
                "/predecessor",
            ));
        }
    }
    Ok(())
}
/// Check field-fixed readers and exact bindings. `bound_only` is not semantic or authority credit.
///
/// # Errors
/// A selected record or its required binding, view or relationship does not satisfy the contract.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn validate(
    expected: &str,
    entry: (ViewId, &Key),
    views: &BindingViews<'_>,
    limits: &Limits,
) -> P<Checked<Record>> {
    let (view, key) = entry;
    let mut w = Walker {
        views,
        limits,
        bytes: 0,
        nodes: limits.json.max_nodes,
        scheduled: BTreeSet::new(),
        historical: BTreeSet::new(),
        profiles: BTreeMap::new(),
        bound: BTreeMap::new(),
        records: BTreeMap::new(),
        inventories: BTreeMap::new(),
        profile_ids: BTreeMap::new(),
        ancestry: BTreeSet::new(),
        queue: vec![],
        external: vec![],
    };
    let (b, raw_sha256) = w.body(&view, key, "")?;
    let reference = RecordRef {
        key: key.clone(),
        format: expected.into(),
        byte_len: b.len() as u64,
        sha256: raw_sha256.clone(),
    };
    let root = w.load(&view, expected, &reference, "")?;
    if let Record::Profile(p) = &*root {
        w.resolve(&view, key, p)?;
    }
    for r in &views.other_decisions {
        w.load(&ViewId::Delivery, Decision::FORMAT, r, "/other_decisions")?;
    }
    for (id, refs, ptr) in [
        (Plan::FORMAT, &views.other_plans, "/other_plans"),
        (
            CriticVerdict::FORMAT,
            &views.other_verdicts,
            "/other_verdicts",
        ),
    ] {
        for r in refs {
            w.header(&ViewId::Delivery, id, r, ptr)?;
        }
    }
    while let Some(((v, k), record)) = w.queue.pop() {
        w.edges(&v, &k, &record)
            .and_then(|()| w.relations(&v, &k, &record))
            .map_err(|e| at(e, &k, ""))?;
    }
    check_revision_consistency(&w.records)?;
    let canonical_sha256 = sha256_hex(&encode(&root)?);
    drop(w.records);
    let record = Rc::unwrap_or_clone(root);
    Ok(Checked {
        record,
        raw_sha256: reference.sha256,
        canonical_sha256,
        bound_only: w.external,
        resolved_profile: w.profiles.remove(&(view, reference.key)),
    })
}
