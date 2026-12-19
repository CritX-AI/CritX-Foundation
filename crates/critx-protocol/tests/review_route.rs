#![cfg(feature = "review")]
use critx_protocol::review::{
    route::{NoWitness, RouteRows, route_witnesses},
    *,
};
use critx_wire::{ArtifactLimits, Digest, SealedArtifact, canonical_json_bytes, sha256_hex};
use serde_json::{Value, json};
use std::collections::BTreeMap;

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;
const CLEAN: &str = "delivery-run";
struct Fixture {
    bodies: BTreeMap<String, Vec<u8>>,
    review: RecordRef,
    admission: RecordRef,
    receipt: RecordRef,
    requirements: Requirements,
}
fn field(v: &mut Value, object: &str, key: &str, value: Value) -> Test {
    v.pointer_mut(object)
        .and_then(Value::as_object_mut)
        .ok_or("expected fixture object")?
        .insert(key.into(), value);
    Ok(())
}
fn rows_mut<'a>(v: &'a mut Value, key: &str) -> Test<&'a mut Vec<Value>> {
    Ok(v.get_mut(key)
        .and_then(Value::as_array_mut)
        .ok_or("expected fixture rows")?)
}
impl Fixture {
    fn change(stage: &str, mut f: impl FnMut(&mut Value) -> Test) -> Test<Self> {
        Self::make(|name, v| if name == stage { f(v) } else { Ok(()) })
    }
    // Change one link before binding its enclosing records: these are not accidental hash failures.
    fn make(mut change: impl FnMut(&str, &mut Value) -> Test) -> Test<Self> {
        let mut bodies = BTreeMap::from([
            (
                "originals/draft-1.md".into(),
                include_bytes!("golden/review/draft.md").to_vec(),
            ),
            (
                "source.json".into(),
                include_bytes!("golden/review/source.json").to_vec(),
            ),
        ]);
        let mut put = |key: &str, format: &str, value: &Value| -> Test<RecordRef> {
            let bytes = canonical_json_bytes(value)?;
            let pin = RecordRef {
                key: Key::parse(key)?,
                byte_len: bytes.len() as u64,
                sha256: sha256_hex(&bytes),
                format: format.into(),
            };
            bodies.insert(key.into(), bytes);
            Ok(pin)
        };
        let mut saved: Value =
            serde_json::from_slice(include_bytes!("golden/review/review-r1.json"))?;
        let mut inventory: Value =
            serde_json::from_slice(include_bytes!("golden/review/source.json"))?;
        change("source", &mut inventory)?;
        let source = put("review-source", "critx.inventory/1", &inventory)?;
        let plan = put("plan", "critx.plan/1", &json!({"format":"critx.plan/1"}))?;
        let mut judged = json!({"unit":"status", "revision":saved.pointer("/judgements/0/revision"), "item_sha256":saved.pointer("/judgements/0/item_sha256"), "verdict":"clean", "remarks":[]});
        let mut answer = json!([judged]);
        field(&mut judged, "", "origin", json!(CLEAN))?;
        change("answer", &mut answer)?;
        let raw = put("answer", "native-answer", &answer)?;
        let answer = Bytes {
            key: raw.key,
            byte_len: raw.byte_len,
            sha256: raw.sha256,
        };
        let dispatch = json!({"run":CLEAN,"role":"review","plan":plan,"admission_sha256":Digest::from_bytes(b"dispatch"),"policy_sha256":Digest::from_bytes(b"policy"),"executable_sha256":sha256_hex(b"launcher")});
        let mut a = dispatch.clone();
        let work = saved.get("work_id").ok_or("work id")?;
        field(&mut a, "", "work", work.clone())?;
        field(&mut a, "", "mission", json!("fixture"))?;
        change("admission", &mut a)?;
        let admission = put("admission", "critx.critic-admission/1", &a)?;
        let mut native = dispatch;
        field(&mut native, "", "format", json!("critx.delegation-run/1"))?;
        field(&mut native, "", "answer", json!(answer))?;
        field(&mut native, "", "inputs", json!(source))?;
        field(&mut native, "", "admission", json!(admission))?;
        field(
            &mut native,
            "",
            "observed",
            json!({"provider":"fixture","model":"reviewer","basis":"observed"}),
        )?;
        change("receipt", &mut native)?;
        let receipt = put("receipt", "critx.delegation-run/1", &native)?;
        let mut attempt = json!({"format":"critx.run/1","work_id":work,"revision":1,"id":CLEAN,"role":"delegate","activity":"review","target":"local","outcome":"completed","plan":plan,"inputs":source,"outputs":[answer],"native":[receipt]});
        change("run", &mut attempt)?;
        let run = put("run", "critx.run/1", &attempt)?;
        field(&mut saved, "/scope", "plan", json!(plan))?;
        field(&mut saved, "", "purpose", json!("delivered_change"))?;
        field(
            &mut saved,
            "/dispositions/0",
            "action",
            json!({"defer":{"reason":"still blocked","to":"next-review"}}),
        )?;
        rows_mut(&mut saved, "actors")?
            .push(json!({"id":"agent","kind":"agent","user":"fixture/reviewer"}));
        rows_mut(&mut saved, "origins")?.push(json!({"id":CLEAN,"actor":"agent","run_id":CLEAN,"source":source,"agent":{"harness":"fixture","model":"reviewer","effort":"configured","run":run,"route_receipt":receipt}}));
        rows_mut(&mut saved, "judgements")?.push(judged);
        change("review", &mut saved)?;
        let review = put("review", FORMAT, &saved)?;
        Ok(Self {
            bodies,
            review,
            admission,
            receipt,
            requirements: Self::requirements()?,
        })
    }
    fn requirements() -> Test<Requirements> {
        // Independent of the saved unit: locate the required status cell in the original.
        let original = include_bytes!("golden/review/draft.md");
        let item = b"blocked";
        let offset = original
            .windows(item.len())
            .position(|s| s == item)
            .ok_or("status cell")?;
        let subject = Key::parse("repo/draft.md")?;
        let expected = Unit {
            id: "status".into(),
            subject: subject.clone(),
            item_sha256: sha256_hex(item),
            anchor: Anchor {
                document: subject,
                revision: Bytes::of(Key::parse("delivery/draft.md")?, original),
                target: Target::Span {
                    span: Span {
                        start: offset as u64,
                        end: (offset + item.len()) as u64,
                    },
                },
            },
            criterion: Some("available".into()),
            consequential: true,
        };
        Ok(Requirements {
            units: vec![expected.into()],
        })
    }
    fn set(&self) -> Test<ArtifactSet<'_>> {
        Ok(ArtifactSet::new(
            &self
                .bodies
                .iter()
                .map(|(key, bytes)| SealedArtifact { key, bytes })
                .collect::<Vec<_>>(),
            ArtifactLimits::default(),
        )?)
    }
    fn rows(&self) -> Test<RouteRows> {
        Ok(route_witnesses(
            &self.review,
            &self.requirements,
            &self.set()?,
            &self.admission,
            &self.receipt,
            &Limits::default(),
        )?)
    }
    fn refusal(&self, reason: NoWitness) -> Test {
        assert_eq!(
            self.rows()?
                .get(&("status".into(), CLEAN.into()))
                .ok_or("missing row")?
                .as_ref()
                .err(),
            Some(&reason)
        );
        Ok(())
    }
}

/// Verifies: FND-04-3.
#[test]
fn clean_witness_and_other_origins_blocker_survive_either_order() -> Test {
    for reverse in [false, true] {
        let f = Fixture::change("review", |v| {
            if reverse {
                rows_mut(v, "judgements")?.reverse();
            }
            Ok(())
        })?;
        let set = f.set()?;
        let r = decode(set.bind(&f.review)?, &Limits::default())?;
        let coverage = check(&r, &set, &f.requirements)?;
        let finding = coverage
            .current
            .get(&("status", "draft-review"))
            .ok_or("missing finding")?;
        assert_eq!(finding.verdict, Verdict::Finding);
        assert!(r.remarks.iter().any(|n| n.severity == Severity::Blocking
            && finding.remarks.contains(&n.id)
            && !closed_remarks(&coverage, |_, _| false).contains(n.id.as_str())));
        let rows = f.rows()?;
        let w = rows
            .get(&("status".into(), CLEAN.into()))
            .and_then(|r| r.as_ref().ok())
            .ok_or("unsupported clean")?;
        let clean = coverage
            .current
            .get(&("status", CLEAN))
            .ok_or("not current")?;
        assert_eq!(
            (&w.revision, &w.item_sha256, w.verdict),
            (&clean.revision, &clean.item_sha256, Verdict::Clean)
        );
        assert_eq!(
            (&w.route.review, &w.route.admission, &w.route.receipt),
            (&f.review, &f.admission, &f.receipt)
        );
        let origin = r
            .origins
            .iter()
            .find(|o| o.id == CLEAN)
            .ok_or("agent origin")?;
        assert_eq!(w.route.source, origin.source);
        assert_eq!(
            Some(&w.route.run),
            origin.agent.as_ref().and_then(|a| a.run.as_ref())
        );
        assert_eq!(
            set.bind_bytes(&w.route.answer)?,
            set.get(&Key::parse("answer")?)?
        );
    }
    Ok(())
}
#[test]
fn unselected_rows_cannot_supply_a_stale_witness() -> Test {
    let f = Fixture::make(|_, _| Ok(()))?;
    let set = f.set()?;
    let limits = Limits::default();
    let empty = Requirements::default();
    let rows = route_witnesses(&f.review, &empty, &set, &f.admission, &f.receipt, &limits)?;
    assert_eq!(
        rows.get(&("status".into(), CLEAN.into())),
        Some(&Err(NoWitness::StaleUnit))
    );
    let excluded = route::route_witnesses_for(
        &f.review,
        &empty,
        &set,
        &f.admission,
        &f.receipt,
        &limits,
        |_| false,
    )?;
    assert!(excluded.is_empty());
    Ok(())
}

#[test]
fn receipt_must_resolve_to_only_one_origin() -> Test {
    for judged in [false, true] {
        let f = Fixture::change("review", |v| {
            for (key, edits) in [
                ("actors", json!({"id":"other-agent"})),
                (
                    "origins",
                    json!({"id":"other-origin","actor":"other-agent"}),
                ),
                ("judgements", json!({"origin":"other-origin"})),
            ] {
                if key == "judgements" && !judged {
                    continue;
                }
                let rows = rows_mut(v, key)?;
                let mut copy = rows.last().cloned().ok_or("missing row")?;
                for (name, value) in edits.as_object().ok_or("row edits")? {
                    field(&mut copy, "", name, value.clone())?;
                }
                rows.push(copy);
            }
            Ok(())
        })?;
        let rows = f.rows()?;
        for origin in [Some(CLEAN), judged.then_some("other-origin")]
            .into_iter()
            .flatten()
        {
            assert_eq!(
                rows.get(&("status".into(), origin.into()))
                    .and_then(|r| r.as_ref().err())
                    .map(|e| e.code()),
                Some("ambiguous_origin")
            );
        }
    }
    Ok(())
}
/// Verifies: FND-04-3.
#[test]
fn another_run_of_same_reviewer_is_not_this_origin() -> Test {
    Fixture::change("review", |v| {
        field(v, "/origins/1", "run_id", json!("other-run"))
    })?
    .refusal(NoWitness::AnotherRun)?;
    Fixture::change("run", |v| field(v, "", "id", json!("other-delegation")))?
        .refusal(NoWitness::AnotherRun)
}
#[test]
fn admission_and_actual_receipt_are_separate_caller_pins() -> Test {
    let genuine = Fixture::make(|_, _| Ok(()))?;
    let mut f = Fixture::make(|stage, v| match stage {
        "answer" => field(v, "/0", "note", json!("substituted answer")),
        "review" => field(v, "/judgements/1", "note", json!("substituted answer")),
        _ => Ok(()),
    })?;
    assert_eq!(f.admission, genuine.admission);
    assert_ne!(f.receipt, genuine.receipt);
    assert!(f.rows()?.values().any(Result::is_ok));
    f.receipt = genuine.receipt;
    f.bodies.insert(
        "receipt".into(),
        genuine.bodies.get("receipt").ok_or("receipt")?.clone(),
    );
    f.refusal(NoWitness::NoAdmission)?;
    let mut f = Fixture::make(|_, _| Ok(()))?;
    let other = Fixture::change("admission", |v| field(v, "", "mission", json!("other")))?;
    f.admission = other.admission;
    f.bodies.insert(
        "admission".into(),
        other.bodies.get("admission").ok_or("admission")?.clone(),
    );
    f.refusal(NoWitness::NoAdmission)
}
#[test]
fn admission_dispatch_must_match_the_receipt() -> Test {
    Fixture::change("admission", |v| {
        field(
            v,
            "",
            "policy_sha256",
            json!(Digest::from_bytes(b"other policy")),
        )
    })?
    .refusal(NoWitness::NoAdmission)
}
#[test]
fn origin_source_must_match_the_receipt_inputs() -> Test {
    Fixture::change("review", |v| {
        let source = v.pointer("/origins/0/source").ok_or("source")?.clone();
        field(v, "/origins/1", "source", source)
    })?
    .refusal(NoWitness::SourceMismatch)
}
#[test]
fn run_must_bind_the_whole_source_inventory() -> Test {
    Fixture::change("run", |v| field(v, "/inputs", "key", json!("other-source")))?
        .refusal(NoWitness::SourceMismatch)?;
    Fixture::change("source", |v| field(v, "", "entries", json!([])))?
        .refusal(NoWitness::SourceMismatch)
}
#[test]
fn answer_must_support_this_unit_revision_item_and_verdict() -> Test {
    for (key, value) in [
        ("unit", json!("title")),
        ("revision", json!(Bytes::of(Key::parse("prior")?, b"prior"))),
        ("item_sha256", json!(sha256_hex(b"other"))),
        ("verdict", json!("finding")),
    ] {
        Fixture::change("answer", |v| field(v, "/0", key, value.clone()))?
            .refusal(NoWitness::UnsupportedAnswer)?;
    }
    Fixture::change("run", |v| field(v, "", "outputs", json!([])))?
        .refusal(NoWitness::UnsupportedAnswer)
}
#[test]
fn conflicting_answers_for_one_unit_do_not_witness_it() -> Test {
    Fixture::change("answer", |v| {
        let rows = v.as_array_mut().ok_or("answers")?;
        let mut other = rows.first().ok_or("first answer")?.clone();
        field(&mut other, "", "note", json!("different assessment"))?;
        rows.push(other);
        Ok(())
    })?
    .refusal(NoWitness::UnsupportedAnswer)
}
#[test]
fn native_answer_cannot_select_its_origin() -> Test {
    Fixture::change("answer", |v| field(v, "/0", "origin", json!(CLEAN)))?
        .refusal(NoWitness::UnsupportedAnswer)
}
#[test]
fn unbound_bodies_and_stale_items_do_not_witness() -> Test {
    for (key, reason) in [
        ("run", NoWitness::AnotherRun),
        ("admission", NoWitness::NoAdmission),
        ("receipt", NoWitness::NoAdmission),
        ("review-source", NoWitness::SourceMismatch),
        ("answer", NoWitness::UnsupportedAnswer),
        ("originals/draft-1.md", NoWitness::StaleUnit),
    ] {
        let mut f = Fixture::make(|_, _| Ok(()))?;
        f.bodies.get_mut(key).ok_or("missing fixture")?.fill(b'x');
        f.refusal(reason)?;
        f.bodies.remove(key);
        f.refusal(reason)?;
    }
    let mut f = Fixture::make(|_, _| Ok(()))?;
    f.requirements
        .units
        .first_mut()
        .ok_or("unit")?
        .unit
        .item_sha256 = sha256_hex(b"new item");
    f.refusal(NoWitness::StaleUnit)
}
#[test]
fn uncompleted_or_nonreview_run_is_not_a_review_dispatch() -> Test {
    for (key, value) in [
        ("outcome", "failed"),
        ("activity", "critic"),
        ("role", "build"),
    ] {
        Fixture::change("run", |v| field(v, "", key, json!(value)))?
            .refusal(NoWitness::AnotherRun)?;
    }
    Fixture::change("receipt", |v| field(v, "", "role", json!("critic")))?
        .refusal(NoWitness::NoAdmission)
}
#[test]
fn selected_review_and_native_answer_obey_limits() -> Test {
    let mut f = Fixture::change("answer", |v| {
        field(v, "/0", "note", json!("x".repeat(16384)))
    })?;
    let limits = |n| {
        let mut l = Limits::default();
        l.json.max_bytes = n;
        l
    };
    let rows = route_witnesses(
        &f.review,
        &f.requirements,
        &f.set()?,
        &f.admission,
        &f.receipt,
        &limits(8192),
    )?;
    assert_eq!(
        rows.get(&("status".into(), CLEAN.into()))
            .and_then(|r| r.as_ref().err()),
        Some(&NoWitness::Limit)
    );
    assert_eq!(
        route_witnesses(
            &f.review,
            &f.requirements,
            &f.set()?,
            &f.admission,
            &f.receipt,
            &limits(16)
        )
        .err()
        .ok_or("expected oversized review to be refused")?
        .code,
        critx_wire::Code::Limit
    );
    f.bodies.remove("review");
    assert!(f.rows().is_err());
    Ok(())
}
