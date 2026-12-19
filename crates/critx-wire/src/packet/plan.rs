//! Assurance plans and operator-supplied trust pins.

use serde_json::Value;

use super::{
    binder::{
        AttestationResult, Conclusion, MAX_BINDER_BYTES, PrincipalClass, Statement, statement_word,
    },
    manifest::{Disclosure, Kind, UNKNOWN_NAME},
    profile::{MAX_PROFILE_ENTRIES, Profile},
    read::{self, DUPLICATE_IDENTIFIER, Defect, INCONSISTENT_MEMBERS, INVALID_VALUE, Object, Read},
    record::vocabulary,
};

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const PLAN_FORMAT: &str = "critx-wire.assurance-plan/1";
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const PINS_FORMAT: &str = "critx-wire.trust-pins/1";
/// The role of the occurrence that is the plan; its kind is `policy`.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const PLAN_ROLE: &str = "assurance-plan";

/// Most classes, rules, minimum entries, sampled families and roles kept apart.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const MAX_PLAN_ENTRIES: usize = 64;
/// Most trust pins.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const MAX_PINS: usize = 1_024;

vocabulary! {
    /// Why an item is left out of the review set.
    #[cfg_attr(test, expect(dead_code_pub_in_binary, unused_attributes, reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"))]
    ReviewBasis {
        Carried => "carried",
        Verified => "verified",
        Proved => "proved",
        Sampled => "sampled",
        Excluded => "excluded",
    }
}

/// Which occurrences and elements an entry of the plan means: those whose
/// kind is listed and whose role, when roles are listed, is listed too.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Selector {
    /// The core kinds the entry lists.
    pub kinds: Vec<Kind>,
    /// The kinds of a profile the entry lists by their own names.
    pub names: Vec<String>,
    pub roles: Option<Vec<String>>,
}

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl Selector {
    fn role(&self, role: &str) -> bool {
        self.roles
            .as_ref()
            .is_none_or(|roles| roles.iter().any(|listed| listed == role))
    }

    /// By the core kind.
    #[must_use]
    pub fn selects(&self, kind: Kind, role: &str) -> bool {
        self.kinds.contains(&kind) && self.role(role)
    }

    /// By the name of a profile's kind.
    #[must_use]
    pub fn lists(&self, name: &str, role: &str) -> bool {
        self.names.iter().any(|listed| listed == name) && self.role(role)
    }

    /// By either: an item of a profile's kind is, for every entry, an item
    /// of its base kind, and an entry may also list its own name.
    #[must_use]
    pub fn selects_written(&self, name: Option<&str>, kind: Kind, role: &str) -> bool {
        name.is_some_and(|name| self.lists(name, role)) || self.selects(kind, role)
    }
}

/// One class of the plan.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct PlanClass {
    pub class: String,
    pub selector: Selector,
    pub reviewed: bool,
    /// Only an unchanged earlier review keeps an item of the class out of
    /// the review set. False for a class outside the review population.
    pub floor: bool,
    pub admits: Vec<ReviewBasis>,
}

/// The class an occurrence takes.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Classification<'a> {
    /// The class's name; `None` for an occurrence no class matches.
    pub class: Option<&'a str>,
    /// The position of the class in the plan.
    pub index: Option<usize>,
    pub reviewed: bool,
    pub floor: bool,
    pub admits: &'a [ReviewBasis],
}

/// One attestation rule of the plan.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Rule {
    pub id: String,
    /// The core statement: the statement itself, or the base of the
    /// profile's statement the rule names.
    pub statement: Statement,
    /// The statement as written, when it is a name of a profile. Only an
    /// attestation that states this name counts toward such a rule.
    pub statement_name: Option<String>,
    pub subject: Selector,
    /// The rule also holds for the elements its subject selects
    /// (`subject.elements`; false when absent).
    pub elements: bool,
    pub result: Option<AttestationResult>,
    /// The action an authorization rule names.
    pub action: Option<String>,
    pub role: String,
    pub min_signers: u64,
    pub verified: bool,
    pub person: bool,
    pub apart: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct DisclosureMinimum {
    pub selector: Selector,
    pub class: Disclosure,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct DisclosurePlan {
    /// The minimum class of an occurrence no entry mentions.
    pub default: Disclosure,
    pub minimum: Vec<DisclosureMinimum>,
}

/// A family of like items and the smallest sample of it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Sampled {
    /// The role that names the family.
    pub family: String,
    pub min: u64,
}

/// The experimental features the plan names. One it does not name is not used.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Experimental {
    pub sampled: Vec<Sampled>,
    /// `queue: "support_weight"`; false when the plan names no queue.
    pub queue_by_support_weight: bool,
    pub units: bool,
}

/// An assurance plan that was read and found to be the closed shape.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Plan {
    pub id: String,
    pub work_id: String,
    pub classes: Vec<PlanClass>,
    pub rules: Vec<Rule>,
    pub disclosure: DisclosurePlan,
    pub experimental: Experimental,
    pub review: ReviewCredits,
}

/// Which entries of a review record give a review credit (`review?`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct ReviewCredits {
    /// The conclusions that count: `accepted`, or `accepted` and `visited`.
    pub credits: Vec<Conclusion>,
    /// The reviewer classes that count.
    pub classes: Vec<PrincipalClass>,
}

impl Default for ReviewCredits {
    /// `accepted` only, and `person` only.
    fn default() -> Self {
        Self {
            credits: vec![Conclusion::Accepted],
            classes: vec![PrincipalClass::Person],
        }
    }
}

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl ReviewCredits {
    /// An entry with this conclusion, by a reviewer of this class, gives a
    /// review credit for its item at its digest.
    #[must_use]
    pub fn counts(&self, conclusion: Conclusion, class: PrincipalClass) -> bool {
        self.credits.contains(&conclusion) && self.classes.contains(&class)
    }
}

const CARRIED_ONLY: &[ReviewBasis] = &[ReviewBasis::Carried];

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl Plan {
    /// The plan of a packet without one: every occurrence is reviewed and
    /// floor, no basis but `carried` is admitted, there is no rule, and
    /// everything is `public`.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            id: String::new(),
            work_id: String::new(),
            classes: Vec::new(),
            rules: Vec::new(),
            disclosure: DisclosurePlan {
                default: Disclosure::Public,
                minimum: Vec::new(),
            },
            experimental: Experimental {
                sampled: Vec::new(),
                queue_by_support_weight: false,
                units: false,
            },
            review: ReviewCredits::default(),
        }
    }

    /// The first class whose kinds hold the kind and whose roles, when
    /// present, hold the role. An occurrence that matches no class is
    /// reviewed, floor, and admits `carried` only: forgetting to classify
    /// something never takes it out of review.
    #[must_use]
    pub fn class_of(&self, kind: Kind, role: &str) -> Classification<'_> {
        self.class_of_written(None, kind, role)
    }

    /// The class of an item of a profile's kind: the first class that lists
    /// the kind's own name, and the class of its base kind otherwise.
    #[must_use]
    pub fn class_of_written(
        &self,
        name: Option<&str>,
        kind: Kind,
        role: &str,
    ) -> Classification<'_> {
        let own = name.and_then(|name| {
            self.classes
                .iter()
                .position(|class| class.selector.lists(name, role))
        });
        let found = own.or_else(|| {
            self.classes
                .iter()
                .position(|class| class.selector.selects(kind, role))
        });
        match found.and_then(|index| self.classes.get(index).map(|class| (index, class))) {
            Some((index, class)) => Classification {
                class: Some(&class.class),
                index: Some(index),
                reviewed: class.reviewed,
                floor: class.floor,
                admits: &class.admits,
            },
            None => Classification {
                class: None,
                index: None,
                reviewed: true,
                floor: true,
                admits: CARRIED_ONLY,
            },
        }
    }

    /// The least restricted class the occurrence may declare: the most
    /// restricted class of the minimum entries that select it, and the
    /// default when none does.
    #[must_use]
    pub fn minimum_disclosure(&self, kind: Kind, role: &str) -> Disclosure {
        self.minimum_disclosure_written(None, kind, role)
    }

    /// The same for an occurrence of a profile's kind: the entries that
    /// list its own name and those that list its base both apply.
    #[must_use]
    pub fn minimum_disclosure_written(
        &self,
        name: Option<&str>,
        kind: Kind,
        role: &str,
    ) -> Disclosure {
        self.disclosure
            .minimum
            .iter()
            .filter(|entry| entry.selector.selects_written(name, kind, role))
            .map(|entry| entry.class)
            .max()
            .unwrap_or(self.disclosure.default)
    }
}

/// `kinds[]` and `roles[]?` of an entry; a list that is present is not empty.
/// A kind is a name of the core or a name the profile lists; any other name
/// is refused.
fn selector(object: Object<'_>, profile: Option<&Profile>) -> Read<Selector> {
    let at = object.child("kinds");
    let listed = read::list(
        object.required("kinds")?,
        &at,
        1,
        Kind::ALL.len() + MAX_PROFILE_ENTRIES,
    )?;
    let (mut kinds, mut names) = (Vec::new(), Vec::new());
    for (index, value) in listed.iter().enumerate() {
        let place = format!("{at}/{index}");
        let name = read::text(value, &place)?;
        let fresh = match Kind::parse(name) {
            Some(kind) => {
                !kinds.contains(&kind) && {
                    kinds.push(kind);
                    true
                }
            }
            None if profile
                .is_some_and(|profile| profile.kinds.iter().any(|kind| kind.name == name)) =>
            {
                !names.iter().any(|known| known == name) && {
                    names.push(name.to_owned());
                    true
                }
            }
            None => return Err(Defect::new(UNKNOWN_NAME, place)),
        };
        if !fresh {
            return Err(Defect::new(DUPLICATE_IDENTIFIER, place));
        }
    }
    let roles = match object.optional("roles") {
        None => None,
        Some(value) => Some(read::identifiers(
            value,
            &object.child("roles"),
            1,
            MAX_PLAN_ENTRIES,
        )?),
    };
    Ok(Selector {
        kinds,
        names,
        roles,
    })
}

fn read_class(value: &Value, at: &str, profile: Option<&Profile>) -> Read<PlanClass> {
    let object = read::object(value, at)?
        .closed(&["class", "kinds", "roles", "reviewed", "floor", "admits"])?;
    let reviewed = object.boolean("reviewed")?;
    let (floor, admits) = if reviewed {
        let floor = object.boolean("floor")?;
        let admits = read::words(
            object.required("admits")?,
            &object.child("admits"),
            0,
            ReviewBasis::ALL.len(),
            ReviewBasis::parse,
        )?;
        // A floor class admits at most `carried`.
        if floor && admits.iter().any(|basis| *basis != ReviewBasis::Carried) {
            return Err(Defect::new(INCONSISTENT_MEMBERS, object.child("admits")));
        }
        (floor, admits)
    } else {
        // A class outside the review population has no floor and no basis.
        for name in ["floor", "admits"] {
            if object.has(name) {
                return Err(Defect::new(INCONSISTENT_MEMBERS, object.child(name)));
            }
        }
        (false, Vec::new())
    };
    Ok(PlanClass {
        class: object.identifier("class")?,
        selector: selector(object, profile)?,
        reviewed,
        floor,
        admits,
    })
}

fn read_rule(value: &Value, at: &str, profile: Option<&Profile>) -> Read<Rule> {
    let object = read::object(value, at)?.closed(&[
        "id",
        "statement",
        "subject",
        "result",
        "action",
        "role",
        "min_signers",
        "verified",
        "person",
        "apart",
    ])?;
    let (statement, statement_name) = statement_word(
        object.required("statement")?,
        &object.child("statement"),
        profile,
    )?;
    let result = match object.optional("result") {
        None => None,
        Some(value) => {
            let at = object.child("result");
            let result = read::word(value, &at, AttestationResult::parse)?;
            if !statement.concludes(result) {
                return Err(Defect::new(INCONSISTENT_MEMBERS, at));
            }
            Some(result)
        }
    };
    let action = match object.optional("action") {
        None => None,
        Some(value) => {
            let at = object.child("action");
            if statement != Statement::Authorization {
                return Err(Defect::new(INCONSISTENT_MEMBERS, at));
            }
            Some(read::identifier(value, &at)?)
        }
    };
    let subject_at = object.child("subject");
    let subject = read::object(object.required("subject")?, &subject_at)?
        .closed(&["kinds", "roles", "elements"])?;
    Ok(Rule {
        id: object.identifier("id")?,
        statement,
        statement_name,
        subject: selector(subject, profile)?,
        elements: match subject.optional("elements") {
            None => false,
            Some(value) => read::boolean(value, &subject.child("elements"))?,
        },
        result,
        action,
        role: object.identifier("role")?,
        min_signers: read::count(
            object.required("min_signers")?,
            &object.child("min_signers"),
            read::MAX_INTEGER,
        )?,
        verified: object.boolean("verified")?,
        person: object.boolean("person")?,
        apart: read::identifiers(
            object.required("apart")?,
            &object.child("apart"),
            0,
            MAX_PLAN_ENTRIES,
        )?,
    })
}

fn read_disclosure_plan(value: &Value, profile: Option<&Profile>) -> Read<DisclosurePlan> {
    let object = read::object(value, "/disclosure")?.closed(&["default", "minimum"])?;
    let mut minimum = Vec::new();
    for (index, entry) in object
        .list("minimum", 0, MAX_PLAN_ENTRIES)?
        .iter()
        .enumerate()
    {
        let at = format!("/disclosure/minimum/{index}");
        let entry = read::object(entry, &at)?.closed(&["kinds", "roles", "class"])?;
        minimum.push(DisclosureMinimum {
            selector: selector(entry, profile)?,
            class: entry.word("class", Disclosure::parse)?,
        });
    }
    Ok(DisclosurePlan {
        default: object.word("default", Disclosure::parse)?,
        minimum,
    })
}

fn read_experimental(value: &Value) -> Read<Experimental> {
    let object = read::object(value, "/experimental")?.closed(&["sampled", "queue", "units"])?;
    let mut sampled = Vec::new();
    for (index, entry) in object
        .list("sampled", 0, MAX_PLAN_ENTRIES)?
        .iter()
        .enumerate()
    {
        let at = format!("/experimental/sampled/{index}");
        let entry = read::object(entry, &at)?.closed(&["family", "min"])?;
        sampled.push(Sampled {
            family: entry.identifier("family")?,
            min: read::count(
                entry.required("min")?,
                &entry.child("min"),
                read::MAX_INTEGER,
            )?,
        });
    }
    read::distinct(sampled.iter().map(|entry| entry.family.as_str()), |index| {
        format!("/experimental/sampled/{index}/family")
    })?;
    // `queue?` is `support_weight`; absent means the review set keeps the
    // order of the manifest.
    let queue_by_support_weight = match object.optional("queue") {
        None => false,
        Some(value) => {
            if read::text(value, "/experimental/queue")? != "support_weight" {
                return Err(Defect::new(INVALID_VALUE, "/experimental/queue"));
            }
            true
        }
    };
    Ok(Experimental {
        sampled,
        queue_by_support_weight,
        units: object.boolean("units")?,
    })
}

fn read_review_credits(value: &Value) -> Read<ReviewCredits> {
    let object = read::object(value, "/review")?.closed(&["credits", "classes"])?;
    let mut review = ReviewCredits::default();
    if let Some(value) = object.optional("credits") {
        review.credits = read::words(value, "/review/credits", 1, 2, |text| {
            Conclusion::parse(text)
                .filter(|word| matches!(word, Conclusion::Accepted | Conclusion::Visited))
        })?;
        // `accepted`, or `accepted` and `visited`.
        if !review.credits.contains(&Conclusion::Accepted) {
            return Err(Defect::new(INCONSISTENT_MEMBERS, "/review/credits"));
        }
    }
    if let Some(value) = object.optional("classes") {
        review.classes = read::words(value, "/review/classes", 1, 2, PrincipalClass::parse)?;
    }
    Ok(review)
}

pub(super) fn decode_plan(
    bytes: &[u8],
    profile: Option<&Profile>,
    limits: &crate::Limits,
) -> Result<Plan, Defect> {
    let value = read::parse_record(bytes, MAX_BINDER_BYTES, limits)?;
    let object = read::object(&value, "")?.closed_with_extensions(&[
        "format",
        "id",
        "work_id",
        "classes",
        "rules",
        "disclosure",
        "experimental",
        "review",
    ])?;
    object.constant("format", PLAN_FORMAT)?;
    let mut classes = Vec::new();
    for (index, entry) in object
        .list("classes", 1, MAX_PLAN_ENTRIES)?
        .iter()
        .enumerate()
    {
        classes.push(read_class(entry, &format!("/classes/{index}"), profile)?);
    }
    read::distinct(classes.iter().map(|class| class.class.as_str()), |index| {
        format!("/classes/{index}/class")
    })?;
    let mut rules = Vec::new();
    for (index, entry) in object
        .list("rules", 0, MAX_PLAN_ENTRIES)?
        .iter()
        .enumerate()
    {
        rules.push(read_rule(entry, &format!("/rules/{index}"), profile)?);
    }
    read::distinct(rules.iter().map(|rule| rule.id.as_str()), |index| {
        format!("/rules/{index}/id")
    })?;
    Ok(Plan {
        id: object.identifier("id")?,
        work_id: object.identifier("work_id")?,
        classes,
        rules,
        disclosure: read_disclosure_plan(object.required("disclosure")?, profile)?,
        experimental: read_experimental(object.required("experimental")?)?,
        review: match object.optional("review") {
            None => ReviewCredits::default(),
            Some(value) => read_review_credits(value)?,
        },
    })
}

/// One statement of the operator: this signer holds this role.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Pin {
    pub signer: String,
    pub role: String,
    pub class: PrincipalClass,
}

/// The operator's statement of whom they trust for what. Supplied beside
/// the request; never read from the packet being examined.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct TrustPins {
    pub id: String,
    pub pins: Vec<Pin>,
}

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl TrustPins {
    /// Some pin names the signer, for any role.
    #[must_use]
    pub fn names(&self, signer: &str) -> bool {
        self.pins.iter().any(|pin| pin.signer == signer)
    }

    /// Some pin names the signer with this class, for any role: the
    /// operator holds the principal to be what a record says it is.
    #[must_use]
    pub fn holds(&self, signer: &str, class: PrincipalClass) -> bool {
        self.pins
            .iter()
            .any(|pin| pin.signer == signer && pin.class == class)
    }
}

/// Read a set of trust pins.
pub(super) fn decode_pins(bytes: &[u8], limits: &crate::Limits) -> Result<TrustPins, Defect> {
    let value = read::parse_record(bytes, MAX_BINDER_BYTES, limits)?;
    let object = read::object(&value, "")?.closed_with_extensions(&["format", "id", "pins"])?;
    object.constant("format", PINS_FORMAT)?;
    let mut pins = Vec::new();
    for (index, entry) in object.list("pins", 0, MAX_PINS)?.iter().enumerate() {
        let at = format!("/pins/{index}");
        let entry = read::object(entry, &at)?.closed(&["signer", "role", "class"])?;
        pins.push(Pin {
            signer: read::reference(entry.required("signer")?, &entry.child("signer"))?,
            role: entry.identifier("role")?,
            class: entry.word("class", PrincipalClass::parse)?,
        });
    }
    Ok(TrustPins {
        id: object.identifier("id")?,
        pins,
    })
}
