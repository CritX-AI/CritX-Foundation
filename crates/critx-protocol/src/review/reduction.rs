//! Decide which packet items need review and identify the basis for each omission.
//! The caller supplies the plan and the current examination facts.

/// One item of the head packet.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Item {
    pub id: u32,
    pub class: u32,
    /// Falls from a generated item to its origin and from a proof to its
    /// statement.
    pub rank: u32,
}

/// The check that ties an item to another one, and that other item: a
/// relation check and the origin, or a proof check and the statement.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Link {
    pub check: u32,
    pub target: u32,
}

/// Why an item is left out of the review set.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Basis {
    /// An earlier review of the same entry, with nothing changed in its support.
    Carried,
    /// A passing check ties the item to an origin that is itself accounted for.
    Verified { check: u32, origin: u32 },
    /// A passing proof check ties the item to a statement that is itself
    /// accounted for.
    Proved { check: u32, statement: u32 },
    /// The planned sample of the item's family was reviewed without a finding.
    Sampled { family: u32 },
    /// A person accepted that the item is outside the scope of this review.
    Excluded,
}

/// The numbers of the basis kinds, as the plan and the justifications count
/// them.
pub(super) const CARRIED: u8 = 0;
pub(super) const VERIFIED: u8 = 1;
pub(super) const PROVED: u8 = 2;
pub(super) const SAMPLED: u8 = 3;
pub(super) const EXCLUDED: u8 = 4;

impl Basis {
    #[must_use]
    pub const fn kind(self) -> u8 {
        match self {
            Self::Carried => CARRIED,
            Self::Verified { .. } => VERIFIED,
            Self::Proved { .. } => PROVED,
            Self::Sampled { .. } => SAMPLED,
            Self::Excluded => EXCLUDED,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Decision {
    Review,
    Waived(Basis),
}

pub(super) const fn is_review(decision: Decision) -> bool {
    matches!(decision, Decision::Review)
}

/// The review plan, frozen with the contract.
pub(super) trait Plan {
    /// The class admits the basis kind (0 carried, 1 verified, 2 proved,
    /// 3 sampled, 4 excluded).
    fn admits(&self, class: u32, kind: u8) -> bool;
    /// A class that only an unchanged earlier review can keep out of the
    /// review set.
    fn floor(&self, class: u32) -> bool;
    /// Smallest sample of a family; 0 admits no sampling for it.
    fn sample_min(&self, family: u32) -> usize;
}

/// What the current examination holds about items and checks, by identifier.
pub(super) trait Facts {
    /// An admitted review record binds this item's unchanged entry.
    fn credit(&self, id: u32) -> bool;
    /// The obligation passed in the current examination.
    fn passed(&self, check: u32) -> bool;
    /// A justification that a person accepted covers the item for the basis
    /// kind.
    fn justified(&self, id: u32, kind: u8) -> bool;
    /// Generated item: the relation check and the origin.
    fn origin(&self, id: u32) -> Option<Link>;
    /// Proof body: the proof check and the statement.
    fn statement(&self, id: u32) -> Option<Link>;
    fn family(&self, id: u32) -> Option<u32>;
    fn in_sample(&self, id: u32) -> bool;
    /// A current review of the item ended without a finding.
    fn reviewed_ok(&self, id: u32) -> bool;
}

/// The context of one examination.
pub(super) struct Ctx<'a, F: Facts> {
    pub items: &'a [Item],
    /// The impact set of the change.
    pub touched: &'a [u32],
    pub facts: &'a F,
}

impl<F: Facts> core::fmt::Debug for Ctx<'_, F> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Ctx")
            .field("items", &self.items)
            .field("touched", &self.touched)
            .finish_non_exhaustive()
    }
}

/// An item with the identifier and a lower rank is in the packet.
fn below<F: Facts>(ctx: &Ctx<'_, F>, item: &Item, id: u32) -> bool {
    ctx.items
        .iter()
        .any(|other| other.id == id && other.rank < item.rank)
}

/// The planned sample of a family is as large as the plan asks and every
/// member has a current review without a finding. A member is an item of the
/// family that is in the sample.
fn sample_ok<P: Plan, F: Facts>(plan: &P, ctx: &Ctx<'_, F>, family: u32) -> bool {
    let minimum = plan.sample_min(family);
    let mut size = 0_usize;
    let mut clean = true;
    for item in ctx.items {
        let id = item.id;
        if ctx.facts.family(id) == Some(family) && ctx.facts.in_sample(id) {
            size += 1;
            if !ctx.facts.reviewed_ok(id) {
                clean = false;
            }
        }
    }
    0 < minimum && minimum <= size && clean
}

fn carries<P: Plan, F: Facts>(plan: &P, ctx: &Ctx<'_, F>, item: &Item) -> bool {
    !ctx.touched.contains(&item.id) && ctx.facts.credit(item.id) && plan.admits(item.class, CARRIED)
}

fn verified_basis<P: Plan, F: Facts>(plan: &P, ctx: &Ctx<'_, F>, item: &Item) -> Option<Basis> {
    match ctx.facts.origin(item.id) {
        Some(link) => {
            if plan.admits(item.class, VERIFIED)
                && ctx.facts.justified(item.id, VERIFIED)
                && ctx.facts.passed(link.check)
                && below(ctx, item, link.target)
            {
                Some(Basis::Verified {
                    check: link.check,
                    origin: link.target,
                })
            } else {
                None
            }
        }
        None => None,
    }
}

fn proved_basis<P: Plan, F: Facts>(plan: &P, ctx: &Ctx<'_, F>, item: &Item) -> Option<Basis> {
    match ctx.facts.statement(item.id) {
        Some(link) => {
            if plan.admits(item.class, PROVED)
                && ctx.facts.justified(item.id, PROVED)
                && ctx.facts.passed(link.check)
                && below(ctx, item, link.target)
            {
                Some(Basis::Proved {
                    check: link.check,
                    statement: link.target,
                })
            } else {
                None
            }
        }
        None => None,
    }
}

fn sampled_basis<P: Plan, F: Facts>(plan: &P, ctx: &Ctx<'_, F>, item: &Item) -> Option<Basis> {
    match ctx.facts.family(item.id) {
        Some(family) => {
            if plan.admits(item.class, SAMPLED)
                && ctx.facts.justified(item.id, SAMPLED)
                && !ctx.facts.in_sample(item.id)
                && sample_ok(plan, ctx, family)
            {
                Some(Basis::Sampled { family })
            } else {
                None
            }
        }
        None => None,
    }
}

fn excluded_basis<P: Plan, F: Facts>(plan: &P, ctx: &Ctx<'_, F>, item: &Item) -> Option<Basis> {
    if plan.admits(item.class, EXCLUDED) && ctx.facts.justified(item.id, EXCLUDED) {
        Some(Basis::Excluded)
    } else {
        None
    }
}

/// The decision for one item. An untouched item with a credit is carried
/// when the plan admits that. A floor class is otherwise reviewed. Any other
/// item is left out only on a basis the plan admits for its class, tried in
/// this order: verified, proved, sampled, excluded.
pub(super) fn dispose<P: Plan, F: Facts>(plan: &P, ctx: &Ctx<'_, F>, item: &Item) -> Decision {
    if carries(plan, ctx, item) {
        return Decision::Waived(Basis::Carried);
    }
    if plan.floor(item.class) {
        return Decision::Review;
    }
    if let Some(basis) = verified_basis(plan, ctx, item) {
        return Decision::Waived(basis);
    }
    if let Some(basis) = proved_basis(plan, ctx, item) {
        return Decision::Waived(basis);
    }
    if let Some(basis) = sampled_basis(plan, ctx, item) {
        return Decision::Waived(basis);
    }
    if let Some(basis) = excluded_basis(plan, ctx, item) {
        return Decision::Waived(basis);
    }
    Decision::Review
}
