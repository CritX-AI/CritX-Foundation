//! Content comes only from readers selected by the caller.
use super::{
    FactReason,
    binder::{Binder, OccurrenceRef, Statement},
    manifest::{Kind, RelationName},
};
use crate::{Digest, Limits, W};

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const DIGEST_MENTION_READER: &str = "critx-wire.digest-mention/1";
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const GLOSSARY_ROLE: &str = "glossary";
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const GLOSSARY_READER: &str = "regen.glossary/1";

/// A pure bounded reader; implementations consume only the supplied bytes.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub trait ContentReader {
    /// # Errors
    /// The selected artifact cannot be interpreted as bounded statements by this reader.
    fn statements(&self, bytes: &[u8], limits: &Limits) -> W<Vec<ContentStatement>>;
}

/// An occurrence as a carrier's bytes name it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub enum Who {
    /// The carrier itself.
    Carrier,
    /// An occurrence identifier of the same packet, as a binder writes it.
    Occurrence(String),
    /// A native name, to be mapped through the carrier's `names` table.
    Native(String),
}

/// One thing a carrier's bytes state.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct ContentStatement {
    /// The relation the statement is, or `None` for a bare mention: an
    /// occurrence named with its digest that the record carries no relation to.
    pub relation: Option<RelationName>,
    pub source: Who,
    pub source_digest: Option<Digest>,
    pub target: Who,
    pub target_digest: Option<Digest>,
    /// The length the carrier states for the target, when it states one.
    pub target_bytes: Option<u64>,
}

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl ContentStatement {
    fn relation(relation: RelationName, target: Who, digest: Digest) -> Self {
        Self {
            relation: Some(relation),
            source: Who::Carrier,
            source_digest: None,
            target,
            target_digest: Some(digest),
            target_bytes: None,
        }
    }

    fn mention(occurrence: &str, digest: &Digest) -> Self {
        Self {
            relation: None,
            source: Who::Carrier,
            source_digest: None,
            target: Who::Occurrence(occurrence.to_owned()),
            target_digest: Some(digest.clone()),
            target_bytes: None,
        }
    }
}
/// What a binder record states, and the kind its occurrence has to have.
pub(crate) fn binder_statements(
    binder: &Binder,
    kind: Kind,
) -> Result<Vec<ContentStatement>, FactReason> {
    let mut stated = Vec::new();
    let mention = |reference: &Option<OccurrenceRef>, stated: &mut Vec<ContentStatement>| {
        if let Some(reference) = reference {
            // Every binder rests on what it names as its own source.
            stated.push(ContentStatement::relation(
                RelationName::DependsOn,
                Who::Occurrence(reference.occurrence.clone()),
                reference.sha256.clone(),
            ));
        }
    };
    let expected: &[Kind] = match binder {
        Binder::Attestation(record) => {
            let relation = match record.statement {
                Statement::Signature => RelationName::Signs,
                Statement::Review | Statement::Verdict | Statement::Examination => {
                    RelationName::Reviews
                }
                Statement::Acceptance | Statement::Authorization => RelationName::Decides,
            };
            for subject in &record.subjects {
                stated.push(ContentStatement::relation(
                    relation,
                    Who::Occurrence(subject.occurrence.clone()),
                    subject.sha256.clone(),
                ));
            }
            mention(&record.bundle, &mut stated);
            mention(&record.receipt, &mut stated);
            mention(&record.source, &mut stated);
            match record.statement {
                Statement::Acceptance | Statement::Authorization => &[Kind::Decision],
                _ => &[Kind::Attestation],
            }
        }
        Binder::Derivation(record) => {
            let derivative = Who::Occurrence(record.derivative.occurrence.clone());
            let mut rests_on = |relation: RelationName, target: &OccurrenceRef| {
                stated.push(ContentStatement {
                    relation: Some(relation),
                    source: derivative.clone(),
                    source_digest: Some(record.derivative.sha256.clone()),
                    target: Who::Occurrence(target.occurrence.clone()),
                    target_digest: Some(target.sha256.clone()),
                    target_bytes: None,
                });
            };
            rests_on(RelationName::DerivesFrom, &record.original);
            for target in [&record.operation, &record.losses].into_iter().flatten() {
                rests_on(RelationName::DependsOn, target);
            }
            if let Some(checker) = &record.checker {
                rests_on(RelationName::DependsOn, &checker.result);
            }
            &[Kind::Derivation]
        }
        Binder::Disclosure(record) => {
            // A disclosure record carries no relation. It names each
            // withheld occurrence whose digest may be shown.
            for omission in &record.omissions {
                if let (None, Some(sha256)) = (&omission.pointer, &omission.sha256) {
                    stated.push(ContentStatement::mention(&omission.occurrence, sha256));
                }
            }
            &[Kind::Policy]
        }
        // An openings record is written beside a packet, never inside one.
        Binder::Openings(_) => &[],
    };
    if expected.contains(&kind) {
        Ok(stated)
    } else {
        Err(FactReason::KindMismatch)
    }
}

/// The bytes contain the 64 lowercase hexadecimal digits of the digest.
#[must_use]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn mentions_digest(bytes: &[u8], digest: &Digest) -> bool {
    let needle = digest.as_str().trim_start_matches("sha256:").as_bytes();
    needle.len() == 64 && bytes.windows(needle.len()).any(|window| window == needle)
}
