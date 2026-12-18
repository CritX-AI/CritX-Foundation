//! Bindings, view citations and availability.
//! Lean: `WireRevision/Citation.lean`.

use super::digest::Sha256;

/// A schema, semantic bundle, profile registry or catalog.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct ContractBinding {
    pub id: u32,
    pub bytes: u64,
    pub sha256: Sha256,
}

/// One occurrence, with every member the wire shape has. An optional member
/// is `None` when it is not declared, and an undeclared member is not equal
/// to a declared one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Binding {
    pub id: u32,
    pub role: u16,
    pub bytes: u64,
    pub sha256: Sha256,
    pub format: Option<u32>,
    pub media_type: Option<u32>,
    pub profile: Option<ContractBinding>,
}

/// A generated record that is not an occurrence of a closure.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct RecordBinding {
    pub format: u32,
    pub bytes: u64,
    pub sha256: Sha256,
}

/// Not an ordinal: a level is compared for equality only.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub enum ValidationLevel {
    Bytes,
    Header,
    LocalStructure,
    RelationshipClosure,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct ReaderSelection {
    pub catalog: ContractBinding,
    pub reader: u32,
    pub level: ValidationLevel,
}

/// The record, a non-empty list of inputs (one manifest binding when a
/// closure exists, otherwise every input of the operation in its declared
/// order), the effective parameters and the reader.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Citation<'a> {
    pub record: RecordBinding,
    pub inputs: &'a [Binding],
    pub parameters: RecordBinding,
    pub reader: ReaderSelection,
}

/// The identity of one produced result.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct ResultIdentity<'a> {
    pub record: RecordBinding,
    pub inputs: &'a [Binding],
    pub parameters: RecordBinding,
    pub reader: ReaderSelection,
}

fn same_contract(left: &ContractBinding, right: &ContractBinding) -> bool {
    left.id == right.id && left.bytes == right.bytes && left.sha256 == right.sha256
}

fn same_optional(left: Option<u32>, right: Option<u32>) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

fn same_binding(left: &Binding, right: &Binding) -> bool {
    left.id == right.id
        && left.role == right.role
        && left.bytes == right.bytes
        && left.sha256 == right.sha256
        && same_optional(left.format, right.format)
        && same_optional(left.media_type, right.media_type)
        && match (&left.profile, &right.profile) {
            (None, None) => true,
            (Some(a), Some(b)) => same_contract(a, b),
            _ => false,
        }
}

fn same_record(left: &RecordBinding, right: &RecordBinding) -> bool {
    left.format == right.format && left.bytes == right.bytes && left.sha256 == right.sha256
}

#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the lengths match and the index is bounded by the left length"
)]
fn same_inputs(left: &[Binding], right: &[Binding]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut index = 0;
    while index < left.len() {
        if !same_binding(&left[index], &right[index]) {
            return false;
        }
        index += 1;
    }
    true
}

fn same_reader(left: &ReaderSelection, right: &ReaderSelection) -> bool {
    same_contract(&left.catalog, &right.catalog)
        && left.reader == right.reader
        && left.level == right.level
}

/// A citation attaches to a result only when it names at least one input and
/// every identity agrees.
#[must_use]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn cites(citation: &Citation<'_>, result: &ResultIdentity<'_>) -> bool {
    !citation.inputs.is_empty()
        && same_record(&citation.record, &result.record)
        && same_inputs(citation.inputs, result.inputs)
        && same_record(&citation.parameters, &result.parameters)
        && same_reader(&citation.reader, &result.reader)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub enum Availability<'a> {
    Inline,
    Retained { locator: &'a [u16] },
    NotRetained,
}

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl Availability<'_> {
    /// Only a retained locator promises later retrieval.
    #[must_use]
    pub const fn promises_retrieval(&self) -> bool {
        matches!(self, Self::Retained { .. })
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    const K: usize = 2;

    struct Side {
        record: RecordBinding,
        inputs: [Binding; K],
        count: usize,
        parameters: RecordBinding,
        reader: ReaderSelection,
    }

    fn any_side() -> Side {
        let side = Side {
            record: kani::any(),
            inputs: kani::any(),
            count: kani::any(),
            parameters: kani::any(),
            reader: kani::any(),
        };
        kani::assume(side.count <= K);
        side
    }

    fn citation(side: &Side) -> Citation<'_> {
        Citation {
            record: side.record,
            inputs: &side.inputs[..side.count],
            parameters: side.parameters,
            reader: side.reader,
        }
    }

    fn result(side: &Side) -> ResultIdentity<'_> {
        ResultIdentity {
            record: side.record,
            inputs: &side.inputs[..side.count],
            parameters: side.parameters,
            reader: side.reader,
        }
    }

    /// The comparator looks at every member: it accepts exactly when the
    /// citation names an input and is the same as the result in every byte.
    #[kani::proof]
    #[kani::unwind(4)]
    fn cites_compares_every_member() {
        let (left, right) = (any_side(), any_side());
        let (citation, result) = (citation(&left), result(&right));
        let whole = left.count >= 1
            && citation.record == result.record
            && citation.inputs == result.inputs
            && citation.parameters == result.parameters
            && citation.reader == result.reader;
        assert_eq!(cites(&citation, &result), whole);
        if cites(&citation, &result) {
            assert!(left.count == right.count);
            let input: usize = kani::any();
            kani::assume(input < left.count);
            assert!(left.inputs[input].sha256 == right.inputs[input].sha256);
            assert!(left.inputs[input].id == right.inputs[input].id);
            assert!(left.inputs[input].role == right.inputs[input].role);
            assert!(left.inputs[input].bytes == right.inputs[input].bytes);
            assert!(left.inputs[input].format == right.inputs[input].format);
            assert!(left.inputs[input].media_type == right.inputs[input].media_type);
            assert!(left.inputs[input].profile == right.inputs[input].profile);
            assert!(left.record.format == right.record.format);
            assert!(left.record.sha256 == right.record.sha256);
            assert!(left.record.bytes == right.record.bytes);
            assert!(left.parameters.sha256 == right.parameters.sha256);
            assert!(left.reader.catalog.sha256 == right.reader.catalog.sha256);
            assert!(left.reader.reader == right.reader.reader);
            assert!(left.reader.level == right.reader.level);
        }
    }

    /// A citation of one closure never attaches to a result over another,
    /// including one whose input has the same digest under another
    /// occurrence identity or role, or other effective parameters.
    #[kani::proof]
    #[kani::unwind(4)]
    fn a_citation_does_not_transfer_between_closures() {
        let (cited, original, derivative) = (any_side(), any_side(), any_side());
        let citation = citation(&cited);
        kani::assume(cites(&citation, &result(&original)));
        let other = result(&derivative);
        if original.inputs[..original.count] != derivative.inputs[..derivative.count] {
            assert!(!cites(&citation, &other));
        }
        if original.count == derivative.count && original.count >= 1 {
            let input: usize = kani::any();
            kani::assume(input < original.count);
            if original.inputs[input].sha256 == derivative.inputs[input].sha256
                && (original.inputs[input].id != derivative.inputs[input].id
                    || original.inputs[input].role != derivative.inputs[input].role)
            {
                assert!(!cites(&citation, &other));
            }
        }
        if original.parameters != derivative.parameters {
            assert!(!cites(&citation, &other));
        }
        // An input that declares a member the cited input does not declare is
        // another binding.
        if original.count == derivative.count && original.count >= 1 {
            let input: usize = kani::any();
            kani::assume(input < original.count);
            if original.inputs[input].media_type.is_none()
                != derivative.inputs[input].media_type.is_none()
                || original.inputs[input].format != derivative.inputs[input].format
                || original.inputs[input].profile != derivative.inputs[input].profile
            {
                assert!(!cites(&citation, &other));
            }
        }
    }

    /// Only the retained state promises retrieval.
    #[kani::proof]
    fn only_a_retained_record_promises_retrieval() {
        let locator = [1_u16, 2];
        assert!(Availability::Retained { locator: &locator }.promises_retrieval());
        assert!(!Availability::Inline.promises_retrieval());
        assert!(!Availability::NotRetained.promises_retrieval());
    }
}
