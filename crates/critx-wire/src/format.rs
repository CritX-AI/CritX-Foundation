//! Pinned schemas for the record readers supplied by this crate.
use crate::{Sha256Hex, sha256_hex};
use std::sync::LazyLock;

#[derive(Debug)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub struct Format {
    pub id: &'static str,
    pub owner: &'static str,
    pub schema: &'static [u8],
    pub schema_sha256: Sha256Hex,
}
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
impl Format {
    #[must_use]
    pub fn new(id: &'static str, owner: &'static str, schema: &'static [u8]) -> Self {
        Self {
            id,
            owner,
            schema,
            schema_sha256: sha256_hex(schema),
        }
    }
}
static FORMATS: LazyLock<[Format; 10]> = LazyLock::new(|| {
    [
        Format::new(
            "critx-native/2",
            "critx-wire",
            include_bytes!("../schemas/native-v2.schema.json"),
        ),
        Format::new(
            "critx-wire.packet/1",
            "critx-wire",
            include_bytes!("../schemas/packet.schema.json"),
        ),
        Format::new(
            "critx-wire.attestation/1",
            "critx-wire",
            include_bytes!("../schemas/attestation.schema.json"),
        ),
        Format::new(
            "critx-wire.derivation/1",
            "critx-wire",
            include_bytes!("../schemas/derivation.schema.json"),
        ),
        Format::new(
            "critx-wire.disclosure/1",
            "critx-wire",
            include_bytes!("../schemas/disclosure.schema.json"),
        ),
        Format::new(
            "critx-wire.openings/1",
            "critx-wire",
            include_bytes!("../schemas/openings.schema.json"),
        ),
        Format::new(
            "critx-wire.trust-pins/1",
            "critx-wire",
            include_bytes!("../schemas/trust-pins.schema.json"),
        ),
        Format::new(
            "critx-wire.assurance-plan/1",
            "critx-wire",
            include_bytes!("../schemas/assurance-plan.schema.json"),
        ),
        Format::new(
            "critx-wire.profile/1",
            "critx-wire",
            include_bytes!("../schemas/profile.schema.json"),
        ),
        Format::new(
            "critx.inventory/1",
            "critx-wire",
            include_bytes!("../schemas/inventory.schema.json"),
        ),
    ]
});
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn formats() -> impl Iterator<Item = &'static Format> {
    FORMATS.iter()
}

// Packet profiles cannot claim these names or any name Wire implements in formats().
// Reservation does not imply that a record reader exists.
const RESERVED_IDS: &[&str] = &[
    crate::packet::DECLARED_READER,
    crate::packet::BINDER_READER,
    crate::packet::DIGEST_MENTION_READER,
    PROOF_RECEIPT_FORMAT,
    "critx.plan/1",
    "critx.run/1",
    "critx.decision/1",
    "critx.profile/1",
    "critx.critic-verdict/1",
    "critx.release-authorization/1",
    "critx.release-authorization/2",
    "critx.review/1",
    "critx.review-requirements/1",
    "regen.requirement-set/1",
    "regen.outputs/1",
    "regen.glossary/1",
    "critx.examination/1",
    "critx-cert-policy/1",
    "critx.runner/1",
    "critx.native-test.lab-enrollment/1",
    "critx.package-verification/1",
    "critx.release-train/1",
    "critx.release-train/2",
    "critx.release-description/1",
    "critx.delegation-run/1",
    "critx.assurance-case/2",
    "critx.assurance-set/1",
    "critx.assurance-set-refresh/1",
    "critx-signed-release/1",
    "critx-signed-release/2",
    "critx.integration-compat/1",
    "critx.guidelines/2",
    // Reserved runtime names, not record formats.
    "critx.duroxide.plan/1",
    "critx.duroxide.frontier/1",
    "critx.duroxide.step/1",
    "critx.duroxide.wake/1",
    // Retired names are not released for reuse.
    "critx.frontier/1",
    "critx.step/1",
    "critx.wake/1",
    "pcx.critic-verdict",
    "pcx.mission-outcome",
    "critx-signed-release",
    "regen.outputs",
    "critx-wire.adapt-input/1",
    "critx-wire.examination/1",
    "critx-wire.review-record/1",
    "critx-wire.justification/1",
    "critx-wire.review-input/1",
    "critx-cert-input/2",
    "critx-companion-source-inventory/1",
    "critx-cert-report/2",
    "critx-cert-summary/1",
    "critx-check-definition/1",
    "critx-check-result/1",
    "critx-check-receipt/1",
    "critx.guidelines/1",
    "critx.review-remarks.draft/1",
    "critx.review-triage.draft/1",
    "regen.review-remarks/1",
    "regen.review-remarks/2",
    "regen.review-rendering/1",
    "regen.review-events/1",
    "regen.review-save/1",
    "regen.review-checkpoint/1",
    "regen.review-dispositions/1",
    "critx-review-change-capture/1",
    "critx-review-change-input/1",
    "critx-review-change/1",
    "critx-review-input/hephaestus",
    "critx-review-packet-input/1",
    "critx-review-packet/hephaestus",
    "critx-review-lens/hephaestus",
    "critx-review-lens-result/hephaestus",
    "critx-review-units/hephaestus",
    "critx-review-coverage/hephaestus",
    "critx-review-inspection/1",
    "critx-review-inspection/2",
    "critx-review-examination/1",
    "critx-review-examination/2",
    "critx-review-follow-up/1",
    "critx-review-explanation/1",
    "critx-review-graph/1",
    "critx-review-traversal/1",
    "critx-review-risk/1",
    "critx-review-justification/1",
    "critx-review-transfer/1",
];

/// Protocol supplies the proof reader; Wire only reserves its identifier.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const PROOF_RECEIPT_FORMAT: &str = "critx-proof-receipt/1";

pub(crate) fn reserved_reader_id(id: &str) -> bool {
    RESERVED_IDS.contains(&id) || formats().any(|f| f.id == id)
}
