//! Shared protocol record readers. A checked shape grants no authority.
pub mod checks;
mod codec;
mod edges;
mod model;
#[cfg(feature = "review")]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub mod review;
mod rules;
mod validate;
pub use codec::{decode, encode};
pub use critx_wire::{Action, Code, Refusal};
pub use edges::{EdgeRef, FieldRole, references};
pub use model::*;
pub use validate::{BindingViews, BoundEdge, Checked, ResolvedProfile, ViewId, validate};
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub type P<T> = Result<T, Refusal>;

pub use critx_wire::Format;
static PROOF: std::sync::LazyLock<Format> = std::sync::LazyLock::new(|| {
    Format::new(
        checks::ProofReceipt::FORMAT,
        "critx-protocol",
        checks::PROOF_SCHEMA,
    )
});
static LIFECYCLE: std::sync::LazyLock<[Format; 7]> = std::sync::LazyLock::new(|| {
    macro_rules! format {
        ($ty:ty, $name:literal) => {
            Format::new(
                <$ty>::FORMAT,
                "critx-protocol",
                include_bytes!(concat!("../schemas/", $name, ".schema.json")),
            )
        };
    }
    [
        format!(Plan, "plan"),
        format!(Run, "run"),
        format!(Decision, "decision"),
        format!(Profile, "profile"),
        format!(CriticVerdict, "critic-verdict"),
        format!(ReleaseAuthorization, "release-authorization"),
        format!(ReleaseAuthorizationV2, "release-authorization-v2"),
    ]
});

/// Only implemented foundation record readers. Reader IDs and runtime names are not records.
pub fn formats() -> impl Iterator<Item = &'static Format> {
    critx_wire::formats()
        .chain(std::iter::once(&*PROOF))
        .chain(LIFECYCLE.iter())
}

pub(crate) const RELEASE_PROFILE_KEY: &str = ".critx/installed/profiles/release/1.0.0.json";

/// Installed root profiles. Selection and path-floor matching belong to Workflow.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const BUILTIN_PROFILES: &[(&str, &[u8])] = &[
    (
        ".critx/installed/profiles/quick/1.0.0.json",
        include_bytes!("../profiles/quick.json"),
    ),
    (
        ".critx/installed/profiles/change/1.0.0.json",
        include_bytes!("../profiles/change.json"),
    ),
    (
        ".critx/installed/profiles/mission/1.0.0.json",
        include_bytes!("../profiles/mission.json"),
    ),
    (
        RELEASE_PROFILE_KEY,
        include_bytes!("../profiles/release.json"),
    ),
];

/// Add these originals before constructing a view. `ArtifactSet::new` checks collisions and limits.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn add_installed_profiles(artifacts: &mut Vec<critx_wire::SealedArtifact<'_>>) {
    artifacts.extend(
        BUILTIN_PROFILES
            .iter()
            .map(|&(key, bytes)| critx_wire::SealedArtifact { key, bytes }),
    );
}

/// Published shape of a critic answer (an output, not a lifecycle record).
pub const CRITIC_ANSWER_SCHEMA: &[u8] = include_bytes!("../schemas/critic-answer.schema.json");

/// Names outside the schema registry. Select optional review readers explicitly;
/// the lifecycle decoder never falls back to another reader.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const REFERENCE_FORMATS: &[(&str, &str)] = &[
    ("critx.review/1", "critx-protocol"),
    ("critx.review-requirements/1", "critx-protocol"),
    ("regen.requirement-set/1", "regen-core"),
    ("regen.outputs/1", "regen-core"),
    ("regen.glossary/1", "regen-render"),
    ("critx.examination/1", "critx-cert"),
    ("critx-cert-policy/1", "critx-cert"),
    ("critx.runner/1", "critx-runners"),
    ("critx.native-test.lab-enrollment/1", "critx-runners"),
    ("critx.package-verification/1", "critx-runners"),
    ("critx.release-train/1", "critx-workflow"),
    ("critx.release-train/2", "critx-workflow"),
    ("critx.release-description/1", "critx-workflow"),
    ("critx.delegation-run/1", "critx-workflow"),
    ("critx.assurance-case/2", "critx-workflow"),
    ("critx.assurance-set/1", "critx-workflow"),
    ("critx.assurance-set-refresh/1", "critx-workflow"),
    ("critx-signed-release/1", "critx-workflow"),
    ("critx-signed-release/2", "critx-workflow"),
    ("critx.integration-compat/1", "critx-integrations"),
    ("critx.guidelines/2", "critx-guidelines"),
];
