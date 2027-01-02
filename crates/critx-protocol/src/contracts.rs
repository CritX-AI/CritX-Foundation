//! Shared JSON contracts for policy, discovery, assurance and examination.
//! Implements: FND-05.
//!
//! The schema applies to a parsed value. Select the reader, input budgets and
//! cross-record checks independently of any supplied format identifier.

use crate::{
    Format, add, equivalence, measurement, reduction_proposal, repo_brief, repo_graph, verification,
};

pub const POLICY_FORMAT: &str = "critx-cert-policy/1";
pub const POLICY_SCHEMA: &[u8] = include_bytes!("../schemas/policy.schema.json");
pub const TEST_DISCOVERY_FORMAT: &str = "critx.test-discovery/1";
pub const TEST_DISCOVERY_SCHEMA: &[u8] = include_bytes!("../schemas/test-discovery.schema.json");
pub const ASSURANCE_CASE_FORMAT: &str = "critx.assurance-case/2";
pub const ASSURANCE_CASE_SCHEMA: &[u8] = include_bytes!("../schemas/assurance-case.schema.json");
pub const ASSURANCE_SET_FORMAT: &str = "critx.assurance-set/1";
pub const ASSURANCE_SET_SCHEMA: &[u8] = include_bytes!("../schemas/assurance-set.schema.json");
pub const EXAMINATION_FORMAT: &str = "critx.examination/1";
pub const EXAMINATION_SCHEMA: &[u8] = include_bytes!("../schemas/examination.schema.json");

pub(super) static SHARED: std::sync::LazyLock<[Format; 13]> = std::sync::LazyLock::new(|| {
    [
        (add::ADD_BUNDLE_FORMAT, add::ADD_BUNDLE_SCHEMA),
        (
            reduction_proposal::REDUCTION_PROPOSAL_FORMAT,
            reduction_proposal::REDUCTION_PROPOSAL_SCHEMA,
        ),
        (repo_graph::REPO_GRAPH_FORMAT, repo_graph::REPO_GRAPH_SCHEMA),
        (
            repo_graph::GRAPH_OVERLAY_FORMAT,
            repo_graph::GRAPH_OVERLAY_SCHEMA,
        ),
        (repo_brief::REPO_BRIEF_FORMAT, repo_brief::REPO_BRIEF_SCHEMA),
        (
            verification::VERIFICATION_RECIPE_FORMAT,
            verification::VERIFICATION_RECIPE_SCHEMA,
        ),
        (
            measurement::TARGET_MEASUREMENT_FORMAT,
            measurement::TARGET_MEASUREMENT_SCHEMA,
        ),
        (
            equivalence::INSTRUMENTATION_EQUIVALENCE_FORMAT,
            equivalence::INSTRUMENTATION_EQUIVALENCE_SCHEMA,
        ),
        (POLICY_FORMAT, POLICY_SCHEMA),
        (TEST_DISCOVERY_FORMAT, TEST_DISCOVERY_SCHEMA),
        (ASSURANCE_CASE_FORMAT, ASSURANCE_CASE_SCHEMA),
        (ASSURANCE_SET_FORMAT, ASSURANCE_SET_SCHEMA),
        (EXAMINATION_FORMAT, EXAMINATION_SCHEMA),
    ]
    .map(|(id, schema)| Format::new(id, "critx-protocol", schema))
});
