//! The selection is also the read allowlist. Logical keys never select paths.
use std::{fs::File, io::Read, path::Path};

use critx_wire::{Bytes, Digest, JsonLimits, RecordRef, Sha256Hex, parse_bounded_json, sha256_hex};
use serde_json::{Value, json};

use super::Result;

const GOLDEN: &str = "crates/critx-protocol/tests/golden";
const LIFE: &str = "Lifecycle";
const REVIEW: &str = "Draft review";
const CASE: &str = "Assurance case";
const FORMAL: &str = "Formalizations";
const KANI_RESULTS: &str = "crates/critx-wire/proofs/results/kani.tsv";
const PACKET_REVIEW: &str = "crates/critx-protocol/src/review/packet/review.rs";

const INPUT: JsonLimits = JsonLimits {
    max_bytes: 64 * 1024,
    max_depth: 24,
    max_nodes: 8192,
    max_string_bytes: 4096,
    max_container_entries: 512,
};

pub(super) fn read(path: &Path, limit: usize) -> Result<String> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(format!("limit: more than {limit} bytes; select a smaller file").into());
    }
    Ok(String::from_utf8(bytes)?)
}

pub(super) struct FileRecord {
    pub id: String,
    pub group: &'static str,
    pub path: String,
    pub text: String,
    pub digest: Sha256Hex,
    pub fields: Option<Value>,
    pub links: Vec<Link>,
}

pub(super) struct Link {
    pub field: String,
    pub key: String,
    pub digest: Sha256Hex,
    pub length: Option<u64>,
    pub target: Option<String>,
    pub state: &'static str,
}

impl FileRecord {
    // Keep the view name visible for repeated paths such as inventory.json.
    fn view_file(&self) -> Option<(&str, &str)> {
        let file = self.path.strip_prefix(GOLDEN)?.strip_prefix('/')?;
        let file = file.trim_end_matches(".txt");
        let (view, key) = file.split_once('/')?;
        matches!(view, "add" | "recipe" | "measurement" | "equivalence").then_some((file, key))
    }

    pub fn name(&self) -> &str {
        if self.path.ends_with("/tests/proof_digests.rs") || self.path == PACKET_REVIEW {
            return self.path.trim_start_matches("crates/");
        }
        // Distinguish the kernel, packet and proof crates' mod.rs and lib.rs pages.
        if self.group == FORMAL && self.path.ends_with(".rs") {
            return self
                .path
                .strip_prefix("crates/critx-wire/")
                .unwrap_or(&self.path);
        }
        self.view_file()
            .map(|(name, _)| name)
            .or_else(|| self.path.rsplit('/').next())
            .unwrap_or(&self.path)
    }

    pub fn link(&self) -> String {
        format!("[{}]({}.md)", self.name(), self.id)
    }

    pub fn inventory(&self) -> Value {
        let links: Vec<_> = self
            .links
            .iter()
            .map(|edge| {
                json!({
                    "field":edge.field, "key":edge.key, "digest":edge.digest,
                    "target":edge.target, "state":edge.state
                })
            })
            .collect();
        json!({"id":self.id, "title":self.name(), "path":self.path, "group":self.group,
            "digest":self.digest, "bytes":self.text.len(), "links":links})
    }

    fn capture(root: &Path, group: &'static str, path: String, id: String) -> Result<Self> {
        let limit = if matches!(
            path.as_str(),
            KANI_RESULTS | PACKET_REVIEW | "assurance-case.json"
        ) {
            96 * 1024
        } else {
            INPUT.max_bytes
        };
        let text = read(&root.join(&path), limit)?;
        let mut links = Vec::new();
        let fields = if path.ends_with(".json") {
            let value = parse_bounded_json(
                text.as_bytes(),
                JsonLimits {
                    max_bytes: limit,
                    ..INPUT
                },
            )?;
            // A schema describes fields such as key and byte_len without citing a body.
            if !path.ends_with(".schema.json") {
                collect(&value, "", &mut links)?;
            }
            Some(value)
        } else {
            None
        };
        Ok(Self {
            id,
            group,
            path,
            digest: sha256_hex(text.as_bytes()),
            text,
            fields,
            links,
        })
    }

    // The test views supply these originals under different logical keys.
    fn supplies(&self, group: &str, source_id: &str, key: &str) -> bool {
        if group == CASE {
            return key == self.path;
        }
        if group != self.group {
            return false;
        }
        // Select the view before comparing bytes. A digest from the other
        // revision of the same key must still be reported as stale.
        if group == LIFE && key == "repo/src/lib.rs" {
            return match source_id {
                "file-plan-r1" | "file-plan" | "file-implementation-inputs" => {
                    self.id == "file-baseline-lib"
                }
                "file-implementation"
                | "file-inputs"
                | "file-report"
                | "file-review"
                | "file-candidate"
                | "file-snapshot"
                | "file-multi-step-allow"
                | "file-row-deny" => self.id == "file-delivery-lib",
                _ => false,
            };
        }
        if let Some((_, member)) = self.view_file() {
            return key == member;
        }
        match self.id.as_str() {
            "file-profile" => key == ".critx/installed/profiles/release/1.0.0.json",
            "file-draft" => matches!(key, "originals/draft-1.md" | "repo/draft.md"),
            _ => key == self.name(),
        }
    }
}

fn binding_error(pointer: &str) -> String {
    let (prefix, rest) = pointer.split_at(pointer.floor_char_boundary(256));
    format!(
        "guide_binding: invalid binding at #{}{}; check key, byte_len, sha256 and record format",
        prefix.escape_debug(),
        if rest.is_empty() { "" } else { "…" }
    )
}

fn collect(value: &Value, pointer: &str, links: &mut Vec<Link>) -> Result<()> {
    match value {
        Value::Object(map) if map.contains_key("byte_len") && map.contains_key("key") => {
            use serde::Deserialize;
            let (key, length, digest) = if map.contains_key("format") {
                let binding =
                    RecordRef::deserialize(value).map_err(|_shape| binding_error(pointer))?;
                (binding.key, binding.byte_len, binding.sha256)
            } else {
                let binding = Bytes::deserialize(value).map_err(|_shape| binding_error(pointer))?;
                (binding.key, binding.byte_len, binding.sha256)
            };
            push(links, pointer, key.as_str(), Some(length), digest)?;
        }
        Value::Object(map) if map.contains_key("path") && map.contains_key("sha256") => {
            let digest = Digest::parse(
                value
                    .get("sha256")
                    .and_then(Value::as_str)
                    .ok_or("expected packet or evidence digest")?,
            )?;
            let key = value
                .get("path")
                .and_then(Value::as_str)
                .ok_or("expected packet or evidence path")?;
            push(
                links,
                pointer,
                key,
                value
                    .get("bytes")
                    .map(|v| v.as_u64().ok_or("expected byte count"))
                    .transpose()?,
                Sha256Hex::parse(digest.as_str().trim_start_matches("sha256:"))?,
            )?;
        }
        Value::Object(map) => {
            for (key, child) in map {
                if child.is_object() || child.is_array() {
                    let key = key.replace('~', "~0").replace('/', "~1");
                    collect(child, &format!("{pointer}/{key}"), links)?;
                }
            }
        }
        Value::Array(items) => {
            for (index, child) in items.iter().enumerate() {
                collect(child, &format!("{pointer}/{index}"), links)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn push(
    links: &mut Vec<Link>,
    pointer: &str,
    key: &str,
    length: Option<u64>,
    digest: Sha256Hex,
) -> Result<()> {
    if links.len() >= 128
        || key.is_empty()
        || [pointer, key]
            .iter()
            .any(|s| s.len() > 1024 || s.contains(['`', '|']) || s.chars().any(char::is_control))
    {
        return Err("guide_binding: use at most 128 bindings and printable Markdown code labels up to 1024 bytes".into());
    }
    links.push(Link {
        field: if pointer.is_empty() {
            "(root)"
        } else {
            pointer
        }
        .to_owned(),
        key: key.to_owned(),
        length,
        digest,
        state: "Missing",
        target: None,
    });
    Ok(())
}

fn resolve(files: &mut [FileRecord]) {
    for index in 0..files.len() {
        let (before, tail) = files.split_at_mut(index);
        let Some((source, after)) = tail.split_first_mut() else {
            break;
        };
        for link in &mut source.links {
            if let Some(target) = before
                .iter()
                .chain(after.iter())
                .find(|file| file.supplies(source.group, &source.id, &link.key))
            {
                link.target = Some(target.id.clone());
                link.state = if link.digest == target.digest
                    && link.length.is_none_or(|n| n == target.text.len() as u64)
                {
                    "Match"
                } else {
                    "Stale"
                };
            }
        }
    }
}

pub(super) fn selection(root: &Path) -> Result<Vec<FileRecord>> {
    let mut files = Vec::new();
    let mut group = |name, dir: &str, names: &str| -> Result<()> {
        for file in names.split_whitespace() {
            let path = if dir.is_empty() {
                file.to_owned()
            } else {
                format!("{dir}/{file}")
            };
            let stem = file
                .rsplit('/')
                .next()
                .unwrap_or(file)
                .split_once('.')
                .map_or(file, |(stem, _)| stem);
            let id = match (name, file) {
                ("Packets", "profile.json") => "wire-profile".to_owned(),
                (REVIEW, "profile.json") => "review-profile".to_owned(),
                (_, file) if dir == GOLDEN && file.contains('/') => {
                    let file = file.trim_end_matches(".txt");
                    file.rsplit_once('.')
                        .map_or(file, |(stem, _)| stem)
                        .replace('/', "-")
                        .to_ascii_lowercase()
                }
                (CASE, "src/review/packet/review.rs") => "packet-review-rs".to_owned(),
                (CASE, "src/lib.rs") => "protocol-lib-rs".to_owned(),
                (CASE, "proofs/results.json") => "protocol-kani-results".to_owned(),
                (CASE, "tests/proof_digests.rs") => {
                    format!(
                        "{}-proof-digests-rs",
                        dir.trim_start_matches("crates/critx-")
                    )
                }
                (CASE, "lean/Conformance.lean") => "conformance-lean".to_owned(),
                (CASE, "agreement/src/main.rs") => "agreement-rs".to_owned(),
                (CASE, file) if file.ends_with(".sha256") => format!("{stem}-sha256"),
                (CASE, file) if file.starts_with("schemas/") && file.ends_with(".schema.json") => {
                    format!("{stem}-schema")
                }
                (CASE, file) if file.ends_with(".rs") => format!("{}-rs", stem.replace('_', "-")),
                (CASE, file) if file.ends_with(".py") => format!("{}-py", stem.replace('_', "-")),
                (FORMAL, file) if file.ends_with(".tsv") => format!("{stem}-tsv"),
                (FORMAL, "WitnessPacket.lean") => "lean-witness-packet".to_owned(),
                (FORMAL, file) if file.ends_with(".lean") => {
                    format!("lean-{}", stem.to_ascii_lowercase())
                }
                (FORMAL, "kani/lib.rs") => "wire-kani".to_owned(),
                (FORMAL, "primitives/ascii.rs") => "wire-ascii-model".to_owned(),
                (FORMAL, "primitives/wire-ascii/src/lib.rs") => "wire-ascii".to_owned(),
                (FORMAL, "primitives/wire-harness/src/lib.rs") => "wire-harness".to_owned(),
                (FORMAL, file) => {
                    format!("wire-{}", file.trim_end_matches(".rs").replace('/', "-"))
                }
                (_, file) if file.ends_with(".bytes.json") => format!("{stem}-bytes"),
                (_, file) if file.ends_with(".ref.json") => format!("{stem}-ref"),
                _ => stem.to_owned(),
            };
            files.push(
                FileRecord::capture(root, name, path.clone(), format!("file-{id}"))
                    .map_err(|error| format!("{path}: {error}; restore the selected original"))?,
            );
        }
        Ok(())
    };
    group(
        "Byte identity",
        "fixtures/golden",
        "literal.json escaped.json canonical.json literal.bytes.json escaped.bytes.json literal.ref.json escaped.ref.json inventory.json refusal.json refusal-unlocated.json",
    )?;
    group(
        "Packets",
        GOLDEN,
        "packet.json input profile.json derivation.json attestation.json",
    )?;
    group(
        LIFE,
        &format!("{GOLDEN}/lifecycle"),
        "profile.json plan-r1.json plan.json family-map.json guidelines.lock tool.toml policy.json \
         critic-inputs.json critic-run.json native.json answer.json critic-verdict.json \
         baseline-lib.rs.txt implementation-inputs.json implementation.json implementation-native.json \
         delivery-lib.rs.txt inputs.json run.json report.json review.json exam.json argument.json \
         candidate.json snapshot.json decision.json instruction release-authorization.json \
         description.json lab.json multi-step-allow.json row-deny.json",
    )?;
    group(
        REVIEW,
        &format!("{GOLDEN}/review"),
        "draft.md source.json review-r1.json profile.json",
    )?;
    group("Proof receipts", GOLDEN, "proof.json native-v2.json")?;
    group(
        "ADD handoff",
        GOLDEN,
        "add-bundle.json repo-graph.json repo-graph-overlay.json repo-brief.json \
         add/assurance-case.json add/critx-guidelines.lock add/Cargo.toml.txt add/src/lib.rs",
    )?;
    group(
        "Verification recipes",
        GOLDEN,
        "verification-recipe.json recipe/inventory.json recipe/src/limit.c recipe/tests/limit.cpp \
         recipe/supplier/ctest.xml recipe/src/lib.rs recipe/proof/Limit.lean",
    )?;
    group(
        "Target measurements",
        GOLDEN,
        "target-measurement.json measurement/inventory.json measurement/images/regulator.bin \
         measurement/stimuli/load-step.json measurement/logs/samples.csv",
    )?;
    group(
        "Instrumentation equivalence",
        GOLDEN,
        "instrumentation-equivalence.json equivalence/inventory.json equivalence/images/regulator.bin \
         equivalence/images/regulator-traced.bin equivalence/stimuli/load.jsonl \
         equivalence/logs/base.jsonl equivalence/logs/traced.jsonl",
    )?;
    group(
        CASE,
        "",
        "assurance-case.json crates/critx-wire/src/artifacts.rs crates/critx-wire/src/inventory.rs crates/critx-protocol/src/codec.rs crates/critx-wire/src/native.rs crates/critx-wire/src/bounded.rs crates/critx-wire/schemas/trust-pins.schema.json crates/critx-protocol/tests/check_contracts.rs crates/critx-protocol/src/checks/records.rs fixtures/consumer/src/lib.rs crates/critx-protocol/tests/review.rs crates/critx-protocol/tests/lifecycle.rs crates/critx-protocol/tests/review_route.rs crates/critx-wire/proofs/results/kani-wire-ascii-proved.json crates/critx-wire/proofs/results/agreement.tsv docs/requirements.md ci/check_trace.py",
    )?;
    group(
        CASE,
        "crates/critx-wire",
        "src/json.rs tests/proof_digests.rs",
    )?;
    group(
        CASE,
        "crates/critx-wire/proofs",
        "results/inputs.sha256 replay-inputs.sha256 results/kani-replay-covers.json \
         lean/Conformance.lean agreement/src/main.rs",
    )?;
    group(
        CASE,
        "crates/critx-protocol",
        "src/add.rs schemas/add-bundle.schema.json tests/add_bundle.rs \
         src/review/check.rs src/review/packet/review.rs \
         src/reduction_proposal.rs schemas/reduction-proposal.schema.json \
         src/repo_graph.rs src/repo_graph/resolve.rs src/repo_brief.rs src/span.rs \
         schemas/repo-graph.schema.json schemas/repo-graph-overlay.schema.json schemas/repo-brief.schema.json \
         tests/repository.rs tests/repository_bounds.rs \
         src/verification.rs schemas/verification-recipe.schema.json tests/verification_recipe.rs \
         src/evidence.rs src/formal.rs proofs/results.json tests/proof_digests.rs tests/formal_agreement.rs \
         src/lib.rs src/contracts.rs src/validate.rs tests/schema_agreement.rs tests/golden/schemas.json \
         schemas/policy.schema.json schemas/test-discovery.schema.json \
         schemas/assurance-case.schema.json schemas/assurance-set.schema.json schemas/examination.schema.json \
         src/measurement.rs schemas/target-measurement.schema.json tests/target_measurement.rs \
         src/equivalence.rs schemas/instrumentation-equivalence.schema.json tests/instrumentation_equivalence.rs",
    )?;
    group(
        FORMAL,
        "crates/critx-wire/proofs",
        "results/kani.tsv results/lean.tsv kani/lib.rs primitives/ascii.rs \
         primitives/wire-ascii/src/lib.rs primitives/wire-harness/src/lib.rs",
    )?;
    group(
        FORMAL,
        "crates/critx-wire/proofs/lean/WireRevision",
        "Citation.lean Closure.lean Custody.lean Disclosure.lean Extension.lean Incremental.lean \
         Keys.lean Morphism.lean Outcome.lean Partition.lean Relation.lean Vocabulary.lean Witness.lean WitnessPacket.lean",
    )?;
    group(
        FORMAL,
        "crates/critx-wire/src",
        "digest.rs kernel/mod.rs kernel/citation.rs kernel/closure.rs kernel/custody.rs \
         kernel/digest.rs kernel/disclosure.rs kernel/extension.rs kernel/incremental.rs \
         kernel/keys.rs kernel/lexical.rs kernel/morphism.rs kernel/outcome.rs kernel/partition.rs \
         kernel/relation.rs kernel/vocabulary.rs \
         packet/mod.rs packet/examine.rs packet/table.rs",
    )?;
    resolve(&mut files);
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_selected_binding_matches_its_original() -> Result<()> {
        let files = selection(Path::new(".."))?;
        assert!(
            files
                .iter()
                .flat_map(|file| &file.links)
                .all(|edge| edge.state == "Match" && edge.target.is_some()),
            "{}",
            crate::gaps(&files)?
        );
        Ok(())
    }

    #[test]
    fn schema_properties_are_not_artifact_references() -> Result<()> {
        let schema = FileRecord::capture(
            Path::new(".."),
            CASE,
            "crates/critx-protocol/schemas/add-bundle.schema.json".into(),
            "file-add-bundle-schema".into(),
        )?;
        assert!(schema.fields.is_some());
        assert!(schema.links.is_empty());
        Ok(())
    }

    fn fixture(group: &'static str, path: &str, text: &str) -> Result<FileRecord> {
        let value = parse_bounded_json(text.as_bytes(), INPUT)?;
        let mut links = Vec::new();
        collect(&value, "", &mut links)?;
        Ok(FileRecord {
            id: path.to_owned(),
            group,
            path: path.to_owned(),
            text: text.to_owned(),
            digest: sha256_hex(text.as_bytes()),
            fields: Some(value),
            links,
        })
    }

    #[test]
    fn equal_values_cannot_replace_the_original_or_cross_views() -> Result<()> {
        let binding = include_str!("../../fixtures/golden/literal.bytes.json");
        let literal = include_str!("../../fixtures/golden/literal.json");
        let escaped = include_str!("../../fixtures/golden/escaped.json");
        for (group, body, state) in [
            ("pair", literal, "Match"),
            ("pair", escaped, "Stale"),
            ("other", literal, "Missing"),
        ] {
            let mut files = [
                fixture("pair", "binding.json", binding)?,
                fixture(group, "literal.json", body)?,
            ];
            resolve(&mut files);
            let edge = files
                .first()
                .and_then(|f| f.links.first())
                .ok_or("missing binding")?;
            assert_eq!(edge.state, state);
            assert_eq!(edge.target.is_none(), state == "Missing");
        }
        Ok(())
    }

    #[test]
    fn only_matching_originals_receive_citations() -> Result<()> {
        let mut files = [
            fixture("set", "a", "1")?,
            fixture("set", "current", &binding_for_a(b"1"))?,
            fixture("set", "previous", &binding_for_a(b"2"))?,
        ];
        resolve(&mut files);
        let [original, current, previous] = &files;
        let page = crate::record(original, &files)?;
        let (citations, stale) = page
            .split_once("## Stale same-key references")
            .ok_or("missing stale references")?;
        assert!(citations.contains("## Cited by"));
        assert!(citations.contains(&current.link()));
        assert!(!citations.contains(&previous.link()));
        assert!(stale.contains(&previous.link()));
        assert!(!stale.contains(&current.link()));
        assert!(crate::gaps(&files)?.contains("(1 byte); compare [a](a.md) (1 byte)"));
        Ok(())
    }

    fn binding_for_a(bytes: &[u8]) -> String {
        json!({"key":"a","byte_len":bytes.len(),"sha256":sha256_hex(bytes)}).to_string()
    }

    #[test]
    fn stale_length_and_missing_body_are_different_findings() -> Result<()> {
        let binding = json!({"entries":[
            {"key":"a","byte_len":3,"sha256":sha256_hex(b"{}")},
            {"key":"b","byte_len":2,"sha256":sha256_hex(b"{}")}
        ]});
        let mut files = [
            fixture("set", "inventory", &binding.to_string())?,
            fixture("set", "a", "{}")?,
        ];
        resolve(&mut files);
        let edges = &files.first().ok_or("missing inventory")?.links;
        assert_eq!(
            edges
                .iter()
                .map(|e| (e.field.as_str(), e.state))
                .collect::<Vec<_>>(),
            [("/entries/0", "Stale"), ("/entries/1", "Missing")]
        );
        let findings = crate::gaps(&files)?;
        assert!(findings.contains("expects `a` (3 bytes); compare [a](a.md) (2 bytes)"));
        assert!(findings.contains("expects `b` (2 bytes)."));
        Ok(())
    }

    #[test]
    fn malformed_binding_reports_location_without_echoing_its_value() -> Result<()> {
        let input = r#"{"parent\n/\u001b":{"key":"a","byte_len":"private value"}}"#;
        let error = fixture("set", "bad.json", input)
            .err()
            .ok_or("binding admitted")?;
        let text = error.to_string();
        assert!(text.contains("#/parent\\n~1\\u{1b}"));
        assert!(!text.contains(char::is_control));
        assert!(!text.contains("private value"));
        Ok(())
    }

    #[test]
    fn binding_limit_and_unsafe_markdown_are_refused() {
        let binding = json!({"key":"file","byte_len":0,"sha256":sha256_hex(b"")});
        for count in [127, 128, 129] {
            let mut links = Vec::new();
            let result = collect(&Value::Array(vec![binding.clone(); count]), "", &mut links);
            assert_eq!(result.is_ok(), count <= 128);
            assert_eq!(links.len(), count.min(128));
        }
        let unsafe_key =
            json!({"key":"`[link](unexpected)`","byte_len":0,"sha256":sha256_hex(b"")});
        assert!(collect(&unsafe_key, "", &mut Vec::new()).is_err());
    }
}
