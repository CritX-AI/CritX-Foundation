//! In-memory packet fixtures and default-budget readers for shape tests.
use critx_wire::{
    self as wire, ArtifactSet, Digest, Limits, SealedArtifact, canonical_value_bytes,
    packet::{
        AssurancePlan, Binder, Defect, Level, Packet, PacketFacts, Readers, TrustPins,
        VocabularyProfile,
    },
};
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[must_use]
pub fn shape(e: wire::WireError) -> Defect {
    match e {
        wire::WireError::Packet(d) => d,
        other => {
            let r = wire::Refusal::from(other);
            Defect {
                code: match r.code {
                    wire::Code::Limit => "limit_exceeded",
                    wire::Code::MalformedInput => "malformed_input",
                    wire::Code::InvalidRelationship => "invalid_relationship",
                    wire::Code::BindingMismatch => "binding_mismatch",
                    wire::Code::UnsupportedFormat => "unsupported_format",
                    wire::Code::MissingArtifact => "missing_artifact",
                },
                at: r.pointer,
                position: r.position,
                node_pointer: r.node_pointer,
            }
        }
    }
}
#[expect(
    clippy::missing_errors_doc,
    reason = "J-TEST: assertions require valid fixtures"
)]
pub fn read_packet(bytes: &[u8]) -> Result<Packet, Defect> {
    wire::read_packet(bytes, None, &Limits::default()).map_err(shape)
}
#[expect(
    clippy::missing_errors_doc,
    reason = "J-TEST: assertions require valid fixtures"
)]
pub fn read_binder(expected: &str, bytes: &[u8]) -> Result<Binder, Defect> {
    wire::read_binder(expected, bytes, None, &Limits::default()).map_err(shape)
}
#[expect(
    clippy::missing_errors_doc,
    reason = "J-TEST: assertions require valid fixtures"
)]
pub fn read_plan(bytes: &[u8]) -> Result<AssurancePlan, Defect> {
    wire::read_plan(bytes, None, &Limits::default()).map_err(shape)
}
#[expect(
    clippy::missing_errors_doc,
    reason = "J-TEST: assertions require valid fixtures"
)]
pub fn read_profile(bytes: &[u8]) -> Result<VocabularyProfile, Defect> {
    wire::read_profile(bytes, &Limits::default()).map_err(shape)
}
#[expect(
    clippy::missing_errors_doc,
    reason = "J-TEST: assertions require valid fixtures"
)]
pub fn read_pins(bytes: &[u8]) -> Result<TrustPins, Defect> {
    wire::read_pins(bytes, &Limits::default()).map_err(shape)
}
#[must_use]
pub fn sha(bytes: &[u8]) -> String {
    Digest::from_bytes(bytes).to_string()
}

/// A reader with an empty names table.
#[must_use]
pub fn reader(reader_id: &str) -> Value {
    json!({"reader_id": reader_id, "names": []})
}

/// The reader that reads nothing.
#[must_use]
pub fn declared() -> Value {
    reader("declared")
}

/// A packet under construction: the manifest members and the files.
#[derive(Clone, Debug)]
pub struct Fixture {
    pub id: String,
    pub occurrences: Vec<Value>,
    pub relations: Vec<Value>,
    pub roots: Vec<String>,
    pub plan: Option<String>,
    pub profile: Option<String>,
    pub files: BTreeMap<String, Vec<u8>>,
}

impl Default for Fixture {
    fn default() -> Self {
        Self::new()
    }
}

impl Fixture {
    #[must_use]
    pub fn new() -> Self {
        Self {
            id: "fixture".into(),
            occurrences: Vec::new(),
            relations: Vec::new(),
            roots: Vec::new(),
            plan: None,
            profile: None,
            files: BTreeMap::new(),
        }
    }

    /// Add a file and the occurrence that declares its exact bytes.
    /// `reader` is `Value::Null` for an opaque occurrence.
    #[expect(
        clippy::indexing_slicing,
        reason = "J-TEST: assertions require valid fixtures"
    )]
    pub fn file(
        &mut self,
        id: &str,
        kind: &str,
        role: &str,
        path: &str,
        bytes: &[u8],
        reader: Value,
    ) -> &mut Self {
        let mut occurrence = json!({
            "id": id,
            "kind": kind,
            "role": role,
            "path": path,
            "bytes": bytes.len(),
            "sha256": sha(bytes),
            "disclosure": "public",
        });
        if reader.is_null() {
            occurrence["opaque"] = json!(true);
        } else {
            occurrence["reader"] = reader;
        }
        self.occurrences.push(occurrence);
        self.files.insert(path.to_owned(), bytes.to_vec());
        self
    }

    /// Add a JSON file in canonical form.
    #[expect(
        clippy::missing_panics_doc,
        clippy::unwrap_used,
        reason = "J-TEST: assertions require valid fixtures"
    )]
    pub fn json_file(
        &mut self,
        id: &str,
        kind: &str,
        role: &str,
        path: &str,
        document: &Value,
        reader: Value,
    ) -> &mut Self {
        let bytes = canonical_value_bytes(document).unwrap();
        self.file(id, kind, role, path, &bytes, reader)
    }

    pub fn relation(
        &mut self,
        id: &str,
        carrier: &str,
        source: &str,
        relation: &str,
        target: &str,
    ) -> &mut Self {
        self.relations.push(json!({
            "id": id,
            "carrier": carrier,
            "source": source,
            "relation": relation,
            "target": target,
        }));
        self
    }

    /// Name the occurrence that is the vocabulary profile.
    pub fn manifest_profile(&mut self, id: &str) -> &mut Self {
        self.profile = Some(id.to_owned());
        self
    }

    pub fn root(&mut self, id: &str) -> &mut Self {
        self.roots.push(id.to_owned());
        self
    }

    /// The occurrence with this identifier, to change a member of it.
    #[expect(
        clippy::expect_used,
        clippy::missing_panics_doc,
        reason = "J-TEST: assertions require valid fixtures"
    )]
    pub fn occurrence(&mut self, id: &str) -> &mut Value {
        self.occurrences
            .iter_mut()
            .find(|occurrence| occurrence["id"] == id)
            .expect("the fixture declares the occurrence")
    }

    /// The declared digest of an occurrence.
    #[must_use]
    #[expect(
        clippy::expect_used,
        clippy::missing_panics_doc,
        reason = "J-TEST: assertions require valid fixtures"
    )]
    pub fn digest(&self, id: &str) -> String {
        self.occurrences
            .iter()
            .find(|occurrence| occurrence["id"] == id)
            .and_then(|occurrence| occurrence["sha256"].as_str())
            .expect("the fixture declares the occurrence with a digest")
            .to_owned()
    }

    #[must_use]
    #[expect(
        clippy::indexing_slicing,
        reason = "J-TEST: assertions require valid fixtures"
    )]
    pub fn manifest(&self) -> Value {
        let mut manifest = json!({
            "format": "critx-wire.packet/1",
            "id": self.id,
            "occurrences": self.occurrences,
            "roots": self.roots,
            "relations": self.relations,
        });
        if let Some(plan) = &self.plan {
            manifest["plan"] = json!(plan);
        }
        if let Some(profile) = &self.profile {
            manifest["profile"] = json!(profile);
        }
        manifest
    }
    #[expect(
        clippy::missing_errors_doc,
        clippy::missing_panics_doc,
        clippy::unwrap_used,
        reason = "J-TEST: assertions require valid fixtures"
    )]
    pub fn examine(&mut self, level: Level, readers: &Readers<'_>) -> wire::W<PacketFacts<'_>> {
        let limits = Limits::default();
        let bytes = serde_json::to_vec(&self.manifest()).unwrap();
        let reference = wire::RecordRef {
            key: wire::Key::parse("packet.json")?,
            format: wire::packet::PACKET_FORMAT.into(),
            byte_len: bytes.len() as u64,
            sha256: wire::sha256_hex(&bytes),
        };
        self.files.insert("packet.json".into(), bytes);
        let artifacts: Vec<_> = self
            .files
            .iter()
            .map(|(key, v)| SealedArtifact { key, bytes: v })
            .collect();
        wire::examine(
            &reference,
            &ArtifactSet::new(&artifacts, limits.artifacts)?,
            level,
            readers,
            &limits,
        )
    }
}
/// A small complete packet: a specification, a kernel that satisfies it and
/// a test record that verifies the kernel, with the kernel as the root.
#[must_use]
pub fn small() -> Fixture {
    let mut fixture = Fixture::new();
    fixture
        .file(
            "spec",
            "requirement",
            "specification",
            "spec.md",
            b"the kernel shall admit\n",
            declared(),
        )
        .file(
            "kernel",
            "source",
            "kernel",
            "src/kernel.rs",
            b"pub fn admit() {}\n",
            declared(),
        )
        .file(
            "run",
            "evidence",
            "test-run",
            "runs/kernel.txt",
            b"1 passed\n",
            declared(),
        )
        .file(
            "logo",
            "report",
            "figure",
            "logo.bin",
            &[0, 159, 146, 150],
            Value::Null,
        )
        .relation("r-satisfies", "kernel", "kernel", "satisfies", "spec")
        .relation("r-verifies", "run", "run", "verifies", "kernel")
        .relation("r-depends", "kernel", "kernel", "depends_on", "logo")
        .root("run");
    fixture
}
