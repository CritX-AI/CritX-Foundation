//! Test-only schema projection of the typed object and vocabulary declarations.
use super::*;
use serde_json::{Map, json};
pub(super) trait Shape {
    fn shape() -> Value;
}
pub(super) fn object(required: &[(&str, Value)], optional: &[(&str, Value)]) -> Value {
    let properties: Map<_, _> = required
        .iter()
        .chain(optional)
        .map(|(k, v)| (k.trim_start_matches("r#").to_owned(), v.clone()))
        .collect();
    json!({"type":"object","additionalProperties":false,"properties":properties,"required":required.iter().map(|(k,_)|k.trim_start_matches("r#")).collect::<Vec<_>>()})
}
macro_rules! scalar {
    ($t:ty,$s:expr) => {
        impl Shape for $t {
            fn shape() -> Value {
                $s
            }
        }
    };
}
scalar!(String, json!({"type":"string"}));
scalar!(Value, json!(true));
scalar!(bool, json!({"type":"boolean"}));
scalar!(
    NonZeroU64,
    json!({"type":"integer","minimum":1,"maximum":u64::MAX})
);
scalar!(
    Sha256Hex,
    json!({"type":"string","pattern":"^[a-f0-9]{64}$"})
);
scalar!(
    UtcTime,
    json!({"type":"string","format":"date-time","pattern":r"^[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\.[0-9]{1,6})?Z$"})
);
scalar!(Key, json!({"$ref":"#/$defs/key"}));
scalar!(Bytes, json!({"$ref":"#/$defs/bytes"}));
scalar!(RecordRef, json!({"$ref":"#/$defs/ref"}));
impl Shape for CorrectionTerms {
    fn shape() -> Value {
        json!({"oneOf":[NoCorrections::shape(), ListedCorrections::shape()]})
    }
}
impl<T: Shape> Shape for Vec<T> {
    fn shape() -> Value {
        json!({"type":"array","items":T::shape()})
    }
}
impl<K: Shape, V: Shape> Shape for BTreeMap<K, V> {
    fn shape() -> Value {
        json!({"type":"object","propertyNames":K::shape(),"additionalProperties":V::shape()})
    }
}
scalar!(
    Termination,
    json!({"oneOf":[{"const":"incomplete"},object(&[("code",json!({"type":"integer","minimum":i32::MIN,"maximum":i32::MAX}))],&[]),object(&[("signal",String::shape())],&[])]})
);
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn schema(id: &str, mut s: Value) -> Value {
    let inventory: Value = serde_json::from_slice(
        critx_wire::formats()
            .find(|f| f.id == critx_wire::INVENTORY_FORMAT)
            .unwrap()
            .schema,
    )
    .unwrap();
    let mut raw = inventory["properties"]["entries"]["items"].clone();
    let key = raw["properties"]["key"].take();
    raw["properties"]["key"] = Key::shape();
    let mut typed = raw.clone();
    typed["properties"]["format"] = json!({"type":"string","minLength":1,"pattern":r"^(?!.*[\s\u0000-\u001f\u007f-\u009f])(?:critx\.(?:native-test\.lab-enrollment/1|[a-z][a-z0-9]*(?:-[a-z0-9]+)*/[1-9][0-9]*)|(?!critx\.).+)$"});
    typed["required"]
        .as_array_mut()
        .unwrap()
        .push(json!("format"));
    s["$defs"] = json!({"key":key,"bytes":raw,"ref":typed});
    s["$schema"] = json!("https://json-schema.org/draft/2020-12/schema");
    s["$id"] = json!(id);
    s["properties"]["format"] = json!({"const":id});
    if let Some(rows) = s["properties"].get_mut("tailorings") {
        // Match Rust's trim whitespace set; JSON Schema's \s is not identical.
        let non_whitespace =
            r"[^\u0009-\u000d\u0020\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]";
        let properties = &mut rows["items"]["properties"];
        properties["reason"]["pattern"] =
            json!(format!(r"^J-[A-Z]+(?:-[A-Z]+)*: [\s\S]*{non_whitespace}"));
        properties["revisit"]["pattern"] = json!(non_whitespace);
        properties["scope"]["minItems"] = json!(1);
    }
    if id == ReleaseAuthorizationV2::FORMAT {
        let fields = &mut s["properties"];
        fields["members"]["minItems"] = json!(1);
        fields["members"]["items"]["properties"]["entries"]["minItems"] = json!(1);
        fields["corrections"]["oneOf"][1]["properties"]["matches"]["minItems"] = json!(1);
        fields["revision"]["maximum"] = json!(1);
        for (field, formats) in [
            ("description", &["critx.release-description/1"][..]),
            ("decision", &[Decision::FORMAT]),
            ("candidate", &[critx_wire::INVENTORY_FORMAT]),
            ("argument", &[crate::contracts::ASSURANCE_CASE_FORMAT]),
            ("train", &["critx.release-train/1", "critx.release-train/2"]),
        ] {
            fields[field]["properties"] = json!({"format":{"enum":formats}});
        }
        s["allOf"] = json!([
            {"if":{"properties":{"channel":{"const":"conversation"}}},
             "then":{"required":["said_at"]},"else":{"not":{"required":["said_at"]}}},
            {"if":{"properties":{"channel":{"const":"local-session"}}},
             "then":{"required":["session"]},"else":{"not":{"required":["session"]}}}
        ]);
    }
    s["required"].as_array_mut().unwrap().push(json!("format"));
    s
}
#[test]
#[expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "J-TEST: assertions require valid fixtures"
)]
fn packaged_lifecycle_schema_bytes() {
    let mut answer = CriticAnswer::shape();
    answer["$schema"] = json!("https://json-schema.org/draft/2020-12/schema");
    assert_eq!(
        crate::CRITIC_ANSWER_SCHEMA,
        (serde_json::to_string_pretty(&answer).unwrap() + "\n").as_bytes()
    );
    // Export to a caller-selected directory, never change checked-in goldens during tests.
    let export = std::env::var_os("CRITX_SCHEMA_EXPORT").map(std::path::PathBuf::from);
    let mut digests: BTreeMap<_, _> = crate::formats()
        .map(|f| (f.id, f.schema_sha256.clone()))
        .collect();
    for (id, s) in shapes() {
        let expected = serde_json::to_string_pretty(&schema(id, s)).unwrap() + "\n";
        if let Some(dir) = &export {
            let (name, version) = id.trim_start_matches("critx.").split_once('/').unwrap();
            let suffix = if version == "1" {
                String::new()
            } else {
                format!("-v{version}")
            };
            std::fs::write(dir.join(format!("{name}{suffix}.schema.json")), &expected).unwrap();
            digests.insert(id, critx_wire::sha256_hex(expected.as_bytes()));
            continue;
        }
        let packaged = crate::formats().find(|f| f.id == id).unwrap();
        assert_eq!(packaged.schema, expected.as_bytes(), "{id}");
    }
    if let Some(dir) = export {
        for (name, bytes) in [
            ("add-bundle", crate::add::ADD_BUNDLE_SCHEMA),
            ("repo-graph", crate::repo_graph::REPO_GRAPH_SCHEMA),
            (
                "repo-graph-overlay",
                crate::repo_graph::GRAPH_OVERLAY_SCHEMA,
            ),
            ("repo-brief", crate::repo_brief::REPO_BRIEF_SCHEMA),
        ] {
            std::fs::write(dir.join(format!("{name}.schema.json")), bytes).unwrap();
        }
        std::fs::write(
            dir.join("schemas.json"),
            critx_wire::canonical_json_bytes(&digests).unwrap(),
        )
        .unwrap();
    }
}
